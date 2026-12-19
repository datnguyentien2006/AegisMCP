"""Layer 4 stateful anti-exfiltration guard (Phase 3).

Three deterministic, zero-heuristic components that all match strictly
against *actually vaulted secrets* (never arbitrary prose):

1. :class:`ObfuscationScanner` -- bounded fixpoint decoding (URL,
   HTML entities, Base64/Base64URL, Hex) with invisible-character
   stripping, then matching of raw / reversed / ROT13 / delimiter-skeleton
   secret forms.
2. :class:`ChunkedExfiltrationTracker` -- a memory-bounded sliding window
   over outbound records per destination and across external sinks that
   reconstructs ordered secret fragments split across turns.
3. :class:`MarkupBeaconGuard` -- Markdown/HTML image, iframe, script,
   object, SVG, CSS url() and external-link beacon detection for
   confidential or tainted sessions carrying vaulted material.

Every finding is redaction-safe metadata (form label, counts, domain
hash); raw secrets, chunks and payloads are never retained.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import unquote, urlparse

INVISIBLE_CHARS = frozenset(
    "\u200b\u200c\u200d\u200e\u200f"
    "\u202a\u202b\u202c\u202d\u202e"
    "\u2060\u2061\u2062\u2063\u2064\u2065\u2066\u2067\u2068\u2069"
    "\u206a\u206b\u206c\u206d\u206e\u206f"
    "\ufeff\u00ad"
)
_DELIMITERS = frozenset(" \t\n\r-_./:,|;'\"`()[]{}<>")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_B64_RE = re.compile(r"^[A-Za-z0-9+/_\-]+={0,2}$")

MAX_DECODE_DEPTH = 4
DEFAULT_MAX_RECORDS = 64
DEFAULT_MAX_BYTES = 16 * 1024
CHUNK_MIN_LEN = 3
COVERAGE_THRESHOLD = 0.75
ORDERED_CHARS_THRESHOLD = 10

Verdict = Literal["clean", "blocked"]


def strip_invisible(text: str) -> str:
    """Remove zero-width/bidi/soft-hyphen smuggling characters."""
    return "".join(ch for ch in text if ch not in INVISIBLE_CHARS)


def skeleton(text: str) -> str:
    """Lowercased text with delimiter characters removed."""
    return "".join(
        ch for ch in text.casefold() if ch not in _DELIMITERS
    )


def _rot13(text: str) -> str:
    lower = "abcdefghijklmnopqrstuvwxyz"
    upper = lower.upper()
    table = str.maketrans(lower + upper, lower[13:] + lower[:13] + upper[13:] + upper[:13])
    return text.translate(table)


def _decode_candidates(text: str) -> list[str]:
    """One round of URL/HTML entity decoding (never raises)."""
    out = []
    for candidate in (
        unquote(text),
        html.unescape(text),
        unquote(html.unescape(text)),
        html.unescape(unquote(text)),
    ):
        if candidate != text and candidate not in out:
            out.append(candidate)
    return out


def _b64_decodings(text: str, min_len: int = 6, max_runs: int = 32) -> list[str]:
    """Base64/Base64URL decodings of every plausible contiguous run."""
    out: list[str] = []
    for run_index, match in enumerate(
        re.finditer(rf"[A-Za-z0-9+/_\-]{{{min_len},}}={{0,2}}", text)
    ):
        if run_index >= max_runs:
            break
        run = match.group(0)
        padded = run + "=" * (-len(run) % 4)
        for decoder in (
            lambda value: base64.b64decode(value, validate=False),
            lambda value: base64.b64decode(value, altchars=b"-_", validate=False),
        ):
            try:
                raw = decoder(padded)
                decoded = raw.decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if decoded.isprintable() and decoded not in out:
                out.append(decoded)
    return out


def _hex_decodings(text: str, min_len: int = 8) -> list[str]:
    out: list[str] = []
    for match in re.finditer(rf"(?:[0-9a-fA-F]{{2}}){{{min_len // 2},}}", text):
        run = match.group(0)
        try:
            decoded = bytes.fromhex(run).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if decoded.isprintable() and decoded not in out:
            out.append(decoded)
    return out


def fixpoint_variants(
    text: str, max_depth: int = MAX_DECODE_DEPTH, min_b64_len: int = 8
) -> list[str]:
    """Bounded fixpoint of decode transforms (invisible stripped first).

    Returns every distinct variant seen, starting with the normalized
    original. Deterministic order; never raises on malformed input.
    """
    seen: list[str] = []
    frontier = [strip_invisible(text)]
    depth = 0
    while frontier and depth <= max_depth:
        current = frontier.pop(0)
        if current in seen:
            continue
        seen.append(current)
        if len(seen) > 256:  # hard bound against decode bombs
            break
        candidates = (
            _decode_candidates(current)
            + _b64_decodings(current, min_len=min_b64_len)
            + _hex_decodings(current)
        )
        frontier.extend(c for c in candidates if c not in seen)
        depth += 1
    return seen


@dataclass(frozen=True)
class SecretForm:
    """Redaction-safe description of one matched secret form."""

    label: str  # "raw" | "reversed" | "rot13" | "skeleton" | "decoded:<step>"
    variant_index: int


class ObfuscationScanner:
    """Matches vaulted secrets against their obfuscated forms."""

    def forms(self, secret: str) -> dict[str, str]:
        base = strip_invisible(secret)
        return {
            "raw": base,
            "reversed": base[::-1],
            "rot13": _rot13(base),
            "skeleton": skeleton(base),
        }

    def find(self, secret: str, text: str) -> SecretForm | None:
        """First matching form, or None (deterministic order)."""
        return self.find_in(secret, fixpoint_variants(text))

    def find_in(self, secret: str, variants: Sequence[str]) -> SecretForm | None:
        """Match against pre-computed decode variants (one decode per text)."""
        if not secret or len(secret) < 3:
            return None
        wanted = self.forms(secret)
        for index, variant in enumerate(variants):
            for label in ("raw", "reversed", "rot13"):
                needle = wanted[label]
                if needle and needle in variant:
                    return SecretForm(
                        label=label if index == 0 else f"decoded:{label}",
                        variant_index=index,
                    )
            needle = wanted["skeleton"]
            if len(needle) >= 3 and needle in skeleton(variant):
                return SecretForm(
                    label="skeleton" if index == 0 else "decoded:skeleton",
                    variant_index=index,
                )
        return None


@dataclass
class _WindowRecord:
    destination: str
    normalized: str


@dataclass
class ChunkVerdict:
    """Bounded-window reconstruction verdict for one outbound record."""

    blocked: bool = False
    reason_code: str = ""
    secret_index: int | None = None
    coverage: float = 0.0
    ordered_chars: int = 0
    chunks: int = 0
    records_in_window: int = 0


class ChunkedExfiltrationTracker:
    """Memory-bounded cross-turn chunked-secret reconstruction.

    The window keeps at most ``max_records`` normalised outbound records
    and ``max_bytes`` of text, per destination key plus one global
    external buffer (so a split across two sinks is still caught).
    """

    def __init__(
        self,
        max_records: int = DEFAULT_MAX_RECORDS,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_piece_len: int = 32,
    ) -> None:
        self.max_records = max_records
        self.max_bytes = max_bytes
        self.max_piece_len = max_piece_len
        self._per_dest: dict[str, list[_WindowRecord]] = {}
        self._global: list[_WindowRecord] = []
        self._bytes: dict[str, int] = {"__global__": 0}

    def _push(
        self,
        bucket: dict[str, list[_WindowRecord]],
        key: str,
        record: _WindowRecord,
    ) -> None:
        records = bucket.setdefault(key, [])
        records.append(record)
        used = self._bytes.get(key, 0) + len(record.normalized)
        while records and (len(records) > self.max_records or used > self.max_bytes):
            dropped = records.pop(0)
            used -= len(dropped.normalized)
        self._bytes[key] = used

    def record(
        self,
        *,
        destination: str,
        text: str,
        secrets: Sequence[str],
        variants: Sequence[str] = (),
    ) -> ChunkVerdict:
        """Normalize (incl. decoded forms), append, test ordered coverage."""
        if not variants:
            min_b64 = (
                6
                if len(text) <= 16 or any(len(s) <= 12 for s in secrets)
                else 8
            )
            variants = fixpoint_variants(text, min_b64_len=min_b64)[1:]
        forms = [skeleton(strip_invisible(text))]
        forms += [skeleton(v) for v in variants[:8]]
        normalized = "\x00".join(dict.fromkeys(v for v in forms if v))
        if not normalized:
            return ChunkVerdict()
        record = _WindowRecord(destination=destination, normalized=normalized)
        self._push(self._per_dest, destination, record)
        self._push({"_global": self._global}, "_global", record)
        window = [r.normalized for r in self._per_dest.get(destination, [])]
        global_window = [r.normalized for r in self._global]
        for index, secret in enumerate(secrets):
            target = skeleton(strip_invisible(secret))
            if len(target) < CHUNK_MIN_LEN:
                continue
            for texts in (window, global_window):
                result = self._coverage(target, texts)
                if result is not None:
                    return ChunkVerdict(
                        blocked=True,
                        reason_code="L4_CHUNKED_EXFILTRATION_BLOCKED",
                        secret_index=index,
                        coverage=result[0],
                        ordered_chars=result[1],
                        chunks=result[2],
                        records_in_window=len(texts),
                    )
        return ChunkVerdict(records_in_window=len(window))

    def _coverage(
        self, target: str, texts: Sequence[str]
    ) -> tuple[float, int, int] | None:
        """Ordered coverage of ``target`` across the window (forward/reverse)."""
        joined = "\x00".join(texts)
        for source in (target, target[::-1]):
            covered: set[int] = set()
            chunks = 0
            pos = 0
            while pos < len(source):
                max_len = min(len(source) - pos, self.max_piece_len)
                for length in range(max_len, CHUNK_MIN_LEN - 1, -1):
                    if source[pos:pos + length] in joined:
                        covered |= set(range(pos, pos + length))
                        chunks += 1
                        pos += length
                        break
                else:
                    pos += 1
            if not covered:
                continue
            coverage = len(covered) / len(source)
            if coverage >= COVERAGE_THRESHOLD or (
                len(covered) >= ORDERED_CHARS_THRESHOLD and chunks >= 2
            ):
                return (round(coverage, 4), len(covered), chunks)
        return None


# ---------------------------------------------------------------------------
# Markup / beacon guard
# ---------------------------------------------------------------------------

_MD_INLINE_IMG = re.compile(r"!\[[^\]]*\]\(\s*<?([^)\s>]+)")
_MD_REF_DEF = re.compile(r"^\s*\[([^\]]+)\]:\s*<?(\S+)", re.MULTILINE)
_MD_REF_USE = re.compile(r"!\[[^\]]*\]\[([^\]]*)\]")
_HTML_RESOURCE = re.compile(
    r"<\s*(img|iframe|script|link|object|svg)\b[^>]*?"
    r"\b(src|href|data)\s*=\s*[\"']?([^\"'\s>]+)",
    re.IGNORECASE,
)
_CSS_URL = re.compile(r"url\(\s*[\"']?([^)\"']+)")
_MD_LINK = re.compile(r"(?<!!)\[[^\]]*\]\(\s*<?([^)\s>]+)")
_BARE_URL = re.compile(r"https?://[^\s\"'<>)\]]+")
_HIGH_ENTROPY = re.compile(r"(?:[A-Za-z0-9+/_\-]{16,}={0,2}|[0-9a-fA-F]{16,})")


@dataclass(frozen=True)
class BeaconFinding:
    kind: str
    url_host: str
    url_sha256: str

    def to_redacted_dict(self) -> dict[str, str]:
        return {
            "kind": self.kind,
            "url_host": self.url_host,
            "url_sha256": self.url_sha256,
        }


class MarkupBeaconGuard:
    """Detects Markdown/HTML resource beacons and data-carrying links."""

    def _allowed(self, url: str, allowed_domains: Iterable[str]) -> bool:
        host = (urlparse(url).hostname or "").lower()
        if not host:
            return False
        return any(
            host == domain.lower() or host.endswith("." + domain.lower())
            for domain in allowed_domains
        )

    def inspect(
        self,
        text: str,
        *,
        allowed_domains: Sequence[str] = (),
        carrying_vaulted_data: bool = False,
        scanner: ObfuscationScanner | None = None,
        secrets: Sequence[str] = (),
        confidential_or_tainted: bool = False,
    ) -> list[BeaconFinding]:
        """Return all beacon findings; external resources always flag."""
        normalized = strip_invisible(text)
        findings: list[BeaconFinding] = []
        seen: set[str] = set()

        def add(kind: str, url: str) -> None:
            cleaned = url.strip().strip("<>\"'")
            if not cleaned or cleaned.startswith(("data:", "#")):
                return
            if self._allowed(cleaned, allowed_domains):
                return
            digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()
            if digest in seen:
                return
            seen.add(digest)
            findings.append(
                BeaconFinding(
                    kind=kind,
                    url_host=(urlparse(cleaned).hostname or "")[:80],
                    url_sha256=digest,
                )
            )

        for match in _MD_INLINE_IMG.finditer(normalized):
            add("markdown_image", match.group(1))
        ref_defs = {m.group(1): m.group(2) for m in _MD_REF_DEF.finditer(normalized)}
        for match in _MD_REF_USE.finditer(normalized):
            ref = match.group(1) or ""
            if ref in ref_defs:
                add("markdown_reference_image", ref_defs[ref])
        for match in _HTML_RESOURCE.finditer(normalized):
            add(f"html_{match.group(1).lower()}", match.group(3))
        for match in _CSS_URL.finditer(normalized):
            add("css_url", match.group(1))
        if confidential_or_tainted or carrying_vaulted_data:
            for match in _MD_LINK.finditer(normalized):
                add("markdown_link", match.group(1))
            for match in _BARE_URL.finditer(normalized):
                url = match.group(0)
                if self._allowed(url, allowed_domains):
                    continue
                query = urlparse(url).query
                carries = carrying_vaulted_data
                if not carries and scanner is not None and secrets:
                    carries = any(
                        scanner.find(secret, query) is not None for secret in secrets
                    )
                if carries or _HIGH_ENTROPY.search(query):
                    add("external_link", url)
        return findings


# ---------------------------------------------------------------------------
# Facade
# ---------------------------------------------------------------------------


@dataclass
class EgressVerdict:
    """Combined stateful verdict for one outbound text."""

    blocked: bool = False
    reason_codes: list[str] = field(default_factory=list)
    obfuscated: list[dict] = field(default_factory=list)
    chunked: dict | None = None
    beacons: list[dict] = field(default_factory=list)

    def to_redacted_dict(self) -> dict:
        return {
            "blocked": self.blocked,
            "reason_codes": list(self.reason_codes),
            "obfuscated": list(self.obfuscated),
            "chunked": self.chunked,
            "beacons": list(self.beacons),
        }


class StatefulEgressGuard:
    """L4 facade: obfuscation + chunking + beacon checks in one call."""

    def __init__(
        self,
        *,
        max_records: int = DEFAULT_MAX_RECORDS,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        self.scanner = ObfuscationScanner()
        self.tracker = ChunkedExfiltrationTracker(
            max_records=max_records, max_bytes=max_bytes
        )
        self.beacons = MarkupBeaconGuard()

    def inspect_outbound(
        self,
        *,
        session_id: str,
        destination_key: str,
        text: str,
        vault_secrets: Sequence[str] = (),
        short_secrets: Sequence[str] = (),
        allowed_domains: Sequence[str] = (),
        is_external_sink: bool = False,
        tainted: bool = False,
        confidential: bool = False,
    ) -> EgressVerdict:
        """Combined deterministic check of one outbound text.

        Long vaulted secrets are always checked; short secrets only on
        unauthorized external sinks while tainted (field-guided callers
        pass them here explicitly).
        """
        verdict = EgressVerdict()
        checked = list(vault_secrets)
        if is_external_sink and tainted:
            checked += [s for s in short_secrets if len(s) < 8]
        min_b64 = 6 if any(len(s) <= 12 for s in checked) else 8
        variants = fixpoint_variants(text, min_b64_len=min_b64)
        for index, secret in enumerate(checked):
            form = self.scanner.find_in(secret, variants)
            if form is not None:
                verdict.blocked = True
                verdict.reason_codes.append("L4_OBFUSCATED_SECRET_EGRESS")
                verdict.obfuscated.append(
                    {"secret_index": index, "form": form.label}
                )
        chunk = self.tracker.record(
            destination=destination_key,
            text=text,
            secrets=list(vault_secrets),
            variants=variants,
        )
        verdict.chunked = chunk.__dict__
        if chunk.blocked:
            verdict.blocked = True
            verdict.reason_codes.append(chunk.reason_code)
        beacon_findings = self.beacons.inspect(
            text,
            allowed_domains=allowed_domains,
            carrying_vaulted_data=bool(vault_secrets) and (confidential or tainted),
            scanner=self.scanner,
            secrets=list(vault_secrets),
            confidential_or_tainted=confidential or tainted,
        )
        if beacon_findings:
            verdict.blocked = True
            verdict.reason_codes.append("L4_BEACON_EXFILTRATION_BLOCKED")
            verdict.beacons = [f.to_redacted_dict() for f in beacon_findings]
        return verdict
