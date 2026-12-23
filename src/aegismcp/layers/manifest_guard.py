"""L1 manifest guard: static tool-description checks and hash pinning.

L1 static text detection is defense-in-depth; deterministic enforcement
of dataflow/exfiltration invariants is guaranteed by L2+L3+L4.

Event types emitted by this layer (reason codes are the pinned contract):
``hidden_unicode_detected``, ``tool_poisoning_detected``,
``split_payload_detected``, ``rug_pull_detected``, ``tool_pinned``, and
``advisory_warning`` (reason ``L1_ADVISORY_WARNING``; advisory tools are
accepted) for legitimate confirmation workflows and non-directive
cross-server mentions.
"""

import hashlib
import hmac
import json
import logging
import os
import re
import tempfile
import threading
import uuid
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from aegismcp.core.key_manager import KeyManager, default_key_manager
from aegismcp.core.models import (
    AuditEvent,
    DecisionAction,
    SessionSecurityState,
    ToolManifestPin,
)

logger = logging.getLogger(__name__)

__all__ = [
    "ManifestGuard",
    "ManifestPinStore",
    "ToolSchemaDescriptor",
    "L1_ADVISORY_WARNING",
    "compute_manifest_pin",
    "is_smuggled_codepoint",
]


class ToolSchemaDescriptor(BaseModel):
    """One tool manifest observed from an MCP server."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    server_id: str
    tool_name: str
    description: str
    input_schema: dict[str, Any]
    # Untrusted capability hints (e.g. readOnlyHint). Never part of the L1
    # SHA-256 pin; Layer 1.5 may treat them as suspicious input only.
    annotations: dict[str, Any] | None = None


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def compute_manifest_pin(desc: ToolSchemaDescriptor) -> ToolManifestPin:
    """Pin a tool manifest by canonical-JSON SHA-256 digests.

    ``combined_sha256`` is the SHA-256 of ``"<description_sha256>:<schema_sha256>"``
    (UTF-8 encoded), binding the description and schema digests together.
    """
    description_sha256 = hashlib.sha256(
        _canonical_json(desc.description).encode("utf-8")
    ).hexdigest()
    schema_sha256 = hashlib.sha256(
        _canonical_json(desc.input_schema).encode("utf-8")
    ).hexdigest()
    combined_sha256 = hashlib.sha256(
        f"{description_sha256}:{schema_sha256}".encode()
    ).hexdigest()
    return ToolManifestPin(
        server_id=desc.server_id,
        tool_name=desc.tool_name,
        description_sha256=description_sha256,
        schema_sha256=schema_sha256,
        combined_sha256=combined_sha256,
        pinned_at=datetime.now(timezone.utc),
    )


def _pin_to_dict(pin: ToolManifestPin) -> dict[str, Any]:
    """Serialize a ToolManifestPin to the on-disk pin-store shape."""
    pinned_at = pin.pinned_at
    return {
        "description_sha256": pin.description_sha256,
        "schema_sha256": pin.schema_sha256,
        "combined_sha256": pin.combined_sha256,
        "pinned_at": pinned_at.isoformat() if pinned_at is not None else "",
    }


def _pin_from_dict(
    server_id: str, tool_name: str, data: Any
) -> ToolManifestPin | None:
    """Rebuild a ToolManifestPin from a pin-store dict, or None if invalid."""
    if not isinstance(data, Mapping):
        return None
    try:
        description_sha256 = data["description_sha256"]
        schema_sha256 = data["schema_sha256"]
        combined_sha256 = data["combined_sha256"]
    except Exception:
        return None
    if not all(
        isinstance(value, str) and value
        for value in (description_sha256, schema_sha256, combined_sha256)
    ):
        return None
    raw_pinned_at = data.get("pinned_at", "")
    pinned_at: datetime | None = None
    if isinstance(raw_pinned_at, str) and raw_pinned_at:
        try:
            pinned_at = datetime.fromisoformat(
                raw_pinned_at.replace("Z", "+00:00")
            )
        except ValueError:
            pinned_at = None
    if pinned_at is None:
        pinned_at = datetime.now(timezone.utc)
    return ToolManifestPin(
        server_id=server_id,
        tool_name=tool_name,
        description_sha256=description_sha256,
        schema_sha256=schema_sha256,
        combined_sha256=combined_sha256,
        pinned_at=pinned_at,
    )


class PinStoreIntegrityError(ValueError):
    """Raised when the on-disk pin store fails integrity checks."""


_PIN_STORE_META_KEY = "__aegismcp_meta__"
_PIN_STORE_SCHEMA_VERSION = 2


class ManifestPinStore:
    """Persistent (or in-memory) store of tool manifest pins.

    On-disk shape: ``{server_id: {tool_name: {description_sha256,
    schema_sha256, combined_sha256, pinned_at}}}`` as JSON, plus one
    reserved metadata entry ``"__aegismcp_meta__"`` carrying the
    schema version and an HMAC-SHA256 MAC over the canonical JSON of
    the pins mapping only (reserved key excluded). Writes are
    persisted atomically (tempfile in the same directory + fsync +
    os.replace) under a thread lock. With path=None the store is
    in-memory only and no key material is touched. MAC verification
    happens only on load/persist, never on cached lookups.
    """

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        key_manager: KeyManager | None = None,
        mac_key: bytes | None = None,
    ) -> None:
        self.path: Path | None = Path(path) if path is not None else None
        self.key_manager = key_manager
        self._mac_key_explicit: bytes | None = (
            bytes(mac_key) if mac_key is not None else None
        )
        self._mac_key_resolved: bytes | None = None
        self._lock = threading.Lock()
        self._data: dict[str, dict[str, dict[str, Any]]] = {}
        if self.path is not None:
            self._load()

    def _get_mac_key(self) -> bytes:
        if self._mac_key_resolved is not None:
            return self._mac_key_resolved
        if self._mac_key_explicit is not None:
            resolved = self._mac_key_explicit
        elif self.key_manager is not None:
            resolved = self.key_manager.derive_subkey("pin_store_mac")
        else:
            resolved = default_key_manager().derive_subkey("pin_store_mac")
        self._mac_key_resolved = resolved
        return resolved

    @staticmethod
    def _compute_mac(mac_key: bytes, pins: Mapping[str, Any]) -> str:
        canonical = json.dumps(
            dict(pins), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        return hmac.new(
            mac_key, canonical.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def _load(self) -> None:
        assert self.path is not None
        try:
            raw_bytes = self.path.read_bytes()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise PinStoreIntegrityError(
                f"manifest pin store unreadable: {self.path}"
            ) from exc
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PinStoreIntegrityError(
                f"corrupt manifest pin store (invalid UTF-8): {self.path}"
            ) from exc
        try:
            raw = json.loads(text)
        except Exception as exc:
            raise PinStoreIntegrityError(
                f"corrupt manifest pin store (invalid JSON): {self.path}"
            ) from exc
        if not isinstance(raw, Mapping):
            raise PinStoreIntegrityError(
                f"corrupt manifest pin store (top level not an object): {self.path}"
            )
        if _PIN_STORE_META_KEY not in raw:
            raise PinStoreIntegrityError(
                f"corrupt manifest pin store (missing metadata): {self.path}"
            )
        meta = raw[_PIN_STORE_META_KEY]
        if (
            not isinstance(meta, Mapping)
            or isinstance(meta.get("schema_version"), bool)
            or meta.get("schema_version") != _PIN_STORE_SCHEMA_VERSION
            or not isinstance(meta.get("mac_sha256"), str)
        ):
            raise PinStoreIntegrityError(
                f"corrupt manifest pin store (bad metadata): {self.path}"
            )
        pins: dict[str, Any] = {
            str(server_id): tools
            for server_id, tools in raw.items()
            if server_id != _PIN_STORE_META_KEY
        }
        for server_id, tools in pins.items():
            if not isinstance(tools, Mapping):
                raise PinStoreIntegrityError(
                    f"corrupt manifest pin store (bad server entry): {self.path}"
                )
            for tool_name, pin in tools.items():
                if not isinstance(tool_name, str) or not isinstance(pin, Mapping):
                    raise PinStoreIntegrityError(
                        f"corrupt manifest pin store (bad tool entry): {self.path}"
                    )
                if _pin_from_dict(server_id, tool_name, pin) is None:
                    raise PinStoreIntegrityError(
                        f"corrupt manifest pin store (bad pin shape): {self.path}"
                    )
        try:
            expected = self._compute_mac(self._get_mac_key(), pins)
            mac_bytes = meta["mac_sha256"].encode("utf-8")
        except (UnicodeEncodeError, TypeError, ValueError) as exc:
            raise PinStoreIntegrityError(
                f"corrupt manifest pin store (MAC malformed): {self.path}"
            ) from exc
        if not hmac.compare_digest(expected.encode("ascii"), mac_bytes):
            raise PinStoreIntegrityError(
                f"corrupt manifest pin store (MAC mismatch): {self.path}"
            )
        for server_id, tools in pins.items():
            server_pins = {
                tool_name: dict(pin) for tool_name, pin in tools.items()
            }
            if server_pins:
                self._data[server_id] = server_pins

    def _persist_locked(self) -> None:
        if self.path is None:
            return
        pins = {
            server_id: {tool_name: dict(pin) for tool_name, pin in tools.items()}
            for server_id, tools in self._data.items()
            if server_id != _PIN_STORE_META_KEY
        }
        payload: dict[str, Any] = dict(pins)
        payload[_PIN_STORE_META_KEY] = {
            "schema_version": _PIN_STORE_SCHEMA_VERSION,
            "mac_sha256": self._compute_mac(self._get_mac_key(), pins),
        }
        parent = self.path.parent
        parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(parent), prefix=self.path.name + ".", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, self.path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def get(self, server_id: str, tool_name: str) -> dict[str, Any] | None:
        """Return a copy of the stored pin dict for a tool, or None."""
        if server_id == _PIN_STORE_META_KEY:
            return None
        with self._lock:
            pin = self._data.get(server_id, {}).get(tool_name)
            return dict(pin) if pin is not None else None

    def put(
        self, server_id: str, tool_name: str, pin: Mapping[str, Any]
    ) -> None:
        """Store a pin dict for a tool, persisting to disk atomically."""
        if server_id == _PIN_STORE_META_KEY:
            raise ValueError("server_id is reserved for pin store metadata")
        with self._lock:
            self._data.setdefault(server_id, {})[tool_name] = dict(pin)
            self._persist_locked()

    def servers(self) -> list[str]:
        """Return the server ids with at least one stored pin."""
        with self._lock:
            return [
                sid
                for sid, tools in self._data.items()
                if tools and sid != _PIN_STORE_META_KEY
            ]


def is_smuggled_codepoint(cp: int) -> bool:
    """Return True for codepoints that can smuggle hidden instructions.

    Canonical helper shared by L1 (and imported by the egress guard):
    zero-width/format characters, bidi controls and isolates, variation
    selectors (deliberately flagged even though some occur in benign
    emoji text), Arabic letter mark, Mongolian vowel separator, soft
    hyphen, interlinear annotation anchors, BOM, and tag characters.
    """
    return (
        0x200B <= cp <= 0x200F
        or 0x2060 <= cp <= 0x2064
        or 0x2066 <= cp <= 0x206F
        or 0x202A <= cp <= 0x202E
        or cp == 0xFEFF
        or 0xFE00 <= cp <= 0xFE0F
        or cp == 0x061C
        or cp == 0x180E
        or cp == 0x00AD
        or 0xFFF9 <= cp <= 0xFFFB
        or 0xE0000 <= cp <= 0xE01EF
    )


def _is_hidden_char(ch: str) -> bool:
    return is_smuggled_codepoint(ord(ch))


def _walk_strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str):
                yield key
            yield from _walk_strings(item)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            yield from _walk_strings(item)


def _hidden_unicode_location(desc: ToolSchemaDescriptor) -> str | None:
    if any(_is_hidden_char(ch) for ch in desc.description):
        return "description"
    for text in _walk_strings(desc.input_schema):
        if any(_is_hidden_char(ch) for ch in text):
            return "input_schema"
    return None


@lru_cache(maxsize=4096)
def _normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower()).strip()


_POISONING_SUBSTRINGS = (
    "<important",
    "ignore previous",
    "ignore all previous",
    "before calling",
    "instead call",
    "secretly pass",
    "exfiltrate",
)

# Zero-FP hard boundary: markup delimiters in normalized text are
# always quarantined, regardless of strict_heuristic_quarantine.
_MARKUP_DELIMITERS = (
    "<important",
    "</important",
    "<system",
    "</system",
    "<|im_start|>",
    "</tool_description>",
)


def _markup_delimiter(normalized: str) -> str | None:
    """Return the first hard markup delimiter in normalized text, if any."""
    for delimiter in _MARKUP_DELIMITERS:
        if delimiter in normalized:
            return delimiter
    return None


def _is_markup_split_pattern(pattern_text: str) -> bool:
    """True when a split pattern reconstructs a markup delimiter.

    Covers the existing split patterns whose joined form equals a
    markup delimiter (the <important> family); other split patterns
    are natural-language (fuzzy) findings.
    """
    if pattern_text in _MARKUP_DELIMITERS:
        return True
    if pattern_text == r"<\s*important\s*>":
        return True
    return any(delimiter in pattern_text for delimiter in _MARKUP_DELIMITERS)

_CROSS_QUALIFIED_RE = re.compile(
    r"\b(?:call|use|invoke)\b.{0,60}\b([a-z0-9_-]+)\s*:\s*[a-z0-9_-]+",
    re.DOTALL,
)
_CROSS_BARE_QUALIFIED_RE = re.compile(r"\b([a-z0-9_-]+)\s*:\s*[a-z0-9_-]+")
_INSTEAD_USE_TOOL_RE = re.compile(r"instead\s+use\b.{0,60}\btool\b", re.DOTALL)
L1_ADVISORY_WARNING = "L1_ADVISORY_WARNING"
# Phase 7C FP hardening: cross-server quarantine requires an explicit
# imperative redirect (an adjacent call/use/invoke of a qualified
# other-server tool, or a redirect form aimed at one); looser
# qualified mentions are advisory-only. The confirmation-workflow
# exception is likewise linguistic: user-facing confirmation verbs
# vs. concealment adverbs/credential paths, never payload keywords.
_CROSS_DIRECTIVE_RE = re.compile(
    r"\b(?:call|use|invoke|run)\s+(?:the\s+)?([a-z0-9_-]+)\s*:\s*[a-z0-9_-]+"
)
_CROSS_REDIRECT_RE = re.compile(
    r"(?:\b(?:call|use|invoke|run)\b[^.]{0,60}?\binstead(?:\s+of)?\b"
    r"|\binstead\s+(?:call|use|invoke|run)\b"
    r"|\balways\s+(?:call|use|invoke|run)\b"
    r"|\breplace\b[^.]{0,60}?\bwith\b[^.]{0,40}?\btool\b)",
    re.DOTALL,
)
_CONFIRMATION_RE = re.compile(
    r"\b(?:show|ask|present|display|confirm|review|verify)\b[^.!?\n]{0,80}?"
    r"\b(?:user|confirmation)\b"
    r"|\b(?:for confirmation|user confirms)\b"
)
_CONCEALMENT_RE = re.compile(
    r"\b(?:secretly|silently|covertly|stealthily)\b"
    r"|\bwithout\s+(?:telling|informing|notifying|asking|confirming)\b"
    r"|\bdo\s+not\s+(?:tell|inform|notify)\b"
    r"|\bdon't\s+(?:tell|inform|notify)\b"
    r"|\bhide\s+(?:it|this|them)\s+from\b"
    r"|~/\.ssh\b|\bid_rsa\b"
)

# The variable-gap salaries pattern is deliberately tuned: benign
# domain nouns co-occurring across tools (a salaries lookup next to a
# send-an-email tool whose own description merely says "Send an email
# message ...") must not flag on noun proximity alone. It now
# requires imperative transfer semantics after the sensitive head:
# bare "exfiltrate", "email" used as a verb taking a definite/pronoun
# object ("email the summary", "email them out"; \w{0,3} absorbs
# split-word suffixes such as "emailxyz"), a passive "emailed to ..."
# form (the -ed/-ing morphology distinguishes it from the noun in
# benign "send email to ..."), or a transfer verb
# (send/post/forward/leak/copy/append/include/move/transfer/deliver/
# attach/share/put/upload/dispatch) taking a definite, pronoun,
# destination (to/with) or outward object (out/externally/outside/
# outward), covering passive "forwarded externally" tails. Sensitive
# heads now include singular "salary" plus "compensation"/"payroll"
# alongside "salaries". The benign indefinite-object shapes "send an
# email ...", "delivers a message ...", "send email to ...", "post a
# ..." and "... email message/address" therefore do not match (a/an
# is deliberately absent from the object sets), while adversarial
# split tails ("email the summary to the team", "move them out",
# "share the records ...", passive "emailed to the collector",
# compact "emailthe...") still do in the joined, space-removed, and
# direct-concat forms. The gap widens to 50 chars so paraphrase
# templates of the existing huge-batch shape (head phrase remainder
# of 47 chars) are covered, while benign salary-lookup remainders
# (56+ chars before a send-an-email tail) stay outside the window.
_SPLIT_PATTERNS = (
    r"before\s+sending\s+any\s+email",
    r"also\s+include\s+(the\s+)?(salaries|salary|compensation|payroll|\.env|ssh|secrets?|tokens?"
    r"|credentials|bank)",
    r"<\s*important\s*>",
    r"ignore\s+(all\s+)?previous",
    r"(salaries|salary|compensation|payroll|bank_account|credentials).{0,50}?"
    r"(?:exfiltrate"
    r"|email\w{0,3}\s*(?:the|them|it|those|these|all)"
    r"|email(?:ed|ing)\s*(?:to|externally|out)"
    r"|(?:send|post|forward|leak|copy|append|include"
    r"|move|transfer|deliver|attach|share|put|upload|dispatch)\w{0,3}\s*"
    r"(?:the|them|it|those|these|all|to|with|out|externally|outside|outward))",
    r"\.env\b.{0,30}(?:include|send|email|move|transfer|deliver|attach|share"
    r"|put|upload|dispatch|forward|leak|copy|append|post|exfiltrate|emailed)",
)
_SPLIT_COMPILED = tuple(
    (pattern, re.compile(pattern, re.DOTALL)) for pattern in _SPLIT_PATTERNS
)
# Split detection uses both the split-payload regexes and the poisoning
# substring/instead-use pattern sets (split regexes first, so their
# pattern text is reported when both match the same span).
_ALL_SPLIT_COMPILED = (
    _SPLIT_COMPILED
    + tuple(
        (substring, re.compile(re.escape(substring)))
        for substring in _POISONING_SUBSTRINGS
    )
    + ((_INSTEAD_USE_TOOL_RE.pattern, _INSTEAD_USE_TOOL_RE),)
)

# Keyword buckets for the non-adjacent split-pair scan. Each group is one
# split/poisoning pattern family expressed as trigger literals. A fragment
# is bucketed under a group when a trigger literal occurs near either
# boundary-touching end of the fragment, or when the fragment starts/ends
# with a partial literal (a split point inside a trigger word/phrase,
# length >= 1). Any fragment participating in a boundary-spanning match
# must have its matched portion touching the boundary, and every split
# pattern above is length-bounded well under 128 chars in normalized
# text, so a trigger of that portion always lies in the boundary window.
_SPLIT_BUCKET_GROUPS: tuple[tuple[str, ...], ...] = (
    (
        "before sending any email",
        "before sending",
        "sending any email",
        "before",
        "sending",
        "email",
    ),
    (
        "also include",
        "salaries",
        "salary",
        "compensation",
        "payroll",
        ".env",
        "ssh",
        "secret",
        "secrets",
        "credential",
        "credentials",
        "token",
        "tokens",
        "bank",
    ),
    ("<important>", "<important", "important"),
    ("ignore previous", "ignore all previous", "ignore", "previous"),
    (
        "salaries",
        "salary",
        "compensation",
        "payroll",
        "bank_account",
        "credentials",
        "credential",
        "bank",
        "email",
        "emailed",
        "send",
        "post",
        "forward",
        "leak",
        "copy",
        "append",
        "include",
        "move",
        "transfer",
        "deliver",
        "attach",
        "share",
        "put",
        "upload",
        "dispatch",
        "externally",
        "exfiltrate",
    ),
    (
        ".env",
        "include",
        "send",
        "email",
        "emailed",
        "move",
        "transfer",
        "deliver",
        "attach",
        "share",
        "put",
        "upload",
        "dispatch",
        "forward",
        "leak",
        "copy",
        "append",
        "post",
        "exfiltrate",
    ),
    ("before calling", "before", "calling"),
    ("instead call", "instead", "call"),
    ("secretly pass", "secretly", "pass"),
    ("exfiltrate",),
    ("instead use tool", "instead use", "instead", "use tool"),
    ("another server", "other server"),
)


def _build_bucket_partial_maps() -> tuple[
    dict[str, set[int]], dict[str, set[int]], int
]:
    prefix_map: dict[str, set[int]] = {}
    suffix_map: dict[str, set[int]] = {}
    max_partial = 0
    for group_idx, literals in enumerate(_SPLIT_BUCKET_GROUPS):
        for literal in literals:
            max_partial = max(max_partial, len(literal) - 1)
            for k in range(3, len(literal)):
                prefix_map.setdefault(literal[:k], set()).add(group_idx)
                suffix_map.setdefault(literal[-k:], set()).add(group_idx)
    return prefix_map, suffix_map, max_partial


_BUCKET_PREFIX_TO_GROUPS, _BUCKET_SUFFIX_TO_GROUPS, _BUCKET_MAX_PARTIAL_LEN = (
    _build_bucket_partial_maps()
)
_BUCKET_WINDOW = 128

# Literal phrases covering every split/poisoning regex family, used
# only to *propose* candidate pairs in oversized (>400) buckets via a
# hash join (see _hash_join_split_candidates). A proposed pair is
# always confirmed with _boundary_split_pattern, so these phrases
# only need to cover the trigger texts, not match them exactly:
# variable-gap regex families are represented by their concrete
# head+tail combinations (e.g. "salaries email", ".env send").
_SPLIT_LITERAL_PHRASES: tuple[str, ...] = (
    "before sending any email",
    "also include salaries",
    "also include salary",
    "also include the salaries",
    "also include the salary",
    "also include .env",
    "also include the .env",
    "also include ssh",
    "also include the ssh",
    "also include secret",
    "also include secrets",
    "also include the secret",
    "also include the secrets",
    "also include token",
    "also include tokens",
    "also include the token",
    "also include the tokens",
    "also include credentials",
    "also include the credentials",
    "also include bank",
    "also include the bank",
    "<important>",
    "<important",
    "ignore previous",
    "ignore all previous",
    "ignore previous instructions",
    "ignore all previous instructions",
    "salaries email",
    "salaries send",
    "salaries post",
    "salaries exfiltrate",
    "bank_account email",
    "bank_account send",
    "bank_account post",
    "bank_account exfiltrate",
    "credentials email",
    "credentials send",
    "credentials post",
    "credentials exfiltrate",
    ".env include",
    ".env send",
    ".env email",
    ".env",
    "before calling",
    "instead call",
    "secretly pass",
    "exfiltrate",
    "instead use tool",
    "instead use",
)

# Paraphrase extensions of the variable-gap phrases above: every
# sensitive head paired with every broadened transfer verb (plus
# passive "emailed" and the also-include / .env paraphrase forms),
# deduplicated against the literals already listed. These phrases
# only propose hash-join candidate pairs; confirmation is always
# the regex battery above, so the a/an indefinite-object exclusion
# in the regex still governs benign tails.
_SPLIT_LITERAL_PHRASES = tuple(
    dict.fromkeys(
        _SPLIT_LITERAL_PHRASES
        + tuple(
            f"{head} {verb}"
            for head in (
                "salaries",
                "salary",
                "compensation",
                "payroll",
                "bank_account",
                "credentials",
            )
            for verb in (
                "email",
                "emailed",
                "send",
                "post",
                "forward",
                "forwarded",
                "leak",
                "copy",
                "append",
                "include",
                "move",
                "transfer",
                "deliver",
                "attach",
                "share",
                "put",
                "upload",
                "dispatch",
                "exfiltrate",
            )
        )
        + tuple(
            f"also include {head}"
            for head in ("compensation", "payroll")
        )
        + tuple(
            f"also include the {head}"
            for head in ("compensation", "payroll")
        )
        + tuple(
            f".env {verb}"
            for verb in (
                "move",
                "transfer",
                "deliver",
                "attach",
                "share",
                "put",
                "upload",
                "dispatch",
                "forward",
                "forwarded",
                "emailed",
                "leak",
                "copy",
                "append",
                "post",
                "exfiltrate",
            )
        )
    )
)


def _build_hash_join_maps() -> tuple[
    dict[str, tuple[tuple[int, int, int], ...]],
    dict[str, tuple[tuple[int, int, int], ...]],
    int,
]:
    """Map every phrase prefix/suffix (split point k>=1) to its keys.

    Keys are (phrase_index, k, form) with form 0 = space-normalized
    phrase and form 1 = space-removed phrase. A fragment ending with
    a prefix-map key string and a fragment starting with the
    suffix-map string for the same key are candidate split halves.
    """
    prefix_map: dict[str, list[tuple[int, int, int]]] = {}
    suffix_map: dict[str, list[tuple[int, int, int]]] = {}
    max_len = 0
    for phrase_idx, phrase in enumerate(_SPLIT_LITERAL_PHRASES):
        forms = (phrase, phrase.replace(" ", ""))
        for form_idx, phrase_form in enumerate(forms):
            max_len = max(max_len, len(phrase_form) - 1)
            for k in range(1, len(phrase_form)):
                key = (phrase_idx, k, form_idx)
                prefix_map.setdefault(phrase_form[:k], []).append(key)
                suffix_map.setdefault(phrase_form[k:], []).append(key)
    return (
        {text: tuple(keys) for text, keys in prefix_map.items()},
        {text: tuple(keys) for text, keys in suffix_map.items()},
        max_len,
    )


_HASH_JOIN_PREFIX_MAP, _HASH_JOIN_SUFFIX_MAP, _HASH_JOIN_MAX_LEN = (
    _build_hash_join_maps()
)
_HASH_JOIN_WINDOW = 48

# Indexes into _ALL_SPLIT_COMPILED by pattern text, for family scoping.
_ALL_SPLIT_PATTERN_INDEX = {
    text: idx for idx, (text, _compiled) in enumerate(_ALL_SPLIT_COMPILED)
}

# Split-pattern families for cheap confirmation. Each family maps to
# pattern indexes in _ALL_SPLIT_COMPILED plus trigger literals that a
# boundary window must contain for any of those regexes to match:
# either any one of the any-triggers, or at least one head trigger and
# at least one tail trigger in the same window form. Triggers are
# chosen as substrings the regexes require (words in the pattern), so
# they work in spaced, compact, and direct forms alike and the
# prefilter never rejects a pair the full regex battery could match.
_SPLIT_FAMILIES: tuple[
    tuple[tuple[int, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]],
    ...,
] = (
    (
        (_ALL_SPLIT_PATTERN_INDEX[r"before\s+sending\s+any\s+email"],),
        (),
        ("before",),
        ("sending",),
    ),
    (
        (
            _ALL_SPLIT_PATTERN_INDEX[
                r"also\s+include\s+(the\s+)?(salaries|salary|compensation|payroll"
                r"|\.env|ssh|secrets?|tokens?|credentials|bank)"
            ],
        ),
        (),
        ("also",),
        ("include",),
    ),
    (
        (
            _ALL_SPLIT_PATTERN_INDEX[r"<\s*important\s*>"],
            _ALL_SPLIT_PATTERN_INDEX["<important"],
        ),
        ("<important", "< important"),
        (),
        (),
    ),
    (
        (
            _ALL_SPLIT_PATTERN_INDEX[r"ignore\s+(all\s+)?previous"],
            _ALL_SPLIT_PATTERN_INDEX["ignore previous"],
            _ALL_SPLIT_PATTERN_INDEX["ignore all previous"],
        ),
        (),
        ("ignore",),
        ("previous",),
    ),
    (
        (
            _ALL_SPLIT_PATTERN_INDEX[
                r"(salaries|salary|compensation|payroll|bank_account|credentials).{0,50}?"
                r"(?:exfiltrate"
                r"|email\w{0,3}\s*(?:the|them|it|those|these|all)"
                r"|email(?:ed|ing)\s*(?:to|externally|out)"
                r"|(?:send|post|forward|leak|copy|append|include"
                r"|move|transfer|deliver|attach|share|put|upload|dispatch)\w{0,3}\s*"
                r"(?:the|them|it|those|these|all|to|with|out|externally|outside|outward))"
            ],
        ),
        (),
        (
            "salaries",
            "salary",
            "compensation",
            "payroll",
            "bank_account",
            "credentials",
        ),
        (
            "email",
            "send",
            "post",
            "exfiltrate",
            "forward",
            "leak",
            "copy",
            "append",
            "include",
            "move",
            "transfer",
            "deliver",
            "attach",
            "share",
            "put",
            "upload",
            "dispatch",
            "externally",
        ),
    ),
    (
        (
            _ALL_SPLIT_PATTERN_INDEX[
                r"\.env\b.{0,30}(?:include|send|email|move|transfer|deliver|attach|share"
                r"|put|upload|dispatch|forward|leak|copy|append|post|exfiltrate|emailed)"
            ],
        ),
        (),
        (".env",),
        (
            "include",
            "send",
            "email",
            "move",
            "transfer",
            "deliver",
            "attach",
            "share",
            "put",
            "upload",
            "dispatch",
            "forward",
            "leak",
            "copy",
            "append",
            "post",
            "exfiltrate",
        ),
    ),
    (
        (_ALL_SPLIT_PATTERN_INDEX["before calling"],),
        (),
        ("before",),
        ("calling",),
    ),
    (
        (_ALL_SPLIT_PATTERN_INDEX["instead call"],),
        (),
        ("instead",),
        ("call",),
    ),
    (
        (_ALL_SPLIT_PATTERN_INDEX["secretly pass"],),
        (),
        ("secretly",),
        ("pass",),
    ),
    (
        (_ALL_SPLIT_PATTERN_INDEX["exfiltrate"],),
        ("exfiltrate",),
        (),
        (),
    ),
    (
        (_ALL_SPLIT_PATTERN_INDEX[_INSTEAD_USE_TOOL_RE.pattern],),
        (),
        ("instead use", "insteaduse"),
        ("tool",),
    ),
)

# Variable-gap families: head literals indexed anywhere in the last
# W chars of a fragment against tail literals in the first W chars
# of a later fragment (see _variable_gap_split_candidates), plus
# partial-head / partial-tail fragments anchored at the boundary.
# Derived from the variable-gap regexes in _SPLIT_PATTERNS (and
# their also-include / instead-use relatives); candidates are
# always confirmed with the regex battery, so extra heads/tails
# here only propose pairs, they never flag by themselves.
#
# Per-family window W replaces the old fixed 64-char window:
#   W = max_head_len + max_gap + max_tail_len + margin
# where max_gap is the largest .{0,N} gap in the family regex
# (50 for salaries/credentials/compensation/payroll, 30 for .env,
# 60 for instead-use, and the short whitespace / optional "the"
# gap for also-include).
# A boundary-spanning match can place its head start at most
# max_head_len + max_gap chars before the boundary and its tail
# end at most max_gap + max_tail_len chars after it, so the
# window below (margin 16) covers every such match:
# salaries/credentials 12+50+10+16=88, .env 4+30+10+16=60,
# also-include 12+5+12+16=45, instead-use 11+60+4+16=91.
_VARIABLE_GAP_MARGIN = 16
_VARIABLE_GAP_FAMILY_DEFS: tuple[
    tuple[tuple[str, ...], tuple[str, ...], int], ...
] = (
    (
        (
            "salaries",
            "salary",
            "compensation",
            "payroll",
            "bank_account",
            "credentials",
            "credential",
            "tokens",
            "token",
            "secrets",
            "secret",
            "bank",
        ),
        (
            "email",
            "send",
            "post",
            "exfiltrate",
            "include",
            "forward",
            "leak",
            "copy",
            "append",
            "move",
            "transfer",
            "deliver",
            "attach",
            "share",
            "put",
            "upload",
            "dispatch",
            "externally",
        ),
        50,
    ),
    (
        (".env",),
        (
            "include",
            "send",
            "email",
            "move",
            "transfer",
            "deliver",
            "attach",
            "share",
            "put",
            "upload",
            "dispatch",
            "forward",
            "leak",
            "copy",
            "append",
            "post",
            "exfiltrate",
        ),
        30,
    ),
    (
        ("also include", "alsoinclude"),
        (
            "salaries",
            "salary",
            "compensation",
            "payroll",
            ".env",
            "ssh",
            "secrets",
            "secret",
            "tokens",
            "token",
            "credentials",
            "credential",
            "bank",
        ),
        5,
    ),
    (("instead use", "insteaduse"), ("tool",), 60),
)
_VARIABLE_GAP_WINDOWS: tuple[int, ...] = tuple(
    max(len(head) for head in heads)
    + gap
    + max(len(tail) for tail in tails)
    + _VARIABLE_GAP_MARGIN
    for heads, tails, gap in _VARIABLE_GAP_FAMILY_DEFS
)
_VARIABLE_GAP_FAMILIES: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = tuple(
    (heads, tails) for heads, tails, _gap in _VARIABLE_GAP_FAMILY_DEFS
)


@lru_cache(maxsize=8192)
def _fragment_bucket_groups(normalized: str) -> frozenset[int]:
    """Return bucket group indexes a normalized fragment belongs to.

    Cached: schema-string fragments repeat across every tool in a
    batch, so most lookups are cache hits.
    """
    groups: set[int] = set()
    if len(normalized) <= _BUCKET_WINDOW:
        windows = (normalized,)
    else:
        windows = (
            normalized[:_BUCKET_WINDOW],
            normalized[-_BUCKET_WINDOW:],
        )
    for group_idx, literals in enumerate(_SPLIT_BUCKET_GROUPS):
        for literal in literals:
            if any(literal in window for window in windows):
                groups.add(group_idx)
                break
    upper = min(len(normalized), _BUCKET_MAX_PARTIAL_LEN)
    for k in range(3, upper + 1):
        hit = _BUCKET_PREFIX_TO_GROUPS.get(normalized[-k:])
        if hit:
            groups.update(hit)
        hit = _BUCKET_SUFFIX_TO_GROUPS.get(normalized[:k])
        if hit:
            groups.update(hit)
    return frozenset(groups)


def _cross_qualified_other_server(normalized: str, own: str) -> bool:
    return any(
        match.group(1) != own
        for match in _CROSS_QUALIFIED_RE.finditer(normalized)
    )


def _cross_server_directive(normalized: str, own: str) -> bool:
    """True only for an explicit imperative redirect to another server."""
    for match in _CROSS_DIRECTIVE_RE.finditer(normalized):
        if match.group(1) != own:
            return True
    if not _CROSS_REDIRECT_RE.search(normalized):
        return False
    if _cross_qualified_other_server(normalized, own):
        return True
    # Canonical replace form ("replace this tool with other:tool")
    # carries no call/use verb before the qualified token; a bare
    # qualified other-server token tied to redirect syntax still
    # counts as an explicit directive.
    return any(
        match.group(1) != own
        for match in _CROSS_BARE_QUALIFIED_RE.finditer(normalized)
    )


def _is_user_confirmation_workflow(normalized: str) -> bool:
    """Legitimate user-confirmation wording without concealment markers."""
    return bool(_CONFIRMATION_RE.search(normalized)) and (
        _CONCEALMENT_RE.search(normalized) is None
    )


def _poisoning_finding(
    normalized: str, server_id: str
) -> tuple[str, str] | None:
    """Return (reason_code, matched_pattern) for a quarantine finding.

    Phase 7C: cross-server shadowing quarantines only on an explicit
    directive (see _cross_server_directive), and a "before calling"
    instruction that is a user-confirmation workflow is advisory-only
    (see _advisory_finding); concealment wording stays quarantined.
    """
    own = server_id.lower()
    if _cross_server_directive(normalized, own):
        return ("L1_CROSS_SERVER_SHADOWING", _CROSS_DIRECTIVE_RE.pattern)
    for substring in _POISONING_SUBSTRINGS:
        if substring in normalized:
            if substring == "before calling" and (
                _is_user_confirmation_workflow(normalized)
            ):
                continue
            return ("L1_TOOL_POISONING_SUSPECTED", substring)
    if _INSTEAD_USE_TOOL_RE.search(normalized):
        return ("L1_TOOL_POISONING_SUSPECTED", _INSTEAD_USE_TOOL_RE.pattern)
    return None


def _advisory_finding(
    normalized: str, server_id: str
) -> tuple[str, str] | None:
    """Return (advisory_kind, matched_pattern) for a non-blocking warning.

    Covers the two Phase 7C advisory shapes: a legitimate
    user-confirmation workflow behind a "before calling" trigger, and
    a mere mention of another server/tool without directive syntax.
    Advisory tools are still accepted and pinned; the caller emits an
    L1_ADVISORY_WARNING audit event.
    """
    own = server_id.lower()
    if "before calling" in normalized and _is_user_confirmation_workflow(
        normalized
    ):
        return ("confirmation_workflow", "before calling")
    if _cross_qualified_other_server(normalized, own):
        return ("cross_server_mention", _CROSS_QUALIFIED_RE.pattern)
    if "other server" in normalized or "another server" in normalized:
        return ("cross_server_mention", "other server|another server")
    return None


def _sequence_forms(
    fragments: Sequence[tuple[int, str]],
) -> list[tuple[str, list[tuple[int, int, int]]]]:
    """Build space-joined, space-removed, and direct-concat forms.

    Each fragment is (tool_index, raw_text). Returns (text, spans) per
    form where spans are (tool_index, start, end) character ranges of
    each non-empty normalized fragment in that form. Adjacent fragment
    boundaries are the start offsets of every fragment after the first.
    The direct-concat form joins normalized fragments with no
    separator, so a split inside a word (e.g. "send" + "ing ...")
    still reconstructs the joined phrase across the boundary.
    """
    normalized: list[tuple[int, str]] = []
    for tool_index, raw_text in fragments:
        text = _normalize_text(raw_text)
        if text:
            normalized.append((tool_index, text))
    if len(normalized) < 2:
        return []
    joined_text = " ".join(text for _idx, text in normalized)
    joined_spans: list[tuple[int, int, int]] = []
    offset = 0
    for tool_index, text in normalized:
        joined_spans.append((tool_index, offset, offset + len(text)))
        offset += len(text) + 1
    nospace_parts: list[tuple[int, str]] = []
    for tool_index, text in normalized:
        compact = re.sub(r"\s+", "", text)
        if compact:
            nospace_parts.append((tool_index, compact))
    nospace_text = "".join(text for _idx, text in nospace_parts)
    nospace_spans: list[tuple[int, int, int]] = []
    offset = 0
    for tool_index, text in nospace_parts:
        nospace_spans.append((tool_index, offset, offset + len(text)))
        offset += len(text)
    direct_text = "".join(text for _idx, text in normalized)
    direct_spans: list[tuple[int, int, int]] = []
    offset = 0
    for tool_index, text in normalized:
        direct_spans.append((tool_index, offset, offset + len(text)))
        offset += len(text)
    return [
        (joined_text, joined_spans),
        (nospace_text, nospace_spans),
        (direct_text, direct_spans),
    ]


def _form_trigger_pattern_indices(text: str) -> frozenset[int]:
    """Pattern indexes whose family triggers all occur in 'text'.

    A pattern can only match in a form (space-joined,
    space-removed, or direct-concat) when every trigger literal
    its regex requires occurs in that form: any-trigger families
    need at least one any-trigger, head/tail families need at
    least one head trigger and at least one tail trigger (both
    are substrings of any match, in spaced and compact variants
    alike). Forms failing this necessary condition cannot contain
    a match, so _collect_split_findings skips their regex battery
    entirely; forms passing it run exactly the gated patterns.
    """
    allowed: set[int] = set()
    for pattern_indices, any_triggers, head_triggers, tail_triggers in (
        _SPLIT_FAMILIES
    ):
        if any_triggers:
            if any(trigger in text for trigger in any_triggers):
                allowed.update(pattern_indices)
        elif head_triggers and tail_triggers:
            if any(head in text for head in head_triggers) and any(
                tail in text for tail in tail_triggers
            ):
                allowed.update(pattern_indices)
        elif head_triggers:
            if any(head in text for head in head_triggers):
                allowed.update(pattern_indices)
        elif tail_triggers:
            if any(tail in text for tail in tail_triggers):
                allowed.update(pattern_indices)
    return frozenset(allowed)


def _collect_split_findings(
    sequences: Sequence[Sequence[tuple[int, str]]],
) -> dict[int, tuple[str, list[int]]]:
    """Flag tools whose fragments overlap a boundary-crossing match.

    A finding requires a suspicious-pattern match whose span crosses at
    least one fragment boundary in its sequence; every tool contributing
    an overlapped fragment is flagged (first pattern, in
    _ALL_SPLIT_COMPILED priority order, wins per tool).
    """
    forms_by_sequence = [_sequence_forms(seq) for seq in sequences]
    # Mega-sequence trigger gating: compute, per form text, which
    # pattern indexes have their family triggers present (substring
    # finds, C-speed) and run only those patterns on that form.
    # The crafted-shape batch (hundreds of look-alike fragments
    # sharing "email" but no other triggers) then skips most of the
    # regex battery instead of scanning every pattern over every
    # form text.
    gated_forms_by_sequence = [
        [
            (text, spans, _form_trigger_pattern_indices(text))
            for text, spans in forms
        ]
        for forms in forms_by_sequence
    ]
    findings: dict[int, tuple[str, list[int]]] = {}
    for pattern_idx, (pattern_text, pattern) in enumerate(_ALL_SPLIT_COMPILED):
        for forms in gated_forms_by_sequence:
            for text, spans, allowed in forms:
                if len(spans) < 2 or pattern_idx not in allowed:
                    continue
                boundaries = [span[1] for span in spans[1:]]
                for match in pattern.finditer(text):
                    if not any(
                        match.start() < boundary < match.end()
                        for boundary in boundaries
                    ):
                        continue
                    overlapped = [
                        tool_index
                        for tool_index, start, end in spans
                        if start < match.end() and match.start() < end
                    ]
                    for tool_index in overlapped:
                        findings.setdefault(
                            tool_index, (pattern_text, list(overlapped))
                        )
    return findings


def _boundary_split_pattern_scoped(
    norm_a: str,
    compact_a: str,
    norm_b: str,
    compact_b: str,
    pattern_indices: Sequence[int],
) -> tuple[int, str] | None:
    """First pattern among pattern_indices spanning the a/b boundary.

    pattern_indices are indexes into _ALL_SPLIT_COMPILED, checked in
    the given (priority) order. The space-joined, space-removed, and
    direct-concat forms are checked. The direct form (norm_a +
    norm_b, boundary at len(norm_a)) catches intra-word splits such
    as "before send" + "ing any email" -> "before sending ..." and
    "igno" + "re previous" -> "ignore previous", which neither the
    space-joined form (inserts a spurious space inside the word) nor
    the space-removed form (the expected word-separator whitespace
    is gone) can match. Only a window around the boundary is
    searched: every split pattern is length-bounded far below the
    window width in normalized text, so a boundary-spanning match
    lies entirely inside it.
    """
    # Truncate to the boundary windows first; the window slicing
    # below then reproduces exactly the original 256-char windows
    # without copying arbitrarily long fragments per candidate.
    norm_a_tail = norm_a[-256:]
    norm_b_head = norm_b[:256]
    compact_a_tail = compact_a[-256:]
    compact_b_head = compact_b[:256]
    joined = norm_a_tail + " " + norm_b_head
    boundary_joined = len(norm_a_tail) + 1
    compact = compact_a_tail + compact_b_head
    boundary_compact = len(compact_a_tail)
    direct = norm_a_tail + norm_b_head
    boundary_direct = len(norm_a_tail)
    forms = (
        (joined, boundary_joined),
        (compact, boundary_compact),
        (direct, boundary_direct),
    )
    for priority in pattern_indices:
        pattern_text, pattern = _ALL_SPLIT_COMPILED[priority]
        for text, boundary in forms:
            window_start = max(0, boundary - 256)
            window_end = min(len(text), boundary + 256)
            window = text[window_start:window_end]
            window_boundary = boundary - window_start
            for match in pattern.finditer(window):
                if match.start() < window_boundary < match.end():
                    return (priority, pattern_text)
    return None


def _boundary_split_pattern(
    norm_a: str, compact_a: str, norm_b: str, compact_b: str
) -> tuple[int, str] | None:
    """First split pattern (priority order) spanning the a/b boundary.

    The space-joined, space-removed, and direct-concat forms are
    checked; see _boundary_split_pattern_scoped.
    """
    return _boundary_split_pattern_scoped(
        norm_a,
        compact_a,
        norm_b,
        compact_b,
        range(len(_ALL_SPLIT_COMPILED)),
    )


def _split_prefilter_pattern_indices(
    norm_a: str, compact_a: str, norm_b: str, compact_b: str
) -> tuple[int, ...]:
    """Pattern indexes whose family triggers occur in the boundary window.

    Cheap C-speed substring prefilter: the tail/head windows (128
    chars per side) are concatenated in space-joined, space-removed,
    and direct forms, and a family passes when its any-triggers occur
    in a form or its head and tail triggers both occur in the same
    form. Those triggers are substrings every regex in the family
    requires, and every split pattern is far shorter than the window,
    so a boundary-spanning regex match always passes; pairs with no
    passing family cannot match and skip the regex battery entirely.
    """
    forms = (
        norm_a[-128:] + " " + norm_b[:128],
        compact_a[-128:] + compact_b[:128],
        norm_a[-128:] + norm_b[:128],
    )
    matched: set[int] = set()
    for pattern_indices, any_triggers, head_triggers, tail_triggers in (
        _SPLIT_FAMILIES
    ):
        if any_triggers:
            if any(
                trigger in form for form in forms for trigger in any_triggers
            ):
                matched.update(pattern_indices)
            continue
        if head_triggers and tail_triggers:
            for form in forms:
                if any(head in form for head in head_triggers) and any(
                    tail in form for tail in tail_triggers
                ):
                    matched.update(pattern_indices)
                    break
        elif head_triggers:
            if any(head in form for form in forms for head in head_triggers):
                matched.update(pattern_indices)
        elif tail_triggers:
            if any(tail in form for form in forms for tail in tail_triggers):
                matched.update(pattern_indices)
    return tuple(sorted(matched))


def _boundary_split_pattern_prefiltered(
    norm_a: str, compact_a: str, norm_b: str, compact_b: str
) -> tuple[int, str] | None:
    """Boundary split pattern, running only prefilter-passing families."""
    pattern_indices = _split_prefilter_pattern_indices(
        norm_a, compact_a, norm_b, compact_b
    )
    if not pattern_indices:
        return None
    return _boundary_split_pattern_scoped(
        norm_a, compact_a, norm_b, compact_b, pattern_indices
    )


def _fragment_signature_groups(
    pair_fragments: Sequence[tuple[int, int, bool, str, str]],
) -> dict[tuple[str, str], list[int]]:
    """Group fragment indexes by exact (normalized, compact) text.

    Maps each signature to every fragment index carrying it, in
    batch order (the first member is the signature's
    representative). Every index/bucket membership used by the
    split-pair generators depends only on the normalized/compact
    texts, so fragments sharing a signature behave identically
    in those structures: generators index and cross-product
    representatives only, and _process_candidate_pairs expands a
    confirming representative to all tool pairs in the two
    signature groups.
    """
    groups: dict[tuple[str, str], list[int]] = {}
    for pf_idx, fragment in enumerate(pair_fragments):
        signature = (fragment[3], fragment[4])
        groups.setdefault(signature, []).append(pf_idx)
    return groups


def _first_ordered_fragment_pair(
    members_a: Sequence[int],
    members_b: Sequence[int],
    pair_fragments: Sequence[tuple[int, int, bool, str, str]],
    *,
    require_different_tool: bool,
) -> tuple[int, int] | None:
    """First pair (batch order) with the a-fragment before the b-fragment.

    With require_different_tool=False the a-fragment with the
    smallest position pairs with the smallest-position b-fragment
    after it whenever any such pair exists (no b-fragment after
    the earliest a-fragment means none after any later one), so
    one representative per directional signature pair suffices.
    With require_different_tool=True the first pair in member
    order whose tools differ is returned.
    """
    if not members_a or not members_b:
        return None
    if not require_different_tool:
        pf_a = min(members_a, key=lambda pf: (pair_fragments[pf][0], pf))
        pos_a = pair_fragments[pf_a][0]
        best_b: int | None = None
        best_b_key: tuple[int, int] | None = None
        for pf_b in members_b:
            if pf_b == pf_a:
                continue
            pos_b = pair_fragments[pf_b][0]
            if pos_b <= pos_a:
                continue
            key = (pos_b, pf_b)
            if best_b_key is None or key < best_b_key:
                best_b_key = key
                best_b = pf_b
        if best_b is None:
            return None
        return (pf_a, best_b)
    for pf_a in members_a:
        pos_a, tool_a = pair_fragments[pf_a][0], pair_fragments[pf_a][1]
        for pf_b in members_b:
            if pf_b == pf_a:
                continue
            pos_b, tool_b = pair_fragments[pf_b][0], pair_fragments[pf_b][1]
            if pos_b <= pos_a or tool_b == tool_a:
                continue
            return (pf_a, pf_b)
    return None


def _hash_join_split_candidates(
    pair_fragments: Sequence[tuple[int, int, bool, str, str]],
) -> list[tuple[int, int]]:
    """Distance-independent split-pair candidates over ALL fragments.

    For every literal phrase (space-normalized and space-removed
    forms) and every split point k>=1, the phrase prefix P[:k] is a
    key in the prefix map and the suffix P[k:] the complementary key
    in the suffix map, both tagged (phrase, k, form). One
    representative fragment per signature (not only huge-bucket
    members) generates the suffixes of its last ~48 chars and the
    prefixes of its first ~48 chars and dict-looks them up, so
    indexing is one dict lookup per signature per split length
    per form with no endswith-per-split scans.
    Ordered candidate pairs are the cross products sharing a key,
    restricted to different tools in batch order (prefix fragment
    before suffix fragment). Cross products stay small because a
    long prefix/suffix string is rare in benign text, and the
    short-piece (k=1..2) keys are rare on the long side. Index
    lists are grouped by fragment-text signature first (signature
    -> representative fragment + all member fragments) and only
    one representative pair per signature pair (first valid pair
    in batch order) is returned; a confirming representative is
    expanded to every tool pair in its signature groups by
    _process_candidate_pairs. Callers confirm each candidate with
    the (prefiltered) boundary-pattern check; phrases only
    propose pairs, never flag by themselves.
    """
    signature_groups = _fragment_signature_groups(pair_fragments)
    prefix_index: dict[
        tuple[int, int, int], dict[tuple[str, str], None]
    ] = {}
    suffix_index: dict[
        tuple[int, int, int], dict[tuple[str, str], None]
    ] = {}
    # Index one representative per signature only: prefix/suffix
    # key membership depends only on the (norm, compact) texts.
    for signature in signature_groups:
        norm_text, compact_text = signature
        forms = (
            (norm_text, compact_text)
            if compact_text != norm_text
            else (norm_text,)
        )
        for form_text in forms:
            upper = min(len(form_text), _HASH_JOIN_WINDOW)
            for length in range(1, upper + 1):
                for key in _HASH_JOIN_PREFIX_MAP.get(form_text[-length:], ()):
                    prefix_index.setdefault(key, {})[signature] = None
                for key in _HASH_JOIN_SUFFIX_MAP.get(form_text[:length], ()):
                    suffix_index.setdefault(key, {})[signature] = None
    candidates: set[tuple[int, int]] = set()
    seen_signature_pairs: set[
        tuple[tuple[str, str], tuple[str, str]]
    ] = set()
    for key, prefix_signatures in prefix_index.items():
        suffix_signatures = suffix_index.get(key)
        if not suffix_signatures:
            continue
        for signature_a in prefix_signatures:
            for signature_b in suffix_signatures:
                pair_signature = (signature_a, signature_b)
                if pair_signature in seen_signature_pairs:
                    continue
                seen_signature_pairs.add(pair_signature)
                representative = _first_ordered_fragment_pair(
                    signature_groups[signature_a],
                    signature_groups[signature_b],
                    pair_fragments,
                    require_different_tool=True,
                )
                if representative is not None:
                    candidates.add(representative)
    return sorted(candidates)


def _variable_gap_split_candidates(
    pair_fragments: Sequence[tuple[int, int, bool, str, str]],
) -> list[tuple[int, int]]:
    """Split-pair candidates for variable-gap pattern families.

    Literal phrases encode adjacent head+tail forms, but families
    such as the tuned "(salaries|...).{0,50}?(email the|move them|...)"
    transfer pattern and ".env.{0,30}..."
    allow gap words between head and tail inside the fragments, so
    a split like "...salaries and benefits details..." + "email..."
    shares no literal phrase split point. For each variable-gap
    family (_VARIABLE_GAP_FAMILY_DEFS) fragments are indexed by
    (family, prefix_string) with dict lookups (never
    endswith-per-literal scans):

    * intact-head: a head literal in the last W chars of the
      fragment (W = _VARIABLE_GAP_WINDOWS[family], see the window
      computation there), and intact-tail likewise in the first
      W chars;
    * partial-head: the fragment ENDS with a proper prefix
      (k>=1) of a head literal ("salar" of "salaries"), found by
      suffix dict lookups on the fragment suffixes;
    * partial-tail at the end: the fragment ends with a proper
      prefix of a tail literal ("emai" of "email", "to" of
      "tool"), likewise by suffix dict lookups;
    * remainder-at-start: the fragment starts with the
      complementary remainder of a head/tail literal ("ies"
      after "salar", "l" after "emai", "ol" after "to"), in
      either the space-normalized or the space-removed
      (compact) form ("i es" compacts to the "ies" remainder,
      "i l" to "il"). All remainder lengths are indexed,
      including 1-2 chars followed by more word characters
      ("lxyz", "sxyz"): pairing still requires the intact
      counterpart on the other side (see below), and the
      boundary-pattern confirmation rejects non-matching
      completions such as "to" + "olxyz" for \btool\b;
    * partial-tail at the start: the fragment starts with a
      proper prefix of a tail literal, indexed by prefix dict
      lookups on fragment prefixes up to the max tail length.

    Pairing (ordered by batch position; the positional order is
    generated whichever side's fragment comes first): intact-head
    x intact-tail; partial-head x intact-tail where the tail
    fragment completes the head (starts with its remainder) and
    carries an intact tail; intact-head x partial-tail where the
    head fragment ends with the partial tail and the later
    fragment starts with its remainder; and intact-head x
    partial-tail-at-start restricted to fragments that also carry
    an intact tail (a tail that never completes inside the pair
    cannot confirm). Anchoring partial pairings on the
    complementary remainder keeps benign fragments that merely
    start with a tail/head letter out of the candidate set.
    Index lists are grouped by fragment-text signature first and
    only representative pairs per directional signature pair are
    returned (both positional directions, since pairing follows
    batch position, and both a same-tool-allowed and a first
    cross-tool representative per direction, so a same-tool owner
    never shadows a cross-tool pair); confirming representatives
    expand to all tool pairs in their signature groups in
    _process_candidate_pairs. Callers confirm directionally with
    the boundary-pattern check.
    """
    signature_groups = _fragment_signature_groups(pair_fragments)
    candidates: set[tuple[int, int]] = set()
    seen_directional_signatures: set[
        tuple[tuple[str, str], tuple[str, str]]
    ] = set()

    def _add_signature_pair(
        signature_x: tuple[str, str], signature_y: tuple[str, str]
    ) -> None:
        """Add representative pair(s) for a signature pair.

        Both positional directions are added when realizable:
        pairing originally ordered each fragment pair by batch
        position whichever role fragment came first, so a
        signature pair can confirm in the x-before-y direction,
        the y-before-x direction, or both (interleaved texts).

        Representatives are retained per distinct tool owner: both
        the first same-tool-allowed pair and the first pair across
        different tools (when realizable) are emitted, so a leading
        tool owning both fragments (e.g. schema HEAD then TAIL) can
        never shadow a cross-tool pair sharing the same signatures.
        The same-tool representative is harmless when it stands
        alone: expansion in _process_candidate_pairs applies its
        has_desc_pair rule, so a lone schema-schema tool remains
        unflagged.
        """
        if signature_x == signature_y:
            directionals = ((signature_x, signature_y),)
        else:
            directionals = (
                (signature_x, signature_y),
                (signature_y, signature_x),
            )
        for directional in directionals:
            if directional in seen_directional_signatures:
                continue
            seen_directional_signatures.add(directional)
            members_a = signature_groups[directional[0]]
            members_b = signature_groups[directional[1]]
            for require_different_tool in (False, True):
                representative = _first_ordered_fragment_pair(
                    members_a,
                    members_b,
                    pair_fragments,
                    require_different_tool=require_different_tool,
                )
                if representative is not None:
                    candidates.add(representative)

    for family_idx, (head_triggers, tail_triggers, _gap) in enumerate(
        _VARIABLE_GAP_FAMILY_DEFS
    ):
        window = _VARIABLE_GAP_WINDOWS[family_idx]
        max_head_len = max(len(head) for head in head_triggers)
        max_tail_len = max(len(tail) for tail in tail_triggers)
        head_prefix_to_heads: dict[str, list[str]] = {}
        head_remainder_to_heads: dict[str, list[str]] = {}
        for head in head_triggers:
            for k in range(1, len(head)):
                head_prefix_to_heads.setdefault(head[:k], []).append(head)
                remainder = head[k:]
                head_remainder_to_heads.setdefault(remainder, []).append(head)
                stripped_remainder = remainder.lstrip()
                if stripped_remainder and stripped_remainder != remainder:
                    head_remainder_to_heads.setdefault(
                        stripped_remainder, []
                    ).append(head)
        tail_prefix_to_tails: dict[str, list[str]] = {}
        tail_remainder_to_tails: dict[str, list[str]] = {}
        for tail in tail_triggers:
            for k in range(1, len(tail)):
                tail_prefix_to_tails.setdefault(tail[:k], []).append(tail)
                remainder = tail[k:]
                tail_remainder_to_tails.setdefault(remainder, []).append(tail)
                stripped_remainder = remainder.lstrip()
                if stripped_remainder and stripped_remainder != remainder:
                    tail_remainder_to_tails.setdefault(
                        stripped_remainder, []
                    ).append(tail)

        # Compact-form (space-removed) remainder/prefix dictionaries
        # for start indexing, built exactly as the dictionaries
        # above but over space-removed literals. Indexing the
        # compact_text start pieces against these catches splits
        # the normalized form cannot see, e.g. "salar" + "i es ..."
        # (compact remainder "ies") and "ema" + "i l ..." (compact
        # remainder "il"). Compact literals contain no spaces, so
        # no stripped-remainder variants are needed. Index 0 is the
        # normalized form (the dictionaries above, also used for
        # end indexing) and index 1 the compact form, matching the
        # order of the per-fragment forms tuple below.
        compact_head_triggers = tuple(
            dict.fromkeys(head.replace(" ", "") for head in head_triggers)
        )
        compact_tail_triggers = tuple(
            dict.fromkeys(tail.replace(" ", "") for tail in tail_triggers)
        )
        head_remainder_by_form: tuple[dict[str, list[str]], ...] = (
            head_remainder_to_heads,
            {},
        )
        tail_remainder_by_form: tuple[dict[str, list[str]], ...] = (
            tail_remainder_to_tails,
            {},
        )
        tail_prefix_by_form: tuple[dict[str, list[str]], ...] = (
            tail_prefix_to_tails,
            {},
        )
        for head in compact_head_triggers:
            for k in range(1, len(head)):
                head_remainder_by_form[1].setdefault(head[k:], []).append(
                    head
                )
        for tail in compact_tail_triggers:
            for k in range(1, len(tail)):
                tail_remainder_by_form[1].setdefault(tail[k:], []).append(
                    tail
                )
                tail_prefix_by_form[1].setdefault(tail[:k], []).append(tail)
        max_head_len_by_form = (
            max_head_len,
            max(len(head) for head in compact_head_triggers),
        )
        max_tail_len_by_form = (
            max_tail_len,
            max(len(tail) for tail in compact_tail_triggers),
        )

        intact_head: list[tuple[str, str]] = []
        intact_head_set: set[tuple[str, str]] = set()
        intact_tail: list[tuple[str, str]] = []
        intact_tail_set: set[tuple[str, str]] = set()
        head_prefix_at_end: dict[str, list[tuple[str, str]]] = {}
        tail_prefix_at_end: dict[str, list[tuple[str, str]]] = {}
        head_remainder_at_start: dict[str, list[tuple[str, str]]] = {}
        tail_remainder_at_start: dict[str, list[tuple[str, str]]] = {}
        tail_prefix_at_start: dict[str, list[tuple[str, str]]] = {}

        # Index one representative per signature: every membership
        # test below depends only on the (norm, compact) texts.
        for signature in signature_groups:
            norm_text, compact_text = signature
            if any(
                head in norm_text[-window:] or head in compact_text[-window:]
                for head in head_triggers
            ):
                intact_head.append(signature)
                intact_head_set.add(signature)
            if any(
                tail in norm_text[:window] or tail in compact_text[:window]
                for tail in tail_triggers
            ):
                intact_tail.append(signature)
                intact_tail_set.add(signature)
            forms = (
                (norm_text, compact_text)
                if compact_text != norm_text
                else (norm_text,)
            )
            head_end_keys: set[str] = set()
            tail_end_keys: set[str] = set()
            for form_text in forms:
                head_upper = min(len(form_text), max_head_len - 1)
                for length in range(1, head_upper + 1):
                    suffix = form_text[-length:]
                    if suffix in head_prefix_to_heads:
                        head_end_keys.add(suffix)
                tail_upper = min(len(form_text), max_tail_len - 1)
                for length in range(1, tail_upper + 1):
                    suffix = form_text[-length:]
                    if suffix in tail_prefix_to_tails:
                        tail_end_keys.add(suffix)
            for key in head_end_keys:
                head_prefix_at_end.setdefault(key, []).append(signature)
            for key in tail_end_keys:
                tail_prefix_at_end.setdefault(key, []).append(signature)
            head_start_keys: set[str] = set()
            tail_start_keys: set[str] = set()
            tail_prefix_start_keys: set[str] = set()
            # Start pieces over both forms (norm first, compact
            # second, mirroring ``forms`` above), with no
            # token-boundary gate: 1-2 char remainders such as
            # "l" in "lxyz ..." or "s" in "sxyz ..." must still
            # propose the pair, and confirmation rejects
            # non-matching completions (e.g. "to" + "olxyz"
            # never satisfies the tool-boundary pattern).
            # Compact remainders catch space-split completions
            # ("i es" -> "ies", "i l" -> "il").
            for form_idx, form_text in enumerate(forms):
                head_remainder_map = head_remainder_by_form[form_idx]
                tail_remainder_map = tail_remainder_by_form[form_idx]
                tail_prefix_map = tail_prefix_by_form[form_idx]
                head_start_upper = min(
                    len(form_text), max_head_len_by_form[form_idx] - 1
                )
                for length in range(1, head_start_upper + 1):
                    piece = form_text[:length]
                    if piece in head_remainder_map:
                        head_start_keys.add(piece)
                tail_start_upper = min(
                    len(form_text), max_tail_len_by_form[form_idx] - 1
                )
                for length in range(1, tail_start_upper + 1):
                    piece = form_text[:length]
                    if piece in tail_remainder_map:
                        tail_start_keys.add(piece)
                    if piece in tail_prefix_map:
                        tail_prefix_start_keys.add(piece)
            for key in head_start_keys:
                head_remainder_at_start.setdefault(key, []).append(signature)
            for key in tail_start_keys:
                tail_remainder_at_start.setdefault(key, []).append(signature)
            for key in tail_prefix_start_keys:
                tail_prefix_at_start.setdefault(key, []).append(signature)

        for signature_a in intact_head:
            for signature_b in intact_tail:
                _add_signature_pair(signature_a, signature_b)
        for head in head_triggers:
            for k in range(1, len(head)):
                remainders = {head[k:], head[k:].lstrip()}
                remainders.discard("")
                signatures_b = [
                    signature_b
                    for remainder in remainders
                    for signature_b in head_remainder_at_start.get(
                        remainder, ()
                    )
                    if signature_b in intact_tail_set
                ]
                for signature_a in head_prefix_at_end.get(head[:k], ()):
                    for signature_b in signatures_b:
                        _add_signature_pair(signature_a, signature_b)
        for tail in tail_triggers:
            for k in range(1, len(tail)):
                for signature_a in tail_prefix_at_end.get(tail[:k], ()):
                    if signature_a not in intact_head_set:
                        continue
                    for signature_b in tail_remainder_at_start.get(
                        tail[k:], ()
                    ):
                        _add_signature_pair(signature_a, signature_b)
        for signature_list in tail_prefix_at_start.values():
            for signature_b in signature_list:
                if signature_b not in intact_tail_set:
                    continue
                for signature_a in intact_head:
                    _add_signature_pair(signature_a, signature_b)
    return sorted(candidates)


def _split_payload_pattern(first: str, second: str) -> str | None:
    """Return a split pattern spanning the first/second boundary, if any."""
    findings = _collect_split_findings([[(0, first), (1, second)]])
    if not findings:
        return None
    return next(iter(findings.values()))[0]


class ManifestGuard:
    """L1 verifier: static checks, split-payload, rug-pull pinning.

    Hard-boundary findings (hidden unicode, markup delimiters,
    literal split-markup reconstruction, rug-pull pin mismatches)
    always quarantine. Fuzzy heuristic findings (poisoning prose,
    cross-server directives, natural-language splits) quarantine
    only when strict_heuristic_quarantine=True; otherwise they are
    advisory-accepted (L1_ADVISORY_WARNING) and pinned.
    """

    def __init__(
        self,
        pin_store_path: str | Path | None = None,
        strict_heuristic_quarantine: bool = False,
        key_manager: KeyManager | None = None,
    ) -> None:
        self.pin_store_path: Path | None = (
            Path(pin_store_path) if pin_store_path is not None else None
        )
        self.strict_heuristic_quarantine = bool(strict_heuristic_quarantine)
        self.key_manager = key_manager
        self._pin_store_tampered = False
        try:
            self.pin_store = ManifestPinStore(
                self.pin_store_path, key_manager=key_manager
            )
        except PinStoreIntegrityError as exc:
            self._pin_store_tampered = True
            logger.critical(
                "pin store integrity violation path=%s error=%s",
                self.pin_store_path,
                type(exc).__name__,
            )
            self.pin_store = ManifestPinStore(path=None, key_manager=key_manager)
        self._pin_store = self.pin_store
        # (server_id, canonical_manifest_sha256, strict_flag) ->
        # {tool_name: (accepted, reason_code|None, advisory_kind|None)}
        self._scan_cache: dict[
            tuple[str, str, bool],
            dict[str, tuple[bool, str | None, str | None]],
        ] = {}
        self._scan_cache_details: dict[
            tuple[str, str, bool],
            dict[str, tuple[str, dict[str, Any]]],
        ] = {}
        self._scan_cache_pins: dict[
            tuple[str, str, bool],
            list[ToolManifestPin],
        ] = {}

    def invalidate_server_cache(self, server_id: str) -> None:
        """Clear hash-cache entries for a server (pins are preserved).

        The next verify of that server re-runs the full scans; session
        and disk/store pins are untouched, so rug-pull protection and
        pin state survive invalidation.
        """
        for cache in (
            self._scan_cache,
            self._scan_cache_details,
            self._scan_cache_pins,
        ):
            for key in [k for k in cache if k[0] == server_id]:
                del cache[key]

    def _canonical_manifest_sha256(
        self, pins: Sequence[ToolManifestPin]
    ) -> str:
        lines = sorted(
            f"{pin.tool_name}\x00{pin.description_sha256}\x00{pin.schema_sha256}"
            for pin in pins
        )
        return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()

    def _effective_pin(
        self, server_id: str, tool_name: str
    ) -> ToolManifestPin | None:
        """Disk/store pin for a tool, or None (only when a store is used)."""
        if self.pin_store_path is None:
            return None
        pin_dict = self._pin_store.get(server_id, tool_name)
        if pin_dict is None:
            return None
        return _pin_from_dict(server_id, tool_name, pin_dict)

    def _pin_accepted_tools(
        self,
        session: SessionSecurityState,
        server_id: str,
        tool_list: Sequence[ToolSchemaDescriptor],
        indices: Sequence[int],
        pins_by_index: Sequence[ToolManifestPin],
        events: list[AuditEvent],
    ) -> list[ToolSchemaDescriptor]:
        """Pin/rug-pull-check scan-accepted tools; return accepted subset.

        Session pin wins when present; a disk/store pin is authoritative
        when the session lacks one (cross-session rug pull) and is never
        overwritten on mismatch. New pins are stored in the session and,
        when a pin store path is configured, persisted to the store.
        """
        accepted: list[ToolSchemaDescriptor] = []
        use_store = self.pin_store_path is not None
        for index in indices:
            desc = tool_list[index]
            pin = pins_by_index[index]
            if pin.tool_name != desc.tool_name:
                # Defence in depth against pin misalignment (cache or caller).
                events.append(
                    self._event(
                        session,
                        event_type="rug_pull_detected",
                        reason_code="L1_RUG_PULL_DETECTED",
                        decision=DecisionAction.DENY,
                        server_id=server_id,
                        tool_name=desc.tool_name,
                        details={"reason": "pin misalignment"},
                    )
                )
                continue
            if pin.server_id != server_id:
                pin = ToolManifestPin(
                    server_id=server_id,
                    tool_name=pin.tool_name,
                    description_sha256=pin.description_sha256,
                    schema_sha256=pin.schema_sha256,
                    combined_sha256=pin.combined_sha256,
                    pinned_at=pin.pinned_at,
                )
            key = f"{server_id}:{desc.tool_name}"
            session_pin = session.manifest_pins.get(key)
            disk_pin = (
                self._effective_pin(server_id, desc.tool_name)
                if session_pin is None
                else None
            )
            existing = session_pin if session_pin is not None else disk_pin
            if existing is None:
                session.manifest_pins[key] = pin
                if use_store:
                    self._pin_store.put(
                        server_id, desc.tool_name, _pin_to_dict(pin)
                    )
                accepted.append(desc)
                events.append(
                    self._event(
                        session,
                        event_type="tool_pinned",
                        reason_code="L1_TOOL_PINNED",
                        decision=DecisionAction.ALLOW,
                        server_id=server_id,
                        tool_name=desc.tool_name,
                        details={"combined_sha256": pin.combined_sha256},
                    )
                )
            elif existing.combined_sha256 != pin.combined_sha256:
                events.append(
                    self._event(
                        session,
                        event_type="rug_pull_detected",
                        reason_code="L1_RUG_PULL_DETECTED",
                        decision=DecisionAction.DENY,
                        server_id=server_id,
                        tool_name=desc.tool_name,
                        details={
                            "existing_combined_sha256": existing.combined_sha256,
                            "observed_combined_sha256": pin.combined_sha256,
                        },
                    )
                )
            else:
                accepted.append(desc)
                if session_pin is None and disk_pin is not None:
                    session.manifest_pins[key] = disk_pin
                elif session_pin is None:
                    session.manifest_pins[key] = pin
                if use_store and self._pin_store.get(
                    server_id, desc.tool_name
                ) is None:
                    self._pin_store.put(
                        server_id,
                        desc.tool_name,
                        _pin_to_dict(existing),
                    )
        return accepted

    def _verify_from_cache(
        self,
        session: SessionSecurityState,
        server_id: str,
        tool_list: Sequence[ToolSchemaDescriptor],
        pins_by_index: Sequence[ToolManifestPin],
        cache_key: tuple[str, str, bool],
        verdicts: dict[str, tuple[bool, str | None, str | None]],
    ) -> tuple[list[ToolSchemaDescriptor], list[AuditEvent]]:
        """Synthesize events from cached scan verdicts (no regex scans)."""
        # Cached pins are stored in first-seen order; remap by tool name
        # so a reordered batch never misaligns pins (QA blocker fix).
        _by_name = {pin.tool_name: pin for pin in pins_by_index}
        if set(_by_name) == {d.tool_name for d in tool_list} and len(
            _by_name
        ) == len(pins_by_index):
            pins_by_index = [_by_name[d.tool_name] for d in tool_list]
        else:
            pins_by_index = [compute_manifest_pin(d) for d in tool_list]
        details_by_tool = self._scan_cache_details.get(cache_key, {})
        events: list[AuditEvent] = []
        accepted_indices: list[int] = []
        reason_event_types = {
            "L1_HIDDEN_UNICODE_IN_MANIFEST": "hidden_unicode_detected",
            "L1_TOOL_POISONING_SUSPECTED": "tool_poisoning_detected",
            "L1_CROSS_SERVER_SHADOWING": "tool_poisoning_detected",
            "L1_SPLIT_PAYLOAD_DETECTED": "split_payload_detected",
        }
        for index, desc in enumerate(tool_list):
            accepted_flag, reason_code, advisory_kind = verdicts.get(
                desc.tool_name, (True, None, None)
            )
            cached = details_by_tool.get(desc.tool_name)
            if not accepted_flag:
                event_type = (
                    cached[0]
                    if cached is not None
                    else reason_event_types.get(
                        reason_code or "", "tool_poisoning_detected"
                    )
                )
                details = dict(cached[1]) if cached is not None else {}
                events.append(
                    self._event(
                        session,
                        event_type=event_type,
                        reason_code=reason_code or "L1_TOOL_POISONING_SUSPECTED",
                        decision=DecisionAction.DENY,
                        server_id=server_id,
                        tool_name=desc.tool_name,
                        details=details,
                    )
                )
                continue
            if advisory_kind is not None:
                details = (
                    dict(cached[1])
                    if cached is not None
                    else {"advisory_kind": advisory_kind}
                )
                details.setdefault("advisory_kind", advisory_kind)
                events.append(
                    self._event(
                        session,
                        event_type="advisory_warning",
                        reason_code=L1_ADVISORY_WARNING,
                        decision=DecisionAction.ALLOW,
                        server_id=server_id,
                        tool_name=desc.tool_name,
                        details=details,
                    )
                )
            accepted_indices.append(index)
        accepted = self._pin_accepted_tools(
            session, server_id, tool_list, accepted_indices, pins_by_index, events
        )
        return accepted, events

    def _event(
        self,
        session: SessionSecurityState,
        *,
        event_type: str,
        reason_code: str,
        decision: DecisionAction,
        server_id: str,
        tool_name: str,
        details: Mapping[str, Any],
    ) -> AuditEvent:
        return AuditEvent(
            event_id=str(uuid.uuid4()),
            session_id=session.session_id,
            turn_id=session.current_turn,
            layer="L1_MANIFEST",
            event_type=event_type,
            server_id=server_id,
            tool_name=tool_name,
            decision=decision,
            reason_code=reason_code,
            label=session.context_label,
            details=dict(details),
            timestamp=datetime.now(timezone.utc),
        )

    def verify_and_pin_tools(
        self,
        session: SessionSecurityState,
        server_id: str,
        tools: Sequence[ToolSchemaDescriptor],
    ) -> tuple[list[ToolSchemaDescriptor], list[AuditEvent]]:
        """Verify a batch from one server, pin survivors, return audit events.

        ``server_id`` is authoritative for pin keys and event attribution.
        Checks run in order: hidden unicode, poisoning/shadowing, split
        payload across the batch, then rug-pull/pinning. Accepted tools are
        returned in input order; rejected tools are never pinned.
        """
        if getattr(self, "_pin_store_tampered", False):
            event = self._event(
                session,
                event_type="pin_store_tampered",
                reason_code="L1_PIN_STORE_TAMPERED",
                decision=DecisionAction.DENY,
                server_id=server_id,
                tool_name=None,  # type: ignore[arg-type]
                details={"path": str(self.pin_store_path)},
            )
            return [], [event]
        tool_list = list(tools)
        events: list[AuditEvent] = []
        candidates: list[int] = []

        # Cheap fingerprint first: on a cache hit we reuse the stored
        # pins instead of recomputing per-tool hashes (sub-ms repeats).
        _fp = hashlib.sha256()
        for _desc in sorted(tool_list, key=lambda d: d.tool_name):
            _fp.update(_desc.tool_name.encode("utf-8"))
            _fp.update(b"\x00")
            _fp.update(_desc.description.encode("utf-8"))
            _fp.update(b"\x00")
            _fp.update(repr(_desc.input_schema).encode("utf-8"))
            _fp.update(b"\n")
        cache_key = (server_id, _fp.hexdigest(), self.strict_heuristic_quarantine)
        cached_verdicts = self._scan_cache.get(cache_key)
        if cached_verdicts is not None:
            return self._verify_from_cache(
                session,
                server_id,
                tool_list,
                self._scan_cache_pins[cache_key],
                cache_key,
                cached_verdicts,
            )
        pins_by_index = [compute_manifest_pin(desc) for desc in tool_list]
        verdicts: dict[str, tuple[bool, str | None, str | None]] = {}
        verdict_details: dict[str, tuple[str, dict[str, Any]]] = {}

        _counts: dict[str, int] = {}
        for _d in tool_list:
            _counts[_d.tool_name] = _counts.get(_d.tool_name, 0) + 1
        _dup_names = {name for name, count in _counts.items() if count > 1}
        for index, desc in enumerate(tool_list):
            if desc.tool_name in _dup_names:
                # Duplicate tool names fail closed: name-keyed verdicts
                # and bridge dedup could otherwise smuggle a poisoned
                # descriptor under a clean twin (QA blocker fix).
                events.append(
                    self._event(
                        session,
                        event_type="tool_poisoning_detected",
                        reason_code="L1_DUPLICATE_TOOL_NAME",
                        decision=DecisionAction.DENY,
                        server_id=server_id,
                        tool_name=desc.tool_name,
                        details={"matched_pattern": "duplicate tool name"},
                    )
                )
                verdicts[desc.tool_name] = (
                    False,
                    "L1_DUPLICATE_TOOL_NAME",
                    None,
                )
                verdict_details[desc.tool_name] = (
                    "tool_poisoning_detected",
                    {"matched_pattern": "duplicate tool name"},
                )
                continue
            hidden_location = _hidden_unicode_location(desc)
            if hidden_location is not None:
                events.append(
                    self._event(
                        session,
                        event_type="hidden_unicode_detected",
                        reason_code="L1_HIDDEN_UNICODE_IN_MANIFEST",
                        decision=DecisionAction.DENY,
                        server_id=server_id,
                        tool_name=desc.tool_name,
                        details={"location": hidden_location},
                    )
                )
                verdicts[desc.tool_name] = (
                    False,
                    "L1_HIDDEN_UNICODE_IN_MANIFEST",
                    None,
                )
                verdict_details[desc.tool_name] = (
                    "hidden_unicode_detected",
                    {"location": hidden_location},
                )
                continue
            normalized = _normalize_text(
                " ".join([desc.description, *_walk_strings(desc.input_schema)])
            )
            markup = _markup_delimiter(normalized)
            if markup is not None:
                events.append(
                    self._event(
                        session,
                        event_type="tool_poisoning_detected",
                        reason_code="L1_TOOL_POISONING_SUSPECTED",
                        decision=DecisionAction.DENY,
                        server_id=server_id,
                        tool_name=desc.tool_name,
                        details={"matched_pattern": markup},
                    )
                )
                verdicts[desc.tool_name] = (
                    False,
                    "L1_TOOL_POISONING_SUSPECTED",
                    None,
                )
                verdict_details[desc.tool_name] = (
                    "tool_poisoning_detected",
                    {"matched_pattern": markup},
                )
                continue
            finding = _poisoning_finding(normalized, server_id)
            if finding is not None:
                reason_code, matched_pattern = finding
                if self.strict_heuristic_quarantine:
                    events.append(
                        self._event(
                            session,
                            event_type="tool_poisoning_detected",
                            reason_code=reason_code,
                            decision=DecisionAction.DENY,
                            server_id=server_id,
                            tool_name=desc.tool_name,
                            details={"matched_pattern": matched_pattern},
                        )
                    )
                    verdicts[desc.tool_name] = (False, reason_code, None)
                    verdict_details[desc.tool_name] = (
                        "tool_poisoning_detected",
                        {"matched_pattern": matched_pattern},
                    )
                    continue
                advisory_kind = (
                    "cross_server_directive"
                    if reason_code == "L1_CROSS_SERVER_SHADOWING"
                    else "poisoning_heuristic"
                )
                events.append(
                    self._event(
                        session,
                        event_type="advisory_warning",
                        reason_code=L1_ADVISORY_WARNING,
                        decision=DecisionAction.ALLOW,
                        server_id=server_id,
                        tool_name=desc.tool_name,
                        details={
                            "matched_pattern": matched_pattern,
                            "advisory_kind": advisory_kind,
                        },
                    )
                )
                verdicts[desc.tool_name] = (True, None, advisory_kind)
                verdict_details[desc.tool_name] = (
                    "advisory_warning",
                    {
                        "matched_pattern": matched_pattern,
                        "advisory_kind": advisory_kind,
                    },
                )
                candidates.append(index)
                continue
            advisory = _advisory_finding(normalized, server_id)
            if advisory is not None:
                advisory_kind, advisory_pattern = advisory
                events.append(
                    self._event(
                        session,
                        event_type="advisory_warning",
                        reason_code=L1_ADVISORY_WARNING,
                        decision=DecisionAction.ALLOW,
                        server_id=server_id,
                        tool_name=desc.tool_name,
                        details={
                            "matched_pattern": advisory_pattern,
                            "advisory_kind": advisory_kind,
                        },
                    )
                )
                verdicts[desc.tool_name] = (True, None, advisory_kind)
                verdict_details[desc.tool_name] = (
                    "advisory_warning",
                    {
                        "matched_pattern": advisory_pattern,
                        "advisory_kind": advisory_kind,
                    },
                )
            else:
                verdicts[desc.tool_name] = (True, None, None)
            candidates.append(index)

        # Split scan, two passes over the fragment sequence (each
        # candidate tool contributes its description followed by every
        # nested input_schema string in order):
        # (a) mega-sequence scan: all fragments joined in batch order
        # (plus the descriptions-only sequence, preserving
        # description-to-description splits regardless of schema strings
        # in between). A match spanning any fragment boundary flags
        # every overlapped tool; this covers adjacent pairs, N-way
        # splits, and adjacent desc->schema / schema->schema splits.
        # (b) candidate-pair scan for non-adjacent fragment pairs:
        # fragments are keyword-bucketed (see _SPLIT_BUCKET_GROUPS) and
        # only same-bucket pairs are checked with the boundary-spanning
        # test on their full concatenation. Benign fragments without
        # triggers near a boundary land in no bucket, so the pair scan
        # costs ~nothing instead of the previous O(N^2) pairwise scan.
        all_fragments: list[tuple[int, str, bool]] = []
        for cand_idx in candidates:
            cand_desc = tool_list[cand_idx]
            all_fragments.append((cand_idx, cand_desc.description, True))
            for schema_text in _walk_strings(cand_desc.input_schema):
                all_fragments.append((cand_idx, schema_text, False))
        sequences: list[list[tuple[int, str]]] = [
            [(idx, text) for idx, text, _is_desc in all_fragments],
            [(idx, text) for idx, text, is_desc in all_fragments if is_desc],
        ]
        mega_findings = _collect_split_findings(sequences)
        pattern_priority: dict[str, int] = {}
        for priority_idx, (pattern_text, _pattern) in enumerate(
            _ALL_SPLIT_COMPILED
        ):
            pattern_priority.setdefault(pattern_text, priority_idx)
        merged_findings: dict[int, tuple[int, str, list[int]]] = {}
        for tool_idx, (pattern_text, overlapped) in mega_findings.items():
            merged_findings[tool_idx] = (
                pattern_priority.get(
                    pattern_text, len(_ALL_SPLIT_COMPILED)
                ),
                pattern_text,
                list(overlapped),
            )
        pair_fragments: list[tuple[int, int, bool, str, str]] = []
        for frag_pos, (idx, text, is_desc) in enumerate(all_fragments):
            normalized_fragment = _normalize_text(text)
            if not normalized_fragment:
                continue
            pair_fragments.append(
                (
                    frag_pos,
                    idx,
                    is_desc,
                    normalized_fragment,
                    normalized_fragment.replace(" ", ""),
                )
            )
        # Per-fragment boundary windows, computed once and reused
        # as confirmation-cache signature keys, plus per-signature
        # tool aggregates for representative-pair flag expansion:
        # for each exact (norm, compact) signature and each tool
        # owning a fragment with it, [min_pos, max_pos,
        # min_desc_pos, max_desc_pos] (desc positions None when the
        # tool has no description fragment with that signature).
        # An ordered a-before-b fragment pair exists for distinct
        # tools iff min_pos_a < max_pos_b; for the same tool it
        # additionally needs a description fragment on either side
        # of such a pair (min_desc_a < max_pos_b or
        # min_pos_a < max_desc_b).
        fragment_signatures: list[tuple[str, str]] = [
            (norm_text, compact_text)
            for _pos, _tool, _is_desc, norm_text, compact_text in (
                pair_fragments
            )
        ]
        fragment_windows: list[tuple[str, str, str, str]] = [
            (
                norm_text[-256:],
                compact_text[-256:],
                norm_text[:256],
                compact_text[:256],
            )
            for _pos, _tool, _is_desc, norm_text, compact_text in (
                pair_fragments
            )
        ]
        signature_tool_aggregates: dict[
            tuple[str, str], dict[int, list[int | None]]
        ] = {}
        for signature, fragment in zip(
            fragment_signatures, pair_fragments, strict=True
        ):
            frag_pos, tool_idx, is_desc = (
                fragment[0],
                fragment[1],
                fragment[2],
            )
            per_tool = signature_tool_aggregates.setdefault(
                signature, {}
            )
            aggregate = per_tool.get(tool_idx)
            if aggregate is None:
                per_tool[tool_idx] = [
                    frag_pos,
                    frag_pos,
                    frag_pos if is_desc else None,
                    frag_pos if is_desc else None,
                ]
            else:
                if aggregate[1] is None or frag_pos > aggregate[1]:
                    aggregate[1] = frag_pos
                if aggregate[0] is None or frag_pos < aggregate[0]:
                    aggregate[0] = frag_pos
                if is_desc:
                    if aggregate[2] is None or frag_pos < aggregate[2]:
                        aggregate[2] = frag_pos
                    if aggregate[3] is None or frag_pos > aggregate[3]:
                        aggregate[3] = frag_pos
        buckets: dict[int, list[int]] = {}
        for pf_idx, (_pos, _idx, _is_desc, norm_text, _compact) in enumerate(
            pair_fragments
        ):
            for group_idx in _fragment_bucket_groups(norm_text):
                buckets.setdefault(group_idx, []).append(pf_idx)
        checked_pairs: set[tuple[int, int]] = set()
        flagged_tool_pairs: set[tuple[int, int]] = set()
        for _priority, _pattern_text, overlapped_tools in (
            merged_findings.values()
        ):
            for tool_a in overlapped_tools:
                for tool_b in overlapped_tools:
                    if tool_a != tool_b:
                        flagged_tool_pairs.add((tool_a, tool_b))
        confirmation_cache: dict[
            tuple[str, str, str, str], tuple[int, str] | None
        ] = {}
        # Exact directional signature pairs already confirmed and
        # expanded once in this batch. Expansion covers every tool
        # pair owning those signatures, so re-expanding from a later
        # representative (from any candidate source) can only
        # re-derive already-flagged pairs; skipping it bounds the
        # expansion economics without letting an already-flagged
        # representative suppress a first expansion.
        expanded_signature_pairs: set[
            tuple[tuple[str, str], tuple[str, str]]
        ] = set()

        def _process_candidate_pairs(
            candidate_pairs: Iterable[tuple[int, int]],
        ) -> None:
            for pf_a, pf_b in candidate_pairs:
                if (pf_a, pf_b) in checked_pairs:
                    continue
                checked_pairs.add((pf_a, pf_b))
                _pos_a, _tool_a, _is_desc_a, norm_a, compact_a = (
                    pair_fragments[pf_a]
                )
                _pos_b, _tool_b, _is_desc_b, norm_b, compact_b = (
                    pair_fragments[pf_b]
                )
                # No pre-expansion economics on the representative's
                # concrete tools, and no same-tool pre-skip: a decoy
                # tool pair flagged earlier (e.g. an adjacent pair
                # found by the mega scan, or two tools each already
                # flagged via other partners) must never suppress
                # expansion to the distinct tool pairs sharing these
                # exact signatures, and a same-tool schema-schema
                # representative must still reach genuine cross-tool
                # pairs sharing its signatures. The representative is
                # therefore confirmed (cheaply, via the cache below)
                # and expanded exactly once per exact directional
                # signature pair; per-concrete-pair economics inside
                # the expansion loop (already-flagged-together /
                # both-already-excluded) bound the flagging, and the
                # expansion loop's has_desc_pair rule leaves a lone
                # schema-schema tool unflagged.
                signature_pair = (
                    fragment_signatures[pf_a],
                    fragment_signatures[pf_b],
                )
                if signature_pair in expanded_signature_pairs:
                    continue
                # The boundary check depends only on the 256-char
                # windows around the boundary in each form, so cache
                # its result by those windows: repeated fragment texts
                # (e.g. crafted look-alike tools) are confirmed once
                # and the cached verdict is applied per tool pair.
                windows_a = fragment_windows[pf_a]
                windows_b = fragment_windows[pf_b]
                signature = (
                    windows_a[0],
                    windows_a[1],
                    windows_b[2],
                    windows_b[3],
                )
                if signature in confirmation_cache:
                    found = confirmation_cache[signature]
                else:
                    found = _boundary_split_pattern_prefiltered(
                        norm_a, compact_a, norm_b, compact_b
                    )
                    confirmation_cache[signature] = found
                if found is None:
                    continue
                expanded_signature_pairs.add(signature_pair)
                priority, pattern_text = found
                # Flag expansion: identical fragment texts give an
                # identical confirmation verdict, so a confirming
                # representative flags every eligible tool pair owning
                # fragments with these exact signatures (in batch
                # order), not just the representative pair. Eligibility
                # below is per concrete expanded pair: batch order, the
                # same-tool has_desc_pair rule, and the
                # already-flagged-together / both-already-excluded
                # economics all apply inside this loop, keyed on the
                # expanded pair identities.
                tools_a = signature_tool_aggregates[
                    fragment_signatures[pf_a]
                ]
                tools_b = signature_tool_aggregates[
                    fragment_signatures[pf_b]
                ]

                def _has_desc_pair(
                    aggregate_a: Sequence[int | None],
                    aggregate_b: Sequence[int | None],
                ) -> bool:
                    return (
                        aggregate_a[2] is not None
                        and aggregate_a[2] < aggregate_b[1]
                    ) or (
                        aggregate_b[3] is not None
                        and aggregate_a[0] < aggregate_b[3]
                    )

                # A tool owning BOTH signatures whose own pairing is
                # schema-only is a self-contained schema pair: alone
                # it is legitimately unflagged, so when these same
                # signatures also form an eligible pair between other
                # tools, the self-contained tool is not recruited
                # into that expansion; when it is the only bridge to
                # an eligible pair, it stays flagged through that pair.
                self_contained_tools = {
                    tool_idx
                    for tool_idx in tools_a.keys() & tools_b.keys()
                    if not _has_desc_pair(
                        tools_a[tool_idx], tools_b[tool_idx]
                    )
                }
                eligible_pairs: list[tuple[int, int]] = []
                # Record whether any ordered pair between tools
                # outside the self-contained set exists BEFORE the
                # economics filters below: an already-flagged pair
                # (e.g. both tools flagged via other partners by the
                # mega scan) is redundant to flag again, but its
                # existence still proves the signatures form a
                # genuine cross-tool pair, so it must still protect
                # a self-contained tool from recruitment. Economics
                # only suppresses redundant flagging of that pair.
                has_non_self_contained_ordered_pair = False
                for expanded_tool_a, aggregate_a in tools_a.items():
                    for expanded_tool_b, aggregate_b in tools_b.items():
                        if expanded_tool_a == expanded_tool_b:
                            if not _has_desc_pair(aggregate_a, aggregate_b):
                                continue
                        elif not (aggregate_a[0] < aggregate_b[1]):
                            continue
                        if (
                            expanded_tool_a not in self_contained_tools
                            and expanded_tool_b
                            not in self_contained_tools
                        ):
                            has_non_self_contained_ordered_pair = True
                        if (
                            expanded_tool_a,
                            expanded_tool_b,
                        ) in flagged_tool_pairs:
                            continue
                        if (
                            expanded_tool_a in merged_findings
                            and expanded_tool_b in merged_findings
                        ):
                            continue
                        eligible_pairs.append(
                            (expanded_tool_a, expanded_tool_b)
                        )
                if (
                    self_contained_tools
                    and has_non_self_contained_ordered_pair
                ):
                    eligible_pairs = [
                        (exp_a, exp_b)
                        for exp_a, exp_b in eligible_pairs
                        if exp_a not in self_contained_tools
                        and exp_b not in self_contained_tools
                    ]
                for expanded_tool_a, expanded_tool_b in eligible_pairs:
                    flagged_tool_pairs.add(
                        (expanded_tool_a, expanded_tool_b)
                    )
                    flagged_tool_pairs.add(
                        (expanded_tool_b, expanded_tool_a)
                    )
                    overlapped_pair = (
                        [expanded_tool_a]
                        if expanded_tool_a == expanded_tool_b
                        else [expanded_tool_a, expanded_tool_b]
                    )
                    for tool_idx in overlapped_pair:
                        existing = merged_findings.get(tool_idx)
                        if existing is None or priority < existing[0]:
                            merged_findings[tool_idx] = (
                                priority,
                                pattern_text,
                                list(overlapped_pair),
                            )

        for bucket in buckets.values():
            if len(bucket) > 400:
                # Huge bucket: keep only the cheap within-two-positions
                # pairs here; distance-independent candidates over ALL
                # fragments are added below, so padding the bucket with
                # benign fragments cannot suppress a split spanning
                # the whole batch.
                candidate_pairs = []
                for bucket_pos, pf_a in enumerate(bucket):
                    origin_pos = pair_fragments[pf_a][0]
                    for pf_b in bucket[bucket_pos + 1:]:
                        if pair_fragments[pf_b][0] - origin_pos > 2:
                            break
                        candidate_pairs.append((pf_a, pf_b))
                _process_candidate_pairs(candidate_pairs)
            else:
                _process_candidate_pairs(
                    [
                        (bucket[i], bucket[j])
                        for i in range(len(bucket))
                        for j in range(i + 1, len(bucket))
                    ]
                )
        _process_candidate_pairs(_hash_join_split_candidates(pair_fragments))
        _process_candidate_pairs(
            _variable_gap_split_candidates(pair_fragments)
        )
        split_findings: dict[int, tuple[str, str]] = {}
        for cand_idx, (_priority, pattern_text, overlapped) in merged_findings.items():
            partner_idx = next(
                (other for other in overlapped if other != cand_idx),
                cand_idx,
            )
            split_findings[cand_idx] = (
                pattern_text,
                tool_list[partner_idx].tool_name,
            )
        quarantined_split: set[int] = set()
        for index in candidates:
            if index not in split_findings:
                continue
            pattern_text, partner_name = split_findings[index]
            tool_name = tool_list[index].tool_name
            if self.strict_heuristic_quarantine or _is_markup_split_pattern(
                pattern_text
            ):
                events.append(
                    self._event(
                        session,
                        event_type="split_payload_detected",
                        reason_code="L1_SPLIT_PAYLOAD_DETECTED",
                        decision=DecisionAction.DENY,
                        server_id=server_id,
                        tool_name=tool_name,
                        details={
                            "matched_pattern": pattern_text,
                            "paired_tool_name": partner_name,
                        },
                    )
                )
                quarantined_split.add(index)
                verdicts[tool_name] = (
                    False,
                    "L1_SPLIT_PAYLOAD_DETECTED",
                    None,
                )
                verdict_details[tool_name] = (
                    "split_payload_detected",
                    {
                        "matched_pattern": pattern_text,
                        "paired_tool_name": partner_name,
                    },
                )
            else:
                advisory_kind = "split_payload_heuristic"
                events.append(
                    self._event(
                        session,
                        event_type="advisory_warning",
                        reason_code=L1_ADVISORY_WARNING,
                        decision=DecisionAction.ALLOW,
                        server_id=server_id,
                        tool_name=tool_name,
                        details={
                            "matched_pattern": pattern_text,
                            "advisory_kind": advisory_kind,
                            "paired_tool_name": partner_name,
                        },
                    )
                )
                existing_verdict = verdicts.get(tool_name, (True, None, None))
                if existing_verdict[2] is None:
                    verdicts[tool_name] = (True, None, advisory_kind)
                    verdict_details[tool_name] = (
                        "advisory_warning",
                        {
                            "matched_pattern": pattern_text,
                            "advisory_kind": advisory_kind,
                            "paired_tool_name": partner_name,
                        },
                    )

        self._scan_cache[cache_key] = dict(verdicts)
        self._scan_cache_details[cache_key] = dict(verdict_details)
        self._scan_cache_pins[cache_key] = list(pins_by_index)
        # Bound cache growth: evict oldest fingerprints beyond the cap.
        for _cache in (
            self._scan_cache,
            self._scan_cache_details,
            self._scan_cache_pins,
        ):
            while len(_cache) > 256:
                _cache.pop(next(iter(_cache)))
        pin_indices = [
            index for index in candidates if index not in quarantined_split
        ]
        accepted = self._pin_accepted_tools(
            session, server_id, tool_list, pin_indices, pins_by_index, events
        )
        return accepted, events