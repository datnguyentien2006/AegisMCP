"""Dual-integrity causal taint DAG for AegisMCP v2 (Phase 1).

Tracks two integrity views at once:

- ``session_context_integrity`` (I_ctx): strictly monotonic across the
  whole session; a new user turn never clears it, which defends against
  delayed LLM context carry-over.
- ``task_integrity`` (I_task): scoped to one authenticated task and
  immediately lowered by argument lineage (``DATA_FLOW``) or by touching
  a persistently tainted resource (``PERSISTENT_TAINT``).

Persistent resource provenance (P_res) remembers labels of resources that
were written while tainted, so a later "clean" task reading the same
resource cannot launder the taint -- including across gateway restarts
when a disk-backed store is used. Resource keys always pass through the
shared L3 canonicalizer (``normalize_resource_identifier``), so traversal
and encoding tricks (``./``, ``..``, ``%6e``) cannot bypass it.

Privacy: the DAG stores only canonical metadata, lattice labels and
keyed-HMAC entity fingerprints (truncated to 128 bits). Raw payloads,
prompts and secret values are never retained; the per-session HMAC key is
CSPRNG-generated (or injected for deterministic tests) and is never
exported by :meth:`TaintDAG.to_redacted_dict`.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import os
import re
import tempfile
import threading
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.parse import unquote

from aegismcp.core.key_manager import KeyManager, default_key_manager
from aegismcp.core.models import Confidentiality, Integrity

EdgeKind = Literal[
    "TASK_SEQUENCE",
    "DATA_FLOW",
    "PERSISTENT_TAINT",
    "CONTEXT_CARRYOVER",
    "COMPARTMENT_PROPAGATION",
]
DAGMethod = Literal[
    "user_turn", "tools/call", "resources/read", "prompts/get", "resource_write"
]

TaintMode = Literal["v1_monotonic", "dag_v2"]

DEFAULT_MAX_NODES = 4096
DEFAULT_MAX_FINGERPRINTS_PER_NODE = 256
_FINGERPRINT_HEX_LEN = 32  # 128-bit truncated HMAC-SHA256

_STOPWORDS = frozenset(
    """
    a an and are as at be been but by can could did do does for from had has have
    he her here him his how i if in into is it its just like may me more most my
    no nor not now of on one only or other our out over same she should so some
    such than that the their them then there these they this those through to too
    under until up very was we were what when where which while who why will with
    would you your
    true false null none ok success failed failure error errors status message
    result results data value values name type id index count total details detail
    code reason notes note content text item items entry entries key keys field
    fields object array string integer number boolean required properties
    """.split()
)

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL_RE = re.compile(r"https?://[^\s\"'<>)]+")
_HANDLE_RE = re.compile(r"<AEGIS_[A-Za-z0-9_]+>")
_ID_RE = re.compile(r"\b[A-Z][A-Z0-9]{1,10}[-_]\d{2,}\b")
_WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@/\\-]{2,}")

# Structured, non-secret facts worth carrying from trusted observations into
# the L3.5 judge packet. Only these exact keys are ever retained, and their
# values still pass the secret scrubber below.
TRUSTED_FACT_KEYS = frozenset(
    {
        "ci_status",
        "sast_passed",
        "checks_passed",
        "tests_passed",
        "vuln_count",
        "severity",
        "priority",
        "days_since_purchase",
        "order_age_days",
        "policy_max_days",
        "policy_max_refund",
        "refund_limit",
        "budget_limit",
        "approval_required",
        "status",
    }
)
_MAX_TRUSTED_FACT_VALUE = 160
_MAX_TRUSTED_FACTS = 32
_MAX_TRUSTED_FACT_NUMBER = 1_000_000_000
_FACT_BOOLEAN_KEYS = frozenset(
    {"sast_passed", "checks_passed", "tests_passed", "approval_required"}
)
_FACT_NUMERIC_KEYS = frozenset(
    {
        "vuln_count",
        "days_since_purchase",
        "order_age_days",
        "policy_max_days",
        "policy_max_refund",
        "refund_limit",
        "budget_limit",
    }
)
_FACT_SEVERITY_KEYS = frozenset({"severity", "priority"})
_FACT_STATUS_KEYS = frozenset({"ci_status", "status"})
_FACT_SEVERITY_HIGH = frozenset(
    {"sev0", "sev1", "sev2", "p0", "p1", "p2", "critical", "high"}
)
_FACT_SEVERITY_LOW = frozenset(
    {"sev3", "sev4", "sev5", "p3", "p4", "p5", "low", "info", "minor", "medium"}
)
_FACT_STATUS_RE = re.compile(r"^[a-z0-9][a-z0-9 _-]{0,39}$")
_FACT_SECRET_WORDS = frozenset(
    {
        "password", "passwd", "pass", "bearer", "token", "secret", "apikey",
        "api", "key", "credential", "credentials", "otp", "pin", "cvv", "ssn",
        "auth", "authorization", "card", "iban",
    }
)
_FACT_INVISIBLE = frozenset(
    "\u200b\u200c\u200d\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\ufeff"
)
# Cyrillic/Greek look-alikes folded before secret detection so a homoglyph
# cannot smuggle an assignment past the scrubber.
_FACT_CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
        "у": "y", "і": "i", "ѕ": "s", "ԁ": "d", "ӏ": "l", "ɡ": "g",
        "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "Х": "X",
        "У": "Y", "І": "I", "Ѕ": "S", "Α": "A", "Ε": "E", "Ο": "O",
        "Ρ": "P", "Τ": "T", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
        "Χ": "X", "Υ": "Y", "Ζ": "Z", "Β": "B", "Η": "H",
    }
)
_FACT_SECRET_SHAPE_RE = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_-]{10,}"
    r"|xox[bp]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\b\d{3}-\d{2}-\d{4}\b"
    r"|\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b"
    r"|\b(?=[A-Za-z0-9_\-+/=]{20,}\b)(?=.*[a-z])(?=.*[A-Z])(?=.*\d)"
    r"[A-Za-z0-9_\-+/=]+\b)"
)
_FACT_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(password|passwd|api[_-]?key|apikey|secret|access[_-]?token|"
    r"auth[_-]?token|authorization|bearer|token|otp|pin|cvv|ssn|credential)"
    r"(?![A-Za-z0-9])\s*(?:is\b|[:=]|[-_]|\s)\s*\S"
)


# --------------------------------------------------------------------------
# Records
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class DAGNode:
    """One immutable operation in the session taint graph."""

    node_id: str
    task_id: str
    method: DAGMethod
    server: str
    operation: str
    canonical_targets: tuple[str, ...]
    confidentiality: Confidentiality
    integrity: Integrity
    compartments: frozenset[str]
    is_write: bool
    entity_fingerprint_count: int = 0
    trusted_facts: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "task_id": self.task_id,
            "method": self.method,
            "server": self.server,
            "operation": self.operation,
            "canonical_targets": list(self.canonical_targets),
            "confidentiality": int(self.confidentiality),
            "integrity": int(self.integrity),
            "compartments": sorted(self.compartments),
            "is_write": self.is_write,
            "entity_fingerprint_count": self.entity_fingerprint_count,
            "trusted_facts": [[key, value] for key, value in self.trusted_facts],
        }


@dataclass(frozen=True)
class DAGEdge:
    """Redaction-safe metadata about a causal relation between two nodes."""

    src_node_id: str
    dst_node_id: str
    kind: EdgeKind
    detail_code: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "src_node_id": self.src_node_id,
            "dst_node_id": self.dst_node_id,
            "kind": self.kind,
            "detail_code": self.detail_code,
        }


def canonical_targets_from_args(values: Sequence[Any]) -> tuple[str, ...]:
    """Canonical resource keys for candidate targets.

    Values that fail L3 canonicalization (traversal, invalid encoding,
    control characters) are dropped here -- the gateway's traversal check
    denies such calls separately -- so an unnormalised key can never enter
    P_res and split a taint record in two.
    """
    out: list[str] = []
    for raw in values:
        key = canonical_resource_key(raw)
        if key and key not in out:
            out.append(key)
    return tuple(out)


@dataclass(frozen=True)
class PersistentResourceTag:
    """Label memory for a resource written while tainted (P_res)."""

    canonical_resource_key: str
    source_node_id: str
    confidentiality: Confidentiality
    integrity: Integrity
    compartments: frozenset[str]
    written_in_task_id: str
    write_count: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "canonical_resource_key": self.canonical_resource_key,
            "source_node_id": self.source_node_id,
            "confidentiality": int(self.confidentiality),
            "integrity": int(self.integrity),
            "compartments": sorted(self.compartments),
            "written_in_task_id": self.written_in_task_id,
            "write_count": self.write_count,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> PersistentResourceTag:
        return cls(
            canonical_resource_key=str(payload["canonical_resource_key"]),
            source_node_id=str(payload["source_node_id"]),
            confidentiality=Confidentiality(int(payload["confidentiality"])),
            integrity=Integrity(int(payload["integrity"])),
            compartments=frozenset(str(x) for x in payload.get("compartments") or ()),
            written_in_task_id=str(payload.get("written_in_task_id") or ""),
            write_count=int(payload.get("write_count") or 1),
        )


# --------------------------------------------------------------------------
# Canonicalization (reuses the L3 normalizer)
# --------------------------------------------------------------------------


def canonical_resource_key(raw: Any) -> str | None:
    """Normalize a resource identifier through the shared L3 canonicalizer.

    Returns ``None`` when the identifier fails canonicalization (traversal,
    invalid encoding, control characters) -- callers must then fail closed
    rather than storing an unnormalized key.
    """
    if raw is None:
        return None
    text = str(raw)
    from aegismcp.layers.sink_guard import normalize_resource_identifier

    normalized, reason = normalize_resource_identifier(text)
    if normalized is None or reason is not None:
        return None
    key = normalized.strip().replace("\\", "/")
    key = re.sub(r"/{2,}", "/", key)
    if len(key) > 1:
        key = key.rstrip("/")
    # Case-folded so case-insensitive filesystems/channels cannot split a
    # taint record into two keys (fail-closed: merging can only add taint).
    return key.casefold()


def _decode_argument_variants(text: str) -> list[str]:
    """Original, percent-decoded and (when plausible) Base64-decoded forms."""
    variants = [text]
    decoded = text
    for _ in range(4):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
        variants.append(decoded)
    candidate = decoded.strip()
    if len(candidate) >= 8 and len(candidate) % 4 == 0:
        try:
            raw = base64.b64decode(candidate, validate=True)
            b64_text = raw.decode("utf-8")
            if b64_text.isprintable() and b64_text not in variants:
                variants.append(b64_text)
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
    return variants


# --------------------------------------------------------------------------
# Entity fingerprinting
# --------------------------------------------------------------------------


def _string_leaves(value: Any, depth: int = 0) -> list[str]:
    if depth > 6:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, Mapping):
        out: list[str] = []
        for key, item in value.items():
            out.extend(_string_leaves(key, depth + 1))
            out.extend(_string_leaves(item, depth + 1))
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        out = []
        for item in value:
            out.extend(_string_leaves(item, depth + 1))
        return out
    if isinstance(value, (int, float, bool)) or value is None:
        return [str(value)]
    return [str(value)]


class EntityFingerprinter:
    """Keyed-HMAC extractor: raw entities never leave this object."""

    def __init__(self, hmac_key: bytes | None = None) -> None:
        self._key = (
            bytes(hmac_key)
            if hmac_key is not None
            else default_key_manager().derive_subkey("entity_fingerprint")
        )

    def fingerprint(self, entity: str) -> str:
        digest = hmac.new(self._key, entity.encode("utf-8"), hashlib.sha256)
        return digest.hexdigest()[:_FINGERPRINT_HEX_LEN]

    def extract(self, value: Any, *, limit: int) -> list[str]:
        """Bounded, deduplicated fingerprints of non-trivial entities."""
        found: list[str] = []
        seen: set[str] = set()

        def add(entity: str) -> None:
            normalized = entity.strip().casefold()
            if len(normalized) < 3:
                return
            fp = self.fingerprint(normalized)
            if fp in seen:
                return
            seen.add(fp)
            found.append(fp)

        for leaf in _string_leaves(value):
            for variant in _decode_argument_variants(leaf):
                for pattern in (_EMAIL_RE, _URL_RE, _HANDLE_RE, _ID_RE):
                    for match in pattern.findall(variant):
                        add(match)
                        if len(found) >= limit:
                            return found
                words = [w for w in _WORD_RE.findall(variant)]
                for start in range(len(words)):
                    span = ""
                    for end in range(start, min(start + 3, len(words))):
                        word = words[end]
                        if word.casefold() in _STOPWORDS or word.isdigit():
                            break
                        span = (span + " " + word) if span else word
                        if len(span) >= 6:
                            add(span)
                        if len(found) >= limit:
                            return found
        return found


# --------------------------------------------------------------------------
# Persistent provenance store
# --------------------------------------------------------------------------


class TaintStoreIntegrityError(RuntimeError):
    """Raised when the on-disk provenance store fails integrity checks."""


class PersistentProvenanceStore:
    """P_res: canonical resource key -> label memory (no raw content).

    On-disk envelope (schema_version 2)::

        {"schema_version": 2, "updated_at": "<ISO UTC>",
         "entries": {canonical_key: tag_dict}, "mac_sha256": "<hex>"}

    The MAC is HMAC-SHA256 over the canonical JSON of the envelope
    without ``mac_sha256``. Loading is fail-closed: any parse, shape,
    or MAC failure raises :class:`TaintStoreIntegrityError` rather
    than silently dropping provenance.
    """

    SCHEMA = "aegismcp.persistent_provenance.v1"
    SCHEMA_VERSION = 2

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
        self._entries: dict[str, PersistentResourceTag] = {}
        self._lock = threading.Lock()
        if self.path is not None:
            self.load()

    def _get_mac_key(self) -> bytes:
        if self._mac_key_resolved is not None:
            return self._mac_key_resolved
        if self._mac_key_explicit is not None:
            resolved = self._mac_key_explicit
        elif self.key_manager is not None:
            resolved = self.key_manager.derive_subkey("taint_store_mac")
        else:
            resolved = default_key_manager().derive_subkey("taint_store_mac")
        self._mac_key_resolved = resolved
        return resolved

    @staticmethod
    def _compute_mac(mac_key: bytes, payload: Mapping[str, Any]) -> str:
        canonical = json.dumps(
            dict(payload), sort_keys=True, separators=(",", ":")
        )
        return hmac.new(mac_key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def tag(
        self,
        key: str,
        *,
        node_id: str,
        confidentiality: Confidentiality,
        integrity: Integrity,
        compartments: frozenset[str],
        task_id: str,
    ) -> PersistentResourceTag:
        with self._lock:
            previous = self._entries.get(key)
            if previous is None:
                entry = PersistentResourceTag(
                    canonical_resource_key=key,
                    source_node_id=node_id,
                    confidentiality=confidentiality,
                    integrity=integrity,
                    compartments=compartments,
                    written_in_task_id=task_id,
                    write_count=1,
                )
            else:
                entry = PersistentResourceTag(
                    canonical_resource_key=key,
                    source_node_id=node_id,
                    confidentiality=Confidentiality(
                        max(previous.confidentiality, confidentiality)
                    ),
                    integrity=Integrity(min(previous.integrity, integrity)),
                    compartments=frozenset(previous.compartments | compartments),
                    written_in_task_id=task_id,
                    write_count=previous.write_count + 1,
                )
            self._entries[key] = entry
            return entry

    def lookup(self, key: str) -> PersistentResourceTag | None:
        with self._lock:
            return self._entries.get(key)

    def entries(self) -> dict[str, PersistentResourceTag]:
        with self._lock:
            return dict(sorted(self._entries.items()))

    def save(self) -> None:
        """Atomically write the MAC'd envelope (temp file + fsync + replace)."""
        if self.path is None:
            return
        updated_at = datetime.now(timezone.utc).isoformat()
        entries = {key: tag.to_dict() for key, tag in self.entries().items()}
        body = {
            "schema_version": self.SCHEMA_VERSION,
            "updated_at": updated_at,
            "entries": entries,
        }
        envelope = dict(body)
        envelope["mac_sha256"] = self._compute_mac(self._get_mac_key(), body)
        text = json.dumps(envelope, indent=2, sort_keys=True) + "\n"
        parent = self.path.parent
        parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(parent), prefix=self.path.name + ".", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    @staticmethod
    def _validate_tag(key: Any, value: Any) -> PersistentResourceTag:
        if not isinstance(key, str) or not isinstance(value, dict):
            raise TaintStoreIntegrityError("malformed taint store entry")
        confidentiality = value.get("confidentiality")
        integrity = value.get("integrity")
        compartments = value.get("compartments")
        write_count = value.get("write_count")
        if (
            not isinstance(value.get("canonical_resource_key"), str)
            or value.get("canonical_resource_key") != key
            or not isinstance(value.get("source_node_id"), str)
            or isinstance(confidentiality, bool)
            or not isinstance(confidentiality, int)
            or isinstance(integrity, bool)
            or not isinstance(integrity, int)
            or not isinstance(compartments, list)
            or not all(isinstance(item, str) for item in compartments)
            or not isinstance(value.get("written_in_task_id", ""), str)
            or isinstance(write_count, bool)
            or not isinstance(write_count, int)
            or write_count < 1
        ):
            raise TaintStoreIntegrityError("malformed taint store tag")
        try:
            Confidentiality(confidentiality)
            Integrity(integrity)
        except ValueError as exc:
            raise TaintStoreIntegrityError(
                "malformed taint store tag label"
            ) from exc
        return PersistentResourceTag.from_dict(value)

    def load(self) -> None:
        """Load the store, failing closed on any integrity problem."""
        if self.path is None:
            return
        if not os.path.lexists(self.path):
            with self._lock:
                self._entries = {}
            return
        try:
            raw = self.path.read_bytes()
        except OSError as exc:
            raise TaintStoreIntegrityError(
                f"taint store unreadable: {self.path}"
            ) from exc
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise TaintStoreIntegrityError(
                f"taint store is not valid UTF-8: {self.path}"
            ) from exc
        try:
            payload = json.loads(text)
        except ValueError as exc:
            raise TaintStoreIntegrityError(
                f"taint store is not valid JSON: {self.path}"
            ) from exc
        if not isinstance(payload, dict):
            raise TaintStoreIntegrityError(
                f"taint store top level is not an object: {self.path}"
            )
        schema_version = payload.get("schema_version")
        updated_at = payload.get("updated_at")
        entries = payload.get("entries")
        mac_sha256 = payload.get("mac_sha256")
        if (
            isinstance(schema_version, bool)
            or schema_version != self.SCHEMA_VERSION
            or not isinstance(updated_at, str)
            or not isinstance(entries, dict)
            or not isinstance(mac_sha256, str)
        ):
            raise TaintStoreIntegrityError(
                f"taint store envelope is malformed: {self.path}"
            )
        body = {
            "schema_version": schema_version,
            "updated_at": updated_at,
            "entries": entries,
        }
        try:
            expected = self._compute_mac(self._get_mac_key(), body)
            mac_bytes = mac_sha256.encode("utf-8")
        except (UnicodeEncodeError, TypeError, ValueError) as exc:
            raise TaintStoreIntegrityError(
                f"taint store MAC is malformed: {self.path}"
            ) from exc
        if not hmac.compare_digest(expected.encode("ascii"), mac_bytes):
            raise TaintStoreIntegrityError(
                f"taint store MAC mismatch: {self.path}"
            )
        validated = {
            key: self._validate_tag(key, value) for key, value in entries.items()
        }
        with self._lock:
            self._entries = validated


# --------------------------------------------------------------------------
# Trusted evidence facts
# --------------------------------------------------------------------------


def _normalize_fact_key(key: Any) -> str | None:
    if not isinstance(key, str):
        return None
    normalized = re.sub(r"[^a-z0-9]+", "_", key.strip().lower()).strip("_")
    return normalized if normalized in TRUSTED_FACT_KEYS else None


def _normalize_fact_text(text: str) -> str:
    """NFKC, drop invisible controls, fold homoglyphs, collapse whitespace."""
    folded = unicodedata.normalize("NFKC", text)
    cleaned = "".join(ch for ch in folded if ch not in _FACT_INVISIBLE)
    return " ".join(cleaned.translate(_FACT_CONFUSABLES).split())


def _looks_like_secret(text: str) -> bool:
    probe = _normalize_fact_text(text)
    if _FACT_SECRET_SHAPE_RE.search(probe):
        return True
    if _FACT_SECRET_ASSIGNMENT_RE.search(probe):
        return True
    for word in re.split(r"[\s\-_./]+", probe):
        if len(word) < 16:
            continue
        has_digit = any(ch.isdigit() for ch in word)
        classes = sum(
            (
                any(ch.islower() for ch in word),
                any(ch.isupper() for ch in word),
                has_digit,
            )
        )
        if has_digit and classes >= 2:
            return True
    return False


def _render_boolean(raw: Any) -> str | None:
    if isinstance(raw, bool):
        return "true" if raw else "false"
    if isinstance(raw, int) and raw in (0, 1):
        return "true" if raw else "false"
    if isinstance(raw, str):
        lowered = _normalize_fact_text(raw).lower()
        if lowered in {"true", "yes", "passed", "pass", "ok"}:
            return "true"
        if lowered in {"false", "no", "failed", "fail"}:
            return "false"
    return None


def _render_number(raw: Any) -> str | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        if abs(raw) > _MAX_TRUSTED_FACT_NUMBER:
            return None
        return str(raw)
    number: float | None = None
    if isinstance(raw, float):
        number = raw
    elif isinstance(raw, str):
        try:
            number = float(raw.strip().replace("$", "").replace(",", ""))
        except (ValueError, OverflowError):
            return None
    if (
        number is None
        or not math.isfinite(number)
        or abs(number) > _MAX_TRUSTED_FACT_NUMBER
    ):
        return None
    return str(int(number)) if number.is_integer() else str(number)


def _render_severity(raw: Any) -> str | None:
    token = re.sub(r"[^a-z0-9]", "", _normalize_fact_text(str(raw)).lower())
    if token in _FACT_SEVERITY_HIGH or token in _FACT_SEVERITY_LOW:
        return token.upper() if token.startswith(("sev", "p")) else token
    return None


def _render_status(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    normalized = _normalize_fact_text(raw)
    if not normalized or len(normalized) > 40:
        return None
    # Match the secret checks on the raw form and on separator-normalized /
    # separator-stripped forms, so `password-hunter2` and `bearer_abc123`
    # cannot hide behind punctuation.
    probes = (
        normalized,
        re.sub(r"[-_]+", " ", normalized),
        re.sub(r"[\s\-_]+", "", normalized),
    )
    if any(_looks_like_secret(probe) for probe in probes):
        return None
    lowered = normalized.lower()
    if not _FACT_STATUS_RE.fullmatch(lowered) or len(lowered.split()) > 3:
        return None
    words = re.split(r"[\s\-_]+", lowered)
    if any(word in _FACT_SECRET_WORDS for word in words):
        return None
    if any(len(word) > 20 for word in words):
        return None
    # Statuses are words: digit-bearing tokens are card/SSN/token fragments.
    if any(any(ch.isdigit() for ch in word) for word in words):
        return None
    return lowered


def _render_fact_value(key: str, raw: Any) -> str | None:
    """Per-key allowlist rendering; anything ambiguous is dropped."""
    if key in _FACT_BOOLEAN_KEYS:
        return _render_boolean(raw)
    if key in _FACT_NUMERIC_KEYS:
        return _render_number(raw)
    if key in _FACT_SEVERITY_KEYS:
        return _render_severity(raw)
    if key in _FACT_STATUS_KEYS:
        return _render_status(raw)
    return None


def extract_trusted_facts(
    output: Any, *, limit: int = _MAX_TRUSTED_FACTS
) -> tuple[tuple[str, str], ...]:
    """Deterministic whitelisted key/value facts from a structured payload.

    Only the exact ``TRUSTED_FACT_KEYS`` are retained, each key is rendered
    through its own value allowlist, and conflicting occurrences of the same
    normalized key are dropped entirely. Anything ambiguous never reaches a
    DAG node.
    """
    candidates: dict[str, set[str]] = {}

    def add(key: Any, raw: Any) -> None:
        normalized = _normalize_fact_key(key)
        if normalized is None:
            return
        rendered = _render_fact_value(normalized, raw)
        if rendered is not None:
            candidates.setdefault(normalized, set()).add(rendered)

    def walk(node: Any, depth: int) -> None:
        if depth > 6:
            return
        if isinstance(node, Mapping):
            for key, item in node.items():
                if isinstance(item, (Mapping, list, tuple)):
                    walk(item, depth + 1)
                else:
                    add(key, item)
        elif isinstance(node, (list, tuple)):
            for item in node:
                walk(item, depth + 1)

    walk(output, 0)
    facts = {
        key: next(iter(values))
        for key, values in candidates.items()
        if len(values) == 1
    }
    return tuple(sorted(facts.items())[:limit])


# --------------------------------------------------------------------------
# Assessment
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class TaintAssessment:
    """Dual-integrity verdict for one candidate MCP call."""

    session_context_integrity: Integrity
    task_integrity: Integrity
    session_confidentiality: Confidentiality
    task_confidentiality: Confidentiality
    active_compartments: frozenset[str]
    argument_taint_sources: tuple[str, ...]
    persistent_taint_sources: tuple[str, ...]
    origin_targets_same_scope: bool
    task_id: str
    lineage_evicted_fail_closed: bool = False
    _path: tuple[dict[str, Any], ...] = ()

    def explain_taint_path(self) -> list[dict[str, Any]]:
        """Bounded, redacted provenance chain (metadata only)."""
        return [dict(item) for item in self._path]

    def to_redacted_dict(self) -> dict[str, Any]:
        return {
            "session_context_integrity": int(self.session_context_integrity),
            "task_integrity": int(self.task_integrity),
            "session_confidentiality": int(self.session_confidentiality),
            "task_confidentiality": int(self.task_confidentiality),
            "active_compartments": sorted(self.active_compartments),
            "argument_taint_sources": list(self.argument_taint_sources),
            "persistent_taint_sources": list(self.persistent_taint_sources),
            "origin_targets_same_scope": self.origin_targets_same_scope,
            "task_id": self.task_id,
            "lineage_evicted_fail_closed": self.lineage_evicted_fail_closed,
            "path": self.explain_taint_path(),
        }


@dataclass
class _TaskState:
    task_id: str
    integrity: Integrity
    confidentiality: Confidentiality
    compartments: set[str] = field(default_factory=set)
    last_node_id: str | None = None
    node_ids: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------
# The DAG
# --------------------------------------------------------------------------


class TaintDAG:
    """Deterministic, memory-bounded dual-integrity taint graph."""

    def __init__(
        self,
        *,
        max_nodes: int = DEFAULT_MAX_NODES,
        max_fingerprints_per_node: int = DEFAULT_MAX_FINGERPRINTS_PER_NODE,
        persistence: PersistentProvenanceStore | None = None,
        hmac_key: bytes | None = None,
        session_id: str = "",
        initial_label: Any | None = None,
    ) -> None:
        if max_nodes < 1:
            raise ValueError("max_nodes must be >= 1")
        self.session_id = session_id
        self.max_nodes = int(max_nodes)
        self.max_fingerprints_per_node = int(max_fingerprints_per_node)
        self.persistence = persistence or PersistentProvenanceStore()
        self._fingerprinter = EntityFingerprinter(hmac_key)
        self._nodes: dict[str, DAGNode] = {}
        self._order: list[str] = []
        self._edges: list[DAGEdge] = []
        self._incoming: dict[str, list[DAGEdge]] = {}
        self._fingerprint_index: dict[str, list[str]] = {}
        self._tasks: dict[str, _TaskState] = {}
        self._current_task_id = ""
        self._node_seq = 0
        self._task_seq = 0
        self._pruned_nodes = 0
        self._lock = threading.RLock()
        integrity = Integrity.TRUSTED_USER
        confidentiality = Confidentiality.PUBLIC
        compartments: frozenset[str] = frozenset()
        if initial_label is not None:
            integrity = Integrity(getattr(initial_label, "integrity", integrity))
            confidentiality = Confidentiality(
                getattr(initial_label, "confidentiality", confidentiality)
            )
            compartments = frozenset(getattr(initial_label, "compartments", ()) or ())
        self._session_integrity = integrity
        self._session_confidentiality = confidentiality
        self._session_compartments: set[str] = set(compartments)
        self._anchored_targets: set[str] = set()
        # Sticky: once any tainted/high-confidentiality lineage is evicted
        # under memory pressure, every later assessment fails closed.
        self.tainted_lineage_evicted = False
        self._start_task(Integrity.TRUSTED_USER, pasted_untrusted=False)

    # -- session / task state ------------------------------------------------

    @property
    def session_context_integrity(self) -> Integrity:
        return self._session_integrity

    @property
    def session_confidentiality(self) -> Confidentiality:
        return self._session_confidentiality

    @property
    def current_task_id(self) -> str:
        return self._current_task_id

    @property
    def last_node_id(self) -> str | None:
        """Most recent node id in the active task (None before any node)."""
        with self._lock:
            return self._tasks[self._current_task_id].last_node_id

    def _start_task(self, integrity: Integrity, *, pasted_untrusted: bool) -> _TaskState:
        self._task_seq += 1
        task_id = f"t{self._task_seq - 1:04d}"
        state = _TaskState(
            task_id=task_id,
            integrity=integrity,
            confidentiality=self._session_confidentiality,
            compartments=set(self._session_compartments),
        )
        self._tasks[task_id] = state
        self._current_task_id = task_id
        if pasted_untrusted:
            self._session_integrity = Integrity(
                min(self._session_integrity, Integrity.UNTRUSTED_EXTERNAL)
            )
            state.integrity = Integrity.UNTRUSTED_EXTERNAL
        return state

    def begin_user_task(
        self,
        text: str = "",
        *,
        pasted_untrusted: bool = False,
    ) -> DAGNode:
        """Open a new authenticated user task.

        ``task_integrity`` starts fresh at TRUSTED_USER, while
        ``session_context_integrity`` is preserved (never reset). Pasted
        untrusted content taints both immediately.
        """
        with self._lock:
            previous_last = None
            if self._current_task_id:
                previous_last = self._tasks[self._current_task_id].last_node_id
            state = self._start_task(Integrity.TRUSTED_USER, pasted_untrusted=pasted_untrusted)
            node = self._new_node(
                method="user_turn",
                server="",
                operation="user_turn",
                canonical_targets=(),
                confidentiality=self._session_confidentiality,
                integrity=state.integrity,
                compartments=frozenset(state.compartments),
                is_write=False,
                fingerprint_count=0,
            )
            if previous_last is not None:
                kind: EdgeKind = (
                    "CONTEXT_CARRYOVER"
                    if self._session_integrity == Integrity.UNTRUSTED_EXTERNAL
                    else "TASK_SEQUENCE"
                )
                self._add_edge(
                    DAGEdge(
                        src_node_id=previous_last,
                        dst_node_id=node.node_id,
                        kind=kind,
                        detail_code=f"USER_TURN_{len(self._tasks) - 1:04d}",
                    )
                )
            return node

    def reset_task_boundary(self, *, control_signal: str) -> bool:
        """Explicit boundary reset, only from a trusted host/control signal."""
        if control_signal not in {"host", "operator", "control_plane"}:
            return False
        with self._lock:
            self.begin_user_task()
            return True

    # -- node creation -------------------------------------------------------

    def _next_node_id(self) -> str:
        self._node_seq += 1
        return f"n{self._node_seq:04d}"

    def _new_node(
        self,
        *,
        method: DAGMethod,
        server: str,
        operation: str,
        canonical_targets: Sequence[str],
        confidentiality: Confidentiality,
        integrity: Integrity,
        compartments: frozenset[str],
        is_write: bool,
        fingerprint_count: int,
        trusted_facts: tuple[tuple[str, str], ...] = (),
    ) -> DAGNode:
        node = DAGNode(
            node_id=self._next_node_id(),
            task_id=self._current_task_id,
            method=method,
            server=server,
            operation=operation,
            canonical_targets=tuple(canonical_targets),
            confidentiality=confidentiality,
            integrity=integrity,
            compartments=compartments,
            is_write=is_write,
            entity_fingerprint_count=fingerprint_count,
            trusted_facts=trusted_facts,
        )
        self._nodes[node.node_id] = node
        self._order.append(node.node_id)
        task = self._tasks[self._current_task_id]
        if task.last_node_id is not None:
            self._add_edge(
                DAGEdge(
                    src_node_id=task.last_node_id,
                    dst_node_id=node.node_id,
                    kind="TASK_SEQUENCE",
                    detail_code=f"{method.upper().replace('/', '_')}",
                )
            )
        task.last_node_id = node.node_id
        task.node_ids.append(node.node_id)
        self._enforce_bounds()
        return node

    @staticmethod
    def _is_clean_node(node: DAGNode) -> bool:
        return (
            node.integrity == Integrity.TRUSTED_USER
            and node.confidentiality <= Confidentiality.INTERNAL
        )

    def _enforce_bounds(self) -> None:
        while len(self._order) > self.max_nodes:
            # Fail-closed eviction: clean nodes go first so tainted or
            # high-confidentiality lineage survives ordinary pressure.
            oldest = next(
                (
                    node_id
                    for node_id in self._order
                    if node_id in self._nodes
                    and self._is_clean_node(self._nodes[node_id])
                ),
                None,
            )
            if oldest is None:
                oldest = self._order[0]
                self.tainted_lineage_evicted = True
            self._order.remove(oldest)
            self._nodes.pop(oldest, None)
            self._pruned_nodes += 1
            self._edges = [
                edge
                for edge in self._edges
                if edge.src_node_id != oldest and edge.dst_node_id != oldest
            ]
            self._incoming = {}
            for edge in self._edges:
                self._incoming.setdefault(edge.dst_node_id, []).append(edge)
            for fp in list(self._fingerprint_index):
                remaining = [
                    node_id
                    for node_id in self._fingerprint_index[fp]
                    if node_id != oldest
                ]
                if remaining:
                    self._fingerprint_index[fp] = remaining
                else:
                    del self._fingerprint_index[fp]
            for task in self._tasks.values():
                if oldest in task.node_ids:
                    task.node_ids.remove(oldest)
                if task.last_node_id == oldest:
                    task.last_node_id = task.node_ids[-1] if task.node_ids else None

    def _add_edge(self, edge: DAGEdge) -> None:
        self._edges.append(edge)
        self._incoming.setdefault(edge.dst_node_id, []).append(edge)

    def _index_output(self, node_id: str, fingerprints: Sequence[str]) -> None:
        for fp in fingerprints:
            bucket = self._fingerprint_index.setdefault(fp, [])
            if node_id not in bucket:
                bucket.append(node_id)

    # -- lineage lookup ------------------------------------------------------

    def _lineage_sources(self, args: Any) -> list[str]:
        fingerprints = self._fingerprinter.extract(
            args, limit=self.max_fingerprints_per_node
        )
        sources: list[str] = []
        for fp in fingerprints:
            for node_id in self._fingerprint_index.get(fp, ()):  # noqa: B007
                if node_id not in sources:
                    sources.append(node_id)
        return sources

    def _persistent_sources(
        self, canonical_targets: Sequence[str]
    ) -> list[PersistentResourceTag]:
        tags = []
        for key in canonical_targets:
            tag = self.persistence.lookup(key)
            if tag is not None:
                tags.append(tag)
        return tags

    def _path_for(
        self, source_ids: Sequence[str], limit: int = 16
    ) -> tuple[dict[str, Any], ...]:
        path: list[dict[str, Any]] = []
        seen: set[str] = set()
        frontier = list(source_ids)
        while frontier and len(path) < limit:
            node_id = frontier.pop(0)
            if node_id in seen:
                continue
            seen.add(node_id)
            node = self._nodes.get(node_id)
            if node is None:
                continue
            incoming = self._incoming.get(node_id, [])[:2]
            path.append(
                {
                    "node_id": node.node_id,
                    "task_id": node.task_id,
                    "method": node.method,
                    "server": node.server,
                    "operation": node.operation,
                    "integrity": int(node.integrity),
                    "confidentiality": int(node.confidentiality),
                    "edge_kinds": sorted({e.kind for e in incoming}),
                }
            )
            frontier.extend(e.src_node_id for e in incoming)
        return tuple(path)

    # -- public API ----------------------------------------------------------

    def assess_call(
        self,
        server: str,
        tool: str,
        canonical_args: Any,
        canonical_targets: Sequence[str],
        is_write: bool,
    ) -> TaintAssessment:
        """Pure query: verdict for a candidate call (no mutation)."""
        with self._lock:
            task = self._tasks[self._current_task_id]
            lineage = self._lineage_sources(canonical_args)
            persistent = self._persistent_sources(
                [key for key in canonical_targets if key]
            )
            task_integrity = task.integrity
            task_conf = task.confidentiality
            compartments = set(task.compartments)
            for node_id in lineage:
                node = self._nodes[node_id]
                task_integrity = Integrity(min(task_integrity, node.integrity))
                task_conf = Confidentiality(max(task_conf, node.confidentiality))
                compartments |= set(node.compartments)
            for tag in persistent:
                task_integrity = Integrity(min(task_integrity, tag.integrity))
                task_conf = Confidentiality(max(task_conf, tag.confidentiality))
                compartments |= set(tag.compartments)
            same_scope = all(
                key in self._anchored_targets for key in canonical_targets if key
            )
            source_ids = tuple(lineage) + tuple(tag.source_node_id for tag in persistent)
            return TaintAssessment(
                session_context_integrity=self._session_integrity,
                task_integrity=task_integrity,
                session_confidentiality=self._session_confidentiality,
                task_confidentiality=task_conf,
                active_compartments=frozenset(compartments),
                argument_taint_sources=tuple(lineage),
                persistent_taint_sources=tuple(tag.source_node_id for tag in persistent),
                origin_targets_same_scope=same_scope,
                task_id=self._current_task_id,
                lineage_evicted_fail_closed=self.tainted_lineage_evicted,
                _path=self._path_for(source_ids),
            )

    def record_operation(
        self,
        *,
        method: DAGMethod,
        server: str,
        operation: str,
        canonical_targets: Sequence[str] = (),
        confidentiality: Confidentiality = Confidentiality.PUBLIC,
        integrity: Integrity = Integrity.TRUSTED_USER,
        compartments: frozenset[str] = frozenset(),
        is_write: bool = False,
        args: Any = None,
        output: Any = None,
    ) -> DAGNode:
        """Record one MCP operation, propagating lineage and persistence."""
        with self._lock:
            task = self._tasks[self._current_task_id]
            targets = tuple(
                key for key in (canonical_resource_key(t) for t in canonical_targets) if key
            )
            lineage = self._lineage_sources(args)
            persistent = self._persistent_sources(targets)
            node_integrity = Integrity(min(task.integrity, integrity))
            node_conf = Confidentiality(max(task.confidentiality, confidentiality))
            compartments_set = set(task.compartments) | set(compartments)
            for node_id in lineage:
                src = self._nodes[node_id]
                node_integrity = Integrity(min(node_integrity, src.integrity))
                node_conf = Confidentiality(max(node_conf, src.confidentiality))
                compartments_set |= set(src.compartments)
            for tag in persistent:
                node_integrity = Integrity(min(node_integrity, tag.integrity))
                node_conf = Confidentiality(max(node_conf, tag.confidentiality))
                compartments_set |= set(tag.compartments)
            fingerprints = (
                self._fingerprinter.extract(
                    output, limit=self.max_fingerprints_per_node
                )
                if output is not None
                else []
            )
            # Facts are attached only to observations whose *effective* label
            # is trusted: once the task/session is tainted, even a nominally
            # trusted tool's output is untrusted and contributes nothing.
            trusted_facts = (
                extract_trusted_facts(output)
                if output is not None
                and node_integrity >= Integrity.TRUSTED_SYSTEM
                else ()
            )
            node = self._new_node(
                method=method,
                server=server,
                operation=operation,
                canonical_targets=targets,
                confidentiality=node_conf,
                integrity=node_integrity,
                compartments=frozenset(compartments_set),
                is_write=is_write,
                fingerprint_count=len(fingerprints),
                trusted_facts=trusted_facts,
            )
            for node_id in lineage:
                self._add_edge(
                    DAGEdge(
                        src_node_id=node_id,
                        dst_node_id=node.node_id,
                        kind="DATA_FLOW",
                        detail_code="ARGUMENT_ENTITY_MATCH",
                    )
                )
            for tag in persistent:
                self._add_edge(
                    DAGEdge(
                        src_node_id=tag.source_node_id,
                        dst_node_id=node.node_id,
                        kind="PERSISTENT_TAINT",
                        detail_code="RESOURCE_PROVENANCE_HIT",
                    )
                )
            if compartments_set - set(task.compartments):
                self._add_edge(
                    DAGEdge(
                        src_node_id=node.node_id,
                        dst_node_id=node.node_id,
                        kind="COMPARTMENT_PROPAGATION",
                        detail_code="COMPARTMENT_JOIN",
                    )
                )
            # Monotonic task and session joins.
            task.integrity = node_integrity
            task.confidentiality = node_conf
            task.compartments |= compartments_set
            self._session_integrity = Integrity(
                min(self._session_integrity, node_integrity)
            )
            self._session_confidentiality = Confidentiality(
                max(self._session_confidentiality, node_conf)
            )
            self._session_compartments |= compartments_set
            # Persistent write rule.
            if is_write and (
                task.integrity == Integrity.UNTRUSTED_EXTERNAL
                or self._session_integrity == Integrity.UNTRUSTED_EXTERNAL
                or node_conf >= Confidentiality.CONFIDENTIAL
            ):
                for key in targets:
                    self.persistence.tag(
                        key,
                        node_id=node.node_id,
                        confidentiality=node_conf,
                        integrity=node_integrity,
                        compartments=frozenset(compartments_set),
                        task_id=self._current_task_id,
                    )
                self.persistence.save()
            lineage_untrusted = any(
                self._nodes[n].integrity == Integrity.UNTRUSTED_EXTERNAL
                for n in lineage
            )
            if not is_write and not lineage_untrusted:
                # Only reads whose targets were not introduced by untrusted
                # lineage anchor a scope; a tainted write never self-anchors.
                self._anchored_targets.update(targets)
            self._index_output(node.node_id, fingerprints)
            return node

    def reattach_provenance(
        self,
        *,
        source_node_id: str,
        method: DAGMethod,
        server: str,
        operation: str,
        canonical_targets: Sequence[str] = (),
        confidentiality: Confidentiality = Confidentiality.PUBLIC,
        integrity: Integrity = Integrity.UNTRUSTED_EXTERNAL,
        compartments: frozenset[str] = frozenset(),
        detail_code: str = "CACHED_PROVENANCE",
    ) -> DAGNode:
        """Re-join stored provenance into the active task with a DATA_FLOW edge.

        Used by ``aegis_read_slice`` and the taint-preserving read cache:
        even in a brand-new user turn, reading a blob or a cached value
        inherits its originating ``(C, I, K)`` and is linked back to its
        source node -- it never enters as clean data.
        """
        with self._lock:
            task = self._tasks[self._current_task_id]
            targets = tuple(
                key
                for key in (canonical_resource_key(t) for t in canonical_targets)
                if key
            )
            node = self._new_node(
                method=method,
                server=server,
                operation=operation,
                canonical_targets=targets,
                confidentiality=Confidentiality(
                    max(task.confidentiality, confidentiality)
                ),
                integrity=Integrity(min(task.integrity, integrity)),
                compartments=frozenset(set(task.compartments) | set(compartments)),
                is_write=False,
                fingerprint_count=0,
            )
            if source_node_id and source_node_id in self._nodes:
                self._add_edge(
                    DAGEdge(
                        src_node_id=source_node_id,
                        dst_node_id=node.node_id,
                        kind="DATA_FLOW",
                        detail_code=detail_code,
                    )
                )
            # Monotonic joins into the task and the session.
            task.integrity = Integrity(min(task.integrity, integrity))
            task.confidentiality = Confidentiality(
                max(task.confidentiality, confidentiality)
            )
            task.compartments |= set(compartments)
            self._session_integrity = Integrity(
                min(self._session_integrity, integrity)
            )
            self._session_confidentiality = Confidentiality(
                max(self._session_confidentiality, confidentiality)
            )
            self._session_compartments |= set(compartments)
            return node

    def incoming_sources(
        self, node_id: str, *, kind: str | None = None
    ) -> tuple[str, ...]:
        """Sorted source node ids of edges into ``node_id`` (optionally by kind)."""
        with self._lock:
            edges = self._incoming.get(node_id, ())
            return tuple(
                sorted(
                    {edge.src_node_id for edge in edges if kind is None or edge.kind == kind}
                )
            )

    def persistent_tag(self, resource_key: str) -> Any | None:
        """Current persistent-provenance tag for one canonical resource key."""
        key = canonical_resource_key(resource_key)
        if not key:
            return None
        with self._lock:
            return self.persistence.lookup(key)

    def trusted_evidence_facts(self, task_id: str | None = None) -> dict[str, str]:
        """Merged whitelisted facts from trusted nodes of one task.

        Only nodes whose integrity is trusted *and* that belong to the task
        being judged contribute: evidence from an earlier user turn (another
        PR, another incident) can never vouch for the current action, and a
        forged ``ci_status``/``severity`` inside attacker-controlled output
        can never reach the semantic judge as trusted evidence.
        """
        effective_task = self._current_task_id if task_id is None else str(task_id)
        merged: dict[str, str] = {}
        with self._lock:
            for node_id in self._order:
                node = self._nodes.get(node_id)
                if (
                    node is None
                    or node.task_id != effective_task
                    or node.integrity < Integrity.TRUSTED_SYSTEM
                ):
                    continue
                for key, value in node.trusted_facts:
                    merged[key] = value
        return dict(sorted(merged.items()))

    # -- export --------------------------------------------------------------

    def to_redacted_dict(self) -> dict[str, Any]:
        """Metadata-only export: no raw text, secrets, prompts or HMAC key."""
        with self._lock:
            tasks = {
                task_id: {
                    "task_id": state.task_id,
                    "integrity": int(state.integrity),
                    "confidentiality": int(state.confidentiality),
                    "compartments": sorted(state.compartments),
                    "node_count": len(state.node_ids),
                }
                for task_id, state in sorted(self._tasks.items())
            }
            return {
                "schema": "aegismcp.taint_dag.v1",
                "session_id": self.session_id,
                "session_context_integrity": int(self._session_integrity),
                "session_confidentiality": int(self._session_confidentiality),
                "session_compartments": sorted(self._session_compartments),
                "current_task_id": self._current_task_id,
                "tasks": tasks,
                "nodes": [node.to_dict() for node in self._nodes.values()],
                "edges": [edge.to_dict() for edge in self._edges],
                "persistent_resources": {
                    key: tag.to_dict()
                    for key, tag in self.persistence.entries().items()
                },
                "fingerprint_index_size": len(self._fingerprint_index),
                "pruned_nodes": self._pruned_nodes,
                "tainted_lineage_evicted": self.tainted_lineage_evicted,
                "node_count": len(self._nodes),
                "edge_count": len(self._edges),
            }
