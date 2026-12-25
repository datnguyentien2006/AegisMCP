"""Redacting audit sink for the AegisMCP sidecar (Phase 3).

Audit events are rendered as single-line JSON, scrubbed of
secret-looking substrings, then retained in a bounded in-memory deque
and optionally appended (one line per event) to a JSONL file.

Redaction happens BEFORE serialization: the event is dumped with
mode="python", dicts/lists are walked recursively, sensitive dict
keys and string values are scrubbed, and only then is the result
serialized with json.dumps(..., default=str).  This catches JSON
key forms ({"api_key": "..."}), escaped secret forms, and short
extra secrets that a post-serialization substring pass would miss.
"""

import asyncio
import hashlib
import hmac
import json
import re
import threading
from collections import deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus

from aegismcp.core.key_manager import KeyManager, default_key_manager
from aegismcp.core.models import AuditEvent

__all__ = [
    "AuditChainError",
    "AuditVerifyIssue",
    "AuditVerifyResult",
    "RedactingAuditSink",
    "verify_audit_chain",
]

_REDACTED = "[REDACTED]"
_GEMINI_KEY_RE = re.compile(r"AIza[0-9A-Za-z_-]{20,}", re.IGNORECASE)
_BEARER_RE = re.compile(
    r"Bearer\s+(?:\"[^\"]*\"|'[^']*'|\S+)", re.IGNORECASE
)
_INTERNAL_TOKEN_RE = re.compile(
    r"(X-Aegis-[A-Za-z-]*Token\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|\S+)",
    re.IGNORECASE,
)
_API_KEY_RE = re.compile(
    r"(api[_-]?key\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|\S+)", re.IGNORECASE
)
_CREDENTIAL_KV_RE = re.compile(
    r"(password|passwd|passphrase|token|secret|credential|cookie|"
    r"private[_-]?key|api[_-]?key|authorization)\s*[:=]\s*"
    r"(?:\"[^\"]*\"|'[^']*'|\S+)",
    re.IGNORECASE,
)
_SENSITIVE_KEY_SUBSTRINGS = (
    "token",
    "tok",
    "api_key",
    "apikey",
    "api-key",
    "authorization",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "credential",
    "cookie",
    "private_key",
)


class AuditChainError(RuntimeError):
    """Raised when an existing audit file cannot be resumed safely."""


@dataclass(frozen=True)
class AuditVerifyIssue:
    """One chain-verification problem at a 1-based file line."""

    line: int
    reason: str


@dataclass(frozen=True)
class AuditVerifyResult:
    """Result of :func:`verify_audit_chain`."""

    ok: bool
    records: int
    issues: tuple[AuditVerifyIssue, ...]


_CHAIN_FIELDS = ("seq", "prev_hash", "entry_hash")

# Operator guidance appended to every resume/legacy failure: the legacy
# (chain-less or corrupt) file cannot be resumed, so it must be rotated
# aside and a fresh chain started on a new file.
_ROTATION_GUIDANCE = (
    " Move/rotate the legacy file aside and restart; "
    "a fresh chain will start on the new file."
)


def _resolve_chain_mac_key(
    *,
    key_manager: KeyManager | None = None,
    mac_key: bytes | None = None,
) -> bytes:
    if mac_key is not None:
        return bytes(mac_key)
    if key_manager is not None:
        return key_manager.derive_subkey("audit_chain_mac")
    return default_key_manager().derive_subkey("audit_chain_mac")


def _chain_entry_hash(
    mac_key: bytes, seq: int, prev_hash: str, payload: Mapping[str, Any]
) -> str:
    canonical = json.dumps(
        dict(payload), sort_keys=True, separators=(",", ":"), default=str
    )
    message = f"{seq}|{prev_hash}|{canonical}"
    return hmac.new(mac_key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def _chain_payload(record: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in record.items() if key not in _CHAIN_FIELDS}


def _verify_chain_lines(
    raw_lines: Sequence[bytes], mac_key: bytes
) -> tuple[AuditVerifyResult, int | None, str | None]:
    """Verify raw audit lines; never raises on malformed input.

    Returns the verify result plus the last valid ``(seq, entry_hash)``
    seen (for resume). Invalid UTF-8 lines and unencodable hash fields
    become malformed-record issues at their 1-based line numbers.
    """
    issues: list[AuditVerifyIssue] = []
    records = 0
    expected_seq = 0
    expected_prev = "GENESIS"
    last_seq: int | None = None
    last_entry_hash: str | None = None
    for line_number, raw_line in enumerate(raw_lines, start=1):
        if not raw_line.strip():
            issues.append(
                AuditVerifyIssue(line=line_number, reason="malformed record: empty line")
            )
            continue
        records += 1
        try:
            line = raw_line.decode("utf-8")
        except UnicodeDecodeError:
            issues.append(
                AuditVerifyIssue(
                    line=line_number, reason="malformed record: invalid UTF-8"
                )
            )
            continue
        try:
            record = json.loads(line)
        except ValueError:
            issues.append(
                AuditVerifyIssue(line=line_number, reason="malformed record: invalid JSON")
            )
            continue
        if not isinstance(record, dict):
            issues.append(
                AuditVerifyIssue(line=line_number, reason="malformed record: not an object")
            )
            continue
        seq = record.get("seq")
        prev_hash = record.get("prev_hash")
        entry_hash = record.get("entry_hash")
        if (
            isinstance(seq, bool)
            or not isinstance(seq, int)
            or not isinstance(prev_hash, str)
            or not isinstance(entry_hash, str)
        ):
            issues.append(
                AuditVerifyIssue(
                    line=line_number,
                    reason="malformed record: missing/invalid seq/prev_hash/entry_hash",
                )
            )
            continue
        try:
            entry_hash_bytes = entry_hash.encode("utf-8")
            expected_hash = _chain_entry_hash(
                mac_key, seq, prev_hash, _chain_payload(record)
            )
        except (UnicodeEncodeError, TypeError, ValueError):
            issues.append(
                AuditVerifyIssue(
                    line=line_number,
                    reason="malformed record: unencodable seq/prev_hash/entry_hash",
                )
            )
            continue
        if seq != expected_seq:
            issues.append(
                AuditVerifyIssue(
                    line=line_number,
                    reason=f"seq mismatch: expected {expected_seq}, got {seq}",
                )
            )
        if prev_hash != expected_prev:
            issues.append(
                AuditVerifyIssue(
                    line=line_number,
                    reason="prev_hash mismatch: broken chain link",
                )
            )
        if not hmac.compare_digest(expected_hash.encode("ascii"), entry_hash_bytes):
            issues.append(
                AuditVerifyIssue(
                    line=line_number,
                    reason="entry_hash mismatch: record modified or forged",
                )
            )
        expected_seq = seq + 1
        expected_prev = entry_hash
        last_seq = seq
        last_entry_hash = entry_hash
    result = AuditVerifyResult(ok=not issues, records=records, issues=tuple(issues))
    return result, last_seq, last_entry_hash


def verify_audit_chain(
    path: Path | str,
    *,
    key_manager: KeyManager | None = None,
    mac_key: bytes | None = None,
) -> AuditVerifyResult:
    """Verify seq/prev_hash/entry_hash chaining over a JSONL audit file.

    Detects modified lines (hash mismatch), deleted lines (seq gap),
    inserted/duplicated lines (seq not strictly 0..N-1), out-of-order
    ``prev_hash`` links, and malformed records (including invalid
    UTF-8), reporting exact 1-based line numbers. Malformed input
    never raises.
    """
    file_path = Path(path)
    resolved_key = _resolve_chain_mac_key(
        key_manager=key_manager, mac_key=mac_key
    )
    try:
        raw = file_path.read_bytes()
    except OSError as exc:
        return AuditVerifyResult(
            ok=False,
            records=0,
            issues=(
                AuditVerifyIssue(
                    line=0,
                    reason=f"unreadable audit file: {type(exc).__name__}",
                ),
            ),
        )
    result, _last_seq, _last_hash = _verify_chain_lines(
        raw.splitlines(), resolved_key
    )
    return result


class RedactingAuditSink:
    """In-memory + optional JSONL audit sink with secret redaction.

    Every record carries a tamper-evident hash chain: ``seq``
    (0-based monotonic), ``prev_hash`` (``"GENESIS"`` at seq 0, else
    the previous record's ``entry_hash``), and
    ``entry_hash = HMAC-SHA256(mac, f"{seq}|{prev_hash}|{canonical}")``
    over the redacted payload. On init with an existing non-empty
    file, the whole existing chain is verified and the chain resumes
    at ``seq + 1``; a legacy or corrupt file raises
    :class:`AuditChainError` (fail closed, no silent skip). Appends
    after init stay O(1).
    """

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        extra_secrets: Iterable[str] = (),
        maxlen: int = 1000,
        key_manager: KeyManager | None = None,
        mac_key: bytes | None = None,
    ) -> None:
        self._path = Path(path) if path is not None else None
        self._extra_secrets = tuple(str(secret) for secret in extra_secrets)
        self._maxlen = maxlen
        self._lines: deque[str] = deque(maxlen=maxlen)
        self._lock = asyncio.Lock()
        self._sync_lock = threading.Lock()
        self._key_manager = key_manager
        self._mac_key_explicit: bytes | None = (
            bytes(mac_key) if mac_key is not None else None
        )
        self._mac_key_resolved: bytes | None = None
        self._next_seq = 0
        self._prev_hash = "GENESIS"
        if self._path is not None:
            self._resume_from_file()

    def _get_mac_key(self) -> bytes:
        if self._mac_key_resolved is not None:
            return self._mac_key_resolved
        resolved = _resolve_chain_mac_key(
            key_manager=self._key_manager, mac_key=self._mac_key_explicit
        )
        self._mac_key_resolved = resolved
        return resolved

    def _resume_from_file(self) -> None:
        assert self._path is not None
        try:
            raw = self._path.read_bytes()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise AuditChainError(
                f"audit log unreadable: {self._path}.{_ROTATION_GUIDANCE}"
            ) from exc
        raw_lines = raw.splitlines()
        if not any(line.strip() for line in raw_lines):
            return
        result, last_seq, last_entry_hash = _verify_chain_lines(
            raw_lines, self._get_mac_key()
        )
        if not result.ok or last_seq is None or last_entry_hash is None:
            first = result.issues[0] if result.issues else None
            detail = (
                f" (first issue line {first.line}: {first.reason})"
                if first is not None
                else ""
            )
            raise AuditChainError(
                f"audit log chain verification failed: {self._path}{detail}."
                f"{_ROTATION_GUIDANCE}"
            )
        self._next_seq = last_seq + 1
        self._prev_hash = last_entry_hash

    @property
    def path(self) -> Path | None:
        """Optional JSONL file path, or None for in-memory only."""
        return self._path

    def _redact(self, text: str) -> str:
        """Redact one string value (extra secrets + secret patterns)."""
        redacted = text
        secrets_sorted = sorted(
            (s for s in self._extra_secrets if s), key=len, reverse=True
        )
        for secret in secrets_sorted:
            forms = {
                secret,
                json.dumps(secret)[1:-1],
                json.dumps(secret, ensure_ascii=False)[1:-1],
                quote_plus(secret),
                quote(secret, safe=""),
            }
            for form in sorted(forms, key=len, reverse=True):
                if form:
                    redacted = redacted.replace(form, _REDACTED)
        redacted = _GEMINI_KEY_RE.sub(_REDACTED, redacted)
        redacted = _BEARER_RE.sub("Bearer [REDACTED]", redacted)
        redacted = _INTERNAL_TOKEN_RE.sub(r"\1[REDACTED]", redacted)
        redacted = _API_KEY_RE.sub(r"\1[REDACTED]", redacted)
        redacted = _CREDENTIAL_KV_RE.sub(r"\1=[REDACTED]", redacted)
        return redacted

    def _redact_obj(self, obj: Any) -> Any:
        """Recursively redact a python-mode dump before serialization."""
        if isinstance(obj, dict):
            result: dict[Any, Any] = {}
            for key, value in obj.items():
                key_text = key if isinstance(key, str) else str(key)
                lowered = key_text.lower()
                if any(sub in lowered for sub in _SENSITIVE_KEY_SUBSTRINGS):
                    result[key] = _REDACTED
                else:
                    new_key = self._redact(key_text) if isinstance(key, str) else key
                    result[new_key] = self._redact_obj(value)
            return result
        if isinstance(obj, (list, tuple, set, frozenset)):
            return [self._redact_obj(item) for item in obj]
        if isinstance(obj, str):
            return self._redact(obj)
        return obj

    def _append_locked(self, obj: Mapping[str, Any]) -> str:
        """Encode one redacted record, append it, and advance the chain.

        Caller must hold ``self._sync_lock``; this is the single shared
        seq/prev_hash/entry_hash encode+append path for both the async
        and synchronous writers, preserving the on-disk byte contract.
        """
        seq = self._next_seq
        prev_hash = self._prev_hash
        entry_hash = _chain_entry_hash(self._get_mac_key(), seq, prev_hash, obj)
        record = dict(obj)
        record["seq"] = seq
        record["prev_hash"] = prev_hash
        record["entry_hash"] = entry_hash
        line = json.dumps(record, default=str, ensure_ascii=False)
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        self._lines.append(line)
        self._next_seq = seq + 1
        self._prev_hash = entry_hash
        return line

    def write_sync(self, event: AuditEvent) -> None:
        """Redact and record one audit event synchronously (thread-safe)."""
        obj = self._redact_obj(event.model_dump(mode="python"))
        with self._sync_lock:
            self._append_locked(obj)

    async def write(self, event: AuditEvent) -> None:
        """Redact and record one audit event (in memory and, if set, file)."""
        obj = self._redact_obj(event.model_dump(mode="python"))
        with self._sync_lock:
            self._append_locked(obj)

    async def write_many(self, events: Iterable[AuditEvent]) -> None:
        """Write a sequence of audit events in order."""
        for event in events:
            await self.write(event)

    def read_lines(self) -> list[str]:
        """Return a copy of the retained redacted JSON lines."""
        return list(self._lines)

    @staticmethod
    def summarize_events(events: Sequence[AuditEvent]) -> dict:
        """Aggregate counts by layer, decision, and reason code."""
        by_layer: dict[str, int] = {}
        by_decision: dict[str, int] = {}
        by_reason_code: dict[str, int] = {}
        for event in events:
            by_layer[event.layer] = by_layer.get(event.layer, 0) + 1
            decision_key = event.decision.value if event.decision is not None else "none"
            by_decision[decision_key] = by_decision.get(decision_key, 0) + 1
            reason_key = event.reason_code if event.reason_code is not None else "none"
            by_reason_code[reason_key] = by_reason_code.get(reason_key, 0) + 1
        return {
            "total": len(events),
            "by_layer": by_layer,
            "by_decision": by_decision,
            "by_reason_code": by_reason_code,
        }