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
import json
import re
from collections import deque
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus

from aegismcp.core.models import AuditEvent

__all__ = ["RedactingAuditSink"]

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


class RedactingAuditSink:
    """In-memory + optional JSONL audit sink with secret redaction."""

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        extra_secrets: Iterable[str] = (),
        maxlen: int = 1000,
    ) -> None:
        self._path = Path(path) if path is not None else None
        self._extra_secrets = tuple(str(secret) for secret in extra_secrets)
        self._maxlen = maxlen
        self._lines: deque[str] = deque(maxlen=maxlen)
        self._lock = asyncio.Lock()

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

    async def write(self, event: AuditEvent) -> None:
        """Redact and record one audit event (in memory and, if set, file)."""
        obj = self._redact_obj(event.model_dump(mode="python"))
        line = json.dumps(obj, default=str, ensure_ascii=False)
        async with self._lock:
            self._lines.append(line)
            if self._path is not None:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                with self._path.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")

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