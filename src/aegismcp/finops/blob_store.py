"""Virtual blob store for large already-vaulted tool payloads.

Oversized compacted payloads are offloaded into deterministic,
session-scoped virtual blobs (``aegis://blob/b0001``, ``b0002``, ...)
and replaced by a small pointer. Blobs are strictly session-local:
an id minted in one session never resolves in another. Grep patterns
are restricted to a literal-safe subset (no groups, classes,
backreferences or quantifiers) so no unbounded-backtracking regex
ever runs on caller input.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from typing import Any

from aegismcp.telemetry.finops_ledger import count_text_tokens

__all__ = [
    "BlobError",
    "BlobOffload",
    "BlobProvenance",
    "BlobSlice",
    "VirtualBlob",
    "VirtualBlobStore",
]

_PREVIEW_TOKENS = 350
_PREVIEW_FALLBACK_CHARS = 1400
_MAX_GREP_PATTERN_CHARS = 128
# Anything outside literals plus ".", "^", "$", spaces and "-" is unsafe:
# groups, character classes, braces, escapes and quantifiers are rejected
# outright, which makes ReDoS-style patterns impossible by construction.
_FORBIDDEN_GREP_CHARS = frozenset(
    {"(", ")", "[", "]", "{", "}", "\\", "+", "*", "?", "|", "\n", "\r", "\t"}
)

_POINTER_HINT = (
    "Use aegis_read_slice(blob_id, offset, limit, grep_pattern) "
    "to inspect specific sections."
)


class BlobError(ValueError):
    """Blob-store failure carrying a stable machine-readable reason code."""

    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


@dataclass(frozen=True)
class BlobProvenance:
    """IFC provenance carried by every blob minted from a payload."""

    source_node_id: str
    confidentiality: Any  # aegismcp.core.models.Confidentiality
    integrity: Any  # aegismcp.core.models.Integrity
    compartments: frozenset[str]
    server: str
    operation: str
    canonical_targets: tuple[str, ...] = ()


@dataclass(frozen=True)
class VirtualBlob:
    """One offloaded payload with its provenance and exact totals."""

    blob_id: str
    payload: str
    provenance: BlobProvenance
    total_chars: int
    total_lines: int
    total_tokens: int


@dataclass(frozen=True)
class BlobOffload:
    """Result of :meth:`VirtualBlobStore.maybe_offload`."""

    blob: VirtualBlob
    pointer: dict[str, Any]


@dataclass(frozen=True)
class BlobSlice:
    """One bounded read of a virtual blob."""

    blob_id: str
    text: str
    offset: int
    returned_chars: int
    total_chars: int
    grep_pattern: str | None
    truncated: bool
    provenance: BlobProvenance


def _preview_head(payload: str) -> str:
    """Roughly the first 350 cl100k_base tokens, trimmed at a line boundary."""
    text: str | None = None
    truncated = False
    try:
        import tiktoken  # type: ignore[import-not-found]

        encoding = tiktoken.get_encoding("cl100k_base")
        token_ids = encoding.encode(payload, disallowed_special=())
        truncated = len(token_ids) > _PREVIEW_TOKENS
        text = encoding.decode(token_ids[:_PREVIEW_TOKENS])
    except Exception:
        truncated = len(payload) > _PREVIEW_FALLBACK_CHARS
        text = payload[:_PREVIEW_FALLBACK_CHARS]
    if truncated and text is not None:
        last_newline = text.rfind("\n")
        if last_newline > 0:
            text = text[:last_newline]
    return text if text is not None else payload[:_PREVIEW_FALLBACK_CHARS]


def _compile_grep_pattern(grep_pattern: str) -> re.Pattern[str]:
    """Validate and compile a literal-safe grep pattern.

    Only literals, ``.``, ``^``, ``$``, spaces and ``-`` are allowed, so
    the compiled pattern can never backtrack catastrophically.
    """
    if len(grep_pattern) > _MAX_GREP_PATTERN_CHARS:
        raise BlobError("GREP_PATTERN_TOO_LONG")
    if any(char in _FORBIDDEN_GREP_CHARS for char in grep_pattern):
        raise BlobError("GREP_PATTERN_UNSAFE")
    try:
        return re.compile(grep_pattern)
    except re.error:
        raise BlobError("GREP_PATTERN_UNSAFE") from None


class VirtualBlobStore:
    """Session-scoped store of offloaded payloads with bounded slices."""

    def __init__(
        self,
        *,
        max_blobs: int = 32,
        max_blob_bytes: int = 512 * 1024,
        max_slice_chars: int = 4000,
        max_slices: int = 16,
    ) -> None:
        self._max_blobs = max_blobs
        self._max_blob_bytes = max_blob_bytes
        self._max_slice_chars = max_slice_chars
        self._max_slices = max_slices
        self._blobs: dict[str, dict[str, VirtualBlob]] = {}
        self._next_seq: dict[str, int] = {}
        self._slice_counts: dict[str, int] = {}
        self._lock = threading.Lock()

    def maybe_offload(
        self,
        session_id: str,
        payload: str,
        provenance: BlobProvenance,
        *,
        threshold_tokens: int = 1800,
    ) -> BlobOffload | None:
        """Offload ``payload`` when it exceeds ``threshold_tokens``.

        Returns ``None`` at or below the threshold (caller keeps the
        compacted text). Raises :class:`BlobError` when a store bound
        would be exceeded; a failed offload consumes no blob id.
        """
        total_tokens, _kind = count_text_tokens(payload)
        if total_tokens <= threshold_tokens:
            return None
        payload_bytes = len(payload.encode("utf-8", "surrogatepass"))
        if payload_bytes > self._max_blob_bytes:
            raise BlobError("MAX_BLOB_BYTES_EXCEEDED")
        total_chars = len(payload)
        total_lines = len(payload.splitlines()) if payload else 0
        preview_head = _preview_head(payload)
        with self._lock:
            session_blobs = self._blobs.setdefault(session_id, {})
            if len(session_blobs) >= self._max_blobs:
                raise BlobError("MAX_BLOBS_EXCEEDED")
            seq = self._next_seq.get(session_id, 1)
            self._next_seq[session_id] = seq + 1
            blob_id = f"aegis://blob/b{seq:04d}"
            blob = VirtualBlob(
                blob_id=blob_id,
                payload=payload,
                provenance=provenance,
                total_chars=total_chars,
                total_lines=total_lines,
                total_tokens=total_tokens,
            )
            session_blobs[blob_id] = blob
        pointer: dict[str, Any] = {
            "aegis_blob_pointer": blob_id,
            "total_tokens": total_tokens,
            "total_lines": total_lines,
            "total_chars": total_chars,
            "preview_head": preview_head,
            "hint": _POINTER_HINT,
        }
        return BlobOffload(blob=blob, pointer=pointer)

    def read_slice(
        self,
        session_id: str,
        blob_id: str,
        offset: int = 0,
        limit: int = 2000,
        grep_pattern: str | None = None,
    ) -> BlobSlice:
        """Read a bounded char slice of a session-local blob.

        ``grep_pattern`` (literal-safe) first filters the blob's lines;
        ``offset``/``limit`` then slice the filtered text (or the raw
        payload when no pattern is given). With ``offset=0`` and a grep
        pattern, the window is centred on the first match so a match deep
        inside a single-line JSON payload is still returned. Returned text
        is capped at ``max_slice_chars`` and each session may take at most
        ``max_slices`` successful slices.
        """
        if offset < 0:
            raise BlobError("INVALID_OFFSET")
        if limit < 1:
            raise BlobError("INVALID_LIMIT")
        compiled = _compile_grep_pattern(grep_pattern) if grep_pattern is not None else None
        with self._lock:
            blob = self._blobs.get(session_id, {}).get(blob_id)
            if blob is None:
                raise BlobError("BLOB_NOT_FOUND")
            slice_count = self._slice_counts.get(session_id, 0)
            if slice_count >= self._max_slices:
                raise BlobError("MAX_SLICES_EXCEEDED")
            self._slice_counts[session_id] = slice_count + 1
        if compiled is not None:
            matched = [
                line for line in blob.payload.splitlines() if compiled.search(line)
            ]
            candidate = "\n".join(matched)
        else:
            candidate = blob.payload
        effective_limit = max(0, min(limit, self._max_slice_chars))
        if compiled is not None and offset == 0 and len(candidate) > effective_limit:
            first = compiled.search(candidate)
            if first is not None and first.start() >= effective_limit:
                offset = max(0, first.start() - effective_limit // 2)
        text = candidate[offset : offset + effective_limit]
        truncated = offset + len(text) < len(candidate)
        return BlobSlice(
            blob_id=blob.blob_id,
            text=text,
            offset=offset,
            returned_chars=len(text),
            total_chars=blob.total_chars,
            grep_pattern=grep_pattern,
            truncated=truncated,
            provenance=blob.provenance,
        )

    def blob(self, session_id: str, blob_id: str) -> VirtualBlob | None:
        """Return a session-local blob, or ``None`` when it is not visible."""
        with self._lock:
            return self._blobs.get(session_id, {}).get(blob_id)

    def stats(self, session_id: str) -> dict[str, int]:
        """Aggregate counts for one session (zeros for unknown sessions)."""
        with self._lock:
            session_blobs = list(self._blobs.get(session_id, {}).values())
            return {
                "blobs": len(session_blobs),
                "slices": self._slice_counts.get(session_id, 0),
                "total_chars": sum(item.total_chars for item in session_blobs),
                "total_lines": sum(item.total_lines for item in session_blobs),
                "total_tokens": sum(item.total_tokens for item in session_blobs),
            }
