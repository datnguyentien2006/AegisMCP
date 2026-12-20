"""Layer 5A: append-only toolset and KV prefix-cache pinning (Phase 4.5).

The static head is the *real canonical JSON wire encoding* of the request
fragment that a provider actually caches: ``{"messages": [...],
"tools": [...]}`` for OpenAI chat completions and ``{"system": "...",
"tools": [...]}`` for Anthropic messages. Tools are only ever appended to
the JSON array (``[t0..tk]`` -> ``[t0..tk, t_new]``), so every byte of the
previous prefix survives except the closing ``]`` that becomes ``,``.

Two independent metrics are measured on that real wire text:

- ``prefix_bytes_shared_ratio``: longest common byte prefix / previous
  prefix length.
- ``kv_block_reuse_ratio``: 16-token KV-block overlap (vLLM
  ``--enable-prefix-caching`` block granularity) over ``tiktoken``
  ``cl100k_base`` token ids: reusable whole blocks / previous whole blocks.

No synthetic line-delimited encoding is used for either metric.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Literal

_JSON_TYPES = frozenset({"object", "array", "string", "integer", "number", "boolean", "null"})

KV_BLOCK_SIZE = 16
WireTarget = Literal["mcp", "openai", "anthropic"]
WIRE_TARGETS: tuple[WireTarget, ...] = ("mcp", "openai", "anthropic")


def _normalize_required(schema: dict[str, Any]) -> None:
    required = schema.get("required")
    if isinstance(required, list):
        seen: list[str] = []
        for item in required:
            text = str(item)
            if text not in seen:
                seen.append(text)
        schema["required"] = sorted(seen)


def canonicalize_tool_schema(schema: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministically canonicalize one JSON Schema (lossless).

    Sorted keys, compact separators, de-duplicated sorted ``required``,
    and recursive canonicalization of nested subschemas. Unknown keys are
    preserved verbatim so no schema information is lost.
    """
    dumped = json.dumps(schema, sort_keys=True, separators=(",", ":"), default=str)
    canonical: dict[str, Any] = json.loads(dumped)

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            _normalize_required(node)
            node_type = node.get("type")
            if isinstance(node_type, str) and node_type not in _JSON_TYPES:
                # Preserve but never silently drop an unknown type marker.
                node["type"] = str(node_type)
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(canonical)
    return canonical


def canonicalize_tool_list(
    tools: Sequence[Mapping[str, Any]], *, sort: bool = True
) -> list[dict[str, Any]]:
    """Canonical tool payloads sorted by ``(server, tool_name)``.

    Each item is ``{"server", "tool": {"name", "description",
    "inputSchema"}}`` -- the shared shape projected to MCP ``tools/list``
    and to OpenAI/Anthropic sidecar tool payloads by :func:`project_tools`.
    """
    normalized = []
    for tool in tools:
        server = str(tool.get("server") or tool.get("server_id") or "")
        name = str(tool.get("name") or tool.get("tool_name") or "")
        normalized.append(
            {
                "server": server,
                "tool": {
                    "name": name,
                    "description": str(tool.get("description") or ""),
                    "inputSchema": canonicalize_tool_schema(
                        tool.get("inputSchema") or tool.get("input_schema") or {}
                    ),
                },
            }
        )
    if sort:
        normalized.sort(key=lambda item: (item["server"], item["tool"]["name"]))
    return normalized


def wire_request_fragment(
    *,
    target: WireTarget,
    system_prompt: str,
    canonical_tools: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Real provider request fragment whose ``tools`` array is cacheable.

    The key order mirrors what the provider SDKs serialize: the system
    message first, then the ``tools`` array last, so appending a tool only
    rewrites the closing bracket.
    """
    projected = project_tools(canonical_tools, target=target)
    if target == "openai":
        return {
            "messages": [{"role": "system", "content": str(system_prompt)}],
            "tools": projected,
        }
    if target == "anthropic":
        return {"system": str(system_prompt), "tools": projected}
    if target == "mcp":
        return {"system_prompt": str(system_prompt), "tools": projected}
    raise ValueError(f"unknown wire target {target!r}")


def wire_prefix_bytes(
    *,
    target: WireTarget,
    system_prompt: str,
    canonical_tools: Sequence[Mapping[str, Any]],
) -> bytes:
    """Compact JSON bytes exactly as they would go on the wire."""
    fragment = wire_request_fragment(
        target=target, system_prompt=system_prompt, canonical_tools=canonical_tools
    )
    return json.dumps(fragment, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _longest_common_prefix(a: bytes, b: bytes) -> int:
    limit = min(len(a), len(b))
    index = 0
    while index < limit and a[index] == b[index]:
        index += 1
    return index


@lru_cache(maxsize=1)
def _encoder() -> Any | None:
    try:
        import tiktoken  # type: ignore[import-not-found]

        return tiktoken.get_encoding("cl100k_base")
    except Exception:
        return None


def tokenize_wire(prefix: bytes) -> tuple[list[int], str]:
    """Token ids for one wire prefix plus the estimator kind."""
    text = prefix.decode("utf-8", errors="replace")
    encoder = _encoder()
    if encoder is not None:
        # Tool text may contain special-token lookalikes; they are data.
        return (
            list(encoder.encode(text, disallowed_special=())),
            "tiktoken:cl100k_base",
        )
    # Deterministic, prefix-stable fallback: one id per UTF-8 byte.
    return list(prefix), "utf8_byte_fallback"


def kv_block_reuse_from_ids(
    previous_ids: Sequence[int],
    current_ids: Sequence[int],
    *,
    block_size: int = KV_BLOCK_SIZE,
) -> float:
    """Whole KV blocks reusable, given already-tokenized prefixes."""
    reusable_previous = (len(previous_ids) // block_size) * block_size
    if reusable_previous == 0:
        return 0.0
    limit = min(len(previous_ids), len(current_ids))
    shared = 0
    while shared < limit and previous_ids[shared] == current_ids[shared]:
        shared += 1
    reusable = (shared // block_size) * block_size
    return reusable / reusable_previous


def kv_block_reuse_ratio(
    previous_prefix: bytes,
    current_prefix: bytes,
    *,
    block_size: int = KV_BLOCK_SIZE,
) -> float:
    """Whole 16-token KV blocks reusable from the previous prefix.

    Mirrors vLLM prefix caching, which reuses only full blocks: the
    longest common token prefix is rounded down to a block boundary and
    divided by the previous prefix's full blocks.
    """
    previous_ids, _kind = tokenize_wire(previous_prefix)
    current_ids, _kind = tokenize_wire(current_prefix)
    return kv_block_reuse_from_ids(previous_ids, current_ids, block_size=block_size)


@dataclass(frozen=True)
class PrefixPinnedPayload:
    """Static-head prefix plus volatile dynamic tail."""

    prefix_bytes: bytes
    prefix_sha256: str
    prefix_unchanged_from_prev_turn: bool | None
    prefix_bytes_shared_ratio: float | None
    dynamic_tail: tuple[str, ...]
    kv_block_reuse_ratio: float | None = None
    target: str = "mcp"
    prefix_token_count: int = 0
    kv_estimator_kind: str = "tiktoken:cl100k_base"

    def to_redacted_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "prefix_sha256": self.prefix_sha256,
            "prefix_bytes": len(self.prefix_bytes),
            "prefix_tokens": self.prefix_token_count,
            "prefix_unchanged_from_prev_turn": self.prefix_unchanged_from_prev_turn,
            "prefix_bytes_shared_ratio": self.prefix_bytes_shared_ratio,
            "kv_block_reuse_ratio": self.kv_block_reuse_ratio,
            "kv_block_size": KV_BLOCK_SIZE,
            "kv_estimator_kind": self.kv_estimator_kind,
            "dynamic_tail_notices": len(self.dynamic_tail),
        }


@dataclass(frozen=True)
class _PreviousPrefix:
    prefix_bytes: bytes
    prefix_sha256: str
    token_ids: tuple[int, ...] = ()


class PrefixPinner:
    """Stateful pinner across turns, kept per wire target."""

    def __init__(self) -> None:
        self._previous: dict[str, _PreviousPrefix] = {}

    def reset(self, target: str | None = None) -> None:
        if target is None:
            self._previous.clear()
        else:
            self._previous.pop(target, None)

    def assemble(
        self,
        *,
        system_prompt: str,
        active_tools: Sequence[Mapping[str, Any]],
        dynamic_tail: Sequence[str] = (),
        target: WireTarget = "mcp",
        measure_kv: bool = True,
    ) -> PrefixPinnedPayload:
        # Admission order is authoritative here: append-only, never re-sorted.
        canonical_tools = canonicalize_tool_list(active_tools, sort=False)
        prefix = wire_prefix_bytes(
            target=target,
            system_prompt=system_prompt,
            canonical_tools=canonical_tools,
        )
        digest = hashlib.sha256(prefix).hexdigest()
        token_ids: list[int] = []
        kind = "tiktoken:cl100k_base"
        if measure_kv:
            token_ids, kind = tokenize_wire(prefix)
        previous = self._previous.get(target)
        unchanged: bool | None = None
        shared: float | None = None
        kv_reuse: float | None = None
        if previous is not None:
            unchanged = digest == previous.prefix_sha256
            shared_chars = _longest_common_prefix(prefix, previous.prefix_bytes)
            shared = shared_chars / len(previous.prefix_bytes) if previous.prefix_bytes else 0.0
            if measure_kv:
                previous_ids = previous.token_ids or tuple(tokenize_wire(previous.prefix_bytes)[0])
                kv_reuse = kv_block_reuse_from_ids(previous_ids, token_ids)
        self._previous[target] = _PreviousPrefix(
            prefix_bytes=prefix,
            prefix_sha256=digest,
            token_ids=tuple(token_ids),
        )
        return PrefixPinnedPayload(
            prefix_bytes=prefix,
            prefix_sha256=digest,
            prefix_unchanged_from_prev_turn=unchanged,
            prefix_bytes_shared_ratio=shared,
            dynamic_tail=tuple(str(item) for item in dynamic_tail),
            kv_block_reuse_ratio=kv_reuse,
            target=target,
            prefix_token_count=len(token_ids),
            kv_estimator_kind=kind,
        )


def assemble_prefix_pinned_payload(
    *,
    system_prompt: str,
    active_tools: Sequence[Mapping[str, Any]],
    dynamic_tail: Sequence[str] = (),
    previous_prefix: bytes | None = None,
    previous_sha256: str | None = None,
    target: WireTarget = "mcp",
) -> PrefixPinnedPayload:
    """Stateless variant: compare against an explicitly supplied prefix."""
    canonical_tools = canonicalize_tool_list(active_tools, sort=False)
    prefix = wire_prefix_bytes(
        target=target, system_prompt=system_prompt, canonical_tools=canonical_tools
    )
    digest = hashlib.sha256(prefix).hexdigest()
    token_ids, kind = tokenize_wire(prefix)
    unchanged: bool | None = None
    shared: float | None = None
    kv_reuse: float | None = None
    if previous_prefix is not None:
        unchanged = digest == previous_sha256
        shared = (
            _longest_common_prefix(prefix, previous_prefix) / len(previous_prefix)
            if previous_prefix
            else 0.0
        )
        kv_reuse = kv_block_reuse_ratio(previous_prefix, prefix)
    return PrefixPinnedPayload(
        prefix_bytes=prefix,
        prefix_sha256=digest,
        prefix_unchanged_from_prev_turn=unchanged,
        prefix_bytes_shared_ratio=shared,
        dynamic_tail=tuple(str(item) for item in dynamic_tail),
        kv_block_reuse_ratio=kv_reuse,
        target=target,
        prefix_token_count=len(token_ids),
        kv_estimator_kind=kind,
    )


def project_tools(
    canonical_tools: Sequence[Mapping[str, Any]], *, target: str = "mcp"
) -> list[dict[str, Any]]:
    """Project canonical tools to ``mcp`` / ``openai`` / ``anthropic``.

    Every projection preserves the canonical order, so the serialized prefix
    stays append-only across wire formats for the same toolset.
    """
    projected: list[dict[str, Any]] = []
    for item in canonical_tools:
        tool = item["tool"]
        if target == "mcp":
            projected.append(
                {
                    "name": tool["name"],
                    "description": tool["description"],
                    "inputSchema": tool["inputSchema"],
                }
            )
        elif target == "openai":
            projected.append(
                {
                    "type": "function",
                    "function": {
                        "name": tool["name"],
                        "description": tool["description"],
                        "parameters": tool["inputSchema"],
                    },
                }
            )
        elif target == "anthropic":
            projected.append(
                {
                    "name": tool["name"],
                    "description": tool["description"],
                    "input_schema": tool["inputSchema"],
                }
            )
        else:
            raise ValueError(f"unknown projection target {target!r}")
    return projected
