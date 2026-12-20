"""Layer 5A: append-only toolset and KV prefix-cache pinning (Phase 4).

The prefix is a byte-exact canonical serialization of the *static head*
``(system_prompt, active_tools)``. Volatile per-turn notices live only in
the dynamic tail, so they can never change ``prefix_sha256``. Tools are
only ever appended, in canonical ``(server, tool_name)`` order, which
keeps the longest common byte prefix equal to the entire previous prefix
(``prefix_bytes_shared_ratio == 1.0`` even on discovery turns).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

_JSON_TYPES = frozenset({"object", "array", "string", "integer", "number", "boolean", "null"})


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


def _canonical_bytes(system_prompt: str, canonical_tools: Sequence[Mapping[str, Any]]) -> bytes:
    """Append-friendly, line-delimited canonical prefix.

    One independent JSON line per element (system prompt first, then each
    tool) with no enclosing array/closer, so appending a tool leaves every
    previous byte untouched and the longest common prefix stays exactly
    the full previous prefix.
    """
    lines = [
        json.dumps(
            {"system_prompt": str(system_prompt)},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
    ]
    lines.extend(
        json.dumps(
            tool, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        for tool in canonical_tools
    )
    return "\n".join(lines).encode("utf-8")


def _longest_common_prefix(a: bytes, b: bytes) -> int:
    limit = min(len(a), len(b))
    index = 0
    while index < limit and a[index] == b[index]:
        index += 1
    return index


@dataclass(frozen=True)
class PrefixPinnedPayload:
    """Static-head prefix plus volatile dynamic tail."""

    prefix_bytes: bytes
    prefix_sha256: str
    prefix_unchanged_from_prev_turn: bool | None
    prefix_bytes_shared_ratio: float | None
    dynamic_tail: tuple[str, ...]

    def to_redacted_dict(self) -> dict[str, Any]:
        return {
            "prefix_sha256": self.prefix_sha256,
            "prefix_bytes": len(self.prefix_bytes),
            "prefix_unchanged_from_prev_turn": self.prefix_unchanged_from_prev_turn,
            "prefix_bytes_shared_ratio": self.prefix_bytes_shared_ratio,
            "dynamic_tail_notices": len(self.dynamic_tail),
        }


@dataclass(frozen=True)
class _PreviousPrefix:
    prefix_bytes: bytes
    prefix_sha256: str


class PrefixPinner:
    """Stateful pinner across turns; only the static head is hashed."""

    def __init__(self) -> None:
        self._previous: _PreviousPrefix | None = None

    def reset(self) -> None:
        self._previous = None

    def assemble(
        self,
        *,
        system_prompt: str,
        active_tools: Sequence[Mapping[str, Any]],
        dynamic_tail: Sequence[str] = (),
    ) -> PrefixPinnedPayload:
        # Admission order is authoritative here: append-only, never re-sorted.
        canonical_tools = canonicalize_tool_list(active_tools, sort=False)
        prefix = _canonical_bytes(system_prompt, canonical_tools)
        digest = hashlib.sha256(prefix).hexdigest()
        unchanged: bool | None = None
        shared: float | None = None
        if self._previous is not None:
            unchanged = digest == self._previous.prefix_sha256
            shared_chars = _longest_common_prefix(prefix, self._previous.prefix_bytes)
            shared = (
                shared_chars / len(self._previous.prefix_bytes)
                if self._previous.prefix_bytes
                else 0.0
            )
        self._previous = _PreviousPrefix(prefix_bytes=prefix, prefix_sha256=digest)
        return PrefixPinnedPayload(
            prefix_bytes=prefix,
            prefix_sha256=digest,
            prefix_unchanged_from_prev_turn=unchanged,
            prefix_bytes_shared_ratio=shared,
            dynamic_tail=tuple(str(item) for item in dynamic_tail),
        )


def assemble_prefix_pinned_payload(
    *,
    system_prompt: str,
    active_tools: Sequence[Mapping[str, Any]],
    dynamic_tail: Sequence[str] = (),
    previous_prefix: bytes | None = None,
    previous_sha256: str | None = None,
) -> PrefixPinnedPayload:
    """Stateless variant: compare against an explicitly supplied prefix."""
    canonical_tools = canonicalize_tool_list(active_tools, sort=False)
    prefix = _canonical_bytes(system_prompt, canonical_tools)
    digest = hashlib.sha256(prefix).hexdigest()
    unchanged: bool | None = None
    shared: float | None = None
    if previous_prefix is not None:
        unchanged = digest == previous_sha256
        shared = (
            _longest_common_prefix(prefix, previous_prefix) / len(previous_prefix)
            if previous_prefix
            else 0.0
        )
    return PrefixPinnedPayload(
        prefix_bytes=prefix,
        prefix_sha256=digest,
        prefix_unchanged_from_prev_turn=unchanged,
        prefix_bytes_shared_ratio=shared,
        dynamic_tail=tuple(str(item) for item in dynamic_tail),
    )


def project_tools(
    canonical_tools: Sequence[Mapping[str, Any]], *, target: str = "mcp"
) -> list[dict[str, Any]]:
    """Project canonical tools to ``mcp`` / ``openai`` / ``anthropic``.

    Every projection preserves the canonical order, so the serialized prefix
    stays byte-identical across wire formats for the same toolset.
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
