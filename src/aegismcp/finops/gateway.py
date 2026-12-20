"""Layer 5A gateway state: per-session toolset, discovery and prefix pinning.

This is the runtime bridge between the pure :mod:`tool_pruner` /
:mod:`prefix_pinning` primitives and the rest of AegisMCP:

- ``AegisEngine`` delegates L5 operations here so a single session shares
  one append-only toolset across every MCP bridge and the LLM sidecar.
- On the MCP-manifest path only L1-verified, non-quarantined and
  non-revoked tools enter the index, so ``aegis_discover_tools`` cannot
  surface a tool that L1 rejected. The sidecar payload path has no MCP
  manifest to verify; it refuses any name already known to be
  quarantined or revoked, but otherwise trusts the operator-supplied
  payload tool list (it is still subject to L2-L4 at call time).
- Discovery and prefix assembly are measured with
  ``GatewayLatencySpan.measure_layer`` and folded into the
  :class:`~aegismcp.telemetry.finops_ledger.FinOpsLedger`.
"""

from __future__ import annotations

import copy
import json
import statistics
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from aegismcp.finops.prefix_pinning import (
    PrefixPinnedPayload,
    PrefixPinner,
    canonicalize_tool_list,
    canonicalize_tool_schema,
    project_tools,
)
from aegismcp.finops.tool_pruner import (
    DISCOVER_TOOL_SCHEMA,
    AppendOnlySessionToolset,
    DiscoveryResult,
    ToolCatalogIndex,
    ToolDescriptor,
)
from aegismcp.telemetry.finops_ledger import (
    FinOpsLedger,
    GatewayLatencySpan,
    count_text_tokens,
)

_MAX_DISCOVERY_RESULTS = 32


def _schema_tokens(tools: Sequence[ToolDescriptor]) -> int:
    """cl100k token count of the MCP tools/list projection."""
    canonical = canonicalize_tool_list([tool.to_mcp_dict() for tool in tools], sort=False)
    payload = json.dumps(
        {"tools": project_tools(canonical, target="mcp")},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    count, _kind = count_text_tokens(payload)
    return count


def _meta_schema() -> dict[str, Any]:
    """Canonical, freshly copied meta-tool schema (never shared mutable)."""
    return canonicalize_tool_schema(copy.deepcopy(DISCOVER_TOOL_SCHEMA["inputSchema"]))


def _meta_tool_entry(target: str) -> dict[str, Any]:
    """The fixed discovery meta-tool in one wire format."""
    meta = DISCOVER_TOOL_SCHEMA
    schema = _meta_schema()
    if target == "openai":
        return {
            "type": "function",
            "function": {
                "name": meta["name"],
                "description": meta["description"],
                "parameters": schema,
            },
        }
    if target == "anthropic":
        return {
            "name": meta["name"],
            "description": meta["description"],
            "input_schema": schema,
        }
    return {
        "name": meta["name"],
        "description": meta["description"],
        "inputSchema": schema,
    }


def _meta_tool_descriptor() -> dict[str, Any]:
    """The meta-tool in the shared canonical tool-entry shape."""
    return {
        "server": "gateway",
        "name": DISCOVER_TOOL_SCHEMA["name"],
        "description": DISCOVER_TOOL_SCHEMA["description"],
        "inputSchema": _meta_schema(),
    }


def _evict_payload_twins(
    state: _SessionFinOpsState, name: str, *, keep_key: tuple[str, str]
) -> None:
    """Quarantine same-name payload-only twins of a rejected MCP tool."""
    for other in [
        key
        for key in state.registered
        if key[1] == name and key != keep_key and key in state.payload_only
    ]:
        state.registered.pop(other, None)
        state.payload_only.discard(other)
        state.quarantined.add(other)
        state.revoked.add(other)


@dataclass
class _SessionFinOpsState:
    registered: dict[tuple[str, str], ToolDescriptor] = field(default_factory=dict)
    quarantined: set[tuple[str, str]] = field(default_factory=set)
    revoked: set[tuple[str, str]] = field(default_factory=set)
    toolset: AppendOnlySessionToolset | None = None
    initialized: bool = False
    starter_admitted: bool = False
    initial_query: str | None = None
    # Tools seen only in an LLM payload (never L1-verified): usable for that
    # payload's projection, never returned by the MCP discovery meta-tool.
    payload_only: set[tuple[str, str]] = field(default_factory=set)
    pinners: dict[str, PrefixPinner] = field(default_factory=dict)
    last_payloads: dict[str, PrefixPinnedPayload] = field(default_factory=dict)
    prefix_ratios: list[float] = field(default_factory=list)
    kv_ratios: list[float] = field(default_factory=list)
    # Per-turn accounting is cached: schema tokenization is the expensive
    # part and the toolset only changes on registration or discovery.
    unpruned_schema_tokens: int | None = None
    exposed_schema_tokens: int | None = None
    exposed_schema_count: int = -1


class FinOpsGateway:
    """Per-session Layer 5A state, enabled only for ``v2_pruning``/``v2_full``."""

    def __init__(
        self,
        policy: Any,
        *,
        ledger: FinOpsLedger | None = None,
    ) -> None:
        self.policy = policy
        self.ledger = ledger
        self._sessions: dict[str, _SessionFinOpsState] = {}
        self._lock = threading.RLock()

    # -- mode ---------------------------------------------------------------
    @property
    def enabled(self) -> bool:
        return str(getattr(self.policy, "effective_finops_mode", "off")) in {
            "v2_pruning",
            "v2_full",
        }

    @property
    def max_active_tools(self) -> int:
        return int(self.policy.finops.max_active_tools)

    @property
    def max_discoveries(self) -> int:
        return int(self.policy.finops.max_discoveries_per_session)

    @property
    def starter_top_k(self) -> int:
        return int(self.policy.finops.starter_top_k)

    @property
    def discovery_top_k(self) -> int:
        return int(self.policy.finops.discovery_top_k)

    # -- session state ------------------------------------------------------
    def _state(self, session_id: str) -> _SessionFinOpsState:
        with self._lock:
            return self._sessions.setdefault(session_id, _SessionFinOpsState())

    def reset_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def _rebuild_toolset(self, state: _SessionFinOpsState) -> None:
        verified = [
            tool
            for key, tool in sorted(state.registered.items())
            if key not in state.quarantined and key not in state.revoked
        ]
        index = ToolCatalogIndex(
            verified,
            cluster_boost=float(self.policy.finops.server_cluster_boost),
        )
        previous_active: list[ToolDescriptor] = []
        discovery_calls = 0
        if state.toolset is not None:
            previous_active = state.toolset.active_tools()
            discovery_calls = state.toolset.discovery_calls
        state.toolset = AppendOnlySessionToolset(
            index,
            max_discoveries=self.max_discoveries,
            max_active_tools=self.max_active_tools,
            default_starter_k=self.starter_top_k,
        )
        state.toolset.adopt_active(previous_active, discovery_calls=discovery_calls)
        state.unpruned_schema_tokens = None
        state.exposed_schema_tokens = None
        state.exposed_schema_count = -1

    def register_server_tools(
        self,
        session_id: str,
        server_id: str,
        presented: Sequence[Any],
        accepted: Sequence[Any],
    ) -> None:
        """Record one server's L1 outcome; quarantined tools never enter.

        ``presented``/``accepted`` are ``ToolSchemaDescriptor``-like objects
        with ``tool_name``, ``description`` and ``input_schema``. A tool that
        was pinned before but is no longer accepted is revoked (rug-pull).
        """
        with self._lock:
            state = self._state(session_id)
            accepted_names = {
                str(getattr(tool, "tool_name", "")) for tool in accepted or ()
            }
            seen: set[str] = set()
            reaccepted: list[ToolDescriptor] = []
            for descriptor in presented or ():
                name = str(getattr(descriptor, "tool_name", ""))
                if not name:
                    continue
                seen.add(name)
                key = (server_id, name)
                if name == DISCOVER_TOOL_SCHEMA["name"]:
                    # The discovery meta-tool is a fixed gateway slot: an
                    # upstream server may never squat its name.
                    state.quarantined.add(key)
                    state.revoked.add(key)
                    continue
                if name in accepted_names:
                    was_revoked = key in state.revoked
                    # An L1-verified MCP tool supersedes any payload-only
                    # twin of the same name (reverse registration order
                    # included), so payload projection can never emit two
                    # entries with one name.
                    twin_keys = [
                        other
                        for other in list(state.registered)
                        if other[1] == name
                        and other != key
                        and other in state.payload_only
                    ]
                    twin_was_active = any(
                        state.toolset is not None
                        and state.toolset.is_active(*other)
                        for other in twin_keys
                    )
                    for other in twin_keys:
                        state.registered.pop(other, None)
                        state.payload_only.discard(other)
                        state.quarantined.discard(other)
                        state.revoked.discard(other)
                    state.quarantined.discard(key)
                    state.revoked.discard(key)
                    state.payload_only.discard(key)
                    tool = ToolDescriptor(
                        server=server_id,
                        name=name,
                        description=str(getattr(descriptor, "description", "") or ""),
                        input_schema=dict(getattr(descriptor, "input_schema", {}) or {}),
                    )
                    state.registered[key] = tool
                    if was_revoked or twin_was_active:
                        reaccepted.append(tool)
                else:
                    # A definitive L1 rejection is sticky: the tool is not
                    # exposed again until L1 itself re-accepts it. Any
                    # payload-only twin of the same name is evicted too, so
                    # the outcome never depends on registration order.
                    state.quarantined.add(key)
                    state.revoked.add(key)
                    _evict_payload_twins(state, name, keep_key=key)
            for key in [key for key in state.registered if key[0] == server_id]:
                if key[1] not in seen:
                    state.revoked.add(key)
                    _evict_payload_twins(state, key[1], keep_key=key)
            self._rebuild_toolset(state)
            # A tool L1 re-accepted after a rug-pull returns at the tail
            # (the prefix already changed when it was revoked).
            for tool in reaccepted:
                state.toolset.admit(tool)

    def begin_turn(self, session_id: str, user_text: str) -> None:
        with self._lock:
            state = self._state(session_id)
            if user_text:
                state.initial_query = user_text

    def _ensure_initialized(self, state: _SessionFinOpsState) -> bool:
        """Initialize pinned-only, then append the first query's starter set.

        A tools/list may arrive before any user turn: exposing every
        registered tool then shrinking on the first turn would violate
        append-only. Pinned tools are admitted first, and the starter Top-K
        is appended later when the first query exists.
        """
        if state.toolset is None:
            return False
        if not state.initialized:
            state.toolset.initialize_session(
                None,
                always_pinned=tuple(self.policy.finops.always_pinned_tools),
                top_k=self.starter_top_k,
            )
            state.initialized = True
        if state.initial_query and not state.starter_admitted:
            state.toolset.admit_starter(
                state.initial_query, top_k=self.starter_top_k
            )
            state.starter_admitted = True
        return True

    def visible_tools(
        self, session_id: str, server_id: str | None = None
    ) -> list[ToolDescriptor]:
        with self._lock:
            state = self._state(session_id)
            self._ensure_initialized(state)
            tools = self.visible_tools_for_state(state)
            if server_id is not None:
                tools = [tool for tool in tools if tool.server == server_id]
            return tools

    def project_tools_list(self, session_id: str, server_id: str) -> list[dict[str, Any]]:
        """MCP tools/list projection: meta-tool first, then active tools.

        The discovery meta-tool occupies a fixed head slot so that appending
        discovered tools can never shift it (strict prefix invariant).
        """
        with self._lock:
            state = self._state(session_id)
            self._ensure_initialized(state)
            tools = [
                tool
                for tool in self.visible_tools_for_state(state)
                if tool.server == server_id
                and (tool.server, tool.name) not in state.payload_only
                and tool.name != DISCOVER_TOOL_SCHEMA["name"]
            ]
        projected = [_meta_tool_entry("mcp")]
        projected.extend(
            {
                "name": tool.name,
                "description": tool.description,
                "inputSchema": copy.deepcopy(dict(tool.input_schema)),
            }
            for tool in tools
        )
        return projected

    def register_payload_tools(self, session_id: str, tools: Sequence[ToolDescriptor]) -> None:
        """Register tools seen in an LLM wire payload (sidecar path).

        Names already known from an MCP manifest keep their real server
        attribution; only genuinely new names are added under the
        payload's synthetic server id. A name already quarantined or
        revoked in this session is never re-registered from a payload.
        """
        with self._lock:
            state = self._state(session_id)
            known_names = {name for _server, name in state.registered}
            blocked_names = {name for _server, name in state.quarantined} | {
                name for _server, name in state.revoked
            }
            changed = False
            for tool in tools:
                if tool.name == DISCOVER_TOOL_SCHEMA["name"]:
                    continue  # the meta-tool is a fixed slot, never an entry
                if tool.name in known_names or tool.name in blocked_names:
                    continue
                state.registered[tool.key] = tool
                state.payload_only.add(tool.key)
                known_names.add(tool.name)
                changed = True
            if changed:
                self._rebuild_toolset(state)

    def project_payload_tools(
        self,
        session_id: str,
        *,
        target: str,
        available_names: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Project the visible toolset (+ meta-tool) into a wire payload.

        ``available_names`` restricts the projection to tools the caller
        actually sent, so the gateway never adds a tool from another
        transport into this payload.
        """
        with self._lock:
            state = self._state(session_id)
            self._ensure_initialized(state)
            tools = self.visible_tools_for_state(state)
            if available_names is not None:
                names = set(available_names)
                tools = [tool for tool in tools if tool.name in names]
        seen_names: set[str] = set()
        unique_tools: list[ToolDescriptor] = []
        for tool in tools:
            if tool.name == DISCOVER_TOOL_SCHEMA["name"] or tool.name in seen_names:
                continue
            seen_names.add(tool.name)
            unique_tools.append(tool)
        canonical = canonicalize_tool_list(
            [tool.to_mcp_dict() for tool in unique_tools], sort=False
        )
        projected = [_meta_tool_entry(target)]
        projected.extend(project_tools(canonical, target=target))
        return projected

    def handle_discovery(self, session_id: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        """Run one intercepted ``aegis_discover_tools`` call."""
        with self._lock:
            state = self._state(session_id)
            self._ensure_initialized(state)
            if state.toolset is None:
                return {
                    "admitted": [],
                    "rejected_reason": "NO_VERIFIED_TOOLS",
                    "active_count": 0,
                    "discovery_calls": 0,
                }
            query = str(arguments.get("query") or "")
            raw_filter = arguments.get("server_filter")
            server_filter = str(raw_filter) if raw_filter else None
            try:
                requested_k = int(arguments.get("top_k") or self.discovery_top_k)
            except (TypeError, ValueError):
                requested_k = self.discovery_top_k
            top_k = max(1, min(requested_k, self.discovery_top_k, _MAX_DISCOVERY_RESULTS))
            before_calls = state.toolset.discovery_calls
            span = GatewayLatencySpan()
            with span.measure_layer("l5_ms"):
                # Payload-only tools are never MCP-discoverable.
                result: DiscoveryResult = state.toolset.discover_tools(
                    query,
                    server_filter=server_filter,
                    top_k=top_k,
                    exclude=sorted(state.payload_only),
                )
            latency = span.to_turn_latency()
            self._record(
                state,
                discovery_calls=max(0, result.discovery_calls - before_calls),
                latency=latency,
            )
        return {
            "admitted": [
                {
                    "server": tool.server,
                    "name": tool.name,
                    "description": tool.description,
                }
                for tool in result.admitted
            ],
            "rejected_reason": result.rejected_reason,
            "active_count": result.active_count,
            "discovery_calls": result.discovery_calls,
            "max_discoveries": self.max_discoveries,
            "max_active_tools": self.max_active_tools,
        }

    def is_tool_active(self, session_id: str, server_id: str, tool_name: str) -> bool:
        """Whether a tool is currently exposed (L1-clean + admitted)."""
        with self._lock:
            state = self._state(session_id)
            if (server_id, tool_name) in state.quarantined:
                return False
            if (server_id, tool_name) in state.revoked:
                return False
            self._ensure_initialized(state)
            if state.toolset is None:
                return (server_id, tool_name) in state.registered
            return state.toolset.is_active(server_id, tool_name)

    def assemble(
        self,
        session_id: str,
        *,
        target: str,
        system_prompt: str,
        active_tools: Sequence[Mapping[str, Any]] | None = None,
        dynamic_tail: Sequence[str] = (),
        available_names: Sequence[str] | None = None,
    ) -> PrefixPinnedPayload:
        """Build the pinned static head for one wire target and record it."""
        with self._lock:
            state = self._state(session_id)
            self._ensure_initialized(state)
            if active_tools is None:
                tools = self.visible_tools_for_state(state)
                if available_names is not None:
                    names = set(available_names)
                    tools = [tool for tool in tools if tool.name in names]
                entries = [tool.to_mcp_dict() for tool in tools]
            else:
                entries = []
                seen_keys: set[tuple[str, str]] = set()
                for entry in active_tools:
                    entry_key = (
                        str(entry.get("server") or entry.get("server_id") or ""),
                        str(entry.get("name") or entry.get("tool_name") or ""),
                    )
                    if entry_key[1] == DISCOVER_TOOL_SCHEMA["name"]:
                        continue
                    if entry_key in seen_keys:
                        continue
                    seen_keys.add(entry_key)
                    entries.append(dict(entry))
            # Meta-tool first: the measured prefix is exactly the projected
            # payload (same order, same entries, no duplicate meta-tool).
            active_tools = [_meta_tool_descriptor()] + entries
            pinner = state.pinners.setdefault(str(target), PrefixPinner())
            span = GatewayLatencySpan()
            with span.measure_layer("l5_ms"):
                payload = pinner.assemble(
                    system_prompt=system_prompt,
                    active_tools=active_tools,
                    dynamic_tail=dynamic_tail,
                    target=target,  # type: ignore[arg-type]
                )
            state.last_payloads[str(target)] = payload
            if payload.prefix_bytes_shared_ratio is not None:
                state.prefix_ratios.append(payload.prefix_bytes_shared_ratio)
            if payload.kv_block_reuse_ratio is not None:
                state.kv_ratios.append(payload.kv_block_reuse_ratio)
            self._record(state, latency=span.to_turn_latency(), payload=payload)
            return payload

    # -- accounting ---------------------------------------------------------
    def _record(
        self,
        state: _SessionFinOpsState,
        *,
        discovery_calls: int = 0,
        latency: Any | None = None,
        payload: PrefixPinnedPayload | None = None,
    ) -> None:
        if self.ledger is None:
            return
        exposed = self.visible_tools_for_state(state)
        if state.unpruned_schema_tokens is None:
            state.unpruned_schema_tokens = _schema_tokens(
                list(state.registered.values())
            )
        if len(exposed) != state.exposed_schema_count:
            state.exposed_schema_tokens = _schema_tokens(exposed)
            state.exposed_schema_count = len(exposed)
        self.ledger.record_pruning(
            tool_schema_tokens_unpruned=state.unpruned_schema_tokens,
            tool_schema_tokens_pruned=state.exposed_schema_tokens or 0,
            tools_total=len(state.registered),
            tools_exposed=len(exposed),
            discovery_calls=discovery_calls,
            prefix_bytes_shared_ratio=(
                payload.prefix_bytes_shared_ratio if payload is not None else None
            ),
            kv_block_reuse_ratio=(
                payload.kv_block_reuse_ratio if payload is not None else None
            ),
            latency=latency,
        )

    def visible_tools_for_state(self, state: _SessionFinOpsState) -> list[ToolDescriptor]:
        if not state.initialized or state.toolset is None:
            return [
                tool
                for key, tool in sorted(state.registered.items())
                if key not in state.quarantined and key not in state.revoked
            ]
        return [
            tool
            for tool in state.toolset.active_tools()
            if (tool.server, tool.name) not in state.revoked
            and (tool.server, tool.name) not in state.quarantined
        ]

    def metrics(self, session_id: str) -> dict[str, Any]:
        """Redacted Layer 5A metrics for one session (numbers only)."""
        with self._lock:
            state = self._state(session_id)
            self._ensure_initialized(state)
            exposed = self.visible_tools_for_state(state)
            if state.unpruned_schema_tokens is None:
                state.unpruned_schema_tokens = _schema_tokens(
                    list(state.registered.values())
                )
            if state.exposed_schema_count != len(exposed):
                state.exposed_schema_tokens = _schema_tokens(exposed)
                state.exposed_schema_count = len(exposed)
            unpruned_tokens = state.unpruned_schema_tokens
            pruned_tokens = state.exposed_schema_tokens or 0
            discovery_calls = (
                state.toolset.discovery_calls if state.toolset is not None else 0
            )
        return {
            "tools_total": len(state.registered),
            "tools_exposed": len(exposed),
            "discovery_calls": discovery_calls,
            "tool_schema_tokens_unpruned": unpruned_tokens,
            "tool_schema_tokens_pruned": pruned_tokens,
            "prefix_bytes_shared_ratio": (
                statistics.fmean(state.prefix_ratios) if state.prefix_ratios else None
            ),
            "kv_block_reuse_ratio": (
                statistics.fmean(state.kv_ratios) if state.kv_ratios else None
            ),
        }


__all__ = ["FinOpsGateway"]
