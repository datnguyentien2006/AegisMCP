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

from aegismcp.finops.blob_store import (
    BlobError,
    BlobOffload,
    BlobProvenance,
    BlobSlice,
    VirtualBlobStore,
)
from aegismcp.finops.prefix_pinning import (
    PrefixPinnedPayload,
    PrefixPinner,
    canonicalize_tool_list,
    canonicalize_tool_schema,
    project_tools,
)
from aegismcp.finops.read_cache import CacheLookup, TaintPreservingReadCache
from aegismcp.finops.response_compactor import compact_payload
from aegismcp.finops.smart_breaker import BreakerDecision, SmartLoopBreaker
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


READ_SLICE_TOOL_NAME = "aegis_read_slice"

READ_SLICE_TOOL_SCHEMA: dict[str, Any] = {
    "name": READ_SLICE_TOOL_NAME,
    "description": (
        "Read a bounded slice of a virtualized tool-output blob. "
        "Read-only gateway meta-tool; never forwarded to child servers."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "blob_id": {
                "type": "string",
                "description": "Blob pointer, e.g. aegis://blob/b0001.",
            },
            "offset": {"type": "integer", "default": 0},
            "limit": {"type": "integer", "default": 2000},
            "grep_pattern": {
                "type": "string",
                "description": (
                    "Optional literal/simple line filter (max 128 chars)."
                ),
            },
        },
        "required": ["blob_id"],
    },
}


def _meta_schema(schema: Mapping[str, Any]) -> dict[str, Any]:
    """Canonical, freshly copied meta-tool schema (never shared mutable)."""
    return canonicalize_tool_schema(copy.deepcopy(dict(schema["inputSchema"])))


def _meta_tool_entry(schema: Mapping[str, Any], target: str) -> dict[str, Any]:
    """One fixed gateway meta-tool in one wire format."""
    meta = schema
    schema_payload = _meta_schema(schema)
    if target == "openai":
        return {
            "type": "function",
            "function": {
                "name": meta["name"],
                "description": meta["description"],
                "parameters": schema_payload,
            },
        }
    if target == "anthropic":
        return {
            "name": meta["name"],
            "description": meta["description"],
            "input_schema": schema_payload,
        }
    return {
        "name": meta["name"],
        "description": meta["description"],
        "inputSchema": schema_payload,
    }


def _meta_tool_descriptor(schema: Mapping[str, Any]) -> dict[str, Any]:
    """One meta-tool in the shared canonical tool-entry shape."""
    return {
        "server": "gateway",
        "name": schema["name"],
        "description": schema["description"],
        "inputSchema": _meta_schema(schema),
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
    # L5A trusted-intent anchoring: set from the user turn text at
    # begin_turn (never from model-supplied discovery arguments).
    trusted_user_intent: str | None = None
    context_tainted: bool = False
    l5a_steering_suppressed_total: int = 0
    # Tools seen only in an LLM payload (never L1-verified): usable for that
    # payload's projection, never returned by the MCP discovery meta-tool.
    payload_only: set[tuple[str, str]] = field(default_factory=set)
    pinners: dict[str, PrefixPinner] = field(default_factory=dict)
    last_payloads: dict[str, PrefixPinnedPayload] = field(default_factory=dict)
    prefix_ratios: list[float] = field(default_factory=list)
    kv_ratios: list[float] = field(default_factory=list)
    # -- Layer 5B state -----------------------------------------------------
    blob_store: VirtualBlobStore | None = None
    read_cache: TaintPreservingReadCache | None = None
    breaker: SmartLoopBreaker | None = None
    breaker_calls_recorded: int = 0
    resource_revisions: dict[str, int] = field(default_factory=dict)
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

    @property
    def l5b_enabled(self) -> bool:
        """Layer 5B runs only under the explicit ``v2_full`` mode."""
        return self.enabled and str(
            getattr(self.policy, "effective_finops_mode", "off")
        ) == "v2_full"

    @property
    def meta_schemas(self) -> tuple[Mapping[str, Any], ...]:
        """Fixed gateway meta-tool slots, in stable head order."""
        if self.l5b_enabled:
            return (DISCOVER_TOOL_SCHEMA, READ_SLICE_TOOL_SCHEMA)
        return (DISCOVER_TOOL_SCHEMA,)

    @property
    def meta_names(self) -> frozenset[str]:
        return frozenset(str(schema["name"]) for schema in self.meta_schemas)

    def _l5b(self, state: _SessionFinOpsState) -> _SessionFinOpsState | None:
        """Lazily create the Layer 5B components for one session."""
        if not self.l5b_enabled:
            return None
        if state.blob_store is None:
            config = self.policy.finops
            state.blob_store = VirtualBlobStore(
                max_blobs=int(config.max_blobs_per_session),
                max_blob_bytes=int(config.max_blob_bytes),
                max_slice_chars=int(config.max_slice_chars),
                max_slices=int(config.max_slices_per_session),
            )
            state.read_cache = TaintPreservingReadCache(
                self.policy,
                ttl_seconds=float(config.read_cache_ttl_seconds),
                max_entries=int(config.read_cache_max_entries),
            )
            state.breaker = SmartLoopBreaker(
                max_tool_calls_per_turn=int(config.max_tool_calls_per_turn)
            )
        return state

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
        # Per-tool policy risk tiers for least-privilege discovery gating;
        # any lookup failure falls back to the sceptical default tier.
        risk_tiers: dict[tuple[str, str], str] = {}
        get_tool_rule = getattr(self.policy, "get_tool_rule", None)
        for tool in verified:
            tier = "medium_external"
            if callable(get_tool_rule):
                try:
                    rule = get_tool_rule(tool.server, tool.name)
                    if rule is not None:
                        tier = str(rule.effective_risk_tier)
                except Exception:
                    tier = "medium_external"
            risk_tiers[tool.key] = tier
        index = ToolCatalogIndex(
            verified,
            cluster_boost=float(self.policy.finops.server_cluster_boost),
            risk_tiers=risk_tiers,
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
                if name in self.meta_names:
                    # Gateway meta-tools are fixed slots: an upstream server
                    # may never squat their names.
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

    def begin_turn(
        self, session_id: str, user_text: str, *, context_tainted: bool = False
    ) -> None:
        with self._lock:
            state = self._state(session_id)
            if user_text:
                state.initial_query = user_text
                state.trusted_user_intent = user_text
            state.context_tainted = bool(context_tainted)

    def set_context_tainted(self, session_id: str, tainted: bool) -> None:
        """Set the taint flag for one session (cross-track contract).

        Updates ``context_tainted`` for an existing session; an unknown
        session gets a minimal state (``trusted_user_intent`` stays
        ``None``) so a later discovery is anonymous-and-tainted rather
        than silently clean. Idempotent.
        """
        with self._lock:
            state = self._state(session_id)
            state.context_tainted = bool(tainted)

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
            # Thread the recorded user text as trusted intent so the
            # starter set can include the write tool the user actually
            # asked for; without a begin_turn this stays anonymous.
            state.toolset.admit_starter(
                state.initial_query,
                top_k=self.starter_top_k,
                trusted_user_intent=state.trusted_user_intent,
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
            meta_names = self.meta_names
            tools = [
                tool
                for tool in self.visible_tools_for_state(state)
                if tool.server == server_id
                and (tool.server, tool.name) not in state.payload_only
                and tool.name not in meta_names
            ]
        projected = [_meta_tool_entry(schema, "mcp") for schema in self.meta_schemas]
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
                if tool.name in self.meta_names:
                    continue  # meta-tools are fixed slots, never entries
                if tool.name in known_names or tool.name in blocked_names:
                    continue
                state.registered[tool.key] = tool
                state.payload_only.add(tool.key)
                known_names.add(tool.name)
                changed = True
            if changed:
                self._rebuild_toolset(state)

    def quarantine_server_tools(
        self, session_id: str, server_id: str, tool_names: Sequence[str]
    ) -> None:
        """Stickily quarantine specific MCP tools (L1.5 held descriptors)."""
        with self._lock:
            state = self._state(session_id)
            for name in tool_names:
                key = (server_id, str(name))
                state.quarantined.add(key)
                state.revoked.add(key)
            self._rebuild_toolset(state)

    def quarantine_payload_tool(
        self, session_id: str, server_id: str, tool_name: str
    ) -> None:
        """Stickily quarantine one payload-only tool (L1.5 rejection)."""
        with self._lock:
            state = self._state(session_id)
            key = (server_id, tool_name)
            state.registered.pop(key, None)
            state.payload_only.discard(key)
            state.quarantined.add(key)
            state.revoked.add(key)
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
        meta_names = self.meta_names
        seen_names: set[str] = set()
        unique_tools: list[ToolDescriptor] = []
        for tool in tools:
            if tool.name in meta_names or tool.name in seen_names:
                continue
            seen_names.add(tool.name)
            unique_tools.append(tool)
        canonical = canonicalize_tool_list(
            [tool.to_mcp_dict() for tool in unique_tools], sort=False
        )
        projected = [_meta_tool_entry(schema, target) for schema in self.meta_schemas]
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
                # Payload-only tools are never MCP-discoverable. Trusted
                # intent/taint come from session state only: any such keys
                # inside model-supplied arguments are deliberately ignored.
                result: DiscoveryResult = state.toolset.discover_tools(
                    query,
                    server_filter=server_filter,
                    top_k=top_k,
                    exclude=sorted(state.payload_only),
                    trusted_user_intent=state.trusted_user_intent,
                    context_tainted=state.context_tainted,
                    model_query=query,
                )
            try:
                suppressed_delta = int(
                    (result.metadata or {}).get(
                        "L5A_DISCOVERY_STEERING_SUPPRESSED", 0
                    )
                    or 0
                )
            except (TypeError, ValueError):
                suppressed_delta = 0
            if suppressed_delta > 0:
                state.l5a_steering_suppressed_total += suppressed_delta
            steering_suppressed_total = state.l5a_steering_suppressed_total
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
            "l5a_discovery_steering_suppressed": steering_suppressed_total,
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
            if str(getattr(self.policy, "effective_ingress_mode", "off")) != "off":
                # Fixed policy paragraph: static head, identical every turn.
                from aegismcp.layers.l0_spotlighting import (
                    SPOTLIGHT_STATIC_SYSTEM_CONTRACT,
                )

                system_prompt = (
                    f"{system_prompt}\n\n{SPOTLIGHT_STATIC_SYSTEM_CONTRACT}"
                )
            if active_tools is None:
                tools = self.visible_tools_for_state(state)
                if available_names is not None:
                    names = set(available_names)
                    tools = [tool for tool in tools if tool.name in names]
                entries = [tool.to_mcp_dict() for tool in tools]
            else:
                meta_names = self.meta_names
                entries = []
                seen_keys: set[tuple[str, str]] = set()
                for entry in active_tools:
                    entry_key = (
                        str(entry.get("server") or entry.get("server_id") or ""),
                        str(entry.get("name") or entry.get("tool_name") or ""),
                    )
                    if entry_key[1] in meta_names:
                        continue
                    if entry_key in seen_keys:
                        continue
                    seen_keys.add(entry_key)
                    entries.append(dict(entry))
            # Meta-tools first: the measured prefix is exactly the projected
            # payload (same order, same entries, no duplicate meta-tool).
            active_tools = [
                _meta_tool_descriptor(schema) for schema in self.meta_schemas
            ] + entries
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

    # -- Layer 5B: compaction, blobs, cache and loop breaker ----------------
    def process_observation(
        self,
        session_id: str,
        payload: Any,
        *,
        provenance: BlobProvenance,
    ) -> dict[str, Any]:
        """Compact an already-vaulted payload, then optionally offload it."""
        state = self._l5b(self._state(session_id))
        if state is None:
            return {
                "compacted": None,
                "blob_id": None,
                "raw_tokens": 0,
                "compacted_tokens": 0,
                "hidden_markup_stripped": 0,
                "hidden_kinds": (),
                "rejected_reason": None,
                "profile": "generic",
            }
        compaction = compact_payload(
            payload, server=provenance.server, tool=provenance.operation
        )
        text = compaction.compacted
        blob_id: str | None = None
        rejected: str | None = None
        try:
            offload: BlobOffload | None = state.blob_store.maybe_offload(
                session_id,
                text,
                provenance,
                threshold_tokens=int(self.policy.finops.blob_threshold_tokens),
            )
        except BlobError as exc:
            offload = None
            rejected = exc.reason_code
        if offload is not None:
            blob_id = offload.blob.blob_id
            text = json.dumps(
                offload.pointer, ensure_ascii=False, separators=(",", ":")
            )
        compacted_tokens, _kind = count_text_tokens(text)
        if self.ledger is not None:
            self.ledger.record_l5b(
                observation_tokens_raw=compaction.raw_tokens,
                observation_tokens_compacted=compacted_tokens,
                blobs_created=1 if blob_id else 0,
            )
        return {
            "compacted": text,
            "blob_id": blob_id,
            "raw_tokens": compaction.raw_tokens,
            "compacted_tokens": compacted_tokens,
            "hidden_markup_stripped": compaction.hidden_markup_stripped,
            "hidden_kinds": tuple(compaction.hidden_kinds),
            "rejected_reason": rejected,
            "profile": compaction.profile,
        }

    def read_slice(self, session_id: str, arguments: Mapping[str, Any]) -> BlobSlice:
        """Bounded, session-scoped ``aegis_read_slice`` implementation."""
        state = self._l5b(self._state(session_id))
        if state is None:
            raise BlobError("L5B_DISABLED")
        blob_id = str(arguments.get("blob_id") or "")
        try:
            offset = int(arguments.get("offset") or 0)
            limit = int(arguments.get("limit") or 2000)
        except (TypeError, ValueError):
            raise BlobError("INVALID_SLICE_ARGUMENTS") from None
        raw_pattern = arguments.get("grep_pattern")
        pattern = str(raw_pattern) if raw_pattern else None
        slice_result = state.blob_store.read_slice(
            session_id, blob_id, offset=offset, limit=limit, grep_pattern=pattern
        )
        if self.ledger is not None:
            self.ledger.record_l5b(blob_slices_read=1)
        return slice_result

    def is_cacheable(self, server_id: str, tool_name: str) -> bool:
        """Locked-policy read-only gate for the read cache."""
        if not self.l5b_enabled:
            return False
        if str(getattr(self.policy, "policy_status", "")) != "LOCKED":
            return False
        rule = self.policy.get_tool_rule(server_id, tool_name)
        if rule is None:
            return False
        return str(getattr(rule.sink_category, "value", rule.sink_category)) == "read_only"

    def cache_lookup(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        args_hash: str,
        *,
        resource_keys: Sequence[str] = (),
        persistent_tag: Any = None,
        l0_fingerprint: str = "off",
        policy_fingerprint: str | None = None,
        principal_id: str = "",
        tool_manifest_hash: str = "",
        l2_vault_scope: str = "",
        taint_context_digest: str = "",
    ) -> CacheLookup | None:
        state = self._l5b(self._state(session_id))
        if state is None:
            return None
        return state.read_cache.lookup(
            session_id,
            server_id,
            tool_name,
            args_hash,
            resource_revision=lambda key: state.resource_revisions.get(key, 0),
            persistent_tag=persistent_tag,
            resource_keys=resource_keys,
            l0_fingerprint=l0_fingerprint,
            policy_fingerprint=policy_fingerprint,
            principal_id=principal_id,
            tool_manifest_hash=tool_manifest_hash,
            l2_vault_scope=l2_vault_scope,
            taint_context_digest=taint_context_digest,
        )

    def cache_store(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        args_hash: str,
        value: Any,
        *,
        origin_node_id: str,
        confidentiality: Any,
        integrity: Any,
        compartments: frozenset[str] = frozenset(),
        resource_keys: Sequence[str] = (),
        l0_fingerprint: str = "off",
        policy_fingerprint: str | None = None,
        principal_id: str = "",
        tool_manifest_hash: str = "",
        l2_vault_scope: str = "",
        taint_context_digest: str = "",
    ) -> None:
        state = self._l5b(self._state(session_id))
        if state is None:
            return
        revision = max(
            (state.resource_revisions.get(key, 0) for key in resource_keys),
            default=0,
        )
        state.read_cache.store(
            session_id,
            server_id,
            tool_name,
            args_hash,
            value,
            origin_node_id=origin_node_id,
            confidentiality=confidentiality,
            integrity=integrity,
            compartments=compartments,
            resource_keys=tuple(resource_keys),
            revision=revision,
            l0_fingerprint=l0_fingerprint,
            policy_fingerprint=policy_fingerprint,
            principal_id=principal_id,
            tool_manifest_hash=tool_manifest_hash,
            l2_vault_scope=l2_vault_scope,
            taint_context_digest=taint_context_digest,
        )

    def note_resource_write(self, keys: Sequence[str]) -> None:
        """Bump revisions and evict cache entries for written resources."""
        if not keys:
            return
        with self._lock:
            for state in self._sessions.values():
                if state.read_cache is None:
                    continue
                for key in keys:
                    state.resource_revisions[key] = (
                        state.resource_revisions.get(key, 0) + 1
                    )
                state.read_cache.invalidate_resources(tuple(keys))

    def note_server_write(self, server_id: str) -> None:
        with self._lock:
            for state in self._sessions.values():
                if state.read_cache is not None:
                    state.read_cache.invalidate_server(server_id)

    def breaker_check(
        self, session_id: str, server_id: str, tool_name: str
    ) -> BreakerDecision | None:
        state = self._l5b(self._state(session_id))
        if state is None:
            return None
        decision = state.breaker.check(server_id, tool_name)
        self._record_breaker(state, decision)
        return decision

    def breaker_record(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        args_hash: str,
        outcome: str,
    ) -> BreakerDecision | None:
        state = self._l5b(self._state(session_id))
        if state is None:
            return None
        decision = state.breaker.record(
            server_id, tool_name, args_hash, outcome  # type: ignore[arg-type]
        )
        self._record_breaker(state, decision)
        return decision

    def _record_breaker(
        self, state: _SessionFinOpsState, decision: BreakerDecision
    ) -> None:
        if self.ledger is None or state.breaker is None:
            return
        delta = decision.calls_avoided - state.breaker_calls_recorded
        state.breaker_calls_recorded = decision.calls_avoided
        self.ledger.record_l5b(
            loop_breaker_triggers=1 if decision.tripped else 0,
            loop_calls_avoided=max(0, delta),
        )

    def breaker_reset(self, session_id: str) -> None:
        state = self._l5b(self._state(session_id))
        if state is not None:
            state.breaker.reset_turn()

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
            "l5a_discovery_steering_suppressed": state.l5a_steering_suppressed_total,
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
