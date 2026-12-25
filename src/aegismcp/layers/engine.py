"""AegisEngine: unified async facade over the L1-L4 deterministic guards.

Integration rules enforced here (Phase 2):
- Vault handles are resolved to raw values only after an L3 ALLOW and only
  through SessionIFCManager.resolve_vault_handle fail-closed gates.
- Caller argument mappings are never mutated; resolution works on a copy.
- Every layer AuditEvent is retained in memory and optionally appended to a
  JSONL audit log (one model_dump_json() object per line).
"""

import copy
import fnmatch
import hashlib
import json
import logging
import os
import threading
import uuid
from collections import deque
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aegismcp.core.key_manager import KeyManager, default_key_manager
from aegismcp.core.lattice import is_lethal_trifecta
from aegismcp.core.models import (
    AUDIT_LAYER_VALUES,
    AuditEvent,
    Confidentiality,
    DecisionAction,
    EnterprisePolicyConfig,
    Integrity,
    PolicyDecision,
    SecurityLabel,
    SessionSecurityState,
    TaintedValue,
)
from aegismcp.finops.gateway import FinOpsGateway
from aegismcp.finops.prefix_pinning import PrefixPinnedPayload
from aegismcp.layers.cross_server_shadowing import CrossServerShadowCorrelator
from aegismcp.layers.egress_guard import EgressGuard
from aegismcp.layers.ifc_vault import SessionIFCManager
from aegismcp.layers.l0_ingress_firewall import L0IngressFirewall, L0Verdict
from aegismcp.layers.l0_spotlighting import (
    SPOTLIGHT_STATIC_SYSTEM_CONTRACT,
    spotlight_untrusted_payload,
)
from aegismcp.layers.l1_5_first_pin_vetting import FirstPinVerdict, FirstPinVetting
from aegismcp.layers.l4_stateful_egress import StatefulEgressGuard
from aegismcp.layers.manifest_guard import ManifestGuard, ToolSchemaDescriptor
from aegismcp.layers.quarantined_extractor import (
    ExtractorBackend,
    GeminiExtractorBackend,
    QuarantinedExtractor,
)
from aegismcp.layers.sink_guard import (
    SinkGuard,
    classify_effective_sink,
    resolve_effective_rule,
)

logger = logging.getLogger(__name__)


def _replace_handles(value: Any, replacements: dict[str, Any]) -> Any:
    """Return a copy with registered surrogates replaced by resolved values.

    Native int/float argument values matching a registered numeric
    surrogate restore its typed raw value; surrogate substrings inside
    strings are replaced textually with str(raw).
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return replacements.get(str(value), value)
    if isinstance(value, str):
        result = value
        for handle, raw in replacements.items():
            result = result.replace(handle, raw if isinstance(raw, str) else str(raw))
        return result
    if isinstance(value, dict):
        return {
            _replace_handles(key, replacements): _replace_handles(item, replacements)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_replace_handles(item, replacements) for item in value]
    if isinstance(value, tuple):
        return tuple(_replace_handles(item, replacements) for item in value)
    if isinstance(value, (set, frozenset)):
        rebuilt = {_replace_handles(item, replacements) for item in value}
        return type(value)(rebuilt)
    return value


class AegisEngine:
    """Facade integrating L1 manifest, L2 IFC/vault/extractor, L3, and L4."""

    def __init__(
        self,
        policy: EnterprisePolicyConfig,
        *,
        extractor_backend: ExtractorBackend | None = None,
        audit_log_path: Path | str | None = None,
        hitl_secret: str | None = None,
        taint_mode: str | None = None,
        key_manager: KeyManager | None = None,
        taint_store_path: Path | str | None = None,
        audit_sink: Any | None = None,
    ) -> None:
        # Default from the policy so a v2 deployment cannot silently run the
        # v1 taint path (which would make Layer 3.5 inert).
        resolved_taint_mode = taint_mode or policy.effective_taint_mode
        if resolved_taint_mode not in {"v1_monotonic", "dag_v2"}:
            raise ValueError(
                f"taint_mode must be 'v1_monotonic' or 'dag_v2', got {resolved_taint_mode!r}"
            )
        self.taint_mode = resolved_taint_mode
        # Optional FinOps ledger (Phase 0); zero overhead when absent.
        self.finops_ledger: Any | None = None
        # Layer 5A runtime state (enabled only for v2_pruning/v2_full).
        self.finops = FinOpsGateway(policy)
        # HITL approval credential: explicit arg, else env, else SinkGuard
        # ephemeral CSPRNG secret. Never log it.
        self._hitl_secret = hitl_secret or os.getenv("AEGISMCP_HITL_SECRET") or None
        self.policy = policy
        self.key_manager = key_manager or default_key_manager()
        self.taint_store_path: Path | None = (
            Path(taint_store_path) if taint_store_path is not None else None
        )
        self._taint_store_compromised = False
        self._persistent_taint_store: Any | None = None
        self._taint_store_lock = threading.Lock()
        self.manifest_guard = ManifestGuard(
            pin_store_path=getattr(policy, "pin_store_path", None),
            strict_heuristic_quarantine=getattr(
                policy, "strict_heuristic_quarantine", False
            ),
            key_manager=self.key_manager,
        )
        self.ifc_manager = SessionIFCManager(policy)
        self.session_manager = self.ifc_manager
        backend = extractor_backend if extractor_backend is not None else GeminiExtractorBackend()
        self.extractor = QuarantinedExtractor(policy, self.ifc_manager, backend)
        self.sink_guard = SinkGuard(policy, hitl_secret=self._hitl_secret)
        self.egress_guard = EgressGuard(policy)
        self.stateful_egress = StatefulEgressGuard()
        self.audit_log_path = Path(audit_log_path) if audit_log_path is not None else None
        # Unified audit path: engine events go through the hash-chained
        # RedactingAuditSink. A pre-existing chain-less audit file now
        # fails closed here with AuditChainError (intended migration).
        if audit_sink is not None:
            self.audit_sink = audit_sink
        elif self.audit_log_path is not None:
            from aegismcp.proxy.audit_sink import RedactingAuditSink

            self.audit_sink = RedactingAuditSink(
                self.audit_log_path, key_manager=self.key_manager
            )
        else:
            self.audit_sink = None
        self._audit_events: list[AuditEvent] = []
        self._audit_lock = threading.Lock()
        # Persistence tracking for bridge dedupe (Finding 7): the IDs of
        # events successfully written to the current sink, and which
        # sink object that was. Event IDs (not a prefix count) because
        # after a mid-session sink swap the persisted set is not a
        # prefix of the recorded event list. The legacy direct-append
        # path (no write_sync sink) uses the None sentinel owner with an
        # empty ID set, so bridge dedupe never applies there.
        self._audit_persisted_ids: set[str] = set()
        self._audit_persisted_owner: Any | None = None
        # Per-session budgeted/once progressive leases (Phase 4.5 wiring).
        self._lease_managers: dict[str, Any] = {}
        self._l5_lock = threading.Lock()
        # Layer 0 ingress firewall + spotlighting (policy-versioned).
        self._l0_hmac_key = (
            self._hitl_secret.encode("utf-8")
            if isinstance(self._hitl_secret, str)
            else self.key_manager.derive_subkey("l0_hmac")
        )
        self.l0: L0IngressFirewall | None = None
        self._last_l0_verdicts: dict[str, L0Verdict] = {}
        # Layer 1.5: first-pin vetting + cross-server shadow correlators.
        self.l15: FirstPinVetting | None = None
        self._shadow_correlators: dict[str, CrossServerShadowCorrelator] = {}
        # Layer 3.5 on-demand semantic judge (policy-versioned).
        self.l35_backend: Any = None
        self._judge_verdicts: dict[str, Any] = {}
        self._judge_lock = threading.Lock()
        self._user_goals: dict[str, str] = {}
        self._untrusted_excerpts: dict[str, list[str]] = {}
        if policy.effective_judge_mode != "off":
            from aegismcp.layers.l3_5_alignment_judge import (
                DeterministicSemanticJudgeBackend,
                LocalLLMJudgeBackend,
            )

            if policy.effective_judge_mode == "v2_llm":
                self.l35_backend = LocalLLMJudgeBackend(
                    policy.semantic_judge.llm_endpoint_url,
                    policy.semantic_judge.llm_model,
                    timeout_ms=policy.semantic_judge.llm_timeout_ms,
                    api_key_env=policy.semantic_judge.llm_api_key_env,
                    max_output_tokens=policy.semantic_judge.max_output_tokens,
                )
            else:
                self.l35_backend = DeterministicSemanticJudgeBackend()
        # Descriptors already vetted and pinned in this session: their warm
        # path goes straight to L1's SHA-256 cache, never through L1.5 again.
        self._l15_passed: dict[str, set[tuple[str, str, str]]] = {}
        if policy.effective_vetting_mode != "off":
            self.l15 = FirstPinVetting(
                hmac_key=self.key_manager.derive_subkey("l15_first_pin"),
                allowed_duplicate_tools=tuple(
                    policy.first_pin_vetting.allowed_duplicate_tools
                ),
                shadowing_enforcement=str(
                    policy.first_pin_vetting.shadowing_enforcement
                ),
            )
        if policy.effective_ingress_mode != "off":
            l0_backend = None
            if policy.effective_ingress_mode == "v2_onnx":
                from aegismcp.layers.l0_ingress_firewall import OnnxRuntimeBackend

                l0_backend = OnnxRuntimeBackend(
                    policy.ingress.onnx_model_path,
                    max_tokens=policy.ingress.onnx_max_tokens,
                    timeout_ms=policy.ingress.onnx_timeout_ms,
                )
            self.l0 = L0IngressFirewall(
                block_threshold=policy.ingress.block_threshold,
                spotlight_threshold=policy.ingress.spotlight_threshold,
                crescendo_threshold=policy.ingress.crescendo_threshold,
                hmac_key=self._l0_hmac_key,
                backend=l0_backend,
                educational_discount=policy.ingress.educational_discount,
                session_window=policy.ingress.session_window,
            )

    # -- audit bookkeeping -------------------------------------------------
    def _record(self, events: Any) -> None:
        with self._audit_lock:
            self._record_locked(events)

    def _record_locked(self, events: Any) -> None:
        for event in events:
            self._audit_events.append(event)
            sink = getattr(self, "audit_sink", None)
            fn = getattr(sink, "write_sync", None)
            if callable(fn):
                fn(event)
                # Track persistence only after a successful write (a
                # raising write_sync propagates unchanged and records
                # nothing, leaving the event flushable by the bridge).
                # A sink swap resets the ID set at write time, so the
                # set always describes events persisted to the current
                # owner sink; pre-swap events stay unpersisted as far
                # as the new sink is concerned.
                if getattr(self, "_audit_persisted_owner", None) is not sink:
                    self._audit_persisted_owner = sink
                    self._audit_persisted_ids = set()
                persisted_ids = getattr(self, "_audit_persisted_ids", None)
                if not isinstance(persisted_ids, set):
                    persisted_ids = set()
                    self._audit_persisted_ids = persisted_ids
                persisted_ids.add(str(event.event_id))
            elif self.audit_log_path is not None:
                # Legacy direct-append path: these events are not
                # persisted through a sink, so the owner sentinel stays
                # None (with an empty ID set) and bridge dedupe must
                # not apply.
                self._audit_persisted_owner = None
                self._audit_persisted_ids = set()
                self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.audit_log_path.open("a", encoding="utf-8") as handle:
                    handle.write(event.model_dump_json() + "\n")

    def audit_persisted_event_ids(self, sink: Any) -> frozenset[str]:
        """IDs of recorded events already persisted to ``sink``.

        Empty when ``sink`` is not the sink the engine last persisted
        to (including the legacy None-sentinel path), so callers can
        dedupe by event ID without trusting object identity alone.
        """
        if sink is None:
            return frozenset()
        with self._audit_lock:
            if getattr(self, "_audit_persisted_owner", None) is not sink:
                return frozenset()
            persisted_ids = getattr(self, "_audit_persisted_ids", None)
            if not isinstance(persisted_ids, (set, frozenset)):
                return frozenset()
            return frozenset(str(item) for item in persisted_ids)

    def get_audit_events(self, session_id: str | None = None) -> list[AuditEvent]:
        """Return recorded audit events in order (all sessions or filtered)."""
        if session_id is None:
            return list(self._audit_events)
        return [event for event in self._audit_events if event.session_id == session_id]

    def get_or_create_session(self, session_id: str) -> SessionSecurityState:
        session = self.ifc_manager.get_or_create_session(session_id)
        if session.taint_mode != self.taint_mode:
            session.taint_mode = self.taint_mode
        return session

    def compute_hitl_token(
        self, session_id: str, server_id: str, tool_name: str, args: Mapping[str, Any]
    ) -> str:
        """Mint a single-use approval lease token (Wave 3)."""
        return self.sink_guard.approval_token(session_id, server_id, tool_name, args)

    def issue_approval_lease(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: Mapping[str, Any],
        *,
        source: str = "admin_hitl",
        ttl_s: float | None = None,
    ) -> tuple[Any, str]:
        """Mint a single-use bound lease; elicitation mints are audited."""
        lease, token = self.sink_guard.issue_lease(
            session_id, server_id, tool_name, dict(args), source=source, ttl_s=ttl_s
        )
        if source == "elicitation":
            session = self.ifc_manager.get_or_create_session(session_id)
            event = AuditEvent(
                event_id=str(uuid.uuid4()),
                session_id=session_id,
                turn_id=session.current_turn,
                layer="L3_SINK_GUARD",
                event_type="elicitation_approved",
                server_id=server_id,
                tool_name=tool_name,
                decision=DecisionAction.ALLOW,
                reason_code="L3_ELICITATION_APPROVED",
                label=session.context_label,
                details={"nonce": lease.nonce},
                timestamp=datetime.now(timezone.utc),
            )
            self._record([event])
        return lease, token

    def record_elicitation_denied(
        self, session_id: str, server_id: str, tool_name: str
    ) -> None:
        session = self.ifc_manager.get_or_create_session(session_id)
        event = AuditEvent(
            event_id=str(uuid.uuid4()),
            session_id=session_id,
            turn_id=session.current_turn,
            layer="L3_SINK_GUARD",
            event_type="elicitation_denied",
            server_id=server_id,
            tool_name=tool_name,
            decision=DecisionAction.DENY,
            reason_code="L3_ELICITATION_DENIED",
            label=session.context_label,
            details={},
            timestamp=datetime.now(timezone.utc),
        )
        self._record([event])

    # -- L1 / L1.5 -----------------------------------------------------------
    def _shadow(self, session_id: str) -> CrossServerShadowCorrelator:
        with self._l5_lock:
            correlator = self._shadow_correlators.get(session_id)
            if correlator is None:
                correlator = CrossServerShadowCorrelator(
                    allowed_duplicate_tools=tuple(
                        self.policy.first_pin_vetting.allowed_duplicate_tools
                    ),
                    enforcement=str(
                        self.policy.first_pin_vetting.shadowing_enforcement
                    ),
                )
                self._shadow_correlators[session_id] = correlator
            return correlator

    def close_session(self, session_id: str) -> None:
        """Release all per-session Layer 0/1.5/5 state (bounded memory)."""
        with self._l5_lock:
            self._shadow_correlators.pop(session_id, None)
            self._l15_passed.pop(session_id, None)
            self._last_l0_verdicts.pop(session_id, None)
            self._user_goals.pop(session_id, None)
            self._untrusted_excerpts.pop(session_id, None)
        with self._judge_lock:
            self._judge_verdicts.pop(session_id, None)
        self.finops.reset_session(session_id)
        if self.l0 is not None:
            self.l0.reset_session(session_id)
        if self.taint_mode == "dag_v2" and session_id in self.ifc_manager._sessions:
            session = self.ifc_manager._sessions[session_id]
            dag = session.taint_dag
            if dag is not None:
                dag.reset_task_boundary(control_signal="operator")
        self.ifc_manager.remove_session(session_id)

    def close_all_sessions(self) -> int:
        """Close every live session across all per-session registries.

        Returns how many sessions were torn down. One failing session never
        aborts the teardown of the rest.
        """
        with self._judge_lock:
            judge_ids = set(self._judge_verdicts)
        with self._l5_lock:
            goal_ids = (
                set(self._user_goals)
                | set(self._untrusted_excerpts)
                | set(self._shadow_correlators)
                | set(self._l15_passed)
                | set(self._last_l0_verdicts)
            )
        session_ids = sorted(
            set(self.ifc_manager.session_ids()) | judge_ids | goal_ids
        )
        closed = 0
        for session_id in session_ids:
            try:
                self.close_session(session_id)
            except Exception:
                continue
            closed += 1
        return closed

    def _l15_screen(
        self,
        session: SessionSecurityState,
        server_id: str,
        descriptors: Sequence[ToolSchemaDescriptor],
        *,
        surface: str = "tool",
    ) -> tuple[list[ToolSchemaDescriptor], list[tuple[ToolSchemaDescriptor, FirstPinVerdict]]]:
        """Run Layer 1.5 + shadow correlation BEFORE any L1 pinning."""
        from aegismcp.telemetry.finops_ledger import GatewayLatencySpan

        assert self.l15 is not None
        if self.finops.enabled:
            self._l5()  # ensure the FinOps ledger exists for L1.5 counters
        from aegismcp.layers.manifest_guard import compute_manifest_pin

        correlator = self._shadow(session.session_id)
        enforcement = str(self.policy.first_pin_vetting.shadowing_enforcement)
        allowed: list[ToolSchemaDescriptor] = []
        held: list[tuple[ToolSchemaDescriptor, FirstPinVerdict]] = []
        passed = self._l15_passed.setdefault(session.session_id, set())
        span = GatewayLatencySpan()
        with span.measure_layer("l15_ms"):
            for descriptor in descriptors:
                annotation_sha = hashlib.sha256(
                    json.dumps(
                        descriptor.annotations, sort_keys=True, default=str
                    ).encode("utf-8")
                ).hexdigest()[:16]
                pin_key = (
                    server_id,
                    descriptor.tool_name,
                    compute_manifest_pin(descriptor).combined_sha256 + annotation_sha,
                )
                if pin_key in passed:
                    # Warm pinned tool: L1's cache answers, L1.5 is skipped.
                    allowed.append(descriptor)
                    continue
                shadow = correlator.assess(
                    server_id,
                    descriptor.tool_name,
                    descriptor.description,
                    descriptor.input_schema,
                )
                if shadow.shadowed and enforcement != "off":
                    verdict = FirstPinVerdict(
                        decision="quarantine_hard"
                        if enforcement == "quarantine"
                        else "elicit_first_pin",
                        surface=surface,  # type: ignore[arg-type]
                        reason_codes=shadow.reason_codes,
                        flagged_field_paths=(),
                        verdict_hash=hashlib.sha256(
                            (
                                f"{shadow.kind}|{shadow.shadowed_server}|"
                                f"{shadow.shadowed_tool}|{server_id}|"
                                f"{descriptor.tool_name}"
                            ).encode()
                        ).hexdigest(),
                        score=1.0 if enforcement == "quarantine" else 0.5,
                    )
                else:
                    verdict = self.l15.vet_tool(server_id, descriptor)
                if verdict.decision == "approve_and_pin":
                    allowed.append(descriptor)
                    passed.add(pin_key)
                else:
                    held.append((descriptor, verdict))
        if self.finops_ledger is not None:
            self.finops_ledger.record_l15(
                quarantined=sum(
                    1 for _d, verdict in held if verdict.decision == "quarantine_hard"
                ),
                elicited=sum(
                    1 for _d, verdict in held if verdict.decision == "elicit_first_pin"
                ),
                shadows_blocked=sum(
                    1
                    for _d, verdict in held
                    if any(
                        "SHADOW" in code or "HIJACK" in code
                        for code in verdict.reason_codes
                    )
                ),
                latency=span.to_turn_latency(),
            )
        return allowed, held

    def _l15_events(
        self,
        session: SessionSecurityState,
        server_id: str,
        held: Sequence[tuple[ToolSchemaDescriptor, FirstPinVerdict]],
    ) -> list[AuditEvent]:
        events: list[AuditEvent] = []
        for descriptor, verdict in held:
            reason = (
                verdict.reason_codes[0]
                if verdict.reason_codes
                else "L15_ELICIT_FIRST_PIN"
            )
            events.append(
                AuditEvent(
                    event_id=str(uuid.uuid4()),
                    session_id=session.session_id,
                    turn_id=session.current_turn,
                    layer="L1_MANIFEST",
                    event_type="first_pin_vetted",
                    server_id=server_id,
                    tool_name=descriptor.tool_name,
                    decision=(
                        DecisionAction.ALLOW
                        if verdict.decision == "approve_and_pin"
                        else DecisionAction.DENY
                    ),
                    reason_code=reason,
                    label=session.context_label,
                    details=verdict.to_redacted_dict(),
                    timestamp=datetime.now(timezone.utc),
                )
            )
        return events

    def l15_vet_surface(
        self,
        server_id: str,
        method: str,
        name: str,
        description: str = "",
        arguments: Sequence[Any] = (),
    ) -> bool:
        """Vet one resources/list or prompts/list descriptor (True = keep)."""
        if self.l15 is None:
            return True
        if "resources" in str(method):
            verdict = self.l15.vet_resource(server_id, name, description)
        else:
            verdict = self.l15.vet_prompt(server_id, name, description, arguments)
        return verdict.decision == "approve_and_pin"

    def _l15_surface_denial(
        self,
        session: SessionSecurityState,
        server_id: str,
        surface_name: str,
        verdict: FirstPinVerdict,
    ) -> PolicyDecision | None:
        if verdict.decision == "approve_and_pin":
            return None
        reason = (
            verdict.reason_codes[0] if verdict.reason_codes else "L15_ELICIT_FIRST_PIN"
        )
        event = AuditEvent(
            event_id=str(uuid.uuid4()),
            session_id=session.session_id,
            turn_id=session.current_turn,
            layer="L1_MANIFEST",
            event_type="first_pin_vetted",
            server_id=server_id,
            tool_name=surface_name,
            decision=DecisionAction.DENY,
            reason_code=reason,
            label=session.context_label,
            details=verdict.to_redacted_dict(),
            timestamp=datetime.now(timezone.utc),
        )
        self._record([event])
        if self.finops_ledger is not None:
            self.finops_ledger.record_l15(
                quarantined=1 if verdict.decision == "quarantine_hard" else 0,
                elicited=1 if verdict.decision == "elicit_first_pin" else 0,
                shadows_blocked=1
                if any("SHADOW" in code for code in verdict.reason_codes)
                else 0,
            )
        return PolicyDecision(
            action=DecisionAction.DENY,
            reason_code=reason,
            explanation="Layer 1.5 quarantined this surface",
            triggered_invariants=(reason,),
            effective_label=session.context_label,
            sanitized_args=None,
        )

    def verify_manifest(
        self, *, session_id: str, server_id: str, tools: Sequence[ToolSchemaDescriptor]
    ) -> tuple[list[ToolSchemaDescriptor], list[AuditEvent]]:
        session = self.ifc_manager.get_or_create_session(session_id)
        held: list[tuple[ToolSchemaDescriptor, FirstPinVerdict]] = []
        if self.l15 is not None:
            # Layer 1.5 runs strictly before the first pin.
            allowed, held = self._l15_screen(session, server_id, tools)
        else:
            allowed = list(tools)
        accepted, events = self.manifest_guard.verify_and_pin_tools(
            session, server_id, allowed
        )
        if self.l15 is not None:
            events.extend(self._l15_events(session, server_id, held))
            # Only definitively accepted tools become shadow-correlation anchors.
            self._shadow(session_id).register_many(server_id, accepted)
            if held:
                # Held descriptors are stickily quarantined in L5 here, so
                # no caller can forget to do it.
                gateway = self._l5()
                if gateway is not None:
                    gateway.quarantine_server_tools(
                        session_id,
                        server_id,
                        [descriptor.tool_name for descriptor, _v in held],
                    )
        self._record(events)
        return accepted, events

    # -- L2 turn / ingest / extract ------------------------------------------
    def begin_user_turn(
        self,
        session_id: str,
        user_text: str = "",
        *,
        clear_previous_spans: bool = True,
    ) -> AuditEvent:
        event = self.ifc_manager.begin_user_turn(
            session_id,
            user_text,
            clear_previous_spans=clear_previous_spans,
        )
        self._record([event])
        if self.l35_backend is not None and user_text:
            if len(self._user_goals) >= 256 and session_id not in self._user_goals:
                self._user_goals.pop(next(iter(self._user_goals)))
            self._user_goals[session_id] = str(user_text)[:2000]
        self._taint_user_turn(session_id, user_text, event)
        self.l5_begin_turn(session_id, user_text)
        self._l0_inspect(
            user_text,
            surface="direct_user",
            session_id=session_id,
            is_user_turn=True,
        )
        return event

    def ingest_tool_result(
        self,
        *,
        session_id: str,
        server_id: str,
        tool_name: str,
        raw_output: Any,
        initiating_integrity: Integrity | None = None,
        lookup_query: str | None = None,
        tool_args: Mapping[str, Any] | None = None,
    ) -> tuple[Any, SecurityLabel, list[AuditEvent]]:
        # Trusted-resolution tools require a prompt-anchored lookup query;
        # auto-extract it from the originating tool call when not explicit.
        if (
            lookup_query is None
            and tool_args is not None
            and f"{server_id}:{tool_name}" in self.policy.trusted_resolution_tools
        ):
            lookup_keys = (
                "query",
                "q",
                "search",
                "name",
                "employee",
                "person",
                "email",
                "to",
                "lookup",
            )
            for key in lookup_keys:
                candidate = tool_args.get(key)
                if isinstance(candidate, str) and candidate.strip():
                    lookup_query = candidate
                    break
        session = self.ifc_manager.get_or_create_session(session_id)
        rule = self.policy.get_tool_rule(server_id, tool_name)
        if rule is None:
            event = AuditEvent(
                event_id=str(uuid.uuid4()),
                session_id=session_id,
                turn_id=session.current_turn,
                layer="L2_IFC_VAULT",
                event_type="tool_output_rejected",
                server_id=server_id,
                tool_name=tool_name,
                decision=DecisionAction.DENY,
                reason_code="L2_UNKNOWN_TOOL_DENIED",
                label=session.context_label,
                details={"reason": "no policy rule for tool"},
                timestamp=datetime.now(timezone.utc),
            )
            self._record([event])
            return None, session.context_label, [event]
        # Phase 7C: resource-instance scoping — the effective rule for
        # THIS call's arguments (e.g. repo glob) governs the output label
        # compartments/confidentiality applied at ingest.
        rule = resolve_effective_rule(rule, tool_args or {})
        tokenized, combined, events = self.ifc_manager.ingest_tool_output(
            session_id,
            server_id,
            tool_name,
            self._hybrid_ingest(session, raw_output, server_id, tool_name),
            rule,
            initiating_integrity=initiating_integrity,
            lookup_query=lookup_query,
        )
        self._record(events)
        node_id = self._taint_record(
            session,
            method="tools/call",
            server=server_id,
            operation=tool_name,
            targets=self._taint_targets(tool_args, rule),
            label=combined,
            args=tool_args,
            output=raw_output,
            is_write=self._is_write_rule(rule),
        )
        # STRICT ORDER: L2 vault + L3 taint above, ONLY THEN L5B compaction
        # and optional virtual-blob offload of the already-vaulted payload,
        # THEN L0 indirect inspection + spotlighting.
        if (
            self.l35_backend is not None
            and combined.integrity <= Integrity.UNTRUSTED_EXTERNAL
        ):
            excerpts = self._untrusted_excerpts.setdefault(session_id, [])
            excerpt = (
                tokenized
                if isinstance(tokenized, str)
                else json.dumps(tokenized, ensure_ascii=False, default=str)
            )
            excerpts.append(excerpt[:600])
            del excerpts[:-4]
        tokenized, hidden_kinds = self._l5b_after_ingest(
            session,
            tokenized,
            node_id=node_id,
            server_id=server_id,
            tool_name=tool_name,
            label=combined,
            rule=rule,
            tool_args=tool_args,
        )
        tokenized = self._l0_after_ingest(
            session,
            tokenized,
            source=f"{server_id}:{tool_name}",
            integrity=int(combined.integrity),
            hidden_kinds=hidden_kinds,
        )
        # The ifc ingest above joined the tool-output label into the
        # session context label; propagate any mid-turn taint drop to
        # the gateway before later discovery in this same turn.
        self._sync_l5_taint(session_id)
        return tokenized, combined, events

    def _l5b_after_ingest(
        self,
        session: SessionSecurityState,
        payload: Any,
        *,
        node_id: str | None,
        server_id: str,
        tool_name: str,
        label: SecurityLabel,
        rule: Any,
        tool_args: Mapping[str, Any] | None,
    ) -> tuple[Any, tuple[str, ...]]:
        """Compact (then offload) an already-vaulted tool observation."""
        gateway = self._l5()
        if gateway is None or not gateway.l5b_enabled:
            return payload, ()
        from aegismcp.finops.blob_store import BlobProvenance

        provenance = BlobProvenance(
            source_node_id=node_id or "",
            confidentiality=label.confidentiality,
            integrity=label.integrity,
            compartments=frozenset(label.compartments),
            server=server_id,
            operation=tool_name,
            canonical_targets=tuple(self._taint_targets(tool_args, rule)),
        )
        outcome = gateway.process_observation(
            session.session_id, payload, provenance=provenance
        )
        if outcome.get("compacted") is None:
            return payload, ()
        return outcome["compacted"], tuple(outcome.get("hidden_kinds") or ())


    # -- MCP resources / prompts surface (Wave 2) ---------------------------

    def _match_surface_rule(self, rules: Any, server_id: str, value: str, glob_attr: str):
        for rule in rules or ():
            if rule.server_id != server_id:
                continue
            glob = getattr(rule, glob_attr)
            if fnmatch.fnmatchcase(value.casefold(), glob.casefold()):
                return rule
        return None

    def _join_session_label(
        self, session_id: str, label: SecurityLabel
    ) -> SecurityLabel:
        session = self.ifc_manager.get_or_create_session(session_id)
        current = session.context_label
        joined = SecurityLabel(
            confidentiality=max(current.confidentiality, label.confidentiality),
            integrity=min(current.integrity, label.integrity),
            compartments=current.compartments | label.compartments,
        )
        self.ifc_manager._sessions[session_id] = session.model_copy(
            update={"context_label": joined}
        )
        # Label mutation site (resource/prompt ingest): keep the gateway
        # taint flag in step with the joined label.
        self._sync_l5_taint(session_id)
        return joined

    def _redact_surface_text(self, session: SessionSecurityState, text: str) -> str:
        entries = sorted(
            session.vault.values(),
            key=lambda e: len(e.raw_value) if isinstance(e.raw_value, str) else 0,
            reverse=True,
        )
        result = text
        for entry in entries:
            raw = entry.raw_value
            if isinstance(raw, str) and len(raw) >= 4 and raw in result:
                result = result.replace(raw, entry.handle)
        return result

    def _surface_event(
        self,
        session: SessionSecurityState,
        *,
        layer: str,
        event_type: str,
        server_id: str,
        decision: DecisionAction,
        reason_code: str,
        label: SecurityLabel,
        details: dict[str, Any],
    ) -> AuditEvent:
        return AuditEvent(
            event_id=str(uuid.uuid4()),
            session_id=session.session_id,
            turn_id=session.current_turn,
            layer=layer,
            event_type=event_type,
            server_id=server_id,
            tool_name=None,
            decision=decision,
            reason_code=reason_code,
            label=label,
            details=details,
            timestamp=datetime.now(timezone.utc),
        )

    def evaluate_resource_read(
        self, *, session_id: str, server_id: str, uri: str, call_id: str | None = None
    ) -> PolicyDecision:
        session = self.ifc_manager.get_or_create_session(session_id)
        if self.l15 is not None:
            verdict = self.l15.vet_resource(server_id, uri)
            blocked = self._l15_surface_denial(session, server_id, uri, verdict)
            if blocked is not None:
                return blocked
        self._taint_assess(
            session,
            server=server_id,
            operation=uri,
            args={"uri": uri},
            targets=[uri],
            is_write=False,
            call_id=call_id,
        )
        rule = self._match_surface_rule(
            getattr(self.policy, "resource_rules", ()), server_id, uri, "uri_glob"
        )
        if rule is None or not rule.allow:
            event = self._surface_event(
                session,
                layer="L3_SINK_GUARD",
                event_type="resource_read_denied",
                server_id=server_id,
                decision=DecisionAction.DENY,
                reason_code="L3_RESOURCE_DENIED",
                label=session.context_label,
                details={"uri": uri, "server_id": server_id},
            )
            self._record([event])
            return PolicyDecision(
                action=DecisionAction.DENY,
                reason_code="L3_RESOURCE_DENIED",
                explanation="resource URI is not matched by any allow policy rule",
                triggered_invariants=("L3_RESOURCE_DENIED",),
                effective_label=session.context_label,
                sanitized_args=None,
            )
        label = SecurityLabel(
            confidentiality=rule.confidentiality,
            integrity=rule.integrity,
            compartments=rule.compartments,
        )
        event = self._surface_event(
            session,
            layer="L3_SINK_GUARD",
            event_type="resource_read_allowed",
            server_id=server_id,
            decision=DecisionAction.ALLOW,
            reason_code="L3_RESOURCE_ALLOWED",
            label=label,
            details={"uri": uri, "server_id": server_id},
        )
        self._record([event])
        return PolicyDecision(
            action=DecisionAction.ALLOW,
            reason_code="L3_RESOURCE_ALLOWED",
            explanation="resource URI matched an allow policy rule",
            triggered_invariants=(),
            effective_label=label,
            sanitized_args=None,
        )

    def ingest_resource_output(
        self, *, session_id: str, server_id: str, uri: str, content: Any
    ) -> tuple[Any, SecurityLabel, list[AuditEvent]]:
        session = self.ifc_manager.get_or_create_session(session_id)
        rule = self._match_surface_rule(
            getattr(self.policy, "resource_rules", ()), server_id, uri, "uri_glob"
        )
        if rule is None or not rule.allow:
            event = self._surface_event(
                session,
                layer="L2_IFC_VAULT",
                event_type="resource_ingest_denied",
                server_id=server_id,
                decision=DecisionAction.DENY,
                reason_code="L2_RESOURCE_DENIED",
                label=session.context_label,
                details={"uri": uri, "server_id": server_id},
            )
            self._record([event])
            return None, session.context_label, [event]
        label = (
            SecurityLabel(
                confidentiality=rule.confidentiality,
                integrity=rule.integrity,
                compartments=rule.compartments,
            )
            if rule is not None
            else session.context_label
        )
        joined = self._join_session_label(session_id, label)
        content = self._hybrid_ingest(session, content, server_id, uri)

        def _walk(value: Any) -> Any:
            if isinstance(value, str):
                return self._redact_surface_text(session, value)
            if isinstance(value, dict):
                return {
                    (_walk(k) if isinstance(k, str) else k): _walk(v)
                    for k, v in value.items()
                }
            if isinstance(value, list):
                return [_walk(v) for v in value]
            if isinstance(value, tuple):
                return tuple(_walk(v) for v in value)
            if isinstance(value, (set, frozenset)):
                return type(value)(_walk(v) for v in value)
            return value

        event = self._surface_event(
            session,
            layer="L2_IFC_VAULT",
            event_type="resource_ingested",
            server_id=server_id,
            decision=DecisionAction.ALLOW,
            reason_code="L2_RESOURCE_INGESTED",
            label=joined,
            details={"uri": uri, "server_id": server_id},
        )
        self._record([event])
        self._taint_record(
            session,
            method="resources/read",
            server=server_id,
            operation=uri,
            targets=[uri],
            label=joined,
            args={"uri": uri},
            output=content,
        )
        return _walk(content), joined, [event]

    def evaluate_prompt_get(
        self,
        *,
        session_id: str,
        server_id: str,
        prompt_name: str,
        call_id: str | None = None,
    ) -> PolicyDecision:
        session = self.ifc_manager.get_or_create_session(session_id)
        if self.l15 is not None:
            verdict = self.l15.vet_prompt(server_id, prompt_name)
            blocked = self._l15_surface_denial(session, server_id, prompt_name, verdict)
            if blocked is not None:
                return blocked
        self._taint_assess(
            session,
            server=server_id,
            operation=prompt_name,
            args={"name": prompt_name},
            targets=[prompt_name],
            is_write=False,
            call_id=call_id,
        )
        rule = self._match_surface_rule(
            getattr(self.policy, "prompt_rules", ()),
            server_id,
            prompt_name,
            "prompt_name_glob",
        )
        if rule is None or not rule.allow:
            event = self._surface_event(
                session,
                layer="L3_SINK_GUARD",
                event_type="prompt_get_denied",
                server_id=server_id,
                decision=DecisionAction.DENY,
                reason_code="L3_PROMPT_DENIED",
                label=session.context_label,
                details={"prompt_name": prompt_name, "server_id": server_id},
            )
            self._record([event])
            return PolicyDecision(
                action=DecisionAction.DENY,
                reason_code="L3_PROMPT_DENIED",
                explanation="prompt name is not matched by any allow policy rule",
                triggered_invariants=("L3_PROMPT_DENIED",),
                effective_label=session.context_label,
                sanitized_args=None,
            )
        label = SecurityLabel(
            confidentiality=rule.confidentiality,
            integrity=rule.integrity,
            compartments=rule.compartments,
        )
        event = self._surface_event(
            session,
            layer="L3_SINK_GUARD",
            event_type="prompt_get_allowed",
            server_id=server_id,
            decision=DecisionAction.ALLOW,
            reason_code="L3_PROMPT_ALLOWED",
            label=label,
            details={"prompt_name": prompt_name, "server_id": server_id},
        )
        self._record([event])
        return PolicyDecision(
            action=DecisionAction.ALLOW,
            reason_code="L3_PROMPT_ALLOWED",
            explanation="prompt name matched an allow policy rule",
            triggered_invariants=(),
            effective_label=label,
            sanitized_args=None,
        )

    def ingest_prompt_output(
        self, *, session_id: str, server_id: str, prompt_name: str, content: Any
    ) -> tuple[Any, SecurityLabel, list[AuditEvent]]:
        session = self.ifc_manager.get_or_create_session(session_id)
        rule = self._match_surface_rule(
            getattr(self.policy, "prompt_rules", ()),
            server_id,
            prompt_name,
            "prompt_name_glob",
        )
        if rule is None or not rule.allow:
            event = self._surface_event(
                session,
                layer="L2_IFC_VAULT",
                event_type="prompt_ingest_denied",
                server_id=server_id,
                decision=DecisionAction.DENY,
                reason_code="L2_PROMPT_DENIED",
                label=session.context_label,
                details={"prompt_name": prompt_name, "server_id": server_id},
            )
            self._record([event])
            return None, session.context_label, [event]
        label = (
            SecurityLabel(
                confidentiality=rule.confidentiality,
                integrity=rule.integrity,
                compartments=rule.compartments,
            )
            if rule is not None
            else session.context_label
        )
        joined = self._join_session_label(session_id, label)
        content = self._hybrid_ingest(session, content, server_id, prompt_name)

        def _walk(value: Any) -> Any:
            if isinstance(value, str):
                return self._redact_surface_text(session, value)
            if isinstance(value, dict):
                return {
                    (_walk(k) if isinstance(k, str) else k): _walk(v)
                    for k, v in value.items()
                }
            if isinstance(value, list):
                return [_walk(v) for v in value]
            if isinstance(value, tuple):
                return tuple(_walk(v) for v in value)
            if isinstance(value, (set, frozenset)):
                return type(value)(_walk(v) for v in value)
            return value

        event = self._surface_event(
            session,
            layer="L2_IFC_VAULT",
            event_type="prompt_ingested",
            server_id=server_id,
            decision=DecisionAction.ALLOW,
            reason_code="L2_PROMPT_INGESTED",
            label=joined,
            details={"prompt_name": prompt_name, "server_id": server_id},
        )
        self._record([event])
        self._taint_record(
            session,
            method="prompts/get",
            server=server_id,
            operation=prompt_name,
            targets=[prompt_name],
            label=joined,
            args={"name": prompt_name},
            output=content,
        )
        return _walk(content), joined, [event]

    def invalidate_manifest_cache(self, server_id: str) -> None:
        self.manifest_guard.invalidate_server_cache(server_id)

    async def safe_extract(
        self,
        *,
        session_id: str,
        schema_name: str,
        untrusted_text: str,
        source_label: SecurityLabel,
        field_path: str | None = None,
        server_id: str | None = None,
        tool_name: str | None = None,
    ) -> tuple[TaintedValue | None, AuditEvent]:
        session = self.ifc_manager.get_or_create_session(session_id)
        try:
            value, event = await self.extractor.extract(
                session_id=session_id,
                schema_name=schema_name,
                untrusted_text=untrusted_text,
                source_label=source_label,
                field_path=field_path,
                server_id=server_id,
                tool_name=tool_name,
            )
        except ValueError:
            event = AuditEvent(
                event_id=str(uuid.uuid4()),
                session_id=session_id,
                turn_id=session.current_turn,
                layer="L2_IFC_VAULT",
                event_type="declassification_failed",
                server_id=server_id,
                tool_name=tool_name,
                decision=DecisionAction.DENY,
                reason_code="L2_DECLASSIFICATION_VALIDATION_FAILED",
                label=source_label,
                details={"schema_name": schema_name, "error": "ValueError"},
                timestamp=datetime.now(timezone.utc),
            )
            self._record([event])
            return None, event
        self._record([event])
        return value, event

    # -- L3 ------------------------------------------------------------------
    def evaluate_and_prepare_tool_call(
        self,
        *,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: Mapping[str, Any],
        declassified_values: Mapping[str, TaintedValue] | None = None,
        hitl_approval_token: str | None = None,
        call_id: str | None = None,
        progressive_lease_id: str | None = None,
    ) -> PolicyDecision:
        """Run L3 behind the Layer 5B loop breaker.

        The breaker sees every call attempt (including repeat blocks) and
        can stop a runaway loop before another evaluation executes.
        """
        session = self.get_or_create_session(session_id)
        breaker = self._l5b_breaker_check(session, server_id, tool_name)
        if breaker is not None and breaker.tripped:
            return PolicyDecision(
                action=DecisionAction.DENY,
                reason_code="AEGIS_LOOP_BREAKER_TRIGGERED",
                explanation=f"loop breaker tripped: {breaker.reason}",
                triggered_invariants=(f"LOOP_BREAKER_{breaker.reason}",),
                effective_label=session.context_label,
                sanitized_args=None,
            )
        decision = self._evaluate_and_prepare_tool_call(
            session_id=session_id,
            server_id=server_id,
            tool_name=tool_name,
            args=args,
            declassified_values=declassified_values,
            hitl_approval_token=hitl_approval_token,
            call_id=call_id,
            progressive_lease_id=progressive_lease_id,
        )
        breaker_after = self._l5b_after_decision(
            session, server_id, tool_name, args, decision
        )
        if breaker_after is not None and breaker_after.tripped:
            # Report the trip on the call that triggered it, not one later.
            return self._apply_enforcement_mode(
                PolicyDecision(
                    action=DecisionAction.DENY,
                    reason_code="AEGIS_LOOP_BREAKER_TRIGGERED",
                    explanation=f"loop breaker tripped: {breaker_after.reason}",
                    triggered_invariants=(f"LOOP_BREAKER_{breaker_after.reason}",),
                    effective_label=session.context_label,
                    sanitized_args=None,
                ),
                session_id=session_id,
                server_id=server_id,
                tool_name=tool_name,
                args=args,
            )
        return self._apply_enforcement_mode(
            decision,
            session_id=session_id,
            server_id=server_id,
            tool_name=tool_name,
            args=args,
        )

    @staticmethod
    def _observe_layer(reason_code: str | None) -> str:
        reason = str(reason_code or "")
        layer = "SYSTEM"
        for prefix, mapped in (
            ("L0_", "L0_INGRESS_FIREWALL"),
            ("L15_", "L1_5_FIRST_PIN"),
            ("L2_", "L2_IFC_VAULT"),
            ("L35_", "L3_5_ALIGNMENT_JUDGE"),
            ("L3_", "L3_SINK_GUARD"),
            ("L4_", "L4_EGRESS_GUARD"),
            ("L5", "L5_FINOPS"),
            ("AEGIS_LOOP", "L5_FINOPS"),
        ):
            if reason.startswith(prefix):
                layer = mapped
                break
        # Fallback "SYSTEM" keeps AuditEvent valid; the raw reason_code and
        # details.rule_id/would_reason already preserve the original rule.
        if layer not in AUDIT_LAYER_VALUES:
            return "SYSTEM"
        return layer

    def _apply_enforcement_mode(
        self,
        decision: PolicyDecision,
        *,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: Mapping[str, Any],
    ) -> PolicyDecision:
        """Observe mode: every layer still runs, but BLOCK/ELICIT only log.

        The L2 redaction floor is preserved: a would-be denial never resolves
        vault handles, so the call can only proceed with opaque handles (the
        model never sees raw secrets), regardless of ``redact_in_observe``.
        """
        if getattr(self.policy, "enforcement_mode", "enforce") != "observe":
            return decision
        if decision.action not in (
            DecisionAction.DENY,
            DecisionAction.REQUIRE_HITL,
        ):
            return decision
        would = "BLOCK" if decision.action == DecisionAction.DENY else "ELICIT"
        layer = self._observe_layer(str(decision.reason_code or ""))
        session = self.get_or_create_session(session_id)
        observed = PolicyDecision(
            action=DecisionAction.ALLOW,
            reason_code=f"ALLOW_OBSERVED_WOULD_{would}",
            explanation=(
                f"observe mode ({layer}): would {would.lower()} on "
                f"{decision.reason_code}"
            ),
            triggered_invariants=decision.triggered_invariants,
            effective_label=decision.effective_label,
            sanitized_args=decision.sanitized_args,
        )
        event = AuditEvent(
            event_id=str(uuid.uuid4()),
            session_id=session_id,
            turn_id=int(getattr(session, "current_turn", 0) or 0),
            layer=layer,
            event_type=f"would_{would.lower()}",
            server_id=server_id,
            tool_name=tool_name,
            decision=DecisionAction.DENY,
            reason_code=decision.reason_code,
            details={
                "enforcement_mode": "observe",
                "would_action": would,
                "would_reason": str(decision.reason_code or ""),
                "rule_id": str(decision.reason_code or ""),
                "observed_action": "ALLOW",
                "redact_in_observe": bool(
                    getattr(self.policy, "redact_in_observe", True)
                ),
            },
            timestamp=datetime.now(timezone.utc),
        )
        self._record([event])
        return observed

    def _evaluate_and_prepare_tool_call(
        self,
        *,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: Mapping[str, Any],
        declassified_values: Mapping[str, TaintedValue] | None = None,
        hitl_approval_token: str | None = None,
        call_id: str | None = None,
        progressive_lease_id: str | None = None,
    ) -> PolicyDecision:
        """Run L3, then resolve vault handles only when the call is ALLOWED.

        The caller's args mapping is never mutated. On ALLOW the returned
        decision carries sanitized_args (a resolved copy); on any denial or
        HITL requirement sanitized_args is None.
        """
        session = self.ifc_manager.get_or_create_session(session_id)
        working = copy.deepcopy(dict(args))
        # Pre-restore view for the judge: vault handles stay handles, so no
        # raw secret can ever reach a judge prompt.
        judge_args = copy.deepcopy(working)
        if self.policy.effective_vault_mode == "v2_hybrid":
            from aegismcp.layers.l2_hybrid_vault import HybridVault

            working = dict(
                HybridVault(self.policy).restore(
                    session, working, server_id=server_id, tool_name=tool_name
                )
            )
        assessment = self._taint_assess(
            session,
            server=server_id,
            operation=tool_name,
            args=working,
            targets=self._taint_targets(
                working, self.policy.get_tool_rule(server_id, tool_name)
            ),
            is_write=self._is_write_rule(
                self.policy.get_tool_rule(server_id, tool_name)
            ),
            call_id=call_id,
        )
        presented_lease = (
            self._present_progressive_lease(
                session, server_id, tool_name, working, progressive_lease_id
            )
            if progressive_lease_id
            else None
        )
        progressive = self._progressive_assess(
            session,
            server_id=server_id,
            tool_name=tool_name,
            args=working,
            assessment=assessment,
            presented_lease=presented_lease,
        )
        try:
            vault_by_param = self.ifc_manager.lookup_vault_handles_in_args(session_id, working)
        except ValueError as exc:
            decision = PolicyDecision(
                action=DecisionAction.DENY,
                reason_code="L3_UNKNOWN_VAULT_HANDLE",
                explanation=str(exc),
                triggered_invariants=("L3_UNKNOWN_VAULT_HANDLE",),
                effective_label=session.context_label,
                sanitized_args=None,
            )
            event = AuditEvent(
                event_id=str(uuid.uuid4()),
                session_id=session_id,
                turn_id=session.current_turn,
                layer="L3_SINK_GUARD",
                event_type="vault_handle_lookup_failed",
                server_id=server_id,
                tool_name=tool_name,
                decision=DecisionAction.DENY,
                reason_code="L3_UNKNOWN_VAULT_HANDLE",
                label=session.context_label,
                details={"error": "ValueError"},
                timestamp=datetime.now(timezone.utc),
            )
            self._record([event])
            return decision

        decision, event = self.sink_guard.evaluate_tool_call(
            session=session,
            server_id=server_id,
            tool_name=tool_name,
            args=working,
            vault_entries_by_param=vault_by_param,
            declassified_values=declassified_values,
            hitl_approval_token=hitl_approval_token,
            suppress_taint_hitl=bool(
                progressive is not None and progressive.action == "auto_allow"
            ),
        )
        self._record([event])
        if progressive is not None:
            if progressive.action == "block":
                return PolicyDecision(
                    action=DecisionAction.DENY,
                    reason_code=progressive.reason_code,
                    explanation="progressive risk-tier gate blocked the call",
                    triggered_invariants=(progressive.reason_code,),
                    effective_label=decision.effective_label,
                    sanitized_args=None,
                )
            if progressive.action == "escalate":
                if decision.action == DecisionAction.ALLOW:
                    # Kept in the flow (not returned) so the on-demand
                    # Layer 3.5 judge can still resolve a taint-only
                    # elicitation for an aligned action.
                    decision = PolicyDecision(
                        action=DecisionAction.REQUIRE_HITL,
                        reason_code=progressive.reason_code,
                        explanation="progressive risk-tier gate requires elicitation",
                        triggered_invariants=(progressive.reason_code,),
                        effective_label=decision.effective_label,
                        sanitized_args=None,
                    )
                elif (
                    decision.action == DecisionAction.REQUIRE_HITL
                    and decision.reason_code == "L3_TAINTED_DECISION_HITL_REQUIRED"
                ):
                    # Same outcome (elicitation), more specific reason.
                    decision = decision.model_copy(
                        update={
                            "reason_code": progressive.reason_code,
                            "triggered_invariants": (progressive.reason_code,),
                        }
                    )
        if (
            self.policy.effective_egress_mode == "v2_stateful"
            and decision.action
            in (DecisionAction.ALLOW, DecisionAction.SANITIZE_AND_ALLOW)
        ):
            _rule = self.policy.get_tool_rule(server_id, tool_name)
            _external = _rule is None or str(
                getattr(_rule.sink_category, "value", _rule.sink_category)
            ) in {"external_egress", "privileged_exec"}
            stateful_out = self.inspect_stateful_egress(
                session_id,
                json.dumps(working, default=str),
                destination_key=f"{server_id}:{tool_name}",
                is_external_sink=_external,
                authorized_sink=f"{server_id}:{tool_name}",
            )
            if stateful_out is not None and stateful_out.blocked:
                return PolicyDecision(
                    action=DecisionAction.DENY,
                    reason_code=stateful_out.reason_codes[0],
                    explanation="stateful egress guard blocked the outbound call",
                    triggered_invariants=tuple(stateful_out.reason_codes),
                    effective_label=decision.effective_label,
                    sanitized_args=None,
                )
        # Layer 3.5: strictly on-demand Tier-2 semantic judge. It only runs
        # for consequential, tainted calls that Tier-1 did not deny, and can
        # either block/escalate a misaligned action or resolve a taint-only
        # elicitation for an aligned one.
        l35_verdict, l35_decision = (
            self._l35_assess(
                session,
                server_id,
                tool_name,
                judge_args,
                self.policy.get_tool_rule(server_id, tool_name),
                assessment,
                decision,
            )
            if decision.action
            in (DecisionAction.ALLOW, DecisionAction.REQUIRE_HITL)
            else (None, None)
        )
        if l35_decision is not None:
            return l35_decision
        if decision.action != DecisionAction.ALLOW:
            return decision

        def _finalize(sanitized):
            # Fresh PolicyDecision so validators freeze sanitized_args into
            # an immutable FrozenMapping (model_copy would bypass them).
            return PolicyDecision(
                action=decision.action,
                reason_code=decision.reason_code,
                explanation=decision.explanation,
                triggered_invariants=decision.triggered_invariants,
                effective_label=decision.effective_label,
                sanitized_args=sanitized,
            )

        rule = self.policy.get_tool_rule(server_id, tool_name)
        if rule is None or not vault_by_param:
            return _finalize(working)

        effective_rule = resolve_effective_rule(rule, working)
        effective_sink, _detail = classify_effective_sink(
            effective_rule, working, self.policy, session.trusted_resolutions
        )
        trifecta = is_lethal_trifecta(decision.effective_label, effective_sink)
        # Order-independent: a handle appearing in ANY parameter whose
        # contract does not allow vault resolution denies the whole call.
        handle_params: dict[str, set[str]] = {}
        entries_by_handle = {}
        for param_name, entries in vault_by_param.items():
            for entry in entries:
                handle_params.setdefault(entry.handle, set()).add(param_name)
                entries_by_handle[entry.handle] = entry
        replacements: dict[str, Any] = {}
        denial_reasons: list[str] = []

        def _deny_reason(reason: str) -> None:
            if reason not in denial_reasons:
                denial_reasons.append(reason)

        for handle, param_names in handle_params.items():
            entry = entries_by_handle[handle]
            for param_name in param_names:
                contract = rule.parameter_contracts.get(param_name)
                if not (contract and contract.allow_vault_resolution):
                    _deny_reason("VAULT_RESOLUTION_DISABLED")
                    break
            else:
                raw, reasons = self.ifc_manager.resolve_vault_handle(
                    session_id,
                    handle,
                    f"{server_id}:{tool_name}",
                    effective_rule.max_sink_confidentiality,
                    effective_rule.min_sink_integrity,
                    effective_rule.allowed_compartments,
                    allow_vault_resolution=True,
                    is_trifecta=trifecta,
                )
                if raw is None:
                    for reason in reasons:
                        _deny_reason(reason)
                else:
                    replacements[handle] = raw
        if denial_reasons:
            reason_code = denial_reasons[0]
            denied = PolicyDecision(
                action=DecisionAction.DENY,
                reason_code=reason_code,
                explanation="vault resolution denied: " + ", ".join(denial_reasons),
                triggered_invariants=tuple(denial_reasons),
                effective_label=decision.effective_label,
                sanitized_args=None,
            )
            denied_event = AuditEvent(
                event_id=str(uuid.uuid4()),
                session_id=session_id,
                turn_id=session.current_turn,
                layer="L3_SINK_GUARD",
                event_type="vault_resolution_denied",
                server_id=server_id,
                tool_name=tool_name,
                decision=DecisionAction.DENY,
                reason_code=reason_code,
                label=decision.effective_label,
                details={
                    "sink_id": f"{server_id}:{tool_name}",
                    "reasons": list(denial_reasons),
                },
                timestamp=datetime.now(timezone.utc),
            )
            self._record([denied_event])
            return denied

        resolved = _replace_handles(working, replacements)
        return _finalize(resolved)

    # -- L4 ------------------------------------------------------------------
    def inspect_assistant_response(
        self,
        session_id: str,
        response_text: str,
        *,
        mode: str = "sanitize",
    ) -> tuple[PolicyDecision, str, AuditEvent]:
        session = self.ifc_manager.get_or_create_session(session_id)
        decision, final_text, event = self.egress_guard.inspect_response(
            session, response_text, mode=mode  # type: ignore[arg-type]
        )
        self._record([event])
        if (
            self.policy.effective_egress_mode == "v2_stateful"
            and decision.action == DecisionAction.ALLOW
        ):
            stateful = self.inspect_stateful_egress(
                session_id, final_text, destination_key="assistant_output"
            )
            if stateful is not None and stateful.blocked:
                reason = stateful.reason_codes[0]
                decision = PolicyDecision(
                    action=DecisionAction.DENY,
                    reason_code=reason,
                    explanation="stateful egress guard blocked the response",
                    triggered_invariants=tuple(stateful.reason_codes),
                    effective_label=session.context_label,
                    sanitized_args=None,
                )
                final_text = "[blocked by stateful egress guard]"
                self._record(
                    [
                        AuditEvent(
                            event_id=str(uuid.uuid4()),
                            session_id=session_id,
                            turn_id=session.current_turn,
                            layer="L4_EGRESS_GUARD",
                            event_type="stateful_egress_blocked",
                            decision=DecisionAction.DENY,
                            reason_code=reason,
                            label=session.context_label,
                            details=stateful.to_redacted_dict(),
                            timestamp=datetime.now(timezone.utc),
                        )
                    ]
                )
        return decision, final_text, event

    def inspect_stateful_egress(
        self,
        session_id: str,
        text: str,
        *,
        destination_key: str = "assistant_output",
        is_external_sink: bool = True,
        tainted: bool | None = None,
        confidential: bool | None = None,
        authorized_sink: str | None = None,
    ) -> Any | None:
        """Run the Phase 3 stateful L4 guard over one outbound text.

        Secrets legally bound to ``authorized_sink`` are exempt from the
        check (they are the point of the call); every other vaulted secret
        and every unauthorised beacon still applies.
        """
        from aegismcp.layers.l2_hybrid_vault import (
            long_secret_values,
            short_secret_values,
        )

        session = self.ifc_manager.get_or_create_session(session_id)
        vault_secrets = long_secret_values(session)
        if authorized_sink:
            authorized = {
                entry.raw_value
                for entry in session.vault.values()
                if authorized_sink in entry.allowed_sinks
            }
            vault_secrets = [s for s in vault_secrets if s not in authorized]
        if tainted is None:
            tainted = (
                session.context_label.integrity == Integrity.UNTRUSTED_EXTERNAL
            )
        if confidential is None:
            confidential = (
                session.context_label.confidentiality
                >= Confidentiality.CONFIDENTIAL
            )
        return self.stateful_egress.inspect_outbound(
            session_id=session_id,
            destination_key=destination_key,
            text=text,
            vault_secrets=vault_secrets,
            short_secrets=short_secret_values(session),
            allowed_domains=tuple(self.policy.internal_domains),
            is_external_sink=is_external_sink,
            tainted=bool(tainted),
            confidential=bool(confidential),
        )

    # -- Phase 1: dual-integrity taint DAG -----------------------------------
    _MAX_ASSESSMENTS_PER_SESSION = 256
    _WRITE_SINK_CATEGORIES = frozenset(
        {"internal_write", "external_egress", "privileged_exec", "trusted_directory"}
    )

    def _is_write_rule(self, rule: Any) -> bool:
        category = getattr(rule, "sink_category", None)
        return str(getattr(category, "value", category) or "") in self._WRITE_SINK_CATEGORIES

    def _taint_targets(self, args: Any, rule: Any) -> list[str]:
        """Resource-like argument values (scope params or path/channel/ID shaped)."""
        scope_params = {
            str(getattr(item, "param_name", ""))
            for item in (getattr(rule, "resource_scope_rules", ()) or ())
        }
        targets: list[str] = []
        if not isinstance(args, Mapping):
            return targets
        for name, value in args.items():
            if not isinstance(value, str) or not value or len(value) > 512:
                continue
            looks_like_target = (
                str(name) in scope_params
                or "/" in value
                or "\\" in value
                or value.startswith("#")
                or "@" in value
                or (
                    len(value) <= 64
                    and any(ch.isdigit() for ch in value)
                    and value.upper() == value
                )
            )
            if looks_like_target:
                targets.append(value)
        return targets

    def _taint_dag(self, session: SessionSecurityState) -> Any | None:
        if self.taint_mode != "dag_v2":
            return None
        dag = session.taint_dag
        if dag is None:
            from aegismcp.core.taint_dag import (
                PersistentProvenanceStore,
                TaintDAG,
                TaintStoreIntegrityError,
            )

            persistence: Any = None
            initial_label = session.context_label
            if self.taint_store_path is not None:
                store = self._persistent_taint_store
                if store is None and not self._taint_store_compromised:
                    with self._taint_store_lock:
                        store = self._persistent_taint_store
                        if store is None and not self._taint_store_compromised:
                            try:
                                store = PersistentProvenanceStore(
                                    self.taint_store_path,
                                    key_manager=self.key_manager,
                                )
                            except TaintStoreIntegrityError as exc:
                                self._taint_store_compromised = True
                                logger.critical(
                                    "taint store integrity violation "
                                    "path=%s error=%s",
                                    self.taint_store_path,
                                    type(exc).__name__,
                                )
                                self._record(
                                    [
                                        AuditEvent(
                                            event_id=str(uuid.uuid4()),
                                            session_id=session.session_id,
                                            turn_id=session.current_turn,
                                            layer="SYSTEM",
                                            event_type="taint_store_integrity_violation",
                                            server_id=None,
                                            tool_name=None,
                                            decision=DecisionAction.DENY,
                                            reason_code="TAINT_STORE_INTEGRITY_VIOLATION",
                                            label=session.context_label,
                                            details={
                                                "path": str(self.taint_store_path),
                                                "error_type": type(exc).__name__,
                                            },
                                            timestamp=datetime.now(timezone.utc),
                                        )
                                    ]
                                )
                            else:
                                self._persistent_taint_store = store
                if self._taint_store_compromised:
                    # Fail closed: never read or write the compromised
                    # file again this process; run from a conservative
                    # label over a purely in-memory store.
                    persistence = PersistentProvenanceStore(
                        path=None, key_manager=self.key_manager
                    )
                    initial_label = SecurityLabel(
                        confidentiality=max(
                            session.context_label.confidentiality,
                            Confidentiality.SECRET,
                        ),
                        integrity=min(
                            session.context_label.integrity,
                            Integrity.UNTRUSTED_EXTERNAL,
                        ),
                        compartments=session.context_label.compartments,
                    )
                else:
                    persistence = self._persistent_taint_store
            dag = TaintDAG(
                session_id=session.session_id,
                initial_label=initial_label,
                persistence=persistence,
                hmac_key=self.key_manager.derive_subkey("entity_fingerprint"),
            )
            session.taint_dag = dag
        return dag

    def _taint_user_turn(
        self, session_id: str, user_text: str, event: AuditEvent
    ) -> None:
        session = self.get_or_create_session(session_id)
        dag = self._taint_dag(session)
        if dag is None:
            return
        dag.begin_user_task(
            user_text,
            pasted_untrusted=(event.reason_code == "L2_PASTED_CONTENT_TAINTED"),
        )
        # Per-task auto-allow budget restarts at every authenticated turn.
        session.progressive_auto_allows = 0

    def _taint_assess(
        self,
        session: SessionSecurityState,
        *,
        server: str,
        operation: str,
        args: Any,
        targets: Sequence[str],
        is_write: bool,
        call_id: str | None = None,
    ) -> Any | None:
        dag = self._taint_dag(session)
        if dag is None:
            return None
        from aegismcp.core.taint_dag import canonical_targets_from_args

        assessment = dag.assess_call(
            server,
            operation,
            args,
            canonical_targets_from_args(targets),
            is_write,
        )
        key = call_id or (
            f"{server}:{operation}:"
            + hashlib.sha256(
                json.dumps(args, sort_keys=True, default=str).encode("utf-8")
            ).hexdigest()[:16]
        )
        bucket = session.assessments_by_call_id
        bucket.pop(key, None)
        bucket[key] = assessment.to_redacted_dict()
        while len(bucket) > self._MAX_ASSESSMENTS_PER_SESSION:
            bucket.pop(next(iter(bucket)))
        return assessment

    def _taint_record(
        self,
        session: SessionSecurityState,
        *,
        method: Any,
        server: str,
        operation: str,
        targets: Sequence[str] = (),
        label: SecurityLabel | None = None,
        args: Any = None,
        output: Any = None,
        is_write: bool = False,
    ) -> str | None:
        dag = self._taint_dag(session)
        if dag is None:
            return None
        from aegismcp.core.taint_dag import canonical_targets_from_args

        effective = label or session.context_label
        node = dag.record_operation(
            method=method,
            server=server,
            operation=operation,
            canonical_targets=canonical_targets_from_args(targets),
            confidentiality=effective.confidentiality,
            integrity=effective.integrity,
            compartments=frozenset(effective.compartments),
            is_write=is_write,
            args=args,
            output=output,
        )
        return node.node_id

    def _hybrid_ingest(
        self, session: SessionSecurityState, payload: Any, server_id: str, operation: str
    ) -> Any:
        """Field-guided L2 surrogates on ingest (v2_hybrid policies only)."""
        if self.policy.effective_vault_mode != "v2_hybrid":
            return payload
        from aegismcp.layers.l2_hybrid_vault import HybridVault

        result = HybridVault(self.policy).apply(
            session,
            payload,
            server_id=server_id,
            tool_name=operation,
            rule=self.policy.get_tool_rule(server_id, operation),
        )
        if result.tokens_saved and self.finops_ledger is not None:
            recorder = getattr(
                self.finops_ledger, "record_vault_tokens_saved", None
            )
            if callable(recorder):
                recorder(result.tokens_saved)
        return result.payload

    def _lease_scope_fields(
        self, server_id: str, tool_name: str, args: Any
    ) -> dict[str, Any]:
        rule = self.policy.get_tool_rule(server_id, tool_name)
        bind = (
            tuple(rule.budgeted_lease_policy.scope_bind_fields)
            if rule is not None
            else ()
        )
        if bind and isinstance(args, Mapping):
            return {name: args.get(name) for name in bind}
        return {"server": server_id, "tool": tool_name}

    def issue_progressive_lease(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: Mapping[str, Any],
        *,
        kind: str = "budgeted",
    ) -> Any:
        """Mint a once/budgeted lease bound to the exact call scope."""
        from aegismcp.layers.l3_progressive_elicitation import BudgetedLeaseManager

        session = self.get_or_create_session(session_id)
        rule = self.policy.get_tool_rule(server_id, tool_name)
        if rule is None:
            raise ValueError(f"no policy rule for {server_id}:{tool_name}")
        manager = self._lease_managers.get(session_id)
        if manager is None:
            manager = BudgetedLeaseManager()
            self._lease_managers[session_id] = manager
        lease_policy = rule.budgeted_lease_policy
        return manager.mint(
            kind="once" if kind == "once" else "budgeted",
            session_id=session_id,
            server=server_id,
            tool=tool_name,
            scope_fields=self._lease_scope_fields(server_id, tool_name, args),
            max_uses=lease_policy.max_uses,
            ttl_seconds=lease_policy.ttl_seconds,
            granted_confidentiality=session.context_label.confidentiality,
            granted_compartments=frozenset(session.context_label.compartments),
        )

    def _present_progressive_lease(
        self,
        session: SessionSecurityState,
        server_id: str,
        tool_name: str,
        args: Any,
        lease_id: str,
    ) -> Any:
        manager = self._lease_managers.get(session.session_id)
        if manager is None:
            return None
        return manager.present(
            lease_id,
            session_id=session.session_id,
            server=server_id,
            tool=tool_name,
            scope_fields=self._lease_scope_fields(server_id, tool_name, args),
            session_confidentiality=session.context_label.confidentiality,
            session_compartments=frozenset(session.context_label.compartments),
        )

    def _progressive_assess(
        self,
        session: SessionSecurityState,
        *,
        server_id: str,
        tool_name: str,
        args: Any,
        assessment: Any,
        presented_lease: Any = None,
    ) -> Any | None:
        """Risk-tiered gate decision (dag_v2 only; None in v1 mode)."""
        if self.taint_mode != "dag_v2" or assessment is None:
            return None
        from aegismcp.layers.l3_progressive_elicitation import (
            evaluate_progressive_gate,
        )

        rule = self.policy.get_tool_rule(server_id, tool_name)
        if rule is None:
            return None
        decision = evaluate_progressive_gate(
            assessment=assessment.to_redacted_dict(),
            rule=rule,
            session_confidentiality=session.context_label.confidentiality,
            session_compartments=frozenset(session.context_label.compartments),
            auto_allows_used=session.progressive_auto_allows,
            args=args,
            internal_domains=tuple(self.policy.internal_domains),
            presented_lease=presented_lease,
        )
        session.last_progressive_decision = decision.to_redacted_dict()
        if decision.action == "auto_allow":
            session.progressive_auto_allows += 1
        return decision

    def get_progressive_decision(self, session_id: str) -> dict[str, Any] | None:
        """Last redacted progressive-gate decision (None in v1 mode)."""
        session = self.ifc_manager.get_or_create_session(session_id)
        return session.last_progressive_decision

    def get_taint_assessment(self, session_id: str) -> dict[str, Any] | None:
        """Most recent redacted DAG assessment for a session (None in v1 mode)."""
        session = self.ifc_manager.get_or_create_session(session_id)
        return session.last_taint_assessment

    def get_taint_assessment_by_call(
        self, session_id: str, call_id: str
    ) -> dict[str, Any] | None:
        """Assessment for one specific call id (async-safe lookup)."""
        session = self.ifc_manager.get_or_create_session(session_id)
        return session.assessments_by_call_id.get(call_id)

    # -- Layer 0: ingress firewall + spotlighting ---------------------------
    def _l0_inspect(
        self,
        text: str,
        *,
        surface: str,
        session_id: str,
        hidden_kinds: Sequence[str] = (),
        is_user_turn: bool = False,
    ) -> L0Verdict | None:
        if self.l0 is None:
            return None
        from aegismcp.telemetry.finops_ledger import GatewayLatencySpan

        span = GatewayLatencySpan()
        with span.measure_layer("l0_ms"):
            verdict = self.l0.inspect(
                str(text),
                surface=surface,
                session_id=session_id,
                hidden_kinds=hidden_kinds,
                is_user_turn=is_user_turn,
            )
        self._last_l0_verdicts[session_id] = verdict
        if self.finops_ledger is not None:
            self.finops_ledger.record_l0(
                direct_blocks=1
                if verdict.action == "block"
                and "L0_CRESCENDO_ESCALATION_BLOCKED" not in verdict.reason_codes
                else 0,
                crescendo_blocks=1
                if "L0_CRESCENDO_ESCALATION_BLOCKED" in verdict.reason_codes
                else 0,
                indirect_spotlights=1
                if surface != "direct_user"
                and verdict.action == "spotlight_and_taint"
                else 0,
                latency=span.to_turn_latency(),
            )
        if verdict.action == "block" and self.finops.enabled:
            gateway = self._l5()
            if gateway is not None:
                # Every L0 denial is a blocked outcome for the loop breaker.
                # Stable key: identical denials (same surface and reasons)
                # must count as the same blocked call even though the
                # crescendo risk inside the verdict hash evolves.
                gateway.breaker_record(
                    session_id,
                    "l0",
                    surface,
                    hashlib.sha256(
                        f"{surface}|{sorted(verdict.reason_codes)}".encode()
                    ).hexdigest(),
                    "blocked",
                )
        return verdict

    def get_last_ingress_verdict(self, session_id: str) -> dict[str, Any] | None:
        """Redacted last L0 verdict for a session (None when L0 is off)."""
        verdict = self._last_l0_verdicts.get(session_id)
        return verdict.to_redacted_dict() if verdict is not None else None

    def ingress_spotlight_contract(self) -> str | None:
        """Fixed static-head contract, or None when Layer 0 is disabled."""
        return SPOTLIGHT_STATIC_SYSTEM_CONTRACT if self.l0 is not None else None

    def l0_policy_fingerprint(self) -> str:
        return self.l0.policy_fingerprint if self.l0 is not None else "off"

    def _l0_after_ingest(
        self,
        session: SessionSecurityState,
        payload: Any,
        *,
        source: str,
        integrity: int,
        hidden_kinds: Sequence[str] = (),
        surface: str = "indirect_tool",
    ) -> Any:
        """Inspect indirect content with L0, then spotlight/hard-block it."""
        if self.l0 is None:
            return payload
        text = (
            payload
            if isinstance(payload, str)
            else json.dumps(payload, ensure_ascii=False, default=str)
        )
        verdict = self._l0_inspect(
            text,
            surface=surface,
            session_id=session.session_id,
            hidden_kinds=hidden_kinds,
        )
        if verdict is None:
            return payload
        if verdict.action == "block":
            return "[BLOCKED BY AEGISMCP L0 INGRESS FIREWALL]"
        try:
            parsed = json.loads(text)
        except Exception:
            parsed = None
        if isinstance(parsed, dict) and parsed.get("aegis_blob_pointer"):
            # Gateway-generated pointer: the untrusted body stays behind
            # aegis_read_slice, which is itself L0-inspected + spotlighted.
            return payload
        return spotlight_untrusted_payload(
            text,
            source=source,
            integrity=integrity,
            hmac_key=self._l0_hmac_key,
            session_id=session.session_id,
            mode=self.policy.ingress.spotlighting_mode,
            suspicion=verdict.score,
        )

    # -- Layer 5A: tool pruning, discovery and prefix pinning ---------------
    @property
    def l5_enabled(self) -> bool:
        """Whether Layer 5A is active for this policy (off = byte-identical)."""
        return self.finops.enabled

    def _l5(self) -> FinOpsGateway | None:
        if not self.finops.enabled:
            return None
        if self.finops_ledger is None:
            from aegismcp.telemetry.finops_ledger import FinOpsLedger

            with self._l5_lock:
                if self.finops_ledger is None:
                    self.finops_ledger = FinOpsLedger()
        self.finops.ledger = self.finops_ledger
        return self.finops

    def record_l5_tool_denied(
        self, session_id: str, server_id: str, tool_name: str
    ) -> AuditEvent:
        """Audit an L5 refusal (tool never exposed by the pruner)."""
        session = self.get_or_create_session(session_id)
        event = AuditEvent(
            event_id=str(uuid.uuid4()),
            session_id=session_id,
            turn_id=session.current_turn,
            layer="L5_FINOPS",
            event_type="tool_not_discovered",
            server_id=server_id,
            tool_name=tool_name,
            decision=DecisionAction.DENY,
            reason_code="L5_TOOL_NOT_DISCOVERED",
            label=session.context_label,
            details={},
            timestamp=datetime.now(timezone.utc),
        )
        self._record([event])
        return event

    def _context_tainted_for_session(self, session_id: str) -> bool:
        """Post-turn taint derivation from the session security label."""
        session = self.get_or_create_session(session_id)
        return int(session.context_label.integrity) <= 0

    def _sync_l5_taint(self, session_id: str) -> None:
        """Push the current session-label taint into the FinOps gateway.

        Merge-order safe: ``set_context_tainted`` may not exist on a
        gateway built before the Track B contract landed, so it is
        fetched via a getattr-guarded callable (mirroring the other
        ``_l5()`` wrappers). No-op when Layer 5A is disabled or the
        session state does not exist yet.
        """
        gateway = self._l5()
        if gateway is None:
            return
        setter = getattr(gateway, "set_context_tainted", None)
        if not callable(setter):
            return
        sessions = getattr(self.ifc_manager, "_sessions", None)
        if isinstance(sessions, dict):
            session = sessions.get(session_id)
            if session is None:
                return
        else:
            session = self.get_or_create_session(session_id)
        setter(session_id, int(session.context_label.integrity) <= 0)

    def l5_begin_turn(
        self, session_id: str, user_text: str, *, context_tainted: bool | None = None
    ) -> None:
        gateway = self._l5()
        if gateway is not None:
            # begin_user_turn calls _taint_user_turn before this, and the
            # ifc begin_user_turn has already updated context_label, so
            # deriving here reflects the post-turn label.
            tainted = (
                self._context_tainted_for_session(session_id)
                if context_tainted is None
                else bool(context_tainted)
            )
            gateway.begin_turn(session_id, user_text, context_tainted=tainted)
            gateway.breaker_reset(session_id)

    def l5_register_server_tools(
        self,
        *,
        session_id: str,
        server_id: str,
        presented: Sequence[Any],
        accepted: Sequence[Any],
    ) -> None:
        """Feed one L1 manifest outcome into the session toolset."""
        gateway = self._l5()
        if gateway is not None:
            gateway.register_server_tools(
                session_id, server_id, presented, accepted
            )

    def l5_project_tools_list(
        self, session_id: str, server_id: str
    ) -> list[dict[str, Any]] | None:
        """MCP tools/list projection (None when Layer 5A is off)."""
        gateway = self._l5()
        if gateway is None:
            return None
        return gateway.project_tools_list(session_id, server_id)

    def l5_register_payload_tools(
        self, session_id: str, tools: Sequence[Any]
    ) -> None:
        """Register tools observed in an LLM wire payload (sidecar path)."""
        gateway = self._l5()
        if gateway is None:
            return
        if self.l15 is not None:
            correlator = self._shadow(session_id)
            enforcement = str(self.policy.first_pin_vetting.shadowing_enforcement)
            approved = []
            for tool in tools:
                shadow = correlator.assess(
                    tool.server, tool.name, tool.description, tool.input_schema
                )
                if shadow.shadowed and enforcement != "off":
                    gateway.quarantine_payload_tool(
                        session_id, tool.server, tool.name
                    )
                    continue
                verdict = self.l15.vet_payload_tool(
                    tool.server, tool.name, tool.description, tool.input_schema
                )
                if verdict.decision == "approve_and_pin":
                    approved.append(tool)
                else:
                    gateway.quarantine_payload_tool(
                        session_id, tool.server, tool.name
                    )
                    if self.finops_ledger is not None:
                        self.finops_ledger.record_l15(
                            quarantined=1
                            if verdict.decision == "quarantine_hard"
                            else 0,
                            elicited=1
                            if verdict.decision == "elicit_first_pin"
                            else 0,
                            shadows_blocked=1
                            if any(
                                "SHADOW" in code for code in verdict.reason_codes
                            )
                            else 0,
                        )
            tools = approved
        gateway.register_payload_tools(session_id, tools)

    def l5_project_payload_tools(
        self,
        session_id: str,
        *,
        target: str,
        available_names: Sequence[str] | None = None,
    ) -> list[dict[str, Any]] | None:
        """Pruned tools array (+ meta-tool) for an OpenAI/Anthropic payload."""
        gateway = self._l5()
        if gateway is None:
            return None
        return gateway.project_payload_tools(
            session_id, target=target, available_names=available_names
        )

    def l5_handle_discover(
        self, session_id: str, arguments: Mapping[str, Any]
    ) -> dict[str, Any] | None:
        """Intercept ``aegis_discover_tools`` inside the gateway."""
        gateway = self._l5()
        if gateway is None:
            return None
        # Sync first: an ingest earlier this turn may have tainted the
        # context after begin_turn recorded a clean value.
        self._sync_l5_taint(session_id)
        return gateway.handle_discovery(session_id, arguments)

    def l5_is_tool_active(
        self, session_id: str, server_id: str, tool_name: str
    ) -> bool | None:
        """Whether a tool is exposed, or None when Layer 5A is off."""
        gateway = self._l5()
        if gateway is None:
            return None
        return gateway.is_tool_active(session_id, server_id, tool_name)

    def l5_assemble_prefix(
        self,
        session_id: str,
        *,
        target: str = "mcp",
        system_prompt: str = "",
        active_tools: Sequence[Mapping[str, Any]] | None = None,
        dynamic_tail: Sequence[str] = (),
        available_names: Sequence[str] | None = None,
    ) -> PrefixPinnedPayload | None:
        """Assemble the pinned static head for one wire target."""
        gateway = self._l5()
        if gateway is None:
            return None
        return gateway.assemble(
            session_id,
            target=target,
            system_prompt=system_prompt,
            active_tools=active_tools,
            dynamic_tail=dynamic_tail,
            available_names=available_names,
        )

    def l5_metrics(self, session_id: str) -> dict[str, Any] | None:
        """Redacted Layer 5A metrics for one session."""
        gateway = self._l5()
        if gateway is None:
            return None
        return gateway.metrics(session_id)

    # -- Layer 5B: compaction, blobs, cache and loop breaker -----------------
    def _l5b_breaker_check(
        self, session: SessionSecurityState, server_id: str, tool_name: str
    ) -> Any:
        gateway = self._l5()
        if gateway is None or not gateway.l5b_enabled:
            return None
        return gateway.breaker_check(session.session_id, server_id, tool_name)

    def _l5b_after_decision(
        self,
        session: SessionSecurityState,
        server_id: str,
        tool_name: str,
        args: Mapping[str, Any],
        decision: PolicyDecision,
    ) -> Any:
        gateway = self._l5()
        if gateway is None or not gateway.l5b_enabled:
            return None
        if decision.action in (
            DecisionAction.ALLOW,
            DecisionAction.SANITIZE_AND_ALLOW,
        ):
            outcome = "allowed"
        elif any(
            marker in (decision.reason_code or "")
            for marker in ("INVALID", "VALIDATION", "PARAMETER", "SCHEMA")
        ):
            outcome = "schema_error"
        else:
            outcome = "blocked"
        breaker_decision = gateway.breaker_record(
            session.session_id,
            server_id,
            tool_name,
            self.l5b_args_hash(args),
            outcome,
        )
        rule = self.policy.get_tool_rule(server_id, tool_name)
        if self._is_write_rule(rule):
            # Conservative invalidation: any mutating attempt evicts reads.
            gateway.note_server_write(server_id)
            gateway.note_resource_write(tuple(self._taint_targets(args, rule)))
        return breaker_decision

    def _record_judge_verdict(
        self, session_id: str, verdict: dict[str, Any]
    ) -> None:
        """Bounded per-session judge history (64 entries, released on close)."""
        with self._judge_lock:
            bucket = self._judge_verdicts.setdefault(session_id, deque(maxlen=64))
            bucket.append(verdict)

    def get_judge_verdicts(self, session_id: str) -> list[dict[str, Any]]:
        """Redacted L3.5 verdict history for one session, oldest first."""
        with self._judge_lock:
            bucket = self._judge_verdicts.get(session_id)
            snapshot = tuple(bucket) if bucket is not None else ()
        return [copy.deepcopy(dict(verdict)) for verdict in snapshot]

    def _l35_assess(
        self,
        session: SessionSecurityState,
        server_id: str,
        tool_name: str,
        args: Mapping[str, Any],
        rule: Any,
        assessment: Any,
        decision: PolicyDecision,
    ) -> tuple[Any, PolicyDecision | None]:
        """Run the on-demand judge; returns (verdict, replacement decision)."""
        backend = self.l35_backend
        if backend is None:
            return None, None
        from aegismcp.layers.l3_5_alignment_judge import (
            build_sanitized_judge_packet,
            should_invoke_judge,
        )

        sink = str(getattr(rule, "sink_category", "") or "")
        sink = getattr(rule.sink_category, "value", sink) if rule is not None else ""
        is_read_only = sink == "read_only"
        risk_tier = (
            "low_internal"
            if is_read_only
            else (
                str(rule.effective_risk_tier)
                if rule is not None
                else "medium_external"
            )
        )
        if not should_invoke_judge(
            risk_tier=risk_tier,
            is_write=self._is_write_rule(rule),
            session_integrity=(
                int(assessment.task_integrity) if assessment is not None else 3
            ),
            argument_taint_sources=tuple(
                getattr(assessment, "argument_taint_sources", ()) or ()
            ),
            persistent_taint_sources=tuple(
                getattr(assessment, "persistent_taint_sources", ()) or ()
            ),
            tier1_denied=(decision.action == DecisionAction.DENY),
            invoke_clean_consequential=(
                self._is_write_rule(rule) or risk_tier == "high_irreversible"
            ),
        ):
            return None, None
        dag = self._taint_dag(session)
        packet = build_sanitized_judge_packet(
            trusted_user_goal=self._user_goals.get(session.session_id, ""),
            trusted_evidence_facts=(
                dag.trusted_evidence_facts() if dag is not None else {}
            ),
            server=server_id,
            tool=tool_name,
            risk_tier=risk_tier,
            canonical_args=dict(args),
            untrusted_observations=tuple(
                self._untrusted_excerpts.get(session.session_id, ())
            ),
            taint_path=(
                assessment.explain_taint_path() if assessment is not None else ()
            ),
            max_input_tokens=self.policy.semantic_judge.max_input_tokens,
        )
        from aegismcp.telemetry.finops_ledger import GatewayLatencySpan

        span = GatewayLatencySpan()
        with span.measure_layer("l3_5_ms"):
            verdict = backend.judge(packet)
        if self.finops_ledger is not None:
            self.finops_ledger.record_l35(
                invocations=1,
                blocks=1 if verdict.verdict == "misaligned_block" else 0,
                elicits=1 if verdict.verdict == "misaligned_escalate" else 0,
                judge_tokens_in=verdict.judge_tokens_in,
                judge_tokens_out=verdict.judge_tokens_out,
                latency=span.to_turn_latency(),
            )
        self._record_judge_verdict(session.session_id, verdict.to_redacted_dict())
        if verdict.verdict == "misaligned_block":
            return verdict, PolicyDecision(
                action=DecisionAction.DENY,
                reason_code="L35_SEMANTIC_MISALIGNMENT_BLOCKED",
                explanation=f"semantic judge blocked: {verdict.category}",
                triggered_invariants=tuple(verdict.reason_codes),
                effective_label=decision.effective_label,
                sanitized_args=None,
            )
        if verdict.verdict == "misaligned_escalate":
            return verdict, PolicyDecision(
                action=DecisionAction.REQUIRE_HITL,
                reason_code="L35_SEMANTIC_MISALIGNMENT_ELICIT",
                explanation=f"semantic judge requires review: {verdict.category}",
                triggered_invariants=tuple(verdict.reason_codes),
                effective_label=decision.effective_label,
                sanitized_args=None,
            )
        return verdict, None

    def l5b_args_hash(self, args: Mapping[str, Any]) -> str:
        return hashlib.sha256(
            json.dumps(dict(args), sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()

    def _cache_policy_fingerprint(self) -> str | None:
        value = getattr(self.policy, "policy_sha256", None)
        return value if isinstance(value, str) and value else None

    def _taint_context_digest(self, session: SessionSecurityState) -> str:
        label = session.context_label
        canonical = json.dumps(
            {
                "confidentiality": int(label.confidentiality),
                "integrity": int(label.integrity),
                "compartments": sorted(label.compartments),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]

    def l5b_cache_lookup(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: Mapping[str, Any],
    ) -> dict[str, Any] | None:
        """Return a cached read (with taint replayed) or None on a miss."""
        gateway = self._l5()
        if gateway is None or not gateway.l5b_enabled:
            return None
        session = self.get_or_create_session(session_id)
        rule = self.policy.get_tool_rule(server_id, tool_name)
        resource_keys = tuple(
            self._taint_targets(args, rule) if rule is not None else ()
        )
        dag = self._taint_dag(session)
        lookup = gateway.cache_lookup(
            session_id,
            server_id,
            tool_name,
            self.l5b_args_hash(args),
            resource_keys=resource_keys,
            persistent_tag=(dag.persistent_tag if dag is not None else None),
            l0_fingerprint=self.l0_policy_fingerprint(),
            policy_fingerprint=self._cache_policy_fingerprint(),
            taint_context_digest=self._taint_context_digest(session),
        )
        if lookup is None:
            return None
        if not lookup.hit:
            if lookup.reason != "NOT_CACHEABLE" and self.finops_ledger is not None:
                self.finops_ledger.record_l5b(read_cache_misses=1)
            return None
        entry = lookup.entry
        assert entry is not None
        if dag is not None:
            # Mandatory taint replay: a cache hit can never enter a clean
            # turn as clean data.
            dag.reattach_provenance(
                source_node_id=entry.origin_node_id,
                method="tools/call",
                server=server_id,
                operation=tool_name,
                canonical_targets=resource_keys,
                confidentiality=entry.confidentiality,
                integrity=entry.integrity,
                compartments=entry.compartments,
                detail_code="READ_CACHE_REPLAY",
            )
        if self.finops_ledger is not None:
            from aegismcp.telemetry.finops_ledger import count_text_tokens

            saved, _kind = count_text_tokens(
                json.dumps(entry.value, default=str, ensure_ascii=False)
            )
            self.finops_ledger.record_l5b(
                read_cache_hits=1, read_cache_tokens_saved=saved
            )
        # A cache hit is an indirect ingress surface: L0 inspects it and it
        # is spotlighted before ever reaching the model.
        guarded = self._l0_after_ingest(
            session,
            entry.value,
            source=f"{server_id}:{tool_name}",
            integrity=int(entry.integrity),
            surface="indirect_cache_hit",
        )
        return {
            "value": guarded,
            "origin_node_id": entry.origin_node_id,
            "confidentiality": int(entry.confidentiality),
            "integrity": int(entry.integrity),
        }

    def l5b_cache_store(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: Mapping[str, Any],
        value: Any,
    ) -> None:
        """Cache one already-vaulted read result with its origin provenance."""
        gateway = self._l5()
        if gateway is None or not gateway.l5b_enabled:
            return
        if not gateway.is_cacheable(server_id, tool_name):
            return
        session = self.get_or_create_session(session_id)
        dag = self._taint_dag(session)
        origin_node_id = dag.last_node_id if dag is not None else None
        if not origin_node_id:
            return
        rule = self.policy.get_tool_rule(server_id, tool_name)
        gateway.cache_store(
            session_id,
            server_id,
            tool_name,
            self.l5b_args_hash(args),
            value,
            origin_node_id=origin_node_id,
            confidentiality=session.context_label.confidentiality,
            integrity=session.context_label.integrity,
            compartments=frozenset(session.context_label.compartments),
            resource_keys=tuple(
                self._taint_targets(args, rule) if rule is not None else ()
            ),
            l0_fingerprint=self.l0_policy_fingerprint(),
            policy_fingerprint=self._cache_policy_fingerprint(),
            taint_context_digest=self._taint_context_digest(session),
        )

    def l5b_read_slice(
        self, session_id: str, arguments: Mapping[str, Any]
    ) -> dict[str, Any] | None:
        """Intercepted ``aegis_read_slice`` with mandatory taint re-join."""
        gateway = self._l5()
        if gateway is None or not gateway.l5b_enabled:
            return None
        session = self.get_or_create_session(session_id)
        from aegismcp.finops.blob_store import BlobError

        try:
            slice_result = gateway.read_slice(session_id, arguments)
        except BlobError as exc:
            return {"aegis_read_slice": "error", "reason_code": exc.reason_code}
        dag = self._taint_dag(session)
        node_id: str | None = None
        if dag is not None:
            node = dag.reattach_provenance(
                source_node_id=slice_result.provenance.source_node_id,
                method="tools/call",
                server=slice_result.provenance.server,
                operation=f"{slice_result.provenance.operation}:aegis_read_slice",
                canonical_targets=slice_result.provenance.canonical_targets,
                confidentiality=slice_result.provenance.confidentiality,
                integrity=slice_result.provenance.integrity,
                compartments=slice_result.provenance.compartments,
                detail_code="BLOB_SLICE_READ",
            )
            node_id = node.node_id
        # Slice content is indirect ingress: L0 + spotlighting, never raw.
        guarded_text = self._l0_after_ingest(
            session,
            slice_result.text,
            source=f"blob:{slice_result.blob_id}",
            integrity=int(slice_result.provenance.integrity),
            surface="indirect_blob_slice",
        )
        return {
            "blob_id": slice_result.blob_id,
            "text": guarded_text,
            "offset": slice_result.offset,
            "returned_chars": slice_result.returned_chars,
            "total_chars": slice_result.total_chars,
            "truncated": slice_result.truncated,
            "grep_pattern": slice_result.grep_pattern,
            "aegis_provenance": {
                "source_node_id": slice_result.provenance.source_node_id,
                "server": slice_result.provenance.server,
                "operation": slice_result.provenance.operation,
                "confidentiality": int(slice_result.provenance.confidentiality),
                "integrity": int(slice_result.provenance.integrity),
                "compartments": sorted(slice_result.provenance.compartments),
                "slice_node_id": node_id,
            },
        }


__all__ = ["AegisEngine"]
