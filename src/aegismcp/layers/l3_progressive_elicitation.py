"""Layer 3 progressive elicitation and budgeted leases (Phase 2).

Risk-tiered decision engine on top of the Phase 1 taint DAG assessment:

- ``low_internal``: auto-allow only when four deterministic invariants
  hold (no confidentiality/compartment downgrade, clean recipient
  lineage, no untrusted-derived external URL, no evicted lineage, and a
  per-task auto-allow cap); otherwise escalate to native elicitation.
- ``medium_external``: elicitation with an optional *budgeted* lease --
  bound to an exact, case-sensitive canonical scope and automatically
  revoked the moment session confidentiality or compartments expand
  beyond what the lease was granted.
- ``high_irreversible``: always checks the strictly monotonic session
  context integrity ``I_ctx`` (never only task integrity), never accepts
  a budgeted lease, and hard-blocks or requires a single-use approval.

Only redaction-safe metadata (node ids, lattice levels, reason codes)
ever appears in the elicitation summary.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Literal

from aegismcp.core.models import (
    Confidentiality,
    Integrity,
    ToolPolicyRule,
)

RiskTier = Literal["low_internal", "medium_external", "high_irreversible"]
GateAction = Literal["auto_allow", "escalate", "block", "passthrough"]
LeaseKind = Literal["once", "budgeted"]
LeaseStatus = Literal["valid", "exhausted", "revoked", "expired"]

# Decision reason codes (logged to the redacting audit sink).
AUTO_LOW_INTERNAL_CLEAN_LINEAGE = "AUTO_LOW_INTERNAL_CLEAN_LINEAGE"
ESCALATED_UNTRUSTED_RECIPIENT = "ESCALATED_UNTRUSTED_RECIPIENT"
ESCALATED_UNTRUSTED_URL = "ESCALATED_UNTRUSTED_URL"
ESCALATED_CONFIDENTIALITY_DOWNGRADE = "ESCALATED_CONFIDENTIALITY_DOWNGRADE"
ESCALATED_AUTO_CAP_EXCEEDED = "ESCALATED_AUTO_CAP_EXCEEDED"
ESCALATED_LINEAGE_EVICTED_FAIL_CLOSED = "ESCALATED_LINEAGE_EVICTED_FAIL_CLOSED"
MEDIUM_TIER_ELICITATION_REQUIRED = "MEDIUM_TIER_ELICITATION_REQUIRED"
LEASE_CONSUMED_BUDGETED = "LEASE_CONSUMED_BUDGETED"
LEASE_CONSUMED_ONCE = "LEASE_CONSUMED_ONCE"
REVOKED_CONFIDENTIALITY_ESCALATION = "REVOKED_CONFIDENTIALITY_ESCALATION"
REVOKED_COMPARTMENT_EXPANSION = "REVOKED_COMPARTMENT_EXPANSION"
HIGH_TIER_BLOCKED_CTX_TAINT = "HIGH_TIER_BLOCKED_CTX_TAINT"
HIGH_TIER_ELICITATION_REQUIRED = "HIGH_TIER_ELICITATION_REQUIRED"
HIGH_TIER_BUDGETED_LEASE_REJECTED = "HIGH_TIER_BUDGETED_LEASE_REJECTED"
LEASE_EXPIRED = "LEASE_EXPIRED"
LEASE_SCOPE_MISMATCH = "LEASE_SCOPE_MISMATCH"
LEASE_IDENTITY_MISMATCH = "LEASE_IDENTITY_MISMATCH"
LEASE_EXHAUSTED = "LEASE_EXHAUSTED"
LEASE_UNKNOWN = "LEASE_UNKNOWN"
LEASE_REPLAY_REJECTED = "LEASE_REPLAY_REJECTED"

URI_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>)]+")
_SCHEME_HOST_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://([^/]*)(.*)$")


def canonical_scope_value(value: Any) -> str:
    """Canonical scope value: case preserved except URI scheme/host.

    IDs, channel names and path segments keep their exact case -- these
    values authorize actions, so they must never be casefolded like the
    P_res taint keys.
    """
    text = str(value).strip().replace("\\", "/")
    match = _SCHEME_HOST_RE.match(text)
    if match:
        scheme = match.group(1).lower()
        host = match.group(2).lower()
        return f"{scheme}://{host}{match.group(3)}"
    return text


def exact_canonical_scope_hash(scope_fields: Mapping[str, Any]) -> str:
    """SHA-256 over exact canonical scope fields (case-sensitive binding)."""
    canonical = {
        str(key): canonical_scope_value(value)
        for key, value in sorted(scope_fields.items())
    }
    payload = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ProgressiveLease:
    """A single-use or budgeted approval bound to one exact scope."""

    lease_id: str
    kind: LeaseKind
    session_id: str
    server: str
    tool: str
    scope_hash: str
    max_uses: int
    remaining_uses: int
    expires_at: float
    granted_confidentiality: Confidentiality
    granted_compartments: frozenset[str]
    revoked_reason: str | None = None

    def to_redacted_dict(self) -> dict[str, Any]:
        return {
            "lease_id_prefix": self.lease_id[:8],
            "kind": self.kind,
            "server": self.server,
            "tool": self.tool,
            "scope_hash": self.scope_hash,
            "max_uses": self.max_uses,
            "remaining_uses": self.remaining_uses,
            "expires_in_s": round(self.expires_at, 3),
            "granted_confidentiality": int(self.granted_confidentiality),
            "granted_compartments": sorted(self.granted_compartments),
            "revoked_reason": self.revoked_reason,
        }


@dataclass(frozen=True)
class LeasePresentation:
    """Outcome of presenting a lease to the manager."""

    passed: bool
    reason_code: str
    lease: ProgressiveLease | None = None


class BudgetedLeaseManager:
    """Thread-safe lease mint/present/revoke with fail-closed semantics."""

    def __init__(self, clock: Callable[[], float] | None = None) -> None:
        self._clock = clock or time.monotonic
        self._leases: dict[str, ProgressiveLease] = {}
        self._lock = threading.Lock()

    def mint(
        self,
        *,
        kind: LeaseKind,
        session_id: str,
        server: str,
        tool: str,
        scope_fields: Mapping[str, Any],
        max_uses: int = 1,
        ttl_seconds: int = 900,
        granted_confidentiality: Confidentiality = Confidentiality.PUBLIC,
        granted_compartments: frozenset[str] = frozenset(),
    ) -> ProgressiveLease:
        if kind == "once":
            max_uses = 1
        if max_uses < 1:
            raise ValueError("max_uses must be >= 1")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")
        lease = ProgressiveLease(
            lease_id=secrets.token_hex(16),  # 128-bit CSPRNG
            kind=kind,
            session_id=str(session_id),
            server=str(server),
            tool=str(tool),
            scope_hash=exact_canonical_scope_hash(scope_fields),
            max_uses=max_uses,
            remaining_uses=max_uses,
            expires_at=self._clock() + ttl_seconds,
            granted_confidentiality=granted_confidentiality,
            granted_compartments=frozenset(granted_compartments),
        )
        with self._lock:
            self._leases[lease.lease_id] = lease
        return lease

    def get(self, lease_id: str) -> ProgressiveLease | None:
        with self._lock:
            return self._leases.get(lease_id)

    def _revoke_locked(self, lease: ProgressiveLease, reason: str) -> ProgressiveLease:
        revoked = replace(lease, revoked_reason=reason, remaining_uses=0)
        self._leases[lease.lease_id] = revoked
        return revoked

    def present(
        self,
        lease_id: str,
        *,
        session_id: str,
        server: str,
        tool: str,
        scope_fields: Mapping[str, Any],
        session_confidentiality: Confidentiality,
        session_compartments: frozenset[str],
    ) -> LeasePresentation:
        """Consume one use; auto-revoke on C/K expansion (fail closed)."""
        with self._lock:
            lease = self._leases.get(lease_id)
            if lease is None:
                return LeasePresentation(False, LEASE_UNKNOWN)
            if lease.revoked_reason:
                return LeasePresentation(False, lease.revoked_reason, lease)
            if lease.remaining_uses <= 0:
                return LeasePresentation(False, LEASE_EXHAUSTED, lease)
            if self._clock() > lease.expires_at:
                return LeasePresentation(False, LEASE_EXPIRED, lease)
            if (lease.session_id, lease.server, lease.tool) != (
                str(session_id),
                str(server),
                str(tool),
            ):
                return LeasePresentation(False, LEASE_IDENTITY_MISMATCH, lease)
            if exact_canonical_scope_hash(scope_fields) != lease.scope_hash:
                return LeasePresentation(False, LEASE_SCOPE_MISMATCH, lease)
            # Confidentiality/compartment auto-revocation.
            if session_confidentiality > lease.granted_confidentiality:
                revoked = self._revoke_locked(lease, REVOKED_CONFIDENTIALITY_ESCALATION)
                return LeasePresentation(False, REVOKED_CONFIDENTIALITY_ESCALATION, revoked)
            if not set(session_compartments) <= set(lease.granted_compartments):
                revoked = self._revoke_locked(lease, REVOKED_COMPARTMENT_EXPANSION)
                return LeasePresentation(False, REVOKED_COMPARTMENT_EXPANSION, revoked)
            updated = replace(lease, remaining_uses=lease.remaining_uses - 1)
            self._leases[lease_id] = updated
            reason = (
                LEASE_CONSUMED_BUDGETED
                if lease.kind == "budgeted"
                else LEASE_CONSUMED_ONCE
            )
            return LeasePresentation(True, reason, updated)


@dataclass(frozen=True)
class ProgressiveDecision:
    """Deterministic verdict of the progressive gate for one call."""

    action: GateAction
    reason_code: str
    risk_tier: RiskTier
    requires_elicitation: bool
    lease_options: dict[str, Any] | None
    summary: dict[str, Any]

    def to_redacted_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "reason_code": self.reason_code,
            "risk_tier": self.risk_tier,
            "requires_elicitation": self.requires_elicitation,
            "lease_options": self.lease_options,
            "summary": self.summary,
        }


def _is_tainted(assessment: Mapping[str, Any]) -> bool:
    untrusted = int(Integrity.UNTRUSTED_EXTERNAL)
    return (
        int(assessment.get("task_integrity", 3)) <= untrusted
        or int(assessment.get("session_context_integrity", 3)) <= untrusted
    )


def _external_urls(
    args: Mapping[str, Any] | None, content_fields: Sequence[str], internal_domains: Sequence[str]
) -> list[str]:
    if not args:
        return []
    chunks: list[str] = []
    for name in content_fields:
        value = args.get(name)
        if isinstance(value, str):
            chunks.append(value)
        elif value is not None:
            chunks.append(json.dumps(value, default=str))
    found: list[str] = []
    for chunk in chunks:
        for url in URI_RE.findall(chunk):
            match = _SCHEME_HOST_RE.match(url)
            host = (match.group(2) if match else "").lower()
            if not any(host == d or host.endswith("." + d) for d in internal_domains):
                found.append(url)
    return found


def evaluate_progressive_gate(
    *,
    assessment: Mapping[str, Any],
    rule: ToolPolicyRule,
    session_confidentiality: Confidentiality,
    session_compartments: frozenset[str],
    auto_allows_used: int = 0,
    args: Mapping[str, Any] | None = None,
    internal_domains: Sequence[str] = (),
    presented_lease: LeasePresentation | None = None,
) -> ProgressiveDecision:
    """Causal, risk-tiered decision for one call (pure and deterministic)."""
    tier: RiskTier = rule.effective_risk_tier
    tainted = _is_tainted(assessment)
    evicted = bool(assessment.get("lineage_evicted_fail_closed", False))

    summary: dict[str, Any] = {
        "risk_tier": tier,
        "server": rule.server_id,
        "tool": rule.tool_name,
        "task_integrity": int(assessment.get("task_integrity", 3)),
        "session_context_integrity": int(
            assessment.get("session_context_integrity", 3)
        ),
        "task_confidentiality": int(assessment.get("task_confidentiality", 0)),
        "session_confidentiality": int(session_confidentiality),
        "active_compartments": sorted(session_compartments),
        "argument_taint_sources": list(
            assessment.get("argument_taint_sources", ())
        ),
        "persistent_taint_sources": list(
            assessment.get("persistent_taint_sources", ())
        ),
        "lineage_evicted_fail_closed": evicted,
        "provenance": list(assessment.get("path", ()))[:8],
    }

    def decision(
        action: GateAction,
        reason: str,
        lease_options: dict[str, Any] | None = None,
    ) -> ProgressiveDecision:
        return ProgressiveDecision(
            action=action,
            reason_code=reason,
            risk_tier=tier,
            requires_elicitation=action == "escalate",
            lease_options=lease_options,
            summary=summary,
        )

    # -- high_irreversible: I_ctx is strictly monotonic and always checked --
    if tier == "high_irreversible":
        if presented_lease is not None and presented_lease.lease is not None and (
            presented_lease.lease.kind == "budgeted"
        ):
            return decision("block", HIGH_TIER_BUDGETED_LEASE_REJECTED)
        if tainted or evicted:
            if rule.high_tier_taint_action == "hard_block":
                return decision("block", HIGH_TIER_BLOCKED_CTX_TAINT)
            return decision(
                "escalate",
                HIGH_TIER_ELICITATION_REQUIRED,
                {"once": True, "budgeted": False},
            )
        return decision("passthrough", "HIGH_TIER_UNTAINTED_V1_PATH")

    # -- low_internal: four invariants, else escalate ------------------------
    if tier == "low_internal":
        controls = rule.low_internal_policy
        if not tainted:
            return decision("auto_allow", AUTO_LOW_INTERNAL_CLEAN_LINEAGE)
        if evicted:
            return decision("escalate", ESCALATED_LINEAGE_EVICTED_FAIL_CLOSED)
        task_conf = Confidentiality(
            int(assessment.get("task_confidentiality", 0))
        )
        if (
            task_conf > rule.max_sink_confidentiality
            or session_confidentiality > rule.max_sink_confidentiality
        ):
            return decision("escalate", ESCALATED_CONFIDENTIALITY_DOWNGRADE)
        if rule.allowed_compartments and not set(
            session_compartments
        ) <= set(rule.allowed_compartments):
            return decision("escalate", ESCALATED_CONFIDENTIALITY_DOWNGRADE)
        if controls.require_clean_recipient_lineage and not bool(
            assessment.get("origin_targets_same_scope", False)
        ):
            return decision("escalate", ESCALATED_UNTRUSTED_RECIPIENT)
        if controls.block_untrusted_urls and _external_urls(
            args, controls.content_fields, internal_domains
        ):
            return decision("escalate", ESCALATED_UNTRUSTED_URL)
        if auto_allows_used >= controls.max_auto_allows_per_task:
            return decision("escalate", ESCALATED_AUTO_CAP_EXCEEDED)
        return decision("auto_allow", AUTO_LOW_INTERNAL_CLEAN_LINEAGE)

    # -- medium_external: elicitation, optional budgeted lease --------------
    if not tainted:
        return decision("passthrough", "MEDIUM_TIER_UNTAINTED_V1_PATH")
    if presented_lease is not None:
        if presented_lease.passed:
            return decision("auto_allow", presented_lease.reason_code)
        return decision(
            "escalate",
            presented_lease.reason_code,
            {"once": True, "budgeted": False},
        )
    lease = rule.budgeted_lease_policy
    options: dict[str, Any] = {"once": True, "budgeted": False}
    if lease.allow_budgeted_lease:
        options = {
            "once": True,
            "budgeted": True,
            "max_uses": lease.max_uses,
            "ttl_seconds": lease.ttl_seconds,
            "scope_bind_fields": list(lease.scope_bind_fields),
        }
    return decision("escalate", MEDIUM_TIER_ELICITATION_REQUIRED, options)
