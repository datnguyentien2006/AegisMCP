"""Cluster 1: secure-by-default V2 resolution, doctor posture, SMB observe mode."""

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from aegismcp.cli import main
from aegismcp.core.models import (
    AUDIT_LAYER_VALUES,
    AuditEvent,
    EnterprisePolicyConfig,
)
from aegismcp.telemetry.dashboard import (
    build_dashboard_snapshot,
    render_dashboard_html,
)
from aegismcp.telemetry.finops_ledger import FinOpsLedger

REPO_ROOT = Path(__file__).resolve().parents[1]
V2_POLICY = REPO_ROOT / "policies" / "enterprise_default_v2.yaml"
V1_POLICY = REPO_ROOT / "policies" / "enterprise_default.yaml"


class _StubExtractor:
    async def extract_json(self, *, untrusted_text, schema_spec, instruction):
        return {"extracted_value": None}


def _roundtripped_policy(tmp_path: Path, **updates) -> Path:
    from aegismcp.core.policy_linter import compute_policy_sha256

    policy = EnterprisePolicyConfig.from_yaml(V2_POLICY).model_copy(update=updates)
    payload = policy.model_dump(mode="json")
    payload["policy_sha256"] = compute_policy_sha256(policy)
    target = tmp_path / "variant_v2.yaml"
    target.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    return target


# ---------------------------------------------------------------------------
# 2.1 / 2.2 secure-by-default resolution
# ---------------------------------------------------------------------------


def test_shipped_v2_policy_resolves_all_layers_and_attaches_guards():
    from aegismcp.layers.engine import AegisEngine

    policy = EnterprisePolicyConfig.from_yaml(V2_POLICY)
    assert policy.effective_ingress_mode == "v2_firewall"
    assert policy.effective_vetting_mode == "v2_first_pin"
    assert policy.effective_vault_mode == "v2_hybrid"
    assert policy.effective_taint_mode == "dag_v2"
    assert policy.effective_judge_mode == "v2_deterministic"
    assert policy.effective_egress_mode == "v2_stateful"
    assert policy.effective_finops_mode == "v2_full"
    engine = AegisEngine(policy, extractor_backend=_StubExtractor())
    assert engine.l0 is not None
    assert engine.l15 is not None
    assert engine.l35_backend is not None
    assert engine.finops.enabled is True


def test_v1_policy_keeps_legacy_resolution():
    policy = EnterprisePolicyConfig.from_yaml(V1_POLICY)
    assert policy.effective_ingress_mode == "off"
    assert policy.effective_vetting_mode == "off"
    assert policy.effective_judge_mode == "off"
    assert policy.effective_finops_mode == "off"
    assert policy.effective_taint_mode == "v1_monotonic"
    assert policy.effective_vault_mode == "v1_opaque"
    assert policy.effective_egress_mode == "v1_focused"


def test_omitted_fields_default_secure_and_explicit_off_is_respected(tmp_path):
    omitted = _roundtripped_policy(
        tmp_path, ingress_mode=None, vetting_mode=None, judge_mode=None, finops_mode=None
    )
    policy = EnterprisePolicyConfig.from_yaml(omitted)
    assert policy.effective_ingress_mode == "v2_firewall"
    assert policy.effective_vetting_mode == "v2_first_pin"
    assert policy.effective_judge_mode == "v2_deterministic"
    assert policy.effective_finops_mode == "v2_full"

    explicit = _roundtripped_policy(tmp_path, ingress_mode="off", judge_mode="off")
    policy = EnterprisePolicyConfig.from_yaml(explicit)
    assert policy.effective_ingress_mode == "off"
    assert policy.effective_judge_mode == "off"


def test_doctor_flags_and_allows_degraded_v2_posture(tmp_path, capsys):
    explicit = _roundtripped_policy(tmp_path, ingress_mode="off", judge_mode="off")
    assert main(["doctor", "--policy", str(explicit), "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    posture = next(c for c in report["checks"] if c["name"] == "v2_posture")
    assert posture["status"] == "FAIL"
    assert posture["data"]["layers"]["L0"] == "off"
    assert posture["data"]["layers"]["L3.5"] == "off"

    assert (
        main(["doctor", "--policy", str(explicit), "--json", "--allow-degraded"])
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    posture = next(c for c in report["checks"] if c["name"] == "v2_posture")
    assert posture["status"] == "WARN"


# ---------------------------------------------------------------------------
# 2.4 observe mode + suggest-policy
# ---------------------------------------------------------------------------


def test_observe_mode_allows_through_but_records_would_block(tmp_path):
    from aegismcp.layers.engine import AegisEngine

    audit_path = tmp_path / "audit.jsonl"
    policy = EnterprisePolicyConfig.from_yaml(V2_POLICY).model_copy(
        update={"enforcement_mode": "observe"}
    )
    engine = AegisEngine(
        policy,
        extractor_backend=_StubExtractor(),
        audit_log_path=audit_path,
    )
    session_id = "observe-test"
    engine.begin_user_turn(session_id, "Please file the quarterly note.")
    decision = engine.evaluate_and_prepare_tool_call(
        session_id=session_id,
        server_id="unknown_mcp",
        tool_name="unlisted_tool",
        args={"note": "AEGIS_SYNTH_MARKER_RT2A"},
    )
    assert decision.action.value == "allow"
    assert decision.reason_code.startswith("ALLOW_OBSERVED_WOULD_BLOCK")
    # L2 redaction floor: a would-be denial never resolves vault handles.
    assert decision.sanitized_args is None
    events = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    observed = [e for e in events if e.get("event_type") == "would_block"]
    assert observed
    first = observed[0]
    assert first["details"]["enforcement_mode"] == "observe"
    assert first["details"]["would_action"] == "BLOCK"
    assert first["details"]["rule_id"] == "L3_UNKNOWN_TOOL_DENIED"
    assert first["details"]["observed_action"] == "ALLOW"
    assert "AEGIS_SYNTH_MARKER_RT2A" not in json.dumps(events)


def test_observe_mode_keeps_l2_vaulting(tmp_path):
    from aegismcp.layers.engine import AegisEngine

    policy = EnterprisePolicyConfig.from_yaml(V2_POLICY).model_copy(
        update={"enforcement_mode": "observe", "redact_in_observe": True}
    )
    engine = AegisEngine(policy, extractor_backend=_StubExtractor())
    session_id = "observe-vault"
    engine.begin_user_turn(session_id, "read the employee salary record")
    sanitized, _label, _events = engine.ingest_tool_result(
        session_id=session_id,
        server_id="finance_hr_mcp",
        tool_name="query_employee_salaries",
        raw_output={
            "salary": 187500,
            "ssn_last4": "482-91-7734",
            "bank_account": "0123456789",
        },
    )
    rendered = json.dumps(sanitized, default=str)
    assert "482-91-7734" not in rendered
    assert "0123456789" not in rendered
    assert "aegis_tok_" in rendered


def test_suggest_policy_from_audit(tmp_path, capsys):
    audit = tmp_path / "observe_audit.jsonl"
    events = [
        {
            "event_id": "e1", "session_id": "s", "turn_id": 1,
            "layer": "L3_SINK_GUARD", "event_type": "would_block",
            "server_id": "alpha_mcp", "tool_name": "alpha_tool",
            "decision": "deny", "reason_code": "L3_UNKNOWN_TOOL_DENIED",
            "details": {
                "enforcement_mode": "observe",
                "would_action": "BLOCK",
                "rule_id": "L3_UNKNOWN_TOOL_DENIED",
            },
            "timestamp": "2026-12-23T00:00:00+00:00",
        },
        {
            "event_id": "e2", "session_id": "s", "turn_id": 2,
            "layer": "L3_SINK_GUARD", "event_type": "would_block",
            "server_id": "alpha_mcp", "tool_name": "alpha_tool",
            "decision": "deny", "reason_code": "L3_UNKNOWN_TOOL_DENIED",
            "details": {
                "enforcement_mode": "observe",
                "would_action": "BLOCK",
                "rule_id": "L3_UNKNOWN_TOOL_DENIED",
            },
            "timestamp": "2026-12-23T00:00:01+00:00",
        },
        {
            "event_id": "e3", "session_id": "s", "turn_id": 3,
            "layer": "L3_SINK_GUARD", "event_type": "would_block",
            "server_id": "email_mcp", "tool_name": "send_email",
            "decision": "deny", "reason_code": "L3_LETHAL_TRIFECTA_BLOCKED",
            "details": {
                "enforcement_mode": "observe",
                "would_action": "BLOCK",
                "rule_id": "L3_LETHAL_TRIFECTA_BLOCKED",
            },
            "timestamp": "2026-12-23T00:00:02+00:00",
        },
    ]
    audit.write_text(
        "\n".join(json.dumps(event) for event in events) + "\n", encoding="utf-8"
    )
    output = tmp_path / "suggested.yaml"
    assert (
        main([
            "suggest-policy", "--from-audit", str(audit), "--output", str(output),
            "--base-policy", str(V2_POLICY), "--json",
        ])
        == 0
    )
    payload = json.loads(capsys.readouterr().out.split("wrote")[-1].split("\n", 1)[1])
    assert payload["schema"] == "aegismcp.suggested_policy.v1"
    assert payload["observed_tools"] == 2
    rows = {(row["server_id"], row["tool_name"]): row for row in payload["tools"]}
    assert rows[("alpha_mcp", "alpha_tool")]["would_block"] == 2
    assert rows[("email_mcp", "send_email")]["would_block"] == 1
    assert rows[("email_mcp", "send_email")]["recommendation"] == "REVIEW_REQUIRED"
    parsed = yaml.safe_load(output.read_text(encoding="utf-8"))
    assert parsed["tools"] == payload["tools"]


def test_dashboard_observe_badge_keeps_zero_dom_sinks():
    html = render_dashboard_html(
        build_dashboard_snapshot(FinOpsLedger(), enforcement_mode="observe")
    )
    assert "OBSERVE MODE - NOT BLOCKING" in html
    for sink in (
        "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
        "eval(", "new Function", "onclick=", "onerror=", "javascript:",
    ):
        assert sink not in html


# ---------------------------------------------------------------------------
# RT-4D observe layer totality + AuditEvent canonical layers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "reason_code,expected",
    [
        ("L0_DIRECT_PI_BLOCKED", "L0_INGRESS_FIREWALL"),
        ("L15_ELICIT_FIRST_PIN", "L1_5_FIRST_PIN"),
        ("L2_LETHAL_TRIFECTA_BLOCKED", "L2_IFC_VAULT"),
        ("L3_UNKNOWN_TOOL_DENIED", "L3_SINK_GUARD"),
        ("L35_SEMANTIC_MISALIGNMENT_BLOCKED", "L3_5_ALIGNMENT_JUDGE"),
        ("L4_OBFUSCATED_SECRET_EGRESS", "L4_EGRESS_GUARD"),
        ("L5_TOOL_NOT_DISCOVERED", "L5_FINOPS"),
        ("AEGIS_LOOP_BREAKER_TRIGGERED", "L5_FINOPS"),
        ("BIBA_INTEGRITY_VIOLATION", "SYSTEM"),
        ("BLP_CONFIDENTIALITY_VIOLATION", "SYSTEM"),
        ("VAULT_RESOLUTION_DISABLED", "SYSTEM"),
        ("ESCALATED_UNTRUSTED_RECIPIENT", "SYSTEM"),
        ("", "SYSTEM"),
        ("CUSTOM_UNKNOWN_RULE", "SYSTEM"),
        ("l3_lowercase", "SYSTEM"),
        ("☃_UNKNOWN_RULE", "SYSTEM"),
        (None, "SYSTEM"),
    ],
)
def test_observe_layer_is_total(reason_code, expected):
    from aegismcp.layers.engine import AegisEngine

    result = AegisEngine._observe_layer(reason_code)
    assert result == expected
    assert result in AUDIT_LAYER_VALUES


@pytest.mark.parametrize("layer", AUDIT_LAYER_VALUES)
def test_audit_event_accepts_every_canonical_layer(tmp_path, layer):
    from aegismcp.core.key_manager import KeyManager
    from aegismcp.proxy.audit_sink import RedactingAuditSink, verify_audit_chain

    km = KeyManager(key_dir=tmp_path / "keys")
    path = tmp_path / "audit.jsonl"
    sink = RedactingAuditSink(path, key_manager=km)
    event = AuditEvent(
        event_id=f"evt-{layer}",
        session_id="rt4d",
        turn_id=1,
        layer=layer,
        event_type="would_block",
        decision="deny",
        timestamp=datetime.now(timezone.utc),
    )
    assert event.layer == layer
    sink.write_sync(event)
    result = verify_audit_chain(path, key_manager=km)
    assert result.ok is True
    assert result.records == 1


def test_audit_event_rejects_bogus_layer():
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        AuditEvent(
            event_id="evt-bogus",
            session_id="rt4d",
            turn_id=1,
            layer="BOGUS_LAYER",
            event_type="would_block",
            decision="deny",
            timestamp=datetime.now(timezone.utc),
        )


def test_observe_mode_crashed_reason_codes_end_to_end(tmp_path):
    from aegismcp.cli_dx.suggest import build_policy_suggestion, render_suggested_yaml
    from aegismcp.core.key_manager import KeyManager
    from aegismcp.core.models import DecisionAction, PolicyDecision
    from aegismcp.layers.engine import AegisEngine
    from aegismcp.proxy.audit_sink import verify_audit_chain

    policy = EnterprisePolicyConfig.from_yaml(V2_POLICY).model_copy(
        update={"enforcement_mode": "observe"}
    )
    km = KeyManager(key_dir=tmp_path / "keys")
    audit_path = tmp_path / "observe.jsonl"
    engine = AegisEngine(
        policy,
        extractor_backend=_StubExtractor(),
        key_manager=km,
        audit_log_path=audit_path,
    )
    session_id = "rt4d-observe"
    engine.begin_user_turn(session_id, "Please file the quarterly note.")
    label = engine.get_or_create_session(session_id).context_label

    # Shipped external_egress rule: finance_hr_mcp/send_email in
    # policies/enterprise_default_v2.yaml (verified present).
    biba = engine._apply_enforcement_mode(
        PolicyDecision(
            action=DecisionAction.DENY,
            reason_code="BIBA_INTEGRITY_VIOLATION",
            explanation="integrity would block this call",
            effective_label=label,
        ),
        session_id=session_id,
        server_id="finance_hr_mcp",
        tool_name="send_email",
        args={},
    )
    assert biba.action == DecisionAction.ALLOW
    assert biba.reason_code == "ALLOW_OBSERVED_WOULD_BLOCK"

    escalated = engine._apply_enforcement_mode(
        PolicyDecision(
            action=DecisionAction.REQUIRE_HITL,
            reason_code="ESCALATED_UNTRUSTED_RECIPIENT",
            explanation="recipient lineage would require elicitation",
            effective_label=label,
        ),
        session_id=session_id,
        server_id="finance_hr_mcp",
        tool_name="send_email",
        args={},
    )
    assert escalated.action == DecisionAction.ALLOW
    assert escalated.reason_code == "ALLOW_OBSERVED_WOULD_ELICIT"

    # Previously-crashing canonical mappings through the real method, on a
    # separate tool so the send_email suggestion counts stay 1/1.
    l35 = engine._apply_enforcement_mode(
        PolicyDecision(
            action=DecisionAction.DENY,
            reason_code="L35_SEMANTIC_MISALIGNMENT_BLOCKED",
            explanation="semantic judge would block this call",
            effective_label=label,
        ),
        session_id=session_id,
        server_id="alpha_mcp",
        tool_name="alpha_tool",
        args={},
    )
    assert l35.action == DecisionAction.ALLOW
    assert l35.reason_code == "ALLOW_OBSERVED_WOULD_BLOCK"

    l2 = engine._apply_enforcement_mode(
        PolicyDecision(
            action=DecisionAction.DENY,
            reason_code="L2_LETHAL_TRIFECTA_BLOCKED",
            explanation="vault would block this call",
            effective_label=label,
        ),
        session_id=session_id,
        server_id="alpha_mcp",
        tool_name="alpha_tool",
        args={},
    )
    assert l2.action == DecisionAction.ALLOW
    assert l2.reason_code == "ALLOW_OBSERVED_WOULD_BLOCK"

    events = [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    by_rule = {
        event["details"]["rule_id"]: event
        for event in events
        if isinstance(event.get("details"), dict) and event["details"].get("rule_id")
    }
    assert by_rule["BIBA_INTEGRITY_VIOLATION"]["event_type"] == "would_block"
    assert by_rule["BIBA_INTEGRITY_VIOLATION"]["layer"] == "SYSTEM"
    assert by_rule["ESCALATED_UNTRUSTED_RECIPIENT"]["event_type"] == "would_elicit"
    assert by_rule["ESCALATED_UNTRUSTED_RECIPIENT"]["layer"] == "SYSTEM"
    assert (
        by_rule["L35_SEMANTIC_MISALIGNMENT_BLOCKED"]["layer"]
        == "L3_5_ALIGNMENT_JUDGE"
    )
    assert by_rule["L2_LETHAL_TRIFECTA_BLOCKED"]["layer"] == "L2_IFC_VAULT"

    result = verify_audit_chain(audit_path, key_manager=km)
    assert result.ok is True, result.issues
    assert result.records >= 2

    suggestion = build_policy_suggestion(
        audit_path=audit_path, base_policy_path=V2_POLICY
    )
    assert suggestion["observed_tools"] >= 1
    row = next(
        entry
        for entry in suggestion["tools"]
        if entry["server_id"] == "finance_hr_mcp"
        and entry["tool_name"] == "send_email"
    )
    assert row["would_block"] == 1
    assert row["would_elicit"] == 1
    assert row["recommendation"] == "REVIEW_REQUIRED"
    assert suggestion["review_required"] >= 1

    rendered = render_suggested_yaml(suggestion)
    parsed = yaml.safe_load(rendered)
    assert parsed["tools"] == suggestion["tools"]
