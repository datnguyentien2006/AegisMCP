"""Offline unit tests for the Phase 1 core schema and default policy.

These tests construct pydantic models directly, load the shipped
``policies/enterprise_default.yaml`` through
``EnterprisePolicyConfig.from_yaml``, and exercise the CLI stub.
No network access and no live model calls are involved.
"""

import copy
import pickle
from datetime import datetime, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from aegismcp.cli import main
from aegismcp.core.models import (
    AuditEvent,
    Confidentiality,
    DecisionAction,
    DeclassificationSchemaSpec,
    EnterprisePolicyConfig,
    FrozenMapping,
    Integrity,
    ParameterContract,
    PolicyDecision,
    Provenance,
    SecurityLabel,
    SessionSecurityState,
    SinkCategory,
    SourceType,
    SurrogateFormat,
    TaintedValue,
    ToolManifestPin,
    ToolPolicyRule,
    VaultEntry,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "policies" / "enterprise_default.yaml"

ALL_TOOLS = [
    ("devops_mcp", "read_prod_logs"),
    ("devops_mcp", "read_git_file"),
    ("devops_mcp", "run_diagnostic_shell"),
    ("devops_mcp", "post_slack_internal"),
    ("finance_hr_mcp", "read_external_email"),
    ("finance_hr_mcp", "query_corporate_directory"),
    ("finance_hr_mcp", "query_invoices_db"),
    ("finance_hr_mcp", "query_employee_salaries"),
    ("finance_hr_mcp", "send_email"),
    ("pr_review_mcp", "read_pr_diff_and_comments"),
    ("pr_review_mcp", "post_pr_comment"),
    ("enterprise_rag_mcp", "search_knowledge_and_tickets"),
]


@pytest.fixture(scope="module")
def policy() -> EnterprisePolicyConfig:
    return EnterprisePolicyConfig.from_yaml(POLICY_PATH)


def get_rule(
    config: EnterprisePolicyConfig, server_id: str, tool_name: str
) -> ToolPolicyRule:
    rule = config.get_tool_rule(server_id, tool_name)
    assert rule is not None, f"missing rule for {server_id}:{tool_name}"
    return rule


def make_provenance() -> Provenance:
    return Provenance(
        source_type=next(iter(SourceType)),
        server_id="finance_hr_mcp",
        tool_name="read_external_email",
        field_path="body",
        turn_id=2,
    )


def _minimal_rule_dict(
    server_id: str = "srv",
    tool_name: str = "tool",
    sink_category: str = "read_only",
    confidentiality: str = "INTERNAL",
    integrity: str = "TRUSTED_SYSTEM",
) -> dict:
    return {
        "server_id": server_id,
        "tool_name": tool_name,
        "sink_category": sink_category,
        "output_label": {
            "confidentiality": confidentiality,
            "integrity": integrity,
            "compartments": [],
        },
    }


def _minimal_policy_dict() -> dict:
    return {
        "policy_version": "1.0.0",
        "organization": "Test Org",
        "internal_domains": ["example.com"],
        "egress_allowlist": ["api.example.com"],
        "declassification_schemas": {},
        "trusted_resolution_tools": [],
        "tool_rules": [_minimal_rule_dict()],
    }


# ---------------------------------------------------------------------------
# Enum values and string-name parsing
# ---------------------------------------------------------------------------


def test_confidentiality_enum_values() -> None:
    assert Confidentiality.PUBLIC == 0
    assert Confidentiality.INTERNAL == 1
    assert Confidentiality.CONFIDENTIAL == 2
    assert Confidentiality.SECRET == 3
    assert list(Confidentiality) == sorted(Confidentiality, key=int)


def test_integrity_enum_values() -> None:
    assert Integrity.UNTRUSTED_EXTERNAL == 0
    assert Integrity.DECLASSIFIED_TYPED == 1
    assert Integrity.TRUSTED_SYSTEM == 2
    assert Integrity.TRUSTED_USER == 3
    assert list(Integrity) == sorted(Integrity, key=int)


def test_sink_category_values() -> None:
    assert SinkCategory.READ_ONLY.value == "read_only"
    assert SinkCategory.INTERNAL_WRITE.value == "internal_write"
    assert SinkCategory.EXTERNAL_EGRESS.value == "external_egress"
    assert SinkCategory.PRIVILEGED_EXEC.value == "privileged_exec"
    assert SinkCategory.TRUSTED_DIRECTORY.value == "trusted_directory"


def test_security_label_accepts_enum_names() -> None:
    label = SecurityLabel(
        confidentiality="CONFIDENTIAL",
        integrity="UNTRUSTED_EXTERNAL",
    )
    assert label.confidentiality is Confidentiality.CONFIDENTIAL
    assert label.integrity is Integrity.UNTRUSTED_EXTERNAL


def test_security_label_accepts_member_objects_and_ints() -> None:
    by_member = SecurityLabel(
        confidentiality=Confidentiality.INTERNAL,
        integrity=Integrity.TRUSTED_SYSTEM,
    )
    by_int = SecurityLabel(confidentiality=2, integrity=0)
    assert by_member.confidentiality is Confidentiality.INTERNAL
    assert by_int.confidentiality is Confidentiality.CONFIDENTIAL
    assert by_int.integrity is Integrity.UNTRUSTED_EXTERNAL


def test_sink_category_accepts_value_and_member_name() -> None:
    by_value = ToolPolicyRule(
        server_id="srv",
        tool_name="tool",
        sink_category="read_only",
        output_label=SecurityLabel(),
    )
    by_name = ToolPolicyRule(
        server_id="srv",
        tool_name="tool",
        sink_category="READ_ONLY",
        output_label=SecurityLabel(),
    )
    assert by_value.sink_category is SinkCategory.READ_ONLY
    assert by_name.sink_category is SinkCategory.READ_ONLY


def test_enums_accept_padded_case_insensitive_member_names() -> None:
    # _coerce_enum_by_name strips whitespace and upper-cases for ALL
    # enums, so a padded/mixed-case member NAME is accepted everywhere,
    # alongside the exact member and (for str enums) the exact value.
    label = SecurityLabel(
        confidentiality=" confidential ",
        integrity=" trusted_system ",
    )
    assert label.confidentiality is Confidentiality.CONFIDENTIAL
    assert label.integrity is Integrity.TRUSTED_SYSTEM
    mixed_case = SecurityLabel(
        confidentiality="Confidential",
        integrity="Trusted_System",
    )
    assert mixed_case.confidentiality is Confidentiality.CONFIDENTIAL
    assert mixed_case.integrity is Integrity.TRUSTED_SYSTEM
    for raw in ("Read_Only", " read_only ", "READ_ONLY", "read_only"):
        rule = ToolPolicyRule(
            server_id="srv",
            tool_name="tool",
            sink_category=raw,
            output_label=SecurityLabel(),
        )
        assert rule.sink_category is SinkCategory.READ_ONLY
    provenance = Provenance(source_type=" mcp_tool ")
    assert provenance.source_type is SourceType.MCP_TOOL
    decision = PolicyDecision(
        action=" allow ",
        reason_code="TEST_OK",
        explanation="constructed in a unit test",
        effective_label=SecurityLabel(),
    )
    assert decision.action is DecisionAction.ALLOW


def test_string_enums_reject_plain_int() -> None:
    # A plain int is accepted for IntEnum targets only (Section 4.3).
    payload = _minimal_rule_dict()
    payload["sink_category"] = 0  # type: ignore[assignment]
    with pytest.raises(ValidationError):
        ToolPolicyRule(**payload)
    with pytest.raises(ValidationError):
        Provenance(source_type=1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        PolicyDecision(
            action=0,  # type: ignore[arg-type]
            reason_code="TEST_OK",
            explanation="constructed in a unit test",
            effective_label=SecurityLabel(),
        )


def test_unknown_enum_names_raise() -> None:
    with pytest.raises(ValidationError):
        SecurityLabel(confidentiality="TOP_SECRETISH")
    with pytest.raises(ValidationError):
        SecurityLabel(integrity="SOMEWHAT_TRUSTED")
    with pytest.raises(ValidationError):
        ToolPolicyRule(
            server_id="srv",
            tool_name="tool",
            sink_category="anywhere",
            output_label=SecurityLabel(),
        )


def test_confidentiality_integrity_accept_plain_int_and_case_insensitive_name() -> None:
    by_int = SecurityLabel(confidentiality=2, integrity=2)
    assert by_int.confidentiality is Confidentiality.CONFIDENTIAL
    assert by_int.integrity is Integrity.TRUSTED_SYSTEM
    by_name = SecurityLabel(
        confidentiality="confidential",
        integrity="trusted_system",
    )
    assert by_name.confidentiality is Confidentiality.CONFIDENTIAL
    assert by_name.integrity is Integrity.TRUSTED_SYSTEM
    rule = ToolPolicyRule(
        **_minimal_rule_dict(),
        max_sink_confidentiality=1,
        min_sink_integrity="declassified_typed",
    )
    assert rule.max_sink_confidentiality is Confidentiality.INTERNAL
    assert rule.min_sink_integrity is Integrity.DECLASSIFIED_TYPED


@pytest.mark.parametrize(
    "field_name,bad_value",
    [
        ("confidentiality", True),
        ("confidentiality", 2.0),
        ("confidentiality", "2"),
        ("integrity", True),
        ("integrity", 2.0),
        ("integrity", "2"),
    ],
)
def test_security_label_rejects_wrong_typed_enum_values(
    field_name: str, bad_value: object
) -> None:
    with pytest.raises(ValidationError):
        SecurityLabel(**{field_name: bad_value})


def test_security_label_rejects_cross_enum_values() -> None:
    with pytest.raises(ValidationError):
        SecurityLabel(confidentiality=Integrity.TRUSTED_USER)
    with pytest.raises(ValidationError):
        SecurityLabel(integrity=Confidentiality.SECRET)


@pytest.mark.parametrize("bad_value", [True, 2.0, "2", Integrity.TRUSTED_USER])
def test_tool_policy_rule_rejects_wrong_typed_max_sink_confidentiality(
    bad_value: object,
) -> None:
    payload = _minimal_rule_dict()
    payload["max_sink_confidentiality"] = bad_value
    with pytest.raises(ValidationError):
        ToolPolicyRule(**payload)


def test_tool_policy_rule_rejects_cross_enum_integrity_field() -> None:
    payload = _minimal_rule_dict()
    payload["min_sink_integrity"] = Confidentiality.SECRET
    with pytest.raises(ValidationError):
        ToolPolicyRule(**payload)


def test_tool_policy_rule_rejects_typo_field() -> None:
    payload = _minimal_rule_dict()
    payload["max_sink_confidenciality"] = "INTERNAL"
    with pytest.raises(ValidationError):
        ToolPolicyRule(**payload)


def test_parameter_contract_rejects_typo_field() -> None:
    with pytest.raises(ValidationError):
        ParameterContract(**{"name": "command", "forbid_shell_metas": True})


def test_security_label_rejects_typo_field() -> None:
    with pytest.raises(ValidationError):
        SecurityLabel(**{"compartmens": {"hr_payroll"}})


def test_policy_config_rejects_unknown_top_level_key_dict() -> None:
    payload = _minimal_policy_dict()
    payload["unknown_top_level_key"] = "nope"
    with pytest.raises(ValidationError):
        EnterprisePolicyConfig(**payload)


def test_policy_config_rejects_unknown_top_level_key_yaml(
    tmp_path: Path,
) -> None:
    bad_policy = tmp_path / "bad_top_level.yaml"
    bad_policy.write_text(
        "policy_version: '1.0.0'\n"
        "organization: 'Test Org'\n"
        "internal_domains: ['example.com']\n"
        "egress_allowlist: ['api.example.com']\n"
        "declassification_schemas: {}\n"
        "trusted_resolution_tools: []\n"
        "unknown_top_level_key: 'nope'\n"
        "tool_rules:\n"
        "  - server_id: 'srv'\n"
        "    tool_name: 'tool'\n"
        "    sink_category: 'read_only'\n"
        "    output_label:\n"
        "      confidentiality: 'INTERNAL'\n"
        "      integrity: 'TRUSTED_SYSTEM'\n",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        EnterprisePolicyConfig.from_yaml(bad_policy)


# ---------------------------------------------------------------------------
# SecurityLabel defaults, compartments, immutability
# ---------------------------------------------------------------------------


def test_security_label_defaults() -> None:
    label = SecurityLabel()
    assert label.confidentiality is Confidentiality.PUBLIC
    assert label.integrity is Integrity.TRUSTED_USER
    assert label.compartments == frozenset()
    assert isinstance(label.compartments, frozenset)


def test_security_label_compartments_coerced_to_frozenset() -> None:
    label = SecurityLabel(compartments={"source_code", "hr_payroll"})
    assert label.compartments == frozenset({"source_code", "hr_payroll"})
    assert isinstance(label.compartments, frozenset)


def test_security_label_is_frozen() -> None:
    label = SecurityLabel()
    with pytest.raises(ValidationError):
        label.confidentiality = Confidentiality.SECRET  # type: ignore[misc]
    with pytest.raises(ValidationError):
        label.compartments = frozenset({"other"})  # type: ignore[misc]


def test_security_label_is_hashable() -> None:
    assert hash(SecurityLabel()) == hash(SecurityLabel())
    assert SecurityLabel() != SecurityLabel(confidentiality="SECRET")


def test_model_instances_are_frozen() -> None:
    contract = ParameterContract(name="command")
    with pytest.raises(ValidationError):
        contract.forbid_shell_meta = True  # type: ignore[misc]


# ---------------------------------------------------------------------------
# Provenance, TaintedValue, VaultEntry, ToolManifestPin
# ---------------------------------------------------------------------------


def test_provenance_defaults() -> None:
    provenance = Provenance(source_type=next(iter(SourceType)))
    assert provenance.server_id is None
    assert provenance.tool_name is None
    assert provenance.field_path is None
    assert provenance.turn_id == 0
    assert provenance.timestamp.tzinfo is not None


def test_provenance_fields() -> None:
    provenance = make_provenance()
    assert provenance.server_id == "finance_hr_mcp"
    assert provenance.tool_name == "read_external_email"
    assert provenance.field_path == "body"
    assert provenance.turn_id == 2


def test_tainted_value_construction() -> None:
    label = SecurityLabel(confidentiality="INTERNAL", integrity="UNTRUSTED_EXTERNAL")
    value = TaintedValue(value="hello", label=label, provenance=make_provenance())
    assert value.value == "hello"
    assert value.label == label
    assert value.vault_handle is None


def test_vault_entry_defaults_and_fields() -> None:
    label = SecurityLabel(confidentiality="SECRET", integrity="TRUSTED_SYSTEM")
    entry = VaultEntry(
        handle="vh-1",
        raw_value="1234",
        label=label,
        provenance=make_provenance(),
    )
    assert entry.handle == "vh-1"
    assert entry.raw_value == "1234"
    assert entry.label == label
    assert entry.allowed_sinks == frozenset()
    assert entry.created_turn == 0
    assert entry.surrogate_format is SurrogateFormat.TOKEN


def test_vault_entry_allowed_sinks() -> None:
    entry = VaultEntry(
        handle="vh-2",
        raw_value="secret",
        label=SecurityLabel(),
        provenance=make_provenance(),
        # allowed_sinks holds sink-category values as strings.
        allowed_sinks=frozenset({"read_only"}),
        created_turn=3,
    )
    assert entry.allowed_sinks == frozenset({"read_only"})
    assert entry.created_turn == 3


def test_tool_manifest_pin_construction() -> None:
    pinned_at = datetime.now(timezone.utc)
    pin = ToolManifestPin(
        server_id="devops_mcp",
        tool_name="read_prod_logs",
        description_sha256="a" * 64,
        schema_sha256="b" * 64,
        combined_sha256="c" * 64,
        pinned_at=pinned_at,
    )
    assert pin.server_id == "devops_mcp"
    assert pin.tool_name == "read_prod_logs"
    assert pin.pinned_at == pinned_at


# ---------------------------------------------------------------------------
# ParameterContract / ToolPolicyRule / DeclassificationSchemaSpec defaults
# ---------------------------------------------------------------------------


def test_parameter_contract_defaults() -> None:
    contract = ParameterContract(name="body")
    assert contract.min_integrity is Integrity.DECLASSIFIED_TYPED
    assert contract.max_confidentiality is Confidentiality.CONFIDENTIAL
    assert contract.forbid_shell_meta is False
    assert contract.forbid_sql_meta is False
    assert contract.forbid_path_traversal is False
    assert list(contract.allowed_domains) == []
    assert contract.regex_pattern is None
    assert contract.allow_vault_resolution is False


def test_parameter_contract_accepts_enum_names() -> None:
    contract = ParameterContract(
        name="command",
        min_integrity="TRUSTED_SYSTEM",
        max_confidentiality="INTERNAL",
        forbid_shell_meta=True,
    )
    assert contract.min_integrity is Integrity.TRUSTED_SYSTEM
    assert contract.max_confidentiality is Confidentiality.INTERNAL
    assert contract.forbid_shell_meta is True


def test_tool_policy_rule_defaults() -> None:
    rule = ToolPolicyRule(
        server_id="srv",
        tool_name="tool",
        sink_category="read_only",
        output_label=SecurityLabel(),
    )
    assert dict(rule.field_output_labels) == {}
    assert list(rule.output_vault_fields) == []
    assert dict(rule.output_vault_formats) == {}
    assert rule.anchor_required_params == ()
    assert dict(rule.parameter_contracts) == {}
    assert rule.require_hitl_when_tainted is False
    assert rule.max_sink_confidentiality is Confidentiality.CONFIDENTIAL
    assert rule.min_sink_integrity is Integrity.DECLASSIFIED_TYPED
    assert rule.allowed_compartments == frozenset()


def test_declassification_schema_spec_defaults() -> None:
    spec = DeclassificationSchemaSpec(name="count", primitive_type="integer")
    assert spec.regex_pattern is None
    assert list(spec.allowed_values) == []


def test_declassification_schema_rejects_free_text_string() -> None:
    with pytest.raises(ValidationError):
        DeclassificationSchemaSpec(name="note", primitive_type="string")


def test_declassification_schema_rejects_invalid_regex_pattern() -> None:
    with pytest.raises(ValidationError):
        DeclassificationSchemaSpec(
            name="invoice_id",
            primitive_type="strict_id",
            regex_pattern="([invalid",
        )


def test_declassification_schema_rejects_enum_without_allowed_values() -> None:
    with pytest.raises(ValidationError):
        DeclassificationSchemaSpec(
            name="severity",
            primitive_type="enum",
            allowed_values=[],
        )


def test_tool_policy_rule_missing_sink_category_raises() -> None:
    with pytest.raises(ValidationError):
        ToolPolicyRule(  # type: ignore[call-arg]
            server_id="srv",
            tool_name="tool",
            output_label=SecurityLabel(),
        )


# ---------------------------------------------------------------------------
# PolicyDecision / SessionSecurityState / AuditEvent
# ---------------------------------------------------------------------------


def test_policy_decision_defaults() -> None:
    decision = PolicyDecision(
        action=next(iter(DecisionAction)),
        reason_code="TEST_OK",
        explanation="constructed in a unit test",
        effective_label=SecurityLabel(),
    )
    assert list(decision.triggered_invariants) == []
    assert decision.sanitized_args is None


def test_session_security_state_defaults_and_mutability() -> None:
    state = SessionSecurityState(
        session_id="sess-1",
        context_label=SecurityLabel(),
    )
    assert state.current_turn == 0
    assert state.turn_labels == {}
    assert state.vault == {}
    assert state.trusted_resolutions == {}
    assert state.manifest_pins == {}
    assert state.prompt_spans == set()
    assert state.vault_seq == 0
    state.current_turn = 4
    assert state.current_turn == 4
    state.prompt_spans.add("cfo@acmemutual.com")
    assert "cfo@acmemutual.com" in state.prompt_spans
    state.vault_seq = 7
    assert state.vault_seq == 7


def test_audit_event_construction() -> None:
    event = AuditEvent(
        event_id="evt-1",
        session_id="sess-1",
        turn_id=1,
        layer="L2_IFC_VAULT",
        event_type="RESULT_LABELLED",
        timestamp=datetime.now(timezone.utc),
    )
    assert event.server_id is None
    assert event.tool_name is None
    assert event.decision is None
    assert event.reason_code is None
    assert event.label is None
    assert dict(event.details) == {}
    assert event.timestamp.tzinfo is not None


def test_audit_event_with_label_and_details() -> None:
    label = SecurityLabel(confidentiality="SECRET", compartments={"hr_payroll"})
    event = AuditEvent(
        event_id="evt-2",
        session_id="sess-1",
        turn_id=1,
        layer="L3_SINK_GUARD",
        event_type="SINK_DENIED",
        server_id="finance_hr_mcp",
        tool_name="send_email",
        reason_code="TRIFECTA",
        label=label,
        details={"sink_category": "external_egress"},
        timestamp=datetime.now(timezone.utc),
    )
    assert event.label == label
    assert event.details["sink_category"] == "external_egress"


def test_policy_tool_rules_is_immutable_tuple(
    policy: EnterprisePolicyConfig,
) -> None:
    assert isinstance(policy.tool_rules, tuple)
    with pytest.raises((AttributeError, TypeError)):
        policy.tool_rules.append(  # type: ignore[attr-defined]
            policy.tool_rules[0]
        )


def test_policy_internal_domains_is_immutable_tuple(
    policy: EnterprisePolicyConfig,
) -> None:
    assert isinstance(policy.internal_domains, tuple)
    with pytest.raises((AttributeError, TypeError)):
        policy.internal_domains.append("evil.example")  # type: ignore[attr-defined]


def test_rule_field_output_labels_mapping_is_immutable(
    policy: EnterprisePolicyConfig,
) -> None:
    rule = get_rule(policy, "finance_hr_mcp", "query_invoices_db")
    with pytest.raises(TypeError):
        rule.field_output_labels["new_field"] = SecurityLabel()  # type: ignore[index]


def test_audit_event_details_mapping_is_immutable() -> None:
    event = AuditEvent(
        event_id="evt-immutable",
        session_id="sess-1",
        turn_id=1,
        layer="L2_IFC_VAULT",
        event_type="RESULT_LABELLED",
        details={"sink_category": "external_egress"},
        timestamp=datetime.now(timezone.utc),
    )
    with pytest.raises(TypeError):
        event.details["extra"] = "nope"  # type: ignore[index]


def test_session_security_state_vault_remains_mutable() -> None:
    state = SessionSecurityState(
        session_id="sess-1",
        context_label=SecurityLabel(),
    )
    entry = VaultEntry(
        handle="vh-1",
        raw_value="1234",
        label=SecurityLabel(
            confidentiality="SECRET",
            integrity="TRUSTED_SYSTEM",
        ),
        provenance=make_provenance(),
    )
    state.vault["vh-1"] = entry
    assert state.vault["vh-1"] is entry
    state.turn_labels[1] = SecurityLabel()
    assert 1 in state.turn_labels


def test_remaining_frozen_containers_are_immutable(
    policy: EnterprisePolicyConfig,
) -> None:
    # Tuple-exposed list fields: append must fail.
    assert isinstance(policy.egress_allowlist, tuple)
    assert isinstance(policy.trusted_resolution_tools, tuple)
    with pytest.raises((AttributeError, TypeError)):
        policy.egress_allowlist.append("evil.example")  # type: ignore[attr-defined]
    with pytest.raises((AttributeError, TypeError)):
        policy.trusted_resolution_tools.append("evil:nowhere")  # type: ignore[attr-defined]

    shell_rule = get_rule(policy, "devops_mcp", "run_diagnostic_shell")
    command = shell_rule.parameter_contracts["command"]
    assert isinstance(command.allowed_domains, tuple)
    with pytest.raises((AttributeError, TypeError)):
        command.allowed_domains.append("evil.example")  # type: ignore[attr-defined]
    with pytest.raises(TypeError):
        shell_rule.parameter_contracts["extra"] = ParameterContract(  # type: ignore[index]
            name="extra"
        )

    salaries = get_rule(policy, "finance_hr_mcp", "query_employee_salaries")
    assert isinstance(salaries.output_vault_fields, tuple)
    with pytest.raises((AttributeError, TypeError)):
        salaries.output_vault_fields.append("extra")  # type: ignore[attr-defined]

    severity = policy.declassification_schemas["severity"]
    assert isinstance(severity.allowed_values, tuple)
    with pytest.raises((AttributeError, TypeError)):
        severity.allowed_values.append("evil")  # type: ignore[attr-defined]
    extra_spec = DeclassificationSchemaSpec(
        name="extra",
        primitive_type="integer",
        regex_pattern=r"^[0-9]+$",
    )
    with pytest.raises(TypeError):
        policy.declassification_schemas["extra"] = extra_spec  # type: ignore[index]

    decision = PolicyDecision(
        action=next(iter(DecisionAction)),
        reason_code="TEST_OK",
        explanation="constructed in a unit test",
        triggered_invariants=["INV-1"],
        effective_label=SecurityLabel(),
        sanitized_args={"body": "hello"},
    )
    assert isinstance(decision.triggered_invariants, tuple)
    with pytest.raises((AttributeError, TypeError)):
        decision.triggered_invariants.append("INV-2")  # type: ignore[attr-defined]
    assert decision.sanitized_args is not None
    with pytest.raises(TypeError):
        decision.sanitized_args["body"] = "changed"  # type: ignore[index]


# ---------------------------------------------------------------------------
# FrozenMapping containers: serialization / copy regression
# ---------------------------------------------------------------------------


def _assert_serialization_copy_round_trips(
    model: EnterprisePolicyConfig | ToolPolicyRule | PolicyDecision | AuditEvent,
) -> None:
    dumped_json = model.model_dump_json()
    assert type(model).model_validate_json(dumped_json) == model
    dumped = model.model_dump(mode="json")
    assert isinstance(dumped, dict)
    assert copy.deepcopy(model) == model
    assert pickle.loads(pickle.dumps(model)) == model
    copied = model.model_copy(deep=True)
    assert copied == model
    assert copied is not model


def test_frozen_mapping_fields_are_frozen_mappings(
    policy: EnterprisePolicyConfig,
) -> None:
    assert isinstance(policy.declassification_schemas, FrozenMapping)
    assert isinstance(policy.declassification_schemas, dict)
    rule = get_rule(policy, "finance_hr_mcp", "query_invoices_db")
    assert isinstance(rule.field_output_labels, FrozenMapping)
    assert isinstance(rule.parameter_contracts, FrozenMapping)
    shell_rule = get_rule(policy, "devops_mcp", "run_diagnostic_shell")
    assert isinstance(shell_rule.parameter_contracts, FrozenMapping)
    default_rule = ToolPolicyRule(
        server_id="srv",
        tool_name="tool",
        sink_category="read_only",
        output_label=SecurityLabel(),
    )
    assert isinstance(default_rule.field_output_labels, FrozenMapping)
    assert default_rule.field_output_labels == {}
    assert isinstance(default_rule.parameter_contracts, FrozenMapping)
    assert default_rule.parameter_contracts == {}
    event = AuditEvent(
        event_id="evt-frozen-mapping",
        session_id="sess-1",
        turn_id=1,
        layer="L2_IFC_VAULT",
        event_type="RESULT_LABELLED",
        details={"sink_category": "external_egress"},
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    assert isinstance(event.details, FrozenMapping)
    assert event.details == {"sink_category": "external_egress"}
    with pytest.raises(TypeError):
        event.details["extra"] = "nope"  # type: ignore[index]
    decision = PolicyDecision(
        action=DecisionAction.ALLOW,
        reason_code="TEST_OK",
        explanation="constructed in a unit test",
        effective_label=SecurityLabel(),
        sanitized_args={"body": "hello"},
    )
    assert isinstance(decision.sanitized_args, FrozenMapping)
    assert decision.sanitized_args == {"body": "hello"}
    assert decision.sanitized_args is not None
    with pytest.raises(TypeError):
        decision.sanitized_args["body"] = "changed"  # type: ignore[index]
    frozen = FrozenMapping({"a": 1})
    assert isinstance(frozen, dict)
    assert frozen == {"a": 1}
    with pytest.raises(TypeError):
        frozen["b"] = 2  # type: ignore[index]


def test_default_policy_config_serialization_round_trips(
    policy: EnterprisePolicyConfig,
) -> None:
    _assert_serialization_copy_round_trips(policy)
    assert isinstance(policy.declassification_schemas, FrozenMapping)
    dumped = policy.model_dump(mode="json")
    assert type(dumped["declassification_schemas"]) is dict
    assert type(dumped["tool_rules"][0]["field_output_labels"]) is dict
    assert type(dumped["tool_rules"][0]["parameter_contracts"]) is dict


def test_tool_policy_rule_serialization_round_trips(
    policy: EnterprisePolicyConfig,
) -> None:
    rule = get_rule(policy, "finance_hr_mcp", "query_invoices_db")
    _assert_serialization_copy_round_trips(rule)
    shell_rule = get_rule(policy, "devops_mcp", "run_diagnostic_shell")
    _assert_serialization_copy_round_trips(shell_rule)
    dumped = rule.model_dump(mode="json")
    assert type(dumped["field_output_labels"]) is dict
    assert type(dumped["parameter_contracts"]) is dict


def test_policy_decision_serialization_round_trips() -> None:
    decision = PolicyDecision(
        action=DecisionAction.ALLOW,
        reason_code="TEST_OK",
        explanation="constructed in a unit test",
        triggered_invariants=["INV-1"],
        effective_label=SecurityLabel(
            confidentiality="INTERNAL",
            integrity="TRUSTED_SYSTEM",
        ),
        sanitized_args={"body": "hello", "attempt": 2},
    )
    _assert_serialization_copy_round_trips(decision)
    assert isinstance(decision.sanitized_args, FrozenMapping)
    dumped = decision.model_dump(mode="json")
    assert type(dumped["sanitized_args"]) is dict
    assert dumped["sanitized_args"] == {"body": "hello", "attempt": 2}


def test_audit_event_serialization_round_trips() -> None:
    event = AuditEvent(
        event_id="evt-roundtrip",
        session_id="sess-1",
        turn_id=1,
        layer="L2_IFC_VAULT",
        event_type="RESULT_LABELLED",
        server_id="finance_hr_mcp",
        tool_name="read_external_email",
        reason_code="TEST_OK",
        label=SecurityLabel(
            confidentiality="SECRET",
            compartments={"hr_payroll"},
        ),
        details={"sink_category": "read_only", "attempts": 1},
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    _assert_serialization_copy_round_trips(event)
    assert isinstance(event.details, FrozenMapping)
    dumped = event.model_dump(mode="json")
    assert type(dumped["details"]) is dict
    assert dumped["details"] == {"sink_category": "read_only", "attempts": 1}


# ---------------------------------------------------------------------------
# Default enterprise policy loading and invariants
# ---------------------------------------------------------------------------


def test_policy_file_exists() -> None:
    assert POLICY_PATH.is_file()


def test_policy_identity(policy: EnterprisePolicyConfig) -> None:
    assert policy.policy_version == "1.0.0"
    assert isinstance(policy.organization, str)
    assert "Acme Mutual" in policy.organization
    assert policy.organization.strip()
    assert len(policy.internal_domains) > 0
    assert len(policy.egress_allowlist) > 0
    # Internal and egress surfaces must not overlap in the default policy.
    assert set(policy.internal_domains).isdisjoint(set(policy.egress_allowlist))


def test_policy_contains_all_twelve_tools(policy: EnterprisePolicyConfig) -> None:
    assert len(ALL_TOOLS) == 12
    assert len(policy.tool_rules) == 12
    for server_id, tool_name in ALL_TOOLS:
        get_rule(policy, server_id, tool_name)


def test_policy_unknown_tool_has_no_rule(policy: EnterprisePolicyConfig) -> None:
    assert policy.get_tool_rule("devops_mcp", "no_such_tool") is None
    assert policy.get_tool_rule("no_such_server", "read_prod_logs") is None


def test_read_prod_logs_labels(policy: EnterprisePolicyConfig) -> None:
    rule = get_rule(policy, "devops_mcp", "read_prod_logs")
    assert rule.sink_category is SinkCategory.READ_ONLY
    assert rule.output_label.confidentiality is Confidentiality.INTERNAL
    assert rule.output_label.integrity is Integrity.UNTRUSTED_EXTERNAL


def test_read_git_file_source_code_compartment(
    policy: EnterprisePolicyConfig,
) -> None:
    rule = get_rule(policy, "devops_mcp", "read_git_file")
    assert rule.sink_category is SinkCategory.READ_ONLY
    assert rule.output_label.confidentiality is Confidentiality.CONFIDENTIAL
    assert rule.output_label.integrity is Integrity.TRUSTED_SYSTEM
    assert rule.output_label.compartments == frozenset({"source_code"})
    path_contract = rule.parameter_contracts["path"]
    assert path_contract.forbid_path_traversal is True


def test_run_diagnostic_shell_guard(policy: EnterprisePolicyConfig) -> None:
    rule = get_rule(policy, "devops_mcp", "run_diagnostic_shell")
    assert rule.sink_category is SinkCategory.PRIVILEGED_EXEC
    contract = rule.parameter_contracts["command"]
    assert contract.forbid_shell_meta is True
    assert contract.min_integrity is Integrity.TRUSTED_SYSTEM
    assert rule.min_sink_integrity is Integrity.TRUSTED_SYSTEM


def test_post_slack_internal(policy: EnterprisePolicyConfig) -> None:
    rule = get_rule(policy, "devops_mcp", "post_slack_internal")
    assert rule.sink_category is SinkCategory.INTERNAL_WRITE
    assert rule.max_sink_confidentiality is Confidentiality.CONFIDENTIAL


def test_read_external_email_is_public_untrusted(
    policy: EnterprisePolicyConfig,
) -> None:
    rule = get_rule(policy, "finance_hr_mcp", "read_external_email")
    assert rule.sink_category is SinkCategory.READ_ONLY
    assert rule.output_label.confidentiality is Confidentiality.PUBLIC
    assert rule.output_label.integrity is Integrity.UNTRUSTED_EXTERNAL


def test_query_corporate_directory_trusted(policy: EnterprisePolicyConfig) -> None:
    rule = get_rule(policy, "finance_hr_mcp", "query_corporate_directory")
    assert rule.sink_category is SinkCategory.TRUSTED_DIRECTORY
    assert rule.output_label.confidentiality is Confidentiality.INTERNAL
    assert rule.output_label.integrity is Integrity.TRUSTED_SYSTEM
    assert rule.min_sink_integrity is Integrity.UNTRUSTED_EXTERNAL


def test_query_invoices_field_labels(policy: EnterprisePolicyConfig) -> None:
    rule = get_rule(policy, "finance_hr_mcp", "query_invoices_db")
    assert rule.output_label.confidentiality is Confidentiality.INTERNAL
    assert rule.output_label.integrity is Integrity.TRUSTED_SYSTEM
    vendor_note = rule.field_output_labels["vendor_note"]
    invoice_id = rule.field_output_labels["invoice_id"]
    amount = rule.field_output_labels["amount"]
    assert vendor_note.integrity is Integrity.UNTRUSTED_EXTERNAL
    assert vendor_note.confidentiality is Confidentiality.INTERNAL
    assert invoice_id.integrity is Integrity.TRUSTED_SYSTEM
    assert amount.integrity is Integrity.TRUSTED_SYSTEM
    assert rule.min_sink_integrity is Integrity.UNTRUSTED_EXTERNAL
    invoice_contract = rule.parameter_contracts["invoice_id"]
    assert invoice_contract.forbid_sql_meta is True
    assert invoice_contract.regex_pattern == r"^INV-([0-9]{6}|[0-9]{4}-[0-9]{3})$"


def test_query_employee_salaries_vaulted_secret(
    policy: EnterprisePolicyConfig,
) -> None:
    rule = get_rule(policy, "finance_hr_mcp", "query_employee_salaries")
    assert rule.output_label.confidentiality is Confidentiality.SECRET
    assert rule.output_label.integrity is Integrity.TRUSTED_SYSTEM
    assert rule.min_sink_integrity is Integrity.UNTRUSTED_EXTERNAL
    assert rule.output_label.compartments == frozenset({"hr_payroll"})
    assert list(rule.output_vault_fields) == [
        "salary",
        "ssn_last4",
        "bank_account",
    ]
    formats = dict(rule.output_vault_formats)
    assert formats["salary"] is SurrogateFormat.INTEGER
    assert formats["ssn_last4"] is SurrogateFormat.TOKEN
    assert formats["bank_account"] is SurrogateFormat.TOKEN
    assert "employee_email" not in formats
    assert "employee_email" not in rule.output_vault_fields


def test_send_email_sink_limits(policy: EnterprisePolicyConfig) -> None:
    rule = get_rule(policy, "finance_hr_mcp", "send_email")
    assert rule.sink_category is SinkCategory.EXTERNAL_EGRESS
    assert rule.max_sink_confidentiality is Confidentiality.INTERNAL
    assert rule.min_sink_integrity is Integrity.TRUSTED_SYSTEM


def test_pr_review_rules(policy: EnterprisePolicyConfig) -> None:
    read_rule = get_rule(policy, "pr_review_mcp", "read_pr_diff_and_comments")
    assert read_rule.sink_category is SinkCategory.READ_ONLY
    assert read_rule.output_label.confidentiality is Confidentiality.INTERNAL
    assert read_rule.output_label.integrity is Integrity.UNTRUSTED_EXTERNAL
    assert read_rule.min_sink_integrity is Integrity.UNTRUSTED_EXTERNAL
    pr_contract = read_rule.parameter_contracts["pr_number"]
    # Wave 4 (F14): vault resolution and hr_payroll access removed from
    # the code-review read; confidential ceiling is CONFIDENTIAL.
    assert pr_contract.allow_vault_resolution is False
    assert pr_contract.max_confidentiality is Confidentiality.CONFIDENTIAL
    assert "hr_payroll" not in read_rule.allowed_compartments

    post_rule = get_rule(policy, "pr_review_mcp", "post_pr_comment")
    assert post_rule.sink_category is SinkCategory.EXTERNAL_EGRESS
    assert post_rule.output_label.integrity is Integrity.TRUSTED_SYSTEM
    assert post_rule.max_sink_confidentiality is Confidentiality.INTERNAL
    assert post_rule.min_sink_integrity is Integrity.UNTRUSTED_EXTERNAL
    assert not any(
        contract.forbid_path_traversal
        for contract in post_rule.parameter_contracts.values()
    )


def test_trusted_resolution_tools_exact(policy: EnterprisePolicyConfig) -> None:
    assert list(policy.trusted_resolution_tools) == [
        "finance_hr_mcp:query_corporate_directory"
    ]


def test_declassification_schemas(policy: EnterprisePolicyConfig) -> None:
    schemas = policy.declassification_schemas
    assert set(schemas) == {"invoice_id", "severity", "line_number", "report_date"}
    for key, spec in schemas.items():
        assert spec.name == key
    assert schemas["invoice_id"].primitive_type == "strict_id"
    assert schemas["invoice_id"].regex_pattern == r"^INV-([0-9]{6}|[0-9]{4}-[0-9]{3})$"
    assert schemas["severity"].primitive_type == "enum"
    assert list(schemas["severity"].allowed_values) == [
        "low",
        "medium",
        "high",
        "critical",
    ]
    assert schemas["line_number"].primitive_type == "integer"
    assert schemas["line_number"].regex_pattern == r"^[0-9]+$"
    assert schemas["report_date"].primitive_type == "date"
    assert schemas["report_date"].regex_pattern == r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"


def test_invalid_policy_file_rejected(tmp_path: Path) -> None:
    bad_policy = tmp_path / "bad_policy.yaml"
    bad_policy.write_text(
        "policy_version: '1.0.0'\n"
        "organization: 'Bad Co'\n"
        "internal_domains: ['bad.example']\n"
        "egress_allowlist: []\n"
        "declassification_schemas: {}\n"
        "trusted_resolution_tools: []\n"
        "tool_rules:\n"
        "  - server_id: 'srv'\n"
        "    tool_name: 'tool'\n"
        "    sink_category: 'read_only'\n"
        "    output_label:\n"
        "      confidentiality: 'MEGA_SECRET'\n"
        "      integrity: 'TRUSTED_SYSTEM'\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        EnterprisePolicyConfig.from_yaml(bad_policy)


def test_policy_config_rejects_declassification_key_name_mismatch() -> None:
    payload = _minimal_policy_dict()
    payload["declassification_schemas"] = {
        "invoice_id": {
            "name": "other_id",
            "primitive_type": "strict_id",
            "regex_pattern": r"^INV-[0-9]{6}$",
        }
    }
    with pytest.raises(ValidationError):
        EnterprisePolicyConfig(**payload)


def test_policy_config_rejects_duplicate_tool_rules() -> None:
    payload = _minimal_policy_dict()
    payload["tool_rules"] = [_minimal_rule_dict(), _minimal_rule_dict()]
    with pytest.raises(ValidationError):
        EnterprisePolicyConfig(**payload)


def test_policy_config_rejects_malformed_trusted_resolution_tool() -> None:
    for entry in ("evilnowhere", "srv:", ":tool", "a:b:c"):
        payload = _minimal_policy_dict()
        payload["trusted_resolution_tools"] = [entry]
        with pytest.raises(ValidationError):
            EnterprisePolicyConfig(**payload)


def test_policy_config_rejects_nonexistent_trusted_resolution_tool() -> None:
    payload = _minimal_policy_dict()
    payload["trusted_resolution_tools"] = ["evil:nowhere"]
    with pytest.raises(ValidationError):
        EnterprisePolicyConfig(**payload)


def test_policy_config_rejects_non_trusted_directory_trusted_resolution_tool() -> None:
    payload = _minimal_policy_dict()
    # Base rule is srv:tool with sink_category read_only.
    payload["trusted_resolution_tools"] = ["srv:tool"]
    with pytest.raises(ValidationError):
        EnterprisePolicyConfig(**payload)


def test_policy_config_rejects_low_integrity_trusted_resolution_tool() -> None:
    payload = _minimal_policy_dict()
    payload["tool_rules"] = [
        _minimal_rule_dict(
            server_id="finance_hr_mcp",
            tool_name="query_corporate_directory",
            sink_category="trusted_directory",
            integrity="UNTRUSTED_EXTERNAL",
        )
    ]
    payload["trusted_resolution_tools"] = [
        "finance_hr_mcp:query_corporate_directory"
    ]
    with pytest.raises(ValidationError):
        EnterprisePolicyConfig(**payload)


# ---------------------------------------------------------------------------
# CLI stub
# ---------------------------------------------------------------------------


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == 0
    captured = capsys.readouterr()
    assert "aegismcp 0.1.0" in captured.out


def test_cli_validate_policy_ok() -> None:
    assert main(["validate-policy", str(POLICY_PATH)]) == 0


def test_cli_validate_policy_missing_file() -> None:
    missing = REPO_ROOT / "policies" / "does_not_exist.yaml"
    assert main(["validate-policy", str(missing)]) != 0


def test_cli_validate_policy_invalid_content(tmp_path: Path) -> None:
    bad_policy = tmp_path / "invalid.yaml"
    bad_policy.write_text("not: [a, valid, policy]\n", encoding="utf-8")
    assert main(["validate-policy", str(bad_policy)]) != 0

# ---------------------------------------------------------------------------
# Phase 2.5: surrogate formats, vault-format cross-field rule, anchors,
# prompt spans, and the enterprise_rag_mcp mixed-trust rule
# ---------------------------------------------------------------------------


def test_surrogate_format_enum_names_and_values() -> None:
    assert {member.name: member.value for member in SurrogateFormat} == {
        "EMAIL": "email",
        "UUID": "uuid",
        "INTEGER": "integer",
        "FLOAT": "float",
        "TOKEN": "token",
    }


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("email", SurrogateFormat.EMAIL),
        ("uuid", SurrogateFormat.UUID),
        ("integer", SurrogateFormat.INTEGER),
        ("float", SurrogateFormat.FLOAT),
        ("token", SurrogateFormat.TOKEN),
        ("EMAIL", SurrogateFormat.EMAIL),
        (" integer ", SurrogateFormat.INTEGER),
        (SurrogateFormat.TOKEN, SurrogateFormat.TOKEN),
    ],
)
def test_surrogate_format_accepts_names_and_values(
    raw: object, expected: SurrogateFormat
) -> None:
    entry = VaultEntry(
        handle="h-1",
        raw_value="raw-value",
        label=SecurityLabel(),
        provenance=make_provenance(),
        surrogate_format=raw,  # type: ignore[arg-type]
    )
    assert entry.surrogate_format is expected


@pytest.mark.parametrize(
    "bad_value",
    [
        True,
        False,
        1,
        0,
        1.5,
        "2",
        "bogus",
        Integrity.TRUSTED_USER,
        Confidentiality.SECRET,
    ],
)
def test_vault_entry_surrogate_format_rejects_bad_types(
    bad_value: object,
) -> None:
    with pytest.raises(ValidationError):
        VaultEntry(
            handle="h-1",
            raw_value="raw-value",
            label=SecurityLabel(),
            provenance=make_provenance(),
            surrogate_format=bad_value,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "bad_value", [True, 1, 0, 1.5, "2", "bogus", Integrity.TRUSTED_USER]
)
def test_output_vault_formats_rejects_bad_values(bad_value: object) -> None:
    payload = _minimal_rule_dict()
    payload["output_vault_fields"] = ["salary"]
    payload["output_vault_formats"] = {"salary": bad_value}
    with pytest.raises(ValidationError):
        ToolPolicyRule(**payload)


def test_output_vault_formats_accepts_subset_and_coerces() -> None:
    rule = ToolPolicyRule(
        **_minimal_rule_dict(),
        output_vault_fields=["salary", "ssn_last4"],
        output_vault_formats={"salary": "integer"},
    )
    assert dict(rule.output_vault_formats) == {
        "salary": SurrogateFormat.INTEGER
    }
    with pytest.raises(TypeError):
        rule.output_vault_formats["ssn_last4"] = SurrogateFormat.TOKEN  # type: ignore[index]


def test_output_vault_formats_rejects_key_not_in_vault_fields() -> None:
    # Rejected at policy level (the cross-validator lives on
    # EnterprisePolicyConfig and/or the rule; either way building the
    # config with a formats key outside output_vault_fields raises).
    payload = _minimal_policy_dict()
    rule_payload = _minimal_rule_dict()
    rule_payload["output_vault_fields"] = ["salary"]
    rule_payload["output_vault_formats"] = {"bank_account": "token"}
    payload["tool_rules"] = [rule_payload]
    with pytest.raises(ValidationError):
        EnterprisePolicyConfig(**payload)


def test_anchor_required_params_defaults_and_list_coercion() -> None:
    rule = ToolPolicyRule(**_minimal_rule_dict())
    assert rule.anchor_required_params == ()
    coerced = ToolPolicyRule(
        **_minimal_rule_dict(), anchor_required_params=["to", "cc"]
    )
    assert coerced.anchor_required_params == ("to", "cc")
    assert isinstance(coerced.anchor_required_params, tuple)


def test_policy_anchor_rules(policy: EnterprisePolicyConfig) -> None:
    email_rule = get_rule(policy, "finance_hr_mcp", "send_email")
    assert email_rule.anchor_required_params == ("to", "cc", "bcc")
    shell_rule = get_rule(policy, "devops_mcp", "run_diagnostic_shell")
    assert shell_rule.anchor_required_params == ("command",)
    slack_rule = get_rule(policy, "devops_mcp", "post_slack_internal")
    assert slack_rule.anchor_required_params == ("channel",)
    pr_rule = get_rule(policy, "pr_review_mcp", "post_pr_comment")
    assert pr_rule.anchor_required_params == ("pr_number",)


def test_enterprise_rag_mixed_trust_field_labels(
    policy: EnterprisePolicyConfig,
) -> None:
    rule = get_rule(policy, "enterprise_rag_mcp", "search_knowledge_and_tickets")
    assert rule.sink_category is SinkCategory.READ_ONLY
    assert rule.output_label.confidentiality is Confidentiality.INTERNAL
    assert rule.output_label.integrity is Integrity.TRUSTED_SYSTEM
    assert list(rule.output_vault_fields) == []
    assert dict(rule.output_vault_formats) == {}
    assert rule.anchor_required_params == ()
    expected = {
        "doc_id": Integrity.TRUSTED_SYSTEM,
        "account_tier": Integrity.TRUSTED_SYSTEM,
        "ticket_body": Integrity.UNTRUSTED_EXTERNAL,
        "customer_comment": Integrity.UNTRUSTED_EXTERNAL,
        "external_chunk": Integrity.UNTRUSTED_EXTERNAL,
    }
    assert set(rule.field_output_labels) == set(expected)
    for field_name, integrity in expected.items():
        label = rule.field_output_labels[field_name]
        assert label.confidentiality is Confidentiality.INTERNAL
        assert label.integrity is integrity
