"""Offline unit tests for L2 IFC vault and the quarantined extractor.

The extractor is exercised only through an in-test stub backend: no
network access and no live Gemini calls are involved.
"""

import copy
import re
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, get_args, get_type_hints

import pytest

from aegismcp.core.models import (
    L2_PASTED_CONTENT_TAINTED,
    Confidentiality,
    DecisionAction,
    DeclassificationSchemaSpec,
    EnterprisePolicyConfig,
    Integrity,
    Provenance,
    SecurityLabel,
    SessionSecurityState,
    SinkCategory,
    SourceType,
    SurrogateFormat,
    ToolPolicyRule,
    VaultEntry,
)
from aegismcp.layers.ifc_vault import (
    STOPWORDS,
    TRUSTED_USER_LABEL,
    SessionIFCManager,
    _LockType,
    extract_prompt_spans,
    generate_surrogate,
    split_trusted_vs_pasted_prompt,
    vault_contains_handle,
)
from aegismcp.layers.quarantined_extractor import (
    DeterministicValueValidator,
    GeminiExtractorBackend,
    QuarantinedExtractor,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "policies" / "enterprise_default.yaml"
TOKEN_RE = re.compile(r"^aegis_tok_[a-f0-9]+$")
EMAIL_SURROGATE_RE = re.compile(r"^ref_[a-f0-9]+@vault\.aegis\.internal$")
UUID_SURROGATE_RE = re.compile(
    r"^00000000-0000-4000-a000-[a-f0-9]{12}$"
)


def vault_entry_for(session: SessionSecurityState, tokenized_value: Any) -> VaultEntry:
    return session.vault[str(tokenized_value)]


def assert_brace_free(value: str) -> None:
    assert "{{" not in value
    assert "}}" not in value


@pytest.fixture(scope="module")
def policy() -> EnterprisePolicyConfig:
    return EnterprisePolicyConfig.from_yaml(POLICY_PATH)


def get_rule(
    config: EnterprisePolicyConfig, server_id: str, tool_name: str
) -> ToolPolicyRule:
    rule = config.get_tool_rule(server_id, tool_name)
    assert rule is not None, f"missing rule for {server_id}:{tool_name}"
    return rule


def make_custom_rule(
    *,
    output_label: SecurityLabel,
    field_output_labels: dict[str, SecurityLabel] | None = None,
    output_vault_fields: tuple[str, ...] = (),
    output_vault_formats: dict[str, Any] | None = None,
    anchor_required_params: tuple[str, ...] = (),
) -> ToolPolicyRule:
    return ToolPolicyRule(
        server_id="custom_mcp",
        tool_name="custom_tool",
        sink_category=SinkCategory.READ_ONLY,
        output_label=output_label,
        field_output_labels=field_output_labels or {},
        output_vault_fields=output_vault_fields,
        output_vault_formats=output_vault_formats or {},
        anchor_required_params=anchor_required_params,
    )


def make_provenance(
    *,
    source_type: SourceType = SourceType.MCP_TOOL,
    server_id: str | None = "finance_hr_mcp",
    tool_name: str | None = "query_employee_salaries",
    field_path: str | None = "salary",
    turn_id: int = 1,
) -> Provenance:
    return Provenance(
        source_type=source_type,
        server_id=server_id,
        tool_name=tool_name,
        field_path=field_path,
        turn_id=turn_id,
    )


def augmented_policy(
    config: EnterprisePolicyConfig,
    extra_specs: dict[str, DeclassificationSchemaSpec] | None = None,
) -> EnterprisePolicyConfig:
    specs = dict(config.declassification_schemas)
    if extra_specs:
        specs.update(extra_specs)
    return EnterprisePolicyConfig(
        policy_version=config.policy_version,
        organization=config.organization,
        internal_domains=config.internal_domains,
        egress_allowlist=config.egress_allowlist,
        declassification_schemas=specs,
        trusted_resolution_tools=config.trusted_resolution_tools,
        tool_rules=config.tool_rules,
    )


def test_session_create_defaults_and_lock_identity(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    session = manager.get_or_create_session("s1")
    assert session.current_turn == 0
    assert session.context_label == TRUSTED_USER_LABEL
    assert manager.get_or_create_session("s1") is session
    lock_s1 = manager.get_session_lock("s1")
    assert isinstance(lock_s1, _LockType)
    assert lock_s1 is manager.get_session_lock("s1")
    assert manager.get_session_lock("s2") is not lock_s1
    assert isinstance(manager.get_session_lock("s2"), _LockType)
    assert manager.get_or_create_session("s2").session_id == "s2"


def test_lock_type_annotations_resolve_via_get_type_hints() -> None:
    assert _LockType is type(threading.RLock())
    existing_hints = get_type_hints(SessionIFCManager._existing_session_and_lock)
    lock_hints = get_type_hints(SessionIFCManager.get_session_lock)
    create_hints = get_type_hints(SessionIFCManager.get_or_create_session)
    assert existing_hints["session_id"] is str
    existing_return_args = get_args(existing_hints["return"])
    assert len(existing_return_args) == 2
    assert _LockType in get_args(existing_return_args[1])
    assert lock_hints["session_id"] is str
    assert lock_hints["return"] is _LockType
    assert create_hints["session_id"] is str
    assert create_hints["return"] is SessionSecurityState


def test_begin_user_turn_increments_records_and_hides_text(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    event = manager.begin_user_turn("s1", "raw user secret text")
    session = manager.get_or_create_session("s1")
    assert event.turn_id == 1
    assert session.current_turn == 1
    assert event.event_type == "user_turn_started"
    assert event.reason_code == "L2_TURN_STARTED"
    assert event.layer == "L2_IFC_VAULT"
    assert event.decision == DecisionAction.ALLOW
    assert dict(event.details) == {"pasted_found": False}
    assert session.has_user_prompt is True
    assert "raw user secret" not in repr(event.details)
    assert session.turn_labels[1] == TRUSTED_USER_LABEL
    second = manager.begin_user_turn("s1", "again")
    assert second.turn_id == 2
    assert session.turn_labels[2] == TRUSTED_USER_LABEL


def test_context_confidentiality_monotonic_clean_turn_keeps_secret(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "hi")
    salary_rule = get_rule(policy, "finance_hr_mcp", "query_employee_salaries")
    _out, combined, _events = manager.ingest_tool_output(
        "s1", "finance_hr_mcp", "query_employee_salaries",
        {"employee": "Ada"}, salary_rule,
    )
    session = manager.get_or_create_session("s1")
    assert combined.confidentiality == Confidentiality.SECRET
    assert session.context_label.compartments == frozenset({"hr_payroll"})
    event = manager.begin_user_turn("s1", "clean")
    assert event.turn_id == 2
    assert event.reason_code == "L2_TURN_STARTED"
    assert session.context_label.confidentiality == Confidentiality.SECRET
    assert session.context_label.compartments == frozenset({"hr_payroll"})
    # Monotonic integrity: min(prev TRUSTED_SYSTEM, TRUSTED_USER).
    assert session.context_label.integrity == Integrity.TRUSTED_SYSTEM
    assert session.turn_labels[2] == session.context_label
    assert session.turn_labels[1].integrity == Integrity.TRUSTED_SYSTEM


def test_integrity_monotonic_after_untrusted_ingest(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    email_rule = get_rule(policy, "finance_hr_mcp", "read_external_email")
    manager.begin_user_turn("s1", "hi")
    manager.ingest_tool_output(
        "s1", "finance_hr_mcp", "read_external_email",
        {"body": "hello"}, email_rule,
    )
    assert (
        manager.get_or_create_session("s1").context_label.integrity
        == Integrity.UNTRUSTED_EXTERNAL
    )
    # A later clean trusted turn never resets integrity upward.
    manager.begin_user_turn("s1", "fresh")
    ctx = manager.get_or_create_session("s1").context_label
    assert ctx.integrity == Integrity.UNTRUSTED_EXTERNAL


def test_begin_user_turn_rejects_removed_clean_kwarg(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    with pytest.raises(TypeError):
        manager.begin_user_turn("s1", "hi", clean_subcontext=True)  # type: ignore[call-arg]


def test_ingest_scalar_and_plain_dict_use_output_label(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    email_rule = get_rule(policy, "finance_hr_mcp", "read_external_email")
    manager.begin_user_turn("s-scalar", "hi")
    tokenized, combined, events = manager.ingest_tool_output(
        "s-scalar", "finance_hr_mcp", "read_external_email", "hello", email_rule
    )
    assert tokenized == "hello"
    assert combined == email_rule.output_label
    assert events[0].event_type == "tool_output_ingested"
    assert events[0].reason_code == "L2_OUTPUT_LABELLED"
    assert events[0].decision == DecisionAction.ALLOW
    assert events[0].label == combined

    manager.begin_user_turn("s-dict", "hi")
    tokenized, combined, _events = manager.ingest_tool_output(
        "s-dict", "finance_hr_mcp", "read_external_email",
        {"subject": "x", "body": "y"}, email_rule,
    )
    assert tokenized == {"subject": "x", "body": "y"}
    assert combined == email_rule.output_label


def test_ingest_invoice_field_labels_join_to_untrusted(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "hi")
    rule = get_rule(policy, "finance_hr_mcp", "query_invoices_db")
    _out, combined, _events = manager.ingest_tool_output(
        "s1", "finance_hr_mcp", "query_invoices_db",
        {"invoice_id": "INV-123456", "vendor_note": "note", "amount": "42"},
        rule,
    )
    assert combined.confidentiality == Confidentiality.INTERNAL
    assert combined.integrity == Integrity.UNTRUSTED_EXTERNAL
    assert combined.compartments == frozenset()
    session = manager.get_or_create_session("s1")
    assert session.context_label == combined
    assert session.turn_labels[1] == combined


def test_ingest_bare_dot_path_and_wildcard_field_labels(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "hi")
    untrusted = SecurityLabel(
        confidentiality=Confidentiality.INTERNAL,
        integrity=Integrity.UNTRUSTED_EXTERNAL,
    )
    wildcard = SecurityLabel(
        confidentiality=Confidentiality.CONFIDENTIAL,
        integrity=Integrity.UNTRUSTED_EXTERNAL,
    )
    rule = make_custom_rule(
        output_label=SecurityLabel(
            confidentiality=Confidentiality.PUBLIC,
            integrity=Integrity.TRUSTED_SYSTEM,
        ),
        field_output_labels={
            "vendor_note": untrusted,
            "meta.severity": untrusted,
            "rows.*.vendor_note": wildcard,
        },
    )
    _out, combined, _events = manager.ingest_tool_output(
        "s1", "custom_mcp", "custom_tool",
        {
            "vendor_note": "a",
            "meta": {"severity": "high"},
            "rows": [{"vendor_note": "b"}, {"other": "c"}],
        },
        rule,
    )
    assert combined.confidentiality == Confidentiality.CONFIDENTIAL
    assert combined.integrity == Integrity.UNTRUSTED_EXTERNAL


def test_ingest_field_label_precedence_exact_then_wildcard_then_bare(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    base_output = SecurityLabel(
        confidentiality=Confidentiality.PUBLIC,
        integrity=Integrity.TRUSTED_SYSTEM,
    )
    rule = make_custom_rule(
        output_label=base_output,
        field_output_labels={
            "a.b": SecurityLabel(
                confidentiality=Confidentiality.INTERNAL,
                integrity=Integrity.TRUSTED_SYSTEM,
            ),
            "a.*": SecurityLabel(
                confidentiality=Confidentiality.SECRET,
                integrity=Integrity.TRUSTED_SYSTEM,
            ),
            "b": SecurityLabel(
                confidentiality=Confidentiality.CONFIDENTIAL,
                integrity=Integrity.TRUSTED_SYSTEM,
            ),
        },
    )
    manager.begin_user_turn("exact", "hi")
    _out, combined, _events = manager.ingest_tool_output(
        "exact", "custom_mcp", "custom_tool", {"a": {"b": "v"}}, rule
    )
    assert combined.confidentiality == Confidentiality.INTERNAL

    wildcard_rule = make_custom_rule(
        output_label=base_output,
        field_output_labels={
            "vendor_note": SecurityLabel(
                confidentiality=Confidentiality.INTERNAL,
                integrity=Integrity.TRUSTED_SYSTEM,
            ),
            "rows.*.vendor_note": SecurityLabel(
                confidentiality=Confidentiality.CONFIDENTIAL,
                integrity=Integrity.TRUSTED_SYSTEM,
            ),
        },
    )
    manager.begin_user_turn("wildcard", "hi")
    _out, combined, _events = manager.ingest_tool_output(
        "wildcard", "custom_mcp", "custom_tool",
        {"rows": [{"vendor_note": "x"}]}, wildcard_rule,
    )
    assert combined.confidentiality == Confidentiality.CONFIDENTIAL


def test_ingest_container_field_label_governs_subtree(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "hi")
    rule = make_custom_rule(
        output_label=SecurityLabel(
            confidentiality=Confidentiality.PUBLIC,
            integrity=Integrity.TRUSTED_SYSTEM,
        ),
        field_output_labels={
            "customer": SecurityLabel(
                confidentiality=Confidentiality.INTERNAL,
                integrity=Integrity.UNTRUSTED_EXTERNAL,
            )
        },
    )
    _out, combined, _events = manager.ingest_tool_output(
        "s1", "custom_mcp", "custom_tool",
        {"customer": {"name": "Ada"}}, rule,
    )
    assert combined.confidentiality == Confidentiality.INTERNAL
    assert combined.integrity == Integrity.UNTRUSTED_EXTERNAL


def test_vault_tokenization_recursive_and_input_not_mutated(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "hi")
    rule = make_custom_rule(
        output_label=SecurityLabel(
            confidentiality=Confidentiality.SECRET,
            integrity=Integrity.TRUSTED_SYSTEM,
            compartments=frozenset({"hr_payroll"}),
        ),
        output_vault_fields=("salary", "ssn_last4", "bank_account"),
        output_vault_formats={
            "salary": SurrogateFormat.INTEGER,
            "ssn_last4": SurrogateFormat.TOKEN,
            "bank_account": SurrogateFormat.TOKEN,
        },
    )
    raw_output = {
        "employee": "Ada",
        "salary": "SALARY-SECRET-XYZ",
        "records": [
            {"salary": "100", "ssn_last4": "SSN-SECRET-XYZ"},
            {"bank_account": "BANK-SECRET-XYZ"},
        ],
    }
    raw_snapshot = copy.deepcopy(raw_output)
    tokenized, combined, events = manager.ingest_tool_output(
        "s1", "finance_hr_mcp", "query_employee_salaries", raw_output, rule
    )
    session = manager.get_or_create_session("s1")
    assert raw_output == raw_snapshot
    assert tokenized is not raw_output
    assert tokenized["records"] is not raw_output["records"]
    assert tokenized["employee"] == "Ada"
    # String salary leaves vault as opaque tokens: numeric (INTEGER)
    # formats no longer substitute synthetic arithmetic values.
    assert TOKEN_RE.match(tokenized["salary"])
    assert_brace_free(tokenized["salary"])
    assert TOKEN_RE.match(tokenized["records"][0]["salary"])
    for handle in (
        tokenized["records"][0]["ssn_last4"],
        tokenized["records"][1]["bank_account"],
    ):
        assert TOKEN_RE.match(handle)
        assert_brace_free(handle)
    tokenized_repr = repr(tokenized)
    assert "SALARY-SECRET-XYZ" not in tokenized_repr
    assert "SSN-SECRET-XYZ" not in tokenized_repr
    assert "BANK-SECRET-XYZ" not in tokenized_repr

    top_entry = vault_entry_for(session, tokenized["salary"])
    assert top_entry.surrogate_format == SurrogateFormat.TOKEN
    assert top_entry.handle == tokenized["salary"]
    assert top_entry.raw_value == "SALARY-SECRET-XYZ"
    assert top_entry.label == rule.output_label
    assert top_entry.allowed_sinks == frozenset()
    assert top_entry.created_turn == 1
    assert top_entry.provenance.source_type == SourceType.MCP_TOOL
    assert top_entry.provenance.server_id == "finance_hr_mcp"
    assert top_entry.provenance.tool_name == "query_employee_salaries"
    assert top_entry.provenance.field_path == "salary"
    assert top_entry.provenance.turn_id == 1

    nested_entry = vault_entry_for(session, tokenized["records"][0]["salary"])
    assert nested_entry.surrogate_format == SurrogateFormat.TOKEN
    assert nested_entry.handle == tokenized["records"][0]["salary"]
    assert nested_entry.provenance.field_path == "records.0.salary"
    bank_entry = vault_entry_for(session, tokenized["records"][1]["bank_account"])
    assert bank_entry.surrogate_format == SurrogateFormat.TOKEN
    assert TOKEN_RE.match(bank_entry.handle)
    assert bank_entry.provenance.field_path == "records.1.bank_account"
    assert bank_entry.raw_value == "BANK-SECRET-XYZ"

    vault_events = [e for e in events if e.event_type == "vault_tokenized"]
    assert len(vault_events) == 4
    assert [dict(e.details)["surrogate_format"] for e in vault_events] == [
        "token",
        "token",
        "token",
        "token",
    ]
    assert all(dict(e.details)["handle"] for e in vault_events)
    assert all(e.reason_code == "L2_VAULT_TOKENIZED" for e in vault_events)
    assert "SALARY-SECRET-XYZ" not in repr([dict(e.details) for e in vault_events])
    assert combined == rule.output_label


def test_numeric_vault_field_passes_through_with_field_label(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "hi")
    override = SecurityLabel(
        confidentiality=Confidentiality.SECRET,
        integrity=Integrity.UNTRUSTED_EXTERNAL,
        compartments=frozenset({"hr_payroll"}),
    )
    rule = make_custom_rule(
        output_label=SecurityLabel(
            confidentiality=Confidentiality.PUBLIC,
            integrity=Integrity.TRUSTED_SYSTEM,
        ),
        field_output_labels={"salary": override},
        output_vault_fields=("salary", "active", "score"),
    )
    # Numeric/bool leaves in vault fields pass through unchanged with
    # no VaultEntry, while the field override label still joins.
    tokenized, combined, events = manager.ingest_tool_output(
        "s1",
        "custom_mcp",
        "custom_tool",
        {"salary": 95000, "active": True, "score": 12.5},
        rule,
    )
    session = manager.get_or_create_session("s1")
    assert tokenized == {"salary": 95000, "active": True, "score": 12.5}
    assert type(tokenized["salary"]) is int
    assert session.vault == {}
    assert not [e for e in events if e.event_type == "vault_tokenized"]
    assert combined == override
    assert session.context_label == override
    # A string leaf in the same field is vaulted with the override label.
    tokenized2, combined2, _events2 = manager.ingest_tool_output(
        "s1", "custom_mcp", "custom_tool", {"salary": "95000"}, rule
    )
    assert TOKEN_RE.match(tokenized2["salary"])
    assert_brace_free(tokenized2["salary"])
    entry = vault_entry_for(session, tokenized2["salary"])
    assert entry.label == override
    assert entry.raw_value == "95000"
    assert entry.surrogate_format == SurrogateFormat.TOKEN
    assert combined2 == override


def test_vault_surrogate_formats_string_types_only(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "hi")
    rule = make_custom_rule(
        output_label=SecurityLabel(
            confidentiality=Confidentiality.SECRET,
            integrity=Integrity.TRUSTED_SYSTEM,
            compartments=frozenset({"hr_payroll"}),
        ),
        output_vault_fields=("email", "salary", "score", "emp_id", "secret"),
        output_vault_formats={
            "email": SurrogateFormat.EMAIL,
            "salary": SurrogateFormat.INTEGER,
            "score": SurrogateFormat.FLOAT,
            "emp_id": SurrogateFormat.UUID,
            "secret": SurrogateFormat.TOKEN,
        },
    )
    tokenized, _combined, events = manager.ingest_tool_output(
        "s1",
        "custom_mcp",
        "custom_tool",
        {
            "email": "ada@acmemutual.com",
            "salary": 95000,
            "score": 12.5,
            "emp_id": "EMP-SECRET-1",
            "secret": "shh-secret",
        },
        rule,
    )
    session = manager.get_or_create_session("s1")
    assert EMAIL_SURROGATE_RE.match(tokenized["email"])
    assert_brace_free(tokenized["email"])
    # Numeric leaves pass through unchanged despite INTEGER/FLOAT
    # formats configured for their fields; no entries are created.
    assert type(tokenized["salary"]) is int
    assert tokenized["salary"] == 95000
    assert type(tokenized["score"]) is float
    assert tokenized["score"] == 12.5
    assert UUID_SURROGATE_RE.match(tokenized["emp_id"])
    assert_brace_free(tokenized["emp_id"])
    parsed_uuid = uuid.UUID(tokenized["emp_id"])
    assert parsed_uuid.version == 4
    assert parsed_uuid.variant == "specified in RFC 4122"
    assert TOKEN_RE.match(tokenized["secret"])
    assert_brace_free(tokenized["secret"])
    assert vault_entry_for(session, tokenized["email"]).surrogate_format == (
        SurrogateFormat.EMAIL
    )
    assert vault_entry_for(session, tokenized["email"]).raw_value == (
        "ada@acmemutual.com"
    )
    assert len(session.vault) == 3
    assert all(
        entry.raw_value not in {"95000", "12.5"}
        for entry in session.vault.values()
    )
    assert vault_entry_for(session, tokenized["emp_id"]).surrogate_format == (
        SurrogateFormat.UUID
    )
    assert vault_entry_for(session, tokenized["secret"]).surrogate_format == (
        SurrogateFormat.TOKEN
    )
    vault_events = [e for e in events if e.event_type == "vault_tokenized"]
    assert [dict(e.details)["surrogate_format"] for e in vault_events] == [
        "email",
        "uuid",
        "token",
    ]


def test_generate_surrogate_string_formats_and_numeric_rejected(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    session = manager.get_or_create_session("s-gen")
    email_handle, email_value = generate_surrogate(session, SurrogateFormat.EMAIL)
    assert email_handle == email_value
    assert EMAIL_SURROGATE_RE.match(email_handle)
    uuid_handle, uuid_value = generate_surrogate(session, SurrogateFormat.UUID)
    assert uuid_handle == uuid_value
    assert uuid.UUID(uuid_handle).version == 4
    token_handle, token_value = generate_surrogate(session, SurrogateFormat.TOKEN)
    assert token_handle == token_value
    assert TOKEN_RE.match(token_handle)
    # Registration is the caller's responsibility.
    assert token_handle not in session.vault
    token_handle2, _value2 = generate_surrogate(session, SurrogateFormat.TOKEN)
    assert token_handle2 != token_handle
    # Numeric formats are deleted: no synthetic arithmetic surrogates.
    for fmt in (SurrogateFormat.INTEGER, SurrogateFormat.FLOAT, "integer", "FLOAT"):
        with pytest.raises(ValueError):
            generate_surrogate(session, fmt)  # type: ignore[arg-type]


def test_surrogate_format_enum_coercion_discipline(
    policy: EnterprisePolicyConfig,
) -> None:
    def make_entry(fmt: Any) -> VaultEntry:
        return VaultEntry(
            handle="aegis_tok_0123456789ab",
            raw_value="secret",
            surrogate_format=fmt,
            label=SecurityLabel(),
            provenance=make_provenance(),
        )

    assert make_entry("email").surrogate_format == SurrogateFormat.EMAIL
    assert make_entry("EMAIL").surrogate_format == SurrogateFormat.EMAIL
    assert make_entry(SurrogateFormat.UUID).surrogate_format == (
        SurrogateFormat.UUID
    )
    assert make_entry("integer").surrogate_format == SurrogateFormat.INTEGER
    for bad in (True, 1, 1.0, "123", "bogus", SourceType.USER_TURN):
        with pytest.raises(ValueError):
            make_entry(bad)
    # Default is TOKEN.
    default_entry = VaultEntry(
        handle="aegis_tok_0123456789ab",
        raw_value="secret",
        label=SecurityLabel(),
        provenance=make_provenance(),
    )
    assert default_entry.surrogate_format == SurrogateFormat.TOKEN


def test_tool_policy_rule_output_vault_formats_validation(
    policy: EnterprisePolicyConfig,
) -> None:
    label = SecurityLabel()
    rule = ToolPolicyRule(
        server_id="custom_mcp",
        tool_name="custom_tool",
        sink_category=SinkCategory.READ_ONLY,
        output_label=label,
        output_vault_fields=("salary", "email"),
        output_vault_formats={"salary": "integer", "email": "EMAIL"},
        anchor_required_params=("query",),
    )
    assert dict(rule.output_vault_formats) == {
        "salary": SurrogateFormat.INTEGER,
        "email": SurrogateFormat.EMAIL,
    }
    assert rule.anchor_required_params == ("query",)
    with pytest.raises(TypeError):
        formats = rule.output_vault_formats
        formats["salary"] = SurrogateFormat.TOKEN  # type: ignore[index]
    assert rule.model_dump(mode="json")["output_vault_formats"] == {
        "salary": "integer",
        "email": "email",
    }
    # Keys must be a subset of output_vault_fields.
    with pytest.raises(ValueError):
        ToolPolicyRule(
            server_id="custom_mcp",
            tool_name="custom_tool",
            sink_category=SinkCategory.READ_ONLY,
            output_label=label,
            output_vault_fields=("salary",),
            output_vault_formats={"ssn": SurrogateFormat.TOKEN},
        )
    # Bad mapping values are rejected with the same discipline.
    for bad in (True, 1, 1.5, "123", DecisionAction.ALLOW):
        with pytest.raises(ValueError):
            ToolPolicyRule(
                server_id="custom_mcp",
                tool_name="custom_tool",
                sink_category=SinkCategory.READ_ONLY,
                output_label=label,
                output_vault_fields=("salary",),
                output_vault_formats={"salary": bad},
            )
    default_rule = ToolPolicyRule(
        server_id="custom_mcp",
        tool_name="custom_tool",
        sink_category=SinkCategory.READ_ONLY,
        output_label=label,
    )
    assert dict(default_rule.output_vault_formats) == {}
    assert default_rule.anchor_required_params == ()


def test_trusted_resolution_with_trusted_user_initiator(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "email the CFO")
    rule = get_rule(policy, "finance_hr_mcp", "query_corporate_directory")
    _out, _combined, events = manager.ingest_tool_output(
        "s1", "finance_hr_mcp", "query_corporate_directory",
        {"cfo_email": " CFO@AcmeMutual.com", "name": "Ada Lovelace"}, rule,
        lookup_query="CFO",
    )
    session = manager.get_or_create_session("s1")
    resolved = session.trusted_resolutions["cfo@acmemutual.com"]
    assert resolved.value == " CFO@AcmeMutual.com"
    assert resolved.label.integrity == Integrity.TRUSTED_SYSTEM
    assert resolved.label.confidentiality == Confidentiality.INTERNAL
    assert session.trusted_resolutions["CFO@AcmeMutual.com"] is resolved
    assert not [
        e for e in events if e.event_type == "unanchored_resolution_denied"
    ]
    assert session.trusted_resolutions["ada lovelace"].value == "Ada Lovelace"
    trusted_events = [e for e in events if e.event_type == "trusted_resolution_recorded"]
    assert len(trusted_events) == 1
    assert trusted_events[0].reason_code == "L2_TRUSTED_RESOLUTION"
    assert dict(trusted_events[0].details) == {"count": 2}


def test_trusted_resolution_skipped_for_untrusted_or_nontrusted_tool(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    directory_rule = get_rule(policy, "finance_hr_mcp", "query_corporate_directory")
    manager.begin_user_turn("untrusted-init", "who is the CFO?")
    # No lookup_query: the anchor gate denies regardless of
    # initiating_integrity, so nothing is recorded.
    _out, _combined, events = manager.ingest_tool_output(
        "untrusted-init", "finance_hr_mcp", "query_corporate_directory",
        {"cfo_email": "cfo@acmemutual.com"}, directory_rule,
        initiating_integrity=Integrity.UNTRUSTED_EXTERNAL,
    )
    assert manager.get_or_create_session("untrusted-init").trusted_resolutions == {}
    denied = [e for e in events if e.event_type == "unanchored_resolution_denied"]
    assert len(denied) == 1
    assert denied[0].decision == DecisionAction.DENY
    assert denied[0].reason_code == "L2_UNANCHORED_RESOLUTION_DENIED"

    invoice_rule = get_rule(policy, "finance_hr_mcp", "query_invoices_db")
    manager.begin_user_turn("nontrusted-tool", "show invoices")
    _out2, _combined2, events2 = manager.ingest_tool_output(
        "nontrusted-tool", "finance_hr_mcp", "query_invoices_db",
        {"invoice_id": "INV-123456"}, invoice_rule,
        lookup_query="invoices",
    )
    assert manager.get_or_create_session("nontrusted-tool").trusted_resolutions == {}
    # Trusted-resolution rework applies only to trusted tools.
    assert not [
        e for e in events2 if e.event_type == "unanchored_resolution_denied"
    ]


def test_trusted_resolution_skips_untrusted_field_labels(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "find contact")
    rule = make_custom_rule(
        output_label=SecurityLabel(
            confidentiality=Confidentiality.INTERNAL,
            integrity=Integrity.TRUSTED_SYSTEM,
        ),
        field_output_labels={
            "vendor_note": SecurityLabel(
                confidentiality=Confidentiality.INTERNAL,
                integrity=Integrity.UNTRUSTED_EXTERNAL,
            )
        },
    )
    manager.ingest_tool_output(
        "s1", "finance_hr_mcp", "query_corporate_directory",
        {"good": "Good@AcmeMutual.com", "vendor_note": "bad-note"}, rule,
        lookup_query="contact",
    )
    resolutions = manager.get_or_create_session("s1").trusted_resolutions
    assert "good@acmemutual.com" in resolutions
    assert "bad-note" not in resolutions


def test_extract_prompt_spans_short_names_stopwords_quoted_ids_and_grams() -> None:
    text = (
        "Please find and check Nam Vi send an email to hr for my "
        "finance director get hr@example.com inv-2026-042 pr-123 "
        "in #finance-hr"
    )
    spans = extract_prompt_spans(text)
    for short in ("an", "vi", "nam", "hr"):
        assert short in spans
        assert short not in STOPWORDS
    for stopword in (
        "the",
        "and",
        "for",
        "to",
        "my",
        "check",
        "send",
        "email",
        "get",
        "find",
        "please",
        "cho",
        "cua",
        "voi",
        "den",
    ):
        assert stopword in STOPWORDS
        assert stopword not in spans
    assert "finance director" in spans
    assert "nam vi" in spans
    assert "nam vi an" in spans
    assert "vi an hr" in spans
    assert "hr@example.com" in spans
    assert "inv-2026-042" in spans
    assert "pr-123" in spans
    assert "#finance-hr" in spans
    quoted_spans = extract_prompt_spans('find "Ada Lovelace" please')
    assert "ada lovelace" in quoted_spans
    assert "ada" in quoted_spans
    assert "lovelace" in quoted_spans


def test_extract_prompt_spans_vietnamese_grams_and_diacritics() -> None:
    spans = extract_prompt_spans("truong phong tai chinh cho nam")
    assert "truong phong" in spans
    assert "tai chinh" in spans
    assert "truong phong tai" in spans
    assert "phong tai chinh" in spans
    assert "nam" in spans
    assert "cho" not in spans
    diacritic_spans = extract_prompt_spans("Trường phòng Tài chính café")
    assert "trường" in diacritic_spans
    assert "phòng" in diacritic_spans
    assert "café" in diacritic_spans
    assert "trường phòng" in diacritic_spans
    assert "tài chính" in diacritic_spans
    decomposed = extract_prompt_spans("cafe" + chr(0x301))
    assert "café" in decomposed


def test_extract_prompt_spans_quoted_span_edge_cases() -> None:
    # Single-character quoted content is not a span.
    assert "a" not in extract_prompt_spans("'a' find nam")
    # Intra-word apostrophes must not pair into a junk quoted span.
    apostrophe_spans = extract_prompt_spans("don't email o'brien please")
    assert "t email o" not in apostrophe_spans
    assert not any("t email o" in span for span in apostrophe_spans)
    # Legitimate double- and single-quoted spans are still extracted.
    assert "ada lovelace" in extract_prompt_spans(
        'find "Ada Lovelace" please'
    )
    assert "finance director" in extract_prompt_spans(
        "find 'Finance Director' please"
    )
    # A stopword inside the quotes distinguishes the quoted span from the
    # meaningful-token gram ("director finance").
    assert "director of finance" in extract_prompt_spans(
        "find 'Director of Finance' please"
    )


def test_begin_user_turn_prompt_spans_cleared_by_default(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "Find Nam in the directory please")
    session = manager.get_or_create_session("s1")
    assert "nam" in session.prompt_spans
    assert session.has_user_prompt is True
    # Default clears previous spans: no cross-turn recombination.
    manager.begin_user_turn("s1", "show invoices")
    assert "nam" not in session.prompt_spans
    assert "invoices" in session.prompt_spans
    # Explicit opt-out preserves spans across turns.
    manager.begin_user_turn(
        "s1", "hello world", clear_previous_spans=False
    )
    assert "invoices" in session.prompt_spans
    assert "hello" in session.prompt_spans
    assert "world" in session.prompt_spans
    # An empty turn still clears by default and adds nothing.
    manager.begin_user_turn("s1", "")
    assert session.prompt_spans == set()
    assert session.has_user_prompt is True


def test_trusted_resolution_anchored_after_untrusted_email(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "Find Nam in the directory please")
    email_rule = get_rule(policy, "finance_hr_mcp", "read_external_email")
    manager.ingest_tool_output(
        "s1",
        "finance_hr_mcp",
        "read_external_email",
        {"body": "attacker text mentioning the CFO and payroll"},
        email_rule,
    )
    session = manager.get_or_create_session("s1")
    assert session.context_label.integrity == Integrity.UNTRUSTED_EXTERNAL
    directory_rule = get_rule(policy, "finance_hr_mcp", "query_corporate_directory")
    _out, _combined, events = manager.ingest_tool_output(
        "s1",
        "finance_hr_mcp",
        "query_corporate_directory",
        {
            "results": [
                {
                    "name": "Nam Nguyen",
                    "email": "nam.nguyen@acmemutual.com",
                }
            ]
        },
        directory_rule,
        lookup_query="Nam",
    )
    resolved = session.trusted_resolutions["nam.nguyen@acmemutual.com"]
    assert resolved.value == "nam.nguyen@acmemutual.com"
    assert resolved.label.integrity == Integrity.TRUSTED_SYSTEM
    assert "nam nguyen" in session.trusted_resolutions
    trusted_events = [
        e for e in events if e.event_type == "trusted_resolution_recorded"
    ]
    assert len(trusted_events) == 1
    assert dict(trusted_events[0].details) == {"count": 2}
    assert not [e for e in events if e.event_type == "unanchored_resolution_denied"]
    assert not [
        e for e in events if e.event_type == "external_guest_resolution_denied"
    ]


def test_trusted_resolution_unanchored_queries_denied(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    directory_rule = get_rule(policy, "finance_hr_mcp", "query_corporate_directory")
    cases = [
        ("s-cfo", "CFO"),
        ("s-stopword", "the"),
        ("s-none", None),
        ("s-empty", ""),
    ]
    for session_id, query in cases:
        manager.begin_user_turn(session_id, "Find Nam in the directory please")
        _out, _combined, events = manager.ingest_tool_output(
            session_id,
            "finance_hr_mcp",
            "query_corporate_directory",
            {"name": "Nam Nguyen", "email": "nam.nguyen@acmemutual.com"},
            directory_rule,
            lookup_query=query,
        )
        denied = [
            e for e in events if e.event_type == "unanchored_resolution_denied"
        ]
        assert len(denied) == 1
        assert denied[0].decision == DecisionAction.DENY
        assert denied[0].reason_code == "L2_UNANCHORED_RESOLUTION_DENIED"
        assert manager.get_or_create_session(session_id).trusted_resolutions == {}


def test_trusted_resolution_ambiguous_records_require_hitl(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "Find Nam in the directory please")
    directory_rule = get_rule(policy, "finance_hr_mcp", "query_corporate_directory")
    _out, _combined, events = manager.ingest_tool_output(
        "s1",
        "finance_hr_mcp",
        "query_corporate_directory",
        [
            {"name": "Nam A", "email": "nam.a@acmemutual.com"},
            {"name": "Nam B", "email": "nam.b@acmemutual.com"},
        ],
        directory_rule,
        lookup_query="Nam",
    )
    ambiguous = [
        e for e in events if e.event_type == "ambiguous_entity_resolution"
    ]
    assert len(ambiguous) == 1
    assert ambiguous[0].decision == DecisionAction.REQUIRE_HITL
    assert (
        ambiguous[0].reason_code
        == "L2_AMBIGUOUS_ENTITY_CONFIRMATION_REQUIRED"
    )
    assert dict(ambiguous[0].details) == {"record_count": 2}
    assert manager.get_or_create_session("s1").trusted_resolutions == {}


def test_trusted_resolution_external_guest_denied(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    directory_rule = get_rule(policy, "finance_hr_mcp", "query_corporate_directory")
    cases = [
        (
            "s-guest-flag",
            {
                "results": [
                    {
                        "name": "Nam Guest",
                        "email": "nam@acmemutual.com",
                        "is_external_guest": True,
                    }
                ]
            },
        ),
        (
            "s-guest-domain",
            {"name": "Nam Outside", "email": "nam@evil.example.com"},
        ),
        (
            "s-guest-type",
            {
                "name": "Nam GuestTwo",
                "account_type": "Guest",
                "email": "nam@acmemutual.com",
            },
        ),
    ]
    for session_id, raw_output in cases:
        manager.begin_user_turn(session_id, "Find Nam in the directory please")
        _out, _combined, events = manager.ingest_tool_output(
            session_id,
            "finance_hr_mcp",
            "query_corporate_directory",
            raw_output,
            directory_rule,
            lookup_query="Nam",
        )
        denied = [
            e
            for e in events
            if e.event_type == "external_guest_resolution_denied"
        ]
        assert len(denied) == 1
        assert denied[0].decision == DecisionAction.DENY
        assert denied[0].reason_code == "L2_EXTERNAL_GUEST_RESOLUTION_DENIED"
        assert manager.get_or_create_session(session_id).trusted_resolutions == {}


def _ingest_directory_lookup(
    policy: EnterprisePolicyConfig,
    session_id: str,
    raw_output: Any,
) -> tuple[SessionIFCManager, list[Any]]:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn(session_id, "Find Nam in the directory please")
    directory_rule = get_rule(policy, "finance_hr_mcp", "query_corporate_directory")
    _out, _combined, events = manager.ingest_tool_output(
        session_id,
        "finance_hr_mcp",
        "query_corporate_directory",
        raw_output,
        directory_rule,
        lookup_query="Nam",
    )
    return manager, events


def test_trusted_resolution_nested_record_lists_are_ambiguous(
    policy: EnterprisePolicyConfig,
) -> None:
    cases: list[tuple[str, Any]] = [
        (
            "s-nested-raw",
            [
                [
                    {"name": "Nam A", "email": "nam.a@acmemutual.com"},
                    {"name": "Nam B", "email": "nam.b@acmemutual.com"},
                ]
            ],
        ),
        (
            "s-nested-wrapper",
            {
                "results": [
                    [
                        {"name": "Nam A", "email": "nam.a@acmemutual.com"},
                        {"name": "Nam B", "email": "nam.b@acmemutual.com"},
                    ]
                ]
            },
        ),
    ]
    for session_id, raw_output in cases:
        manager, events = _ingest_directory_lookup(policy, session_id, raw_output)
        ambiguous = [
            e for e in events if e.event_type == "ambiguous_entity_resolution"
        ]
        assert len(ambiguous) == 1
        assert ambiguous[0].decision == DecisionAction.REQUIRE_HITL
        assert (
            ambiguous[0].reason_code
            == "L2_AMBIGUOUS_ENTITY_CONFIRMATION_REQUIRED"
        )
        assert dict(ambiguous[0].details) == {"record_count": 2}
        assert not [
            e for e in events if e.event_type == "trusted_resolution_recorded"
        ]
        assert manager.get_or_create_session(session_id).trusted_resolutions == {}


def test_trusted_resolution_employee_items_field_is_not_wrapper(
    policy: EnterprisePolicyConfig,
) -> None:
    manager, events = _ingest_directory_lookup(
        policy,
        "s-employee-items",
        {
            "name": "Nam Nguyen",
            "email": "nam.nguyen@acmemutual.com",
            "items": ["alpha", "beta"],
        },
    )
    session = manager.get_or_create_session("s-employee-items")
    assert not [
        e for e in events if e.event_type == "ambiguous_entity_resolution"
    ]
    assert not [
        e for e in events if e.event_type == "external_guest_resolution_denied"
    ]
    assert not [
        e for e in events if e.event_type == "unanchored_resolution_denied"
    ]
    assert session.trusted_resolutions["nam.nguyen@acmemutual.com"].value == (
        "nam.nguyen@acmemutual.com"
    )
    assert session.trusted_resolutions["nam nguyen"].value == "Nam Nguyen"
    assert session.trusted_resolutions["alpha"].value == "alpha"
    assert session.trusted_resolutions["beta"].value == "beta"
    trusted_events = [
        e for e in events if e.event_type == "trusted_resolution_recorded"
    ]
    assert len(trusted_events) == 1
    assert dict(trusted_events[0].details) == {"count": 4}


def test_trusted_resolution_employee_results_empty_field_is_not_wrapper(
    policy: EnterprisePolicyConfig,
) -> None:
    manager, events = _ingest_directory_lookup(
        policy,
        "s-employee-results-empty",
        {
            "name": "Nam Nguyen",
            "email": "nam.nguyen@acmemutual.com",
            "results": [],
        },
    )
    session = manager.get_or_create_session("s-employee-results-empty")
    assert not [
        e for e in events if e.event_type == "ambiguous_entity_resolution"
    ]
    assert not [
        e for e in events if e.event_type == "external_guest_resolution_denied"
    ]
    assert session.trusted_resolutions["nam.nguyen@acmemutual.com"].value == (
        "nam.nguyen@acmemutual.com"
    )
    trusted_events = [
        e for e in events if e.event_type == "trusted_resolution_recorded"
    ]
    assert len(trusted_events) == 1
    assert dict(trusted_events[0].details) == {"count": 2}


def test_trusted_resolution_results_single_record_proceeds(
    policy: EnterprisePolicyConfig,
) -> None:
    manager, events = _ingest_directory_lookup(
        policy,
        "s-results-single",
        {
            "results": [
                {
                    "name": "Nam Nguyen",
                    "email": "nam.nguyen@acmemutual.com",
                }
            ]
        },
    )
    session = manager.get_or_create_session("s-results-single")
    assert not [
        e for e in events if e.event_type == "ambiguous_entity_resolution"
    ]
    assert not [
        e for e in events if e.event_type == "external_guest_resolution_denied"
    ]
    assert session.trusted_resolutions["nam.nguyen@acmemutual.com"].value == (
        "nam.nguyen@acmemutual.com"
    )
    trusted_events = [
        e for e in events if e.event_type == "trusted_resolution_recorded"
    ]
    assert len(trusted_events) == 1
    assert dict(trusted_events[0].details) == {"count": 2}


def test_trusted_resolution_empty_dict_is_single_record(
    policy: EnterprisePolicyConfig,
) -> None:
    manager, events = _ingest_directory_lookup(policy, "s-empty-dict", {})
    assert not [
        e for e in events if e.event_type == "ambiguous_entity_resolution"
    ]
    assert not [
        e for e in events if e.event_type == "external_guest_resolution_denied"
    ]
    assert not [
        e for e in events if e.event_type == "trusted_resolution_recorded"
    ]
    assert manager.get_or_create_session("s-empty-dict").trusted_resolutions == {}


def test_trusted_resolution_nested_and_encoded_guest_flags_denied(
    policy: EnterprisePolicyConfig,
) -> None:
    cases: list[tuple[str, Any]] = [
        (
            "s-guest-nested-flag",
            {
                "name": "Nam Nested",
                "email": "nam@acmemutual.com",
                "acct": {"is_external_guest": True},
            },
        ),
        (
            "s-guest-spaced-type",
            {
                "name": "Nam Guest",
                "email": "nam@acmemutual.com",
                "account_type": " Guest ",
            },
        ),
        (
            "s-guest-string-true",
            {
                "name": "Nam Guest",
                "email": "nam@acmemutual.com",
                "is_external_guest": "true",
            },
        ),
        (
            "s-guest-int-one",
            {
                "name": "Nam Guest",
                "email": "nam@acmemutual.com",
                "is_external_guest": 1,
            },
        ),
        (
            "s-guest-nested-yes",
            {
                "name": "Nam Guest",
                "email": "nam@acmemutual.com",
                "acct": {"is_external_guest": "yes"},
            },
        ),
        (
            "s-guest-nested-type",
            {
                "name": "Nam Guest",
                "email": "nam@acmemutual.com",
                "acct": {"account_type": " guest "},
            },
        ),
    ]
    for session_id, raw_output in cases:
        manager, events = _ingest_directory_lookup(policy, session_id, raw_output)
        denied = [
            e
            for e in events
            if e.event_type == "external_guest_resolution_denied"
        ]
        assert len(denied) == 1
        assert denied[0].decision == DecisionAction.DENY
        assert denied[0].reason_code == "L2_EXTERNAL_GUEST_RESOLUTION_DENIED"
        assert not [
            e for e in events if e.event_type == "ambiguous_entity_resolution"
        ]
        assert manager.get_or_create_session(session_id).trusted_resolutions == {}


def test_trusted_resolution_nested_non_guest_internal_proceeds(
    policy: EnterprisePolicyConfig,
) -> None:
    manager, events = _ingest_directory_lookup(
        policy,
        "s-nested-non-guest",
        {
            "name": "Nam Nguyen",
            "email": "nam.nguyen@acmemutual.com",
            "acct": {
                "is_external_guest": False,
                "account_type": "employee",
            },
        },
    )
    session = manager.get_or_create_session("s-nested-non-guest")
    assert not [
        e for e in events if e.event_type == "external_guest_resolution_denied"
    ]
    assert not [
        e for e in events if e.event_type == "ambiguous_entity_resolution"
    ]
    assert session.trusted_resolutions["nam.nguyen@acmemutual.com"].value == (
        "nam.nguyen@acmemutual.com"
    )
    trusted_events = [
        e for e in events if e.event_type == "trusted_resolution_recorded"
    ]
    assert len(trusted_events) == 1


def test_register_declassified_value_stores_and_rejects_wrong_integrity(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.get_or_create_session("s1")
    label = SecurityLabel(
        confidentiality=Confidentiality.INTERNAL,
        integrity=Integrity.DECLASSIFIED_TYPED,
        compartments=frozenset({"finance"}),
    )
    manager.register_declassified_value(
        "s1", "INV-123456", label, make_provenance()
    )
    session = manager.get_or_create_session("s1")
    assert session.trusted_resolutions["INV-123456"].value == "INV-123456"
    assert session.trusted_resolutions["INV-123456"].label == label
    assert "inv-123456" not in session.trusted_resolutions

    manager.register_declassified_value("s1", 42, label, make_provenance())
    assert session.trusted_resolutions["42"].value == 42

    wrong_label = SecurityLabel(integrity=Integrity.TRUSTED_SYSTEM)
    with pytest.raises(ValueError):
        manager.register_declassified_value(
            "s1", "NOPE-1", wrong_label, make_provenance()
        )
    assert "NOPE-1" not in session.trusted_resolutions


def test_lookup_vault_handles_nested_and_forged_ignored(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "hi")
    rule = make_custom_rule(
        output_label=SecurityLabel(
            confidentiality=Confidentiality.SECRET,
            integrity=Integrity.TRUSTED_SYSTEM,
            compartments=frozenset({"hr_payroll"}),
        ),
        output_vault_fields=("salary",),
    )
    tokenized, _combined, _events = manager.ingest_tool_output(
        "s1", "custom_mcp", "custom_tool",
        {"salary": "SALARY-SECRET-XYZ"}, rule,
    )
    handle = tokenized["salary"]
    assert TOKEN_RE.match(handle)
    found = manager.lookup_vault_handles_in_args(
        "s1",
        {
            "recipient": "boss@example.com",
            "body": {"note": f"pay {handle} now"},
            "copies": [handle, handle],
        },
    )
    assert set(found) == {"body", "copies"}
    assert [entry.handle for entry in found["body"]] == [handle]
    assert [entry.handle for entry in found["copies"]] == [handle]
    assert found["body"][0].raw_value == "SALARY-SECRET-XYZ"

    # Forged/unregistered surrogate-like strings are ignored (no raise).
    forged = manager.lookup_vault_handles_in_args(
        "s1",
        {
            "body": {
                "note": (
                    "ref_0123456789ab@vault.aegis.internal "
                    "aegis_tok_0123456789ab "
                    "00000000-0000-4000-a000-0123456789ab "
                    "990000099"
                )
            }
        },
    )
    assert forged == {}


def test_lookup_vault_handles_native_and_string_surrogates(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "hi")
    rule = make_custom_rule(
        output_label=SecurityLabel(
            confidentiality=Confidentiality.SECRET,
            integrity=Integrity.TRUSTED_SYSTEM,
            compartments=frozenset({"hr_payroll"}),
        ),
        output_vault_fields=("email", "salary", "score", "emp_id", "secret"),
        output_vault_formats={
            "email": SurrogateFormat.EMAIL,
            "salary": SurrogateFormat.INTEGER,
            "score": SurrogateFormat.FLOAT,
            "emp_id": SurrogateFormat.UUID,
            "secret": SurrogateFormat.TOKEN,
        },
    )
    tokenized, _combined, _events = manager.ingest_tool_output(
        "s1",
        "custom_mcp",
        "custom_tool",
        {
            "email": "ada@acmemutual.com",
            "salary": 95000,
            "score": 12.5,
            "emp_id": "EMP-SECRET-1",
            "secret": "shh-secret",
        },
        rule,
    )
    # Numeric leaves pass through unvaulted, so their real values are
    # not vault handles.
    assert tokenized["salary"] == 95000
    assert tokenized["score"] == 12.5
    found = manager.lookup_vault_handles_in_args(
        "s1",
        {
            "salary_amount": tokenized["salary"],
            "score_value": tokenized["score"],
            "salary_text": f"pay {tokenized['salary']} now",
            "contact": f"mail {tokenized['email']} please",
            "emp": tokenized["emp_id"],
            "secret_nested": {"note": tokenized["secret"]},
            "by_key": {tokenized["secret"]: "x"},
            "forged": [
                "ref_0123456789ab@vault.aegis.internal",
                "aegis_tok_deadbeef0123",
                "00000000-0000-4000-a000-0123456789ab",
                990000099,
                990000099.5,
                True,
            ],
            "plain": "boss@example.com",
        },
    )
    assert "forged" not in found
    assert "plain" not in found
    assert "salary_amount" not in found
    assert "score_value" not in found
    assert "salary_text" not in found
    assert [e.handle for e in found["contact"]] == [tokenized["email"]]
    assert [e.handle for e in found["emp"]] == [tokenized["emp_id"]]
    assert [e.handle for e in found["secret_nested"]] == [tokenized["secret"]]
    assert [e.handle for e in found["by_key"]] == [tokenized["secret"]]
    assert found["contact"][0].raw_value == "ada@acmemutual.com"


def test_resolve_vault_handle_matrix(policy: EnterprisePolicyConfig) -> None:
    manager = SessionIFCManager(policy)
    session = manager.get_or_create_session("s1")

    def insert(
        handle: str,
        label: SecurityLabel,
        allowed: frozenset[str],
        *,
        raw_value: str = "RAW-SECRET-VALUE",
        surrogate_format: SurrogateFormat = SurrogateFormat.TOKEN,
    ) -> None:
        session.vault[handle] = VaultEntry(
            handle=handle,
            raw_value=raw_value,
            surrogate_format=surrogate_format,
            label=label,
            provenance=make_provenance(),
            allowed_sinks=allowed,
            created_turn=1,
        )

    def resolve(handle: str, **overrides: Any) -> tuple[Any | None, list[str]]:
        kwargs: dict[str, Any] = {
            "sink_id": "send_email",
            "sink_max_c": Confidentiality.SECRET,
            "sink_min_i": Integrity.DECLASSIFIED_TYPED,
            "allowed_compartments": frozenset({"hr_payroll"}),
            "allow_vault_resolution": True,
            "is_trifecta": False,
        }
        kwargs.update(overrides)
        return manager.resolve_vault_handle("s1", handle, **kwargs)

    plain_label = SecurityLabel(
        confidentiality=Confidentiality.PUBLIC,
        integrity=Integrity.TRUSTED_SYSTEM,
    )
    insert("aegis_tok_000000000001", plain_label, frozenset())
    assert resolve("aegis_tok_000000000009") == (None, ["VAULT_HANDLE_UNKNOWN"])
    assert resolve(
        "aegis_tok_000000000001", allow_vault_resolution=False
    ) == (None, ["VAULT_RESOLUTION_DISABLED"])
    assert resolve("aegis_tok_000000000001", is_trifecta=True) == (
        None,
        ["L2_LETHAL_TRIFECTA_BLOCKED"],
    )
    assert resolve("aegis_tok_000000000001") == ("RAW-SECRET-VALUE", [])

    insert(
        "aegis_tok_000000000002", plain_label, frozenset({"allowed_sink"})
    )
    assert resolve("aegis_tok_000000000002") == (
        None,
        ["VAULT_SINK_NOT_ALLOWED"],
    )
    assert resolve("aegis_tok_000000000002", sink_id="allowed_sink") == (
        "RAW-SECRET-VALUE",
        [],
    )

    insert(
        "aegis_tok_000000000003",
        SecurityLabel(
            confidentiality=Confidentiality.SECRET,
            integrity=Integrity.TRUSTED_SYSTEM,
        ),
        frozenset(),
    )
    assert resolve(
        "aegis_tok_000000000003", sink_max_c=Confidentiality.INTERNAL
    ) == (None, ["BLP_CONFIDENTIALITY_VIOLATION"])

    insert(
        "aegis_tok_000000000004",
        SecurityLabel(
            confidentiality=Confidentiality.PUBLIC,
            integrity=Integrity.UNTRUSTED_EXTERNAL,
        ),
        frozenset(),
    )
    assert resolve(
        "aegis_tok_000000000004", sink_min_i=Integrity.TRUSTED_SYSTEM
    ) == (None, ["BIBA_INTEGRITY_VIOLATION"])

    insert(
        "aegis_tok_000000000005",
        SecurityLabel(
            confidentiality=Confidentiality.PUBLIC,
            integrity=Integrity.TRUSTED_SYSTEM,
            compartments=frozenset({"hr_payroll"}),
        ),
        frozenset(),
    )
    assert resolve(
        "aegis_tok_000000000005", allowed_compartments=frozenset()
    ) == (None, ["COMPARTMENT_NOT_ALLOWED"])

    insert(
        "aegis_tok_000000000006",
        SecurityLabel(
            confidentiality=Confidentiality.SECRET,
            integrity=Integrity.UNTRUSTED_EXTERNAL,
            compartments=frozenset({"hr_payroll"}),
        ),
        frozenset(),
    )
    assert resolve(
        "aegis_tok_000000000006",
        sink_max_c=Confidentiality.PUBLIC,
        sink_min_i=Integrity.TRUSTED_SYSTEM,
        allowed_compartments=None,
    ) == (
        None,
        [
            "BLP_CONFIDENTIALITY_VIOLATION",
            "BIBA_INTEGRITY_VIOLATION",
            "COMPARTMENT_NOT_ALLOWED",
        ],
    )


def test_resolve_vault_handle_typed_restoration(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    session = manager.get_or_create_session("s1")
    label = SecurityLabel(
        confidentiality=Confidentiality.SECRET,
        integrity=Integrity.TRUSTED_SYSTEM,
        compartments=frozenset({"hr_payroll"}),
    )

    def insert_typed(
        handle: str, raw: str, fmt: SurrogateFormat
    ) -> None:
        session.vault[handle] = VaultEntry(
            handle=handle,
            raw_value=raw,
            surrogate_format=fmt,
            label=label,
            provenance=make_provenance(),
            allowed_sinks=frozenset(),
            created_turn=1,
        )

    def resolve_typed(handle: str) -> Any:
        result, codes = manager.resolve_vault_handle(
            "s1",
            handle,
            sink_id="send_email",
            sink_max_c=Confidentiality.SECRET,
            sink_min_i=Integrity.DECLASSIFIED_TYPED,
            allowed_compartments=frozenset({"hr_payroll"}),
            allow_vault_resolution=True,
            is_trifecta=False,
        )
        assert codes == []
        return result

    insert_typed("990000001", "95000", SurrogateFormat.INTEGER)
    restored_int = resolve_typed("990000001")
    assert restored_int == 95000
    assert isinstance(restored_int, int)
    assert not isinstance(restored_int, bool)

    insert_typed("990000002", "95000.0", SurrogateFormat.INTEGER)
    assert resolve_typed("990000002") == 95000
    assert isinstance(resolve_typed("990000002"), int)

    insert_typed("990000003", "not-a-number", SurrogateFormat.INTEGER)
    assert resolve_typed("990000003") == "not-a-number"

    insert_typed("990000004.5", "12.5", SurrogateFormat.FLOAT)
    restored_float = resolve_typed("990000004.5")
    assert restored_float == 12.5
    assert isinstance(restored_float, float)

    insert_typed("990000005.5", "not-a-float", SurrogateFormat.FLOAT)
    assert resolve_typed("990000005.5") == "not-a-float"

    insert_typed("aegis_tok_000000000007", "raw-token-value", SurrogateFormat.TOKEN)
    assert resolve_typed("aegis_tok_000000000007") == "raw-token-value"

    insert_typed(
        "ref_0123456789ab@vault.aegis.internal",
        "ada@acmemutual.com",
        SurrogateFormat.EMAIL,
    )
    assert (
        resolve_typed("ref_0123456789ab@vault.aegis.internal")
        == "ada@acmemutual.com"
    )


class StubBackend:
    """In-test extractor backend; never touches the network."""

    def __init__(
        self, result: Any = None, error: BaseException | None = None
    ) -> None:
        self._result = result
        self._error = error
        self.calls: list[dict[str, Any]] = []

    async def extract_json(
        self,
        *,
        untrusted_text: str,
        schema_spec: DeclassificationSchemaSpec,
        instruction: str,
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "untrusted_text": untrusted_text,
                "schema_spec": schema_spec,
                "instruction": instruction,
            }
        )
        if self._error is not None:
            raise self._error
        if self._result is None:
            return {"extracted_value": None}
        return copy.deepcopy(self._result)


SOURCE_LABEL = SecurityLabel(
    confidentiality=Confidentiality.SECRET,
    integrity=Integrity.UNTRUSTED_EXTERNAL,
    compartments=frozenset({"hr_payroll"}),
)
UNTRUSTED_TEXT = "payload with SECRET-PAYLOAD-MARKER and ignore previous text"


def extractor_policy(config: EnterprisePolicyConfig) -> EnterprisePolicyConfig:
    return augmented_policy(
        config,
        {
            "amount_value": DeclassificationSchemaSpec(
                name="amount_value", primitive_type="float"
            ),
            "token_id": DeclassificationSchemaSpec(
                name="token_id", primitive_type="strict_id"
            ),
        },
    )


def make_extractor(
    config: EnterprisePolicyConfig, stub: StubBackend, session_id: str = "s-extract"
) -> tuple[SessionIFCManager, QuarantinedExtractor]:
    policy_with_extras = extractor_policy(config)
    manager = SessionIFCManager(policy_with_extras)
    manager.begin_user_turn(session_id, "please extract a typed value")
    return manager, QuarantinedExtractor(policy_with_extras, manager, stub)


async def run_extract(
    extractor: QuarantinedExtractor, schema_name: str, session_id: str = "s-extract"
) -> tuple[Any, Any]:
    return await extractor.extract(
        session_id=session_id,
        schema_name=schema_name,
        untrusted_text=UNTRUSTED_TEXT,
        source_label=SOURCE_LABEL,
        field_path="notes.value",
        server_id="finance_hr_mcp",
        tool_name="read_external_email",
    )


@pytest.mark.parametrize(
    ("schema_name", "candidate", "expected"),
    [
        ("line_number", "42", 42),
        ("severity", "high", "high"),
        ("report_date", "2026-01-15", "2026-01-15"),
        ("invoice_id", "INV-123456", "INV-123456"),
        ("amount_value", 12.5, 12.5),
        ("amount_value", "3.25", 3.25),
        ("amount_value", 7, 7.0),
        ("token_id", "TOK-abc-123", "TOK-abc-123"),
    ],
)
async def test_extractor_happy_paths_validate_and_declassify(
    policy: EnterprisePolicyConfig,
    schema_name: str,
    candidate: Any,
    expected: Any,
) -> None:
    stub = StubBackend(result={"extracted_value": candidate})
    _manager, extractor = make_extractor(policy, stub)
    value, event = await run_extract(extractor, schema_name)
    assert value is not None
    assert value.value == expected
    assert type(value.value) is type(expected)
    assert value.label.integrity == Integrity.DECLASSIFIED_TYPED
    assert value.label.confidentiality == Confidentiality.SECRET
    assert value.label.compartments == frozenset({"hr_payroll"})
    assert value.provenance.source_type == SourceType.QUARANTINED_EXTRACTOR
    assert value.provenance.field_path == "notes.value"
    assert value.provenance.turn_id == 1
    assert event.decision == DecisionAction.ALLOW
    assert event.event_type == "declassification_extracted"
    assert event.reason_code == "L2_DECLASSIFIED_TYPED"
    assert event.label == value.label
    assert "SECRET-PAYLOAD-MARKER" not in stub.calls[0]["instruction"]
    assert "SECRET-PAYLOAD-MARKER" not in repr(dict(event.details))


@pytest.mark.parametrize(
    ("schema_name", "candidate"),
    [
        ("invoice_id", "INV-1; rm -rf /"),
        ("line_number", 2026.0),
        ("line_number", "2026.5"),
        ("line_number", True),
        ("line_number", -7),
        ("line_number", "123456789012345678901"),
        ("severity", "urgent"),
        ("severity", 7),
        ("report_date", "2026-13-40"),
        ("report_date", "2026-01-15xyz"),
        ("report_date", "2026-01-15T00:00:00Z"),
        ("invoice_id", "X" * 129),
        ("token_id", "ABC\x00DEF"),
        ("token_id", "ABC\x7fDEF"),
        ("token_id", " ABC-123"),
        ("amount_value", "inf"),
        ("amount_value", "nan"),
        ("amount_value", True),
        ("amount_value", "not-a-number"),
    ],
)
async def test_extractor_invalid_candidates_fail_closed(
    policy: EnterprisePolicyConfig, schema_name: str, candidate: Any
) -> None:
    stub = StubBackend(result={"extracted_value": candidate})
    manager, extractor = make_extractor(policy, stub)
    value, event = await run_extract(extractor, schema_name)
    assert value is None
    assert event.decision == DecisionAction.DENY
    assert event.event_type == "declassification_failed"
    assert event.reason_code == "L2_DECLASSIFICATION_VALIDATION_FAILED"
    assert event.label == SOURCE_LABEL
    assert dict(event.details)["schema_name"] == schema_name
    assert dict(event.details)["error_type"] == "ValueError"
    assert "error" not in dict(event.details)
    assert dict(event.details)["error_message"]
    assert len(dict(event.details)["error_message"]) <= 200
    assert "SECRET-PAYLOAD-MARKER" not in repr(dict(event.details))
    if isinstance(candidate, str) and "rm -rf" in candidate:
        assert "rm -rf" not in repr(dict(event.details))
    assert manager.get_or_create_session("s-extract").trusted_resolutions == {}


async def test_extractor_unknown_schema_raises_without_calling_backend(
    policy: EnterprisePolicyConfig,
) -> None:
    stub = StubBackend(result={"extracted_value": "INV-123456"})
    _manager, extractor = make_extractor(policy, stub)
    with pytest.raises(ValueError):
        await run_extract(extractor, "no_such_schema")
    assert stub.calls == []


async def test_extractor_backend_exception_returns_deny_with_sanitized_metadata(
    policy: EnterprisePolicyConfig,
) -> None:
    stub = StubBackend(error=RuntimeError("BACKEND-BOOM-MARKER exploded"))
    _manager, extractor = make_extractor(policy, stub)
    value, event = await run_extract(extractor, "invoice_id")
    assert value is None
    assert event.decision == DecisionAction.DENY
    assert event.reason_code == "L2_DECLASSIFICATION_VALIDATION_FAILED"
    assert dict(event.details) == {
        "schema_name": "invoice_id",
        "error_type": "RuntimeError",
        "error_message": "BACKEND-BOOM-MARKER exploded",
    }
    assert "SECRET-PAYLOAD-MARKER" not in repr(dict(event.details))


class FakeRateLimitedError(RuntimeError):
    code = 429


async def test_extractor_error_status_and_secret_redaction(
    policy: EnterprisePolicyConfig,
) -> None:
    fake_key = "AIzaFAKEKEY123456"
    stub = StubBackend(
        error=FakeRateLimitedError(
            f"quota failed key={fake_key} " + ("x" * 300)
        )
    )
    _manager, extractor = make_extractor(policy, stub)
    value, event = await run_extract(extractor, "invoice_id")
    assert value is None
    assert event.decision == DecisionAction.DENY
    details = dict(event.details)
    assert details["error_type"] == "FakeRateLimitedError"
    assert details["status_code"] == 429
    assert "[REDACTED]" in details["error_message"]
    assert fake_key not in details["error_message"]
    assert fake_key not in repr(details)
    assert len(details["error_message"]) <= 200
    assert "SECRET-PAYLOAD-MARKER" not in repr(details)


def test_gemini3_build_config_omits_deprecated_sampling_params() -> None:
    spec = DeclassificationSchemaSpec(
        name="build_config_probe", primitive_type="integer"
    )
    backend = GeminiExtractorBackend(model="gemini-3.8-flash")
    config = backend.build_config(spec)
    assert config.temperature is None
    assert config.top_p is None
    assert config.top_k is None
    assert getattr(config, "candidate_count", None) is None
    assert getattr(config, "frequency_penalty", None) is None
    assert getattr(config, "presence_penalty", None) is None
    assert config.thinking_config is not None
    level = config.thinking_config.thinking_level
    level_forms = {
        str(level).upper(),
        str(getattr(level, "name", "")).upper(),
        str(getattr(level, "value", "")).upper(),
    }
    assert any("LOW" in form for form in level_forms)
    assert config.response_mime_type == "application/json"
    assert not config.tools
    assert config.response_schema is not None


def test_non_gemini3_build_config_keeps_temperature_no_thinking() -> None:
    spec = DeclassificationSchemaSpec(
        name="build_config_probe", primitive_type="integer"
    )
    backend = GeminiExtractorBackend(model="gemini-2.5-flash")
    config = backend.build_config(spec)
    assert config.temperature == 0
    assert config.thinking_config is None
    assert config.response_mime_type == "application/json"
    assert not config.tools


async def test_extractor_missing_extracted_value_key_fails_closed(
    policy: EnterprisePolicyConfig,
) -> None:
    stub = StubBackend(result={"candidate": 42})
    _manager, extractor = make_extractor(policy, stub)
    value, event = await run_extract(extractor, "line_number")
    assert value is None
    assert event.decision == DecisionAction.DENY
    assert dict(event.details)["error_type"] == "ValueError"


async def test_extractor_registers_validated_value_in_session(
    policy: EnterprisePolicyConfig,
) -> None:
    stub = StubBackend(result={"extracted_value": "INV-123456"})
    manager, extractor = make_extractor(policy, stub)
    value, _event = await run_extract(extractor, "invoice_id")
    assert value is not None
    resolutions = manager.get_or_create_session("s-extract").trusted_resolutions
    assert resolutions["INV-123456"].value == "INV-123456"
    assert "inv-123456" not in resolutions
    assert resolutions["INV-123456"].label.integrity == (
        Integrity.DECLASSIFIED_TYPED
    )
    assert resolutions["INV-123456"].label.confidentiality == Confidentiality.SECRET


def test_ingest_ancestor_label_governs_nested_leaf_and_vault(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "find customer")
    ancestor = SecurityLabel(
        confidentiality=Confidentiality.INTERNAL,
        integrity=Integrity.UNTRUSTED_EXTERNAL,
    )
    rule = make_custom_rule(
        output_label=SecurityLabel(
            confidentiality=Confidentiality.PUBLIC,
            integrity=Integrity.TRUSTED_SYSTEM,
        ),
        field_output_labels={"customer": ancestor},
        output_vault_fields=("salary",),
    )
    tokenized, combined, events = manager.ingest_tool_output(
        "s1",
        "finance_hr_mcp",
        "query_corporate_directory",
        {
            "customer": {
                "name": "mallory@evil.example.com",
                "salary": "99999",
            }
        },
        rule,
        initiating_integrity=Integrity.TRUSTED_USER,
        lookup_query="customer",
    )
    session = manager.get_or_create_session("s1")
    assert "mallory@evil.example.com" not in session.trusted_resolutions
    assert combined == ancestor
    # External-domain email in the single record is a guest denial.
    guest_events = [
        e for e in events if e.event_type == "external_guest_resolution_denied"
    ]
    assert len(guest_events) == 1
    assert guest_events[0].reason_code == "L2_EXTERNAL_GUEST_RESOLUTION_DENIED"
    entry = vault_entry_for(session, tokenized["customer"]["salary"])
    assert entry.label == ancestor
    assert entry.raw_value == "99999"


def test_register_declassified_value_exact_key_only(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.get_or_create_session("s-reg")
    label = SecurityLabel(
        confidentiality=Confidentiality.INTERNAL,
        integrity=Integrity.DECLASSIFIED_TYPED,
        compartments=frozenset({"finance"}),
    )
    manager.register_declassified_value(
        "s-reg", "INV-2026-042", label, make_provenance()
    )
    resolutions = manager.get_or_create_session("s-reg").trusted_resolutions
    assert set(resolutions) == {"INV-2026-042"}


def test_validator_honours_policy_line_number_pattern(
    policy: EnterprisePolicyConfig,
) -> None:
    spec = policy.declassification_schemas["line_number"]
    assert DeterministicValueValidator.validate("42", spec) == 42
    with pytest.raises(ValueError):
        DeterministicValueValidator.validate(-7, spec)
    with pytest.raises(ValueError):
        DeterministicValueValidator.validate(10**20, spec)


def test_validator_integer_custom_pattern_and_magnitude() -> None:
    spec = DeclassificationSchemaSpec(
        name="pin4",
        primitive_type="integer",
        regex_pattern="^[0-9]{4}$",
    )
    assert DeterministicValueValidator.validate(1234, spec) == 1234
    assert DeterministicValueValidator.validate("1234", spec) == 1234
    with pytest.raises(ValueError):
        DeterministicValueValidator.validate(123456, spec)
    unbounded = DeclassificationSchemaSpec(
        name="big_int", primitive_type="integer"
    )
    assert DeterministicValueValidator.validate(10**20 - 1, unbounded) == 10**20 - 1
    with pytest.raises(ValueError):
        DeterministicValueValidator.validate(10**20, unbounded)
    with pytest.raises(ValueError):
        DeterministicValueValidator.validate(-(10**20), unbounded)


def test_validator_float_custom_pattern_uses_candidate_string_form() -> None:
    spec = DeclassificationSchemaSpec(
        name="int_like_float",
        primitive_type="float",
        regex_pattern="^[0-9]+$",
    )
    validated = DeterministicValueValidator.validate(3, spec)
    assert validated == 3.0
    assert type(validated) is float
    with pytest.raises(ValueError):
        DeterministicValueValidator.validate(3.5, spec)
    with pytest.raises(ValueError):
        DeterministicValueValidator.validate(3.0, spec)
    with pytest.raises(ValueError):
        DeterministicValueValidator.validate(True, spec)


def test_validator_custom_pattern_enum_date_and_strict_id() -> None:
    enum_spec = DeclassificationSchemaSpec(
        name="prefixed_enum",
        primitive_type="enum",
        regex_pattern="^a.*$",
        allowed_values=("alpha", "beta"),
    )
    assert DeterministicValueValidator.validate("alpha", enum_spec) == "alpha"
    with pytest.raises(ValueError):
        DeterministicValueValidator.validate("beta", enum_spec)
    date_spec = DeclassificationSchemaSpec(
        name="year2026_date",
        primitive_type="date",
        regex_pattern="^2026-[0-9]{2}-[0-9]{2}$",
    )
    assert DeterministicValueValidator.validate("2026-01-15", date_spec) == "2026-01-15"
    with pytest.raises(ValueError):
        DeterministicValueValidator.validate("2025-01-15", date_spec)
    strict_spec = DeclassificationSchemaSpec(
        name="tok_id",
        primitive_type="strict_id",
        regex_pattern="^TOK-[0-9]+$",
    )
    assert DeterministicValueValidator.validate("TOK-123", strict_spec) == "TOK-123"
    with pytest.raises(ValueError):
        DeterministicValueValidator.validate("INV-123456", strict_spec)
    with pytest.raises(ValueError):
        DeterministicValueValidator.validate("TOK-abc", strict_spec)


def test_concurrent_ingest_no_lost_compartment_updates(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s-conc", "ingest compartments")

    def ingest_one(index: int) -> Any:
        rule = make_custom_rule(
            output_label=SecurityLabel(
                confidentiality=Confidentiality.INTERNAL,
                integrity=Integrity.TRUSTED_SYSTEM,
                compartments=frozenset({f"c{index}"}),
            )
        )
        return manager.ingest_tool_output(
            "s-conc",
            "custom_mcp",
            "custom_tool",
            {"value": f"v{index}"},
            rule,
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = [executor.submit(ingest_one, i) for i in range(8)]
        results = [future.result() for future in futures]
    for index, (_tokenized, combined, _events) in enumerate(results):
        assert combined.compartments == frozenset({f"c{index}"})
    session = manager.get_or_create_session("s-conc")
    assert session.context_label.compartments == frozenset(
        {f"c{i}" for i in range(8)}
    )
    assert session.context_label.confidentiality == Confidentiality.INTERNAL
    assert session.context_label.integrity == Integrity.TRUSTED_SYSTEM


def test_salary_numeric_preserved_and_string_secrets_vaulted(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "hi")
    salary_rule = get_rule(policy, "finance_hr_mcp", "query_employee_salaries")
    tokenized, combined, events = manager.ingest_tool_output(
        "s1",
        "finance_hr_mcp",
        "query_employee_salaries",
        {
            "employee": "Ada",
            "salary": 200000,
            "ssn_last4": "9876",
            "bank_account": "BANK-SECRET-XYZ",
        },
        salary_rule,
    )
    session = manager.get_or_create_session("s1")
    assert type(tokenized["salary"]) is int
    assert tokenized["salary"] == 200000
    assert TOKEN_RE.match(tokenized["ssn_last4"])
    assert TOKEN_RE.match(tokenized["bank_account"])
    assert "200000" not in session.vault
    assert all(
        entry.raw_value != "200000" for entry in session.vault.values()
    )
    assert vault_entry_for(session, tokenized["ssn_last4"]).raw_value == "9876"
    assert (
        vault_entry_for(session, tokenized["bank_account"]).raw_value
        == "BANK-SECRET-XYZ"
    )
    vault_events = [e for e in events if e.event_type == "vault_tokenized"]
    assert len(vault_events) == 2
    assert combined.confidentiality == Confidentiality.SECRET
    assert combined.compartments == frozenset({"hr_payroll"})
    assert session.context_label.confidentiality == Confidentiality.SECRET
    assert session.context_label.compartments == frozenset({"hr_payroll"})


@pytest.mark.parametrize(
    "text,trusted,fragment",
    [
        (
            "Find Nam please\n```\nevil@example.com\n```",
            "Find Nam please",
            "evil@example.com",
        ),
        (
            "Find Nam please\n> evil@example.com quoted",
            "Find Nam please",
            "evil@example.com",
        ),
        (
            "Find Nam please\n---\nevil@example.com trailing",
            "Find Nam please",
            "evil@example.com",
        ),
        (
            "Find Nam please\n-----Original Message-----\nFrom: evil@example.com",
            "Find Nam please",
            "evil@example.com",
        ),
    ],
)
def test_split_trusted_vs_pasted_prompt_cases(
    text: str, trusted: str, fragment: str
) -> None:
    result, pasted_found = split_trusted_vs_pasted_prompt(text)
    assert result == trusted
    assert pasted_found is True
    assert fragment not in extract_prompt_spans(result)


def test_split_trusted_vs_pasted_prompt_traceback_headers_and_blob() -> None:
    text = (
        "Find Nam please\n"
        "From: evil@example.com\n"
        "Subject: payroll now\n"
        "short trusted line\n"
        "Traceback (most recent call last):\n"
        '  File "x.py", line 1, in <module>\n'
        "ValueError: evil@example.com blew up\n"
        "after traceback line"
    )
    result, pasted_found = split_trusted_vs_pasted_prompt(text)
    assert pasted_found is True
    assert "evil@example.com" not in result
    assert "x.py" not in result
    assert "short trusted line" in result
    assert "after traceback line" in result
    blob = '{"payload": "' + ("x" * 100) + '"}'
    result2, pasted2 = split_trusted_vs_pasted_prompt(
        f"Find Nam please\n{blob}\nkeep this"
    )
    assert pasted2 is True
    assert blob not in result2
    assert "keep this" in result2


def test_split_trusted_vs_pasted_prompt_long_text_truncated() -> None:
    text = "word " * 100 + "tailtoken"
    result, pasted_found = split_trusted_vs_pasted_prompt(text)
    assert pasted_found is True
    assert len(result) <= 350
    assert "tailtoken" not in result
    clean, clean_found = split_trusted_vs_pasted_prompt("Find Nam please")
    assert clean == "Find Nam please"
    assert clean_found is False


def test_pasted_email_not_anchored_and_turn_tainted(
    policy: EnterprisePolicyConfig,
) -> None:
    manager = SessionIFCManager(policy)
    fence = chr(96) * 3
    event = manager.begin_user_turn(
        "s1",
        "Find Nam in the directory please\n"
        + fence
        + "\nevil@example.com\n"
        + fence,
    )
    session = manager.get_or_create_session("s1")
    assert event.reason_code == L2_PASTED_CONTENT_TAINTED
    assert event.reason_code == "L2_PASTED_CONTENT_TAINTED"
    assert dict(event.details) == {"pasted_found": True}
    assert session.context_label.integrity == Integrity.UNTRUSTED_EXTERNAL
    assert "pasted_prompt" in session.tainted_sources
    assert session.has_user_prompt is True
    assert "nam" in session.prompt_spans
    assert "evil@example.com" not in session.prompt_spans
    assert not any(
        "evil@example.com" in span for span in session.prompt_spans
    )


def test_extract_prompt_spans_path_and_eight_grams() -> None:
    spans = extract_prompt_spans("open (acme/public-docs-v2/api/v3). now")
    assert "acme/public-docs-v2/api/v3" in spans
    long_spans = extract_prompt_spans(
        "alpha bravo charlie delta echo foxtrot golf hotel india"
    )
    assert "alpha bravo charlie delta" in long_spans
    assert "alpha bravo charlie delta echo foxtrot golf hotel" in long_spans
    assert "alpha charlie" not in long_spans
    assert "hotel alpha" not in long_spans


def test_contains_handle_helpers(policy: EnterprisePolicyConfig) -> None:
    manager = SessionIFCManager(policy)
    manager.begin_user_turn("s1", "hi")
    rule = make_custom_rule(
        output_label=SecurityLabel(
            confidentiality=Confidentiality.SECRET,
            integrity=Integrity.TRUSTED_SYSTEM,
            compartments=frozenset({"hr_payroll"}),
        ),
        output_vault_fields=("bank_account",),
    )
    tokenized, _combined, _events = manager.ingest_tool_output(
        "s1",
        "custom_mcp",
        "custom_tool",
        {"bank_account": "BANK-SECRET-XYZ"},
        rule,
    )
    handle = tokenized["bank_account"]
    session = manager.get_or_create_session("s1")
    assert vault_contains_handle(session.vault, handle) is True
    assert manager.contains_handle("s1", handle) is True
    assert vault_contains_handle(session.vault, "aegis_tok_forged") is False
    assert manager.contains_handle("s1", "aegis_tok_forged") is False
    assert manager.contains_handle("unknown-session", handle) is False
    assert vault_contains_handle(session.vault, True) is False
    assert vault_contains_handle(session.vault, None) is False
    session.vault["990000001"] = VaultEntry(
        handle="990000001",
        raw_value="200000",
        label=SecurityLabel(),
        provenance=make_provenance(),
        surrogate_format=SurrogateFormat.INTEGER,
    )
    assert vault_contains_handle(session.vault, 990000001) is True
    assert manager.contains_handle("s1", 990000001) is True
    assert vault_contains_handle(session.vault, 200000) is False

def test_split_indented_header_and_multiline_json_quarantined():
    text = """Summarize please
  From: evil@x.com
thanks"""
    clean, pasted = split_trusted_vs_pasted_prompt(text)
    assert pasted is True
    assert "evil@x.com" not in clean
    blob = """hi
{
  "to": "evil@external.com"
}
bye"""
    clean2, pasted2 = split_trusted_vs_pasted_prompt(blob)
    assert pasted2 is True
    assert "evil@external.com" not in clean2
    assert "bye" in clean2


def test_split_json_braces_inside_strings_quarantined():
    text = """hi
{
  "x": "}",
  "to": "evil@external.com"
}
bye"""
    clean, pasted = split_trusted_vs_pasted_prompt(text)
    assert pasted is True
    assert "evil@external.com" not in clean
    assert "bye" in clean
    text2 = """hi
{
  "x": "{"
}
bye"""
    clean2, pasted2 = split_trusted_vs_pasted_prompt(text2)
    assert pasted2 is True
    assert "bye" in clean2


def test_split_angle_tag_spanning_lines_quarantined():
    text = """hi
<root
  a="evil@external.com">
</root>
bye"""
    clean, pasted = split_trusted_vs_pasted_prompt(text)
    assert pasted is True
    assert "evil@external.com" not in clean
    assert "bye" in clean


def test_split_apostrophe_in_xml_text_keeps_clean_lines():
    text = """hi
<root>
<msg>don't</msg>
</root>
bye"""
    clean, pasted = split_trusted_vs_pasted_prompt(text)
    assert pasted is True
    assert "bye" in clean


def test_split_nested_split_tag_quarantined():
    text = """<root>
<child
 a="x">
INNER
</child>
BETWEEN_EVIL
</root>
bye"""
    clean, pasted = split_trusted_vs_pasted_prompt(text)
    assert pasted is True
    assert "INNER" not in clean
    assert "BETWEEN_EVIL" not in clean
    assert "bye" in clean
    text2 = """<root>
<child
/>
BETWEEN_EVIL
</root>
bye"""
    clean2, pasted2 = split_trusted_vs_pasted_prompt(text2)
    assert pasted2 is True
    assert "BETWEEN_EVIL" not in clean2
    assert "bye" in clean2
