"""Offline unit tests for the IFC lattice and label name validation."""

import copy
import pickle
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from aegismcp.cli import main
from aegismcp.core.lattice import (
    apply_trusted_resolution,
    apply_typed_declassification,
    can_flow,
    compute_context_label_for_turn,
    is_lethal_trifecta,
    join_all,
    join_labels,
)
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
    SecurityLabel,
    SinkCategory,
    SourceType,
    ToolPolicyRule,
)

IDENTITY = SecurityLabel(
    confidentiality=Confidentiality.PUBLIC,
    integrity=Integrity.TRUSTED_USER,
    compartments=frozenset(),
)

SAMPLE_LABELS = [
    IDENTITY,
    SecurityLabel(
        confidentiality=Confidentiality.INTERNAL,
        integrity=Integrity.UNTRUSTED_EXTERNAL,
        compartments=frozenset({"alpha"}),
    ),
    SecurityLabel(
        confidentiality=Confidentiality.SECRET,
        integrity=Integrity.DECLASSIFIED_TYPED,
        compartments=frozenset({"beta", "gamma"}),
    ),
    SecurityLabel(
        confidentiality=Confidentiality.CONFIDENTIAL,
        integrity=Integrity.TRUSTED_SYSTEM,
        compartments=frozenset({"alpha", "beta"}),
    ),
]


def make_label(
    confidentiality: Confidentiality = Confidentiality.PUBLIC,
    integrity: Integrity = Integrity.TRUSTED_USER,
    compartments: frozenset[str] = frozenset(),
) -> SecurityLabel:
    """Build a label with the given components."""
    return SecurityLabel(
        confidentiality=confidentiality,
        integrity=integrity,
        compartments=compartments,
    )


class TestJoinLabels:
    """Lattice laws for join_labels."""

    def test_commutativity(self) -> None:
        for a in SAMPLE_LABELS:
            for b in SAMPLE_LABELS:
                assert join_labels(a, b) == join_labels(b, a)

    def test_associativity(self) -> None:
        a, b, c = SAMPLE_LABELS[1], SAMPLE_LABELS[2], SAMPLE_LABELS[3]
        assert join_labels(join_labels(a, b), c) == join_labels(
            a, join_labels(b, c)
        )

    def test_idempotency(self) -> None:
        for label in SAMPLE_LABELS:
            assert join_labels(label, label) == label

    def test_identity_bounds(self) -> None:
        for label in SAMPLE_LABELS:
            assert join_labels(label, IDENTITY) == label
            assert join_labels(IDENTITY, label) == label

    def test_join_components(self) -> None:
        a = make_label(
            Confidentiality.INTERNAL,
            Integrity.TRUSTED_SYSTEM,
            frozenset({"a"}),
        )
        b = make_label(
            Confidentiality.SECRET,
            Integrity.UNTRUSTED_EXTERNAL,
            frozenset({"b"}),
        )
        joined = join_labels(a, b)
        assert joined.confidentiality == Confidentiality.SECRET
        assert joined.integrity == Integrity.UNTRUSTED_EXTERNAL
        assert joined.compartments == frozenset({"a", "b"})


class TestJoinAll:
    """join_all folding and empty-input behaviour."""

    def test_empty_raises(self) -> None:
        with pytest.raises(ValueError):
            join_all([])

    def test_single_label(self) -> None:
        label = SAMPLE_LABELS[1]
        assert join_all([label]) == label

    def test_multiple_equals_fold(self) -> None:
        expected = join_labels(
            join_labels(SAMPLE_LABELS[1], SAMPLE_LABELS[2]), SAMPLE_LABELS[3]
        )
        assert join_all(SAMPLE_LABELS[1:]) == expected

    def test_accepts_generator(self) -> None:
        assert join_all(iter(SAMPLE_LABELS)) == join_all(SAMPLE_LABELS)


class TestCanFlow:
    """Bell-LaPadula, Biba, and compartment containment in can_flow."""

    def test_allowed_when_all_checks_pass(self) -> None:
        source = make_label(Confidentiality.INTERNAL, Integrity.TRUSTED_SYSTEM)
        allowed, violated = can_flow(
            source, Confidentiality.CONFIDENTIAL, Integrity.TRUSTED_SYSTEM
        )
        assert allowed is True
        assert violated == []

    def test_blp_violation(self) -> None:
        source = make_label(Confidentiality.SECRET, Integrity.TRUSTED_USER)
        allowed, violated = can_flow(
            source, Confidentiality.CONFIDENTIAL, Integrity.TRUSTED_USER
        )
        assert allowed is False
        assert violated == ["BLP_CONFIDENTIALITY_VIOLATION"]

    def test_biba_violation(self) -> None:
        source = make_label(
            Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL
        )
        allowed, violated = can_flow(
            source, Confidentiality.SECRET, Integrity.DECLASSIFIED_TYPED
        )
        assert allowed is False
        assert violated == ["BIBA_INTEGRITY_VIOLATION"]

    def test_boundary_values_allowed(self) -> None:
        source = make_label(Confidentiality.CONFIDENTIAL, Integrity.TRUSTED_SYSTEM)
        allowed, violated = can_flow(
            source, Confidentiality.CONFIDENTIAL, Integrity.TRUSTED_SYSTEM
        )
        assert allowed is True
        assert violated == []

    def test_multiple_violations_reported_together(self) -> None:
        source = make_label(
            Confidentiality.SECRET, Integrity.UNTRUSTED_EXTERNAL
        )
        allowed, violated = can_flow(
            source, Confidentiality.PUBLIC, Integrity.TRUSTED_USER
        )
        assert allowed is False
        assert violated == [
            "BLP_CONFIDENTIALITY_VIOLATION",
            "BIBA_INTEGRITY_VIOLATION",
        ]

    def test_compartment_fail_closed_when_allowed_is_none(self) -> None:
        source = make_label(
            Confidentiality.PUBLIC,
            Integrity.TRUSTED_USER,
            frozenset({"alpha"}),
        )
        allowed, violated = can_flow(
            source, Confidentiality.SECRET, Integrity.UNTRUSTED_EXTERNAL, None
        )
        assert allowed is False
        assert violated == ["COMPARTMENT_NOT_ALLOWED"]

    def test_compartment_subset_allowed(self) -> None:
        source = make_label(
            Confidentiality.PUBLIC,
            Integrity.TRUSTED_USER,
            frozenset({"alpha"}),
        )
        allowed, violated = can_flow(
            source,
            Confidentiality.SECRET,
            Integrity.UNTRUSTED_EXTERNAL,
            frozenset({"alpha", "beta"}),
        )
        assert allowed is True
        assert violated == []

    def test_compartment_not_subset_denied(self) -> None:
        source = make_label(
            Confidentiality.PUBLIC,
            Integrity.TRUSTED_USER,
            frozenset({"alpha", "gamma"}),
        )
        allowed, violated = can_flow(
            source,
            Confidentiality.SECRET,
            Integrity.UNTRUSTED_EXTERNAL,
            frozenset({"alpha", "beta"}),
        )
        assert allowed is False
        assert violated == ["COMPARTMENT_NOT_ALLOWED"]

    def test_empty_source_compartments_allowed_with_none(self) -> None:
        source = make_label(
            Confidentiality.PUBLIC, Integrity.TRUSTED_USER, frozenset()
        )
        allowed, violated = can_flow(
            source, Confidentiality.SECRET, Integrity.UNTRUSTED_EXTERNAL, None
        )
        assert allowed is True
        assert violated == []


class TestLethalTrifecta:
    """Lethal-trifecta matrix: positive and negative combinations."""

    @pytest.mark.parametrize(
        ("confidentiality", "sink", "expected"),
        [
            (Confidentiality.CONFIDENTIAL, SinkCategory.EXTERNAL_EGRESS, True),
            (Confidentiality.CONFIDENTIAL, SinkCategory.PRIVILEGED_EXEC, True),
            (Confidentiality.SECRET, SinkCategory.EXTERNAL_EGRESS, True),
            (Confidentiality.SECRET, SinkCategory.PRIVILEGED_EXEC, True),
            (Confidentiality.PUBLIC, SinkCategory.EXTERNAL_EGRESS, False),
            (Confidentiality.INTERNAL, SinkCategory.PRIVILEGED_EXEC, False),
            (Confidentiality.SECRET, SinkCategory.READ_ONLY, False),
            (Confidentiality.SECRET, SinkCategory.INTERNAL_WRITE, False),
            (Confidentiality.SECRET, SinkCategory.TRUSTED_DIRECTORY, False),
        ],
    )
    def test_matrix_untrusted(
        self,
        confidentiality: Confidentiality,
        sink: SinkCategory,
        expected: bool,
    ) -> None:
        label = make_label(confidentiality, Integrity.UNTRUSTED_EXTERNAL)
        assert is_lethal_trifecta(label, sink) is expected

    @pytest.mark.parametrize(
        "integrity",
        [
            Integrity.DECLASSIFIED_TYPED,
            Integrity.TRUSTED_SYSTEM,
            Integrity.TRUSTED_USER,
        ],
    )
    def test_higher_integrity_never_trifecta(self, integrity: Integrity) -> None:
        label = make_label(Confidentiality.SECRET, integrity)
        assert is_lethal_trifecta(label, SinkCategory.EXTERNAL_EGRESS) is False
        assert is_lethal_trifecta(label, SinkCategory.PRIVILEGED_EXEC) is False


class TestTypedDeclassification:
    """Typed declassification upgrades integrity only, never confidentiality."""

    @pytest.mark.parametrize(
        "schema_type", ["integer", "float", "enum", "date", "strict_id"]
    )
    def test_allowed_types_upgrade_untrusted(self, schema_type: str) -> None:
        source = make_label(
            Confidentiality.CONFIDENTIAL,
            Integrity.UNTRUSTED_EXTERNAL,
            frozenset({"alpha"}),
        )
        result = apply_typed_declassification(source, schema_type)
        assert result.integrity == Integrity.DECLASSIFIED_TYPED
        assert result.confidentiality == Confidentiality.CONFIDENTIAL
        assert result.compartments == frozenset({"alpha"})

    @pytest.mark.parametrize(
        "schema_type",
        ["string", "text", "url", "shell", "free_text", "sql", ""],
    )
    def test_free_text_types_rejected(self, schema_type: str) -> None:
        source = make_label(
            Confidentiality.INTERNAL, Integrity.UNTRUSTED_EXTERNAL
        )
        with pytest.raises(ValueError):
            apply_typed_declassification(source, schema_type)

    def test_never_lowers_confidentiality(self) -> None:
        for confidentiality in Confidentiality:
            source = make_label(confidentiality, Integrity.UNTRUSTED_EXTERNAL)
            result = apply_typed_declassification(source, "integer")
            assert result.confidentiality == confidentiality

    def test_preserves_compartments(self) -> None:
        source = make_label(
            Confidentiality.SECRET,
            Integrity.UNTRUSTED_EXTERNAL,
            frozenset({"a", "b"}),
        )
        result = apply_typed_declassification(source, "strict_id")
        assert result.compartments == frozenset({"a", "b"})

    @pytest.mark.parametrize(
        "integrity",
        [
            Integrity.DECLASSIFIED_TYPED,
            Integrity.TRUSTED_SYSTEM,
            Integrity.TRUSTED_USER,
        ],
    )
    def test_does_not_downgrade_higher_integrity(
        self, integrity: Integrity
    ) -> None:
        source = make_label(Confidentiality.SECRET, integrity)
        result = apply_typed_declassification(source, "integer")
        assert result.integrity == integrity


class TestTrustedResolution:
    """Trusted resolution requires trusted user and directory inputs."""

    def test_happy_path(self) -> None:
        user = make_label(
            Confidentiality.INTERNAL,
            Integrity.TRUSTED_USER,
            frozenset({"user"}),
        )
        directory = make_label(
            Confidentiality.CONFIDENTIAL,
            Integrity.TRUSTED_SYSTEM,
            frozenset({"directory"}),
        )
        result = apply_trusted_resolution(user, directory)
        assert result.confidentiality == Confidentiality.CONFIDENTIAL
        assert result.integrity == Integrity.TRUSTED_SYSTEM
        assert result.compartments == frozenset({"user", "directory"})

    def test_directory_trusted_user_also_accepted(self) -> None:
        user = make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_USER)
        directory = make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_USER)
        result = apply_trusted_resolution(user, directory)
        assert result.integrity == Integrity.TRUSTED_SYSTEM

    @pytest.mark.parametrize(
        "integrity",
        [
            Integrity.UNTRUSTED_EXTERNAL,
            Integrity.DECLASSIFIED_TYPED,
            Integrity.TRUSTED_SYSTEM,
        ],
    )
    def test_untrusted_user_intent_rejected(self, integrity: Integrity) -> None:
        user = make_label(Confidentiality.PUBLIC, integrity)
        directory = make_label(
            Confidentiality.PUBLIC, Integrity.TRUSTED_SYSTEM
        )
        with pytest.raises(ValueError):
            apply_trusted_resolution(user, directory)

    @pytest.mark.parametrize(
        "integrity",
        [Integrity.UNTRUSTED_EXTERNAL, Integrity.DECLASSIFIED_TYPED],
    )
    def test_untrusted_directory_entry_rejected(
        self, integrity: Integrity
    ) -> None:
        user = make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_USER)
        directory = make_label(Confidentiality.PUBLIC, integrity)
        with pytest.raises(ValueError):
            apply_trusted_resolution(user, directory)


class TestContextLabelForTurn:
    """Per-turn context is monotonic with a narrow trusted reset."""

    def test_confidentiality_never_decreases(self) -> None:
        context = make_label(Confidentiality.SECRET, Integrity.TRUSTED_USER)
        observation = make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_USER)
        result = compute_context_label_for_turn(context, observation)
        assert result.confidentiality == Confidentiality.SECRET

    def test_confidentiality_rises_to_new_maximum(self) -> None:
        context = make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_USER)
        observation = make_label(Confidentiality.INTERNAL, Integrity.TRUSTED_USER)
        result = compute_context_label_for_turn(context, observation)
        assert result.confidentiality == Confidentiality.INTERNAL

    def test_compartments_never_shrink(self) -> None:
        context = make_label(
            Confidentiality.PUBLIC,
            Integrity.TRUSTED_USER,
            frozenset({"a", "b"}),
        )
        observation = make_label(
            Confidentiality.PUBLIC,
            Integrity.TRUSTED_USER,
            frozenset({"c"}),
        )
        result = compute_context_label_for_turn(context, observation)
        assert result.compartments == frozenset({"a", "b", "c"})

    def test_integrity_is_minimum_by_default(self) -> None:
        context = make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_USER)
        observation = make_label(
            Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL
        )
        result = compute_context_label_for_turn(context, observation)
        assert result.integrity == Integrity.UNTRUSTED_EXTERNAL

    def test_trusted_reset_with_flag_and_trusted_user(self) -> None:
        context = make_label(
            Confidentiality.CONFIDENTIAL, Integrity.UNTRUSTED_EXTERNAL
        )
        observation = make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_USER)
        result = compute_context_label_for_turn(
            context, observation, reset_integrity_on_trusted_turn=True
        )
        assert result.integrity == Integrity.TRUSTED_USER
        assert result.confidentiality == Confidentiality.CONFIDENTIAL

    def test_no_reset_without_flag(self) -> None:
        context = make_label(
            Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL
        )
        observation = make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_USER)
        result = compute_context_label_for_turn(
            context, observation, reset_integrity_on_trusted_turn=False
        )
        assert result.integrity == Integrity.UNTRUSTED_EXTERNAL

    def test_no_reset_when_observation_not_trusted_user(self) -> None:
        context = make_label(
            Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL
        )
        observation = make_label(
            Confidentiality.PUBLIC, Integrity.TRUSTED_SYSTEM
        )
        result = compute_context_label_for_turn(
            context, observation, reset_integrity_on_trusted_turn=True
        )
        assert result.integrity == Integrity.UNTRUSTED_EXTERNAL

    def test_monotonic_across_turn_sequence(self) -> None:
        context = IDENTITY
        observations = [
            make_label(
                Confidentiality.INTERNAL,
                Integrity.UNTRUSTED_EXTERNAL,
                frozenset({"a"}),
            ),
            make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_USER),
            make_label(
                Confidentiality.CONFIDENTIAL,
                Integrity.TRUSTED_SYSTEM,
                frozenset({"b"}),
            ),
            make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL),
        ]
        previous_confidentiality = context.confidentiality
        previous_compartments = context.compartments
        for observation in observations:
            context = compute_context_label_for_turn(context, observation)
            assert context.confidentiality >= previous_confidentiality
            assert previous_compartments <= context.compartments
            previous_confidentiality = context.confidentiality
            previous_compartments = context.compartments
        assert context.confidentiality == Confidentiality.CONFIDENTIAL
        assert context.compartments == frozenset({"a", "b"})
        assert context.integrity == Integrity.UNTRUSTED_EXTERNAL


class TestLabelNameValidation:
    """Enum member names (case-insensitive) are accepted in labels."""

    def test_confidentiality_and_integrity_names(self) -> None:
        label = SecurityLabel(
            confidentiality="confidential",  # type: ignore[arg-type]
            integrity="untrusted_external",  # type: ignore[arg-type]
        )
        assert label.confidentiality == Confidentiality.CONFIDENTIAL
        assert label.integrity == Integrity.UNTRUSTED_EXTERNAL

    def test_uppercase_names(self) -> None:
        label = SecurityLabel(
            confidentiality="SECRET", integrity="TRUSTED_SYSTEM"  # type: ignore[arg-type]
        )
        assert label.confidentiality == Confidentiality.SECRET
        assert label.integrity == Integrity.TRUSTED_SYSTEM


def make_tool_rule(**overrides: object) -> ToolPolicyRule:
    """Build a minimal valid ToolPolicyRule, applying overrides."""
    kwargs: dict[str, object] = {
        "server_id": "srv",
        "tool_name": "tool",
        "sink_category": SinkCategory.READ_ONLY,
        "output_label": SecurityLabel(),
    }
    kwargs.update(overrides)
    return ToolPolicyRule(**kwargs)  # type: ignore[arg-type]


def valid_policy_kwargs() -> dict[str, object]:
    """Return kwargs for a minimal valid EnterprisePolicyConfig."""
    return {
        "policy_version": "1.0.0",
        "organization": "Acme",
        "internal_domains": ["example.com"],
        "egress_allowlist": ["example.org"],
        "declassification_schemas": {
            "invoice_id": {
                "name": "invoice_id",
                "primitive_type": "strict_id",
                "regex_pattern": "^INV-[0-9]{6}$",
            }
        },
        "trusted_resolution_tools": [],
        "tool_rules": [
            {
                "server_id": "srv",
                "tool_name": "tool",
                "sink_category": "read_only",
                "output_label": SecurityLabel(),
            },
            {
                "server_id": "dir_srv",
                "tool_name": "query_dir",
                "sink_category": "trusted_directory",
                "output_label": SecurityLabel(
                    confidentiality=Confidentiality.INTERNAL,
                    integrity=Integrity.TRUSTED_SYSTEM,
                ),
            },
        ],
    }


class TestStrictEnumCoercion:
    """Bool/float/numeric-string/cross-enum inputs are rejected."""

    @pytest.mark.parametrize(
        "bad_value",
        [
            True,
            False,
            2.0,
            2.5,
            "2",
            "02",
            Integrity.TRUSTED_USER,
            Integrity.TRUSTED_SYSTEM,
            Integrity.UNTRUSTED_EXTERNAL,
        ],
    )
    def test_confidentiality_rejects_bad_values(self, bad_value: object) -> None:
        with pytest.raises(ValidationError):
            SecurityLabel(
                confidentiality=bad_value,  # type: ignore[arg-type]
                integrity=Integrity.TRUSTED_USER,
            )

    @pytest.mark.parametrize(
        "bad_value",
        [
            True,
            False,
            1.0,
            2.5,
            "1",
            "01",
            Confidentiality.CONFIDENTIAL,
            Confidentiality.PUBLIC,
        ],
    )
    def test_integrity_rejects_bad_values(self, bad_value: object) -> None:
        with pytest.raises(ValidationError):
            SecurityLabel(
                confidentiality=Confidentiality.PUBLIC,
                integrity=bad_value,  # type: ignore[arg-type]
            )

    @pytest.mark.parametrize(
        "bad_value",
        [
            True,
            False,
            2,
            2.0,
            "2",
            "02",
            Integrity.TRUSTED_USER,
            Confidentiality.SECRET,
            SourceType.USER_TURN,
            DecisionAction.ALLOW,
        ],
    )
    def test_sink_category_rejects_bad_values(self, bad_value: object) -> None:
        with pytest.raises(ValidationError):
            make_tool_rule(sink_category=bad_value)

    def test_nested_parameter_contract_rejects_cross_enum(self) -> None:
        with pytest.raises(ValidationError):
            ParameterContract(
                name="p",
                min_integrity=Confidentiality.CONFIDENTIAL,  # type: ignore[arg-type]
            )
        with pytest.raises(ValidationError):
            ParameterContract(
                name="p",
                max_confidentiality=Integrity.TRUSTED_USER,  # type: ignore[arg-type]
            )

    def test_nested_parameter_contract_rejects_bool_float_numeric_str(self) -> None:
        for bad_value in (True, 2.0, "2"):
            with pytest.raises(ValidationError):
                ParameterContract(
                    name="p",
                    max_confidentiality=bad_value,  # type: ignore[arg-type]
                )

    def test_plain_int_still_accepted_for_int_enums(self) -> None:
        label = SecurityLabel(confidentiality=2, integrity=3)  # type: ignore[arg-type]
        assert label.confidentiality == Confidentiality.CONFIDENTIAL
        assert label.integrity == Integrity.TRUSTED_USER

    def test_sink_value_and_name_both_accepted(self) -> None:
        by_value = make_tool_rule(sink_category="external_egress")
        assert by_value.sink_category == SinkCategory.EXTERNAL_EGRESS
        by_name = make_tool_rule(sink_category="EXTERNAL_EGRESS")
        assert by_name.sink_category == SinkCategory.EXTERNAL_EGRESS


class TestExtraForbid:
    """Unknown fields raise ValidationError on frozen and config models."""

    def test_frozen_model_rejects_unknown_field(self) -> None:
        with pytest.raises(ValidationError):
            SecurityLabel(unknown_field="x")  # type: ignore[call-arg]

    def test_tool_rule_rejects_unknown_field(self) -> None:
        with pytest.raises(ValidationError):
            ToolPolicyRule(
                server_id="srv",
                tool_name="tool",
                sink_category=SinkCategory.READ_ONLY,
                output_label=SecurityLabel(),
                unknown_field="x",  # type: ignore[call-arg]
            )

    def test_enterprise_policy_rejects_unknown_field(self) -> None:
        kwargs = valid_policy_kwargs()
        kwargs["unknown_field"] = "x"
        with pytest.raises(ValidationError):
            EnterprisePolicyConfig(**kwargs)  # type: ignore[arg-type]


class TestCrossFieldValidation:
    """Schema-spec and enterprise-config cross-field invariants."""

    def test_invalid_regex_pattern_rejected(self) -> None:
        with pytest.raises(ValidationError):
            DeclassificationSchemaSpec(
                name="x", primitive_type="integer", regex_pattern="([invalid"
            )

    def test_enum_primitive_requires_allowed_values(self) -> None:
        with pytest.raises(ValidationError):
            DeclassificationSchemaSpec(name="sev", primitive_type="enum")
        spec = DeclassificationSchemaSpec(
            name="sev", primitive_type="enum", allowed_values=["low", "high"]
        )
        assert spec.allowed_values == ("low", "high")

    def test_schema_key_must_match_spec_name(self) -> None:
        kwargs = valid_policy_kwargs()
        kwargs["declassification_schemas"] = {
            "other": {
                "name": "invoice_id",
                "primitive_type": "strict_id",
                "regex_pattern": "^INV-[0-9]{6}$",
            }
        }
        with pytest.raises(ValidationError):
            EnterprisePolicyConfig(**kwargs)  # type: ignore[arg-type]

    def test_duplicate_tool_rules_rejected(self) -> None:
        kwargs = valid_policy_kwargs()
        rules = kwargs["tool_rules"]  # type: ignore[assignment]
        kwargs["tool_rules"] = [rules[0], rules[0]]  # type: ignore[index]
        with pytest.raises(ValidationError):
            EnterprisePolicyConfig(**kwargs)  # type: ignore[arg-type]

    def test_trusted_resolution_tools_form_and_resolution(self) -> None:
        for bad_entry in ("no-colon", "srv:missing", "srv:tool", ":tool", "srv:"):
            kwargs = valid_policy_kwargs()
            kwargs["trusted_resolution_tools"] = [bad_entry]
            with pytest.raises(ValidationError):
                EnterprisePolicyConfig(**kwargs)  # type: ignore[arg-type]

    def test_trusted_resolution_tools_valid_entry_accepted(self) -> None:
        kwargs = valid_policy_kwargs()
        kwargs["trusted_resolution_tools"] = ["dir_srv:query_dir"]
        config = EnterprisePolicyConfig(**kwargs)  # type: ignore[arg-type]
        assert config.trusted_resolution_tools == ("dir_srv:query_dir",)


class TestLatticeTypeGuards:
    """Wrong-typed lattice inputs raise TypeError, never silent False."""

    def test_can_flow_rejects_str_and_int_sink_levels(self) -> None:
        source = make_label(Confidentiality.INTERNAL, Integrity.TRUSTED_SYSTEM)
        for bad_max in (
            "CONFIDENTIAL",
            2,
            True,
            2.0,
            Integrity.TRUSTED_SYSTEM,
        ):
            with pytest.raises(TypeError):
                can_flow(
                    source,
                    bad_max,  # type: ignore[arg-type]
                    Integrity.TRUSTED_SYSTEM,
                )
        for bad_min in (
            "TRUSTED_SYSTEM",
            2,
            False,
            2.0,
            Confidentiality.CONFIDENTIAL,
        ):
            with pytest.raises(TypeError):
                can_flow(
                    source,
                    Confidentiality.SECRET,
                    bad_min,  # type: ignore[arg-type]
                )

    def test_can_flow_rejects_non_label_source(self) -> None:
        for bad_source in ("label", 123, None, True):
            with pytest.raises(TypeError):
                can_flow(
                    bad_source,  # type: ignore[arg-type]
                    Confidentiality.SECRET,
                    Integrity.TRUSTED_USER,
                )

    def test_can_flow_rejects_bare_str_allowed_compartments(self) -> None:
        source = make_label(
            Confidentiality.PUBLIC,
            Integrity.TRUSTED_USER,
            frozenset({"alpha"}),
        )
        with pytest.raises(TypeError):
            can_flow(
                source,
                Confidentiality.SECRET,
                Integrity.UNTRUSTED_EXTERNAL,
                "alpha",  # type: ignore[arg-type]
            )
        with pytest.raises(TypeError):
            can_flow(
                source,
                Confidentiality.SECRET,
                Integrity.UNTRUSTED_EXTERNAL,
                123,  # type: ignore[arg-type]
            )
        with pytest.raises(TypeError):
            can_flow(
                source,
                Confidentiality.SECRET,
                Integrity.UNTRUSTED_EXTERNAL,
                {"alpha", 1},  # type: ignore[arg-type]
            )

    def test_can_flow_accepts_list_set_tuple_compartments(self) -> None:
        source = make_label(
            Confidentiality.PUBLIC,
            Integrity.TRUSTED_USER,
            frozenset({"alpha"}),
        )
        for allowed in (
            ["alpha", "beta"],
            {"alpha"},
            ("alpha",),
            frozenset({"alpha", "beta"}),
        ):
            result, violated = can_flow(
                source,
                Confidentiality.SECRET,
                Integrity.UNTRUSTED_EXTERNAL,
                allowed,  # type: ignore[arg-type]
            )
            assert result is True
            assert violated == []

    def test_is_lethal_trifecta_rejects_str_and_int_sink(self) -> None:
        label = make_label(Confidentiality.SECRET, Integrity.UNTRUSTED_EXTERNAL)
        for bad_sink in (
            "EXTERNAL_EGRESS",
            "external_egress",
            2,
            True,
            Integrity.TRUSTED_USER,
            SourceType.USER_TURN,
        ):
            with pytest.raises(TypeError):
                is_lethal_trifecta(label, bad_sink)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            is_lethal_trifecta("label", SinkCategory.EXTERNAL_EGRESS)  # type: ignore[arg-type]

    def test_join_all_rejects_none_str_and_mixed(self) -> None:
        with pytest.raises(TypeError):
            join_all(None)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            join_all("abc")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            join_all([IDENTITY, "x"])  # type: ignore[list-item]
        with pytest.raises(TypeError):
            join_all([IDENTITY, 123])  # type: ignore[list-item]

    def test_join_labels_rejects_wrong_types(self) -> None:
        with pytest.raises(TypeError):
            join_labels(IDENTITY, "x")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            join_labels(123, IDENTITY)  # type: ignore[arg-type]

    def test_apply_typed_declassification_rejects_non_str(self) -> None:
        source = make_label(
            Confidentiality.INTERNAL, Integrity.UNTRUSTED_EXTERNAL
        )
        for bad_schema in (123, None, True, 2.0):
            with pytest.raises(TypeError):
                apply_typed_declassification(source, bad_schema)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            apply_typed_declassification("label", "integer")  # type: ignore[arg-type]

    def test_apply_trusted_resolution_rejects_wrong_types(self) -> None:
        user = make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_USER)
        directory = make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_SYSTEM)
        with pytest.raises(TypeError):
            apply_trusted_resolution("x", directory)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            apply_trusted_resolution(user, 123)  # type: ignore[arg-type]

    def test_compute_context_rejects_wrong_types(self) -> None:
        observation = make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_USER)
        with pytest.raises(TypeError):
            compute_context_label_for_turn("x", observation)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            compute_context_label_for_turn(IDENTITY, None)  # type: ignore[arg-type]


class TestCliMainReturnCodes:
    """main() returns int exit codes instead of raising SystemExit."""

    def test_no_args_returns_2(self) -> None:
        assert main([]) == 2

    def test_unknown_subcommand_returns_2(self) -> None:
        assert main(["bogus"]) == 2

    def test_validate_policy_missing_arg_returns_2(self) -> None:
        assert main(["validate-policy"]) == 2

    def test_help_returns_0(self) -> None:
        assert main(["--help"]) == 0

    def test_version_returns_0(self) -> None:
        assert main(["--version"]) == 0


class TestImmutableContainers:
    """Tuple fields and mappingproxy fields reject mutation."""

    def test_tuple_field_append_raises(self) -> None:
        contract = ParameterContract(
            name="p", allowed_domains=["a.com", "b.com"]
        )
        assert contract.allowed_domains == ("a.com", "b.com")
        assert len(contract.allowed_domains) == 2
        assert contract.allowed_domains[0] == "a.com"
        with pytest.raises((AttributeError, TypeError)):
            contract.allowed_domains.append("c.com")  # type: ignore[attr-defined]

    def test_tool_rule_tuple_field_append_raises(self) -> None:
        rule = make_tool_rule(output_vault_fields=["salary"])
        assert rule.output_vault_fields == ("salary",)
        with pytest.raises((AttributeError, TypeError)):
            rule.output_vault_fields.append("ssn")  # type: ignore[attr-defined]

    def test_mappingproxy_item_assignment_raises_type_error(self) -> None:
        rule = make_tool_rule(
            field_output_labels={"x": IDENTITY},
            parameter_contracts={"p": ParameterContract(name="p")},
        )
        assert rule.field_output_labels == {"x": IDENTITY}
        assert rule.field_output_labels["x"] == IDENTITY
        assert len(rule.field_output_labels) == 1
        assert rule.parameter_contracts["p"].name == "p"
        with pytest.raises(TypeError):
            rule.field_output_labels["y"] = IDENTITY  # type: ignore[index]
        with pytest.raises(TypeError):
            rule.parameter_contracts["q"] = ParameterContract(name="q")  # type: ignore[index]

    def test_default_mapping_fields_are_immutable(self) -> None:
        rule = make_tool_rule()
        assert rule.field_output_labels == {}
        assert rule.parameter_contracts == {}
        with pytest.raises(TypeError):
            rule.field_output_labels["x"] = IDENTITY  # type: ignore[index]

    def test_enterprise_policy_containers_are_immutable(self) -> None:
        config = EnterprisePolicyConfig(**valid_policy_kwargs())  # type: ignore[arg-type]
        assert config.internal_domains == ("example.com",)
        assert config.egress_allowlist == ("example.org",)
        assert len(config.tool_rules) == 2
        assert config.tool_rules[0].tool_name == "tool"
        assert config.declassification_schemas["invoice_id"].name == "invoice_id"
        assert list(config.declassification_schemas) == ["invoice_id"]
        with pytest.raises((AttributeError, TypeError)):
            config.internal_domains.append("evil.com")  # type: ignore[attr-defined]
        with pytest.raises((AttributeError, TypeError)):
            config.tool_rules.append(config.tool_rules[0])  # type: ignore[attr-defined]
        with pytest.raises(TypeError):
            config.declassification_schemas["new"] = {}  # type: ignore[index]

    def test_policy_decision_containers_are_immutable(self) -> None:
        decision = PolicyDecision(
            action=DecisionAction.ALLOW,
            reason_code="OK",
            explanation="allowed",
            triggered_invariants=["INV1"],
            effective_label=IDENTITY,
            sanitized_args={"a": 1},
        )
        assert decision.triggered_invariants == ("INV1",)
        assert decision.sanitized_args == {"a": 1}
        assert decision.sanitized_args["a"] == 1  # type: ignore[index]
        with pytest.raises((AttributeError, TypeError)):
            decision.triggered_invariants.append("INV2")  # type: ignore[attr-defined]
        with pytest.raises(TypeError):
            decision.sanitized_args["b"] = 2  # type: ignore[index]

    def test_policy_decision_default_sanitized_args_is_none(self) -> None:
        decision = PolicyDecision(
            action=DecisionAction.ALLOW,
            reason_code="OK",
            explanation="allowed",
            effective_label=IDENTITY,
        )
        assert decision.sanitized_args is None
        assert decision.triggered_invariants == ()


class TestFrozenMappingSerialization:
    """FrozenMapping fields survive dump, pickle, and copy round-trips."""

    @staticmethod
    def _samples() -> list[tuple[str, BaseModel, tuple[str, ...]]]:
        """Fresh sample objects with their FrozenMapping field names."""
        policy_path = (
            Path(__file__).resolve().parents[1]
            / "policies"
            / "enterprise_default.yaml"
        )
        rule = make_tool_rule(
            field_output_labels={"x": IDENTITY},
            parameter_contracts={"p": ParameterContract(name="p")},
        )
        config = EnterprisePolicyConfig.from_yaml(policy_path)
        decision = PolicyDecision(
            action=DecisionAction.ALLOW,
            reason_code="OK",
            explanation="allowed",
            effective_label=IDENTITY,
            sanitized_args={"a": 1},
        )
        event = AuditEvent(
            event_id="evt-1",
            session_id="sess-1",
            turn_id=1,
            layer="SYSTEM",
            event_type="test_event",
            details={"k": "v", "n": [1]},
            timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        return [
            (
                "tool_rule",
                rule,
                ("field_output_labels", "parameter_contracts"),
            ),
            ("enterprise_config", config, ("declassification_schemas",)),
            ("policy_decision", decision, ("sanitized_args",)),
            ("audit_event", event, ("details",)),
        ]

    def test_stored_mapping_fields_are_frozen_mapping(self) -> None:
        for name, obj, fields in self._samples():
            for field in fields:
                stored = getattr(obj, field)
                assert isinstance(stored, FrozenMapping), name
                assert isinstance(stored, dict), name
                with pytest.raises(TypeError):
                    stored["__evil__"] = 1  # type: ignore[index]
            if isinstance(obj, EnterprisePolicyConfig):
                for nested_rule in obj.tool_rules:
                    assert isinstance(
                        nested_rule.field_output_labels, FrozenMapping
                    )
                    assert isinstance(
                        nested_rule.parameter_contracts, FrozenMapping
                    )

    def test_model_dump_returns_plain_dicts(self) -> None:
        for name, obj, fields in self._samples():
            dumped = obj.model_dump()
            dumped_json_mode = obj.model_dump(mode="json")
            json_text = obj.model_dump_json()
            assert isinstance(json_text, str) and json_text, name
            for field in fields:
                assert type(dumped[field]) is dict, (name, field)
                assert type(dumped_json_mode[field]) is dict, (name, field)
                assert not isinstance(dumped[field], FrozenMapping), (name, field)
            if isinstance(obj, EnterprisePolicyConfig):
                for dumped_rule in dumped["tool_rules"]:
                    assert type(dumped_rule["field_output_labels"]) is dict
                    assert type(dumped_rule["parameter_contracts"]) is dict

    def test_json_round_trip_equality(self) -> None:
        for name, obj, fields in self._samples():
            restored = type(obj).model_validate_json(obj.model_dump_json())
            assert restored == obj, name
            for field in fields:
                assert isinstance(getattr(restored, field), FrozenMapping), (
                    name,
                    field,
                )

    def test_deepcopy_equality_and_independence(self) -> None:
        for name, obj, fields in self._samples():
            copied = copy.deepcopy(obj)
            assert copied == obj, name
            for field in fields:
                assert getattr(copied, field) is not getattr(obj, field), (
                    name,
                    field,
                )

    def test_pickle_round_trip_equality(self) -> None:
        for name, obj, fields in self._samples():
            restored = pickle.loads(pickle.dumps(obj))
            assert restored == obj, name
            for field in fields:
                assert isinstance(getattr(restored, field), FrozenMapping), (
                    name,
                    field,
                )

    def test_model_copy_deep(self) -> None:
        for name, obj, fields in self._samples():
            copied = obj.model_copy(deep=True)
            assert copied == obj, name
            for field in fields:
                assert getattr(copied, field) is not getattr(obj, field), (
                    name,
                    field,
                )

    def test_empty_defaults_are_frozen_mapping(self) -> None:
        rule = make_tool_rule()
        for field in ("field_output_labels", "parameter_contracts"):
            stored = getattr(rule, field)
            assert isinstance(stored, FrozenMapping)
            assert stored == {}
            with pytest.raises(TypeError):
                stored["x"] = IDENTITY  # type: ignore[index]
        event = AuditEvent(
            event_id="evt-empty",
            session_id="sess-1",
            turn_id=1,
            layer="SYSTEM",
            event_type="test_event",
            timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        assert isinstance(event.details, FrozenMapping)
        assert event.details == {}
        with pytest.raises(TypeError):
            event.details["x"] = 1  # type: ignore[index]
        assert type(event.model_dump()["details"]) is dict
        assert type(event.model_dump(mode="json")["details"]) is dict

    def test_source_mutation_does_not_affect_stored_mapping(self) -> None:
        source: dict[str, SecurityLabel] = {"x": IDENTITY}
        rule = make_tool_rule(field_output_labels=source)
        source["y"] = IDENTITY
        source["x"] = make_label(Confidentiality.SECRET)
        assert dict(rule.field_output_labels) == {"x": IDENTITY}

    def test_audit_event_deepcopy_nested_list_independence(self) -> None:
        event = AuditEvent(
            event_id="evt-nested",
            session_id="sess-1",
            turn_id=1,
            layer="SYSTEM",
            event_type="test_event",
            details={"n": [1]},
            timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        copied = copy.deepcopy(event)
        copied.details["n"].append(2)  # type: ignore[index]
        assert event.details["n"] == [1]
        assert copied.details["n"] == [1, 2]
        copied_deep = event.model_copy(deep=True)
        copied_deep.details["n"].append(3)  # type: ignore[index]
        assert event.details["n"] == [1]
        assert copied.details["n"] == [1, 2]

    def test_frozen_mapping_mutation_methods_raise_type_error(self) -> None:
        fm = FrozenMapping({"a": 1})
        with pytest.raises(TypeError):
            fm["b"] = 2  # type: ignore[index]
        with pytest.raises(TypeError):
            del fm["a"]  # type: ignore[attr-defined]
        with pytest.raises(TypeError):
            fm.clear()
        with pytest.raises(TypeError):
            fm.pop("a")
        with pytest.raises(TypeError):
            fm.popitem()
        with pytest.raises(TypeError):
            fm.setdefault("b", 2)
        with pytest.raises(TypeError):
            fm.update({"b": 2})
        with pytest.raises(TypeError):
            fm |= {"b": 2}  # type: ignore[operator]
        assert fm == {"a": 1}

    def test_frozen_mapping_equality_and_dict_behavior(self) -> None:
        fm = FrozenMapping({"a": 1, "b": [1, 2]})
        assert isinstance(fm, dict)
        assert fm == {"a": 1, "b": [1, 2]}
        assert fm["a"] == 1
        assert len(fm) == 2
        assert list(fm) == ["a", "b"]

    def test_frozen_mapping_constructor_copies_source(self) -> None:
        source: dict[str, Any] = {"a": 1}
        fm = FrozenMapping(source)
        source["b"] = 2
        source["a"] = 99
        assert fm == {"a": 1}

    def test_frozen_mapping_copy_and_deepcopy(self) -> None:
        fm = FrozenMapping({"n": [1]})
        shallow = copy.copy(fm)
        assert isinstance(shallow, FrozenMapping)
        assert shallow == fm
        assert shallow["n"] is fm["n"]
        deep = copy.deepcopy(fm)
        assert isinstance(deep, FrozenMapping)
        assert deep == fm
        deep["n"].append(2)
        assert fm["n"] == [1]
        assert deep == {"n": [1, 2]}

    def test_frozen_mapping_pickle_round_trip(self) -> None:
        fm = FrozenMapping({"a": [1, 2]})
        restored = pickle.loads(pickle.dumps(fm))
        assert isinstance(restored, FrozenMapping)
        assert restored == fm
        with pytest.raises(TypeError):
            restored["b"] = 3  # type: ignore[index]