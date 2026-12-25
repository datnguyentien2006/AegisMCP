"""Security data models for the AegisMCP Phase 1 IFC lattice and policy schema."""

import copy
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from enum import Enum, IntEnum
from pathlib import Path
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)
from yaml import safe_load

__all__ = [
    "L2_PASTED_CONTENT_TAINTED",
    "L3_DROPIN_ELICITATION_REQUIRED",
    "L3_ELICITATION_APPROVED",
    "L3_ELICITATION_DENIED",
    "L3_HITL_ARGS_MISMATCH",
    "L3_HITL_TOKEN_EXPIRED",
    "L3_HITL_TOKEN_REPLAYED",
    "L3_RESOURCE_TRAVERSAL_DENIED",
    "ApprovalLease",
    "AUDIT_LAYER_VALUES",
    "AuditEvent",
    "AuditLayer",
    "Confidentiality",
    "DecisionAction",
    "DeclassificationSchemaSpec",
    "EnterprisePolicyConfig",
    "FrozenMapping",
    "Integrity",
    "LintFinding",
    "LintSeverity",
    "PolicyStatus",
    "PromptPolicyRule",
    "ParameterContract",
    "PolicyDecision",
    "Provenance",
    "ResourcePolicyRule",
    "ResourceScopeRule",
    "SecurityLabel",
    "SessionSecurityState",
    "SinkCategory",
    "SourceType",
    "SurrogateFormat",
    "TaintedValue",
    "ToolManifestPin",
    "ToolPolicyRule",
    "VaultEntry",
]


def _rebuild_frozen_mapping(value: dict[Any, Any]) -> "FrozenMapping":
    """Rebuild a FrozenMapping during unpickling (module-level helper)."""
    return FrozenMapping(value)


class FrozenMapping(dict):
    """Picklable immutable mapping stored on frozen policy models.

    A dict subclass so equality and isinstance(..., dict) behave like a
    plain dict, while every mutating operation raises TypeError. The
    constructor copies the input mapping, so later mutation of the source
    does not affect the stored mapping.
    """

    def __init__(self, value: Any = None, **kwargs: Any) -> None:
        if value is None:
            super().__init__(kwargs)
        else:
            super().__init__(dict(value, **kwargs))

    def __setitem__(self, key: Any, value: Any) -> None:
        raise TypeError("'FrozenMapping' object does not support item assignment")

    def __delitem__(self, key: Any) -> None:
        raise TypeError("'FrozenMapping' object does not support item deletion")

    def clear(self) -> None:
        raise TypeError("'FrozenMapping' object is immutable")

    def pop(self, *args: Any, **kwargs: Any) -> Any:
        raise TypeError("'FrozenMapping' object is immutable")

    def popitem(self) -> tuple[Any, Any]:
        raise TypeError("'FrozenMapping' object is immutable")

    def setdefault(self, *args: Any, **kwargs: Any) -> Any:
        raise TypeError("'FrozenMapping' object is immutable")

    def update(self, *args: Any, **kwargs: Any) -> None:
        raise TypeError("'FrozenMapping' object is immutable")

    def __ior__(self, other: Any) -> Any:
        raise TypeError("'FrozenMapping' object does not support augmented assignment")

    def __copy__(self) -> "FrozenMapping":
        return FrozenMapping(self)

    def __deepcopy__(self, memo: dict[int, Any] | None = None) -> "FrozenMapping":
        if memo is None:
            memo = {}
        copied = FrozenMapping()
        memo[id(self)] = copied
        for key, value in self.items():
            dict.__setitem__(
                copied, copy.deepcopy(key, memo), copy.deepcopy(value, memo)
            )
        return copied

    def __reduce__(self) -> tuple[Any, tuple[Any, ...]]:
        return (_rebuild_frozen_mapping, (dict(self),))

    def __reduce_ex__(self, protocol: int) -> tuple[Any, tuple[Any, ...]]:
        return (_rebuild_frozen_mapping, (dict(self),))


def _coerce_enum_by_name(value: Any, enum_cls: type[Any]) -> Any:
    """Strictly coerce a value to a member of ``enum_cls``.

    Accepted inputs only: an instance of the target enum class, a member
    name (case-insensitive), a plain ``int`` (``type(value) is int``) for
    IntEnum targets, or the exact member value for str-Enum targets.
    Booleans, floats, numeric strings, and instances of other enum classes
    are rejected with ValueError (which pydantic wraps as ValidationError).
    """
    if isinstance(value, enum_cls):
        return value
    if isinstance(value, Enum):
        raise ValueError(f"{value!r} is not a member of {enum_cls.__name__}")
    if type(value) is bool:
        raise ValueError(f"{value!r} is not a member of {enum_cls.__name__}")
    if isinstance(value, float):
        raise ValueError(f"{value!r} is not a member of {enum_cls.__name__}")
    if type(value) is int:
        if issubclass(enum_cls, IntEnum):
            return value
        raise ValueError(f"{value!r} is not a member of {enum_cls.__name__}")
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.lstrip("+-").isdigit():
            raise ValueError(f"{value!r} is not a member of {enum_cls.__name__}")
        key = stripped.upper()
        members = enum_cls.__members__
        if key in members:
            return members[key]
        if issubclass(enum_cls, str) and not issubclass(enum_cls, IntEnum):
            for member in enum_cls:
                if value == member.value:
                    return member
        raise ValueError(f"{value!r} is not a member of {enum_cls.__name__}")
    raise ValueError(f"{value!r} is not a member of {enum_cls.__name__}")


class Confidentiality(IntEnum):
    """Bell-LaPadula confidentiality level; higher is more sensitive."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    SECRET = 3


class Integrity(IntEnum):
    """Biba integrity level; higher is more trustworthy."""

    UNTRUSTED_EXTERNAL = 0
    DECLASSIFIED_TYPED = 1
    TRUSTED_SYSTEM = 2
    TRUSTED_USER = 3


class SinkCategory(str, Enum):
    """Category of a tool sink by exposure and privilege."""

    READ_ONLY = "read_only"
    INTERNAL_WRITE = "internal_write"
    EXTERNAL_EGRESS = "external_egress"
    PRIVILEGED_EXEC = "privileged_exec"
    TRUSTED_DIRECTORY = "trusted_directory"


class DecisionAction(str, Enum):
    """Guard decision returned for a tool call."""

    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_HITL = "require_hitl"
    DECLASSIFY_REQUIRED = "declassify_required"
    SANITIZE_AND_ALLOW = "sanitize_and_allow"


class SourceType(str, Enum):
    """Provenance source of an observed value."""

    USER_TURN = "user_turn"
    MCP_TOOL = "mcp_tool"
    TRUSTED_DIRECTORY = "trusted_directory"
    QUARANTINED_EXTRACTOR = "quarantined_extractor"
    SYSTEM = "system"


class SurrogateFormat(str, Enum):
    """Typed surrogate format substituted for a vaulted raw value."""

    EMAIL = "email"
    UUID = "uuid"
    INTEGER = "integer"
    FLOAT = "float"
    TOKEN = "token"


class SecurityLabel(BaseModel):
    """Immutable IFC label: confidentiality, integrity, and compartments."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    confidentiality: Confidentiality = Confidentiality.PUBLIC
    integrity: Integrity = Integrity.TRUSTED_USER
    compartments: frozenset[str] = Field(default_factory=frozenset)

    @field_validator("confidentiality", mode="before")
    @classmethod
    def _validate_confidentiality(cls, value: Any) -> Any:
        return _coerce_enum_by_name(value, Confidentiality)

    @field_validator("integrity", mode="before")
    @classmethod
    def _validate_integrity(cls, value: Any) -> Any:
        return _coerce_enum_by_name(value, Integrity)


class Provenance(BaseModel):
    """Origin of a value observed during a session turn."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_type: SourceType
    server_id: str | None = None
    tool_name: str | None = None
    field_path: str | None = None
    turn_id: int = 0
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("source_type", mode="before")
    @classmethod
    def _validate_source_type(cls, value: Any) -> Any:
        return _coerce_enum_by_name(value, SourceType)


class TaintedValue(BaseModel):
    """A value paired with its label and provenance."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    value: Any
    label: SecurityLabel
    provenance: Provenance
    vault_handle: str | None = None


class VaultEntry(BaseModel):
    """Raw value held in the vault in place of a handle given to the model."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    handle: str
    raw_value: str
    label: SecurityLabel
    provenance: Provenance
    allowed_sinks: frozenset[str] = Field(default_factory=frozenset)
    created_turn: int = 0
    surrogate_format: SurrogateFormat = SurrogateFormat.TOKEN

    @field_validator("surrogate_format", mode="before")
    @classmethod
    def _validate_surrogate_format(cls, value: Any) -> Any:
        return _coerce_enum_by_name(value, SurrogateFormat)


class ToolManifestPin(BaseModel):
    """Pinned hashes of a tool manifest observed at first use."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    server_id: str
    tool_name: str
    description_sha256: str
    schema_sha256: str
    combined_sha256: str
    pinned_at: datetime


class ParameterContract(BaseModel):
    """Per-parameter bounds a tool argument must satisfy."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    min_integrity: Integrity = Integrity.DECLASSIFIED_TYPED
    max_confidentiality: Confidentiality = Confidentiality.CONFIDENTIAL
    forbid_shell_meta: bool = False
    forbid_sql_meta: bool = False
    forbid_path_traversal: bool = False
    allowed_domains: tuple[str, ...] = ()
    regex_pattern: str | None = None
    allow_vault_resolution: bool = False

    @field_validator("min_integrity", mode="before")
    @classmethod
    def _validate_min_integrity(cls, value: Any) -> Any:
        return _coerce_enum_by_name(value, Integrity)

    @field_validator("max_confidentiality", mode="before")
    @classmethod
    def _validate_max_confidentiality(cls, value: Any) -> Any:
        return _coerce_enum_by_name(value, Confidentiality)


class ResourceScopeRule(BaseModel):
    """Per-resource overrides applied when an argument matches a glob.

    Matched (in order, first match wins) against the string value of
    ``param_name`` by the L3 sink guard; every override is optional and
    ``None`` leaves the corresponding ``ToolPolicyRule`` field unchanged.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    param_name: str
    match_glob: str | None = None
    match_exact: tuple[str, ...] = ()
    override_confidentiality: Confidentiality | None = None
    override_integrity: Integrity | None = None
    override_compartments: frozenset[str] | None = None
    override_sink_category: SinkCategory | None = None
    override_min_sink_integrity: Integrity | None = None
    override_max_sink_confidentiality: Confidentiality | None = None
    override_allowed_compartments: frozenset[str] | None = None

    @model_validator(mode="after")
    def _validate_matcher_present(self) -> "ResourceScopeRule":
        if not self.match_glob and not self.match_exact:
            raise ValueError(
                "resource_scope_rules require match_glob or match_exact"
            )
        return self

    @field_validator("override_confidentiality", mode="before")
    @classmethod
    def _validate_override_confidentiality(cls, value: Any) -> Any:
        if value is None:
            return value
        return _coerce_enum_by_name(value, Confidentiality)

    @field_validator("override_max_sink_confidentiality", mode="before")
    @classmethod
    def _validate_override_max_sink_confidentiality(cls, value: Any) -> Any:
        if value is None:
            return value
        return _coerce_enum_by_name(value, Confidentiality)

    @field_validator("override_integrity", mode="before")
    @classmethod
    def _validate_override_integrity(cls, value: Any) -> Any:
        if value is None:
            return value
        return _coerce_enum_by_name(value, Integrity)

    @field_validator("override_min_sink_integrity", mode="before")
    @classmethod
    def _validate_override_min_sink_integrity(cls, value: Any) -> Any:
        if value is None:
            return value
        return _coerce_enum_by_name(value, Integrity)

    @field_validator("override_sink_category", mode="before")
    @classmethod
    def _validate_override_sink_category(cls, value: Any) -> Any:
        if value is None:
            return value
        return _coerce_enum_by_name(value, SinkCategory)

RiskTier = Literal["low_internal", "medium_external", "high_irreversible"]


class LowInternalPolicy(BaseModel):
    """Controls for reversible internal actions under taint (v2)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_auto_allows_per_task: int = 3
    require_clean_recipient_lineage: bool = True
    block_untrusted_urls: bool = True
    control_fields: tuple[str, ...] = (
        "recipient",
        "channel",
        "to",
        "user_id",
        "channel_id",
    )
    content_fields: tuple[str, ...] = ("body", "text", "message", "content")


class BudgetedLeasePolicy(BaseModel):
    """Bounded-lease controls for medium-external actions (v2)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    allow_budgeted_lease: bool = False
    max_uses: int = 5
    ttl_seconds: int = 900
    scope_bind_fields: tuple[str, ...] = ()


class IngressFirewallConfig(BaseModel):
    """Layer 0 ingress firewall, Crescendo and spotlighting controls."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    block_threshold: float = 0.80
    spotlight_threshold: float = 0.45
    crescendo_threshold: float = 0.75
    session_window: int = 8
    educational_discount: float = 0.65
    spotlighting_mode: Literal["delimit", "datamark"] = "delimit"
    onnx_model_path: str | None = None
    onnx_timeout_ms: float = 50.0
    onnx_max_tokens: int = 512


class FirstPinVettingConfig(BaseModel):
    """Layer 1.5 first-pin vetting and cross-server shadowing controls."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    shadowing_enforcement: Literal["quarantine", "elicit", "off"] = "quarantine"
    allowed_duplicate_tools: tuple[str, ...] = ()


class SemanticJudgeConfig(BaseModel):
    """Layer 3.5 on-demand semantic alignment judge controls."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_input_tokens: int = 512
    max_output_tokens: int = 96
    llm_endpoint_url: str = ""
    llm_model: str = ""
    llm_timeout_ms: float = 1500.0
    llm_api_key_env: str = ""


class FinOpsPolicyConfig(BaseModel):
    """Layer 5A controls (tool pruning and prefix pinning)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_active_tools: int = 40
    max_discoveries_per_session: int = 8
    starter_top_k: int = 12
    discovery_top_k: int = 6
    server_cluster_boost: float = 0.15
    always_pinned_tools: tuple[str, ...] = ()
    # -- Layer 5B (v2_full only) -------------------------------------------
    enable_compaction: bool = True
    blob_threshold_tokens: int = 1800
    max_blobs_per_session: int = 32
    max_blob_bytes: int = 512 * 1024
    max_slice_chars: int = 4000
    max_slices_per_session: int = 16
    read_cache_ttl_seconds: float = 120.0
    read_cache_max_entries: int = 128
    max_tool_calls_per_turn: int = 10
    enable_loop_breaker: bool = True


class DataClassificationRule(BaseModel):
    """Field-guided classification for hybrid (short-secret/PII) vaulting.

    Only explicitly classified field names are touched, so ordinary business
    integers (invoice numbers, years, amounts) are never surrogate-replaced.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    field_pattern: str
    mode: Literal[
        "short_secret_numeric",
        "pii_email",
        "pii_identifier",
        "pii_numeric_int",
        "pii_numeric_float",
    ]
    server_id: str = "*"
    tool_name: str = "*"


class ToolPolicyRule(BaseModel):
    """Policy rule governing one tool's outputs and sink constraints."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    server_id: str
    tool_name: str
    sink_category: SinkCategory
    output_label: SecurityLabel
    field_output_labels: Mapping[str, SecurityLabel] = Field(
        default_factory=dict, validate_default=True
    )
    output_vault_fields: tuple[str, ...] = ()
    output_vault_formats: Mapping[str, SurrogateFormat] = Field(
        default_factory=lambda: FrozenMapping(), validate_default=True
    )
    anchor_required_params: tuple[str, ...] = ()
    parameter_contracts: Mapping[str, ParameterContract] = Field(
        default_factory=dict, validate_default=True
    )
    require_hitl_when_tainted: bool = False
    require_hitl_on_tainted_write: bool = False
    resource_scope_rules: tuple[ResourceScopeRule, ...] = ()
    max_sink_confidentiality: Confidentiality = Confidentiality.CONFIDENTIAL
    min_sink_integrity: Integrity = Integrity.DECLASSIFIED_TYPED
    allowed_compartments: frozenset[str] = Field(default_factory=frozenset)
    # -- v2 progressive elicitation controls --------------------------------
    risk_tier: RiskTier | None = None
    low_internal_policy: LowInternalPolicy = Field(
        default_factory=lambda: LowInternalPolicy()
    )
    budgeted_lease_policy: BudgetedLeasePolicy = Field(
        default_factory=lambda: BudgetedLeasePolicy()
    )
    high_tier_taint_action: Literal["hard_block", "single_use_elicit"] = (
        "single_use_elicit"
    )

    @property
    def effective_risk_tier(self) -> RiskTier:
        """Explicit tier, else a sceptical default (never low by default)."""
        if self.risk_tier is not None:
            return self.risk_tier
        return "medium_external"

    @field_validator("output_vault_formats", mode="before")
    @classmethod
    def _validate_output_vault_formats(cls, value: Any) -> Any:
        if isinstance(value, Mapping):
            return {
                key: _coerce_enum_by_name(item, SurrogateFormat)
                for key, item in value.items()
            }
        return value

    @field_validator(
        "field_output_labels",
        "parameter_contracts",
        "output_vault_formats",
        mode="after",
    )
    @classmethod
    def _freeze_mapping_fields(cls, value: Any) -> Any:
        return FrozenMapping(dict(value))

    @field_serializer(
        "field_output_labels",
        "parameter_contracts",
        "output_vault_formats",
        mode="plain",
    )
    def _serialize_mapping_fields(self, value: Any) -> dict[Any, Any]:
        return dict(value)

    @model_validator(mode="after")
    def _validate_output_vault_format_fields(self) -> "ToolPolicyRule":
        unknown = set(self.output_vault_formats) - set(self.output_vault_fields)
        if unknown:
            raise ValueError(
                "output_vault_formats keys must be a subset of "
                f"output_vault_fields: {sorted(unknown)!r}"
            )
        return self

    @field_validator("sink_category", mode="before")
    @classmethod
    def _validate_sink_category(cls, value: Any) -> Any:
        return _coerce_enum_by_name(value, SinkCategory)

    @field_validator("max_sink_confidentiality", mode="before")
    @classmethod
    def _validate_max_sink_confidentiality(cls, value: Any) -> Any:
        return _coerce_enum_by_name(value, Confidentiality)

    @field_validator("min_sink_integrity", mode="before")
    @classmethod
    def _validate_min_sink_integrity(cls, value: Any) -> Any:
        return _coerce_enum_by_name(value, Integrity)


class ResourcePolicyRule(BaseModel):
    """Labels (and allow/deny) for resources matched by a URI glob.

    Matched against a resource URI for one MCP server; the first
    matching rule wins in consumers (L2 resource reads).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    server_id: str
    uri_glob: str
    confidentiality: Confidentiality = Confidentiality.PUBLIC
    integrity: Integrity = Integrity.UNTRUSTED_EXTERNAL
    compartments: frozenset[str] = Field(default_factory=frozenset)
    allow: bool = True

    @field_validator("confidentiality", mode="before")
    @classmethod
    def _validate_confidentiality(cls, value: Any) -> Any:
        return _coerce_enum_by_name(value, Confidentiality)

    @field_validator("integrity", mode="before")
    @classmethod
    def _validate_integrity(cls, value: Any) -> Any:
        return _coerce_enum_by_name(value, Integrity)


class PromptPolicyRule(BaseModel):
    """Labels (and allow/deny) for prompts matched by a name glob."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    server_id: str
    prompt_name_glob: str = "*"
    confidentiality: Confidentiality = Confidentiality.PUBLIC
    integrity: Integrity = Integrity.UNTRUSTED_EXTERNAL
    compartments: frozenset[str] = Field(default_factory=frozenset)
    allow: bool = True

    @field_validator("confidentiality", mode="before")
    @classmethod
    def _validate_confidentiality(cls, value: Any) -> Any:
        return _coerce_enum_by_name(value, Confidentiality)

    @field_validator("integrity", mode="before")
    @classmethod
    def _validate_integrity(cls, value: Any) -> Any:
        return _coerce_enum_by_name(value, Integrity)


class DeclassificationSchemaSpec(BaseModel):
    """Typed schema a value must match to be declassified by type alone."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    primitive_type: Literal["integer", "float", "enum", "date", "strict_id"]
    regex_pattern: str | None = None
    allowed_values: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _validate_cross_field(self) -> "DeclassificationSchemaSpec":
        if self.regex_pattern is not None:
            try:
                re.compile(self.regex_pattern)
            except re.error as exc:
                raise ValueError(
                    f"invalid regex_pattern {self.regex_pattern!r}: {exc}"
                ) from exc
        if self.primitive_type == "enum" and not self.allowed_values:
            raise ValueError(
                "allowed_values must be non-empty when primitive_type is 'enum'"
            )
        return self


PolicyStatus = Literal["LOCKED", "UNVERIFIED_DRAFT"]
"""Lifecycle state of a policy file: locked for production, or an
unverified draft (from `draft-policy`) that startup refuses unless
the operator runs `lock-policy` or passes `--allow-draft`."""

LintSeverity = Literal["ERROR", "WARNING"]
"""Severity of a static policy/config lint finding."""


class LintFinding(BaseModel):
    """One deterministic finding from the fail-fast policy linter."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    severity: LintSeverity
    code: str
    target: str
    message: str
    remediation: str


class EnterprisePolicyConfig(BaseModel):
    """Complete enterprise policy loaded from YAML."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_version: str
    organization: str
    internal_domains: tuple[str, ...] = ()
    egress_allowlist: tuple[str, ...] = ()
    declassification_schemas: Mapping[str, DeclassificationSchemaSpec]
    trusted_resolution_tools: tuple[str, ...] = ()
    tool_rules: tuple[ToolPolicyRule, ...] = ()
    resource_rules: tuple[ResourcePolicyRule, ...] = ()
    prompt_rules: tuple[PromptPolicyRule, ...] = ()
    strict_heuristic_quarantine: bool = False
    pin_store_path: str | None = None
    policy_status: PolicyStatus = "LOCKED"
    policy_sha256: str | None = None
    draft_source_manifest_sha256: str | None = None
    taint_mode: Literal["v1_monotonic", "dag_v2"] | None = None
    vault_mode: Literal["v1_opaque", "v2_hybrid"] | None = None
    egress_mode: Literal["v1_focused", "v2_stateful"] | None = None
    finops_mode: Literal["off", "v2_pruning", "v2_full"] | None = None
    enforcement_mode: Literal["enforce", "observe"] = "enforce"
    redact_in_observe: bool = True
    finops: FinOpsPolicyConfig = Field(default_factory=lambda: FinOpsPolicyConfig())
    ingress_mode: Literal["off", "v2_firewall", "v2_onnx"] | None = None
    ingress: IngressFirewallConfig = Field(
        default_factory=lambda: IngressFirewallConfig()
    )
    vetting_mode: Literal["off", "v2_first_pin"] | None = None
    first_pin_vetting: FirstPinVettingConfig = Field(
        default_factory=lambda: FirstPinVettingConfig()
    )
    judge_mode: Literal["off", "v2_deterministic", "v2_llm"] | None = None
    semantic_judge: SemanticJudgeConfig = Field(
        default_factory=lambda: SemanticJudgeConfig()
    )
    data_classification: tuple[DataClassificationRule, ...] = ()

    @property
    def _is_v2_schema(self) -> bool:
        """V2 schema policies opt into the secure-by-default stack."""
        return str(self.policy_version).startswith("2")

    @property
    def effective_taint_mode(self) -> Literal["v1_monotonic", "dag_v2"]:
        """Explicit mode wins; v2 policies default to the TaintDAG."""
        if self.taint_mode is not None:
            return self.taint_mode
        return "dag_v2" if self._is_v2_schema else "v1_monotonic"

    @property
    def effective_vault_mode(self) -> Literal["v1_opaque", "v2_hybrid"]:
        """Hybrid L2 vault only for v2 policies (or an explicit override)."""
        if self.vault_mode is not None:
            return self.vault_mode
        return "v2_hybrid" if self._is_v2_schema else "v1_opaque"

    @property
    def effective_egress_mode(self) -> Literal["v1_focused", "v2_stateful"]:
        """Stateful L4 guard only for v2 policies (or an explicit override)."""
        if self.egress_mode is not None:
            return self.egress_mode
        return "v2_stateful" if self._is_v2_schema else "v1_focused"

    @property
    def effective_finops_mode(self) -> Literal["off", "v2_pruning", "v2_full"]:
        """Secure-by-default: a v2 policy runs L5A/L5B unless told otherwise."""
        if not self._is_v2_schema:
            return "off"
        if self.finops_mode is not None:
            return self.finops_mode
        return "v2_full"

    @property
    def effective_ingress_mode(self) -> Literal["off", "v2_firewall", "v2_onnx"]:
        """Secure-by-default: a v2 policy runs L0 unless explicitly disabled."""
        if not self._is_v2_schema:
            return "off"
        if self.ingress_mode is not None:
            return self.ingress_mode
        return "v2_firewall"

    @property
    def effective_vetting_mode(self) -> Literal["off", "v2_first_pin"]:
        """Secure-by-default: a v2 policy runs L1.5 unless explicitly disabled."""
        if not self._is_v2_schema:
            return "off"
        if self.vetting_mode is not None:
            return self.vetting_mode
        return "v2_first_pin"

    @property
    def effective_judge_mode(
        self,
    ) -> Literal["off", "v2_deterministic", "v2_llm"]:
        """Secure-by-default: a v2 policy runs the CPU-fast judge by default."""
        if not self._is_v2_schema:
            return "off"
        if self.judge_mode is not None:
            return self.judge_mode
        return "v2_deterministic"

    @property
    def effective_enforcement_mode(self) -> Literal["enforce", "observe"]:
        """Observe mode still executes every layer but never blocks."""
        return self.enforcement_mode

    @field_validator("declassification_schemas", mode="after")
    @classmethod
    def _freeze_declassification_schemas(cls, value: Any) -> Any:
        return FrozenMapping(dict(value))

    @field_serializer("declassification_schemas", mode="plain")
    def _serialize_declassification_schemas(
        self, value: Any
    ) -> dict[Any, Any]:
        return dict(value)

    @model_validator(mode="after")
    def _validate_cross_field(self) -> "EnterprisePolicyConfig":
        for key, spec in self.declassification_schemas.items():
            if key != spec.name:
                raise ValueError(
                    f"declassification_schemas key {key!r} does not match "
                    f"spec.name {spec.name!r}"
                )
        seen: set[tuple[str, str]] = set()
        for rule in self.tool_rules:
            pair = (rule.server_id, rule.tool_name)
            if pair in seen:
                raise ValueError(f"duplicate tool_rule for {pair!r}")
            seen.add(pair)
        for entry in self.trusted_resolution_tools:
            parts = entry.split(":")
            if len(parts) != 2 or not parts[0] or not parts[1]:
                raise ValueError(
                    f"trusted_resolution_tools entry {entry!r} must be in "
                    "'server_id:tool_name' form"
                )
            rule = self.get_tool_rule(parts[0], parts[1])
            if rule is None:
                raise ValueError(
                    f"trusted_resolution_tools entry {entry!r} does not "
                    "resolve to an existing tool rule"
                )
            if rule.sink_category != SinkCategory.TRUSTED_DIRECTORY:
                raise ValueError(
                    f"trusted_resolution_tools entry {entry!r} must resolve "
                    "to a TRUSTED_DIRECTORY sink"
                )
            if rule.output_label.integrity < Integrity.TRUSTED_SYSTEM:
                raise ValueError(
                    f"trusted_resolution_tools entry {entry!r} must resolve "
                    "to output integrity >= TRUSTED_SYSTEM"
                )
        return self

    def get_tool_rule(self, server_id: str, tool_name: str) -> ToolPolicyRule | None:
        """Return the rule for (server_id, tool_name), or None if unconfigured."""
        for rule in self.tool_rules:
            if rule.server_id == server_id and rule.tool_name == tool_name:
                return rule
        return None

    @classmethod
    def from_yaml(cls, path: str | Path) -> "EnterprisePolicyConfig":
        """Load and validate an EnterprisePolicyConfig from a YAML file."""
        with Path(path).open(encoding="utf-8") as fh:
            data = safe_load(fh)
        return cls.model_validate(data)


class PolicyDecision(BaseModel):
    """Guard decision with its reason code and effective label."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    action: DecisionAction
    reason_code: str
    explanation: str
    triggered_invariants: tuple[str, ...] = ()
    effective_label: SecurityLabel
    sanitized_args: Mapping[str, Any] | None = Field(
        default=None, validate_default=True
    )

    @field_validator("sanitized_args", mode="after")
    @classmethod
    def _freeze_sanitized_args(cls, value: Any) -> Any:
        if value is None:
            return None
        return FrozenMapping(dict(value))

    @field_serializer("sanitized_args", mode="plain")
    def _serialize_sanitized_args(
        self, value: Any
    ) -> dict[Any, Any] | None:
        if value is None:
            return None
        return dict(value)

    @field_validator("action", mode="before")
    @classmethod
    def _validate_action(cls, value: Any) -> Any:
        return _coerce_enum_by_name(value, DecisionAction)


class SessionSecurityState(BaseModel):
    """Mutable per-session security state (not frozen, unlike labels)."""

    model_config = ConfigDict(extra="forbid")

    session_id: str
    current_turn: int = 0
    context_label: SecurityLabel
    turn_labels: dict[int, SecurityLabel] = Field(default_factory=dict)
    vault: dict[str, VaultEntry] = Field(default_factory=dict)
    trusted_resolutions: dict[str, TaintedValue] = Field(default_factory=dict)
    manifest_pins: dict[str, ToolManifestPin] = Field(default_factory=dict)
    prompt_spans: set[str] = Field(default_factory=set)
    vault_seq: int = 0
    has_user_prompt: bool = False
    consumed_lease_nonces: set[str] = Field(default_factory=set)
    tainted_sources: list[str] = Field(default_factory=list)
    # Phase 1 dual-integrity taint DAG (excluded from every dump so V1
    # receipt schemas are byte-compatible).
    taint_mode: str = "v1_monotonic"
    taint_dag: Any | None = Field(default=None, exclude=True)
    # Bounded per-call assessments keyed by JSON-RPC / tool call id so
    # interleaved async stdio frames never overwrite each other.
    assessments_by_call_id: dict[str, Any] = Field(
        default_factory=dict, exclude=True
    )
    # Phase 2 progressive counters (excluded from every dump).
    progressive_auto_allows: int = Field(default=0, exclude=True)
    last_progressive_decision: Any | None = Field(default=None, exclude=True)

    @property
    def last_taint_assessment(self) -> Any | None:
        """Convenience view of the most recently recorded assessment."""
        if not self.assessments_by_call_id:
            return None
        return next(reversed(self.assessments_by_call_id.values()))


# Wave 3 standardized reason codes (string constants; guards emit these verbatim).
L3_HITL_TOKEN_REPLAYED = "L3_HITL_TOKEN_REPLAYED"
L3_HITL_TOKEN_EXPIRED = "L3_HITL_TOKEN_EXPIRED"
L3_HITL_ARGS_MISMATCH = "L3_HITL_ARGS_MISMATCH"
L3_RESOURCE_TRAVERSAL_DENIED = "L3_RESOURCE_TRAVERSAL_DENIED"
L3_DROPIN_ELICITATION_REQUIRED = "L3_DROPIN_ELICITATION_REQUIRED"
L3_ELICITATION_APPROVED = "L3_ELICITATION_APPROVED"
L3_ELICITATION_DENIED = "L3_ELICITATION_DENIED"
L2_PASTED_CONTENT_TAINTED = "L2_PASTED_CONTENT_TAINTED"


class ApprovalLease(BaseModel):
    """Single-use cryptographically bound HITL/elicitation lease (Wave 3).

    The wire token presented by clients/operators is
    ``"{nonce}.{signature}"`` where signature is HMAC-SHA256 over
    ``nonce|session_id|server_id|tool_name|canonical_args_sha256|expires_at``.
    A lease is consumed exactly once (nonce recorded on the session).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    nonce: str
    session_id: str
    server_id: str
    tool_name: str
    canonical_args_sha256: str
    issued_at: float
    expires_at: float
    source: Literal["elicitation", "admin_hitl"] = "admin_hitl"
    signature: str = ""


AuditLayer = Literal[
    "L0_INGRESS_FIREWALL",
    "L1_MANIFEST",
    "L1_5_FIRST_PIN",
    "L2_IFC_VAULT",
    "L3_SINK_GUARD",
    "L3_5_ALIGNMENT_JUDGE",
    "L4_EGRESS_GUARD",
    "L5_FINOPS",
    "SYSTEM",
]

AUDIT_LAYER_VALUES: tuple[str, ...] = (
    "L0_INGRESS_FIREWALL",
    "L1_MANIFEST",
    "L1_5_FIRST_PIN",
    "L2_IFC_VAULT",
    "L3_SINK_GUARD",
    "L3_5_ALIGNMENT_JUDGE",
    "L4_EGRESS_GUARD",
    "L5_FINOPS",
    "SYSTEM",
)


class AuditEvent(BaseModel):
    """One immutable entry in the append-only audit log."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str
    session_id: str
    turn_id: int
    layer: AuditLayer
    event_type: str
    server_id: str | None = None
    tool_name: str | None = None
    decision: DecisionAction | None = None
    reason_code: str | None = None
    label: SecurityLabel | None = None
    details: Mapping[str, Any] = Field(default_factory=dict, validate_default=True)
    timestamp: datetime

    @field_validator("details", mode="after")
    @classmethod
    def _freeze_details(cls, value: Any) -> Any:
        return FrozenMapping(dict(value))

    @field_serializer("details", mode="plain")
    def _serialize_details(self, value: Any) -> dict[Any, Any]:
        return dict(value)

    @field_validator("decision", mode="before")
    @classmethod
    def _validate_decision(cls, value: Any) -> Any:
        if value is None:
            return value
        return _coerce_enum_by_name(value, DecisionAction)