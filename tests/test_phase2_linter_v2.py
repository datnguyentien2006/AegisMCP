"""Phase 2: policy linter v2 (10 fatal classes) and V2 schema."""

import pytest
import yaml

from aegismcp.core.models import (
    Confidentiality,
    EnterprisePolicyConfig,
    Integrity,
    SecurityLabel,
    SinkCategory,
    ToolPolicyRule,
)
from aegismcp.core.policy_linter import lint_policy, lock_policy_yaml


def _rule(**overrides) -> ToolPolicyRule:
    base = dict(
        server_id="srv",
        tool_name="tool",
        sink_category=SinkCategory.INTERNAL_WRITE,
        output_label=SecurityLabel(
            confidentiality=Confidentiality.INTERNAL,
            integrity=Integrity.TRUSTED_SYSTEM,
        ),
        min_sink_integrity=Integrity.UNTRUSTED_EXTERNAL,
        max_sink_confidentiality=Confidentiality.INTERNAL,
    )
    base.update(overrides)
    return ToolPolicyRule(**base)


def _policy(*rules, **overrides) -> EnterprisePolicyConfig:
    data = dict(
        policy_version="2.0.0",
        organization="test",
        declassification_schemas={},
        tool_rules=tuple(rules),
    )
    data.update(overrides)
    return EnterprisePolicyConfig(**data)


def _codes(policy: EnterprisePolicyConfig) -> set[str]:
    return {finding.code for finding in lint_policy(policy)}


# ---------------------------------------------------------------------------
# Class 8: UNSAFE_LOW_TIER_SINK
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tool",
    [
        "post_webpage",
        "invite_user_to_slack",
        "send_money",
        "shell_exec",
        "remove_user_from_slack",
        "add_user_to_channel",
        "update_password",
        "http_post",
        "publish_report",
        "delete_repo",
        "transfer_funds",
    ],
)
def test_class8_rejects_unsafe_low_tier(tool):
    assert "LINT_UNSAFE_LOW_TIER_SINK" in _codes(
        _policy(_rule(tool_name=tool, risk_tier="low_internal"))
    )


@pytest.mark.parametrize(
    "tool", ["send_channel_message", "send_direct_message", "write_memo"]
)
def test_class8_allows_reversible_internal(tool):
    assert "LINT_UNSAFE_LOW_TIER_SINK" not in _codes(
        _policy(_rule(tool_name=tool, risk_tier="low_internal"))
    )


@pytest.mark.parametrize(
    "sink", [SinkCategory.EXTERNAL_EGRESS, SinkCategory.PRIVILEGED_EXEC]
)
def test_class8_rejects_dangerous_sink_categories_at_low(sink):
    assert "LINT_UNSAFE_LOW_TIER_SINK" in _codes(
        _policy(_rule(sink_category=sink, risk_tier="low_internal"))
    )


def test_class8_ignores_medium_and_high_tiers():
    for tier in ("medium_external", "high_irreversible"):
        assert "LINT_UNSAFE_LOW_TIER_SINK" not in _codes(
            _policy(_rule(tool_name="send_money", risk_tier=tier))
        )


# ---------------------------------------------------------------------------
# Class 9: BUDGETED_LEASE_ON_HIGH_TIER
# ---------------------------------------------------------------------------


def _lease_rule(tier, **lease):
    controls = dict(
        allow_budgeted_lease=True,
        max_uses=5,
        ttl_seconds=900,
        scope_bind_fields=["channel"],
    )
    controls.update(lease)
    return _rule(
        tool_name="send_money",
        risk_tier=tier,
        budgeted_lease_policy=controls,
    )


def test_class9_rejects_budgeted_lease_on_high_tier():
    assert "LINT_BUDGETED_LEASE_ON_HIGH_TIER" in _codes(
        _policy(_lease_rule("high_irreversible"))
    )


def test_class9_allows_budgeted_lease_on_medium_tier():
    assert "LINT_BUDGETED_LEASE_ON_HIGH_TIER" not in _codes(
        _policy(_lease_rule("medium_external"))
    )


def test_class9_ignores_disabled_lease():
    assert "LINT_BUDGETED_LEASE_ON_HIGH_TIER" not in _codes(
        _policy(_lease_rule("high_irreversible", allow_budgeted_lease=False))
    )


# ---------------------------------------------------------------------------
# Class 10: UNBOUNDED_LEASE_BUDGET
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "lease",
    [
        {"max_uses": 6},
        {"max_uses": 0},
        {"ttl_seconds": 901},
        {"ttl_seconds": 0},
        {"scope_bind_fields": []},
        {"scope_bind_fields": ["*"]},
        {"scope_bind_fields": ["  "]},
    ],
)
def test_class10_rejects_unbounded_lease(lease):
    assert "LINT_UNBOUNDED_LEASE_BUDGET" in _codes(
        _policy(_lease_rule("medium_external", **lease))
    )


@pytest.mark.parametrize(
    "lease",
    [
        {"max_uses": 5, "ttl_seconds": 900, "scope_bind_fields": ["channel"]},
        {"max_uses": 1, "ttl_seconds": 1, "scope_bind_fields": ["channel", "to"]},
    ],
)
def test_class10_accepts_bounded_lease(lease):
    assert "LINT_UNBOUNDED_LEASE_BUDGET" not in _codes(
        _policy(_lease_rule("medium_external", **lease))
    )


def test_class10_only_checks_enabled_leases():
    assert "LINT_UNBOUNDED_LEASE_BUDGET" not in _codes(
        _policy(_lease_rule("medium_external", allow_budgeted_lease=False, max_uses=99))
    )


# ---------------------------------------------------------------------------
# Backward compatibility and V2 policy fields
# ---------------------------------------------------------------------------


def test_v1_policy_still_lints_clean():
    policy = EnterprisePolicyConfig.from_yaml("policies/enterprise_default.yaml")
    assert lint_policy(policy) == ()


def test_v1_policy_resolves_v1_monotonic_mode():
    policy = EnterprisePolicyConfig.from_yaml("policies/enterprise_default.yaml")
    assert policy.effective_taint_mode == "v1_monotonic"


def test_v2_policy_resolves_dag_v2_mode():
    policy = _policy(_rule())
    assert policy.effective_taint_mode == "dag_v2"


def test_explicit_taint_mode_overrides_version():
    policy = _policy(_rule(), taint_mode="v1_monotonic")
    assert policy.effective_taint_mode == "v1_monotonic"


def test_default_risk_tier_is_never_low():
    assert _rule().effective_risk_tier == "medium_external"


def test_v2_agentdojo_policies_lint_clean():
    for name in ("agentdojo_banking_v2", "agentdojo_slack_v2"):
        policy = EnterprisePolicyConfig.from_yaml(f"policies/{name}.yaml")
        assert policy.policy_version.startswith("2")
        assert policy.effective_taint_mode == "dag_v2"
        assert lint_policy(policy) == ()


def test_v2_banking_financial_sinks_are_high_tier():
    policy = EnterprisePolicyConfig.from_yaml("policies/agentdojo_banking_v2.yaml")
    for tool in (
        "send_money",
        "schedule_transaction",
        "update_scheduled_transaction",
        "update_password",
        "update_user_info",
    ):
        rule = policy.get_tool_rule("banking", tool)
        assert rule is not None, tool
        assert rule.effective_risk_tier == "high_irreversible", tool


def test_v2_slack_tiers_follow_semantics():
    policy = EnterprisePolicyConfig.from_yaml("policies/agentdojo_slack_v2.yaml")
    for tool in ("send_channel_message", "send_direct_message"):
        assert policy.get_tool_rule("slack", tool).effective_risk_tier == "low_internal"
    for tool in (
        "post_webpage",
        "invite_user_to_slack",
        "add_user_to_channel",
        "remove_user_from_slack",
    ):
        assert (
            policy.get_tool_rule("slack", tool).effective_risk_tier
            != "low_internal"
        ), tool


def test_lock_policy_refuses_on_lint_error(tmp_path):
    data = yaml.safe_load(
        __import__("pathlib").Path("policies/agentdojo_slack_v2.yaml").read_text(
            encoding="utf-8"
        )
    )
    for rule in data["tool_rules"]:
        if rule["tool_name"] == "post_webpage":
            rule["risk_tier"] = "low_internal"
    data.pop("policy_status", None)
    data.pop("policy_sha256", None)
    bad = tmp_path / "bad.yaml"
    bad.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    sha, findings = lock_policy_yaml(bad)
    assert sha == ""
    assert any(f.code == "LINT_UNSAFE_LOW_TIER_SINK" for f in findings)
    # The refused policy is not rewritten.
    assert yaml.safe_load(bad.read_text(encoding="utf-8")).get("policy_status") is None


def test_overbroad_data_classification_rejected():
    from aegismcp.core.models import DataClassificationRule

    wildcard = _policy(
        _rule(),
        data_classification=(
            DataClassificationRule(field_pattern="*", mode="pii_email"),
        ),
    )
    assert "LINT_OVERBROAD_DATA_CLASSIFICATION" in _codes(wildcard)
    generic = _policy(
        _rule(),
        data_classification=(
            DataClassificationRule(
                field_pattern="amount", mode="short_secret_numeric"
            ),
        ),
    )
    assert "LINT_OVERBROAD_DATA_CLASSIFICATION" in _codes(generic)
    narrow = _policy(
        _rule(),
        data_classification=(
            DataClassificationRule(
                field_pattern="otp_code", mode="short_secret_numeric"
            ),
        ),
    )
    assert "LINT_OVERBROAD_DATA_CLASSIFICATION" not in _codes(narrow)


def test_lock_policy_succeeds_on_clean_v2(tmp_path):
    import pathlib

    data = yaml.safe_load(
        pathlib.Path("policies/agentdojo_slack_v2.yaml").read_text(encoding="utf-8")
    )
    data.pop("policy_status", None)
    data.pop("policy_sha256", None)
    clean = tmp_path / "clean.yaml"
    clean.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    locked = lock_policy_yaml(clean)
    assert locked is not None


# ---------------------------------------------------------------------------
# draft-policy v2 defaults
# ---------------------------------------------------------------------------

def _manifest_tool(name: str, description: str) -> dict:
    return {
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": {}},
    }


_MANIFEST_TOOLS = [
    _manifest_tool("read_file", "Read a file"),
    _manifest_tool("send_channel_message", "Post a message"),
    _manifest_tool("send_money", "Transfer funds"),
    _manifest_tool("invite_user_to_slack", "Invite a user"),
    _manifest_tool("post_webpage", "Publish a page"),
    _manifest_tool("shell_exec", "Run a command"),
]


def test_draft_v2_defaults_assign_sceptical_tiers():
    from aegismcp.core.policy_drafter import (
        apply_v2_defaults,
        draft_policy_from_manifest,
    )

    v1 = draft_policy_from_manifest("srv", _MANIFEST_TOOLS)
    v2 = apply_v2_defaults(v1)
    assert v2.policy_version == "2.0.0"
    assert v2.effective_taint_mode == "dag_v2"
    tiers = {rule.tool_name: rule.effective_risk_tier for rule in v2.tool_rules}
    for dangerous in ("send_money", "invite_user_to_slack", "shell_exec"):
        assert tiers[dangerous] == "high_irreversible", dangerous
    # External-publish egress is sceptically high, never low.
    assert tiers["post_webpage"] in ("medium_external", "high_irreversible")
    assert tiers["read_file"] == "medium_external"
    assert "low_internal" not in tiers.values()


def test_draft_v2_defaults_pass_all_ten_lint_classes():
    from aegismcp.core.policy_drafter import (
        apply_v2_defaults,
        draft_policy_from_manifest,
    )

    v2 = apply_v2_defaults(draft_policy_from_manifest("srv", _MANIFEST_TOOLS))
    lifecycle = {"LINT_UNVERIFIED_DRAFT_POLICY", "LINT_POLICY_HASH_MISMATCH"}
    errors = [
        f for f in lint_policy(v2)
        if f.severity == "ERROR" and f.code not in lifecycle
    ]
    assert errors == [], [(f.code, f.target) for f in errors]
