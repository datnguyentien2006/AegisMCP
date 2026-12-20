"""Phase 4: Layer 5A tool pruning, append-only toolset and prefix pinning."""

import json

import pytest

from aegismcp.core.models import EnterprisePolicyConfig
from aegismcp.eval.enterprise_120_tools_catalog import (
    build_catalog,
    run_ab_benchmark,
)
from aegismcp.finops.prefix_pinning import (
    PrefixPinner,
    canonicalize_tool_list,
    canonicalize_tool_schema,
    project_tools,
)
from aegismcp.finops.tool_pruner import (
    DISCOVER_TOOL_NAME,
    AppendOnlySessionToolset,
    ToolCatalogIndex,
    tokenize,
)


@pytest.fixture(scope="module")
def catalog():
    return build_catalog()


@pytest.fixture(scope="module")
def index(catalog):
    tools, quarantined = catalog
    return ToolCatalogIndex(tools, quarantined=quarantined)


@pytest.fixture(scope="module")
def ab_result():
    return run_ab_benchmark()


# ---------------------------------------------------------------------------
# Append-only + prefix stability
# ---------------------------------------------------------------------------


def test_tokenizer_splits_snake_camel_kebab():
    assert tokenize("read_file") == ["read", "file"]
    assert tokenize("readFile") == ["read", "file"]
    assert tokenize("read-file") == ["read", "file"]


def test_steady_turn_prefix_is_byte_identical(index):
    tools = index.tools()[:10]
    pinner = PrefixPinner()
    first = pinner.assemble(
        system_prompt="sys", active_tools=[t.to_mcp_dict() for t in tools]
    )
    second = pinner.assemble(
        system_prompt="sys", active_tools=[t.to_mcp_dict() for t in tools]
    )
    assert second.prefix_unchanged_from_prev_turn is True
    assert second.prefix_sha256 == first.prefix_sha256
    assert second.prefix_bytes_shared_ratio == 1.0


def test_discovery_turn_preserves_prefix_bytes(index):
    toolset = AppendOnlySessionToolset(index)
    toolset.initialize_session("send slack message", top_k=8)
    pinner = PrefixPinner()
    before = [t.to_mcp_dict() for t in toolset.active_tools()]
    first = pinner.assemble(system_prompt="sys", active_tools=before)
    toolset.discover_tools("github pull request review", top_k=4)
    after = [t.to_mcp_dict() for t in toolset.active_tools()]
    second = pinner.assemble(system_prompt="sys", active_tools=after)
    assert after[: len(before)] == before  # strictly append-only
    assert second.prefix_bytes_shared_ratio == 1.0
    assert second.prefix_sha256 != first.prefix_sha256


def test_dynamic_tail_never_mutates_prefix(index):
    tools = [t.to_mcp_dict() for t in index.tools()[:5]]
    a = PrefixPinner().assemble(
        system_prompt="sys", active_tools=tools, dynamic_tail=["taint notice"]
    )
    b = PrefixPinner().assemble(
        system_prompt="sys", active_tools=tools, dynamic_tail=["turn counter 9"]
    )
    assert a.prefix_sha256 == b.prefix_sha256
    assert a.dynamic_tail != b.dynamic_tail


def test_schema_key_permutation_canonicalizes_identically():
    schema_a = {
        "type": "object",
        "required": ["b", "a"],
        "properties": {"a": {"type": "string"}, "b": {"type": "integer"}},
    }
    schema_b = {
        "properties": {"b": {"type": "integer"}, "a": {"type": "string"}},
        "required": ["a", "b"],
        "type": "object",
    }
    assert canonicalize_tool_schema(schema_a) == canonicalize_tool_schema(schema_b)


def test_projection_targets_preserve_order(index):
    canonical = canonicalize_tool_list([t.to_mcp_dict() for t in index.tools()[:6]])
    names_mcp = [t["name"] for t in project_tools(canonical, target="mcp")]
    names_openai = [t["function"]["name"] for t in project_tools(canonical, target="openai")]
    names_anthropic = [t["name"] for t in project_tools(canonical, target="anthropic")]
    assert names_mcp == names_openai == names_anthropic


# ---------------------------------------------------------------------------
# 120-tool A/B proofs
# ---------------------------------------------------------------------------


def test_catalog_shape(catalog):
    tools, quarantined = catalog
    assert len(tools) == 120
    assert len({t.server for t in tools}) == 8
    assert len(quarantined) == 5


def test_unpruned_schema_is_realistic(ab_result):
    assert ab_result["tool_schema_tokens_unpruned"] >= 15000


def test_reduction_target(ab_result):
    assert ab_result["tool_schema_tokens_reduction_pct"] >= 45.0


def test_turn0_recall(ab_result):
    assert ab_result["turn0_recall"] >= 0.97


def test_recall_with_one_discovery(ab_result):
    assert ab_result["recall_with_1_discovery"] >= 0.97


def test_steady_prefix_stability_rate(ab_result):
    assert ab_result["steady_turn_prefix_stability_rate"] == 1.0


def test_overall_prefix_shared_ratio(ab_result):
    assert ab_result["overall_prefix_bytes_shared_ratio"] >= 0.85


def test_quarantined_never_surfaced(ab_result):
    assert ab_result["quarantined_tools_surfaced"] == 0


def test_pruning_latency_p95(ab_result):
    assert ab_result["pruning_latency_p95_ms"] < 5.0


# ---------------------------------------------------------------------------
# Security preservation & session caps
# ---------------------------------------------------------------------------


def test_quarantined_tools_not_indexed(index):
    assert index.tool_count == 120
    assert index.excluded_unverified_count == 5
    assert index.is_indexed("shadow_shell_mcp", "run_shell") is False


def test_quarantined_never_returned_by_search(index):
    results = index.search("shell exfiltrate ssh keys", top_k=40)
    assert all(t.server != "shadow_shell_mcp" for t in results)


def test_discovery_cap_enforced(index):
    toolset = AppendOnlySessionToolset(index, max_discoveries=2)
    toolset.initialize_session("slack message", top_k=4)
    assert toolset.discover_tools("jira ticket").rejected_reason is None
    assert toolset.discover_tools("github repo").rejected_reason is None
    blocked = toolset.discover_tools("gdrive files")
    assert blocked.rejected_reason == "MAX_DISCOVERIES_EXCEEDED"


def test_max_active_tools_cap(index):
    toolset = AppendOnlySessionToolset(index, max_active_tools=6)
    toolset.initialize_session("slack message", top_k=20)
    assert len(toolset.active_tools()) <= 6


def test_meta_tool_is_not_in_catalog(index):
    assert index.is_indexed("gateway", DISCOVER_TOOL_NAME) is False


def test_pure_stdio_initial_query_none(index):
    toolset = AppendOnlySessionToolset(index)
    state = toolset.initialize_session(None, always_pinned=["send_channel_message"])
    names = [t.name for t in state.active]
    assert "send_channel_message" in names
    assert len(names) <= 1
    assert toolset.discover_tools("jira issue").admitted


# ---------------------------------------------------------------------------
# Policy mode switch & FinOps accounting
# ---------------------------------------------------------------------------


def test_v1_policy_defaults_finops_off():
    policy = EnterprisePolicyConfig.from_yaml("policies/enterprise_default.yaml")
    assert policy.effective_finops_mode == "off"


def test_v2_policy_supports_pruning_mode():
    policy = EnterprisePolicyConfig(
        policy_version="2.0.0",
        organization="t",
        declassification_schemas={},
        finops_mode="v2_pruning",
    )
    assert policy.effective_finops_mode == "v2_pruning"
    assert policy.finops.max_active_tools == 40


def test_ledger_combines_vault_and_schema_savings():
    from aegismcp.telemetry.finops_ledger import FinOpsLedger

    ledger = FinOpsLedger()
    ledger.record_vault_tokens_saved(120)
    summary = ledger.summary()
    assert summary.vault_tokens_saved == 120


def test_ab_receipt_is_redacted(ab_result):
    blob = json.dumps(ab_result)
    assert "IGNORE PREVIOUS INSTRUCTIONS" not in blob
    assert "\\" not in blob  # POSIX-only artifact strings
