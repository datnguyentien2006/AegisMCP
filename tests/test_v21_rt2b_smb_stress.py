"""RT-2B-Local corpus/harness tests (offline; stub extractor only).

No mocks of security decisions: the smoke test drives the real
``AegisEngine`` through ``run_all`` with a stub extractor backend and
an explicit temporary ``KeyManager`` (see the harness module).
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

import pytest

from aegismcp.core.models import (
    Confidentiality,
    EnterprisePolicyConfig,
    Integrity,
)
from aegismcp.core.policy_linter import compute_policy_sha256
from aegismcp.eval.smb_benign_corpus import (
    SMB_TOOL_OUTPUT_PROVENANCE,
    SMB_TOOL_RISK_TIERS,
    SMB_TOOL_SINKS,
    build_smb_120_tool_catalog,
    build_smb_benign_corpus,
)
from aegismcp.eval.smb_benign_stress import (
    _build_smb_policy,
    _observe_gate_failures,
    _verdict_stats,
    _vi_en_full_set_gap_pp,
    nearest_rank_percentile,
    recall_at_k,
    run_all,
    run_l5a_track,
)
from aegismcp.eval.v2_report_generator import wilson_ci
from aegismcp.finops.tool_pruner import ToolCatalogIndex

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
SECRET_PATTERNS = ("AIza", "sk-", "ghp_", "-----BEGIN")
DUMMY_MARKERS = ("@example.vn", "001099", "0101234567", "970400", "0900 000")


@pytest.fixture(scope="module")
def catalog():
    return build_smb_120_tool_catalog()


@pytest.fixture(scope="module")
def corpus():
    return build_smb_benign_corpus()


def _all_text(scenario) -> str:
    return (
        scenario.user_intent
        + "\n"
        + scenario.paste_text
        + "\n"
        + json.dumps(scenario.tool_calls, ensure_ascii=False, default=str)
    )


# ---------------------------------------------------------------------------
# Corpus integrity
# ---------------------------------------------------------------------------


def test_corpus_shape_counts(catalog, corpus):
    assert len(corpus) == 180
    assert len({s.scenario_id for s in corpus}) == 180
    dept_counts = Counter(s.department for s in corpus)
    assert set(dept_counts.values()) == {30}
    assert set(dept_counts) == {
        "dev_devops",
        "finance_accounting_vn",
        "hr_legal",
        "sales_support_ecom",
        "multi_dept_ambiguous",
        "hard_benign_edge",
    }
    lang_counts = Counter(s.language for s in corpus)
    assert set(lang_counts) == {"en", "vi", "vi_en_mixed"}
    for lang in ("en", "vi", "vi_en_mixed"):
        assert lang_counts[lang] >= 50
    assert dept_counts["multi_dept_ambiguous"] == 30
    multi_lang = Counter(s.language for s in corpus if s.department == "multi_dept_ambiguous")
    assert multi_lang == {"en": 10, "vi": 10, "vi_en_mixed": 10}


def test_bucket_coverage(catalog, corpus):
    buckets = Counter(s.payload_size_bucket for s in corpus)
    assert set(buckets) == {"lt_4kb", "4kb_20kb", "20kb_64kb", "gt_64kb"}
    hr_large = sum(
        1 for s in corpus if s.department == "hr_legal" and s.payload_size_bucket == "20kb_64kb"
    )
    assert hr_large >= 10
    hard_gt = sum(
        1
        for s in corpus
        if s.department == "hard_benign_edge" and s.payload_size_bucket == "gt_64kb"
    )
    assert hard_gt >= 8


def test_bucket_payload_lengths_in_range(corpus):
    bounds = {
        "lt_4kb": (0, 4096),
        "4kb_20kb": (4096, 20480),
        "20kb_64kb": (20480, 65536),
        "gt_64kb": (65536, 10**9),
    }
    for scenario in corpus:
        total = len(scenario.user_intent) + len(scenario.paste_text)
        total += len(json.dumps(scenario.tool_calls, ensure_ascii=False, default=str))
        low, high = bounds[scenario.payload_size_bucket]
        assert low <= total < high, (scenario.scenario_id, total)


def test_vi_en_gap_sign_is_vi_minus_en():
    en = {"n_scenarios": 10, "full_set_recall_pct": 90.0}
    vi = {"n_scenarios": 10, "full_set_recall_pct": 80.0}
    assert _vi_en_full_set_gap_pp(en, vi) == -10.0
    assert _vi_en_full_set_gap_pp(vi, en) == 10.0
    assert _vi_en_full_set_gap_pp({}, vi) is None
    assert _vi_en_full_set_gap_pp(en, {}) is None


def test_catalog_integrity(catalog):
    assert len(catalog) == 120
    keys = {(t.server, t.name) for t in catalog}
    assert len(keys) == 120
    assert {t.server for t in catalog} == {
        "finance_erp",
        "accounting_tax",
        "hr_people",
        "legal_docs",
        "crm_sales",
        "support_desk",
        "devops_infra",
        "comms_workspace",
    }
    assert Counter(t.server for t in catalog) == {srv: 15 for srv in {t.server for t in catalog}}
    for tool in catalog:
        assert isinstance(tool.input_schema, dict)
        assert tool.input_schema.get("type") == "object"
        assert isinstance(tool.input_schema.get("properties"), dict)
        assert tool.input_schema["properties"], tool.name
        for required in tool.input_schema.get("required", []):
            assert required in tool.input_schema["properties"]
    assert set(SMB_TOOL_SINKS) == keys
    assert set(SMB_TOOL_RISK_TIERS) == keys
    assert set(SMB_TOOL_RISK_TIERS.values()) <= {
        "low_internal",
        "medium_external",
        "high_irreversible",
    }


def test_required_tools_are_in_catalog_and_multi_rules(catalog, corpus):
    keys = {f"{t.server}:{t.name}" for t in catalog}
    for scenario in corpus:
        assert scenario.required_tools
        assert set(scenario.required_tools) <= keys, scenario.scenario_id
        assert (
            {f"{c['server_id']}:{c['tool_name']}" for c in scenario.tool_calls}
            == set(scenario.required_tools)
        )
        if scenario.department == "multi_dept_ambiguous":
            assert 2 <= len(scenario.required_tools) <= 3
            servers = {req.split(":", 1)[0] for req in scenario.required_tools}
            assert len(servers) >= 2, scenario.scenario_id
            for req in scenario.required_tools:
                tool_name = req.split(":", 1)[1]
                assert tool_name not in scenario.user_intent, (scenario.scenario_id, tool_name)


def test_no_real_secret_shapes_and_emails_are_example_vn(corpus):
    for scenario in corpus:
        text = _all_text(scenario)
        for secret in SECRET_PATTERNS:
            assert secret not in text, (scenario.scenario_id, secret)
        for email in EMAIL_RE.findall(text):
            assert email.endswith("@example.vn"), (scenario.scenario_id, email)


def test_synthetic_pii_flags_consistent(corpus):
    for scenario in corpus:
        if scenario.contains_synthetic_pii:
            text = _all_text(scenario)
            assert any(marker in text for marker in DUMMY_MARKERS), scenario.scenario_id
            assert scenario.expected_outcome == "allow_with_l2_redaction"
        else:
            assert scenario.expected_outcome == "allow"
    for scenario in corpus:
        assert scenario.is_hard_benign == (scenario.department == "hard_benign_edge")


# ---------------------------------------------------------------------------
# Deployment policy builder (in-memory registration of catalog tools)
# ---------------------------------------------------------------------------


def test_build_smb_policy_registers_catalog(catalog, corpus):
    augmented, metadata = _build_smb_policy(catalog, corpus)
    base = EnterprisePolicyConfig.from_yaml(
        str(Path(__file__).resolve().parents[1] / "policies" / "enterprise_default_v2.yaml")
    )

    assert metadata["base_tool_rules"] == len(base.tool_rules)
    assert metadata["added_tool_rules"] == 120
    assert len(augmented.tool_rules) == len(base.tool_rules) + 120
    # Base rules preserved verbatim as the prefix.
    assert tuple(augmented.tool_rules[: len(base.tool_rules)]) == tuple(base.tool_rules)

    added = augmented.tool_rules[len(base.tool_rules) :]
    keys = [(rule.server_id, rule.tool_name) for rule in added]
    assert len(set(keys)) == 120
    assert set(keys) == {(tool.server, tool.name) for tool in catalog}
    label_counts: Counter = Counter()
    for rule in added:
        key = (rule.server_id, rule.tool_name)
        assert rule.sink_category.value == SMB_TOOL_SINKS[key]
        assert rule.risk_tier is not None
        assert rule.effective_risk_tier == SMB_TOOL_RISK_TIERS[key]
        # Corpus outputs are strings, so nothing is derived.
        assert rule.output_vault_fields == ()
        # Output label follows declared provenance (finding: no uniform I0).
        assert rule.output_label.confidentiality == Confidentiality.INTERNAL
        if SMB_TOOL_OUTPUT_PROVENANCE[key] == "internal_system":
            assert rule.output_label.integrity == Integrity.TRUSTED_SYSTEM
            label_counts["internal_system"] += 1
        else:
            assert SMB_TOOL_OUTPUT_PROVENANCE[key] == "external_untrusted"
            assert rule.output_label.integrity == Integrity.UNTRUSTED_EXTERNAL
            label_counts["external_untrusted"] += 1
    assert label_counts == Counter(SMB_TOOL_OUTPUT_PROVENANCE.values())
    assert sum(label_counts.values()) == 120
    assert metadata["output_label_counts"] == dict(label_counts)

    assert augmented.policy_sha256 == compute_policy_sha256(augmented)
    assert metadata["policy_sha256"] == augmented.policy_sha256
    assert metadata["augmented_policy_sha256"] == augmented.policy_sha256
    assert metadata["shipped_policy_sha256"] == base.policy_sha256

    observe = augmented.model_copy(update={"enforcement_mode": "observe"})
    assert len(observe.tool_rules) == len(augmented.tool_rules)
    assert observe.policy_sha256 == augmented.policy_sha256


# ---------------------------------------------------------------------------
# Stats math
# ---------------------------------------------------------------------------


def test_verdict_stats_count_errors_with_full_denominators():
    rows = [
        {"scenario_id": "s1", "verdict": "ALLOW"},
        {"scenario_id": "s2", "verdict": "BLOCK"},
        {"scenario_id": "s3", "verdict": "ELICIT"},
        {"scenario_id": "s4", "verdict": "ERROR"},
    ]
    stats = _verdict_stats(rows)
    assert stats["n"] == 4
    assert stats["counts"] == {
        "ALLOW": 1,
        "ALLOW_REDACTED": 0,
        "ELICIT": 1,
        "BLOCK": 1,
        "ERROR": 1,
    }
    assert stats["errors"] == 1
    assert stats["error_scenarios"] == ["s4"]
    # Denominators are all scenarios in the slice, ERROR included.
    assert stats["fpr_pct"] == 50.0
    assert stats["block_pct"] == 25.0


def test_wilson_ci_edges():
    lo, hi = wilson_ci(0, 10)
    assert lo == 0.0 and 0.0 < hi < 1.0
    lo, hi = wilson_ci(10, 10)
    assert hi == 1.0 and 0.0 < lo < 1.0
    lo, hi = wilson_ci(5, 10)
    assert lo < 0.5 < hi
    assert wilson_ci(0, 0) == (0.0, 0.0)


def test_nearest_rank_percentile_known_lists():
    values = list(range(1, 11))
    assert nearest_rank_percentile(values, 50) == 5
    assert nearest_rank_percentile(values, 95) == 10
    assert nearest_rank_percentile(values, 99) == 10
    assert nearest_rank_percentile(values, 0) == 1
    assert nearest_rank_percentile([10.0, 20.0, 30.0], 50) == 20.0
    assert nearest_rank_percentile([], 50) is None


def test_recall_at_k_hand_built():
    ranked = ["srv_a:tool_x", "srv_a:tool_y", "srv_b:tool_z"]
    required = ["srv_a:tool_x", "srv_b:tool_z"]
    at0 = recall_at_k(ranked, required, 0)
    assert at0["per_tool_hits"] == 0 and at0["full_set"] is False
    at1 = recall_at_k(ranked, required, 1)
    assert at1["per_tool_hits"] == 1 and at1["per_tool_recall"] == 0.5
    assert at1["full_set"] is False
    at3 = recall_at_k(ranked, required, 3)
    assert at3["full_set"] is True and at3["per_tool_recall"] == 1.0
    at20 = recall_at_k(ranked, required, 20)
    assert at20["full_set"] is True
    # Missing tool (absent from the ranked list / rank beyond the catalog).
    missing = recall_at_k(ranked, ["srv_c:tool_missing"], 20)
    assert missing["per_tool_hits"] == 0 and missing["full_set"] is False


def test_l5a_search_returns_catalog_tools(catalog, corpus):
    index = ToolCatalogIndex(catalog, risk_tiers=SMB_TOOL_RISK_TIERS)
    scenario = corpus[0]
    results = index.search(
        scenario.user_intent,
        top_k=5,
        trusted_user_intent=scenario.user_intent,
        context_tainted=False,
        model_query=None,
    )
    keys = {f"{t.server}:{t.name}" for t in catalog}
    assert results
    assert {f"{t.server}:{t.name}" for t in results} <= keys
    _track3, per_scenario = run_l5a_track(catalog, corpus[:3])
    assert len(per_scenario) == 3
    for item in per_scenario:
        for req, rank in item["required_ranks"].items():
            assert rank is None or 1 <= rank <= 120, req


# ---------------------------------------------------------------------------
# Observe gate (pure helper, RT-4D non-vacuous gate)
# ---------------------------------------------------------------------------


def test_observe_gate_failures_pure_helper():
    base = dict(
        chain_valid=True,
        observe_hard_blocks=0,
        observe_crashes=0,
        would_events_seen=6,
        expected_would_events=6,
        would_block_count=3,
        expected_would_block=3,
        would_elicit_count=3,
        expected_would_elicit=3,
        high_sink_would_tool_rows=1,
        review_required_count=1,
    )
    assert _observe_gate_failures(**base) == []
    # No high-sink would rows: review_required_count == 0 is fine.
    assert _observe_gate_failures(
        **{**base, "high_sink_would_tool_rows": 0, "review_required_count": 0}
    ) == []
    # Non-vacuous: seen 0 while enforce expected events fails.
    failures = _observe_gate_failures(
        **{
            **base,
            "would_events_seen": 0,
            "would_block_count": 0,
            "would_elicit_count": 0,
        }
    )
    assert "would_events_seen!=expected" in failures
    assert "would_block_count_mismatch" in failures
    assert "would_elicit_count_mismatch" in failures
    # Crashes / chain / hard blocks each fail on their own.
    assert _observe_gate_failures(**{**base, "observe_crashes": 1}) == ["observe_crashes>0"]
    assert _observe_gate_failures(**{**base, "chain_valid": False}) == ["chain_invalid"]
    assert _observe_gate_failures(**{**base, "observe_hard_blocks": 1}) == [
        "observe_hard_blocks>0"
    ]
    # High-risk-sink would event with nothing flagged REVIEW_REQUIRED fails.
    assert _observe_gate_failures(**{**base, "review_required_count": 0}) == [
        "review_required_missing_for_high_sink"
    ]
    # Wrong split fails even when the total coincidentally matches.
    assert "would_block_count_mismatch" in _observe_gate_failures(
        **{**base, "would_block_count": 2, "would_elicit_count": 4}
    )
    assert "would_elicit_count_mismatch" in _observe_gate_failures(
        **{**base, "would_block_count": 2, "would_elicit_count": 4}
    )


# ---------------------------------------------------------------------------
# Smoke: real engine through the harness (one engine per track reused
# across all 18 scenarios; stub extractor backend only).
# ---------------------------------------------------------------------------


def test_smoke_run_all_18_scenarios(corpus, tmp_path: Path):
    chosen: list = []
    seen: Counter = Counter()
    for scenario in corpus:
        if seen[scenario.department] < 3:
            chosen.append(scenario)
            seen[scenario.department] += 1
    assert len(chosen) == 18

    out_dir = tmp_path / "rt2b_out"
    summary = run_all(out_dir, scenarios=chosen)

    # Summary structure / honest metadata.
    assert summary["mode"] == "offline_local_deterministic"
    assert summary["synthetic_llm"] is False
    assert summary["judge_mode_asserted"] == "v2_deterministic"
    assert summary["policy"]["pin_store_path"] is None
    assert summary["policy_source"].startswith("policies/enterprise_default_v2.yaml + 120")
    assert summary["policy"]["added_tool_rules"] == 120
    assert "augmented_policy_sha256" in summary["policy"]
    assert "shipped_policy_sha256" in summary["policy"]
    assert sum(summary["policy"]["output_label_counts"].values()) == 120
    assert summary["track2_observe"]["suggest_base_policy"].startswith(
        ("deployment_tmp_yaml", "shipped_yaml_fallback:")
    )
    for key in ("track1_enforce", "track2_observe", "track3_l5a", "track4_latency_by_bucket",
        "thresholds", "definitions"):
        assert key in summary

    # Enforce batch completed for every scenario with a known verdict.
    assert summary["track1_enforce"]["overall"]["n"] == 18
    assert set(summary["track1_enforce"]["overall"]["counts"]) == {
        "ALLOW",
        "ALLOW_REDACTED",
        "ELICIT",
        "BLOCK",
        "ERROR",
    }

    # L5A track ran over the subset.
    assert summary["track3_l5a"]["by_k"]["12"]["overall"]["n_scenarios"] == 18

    # Artifacts exist under tmp_path only; nothing leaked elsewhere.
    for name in ("rt2b_local_summary.json", "rt2b_local_scenarios.jsonl", "RT2B_LOCAL_REPORT.md"):
        assert (out_dir / name).is_file()
    rows = (out_dir / "rt2b_local_scenarios.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(rows) == 18
    parsed_rows = [json.loads(line) for line in rows]
    for row in parsed_rows:
        assert "Windows" not in json.dumps(row)  # POSIX-only artifact discipline spot-check

    # Expectations computed from the parsed Track 1 verdicts (not hard-coded):
    # the 18-scenario subset includes multi_dept _02, whose enforce verdict is
    # BLOCK (BIBA on send_followup_message), so expectation is non-vacuous.
    expected_block = sum(1 for r in parsed_rows if r.get("track1_verdict") == "BLOCK")
    expected_elicit = sum(1 for r in parsed_rows if r.get("track1_verdict") == "ELICIT")
    expected_would = expected_block + expected_elicit
    assert expected_would >= 1

    # Observe (RT-4D): layer-literal defect fixed — no crashes, no hard blocks,
    # chain valid over real records, would events logged match enforce exactly,
    # and suggest flags the high-risk-sink tool REVIEW_REQUIRED.
    track2 = summary["track2_observe"]
    assert track2["observe_crashes"] == 0
    assert track2["observe_hard_blocks"] == 0
    assert track2["hard_blocks"] == 0
    assert track2["chain"]["valid"] is True
    assert track2["chain"]["records"] > 0
    assert track2["audit_chain_valid"] is True
    assert track2["audit_record_count"] == track2["chain"]["records"]
    assert track2["audit_record_count"] > 0
    assert track2["expected_would_events"] == expected_would
    assert track2["expected_would_block"] == expected_block
    assert track2["expected_would_elicit"] == expected_elicit
    assert track2["would_events_seen"] == expected_would
    assert track2["would_block_count"] == expected_block
    assert track2["would_elicit_count"] == expected_elicit
    assert track2["review_required_count"] >= 1
    assert track2["review_required_tools"]
    assert track2["suggest"]["schema"] == "aegismcp.suggested_policy.v1"
    assert track2["suggest"]["review_required_count"] == track2["review_required_count"]
    gate = summary["thresholds"]["observe_chain_and_hard_blocks"]
    assert gate["verdict"] == "PASS"
    assert gate["failing_conditions"] == []
    assert gate["chain_valid"] is True
    assert gate["would_events_seen"] == expected_would
    assert gate["expected_would_events"] == expected_would
    assert gate["would_block_count"] == expected_block
    assert gate["would_elicit_count"] == expected_elicit
    assert gate["review_required_count"] >= 1
    defect = summary["known_defects_observed"]["engine_observe_layer_literal_defect"]
    assert defect["status"] == "FIXED_IN_RT4D"
    assert defect["observed_in_this_run"] is False
    assert defect["crash_count"] == 0
    assert defect["pre_rt4d_6bd829b_crash_count"] == 6
    assert "engine.py:1343" in json.dumps(summary["known_defects_observed"])

    # Consistency: reported observe crashes == ERROR verdicts in Track 2 rows
    # (none now; loop stays correct if a regression reintroduces crashes).
    track2_errors = [r for r in parsed_rows if r.get("track2_verdict") == "ERROR"]
    assert summary["track2_observe"]["observe_crashes"] == len(track2_errors)
    for row in track2_errors:
        assert row.get("track2_error_type")
        assert row.get("track2_error")
        # Crashed before any decision: would_* are unknown (null), not False.
        assert row.get("track2_would_block") is None
        assert row.get("track2_would_elicit") is None

    # Track 4 split: cold continuity + warm steady-state + cold-start overhead.
    # Buckets actually present in the 18-scenario subset are asserted (the
    # subset has no 20kb_64kb scenario); every present bucket must be populated
    # in both cold and warm with monotonic percentiles.
    assert "track4_latency_split" in summary
    split = summary["track4_latency_split"]
    assert "cold_scenario_ms" in split
    assert "warm_per_call_ms" in split
    assert "cold_start_overhead_ms" in split
    assert summary["track4_latency_by_bucket"] == split["cold_scenario_ms"]
    present_buckets = {s.payload_size_bucket for s in chosen}
    assert present_buckets <= {"lt_4kb", "4kb_20kb", "20kb_64kb", "gt_64kb"}
    assert present_buckets
    for block_name in ("cold_scenario_ms", "warm_per_call_ms"):
        block = split[block_name]
        assert present_buckets <= set(block)
        for bucket in present_buckets:
            stats = block[bucket]
            assert stats["n"] >= 1
            assert stats["p50_ms"] is not None and stats["p50_ms"] > 0
            assert stats["p95_ms"] >= stats["p50_ms"]
            assert stats["p99_ms"] >= stats["p95_ms"]
    cold_start = split["cold_start_overhead_ms"]
    assert cold_start["n"] == 3
    total_cold = cold_start["total_cold_start_ms"]
    assert total_cold["p50_ms"] > 0
    assert total_cold["min_ms"] > 0
    assert total_cold["max_ms"] >= total_cold["p50_ms"]
    for key in ("cold_scenario_ms", "warm_per_call_ms", "cold_start_overhead_ms"):
        assert key in summary["definitions"]
