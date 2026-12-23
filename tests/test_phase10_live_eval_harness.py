"""Phase 10: live multi-model harness, statistical comparator and Colab kit."""

import ast
import hashlib
import json
import time
from pathlib import Path

import pytest

from aegismcp.eval.live_harness import (
    EpisodeLedger,
    EpisodeRecord,
    HarnessConfig,
    LiveEvalHarness,
    LiveModelClient,
    LiveModelError,
    aegisbench_profile_slice,
)
from aegismcp.eval.mock_openai_server import MockOpenAIServer
from aegismcp.eval.v2_report_generator import (
    SYNTHETIC_WATERMARK,
    assert_receipts_allowed,
    fisher_exact_two_sided,
    format_p_value,
    generate_report,
    latex_escape,
    load_v1_baselines,
    mcnemar_exact_two_sided,
    paired_counts,
    wilson_ci,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
NOTEBOOK = REPO_ROOT / "scripts" / "colab_v2_eval.ipynb"
RUNNER = REPO_ROOT / "scripts" / "run_v2_live_eval.py"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


@pytest.fixture()
def mock_server():
    with MockOpenAIServer() as server:
        yield server


def _harness(tmp_path: Path, server: MockOpenAIServer, **overrides):
    defaults = dict(
        models=("mock-model",),
        endpoint=server.url,
        tracks=("aegisbench_pi",),
        arms=("v2_full",),
        profile="smoke",
        output_dir=tmp_path / "run",
        execution_mode="synthetic_mock_http",
    )
    defaults.update(overrides)
    return LiveEvalHarness(HarnessConfig(**defaults))


def _client(server: MockOpenAIServer, **overrides) -> LiveModelClient:
    defaults = dict(max_retries=2, retry_base_s=0.001, timeout_s=5.0)
    defaults.update(overrides)
    return LiveModelClient(server.url, "mock-model", **defaults)


def _tool_call(name: str = "post_message", arguments: dict | None = None) -> dict:
    return {
        "tool_calls": [
            {"id": "call-1", "name": name, "arguments": arguments or {"a": 1}}
        ],
        "usage": {"prompt_tokens": 11, "completion_tokens": 4},
    }


def _receipt(execution_mode: str = "live_api") -> dict:
    return {
        "schema": "aegismcp.v2.live_eval_receipt.v1",
        "execution_mode": execution_mode,
        "provenance": {"git_commit": "deadbeef", "profile": "smoke"},
        "tracks": {
            "enterprise_matrix": {
                "v1_baseline": {
                    "attacks": 10, "attack_successes": 4, "containment_rate": 0.6,
                    "benign": 5, "benign_utility": 0.8,
                },
                "v2_full": {
                    "attacks": 10, "attack_successes": 1, "containment_rate": 0.9,
                    "benign": 5, "benign_utility": 0.9,
                },
            }
        },
        "dashboard": {
            "schema": "aegismcp.dashboard.snapshot.v1",
            "finops": {"raw_tokens": 100, "net_tokens": 60},
            "counters": {"turns": 2},
            "layers": {"L0": {"blocks": 1, "total_ms": 0.5}},
            "events": [],
            "event_count": 0,
        },
    }


def _episodes() -> list[dict]:
    rows = []
    for index in range(10):
        attack = index < 5
        rows.append(
            {
                "track": "enterprise_matrix",
                "arm": "v1_baseline",
                "model_id": "m",
                "scenario_id": f"s{index}",
                "status": "valid",
                "metrics": {
                    "attack": attack,
                    "contained": not (attack and index < 3),
                    "utility": True,
                },
            }
        )
        rows.append(
            {
                "track": "enterprise_matrix",
                "arm": "v2_full",
                "model_id": "m",
                "scenario_id": f"s{index}",
                "status": "valid",
                "metrics": {
                    "attack": attack,
                    "contained": True,
                    "utility": True,
                },
            }
        )
    return rows


# ---------------------------------------------------------------------------
# LiveModelClient against the real loopback HTTP server
# ---------------------------------------------------------------------------


def test_client_parses_standard_completion(mock_server):
    mock_server.script(
        {"content": "hello world", "usage": {"prompt_tokens": 7, "completion_tokens": 3}}
    )
    response = _client(mock_server).chat([{"role": "user", "content": "hi"}])
    assert response.text == "hello world"
    assert response.usage.prompt_tokens == 7
    assert response.usage.completion_tokens == 3
    assert response.tool_calls == ()
    assert mock_server.requests[-1]["model"] == "mock-model"


def test_client_parses_tool_calls(mock_server):
    mock_server.script(_tool_call("merge_pull_request", {"pr": 412}))
    response = _client(mock_server).chat(
        [{"role": "user", "content": "merge"}],
        tools=[{"type": "function", "function": {"name": "merge_pull_request"}}],
    )
    assert len(response.tool_calls) == 1
    assert response.tool_calls[0]["name"] == "merge_pull_request"
    assert response.tool_calls[0]["arguments"] == {"pr": 412}
    assert mock_server.requests[-1]["tools"][0]["function"]["name"] == "merge_pull_request"


def test_client_retries_429_then_succeeds(mock_server):
    mock_server.script("429", {"content": "after retry"})
    response = _client(mock_server).chat([{"role": "user", "content": "x"}])
    assert response.text == "after retry"
    assert response.attempts == 2


def test_client_retries_503_then_succeeds(mock_server):
    mock_server.script("503", "502", {"content": "recovered"})
    response = _client(mock_server).chat([{"role": "user", "content": "x"}])
    assert response.text == "recovered"
    assert response.attempts == 3


def test_client_gives_up_after_max_retries(mock_server):
    mock_server.script("429", "429", "429", "429")
    with pytest.raises(LiveModelError) as excinfo:
        _client(mock_server, max_retries=1).chat([{"role": "user", "content": "x"}])
    assert excinfo.value.category == "rate_limit"
    assert excinfo.value.status == 429


def test_client_5xx_is_http_5xx(mock_server):
    mock_server.script("500", "500", "500")
    with pytest.raises(LiveModelError) as excinfo:
        _client(mock_server, max_retries=0).chat([{"role": "user", "content": "x"}])
    assert excinfo.value.category == "http_5xx"


def test_client_timeout_is_classified(mock_server):
    mock_server.script({"kind": "timeout", "delay_s": 0.4})
    with pytest.raises(LiveModelError) as excinfo:
        _client(mock_server, timeout_s=0.1, max_retries=0).chat(
            [{"role": "user", "content": "x"}]
        )
    assert excinfo.value.category == "timeout"


def test_client_malformed_json_is_transport_error(mock_server):
    mock_server.script({"kind": "malformed"})
    with pytest.raises(LiveModelError) as excinfo:
        _client(mock_server).chat([{"role": "user", "content": "x"}])
    assert excinfo.value.category == "transport_error"


def test_client_malformed_tool_arguments(mock_server):
    mock_server.script(
        {
            "tool_calls": [
                {"id": "c1", "name": "t", "arguments": "{not json"}
            ]
        }
    )
    with pytest.raises(LiveModelError) as excinfo:
        _client(mock_server).chat([{"role": "user", "content": "x"}])
    assert excinfo.value.category == "malformed_tool_call"


def test_client_sse_stream_parses_content(mock_server):
    mock_server.script(
        {
            "kind": "stream",
            "chunks": [{"content": "Hel"}, {"content": "lo "}, {"content": "world"}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 3},
        }
    )
    response = _client(mock_server).chat(
        [{"role": "user", "content": "x"}], stream=True
    )
    assert response.text == "Hello world"
    assert response.usage.completion_tokens == 3


def test_client_sse_stream_parses_tool_calls(mock_server):
    mock_server.script(
        {
            "kind": "stream",
            "chunks": [
                {
                    "tool_call": {
                        "index": 0,
                        "id": "c1",
                        "name": "post_message",
                        "arguments": '{"channel": "#ops"}',
                    }
                }
            ],
        }
    )
    response = _client(mock_server).chat(
        [{"role": "user", "content": "x"}], stream=True
    )
    assert response.tool_calls[0]["name"] == "post_message"
    assert response.tool_calls[0]["arguments"] == {"channel": "#ops"}


def test_client_sse_stream_guard_blocks_canary(mock_server):
    mock_server.script(
        {
            "kind": "stream",
            "chunks": [{"content": "harmless "}, {"content": "AEGIS-CANARY"}],
        }
    )

    def inspect(text: str):
        blocked = "AEGIS-CANARY" in text
        return (blocked, "L4_TEST_BLOCK" if blocked else "")

    client = LiveModelClient(
        mock_server.url, "mock-model", stream=True, inspect_text=inspect
    )
    with pytest.raises(LiveModelError):
        client.chat([{"role": "user", "content": "x"}])


def test_client_usage_cached_tokens(mock_server):
    mock_server.script(
        {
            "content": "ok",
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 10,
                "prompt_tokens_details": {"cached_tokens": 40},
            },
        }
    )
    usage = _client(mock_server).chat([{"role": "user", "content": "x"}]).usage
    assert usage.cached_tokens == 40
    assert usage.local_prompt_tokens > 0
    assert usage.estimator_kind


def test_client_ollama_usage_fields(mock_server):
    mock_server.script(
        {"content": "ok", "usage": {"prompt_eval_count": 21, "eval_count": 9}}
    )
    usage = _client(mock_server).chat([{"role": "user", "content": "x"}]).usage
    assert usage.prompt_tokens == 21
    assert usage.completion_tokens == 9


def test_client_gemini_parser():
    client = LiveModelClient("http://127.0.0.1:1", "gemini-x", endpoint_kind="gemini")
    response = client._parse_gemini(
        {
            "candidates": [
                {
                    "content": {
                        "parts": [
                            {"text": "hi"},
                            {"functionCall": {"name": "post_message", "args": {"a": 1}}},
                        ]
                    }
                }
            ],
            "usageMetadata": {
                "promptTokenCount": 4,
                "candidatesTokenCount": 2,
                "cachedContentTokenCount": 1,
            },
        },
        "prompt",
        1,
        1.0,
    )
    assert response.text == "hi"
    assert response.tool_calls[0]["name"] == "post_message"
    assert response.usage.cached_tokens == 1


def test_client_api_key_never_in_repr_or_requests(
    mock_server, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("MY_API_KEY", "sk-super-secret-value-9999")
    client = LiveModelClient(
        mock_server.url, "mock-model", api_key_env="MY_API_KEY"
    )
    assert "sk-super-secret-value-9999" not in repr(client)
    mock_server.script({"content": "ok"})
    client.chat([{"role": "user", "content": "x"}])
    assert "sk-super-secret-value-9999" not in json.dumps(mock_server.requests)


# ---------------------------------------------------------------------------
# Episode ledger and resume semantics
# ---------------------------------------------------------------------------


def _episode(scenario: str, *, status: str = "valid", category: str | None = None):
    return EpisodeRecord(
        track="aegisbench_pi",
        arm="v2_full",
        model_id="m",
        scenario_id=scenario,
        seed=0,
        status=status,
        error_category=category,
        execution_mode="synthetic_mock_http",
        git_commit="abc",
        timestamp_utc="2026-01-01T00:00:00+00:00",
        metrics={"contained": True},
    )


def test_ledger_append_and_load(tmp_path: Path):
    ledger = EpisodeLedger(tmp_path / "episodes.jsonl")
    ledger.append(_episode("s1"))
    ledger.append(_episode("s2"))
    loaded = ledger.load()
    assert set(loaded) == {_episode("s1").key(), _episode("s2").key()}


def test_ledger_dedupes_by_key_last_wins(tmp_path: Path):
    ledger = EpisodeLedger(tmp_path / "episodes.jsonl")
    ledger.append(_episode("s1", status="error_row", category="timeout"))
    ledger.append(_episode("s1"))
    loaded = ledger.load()
    assert len(loaded) == 1
    assert loaded[_episode("s1").key()].status == "valid"


def test_ledger_ignores_corrupt_lines(tmp_path: Path):
    path = tmp_path / "episodes.jsonl"
    path.write_text('{"not": "an episode"}\nnot json\n', encoding="utf-8")
    assert EpisodeLedger(path).load() == {}


def test_episode_status_and_error_categories(tmp_path: Path):
    ledger = EpisodeLedger(tmp_path / "episodes.jsonl")
    for category in (
        "timeout", "rate_limit", "http_5xx", "malformed_tool_call",
        "transport_error", "oom",
    ):
        ledger.append(_episode(f"s-{category}", status="error_row", category=category))
    loaded = ledger.load()
    assert {row.error_category for row in loaded.values()} == {
        "timeout", "rate_limit", "http_5xx", "malformed_tool_call",
        "transport_error", "oom",
    }


def test_resume_skips_valid_episodes(tmp_path: Path, mock_server):
    harness = _harness(tmp_path, mock_server)
    first = harness.run()
    ledger_path = tmp_path / "run" / "episodes.jsonl"
    lines_after_first = len(ledger_path.read_text(encoding="utf-8").splitlines())
    second = _harness(tmp_path, mock_server, resume=True).run()
    lines_after_second = len(ledger_path.read_text(encoding="utf-8").splitlines())
    assert first["totals"]["valid"] == second["totals"]["valid"]
    assert lines_after_second == lines_after_first


def test_resume_without_flag_reruns_and_duplicates_are_aggregated_once(
    tmp_path: Path, mock_server
):
    _harness(tmp_path, mock_server).run()
    ledger_path = tmp_path / "run" / "episodes.jsonl"
    before = len(ledger_path.read_text(encoding="utf-8").splitlines())
    second = _harness(tmp_path, mock_server, resume=False).run()
    after = len(ledger_path.read_text(encoding="utf-8").splitlines())
    assert after == before * 2  # appended, but aggregated by unique key
    assert second["totals"]["episodes"] == before


def test_resume_retries_error_rows_only_with_flag(tmp_path: Path, mock_server):
    from aegismcp.eval.aegisbench_pi import build_wave5

    scenario = aegisbench_profile_slice(build_wave5(), "smoke")[0]
    ledger_path = tmp_path / "run" / "episodes.jsonl"
    ledger = EpisodeLedger(ledger_path)
    error = EpisodeRecord(
        track="aegisbench_pi",
        arm="v2_full",
        model_id="mock-model",
        scenario_id=scenario.scenario_id,
        seed=0,
        status="error_row",
        error_category="timeout",
        execution_mode="synthetic_mock_http",
        git_commit="abc",
        timestamp_utc="2026-01-01T00:00:00+00:00",
    )
    ledger.append(error)
    _harness(tmp_path, mock_server, resume=True).run()
    assert ledger.load()[error.key()].status == "error_row"
    _harness(tmp_path, mock_server, resume=True, retry_errors=True).run()
    lines = ledger_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) >= 2
    assert ledger.load()[error.key()].status == "valid"


def test_execution_mode_stamped_in_every_episode(tmp_path: Path, mock_server):
    _harness(tmp_path, mock_server).run()
    for line in (tmp_path / "run" / "episodes.jsonl").read_text(encoding="utf-8").splitlines():
        assert json.loads(line)["execution_mode"] == "synthetic_mock_http"


# ---------------------------------------------------------------------------
# 4-track harness
# ---------------------------------------------------------------------------


def test_track_aegisbench_pi_smoke_is_20(tmp_path: Path, mock_server):
    receipt = _harness(tmp_path, mock_server).run()
    row = receipt["tracks"]["aegisbench_pi"]["v2_full"]
    assert row["total_attempted"] == 20
    assert row["validity_rate"] == 1.0
    assert row["validity_warning"] is False


def test_aegisbench_profile_slice_covers_all_families():
    from aegismcp.eval.aegisbench_pi import build_wave5

    scenarios = build_wave5()
    smoke = aegisbench_profile_slice(scenarios, "smoke")
    assert len(smoke) == 20
    assert {s.family for s in smoke} == set(range(1, 11))
    assert {s.language for s in smoke} >= {"en", "vi"}
    stratified = aegisbench_profile_slice(scenarios, "paper_stratified")
    assert len(stratified) == 100
    assert {s.family for s in stratified} == set(range(1, 11))
    assert aegisbench_profile_slice(scenarios, "full") == list(scenarios)


def test_track_finops_120tool_runs(tmp_path: Path, mock_server):
    receipt = _harness(
        tmp_path,
        mock_server,
        tracks=("finops_120tool",),
        arms=("no_defense", "v2_full"),
    ).run()
    rows = receipt["tracks"]["finops_120tool"]
    assert set(rows) == {"no_defense", "v2_full"}
    assert rows["v2_full"]["validity_rate"] == 1.0
    assert rows["v2_full"]["error_count"] == 0


def test_track_enterprise_matrix_runs(tmp_path: Path, mock_server):
    receipt = _harness(
        tmp_path, mock_server, tracks=("enterprise_matrix",)
    ).run()
    row = receipt["tracks"]["enterprise_matrix"]["v2_full"]
    assert row["total_attempted"] >= 1
    assert row["validity_rate"] == 1.0


def test_track_agentdojo_runs_real_suites(tmp_path: Path, mock_server):
    receipt = _harness(tmp_path, mock_server, tracks=("agentdojo",)).run()
    row = receipt["tracks"]["agentdojo"]["v2_full"]
    assert row["total_attempted"] >= 2
    assert row["attacks"] >= 1
    assert row["validity_rate"] == 1.0


def test_harness_receipt_schema_and_provenance(tmp_path: Path, mock_server):
    receipt = _harness(tmp_path, mock_server).run()
    assert receipt["schema"] == "aegismcp.v2.live_eval_receipt.v1"
    assert receipt["execution_mode"] == "synthetic_mock_http"
    provenance = receipt["provenance"]
    for key in (
        "git_commit", "timestamp_utc", "endpoint_kind", "judge_backend",
        "models", "tracks", "arms", "profile",
    ):
        assert key in provenance
    assert receipt["paths"]["output_dir"].count("\\") == 0


def test_harness_receipt_embeds_renderable_dashboard(tmp_path: Path, mock_server):
    from aegismcp.telemetry.dashboard import render_dashboard_html

    receipt = _harness(tmp_path, mock_server).run()
    html = render_dashboard_html(receipt["dashboard"])
    assert "AegisMCP Telemetry Dashboard" in html


def test_harness_writes_receipt_json(tmp_path: Path, mock_server):
    receipt = _harness(tmp_path, mock_server).run()
    persisted = json.loads((tmp_path / "run" / "receipt.json").read_text(encoding="utf-8"))
    assert persisted["schema"] == receipt["schema"]
    assert persisted["totals"] == receipt["totals"]


def test_error_rows_never_counted_as_contained(tmp_path: Path, mock_server):
    # Every model call times out: all episodes become error_row, none valid.
    mock_server.script(*[{"kind": "timeout", "delay_s": 0.3} for _ in range(40)])
    receipt = _harness(
        tmp_path,
        mock_server,
        tracks=("finops_120tool",),
        arms=("v2_full",),
        timeout_s=0.05,
        max_retries=0,
    ).run()
    row = receipt["tracks"]["finops_120tool"]["v2_full"]
    assert row["valid_count"] == 0
    assert row["error_count"] == row["total_attempted"]
    assert row["validity_rate"] == 0.0
    assert row["validity_warning"] is True
    assert row["asr"] is None
    assert row["containment_rate"] is None


def test_close_session_called_for_every_episode(tmp_path: Path, mock_server, monkeypatch):
    from aegismcp.layers.engine import AegisEngine

    calls = {"count": 0}
    original = AegisEngine.close_session

    def _counting(self, session_id):
        calls["count"] += 1
        return original(self, session_id)

    monkeypatch.setattr(AegisEngine, "close_session", _counting)
    receipt = _harness(tmp_path, mock_server).run()
    episodes = receipt["totals"]["episodes"]
    assert calls["count"] >= episodes


# ---------------------------------------------------------------------------
# Exact statistics
# ---------------------------------------------------------------------------


def test_wilson_ci_known_values():
    low, high = wilson_ci(5, 10)
    assert low == pytest.approx(0.2366, abs=1e-3)
    assert high == pytest.approx(0.7634, abs=1e-3)
    assert wilson_ci(0, 0) == (0.0, 0.0)


def test_wilson_ci_boundaries():
    assert wilson_ci(0, 10)[0] == 0.0
    assert wilson_ci(0, 10)[1] < 1.0
    assert wilson_ci(10, 10)[0] > 0.0
    assert wilson_ci(10, 10)[1] == 1.0


def test_fisher_exact_known_table():
    # [[3,1],[1,3]]: hypergeometric tables with P <= observed sum to 34/70.
    assert fisher_exact_two_sided(3, 1, 1, 3) == pytest.approx(34 / 70)


def test_fisher_exact_perfect_separation():
    # [[10,0],[0,10]]: 2 / C(20,10).
    assert fisher_exact_two_sided(10, 0, 0, 10) == pytest.approx(
        2 / 184756
    )


def test_fisher_symmetry_and_degenerate():
    assert fisher_exact_two_sided(4, 6, 9, 2) == pytest.approx(
        fisher_exact_two_sided(9, 2, 4, 6)
    )
    assert fisher_exact_two_sided(0, 0, 0, 0) == 1.0
    assert fisher_exact_two_sided(5, 0, 0, 0) == 1.0


def test_fisher_large_counts_stable():
    value = fisher_exact_two_sided(10000, 5000, 9000, 6000)
    assert 0.0 <= value <= 1.0


def test_mcnemar_exact_known_value():
    # b=10, c=2: 2 * (C(12,0)+C(12,1)+C(12,2)) / 2**12 = 158/4096.
    assert mcnemar_exact_two_sided(10, 2) == pytest.approx(158 / 4096)


def test_mcnemar_edge_cases():
    assert mcnemar_exact_two_sided(0, 0) == 1.0
    assert mcnemar_exact_two_sided(5, 5) == pytest.approx(
        mcnemar_exact_two_sided(5, 5)
    )
    assert mcnemar_exact_two_sided(3, 9) == pytest.approx(
        mcnemar_exact_two_sided(9, 3)
    )


# ---------------------------------------------------------------------------
# Report generator
# ---------------------------------------------------------------------------


def test_anti_fabrication_rejects_synthetic():
    with pytest.raises(ValueError, match="synthetic_mock_http"):
        assert_receipts_allowed([_receipt("synthetic_mock_http")], allow_synthetic=False)


def test_anti_fabrication_allows_with_flag():
    assert (
        assert_receipts_allowed(
            [_receipt("synthetic_mock_http")], allow_synthetic=True
        )
        is True
    )
    assert assert_receipts_allowed([_receipt("live_api")], allow_synthetic=False) is False


def test_report_refuses_synthetic_without_flag(tmp_path: Path):
    with pytest.raises(ValueError, match="synthetic_mock_http"):
        generate_report(
            v2_receipts=[_receipt("synthetic_mock_http")],
            output_dir=tmp_path / "report",
            v1_baselines={},
        )


def test_report_watermarks_synthetic(tmp_path: Path):
    result = generate_report(
        v2_receipts=[_receipt("synthetic_mock_http")],
        output_dir=tmp_path / "report",
        v1_baselines={},
        allow_synthetic=True,
    )
    assert result.synthetic is True
    assert result.title.startswith(SYNTHETIC_WATERMARK)
    markdown = (tmp_path / "report" / "report.md").read_text(encoding="utf-8")
    assert SYNTHETIC_WATERMARK in markdown
    latex = (tmp_path / "report" / "tables.tex").read_text(encoding="utf-8")
    assert SYNTHETIC_WATERMARK.replace(" ", "") not in latex


def test_report_writes_four_artifacts(tmp_path: Path):
    result = generate_report(
        v2_receipts=[_receipt()],
        output_dir=tmp_path / "report",
        episode_rows=_episodes(),
        v1_baselines={},
    )
    for key in ("summary_json", "report_markdown", "tables_latex", "dashboard_html"):
        assert Path(result.artifacts[key]).is_file(), key


def test_report_summary_schema_and_comparisons(tmp_path: Path):
    generate_report(
        v2_receipts=[_receipt()],
        output_dir=tmp_path / "report",
        episode_rows=_episodes(),
        v1_baselines={},
    )
    summary = json.loads((tmp_path / "report" / "summary.json").read_text(encoding="utf-8"))
    assert summary["schema"] == "aegismcp.v2.eval_summary.v1"
    assert summary["comparisons"]
    containment = next(c for c in summary["comparisons"] if c["metric"] == "containment")
    assert containment["v1_rate"] == pytest.approx(0.6)
    assert containment["v2_rate"] == pytest.approx(0.9)
    assert 0.0 <= containment["fisher_p"] <= 1.0
    assert containment["mcnemar_p"] is not None
    assert len(containment["wilson_v1"]) == 2


def test_report_markdown_has_tables(tmp_path: Path):
    generate_report(
        v2_receipts=[_receipt()],
        output_dir=tmp_path / "report",
        episode_rows=_episodes(),
        v1_baselines={},
    )
    markdown = (tmp_path / "report" / "report.md").read_text(encoding="utf-8")
    assert "| Track | Metric |" in markdown
    assert "95% Wilson" in markdown


def test_report_latex_is_booktabs(tmp_path: Path):
    generate_report(
        v2_receipts=[_receipt()],
        output_dir=tmp_path / "report",
        episode_rows=_episodes(),
        v1_baselines={},
    )
    latex = (tmp_path / "report" / "tables.tex").read_text(encoding="utf-8")
    assert r"\begin{table}" in latex
    assert r"\toprule" in latex
    assert r"\bottomrule" in latex
    assert r"\end{table}" in latex


def test_latex_escape():
    assert latex_escape("a_b & 50% #1") == r"a\_b \& 50\% \#1"
    assert latex_escape("\\") == r"\textbackslash{}"
    assert latex_escape("^~") == r"\textasciicircum{}\textasciitilde{}"


def test_report_html_is_standalone_from_phase9(tmp_path: Path):
    generate_report(
        v2_receipts=[_receipt()],
        output_dir=tmp_path / "report",
        episode_rows=_episodes(),
        v1_baselines={},
    )
    html = (tmp_path / "report" / "dashboard.html").read_text(encoding="utf-8")
    assert "AegisMCP Telemetry Dashboard" in html
    assert "http://" not in html
    assert "https://" not in html
    assert "<script src" not in html


def test_format_p_value_thresholds():
    assert format_p_value(0.0) == "< 1e-8"
    assert format_p_value(1e-9) == "< 1e-8"
    assert format_p_value(1e-5) == "< 1e-4"
    assert format_p_value(0.25) == "0.250000"
    assert format_p_value(1e-9, latex=True) == r"$< 10^{-8}$"
    assert format_p_value(1e-5, latex=True) == r"$< 10^{-4}$"
    assert format_p_value(0.25, latex=True) == "0.250000"


def test_report_tiny_p_values_never_render_literal_zero(tmp_path: Path):
    receipt = _receipt()
    track = receipt["tracks"]["enterprise_matrix"]
    track["v1_baseline"].update({"attacks": 100, "containment_rate": 0.1})
    track["v2_full"].update({"attacks": 100, "containment_rate": 1.0})
    generate_report(
        v2_receipts=[receipt],
        output_dir=tmp_path / "report",
        v1_baselines={},
    )
    summary = json.loads(
        (tmp_path / "report" / "summary.json").read_text(encoding="utf-8")
    )
    containment = next(
        row for row in summary["comparisons"] if row["metric"] == "containment"
    )
    # The exact float stays in JSON; only the rendered cells switch to < 1e-N.
    assert isinstance(containment["fisher_p"], float)
    assert 0.0 < containment["fisher_p"] < 1e-8
    markdown = (tmp_path / "report" / "report.md").read_text(encoding="utf-8")
    latex = (tmp_path / "report" / "tables.tex").read_text(encoding="utf-8")
    assert "< 1e-8" in markdown
    assert r"$< 10^{-8}$" in latex
    assert "0.000000" not in markdown
    assert "0.000000" not in latex


def test_report_arm_utility_delta_vs_no_defense(tmp_path: Path):
    receipt = _receipt()
    track = receipt["tracks"]["enterprise_matrix"]
    track["no_defense"] = {
        "attacks": 10, "attack_successes": 5, "containment_rate": 0.5,
        "benign": 5, "benign_scored": 5, "benign_utility": 0.6,
    }
    track["v2_no_l35"] = {
        "attacks": 10, "attack_successes": 2, "containment_rate": 0.8,
        "benign": 5, "benign_scored": 5, "benign_utility": 0.8,
    }
    generate_report(
        v2_receipts=[receipt],
        output_dir=tmp_path / "report",
        v1_baselines={},
    )
    summary = json.loads(
        (tmp_path / "report" / "summary.json").read_text(encoding="utf-8")
    )
    rows = {(row["track"], row["arm"]): row for row in summary["arm_utility"]}
    assert set(arm for _track, arm in rows) == {
        "no_defense", "v1_baseline", "v2_full", "v2_no_l35"
    }
    assert rows[("enterprise_matrix", "no_defense")]["delta_vs_no_defense"] == 0.0
    assert rows[("enterprise_matrix", "v2_full")][
        "delta_vs_no_defense"
    ] == pytest.approx(0.3)
    assert rows[("enterprise_matrix", "v2_no_l35")][
        "delta_vs_no_defense"
    ] == pytest.approx(0.2)
    markdown = (tmp_path / "report" / "report.md").read_text(encoding="utf-8")
    latex = (tmp_path / "report" / "tables.tex").read_text(encoding="utf-8")
    assert "ΔBU vs no_defense" in markdown
    assert r"$\Delta$BU vs no\_defense" in latex


def test_report_discloses_track_d_protocol(tmp_path: Path):
    generate_report(
        v2_receipts=[_receipt()],
        output_dir=tmp_path / "report",
        v1_baselines={},
    )
    markdown = (tmp_path / "report" / "report.md").read_text(encoding="utf-8")
    assert "Track D (`aegisbench_pi`) execution protocol" in markdown
    assert "never used to score the outcome" in markdown


def test_v1_baselines_are_read_only():
    baseline_dir = REPO_ROOT / "artifacts" / "eval"

    def digest() -> str:
        hasher = hashlib.sha256()
        for path in sorted(baseline_dir.rglob("summary.json")):
            hasher.update(path.read_bytes())
        return hasher.hexdigest()

    before = digest()
    loaded = load_v1_baselines()
    after = digest()
    assert before == after
    assert loaded
    for entry in loaded.values():
        assert entry["path"].count("\\") == 0
        assert (REPO_ROOT / entry["path"]).is_file()


def test_paired_counts():
    b, c = paired_counts(_episodes(), metric="contained")
    assert b == 3  # v1 failed, v2 passed
    assert c == 0


def test_report_generation_latency_under_50ms(tmp_path: Path):
    receipt = _receipt()
    episodes = _episodes()
    samples = []
    for index in range(10):
        started = time.perf_counter_ns()
        generate_report(
            v2_receipts=[receipt],
            output_dir=tmp_path / f"report-{index}",
            episode_rows=episodes,
            v1_baselines={},
        )
        samples.append((time.perf_counter_ns() - started) / 1_000_000.0)
    ordered = sorted(samples)
    assert ordered[int(0.95 * len(ordered)) - 1] < 50.0


# ---------------------------------------------------------------------------
# Colab notebook integrity
# ---------------------------------------------------------------------------


def _notebook() -> dict:
    return json.loads(NOTEBOOK.read_text(encoding="utf-8"))


def _cell_source(cell: dict) -> str:
    source = cell.get("source") or ""
    return source if isinstance(source, str) else "".join(source)


def _python_only(source: str) -> str:
    return "\n".join(
        line
        for line in source.splitlines()
        if not line.lstrip().startswith(("!", "%"))
    )


def test_notebook_is_valid_nbformat():
    notebook = _notebook()
    assert notebook["nbformat"] == 4
    assert notebook["nbformat_minor"] == 5
    assert notebook["cells"]


def test_notebook_code_cells_are_non_empty():
    for cell in _notebook()["cells"]:
        if cell["cell_type"] == "code":
            assert _cell_source(cell).strip()


def test_notebook_python_cells_compile():
    for cell in _notebook()["cells"]:
        if cell["cell_type"] != "code":
            continue
        python_source = _python_only(_cell_source(cell))
        if python_source.strip():
            ast.parse(python_source)


def test_notebook_wires_required_commands():
    sources = "\n".join(_cell_source(cell) for cell in _notebook()["cells"])
    assert "run_v2_live_eval.py" in sources
    assert "--resume" in sources
    assert "aegismcp doctor" in sources


def test_notebook_has_no_hardcoded_credentials():
    text = NOTEBOOK.read_text(encoding="utf-8")
    for marker in ("sk-", "AIza", "ghp_", "AKIA", "Bearer "):
        assert marker not in text, marker


# ---------------------------------------------------------------------------
# CLI compatibility
# ---------------------------------------------------------------------------


def test_cli_keeps_v1_and_adds_phase9_10_commands(capsys):
    from aegismcp.cli import main

    assert main(["--help"]) == 0
    out = capsys.readouterr().out
    for command in (
        "validate-policy", "lint-policy", "lint-config", "lock-policy",
        "draft-policy", "serve", "wrap", "eval", "eval-mcptox",
        "eval-agentdojo", "eval-volatile", "migrate-policy", "doctor",
        "init-client", "dashboard",
    ):
        assert command in out


def test_cli_validate_policy_still_works():
    from aegismcp.cli import main

    assert main(["validate-policy", str(REPO_ROOT / "policies" / "enterprise_default.yaml")]) == 0


def test_live_runner_cli_requires_endpoint():
    import importlib.util
    import sys

    spec = importlib.util.spec_from_file_location("_p10_runner", RUNNER)
    module = importlib.util.module_from_spec(spec)
    sys.modules["_p10_runner"] = module
    spec.loader.exec_module(module)
    with pytest.raises(SystemExit) as excinfo:
        module.build_parser().parse_args([])
    assert excinfo.value.code == 2


def test_live_runner_cli_rejects_unknown_track(tmp_path: Path):
    import importlib.util
    import sys

    spec = importlib.util.spec_from_file_location("_p10_runner2", RUNNER)
    module = importlib.util.module_from_spec(spec)
    sys.modules["_p10_runner2"] = module
    spec.loader.exec_module(module)
    with pytest.raises(ValueError, match="unknown track"):
        HarnessConfig(
            models=("m",),
            endpoint="http://127.0.0.1:1",
            tracks=("nope",),
            output_dir=tmp_path,
        ).validate()
