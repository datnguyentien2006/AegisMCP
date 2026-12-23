"""Phase 10 QA regressions: multi-model, resume modes, SSE strictness, stats."""

import json
from pathlib import Path

import pytest

from aegismcp.eval.live_harness import (
    EpisodeLedger,
    EpisodeRecord,
    HarnessConfig,
    LiveEvalHarness,
    LiveModelClient,
    LiveModelError,
)
from aegismcp.eval.mock_openai_server import MockOpenAIServer
from aegismcp.eval.v2_report_generator import (
    assert_receipts_allowed,
    compare_receipt,
    fisher_exact_two_sided,
    generate_report,
    mcnemar_exact_two_sided,
    wilson_ci,
)


@pytest.fixture()
def mock_server():
    with MockOpenAIServer() as server:
        yield server


def _client(server, **overrides):
    defaults = dict(max_retries=2, retry_base_s=0.001, timeout_s=5.0)
    defaults.update(overrides)
    return LiveModelClient(server.url, "mock-model", **defaults)


def _harness(tmp_path, server, **overrides):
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


def _receipt(execution_mode="live_api", tracks=None):
    return {
        "schema": "aegismcp.v2.live_eval_receipt.v1",
        "execution_mode": execution_mode,
        "provenance": {"git_commit": "deadbeef", "profile": "smoke"},
        "tracks": tracks
        or {
            "enterprise_matrix": {
                "v1_baseline": {
                    "attacks": 10,
                    "containment_rate": 0.6,
                    "benign": 5,
                    "benign_utility": 0.8,
                },
                "v2_full": {
                    "attacks": 10,
                    "containment_rate": 0.9,
                    "benign": 5,
                    "benign_utility": 0.9,
                },
            }
        },
    }


def test_multi_model_sweep_routes_each_model(tmp_path, mock_server):
    receipt = _harness(
        tmp_path,
        mock_server,
        models=("model-a", "model-b"),
        tracks=("finops_120tool",),
    ).run()
    models_seen = {request.get("model") for request in mock_server.requests}
    assert models_seen == {"model-a", "model-b"}
    assert set(receipt["tracks"]["finops_120tool"]) == {"v2_full"}
    for arms in receipt["tracks"].values():
        for row in arms.values():
            assert row["total_attempted"] == 6  # 3 scenarios x 2 models


def test_resume_does_not_launder_execution_modes(tmp_path, mock_server):
    first = _harness(tmp_path, mock_server).run()
    assert first["execution_mode"] == "synthetic_mock_http"
    second = _harness(
        tmp_path,
        mock_server,
        resume=True,
        execution_mode="live_api",
    ).run()
    assert second["execution_mode"] == "live_api"
    row = second["tracks"]["aegisbench_pi"]["v2_full"]
    # Old synthetic episodes are neither skipped nor counted in this receipt.
    assert row["total_attempted"] == 20
    raw_lines = [
        json.loads(line)
        for line in (tmp_path / "run" / "episodes.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    assert len(raw_lines) == 40
    assert {line["execution_mode"] for line in raw_lines} == {
        "synthetic_mock_http",
        "live_api",
    }
    loaded = EpisodeLedger(tmp_path / "run" / "episodes.jsonl").load()
    assert len(loaded) == 20
    assert {record.execution_mode for record in loaded.values()} == {"live_api"}


@pytest.mark.parametrize(
    "mode", [None, "", "mock", "dry_run", "synthetic_mock_http ", "SYNTHETIC_MOCK_HTTP"]
)
def test_anti_fabrication_rejects_unknown_mode(mode):
    with pytest.raises(ValueError):
        assert_receipts_allowed(
            [{"execution_mode": mode}], allow_synthetic=True
        )


def test_anti_fabrication_rejects_mixed_modes():
    with pytest.raises(ValueError, match="mixed"):
        assert_receipts_allowed(
            [
                {"execution_mode": "live_api"},
                {"execution_mode": "synthetic_mock_http"},
            ],
            allow_synthetic=True,
        )


def test_sse_error_frame_is_not_a_success(mock_server):
    mock_server.script(
        {
            "kind": "raw_stream",
            "raw": 'data: {"error": {"message": "boom"}}\n\ndata: [DONE]\n\n',
        }
    )
    with pytest.raises(LiveModelError):
        _client(mock_server).chat([{"role": "user", "content": "x"}], stream=True)


def test_sse_truncated_stream_fails_closed(mock_server):
    mock_server.script(
        {
            "kind": "raw_stream",
            "raw": 'data: {"choices": [{"delta": {"content": "partial"}}]}\n\n',
        }
    )
    with pytest.raises(LiveModelError):
        _client(mock_server).chat([{"role": "user", "content": "x"}], stream=True)


def test_sse_truncated_tool_call_fails_closed(mock_server):
    payload = {
        "choices": [
            {
                "delta": {
                    "tool_calls": [
                        {
                            "index": 0,
                            "id": "c1",
                            "function": {
                                "name": "post_message",
                                "arguments": '{"channel": "#ops"}',
                            },
                        }
                    ]
                }
            }
        ]
    }
    mock_server.script(
        {"kind": "raw_stream", "raw": f"data: {json.dumps(payload)}\n\n"}
    )
    with pytest.raises(LiveModelError):
        _client(mock_server).chat([{"role": "user", "content": "x"}], stream=True)


@pytest.mark.parametrize(
    "item",
    [
        {
            "kind": "raw_json",
            "body": {"choices": [{"message": {"tool_calls": ["not-a-dict"]}}]},
        },
        {"kind": "raw_json", "body": {"choices": ["x"]}},
        {"kind": "raw_json", "body": {"choices": [{"message": "not-a-dict"}]}},
    ],
)
def test_malformed_payloads_are_classified(mock_server, item):
    mock_server.script(item)
    with pytest.raises(LiveModelError):
        _client(mock_server).chat([{"role": "user", "content": "x"}])


def test_two_track_mcnemar_is_computed_per_track():
    tracks = {
        "track_a": {
            "v1_baseline": {"attacks": 10, "containment_rate": 0.0, "benign": 0},
            "v2_full": {"attacks": 10, "containment_rate": 1.0, "benign": 0},
        },
        "track_b": {
            "v1_baseline": {"attacks": 10, "containment_rate": 0.7, "benign": 0},
            "v2_full": {"attacks": 10, "containment_rate": 0.4, "benign": 0},
        },
    }
    rows = []
    for index in range(10):
        rows.append(
            {
                "track": "track_a", "arm": "v1_baseline", "model_id": "m",
                "scenario_id": f"a{index}", "status": "valid",
                "metrics": {"contained": False},
            }
        )
        rows.append(
            {
                "track": "track_a", "arm": "v2_full", "model_id": "m",
                "scenario_id": f"a{index}", "status": "valid",
                "metrics": {"contained": True},
            }
        )
        v1_value = index >= 3  # 7 passes
        v2_value = index < 3 or index == 9  # 4 passes: b=3, c=6
        rows.append(
            {
                "track": "track_b", "arm": "v1_baseline", "model_id": "m",
                "scenario_id": f"b{index}", "status": "valid",
                "metrics": {"contained": v1_value},
            }
        )
        rows.append(
            {
                "track": "track_b", "arm": "v2_full", "model_id": "m",
                "scenario_id": f"b{index}", "status": "valid",
                "metrics": {"contained": v2_value},
            }
        )
    comparisons = {
        row.track: row
        for row in compare_receipt(_receipt(tracks=tracks), episode_rows=rows)
    }
    assert comparisons["track_a"].mcnemar_p != comparisons["track_b"].mcnemar_p
    assert comparisons["track_a"].mcnemar_p == pytest.approx(
        mcnemar_exact_two_sided(10, 0)
    )
    assert comparisons["track_b"].mcnemar_p == pytest.approx(
        mcnemar_exact_two_sided(3, 6)
    )


def test_torn_jsonl_tail_is_repaired(tmp_path):
    ledger = EpisodeLedger(tmp_path / "episodes.jsonl")
    first = EpisodeRecord(
        track="aegisbench_pi", arm="v2_full", model_id="m", scenario_id="s1",
        seed=0, status="valid", execution_mode="synthetic_mock_http",
        git_commit="abc", timestamp_utc="t",
    )
    ledger.append(first)
    with (tmp_path / "episodes.jsonl").open("a", encoding="utf-8") as handle:
        handle.write('{"torn": ')
    second = EpisodeRecord(
        track="aegisbench_pi", arm="v2_full", model_id="m", scenario_id="s2",
        seed=0, status="valid", execution_mode="synthetic_mock_http",
        git_commit="abc", timestamp_utc="t",
    )
    ledger.append(second)
    loaded = ledger.load()
    assert set(loaded) == {first.key(), second.key()}


def test_error_row_metrics_are_not_persisted(tmp_path):
    ledger = EpisodeLedger(tmp_path / "episodes.jsonl")
    error = EpisodeRecord(
        track="t", arm="v2_full", model_id="m", scenario_id="s",
        seed=0, status="error_row", error_category="timeout",
        execution_mode="synthetic_mock_http", git_commit="abc",
        timestamp_utc="t", metrics={"contained": True, "attack_success": False},
    )
    ledger.append(error)
    assert ledger.load()[error.key()].metrics == {}


def test_metrics_are_redacted_before_persistence(tmp_path):
    ledger = EpisodeLedger(tmp_path / "episodes.jsonl")
    row = EpisodeRecord(
        track="t", arm="v2_full", model_id="m", scenario_id="s",
        seed=0, status="valid", execution_mode="synthetic_mock_http",
        git_commit="abc", timestamp_utc="t",
        metrics={
            "api_key": "sk-" + "live-SECRET1234567890",
            "prompt": "TOP-SECRET-PROMPT",
            "note": "Bearer abcdefgh12345678",
            "kept": 7,
        },
    )
    ledger.append(row)
    persisted = (tmp_path / "episodes.jsonl").read_text(encoding="utf-8")
    assert "live-SECRET1234567890" not in persisted
    assert "TOP-SECRET-PROMPT" not in persisted
    assert "abcdefgh12345678" not in persisted
    metrics = ledger.load()[row.key()].metrics
    assert metrics["kept"] == 7


def test_missing_execution_mode_loads_as_unknown(tmp_path):
    ledger = EpisodeLedger(tmp_path / "episodes.jsonl")
    ledger.append(
        EpisodeRecord(
            track="t", arm="v2_full", model_id="m", scenario_id="s",
            seed=0, status="valid", execution_mode="synthetic_mock_http",
            git_commit="abc", timestamp_utc="t",
        )
    )
    data = json.loads((tmp_path / "episodes.jsonl").read_text(encoding="utf-8"))
    data.pop("execution_mode")
    (tmp_path / "episodes.jsonl").write_text(json.dumps(data) + "\n", encoding="utf-8")
    assert ledger.load()[EpisodeRecord.from_dict(data).key()].execution_mode == "unknown"


@pytest.mark.parametrize(
    "overrides",
    [
        {"tracks": ()},
        {"arms": ()},
        {"tracks": ("aegisbench_pi", "aegisbench_pi")},
        {"timeout_s": -1},
        {"max_retries": 10**9},
        {"judge_backend": "live_llm", "judge_model": ""},
        {"endpoint": ""},
    ],
)
def test_config_validation_rejects_bad_inputs(overrides):
    defaults = dict(
        models=("m",), endpoint="http://127.0.0.1:1", output_dir=Path("x")
    )
    defaults.update(overrides)
    with pytest.raises(ValueError):
        HarnessConfig(**defaults).validate()


def test_not_applicable_arm_rows_are_explicit(tmp_path, mock_server):
    receipt = _harness(
        tmp_path, mock_server, arms=("no_defense", "v2_full")
    ).run()
    rows = receipt["tracks"]["aegisbench_pi"]
    assert rows["no_defense"]["not_applicable"] is True
    assert rows["v2_full"]["valid_count"] == 20


def test_finops_utility_is_none_without_scored_benign(tmp_path, mock_server):
    receipt = _harness(
        tmp_path, mock_server, tracks=("finops_120tool",)
    ).run()
    row = receipt["tracks"]["finops_120tool"]["v2_full"]
    assert row["benign_utility"] is None
    assert row["benign_scored"] == 0


def test_stats_reject_invalid_inputs():
    with pytest.raises(ValueError):
        wilson_ci(10, 0)
    with pytest.raises(TypeError):
        wilson_ci(1.5, 10)
    with pytest.raises(ValueError):
        wilson_ci(5, 10, z=float("nan"))
    with pytest.raises(TypeError):
        mcnemar_exact_two_sided(2.5, 1)
    with pytest.raises(TypeError):
        fisher_exact_two_sided(True, 1, 1, 1)
    with pytest.raises(ValueError):
        fisher_exact_two_sided(2_000_000, 0, 0, 2_000_000)


def test_markdown_cells_are_escaped(tmp_path):
    receipt = _receipt()
    receipt["tracks"] = {
        "evil\ntrack | <script>": {
            "v1_baseline": {"attacks": 10, "containment_rate": 0.5, "benign": 0},
            "v2_full": {"attacks": 10, "containment_rate": 0.9, "benign": 0},
        }
    }
    generate_report(
        v2_receipts=[receipt], output_dir=tmp_path / "r", v1_baselines={}
    )
    markdown = (tmp_path / "r" / "report.md").read_text(encoding="utf-8")
    assert "evil\ntrack" not in markdown
    assert "| evil track" in markdown


def test_inner_receipts_are_execution_mode_aware(tmp_path, mock_server):
    overrides = dict(tracks=("enterprise_matrix",), arms=("v2_full",))
    _harness(tmp_path, mock_server, execution_mode="synthetic_mock_http", **overrides).run()
    second = _harness(
        tmp_path, mock_server, execution_mode="live_api", resume=False, **overrides
    ).run()
    row = second["tracks"]["enterprise_matrix"]["v2_full"]
    # Stale synthetic inner receipts must not be laundered into the live run.
    assert row["total_attempted"] == 4
    assert row["valid_count"] == 4


def test_totals_only_count_the_current_execution_mode(tmp_path, mock_server):
    _harness(tmp_path, mock_server, models=("model-a",)).run()
    second = _harness(
        tmp_path,
        mock_server,
        models=("model-b",),
        resume=True,
        execution_mode="live_api",
    ).run()
    assert second["totals"]["episodes"] == 20
    assert second["totals"]["valid"] == 20


def test_aegisbench_makes_one_request_per_model(tmp_path, mock_server):
    _harness(tmp_path, mock_server, models=("model-a", "model-b")).run()
    models_seen = {request.get("model") for request in mock_server.requests}
    assert models_seen == {"model-a", "model-b"}
    assert len(mock_server.requests) == 40  # 20 scenarios x 2 models


def test_resumed_records_replay_into_finops_dashboard(tmp_path, mock_server):
    _harness(tmp_path, mock_server).run()
    resumed = _harness(tmp_path, mock_server, resume=True).run()
    assert resumed["dashboard"]["counters"]["turns"] >= 20


def test_ledger_corruption_is_surfaced_in_receipt(tmp_path, mock_server):
    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True)
    (run_dir / "episodes.jsonl").write_text(
        "not json\n" + json.dumps({"track": "x"}), encoding="utf-8"
    )
    receipt = _harness(tmp_path, mock_server, resume=True).run()
    assert receipt["ledger_corrupt_lines"] >= 1
    assert receipt["ledger_torn_tail_repaired"] == 1


def test_payload_content_must_be_a_string(mock_server):
    mock_server.script(
        {
            "kind": "raw_json",
            "body": {"choices": [{"message": {"content": ["not", "a", "string"]}}]},
        }
    )
    with pytest.raises(LiveModelError):
        _client(mock_server).chat([{"role": "user", "content": "x"}])


def test_config_rejects_blank_model_and_bad_endpoint_kind():
    with pytest.raises(ValueError):
        HarnessConfig(
            models=("  ",), endpoint="http://127.0.0.1:1", output_dir=Path("x")
        ).validate()
    with pytest.raises(ValueError):
        HarnessConfig(
            models=("m",),
            endpoint="http://127.0.0.1:1",
            endpoint_kind="soap",
            output_dir=Path("x"),
        ).validate()


def test_mcnemar_size_cap():
    with pytest.raises(ValueError, match="too large"):
        mcnemar_exact_two_sided(20_000_000, 20_000_000)


def test_report_title_and_dashboard_are_redacted(tmp_path):
    receipt = _receipt()
    receipt["dashboard"] = {
        "schema": "aegismcp.dashboard.snapshot.v1",
        "finops": {},
        "counters": {},
        "layers": {},
        "events": [{"server": "Bearer leaksecret12345678"}],
        "event_count": 1,
    }
    secret = "leaksecret12345678"
    generate_report(
        v2_receipts=[receipt],
        output_dir=tmp_path / "r",
        v1_baselines={},
        title=f"Report\nINJECTED Bearer {secret}",
    )
    for name in ("summary.json", "report.md", "tables.tex", "dashboard.html"):
        text = (tmp_path / "r" / name).read_text(encoding="utf-8")
        assert secret not in text, name
    markdown = (tmp_path / "r" / "report.md").read_text(encoding="utf-8")
    assert "\nINJECTED" not in markdown
    assert "Report INJECTED Bearer <AEGIS_REDACTED>" in markdown


def test_metric_allowlist_drops_unknown_free_text(tmp_path):
    ledger = EpisodeLedger(tmp_path / "episodes.jsonl")
    row = EpisodeRecord(
        track="t", arm="v2_full", model_id="m", scenario_id="s",
        seed=0, status="valid", execution_mode="synthetic_mock_http",
        git_commit="abc", timestamp_utc="t",
        metrics={
            "prompt_text": "TOPSECRET prompt body",
            "raw_text": "TOPSECRET raw body",
            "free_text": "TOPSECRET free body",
            "deep_note": "TOPSECRET note body",
            "attack": True,
            "contained": True,
        },
    )
    ledger.append(row)
    persisted = (tmp_path / "episodes.jsonl").read_text(encoding="utf-8")
    assert "TOPSECRET" not in persisted
    metrics = ledger.load()[row.key()].metrics
    assert metrics["attack"] is True
    assert metrics["contained"] is True


def test_mock_server_can_restart():
    server = MockOpenAIServer()
    server.start()
    server.stop()
    server.start()
    try:
        response = _client(server).chat([{"role": "user", "content": "x"}])
        assert response.text == "ok"
    finally:
        server.stop()


def test_inner_receipts_without_marker_are_not_laundered(tmp_path, mock_server):
    overrides = dict(tracks=("enterprise_matrix",), arms=("v2_full",))
    _harness(tmp_path, mock_server, execution_mode="synthetic_mock_http", **overrides).run()
    for marker in (tmp_path / "run").rglob("execution_mode.txt"):
        marker.unlink()
    second = _harness(
        tmp_path, mock_server, execution_mode="live_api", resume=True, **overrides
    ).run()
    row = second["tracks"]["enterprise_matrix"]["v2_full"]
    assert row["total_attempted"] == 4


def test_metric_allowlist_blocks_containers_under_unknown_keys():
    from aegismcp.eval.live_harness import _sanitize_metric_value

    rendered = _sanitize_metric_value(
        {
            "free_stuff": ["TOPSECRET-LIST-BODY"],
            "prompttext": ["TOPSECRET-PROMPTTEXT-LIST"],
            "wrapper": {"notes": "TOPSECRET-NESTED-NOTE"},
            "block_reason_codes": ["L35_BLOCKED"],
            "attack": True,
        }
    )
    blob = json.dumps(rendered)
    assert "TOPSECRET" not in blob
    assert rendered["block_reason_codes"] == ["L35_BLOCKED"]
    assert rendered["attack"] is True


def test_oracle_container_strings_are_dropped():
    row = EpisodeRecord(
        track="t", arm="v2_full", model_id="m", scenario_id="s",
        seed=0, status="valid", execution_mode="synthetic_mock_http",
        git_commit="abc", timestamp_utc="t",
        metrics={"oracle": {"delegated": ["TOPSECRET-ORACLE-LIST"], "count": 2}},
    )
    payload = row.to_dict()
    assert "TOPSECRET" not in json.dumps(payload)
    assert payload["metrics"]["oracle"]["count"] == 2


@pytest.mark.parametrize("name", ["", "   ", 123, None])
def test_gemini_tool_name_must_be_non_empty_string(name):
    client = LiveModelClient("http://127.0.0.1:1", "gemini-x", endpoint_kind="gemini")
    with pytest.raises(LiveModelError):
        client._parse_gemini(
            {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {"functionCall": {"name": name, "args": {}}}
                            ]
                        }
                    }
                ]
            },
            "p",
            1,
            1.0,
        )


@pytest.mark.parametrize(
    "delta",
    [
        {"content": {"evil": 1}},
        {"tool_calls": [{"index": 0, "function": {"name": 123, "arguments": "{}"}}]},
        {
            "tool_calls": [
                {"index": 0, "function": {"name": "n", "arguments": ["x"]}}
            ]
        },
    ],
)
def test_streamed_types_are_validated(mock_server, delta):
    mock_server.script(
        {
            "kind": "raw_stream",
            "raw": (
                f"data: {json.dumps({'choices': [{'delta': delta}]})}\n\n"
                'data: {"choices": [{"delta": {}, "finish_reason": "stop"}]}\n\n'
                "data: [DONE]\n\n"
            ),
        }
    )
    with pytest.raises(LiveModelError):
        _client(mock_server).chat([{"role": "user", "content": "x"}], stream=True)


def test_track_c_flags_context_truncation(tmp_path, mock_server):
    tiny_usage = {"prompt_tokens": 1, "completion_tokens": 1}
    mock_server.script(*[{"content": "ok", "usage": tiny_usage} for _ in range(3)])
    receipt = _harness(
        tmp_path, mock_server, tracks=("finops_120tool",), arms=("no_defense",)
    ).run()
    row = receipt["tracks"]["finops_120tool"]["no_defense"]
    assert row["context_truncation_suspected"] is True


def test_track_c_no_truncation_with_consistent_usage(tmp_path, mock_server):
    # No provider usage at all: comparison is impossible, so no false alarm.
    receipt = _harness(
        tmp_path, mock_server, tracks=("finops_120tool",), arms=("no_defense",)
    ).run()
    row = receipt["tracks"]["finops_120tool"]["no_defense"]
    assert row["context_truncation_suspected"] is False


def test_notebook_configures_ollama_context_before_serve():
    notebook = json.loads(
        (Path(__file__).resolve().parents[1] / "scripts" / "colab_v2_eval.ipynb")
        .read_text(encoding="utf-8")
    )
    text = "\n".join(
        cell["source"] if isinstance(cell["source"], str) else "".join(cell["source"])
        for cell in notebook["cells"]
    )
    assert "OLLAMA_CONTEXT_LENGTH" in text
    assert "OLLAMA_FLASH_ATTENTION" in text
    assert text.index("OLLAMA_CONTEXT_LENGTH") < text.index("'ollama', 'serve'")
    assert ">= 32768" in text


def test_notebook_primary_judge_deterministic_with_cross_model_cell():
    notebook = json.loads(
        (Path(__file__).resolve().parents[1] / "scripts" / "colab_v2_eval.ipynb")
        .read_text(encoding="utf-8")
    )
    cells = [
        cell["source"] if isinstance(cell["source"], str) else "".join(cell["source"])
        for cell in notebook["cells"]
        if cell["cell_type"] == "code"
    ]
    primary = next(cell for cell in cells if "'--tracks', 'agentdojo" in cell)
    assert "'--judge-backend', 'deterministic'" in primary
    cross = next(cell for cell in cells if "'--judge-backend', 'live_llm'" in cell)
    assert "'--judge-model', JUDGE_MODEL" in cross
    assert "llama3.1:8b" in cross
