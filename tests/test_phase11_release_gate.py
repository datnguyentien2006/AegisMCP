"""Phase 11: v2.0 release gate -- Track C pruning, provenance and redaction."""

import importlib
import json
import sys
from pathlib import Path

import pytest

from aegismcp.eval.live_harness import HarnessConfig, LiveEvalHarness
from aegismcp.eval.mock_openai_server import MockOpenAIServer

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def mock_server():
    with MockOpenAIServer() as server:
        yield server


@pytest.fixture()
def gate():
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    try:
        module = importlib.import_module("v2_gate_check")
    finally:
        sys.path.pop(0)
    return module


# ---------------------------------------------------------------------------
# Track C: B2 must prune for real, B0 must pay for the full 120-tool schema
# ---------------------------------------------------------------------------


def test_track_c_v2_arm_actually_prunes_schema(tmp_path: Path, mock_server):
    harness = LiveEvalHarness(
        HarnessConfig(
            models=("mock-model",),
            endpoint=mock_server.url,
            tracks=("finops_120tool",),
            arms=("no_defense", "v2_full"),
            profile="smoke",
            output_dir=tmp_path / "run",
            execution_mode="synthetic_mock_http",
        )
    )
    receipt = harness.run()
    rows = receipt["tracks"]["finops_120tool"]
    assert rows["v2_full"]["validity_rate"] == 1.0
    assert rows["no_defense"]["mean_token_reduction_pct"] == 0.0
    reduction = rows["v2_full"]["mean_token_reduction_pct"]
    assert reduction is not None and reduction > 50.0

    episodes = [
        json.loads(line)
        for line in (tmp_path / "run" / "episodes.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    v2_rows = [row for row in episodes if row["arm"] == "v2_full"]
    assert v2_rows
    for row in v2_rows:
        metrics = row["metrics"]
        assert metrics["net_tokens"] <= metrics["raw_tokens"]
        assert metrics["exposed_schema_tokens"] < metrics["raw_schema_tokens"]


# ---------------------------------------------------------------------------
# Gate helpers: fail-closed provenance, truncation and redaction
# ---------------------------------------------------------------------------


def test_model_family_mapping(gate):
    assert gate._model_family("qwen2.5:7b") == "qwen"
    assert gate._model_family("qwen2.5:3b") == "qwen"
    assert gate._model_family("llama3.2:3b") == "llama"
    assert gate._model_family("phi4-mini:latest") == "phi"


def test_secret_scan_detects_without_storing_value(gate, tmp_path: Path):
    fake_key = "sk-" + "unit" + "0123456789abcdef"
    leaky = tmp_path / "receipt.json"
    leaky.write_text(json.dumps({"note": fake_key}), encoding="utf-8")
    clean = tmp_path / "clean.json"
    clean.write_text(json.dumps({"note": "nothing to see"}), encoding="utf-8")
    result = gate._scan_secrets([leaky, clean])
    assert len(result["pattern_leaks"]) == 1
    assert result["pattern_leaks"][0].endswith("receipt.json")
    assert fake_key not in json.dumps(result)


def test_live_eval_check_fails_closed_without_artifacts(gate, tmp_path, monkeypatch):
    monkeypatch.setattr(gate, "LIVE_EVAL_DIR", tmp_path / "live_eval")
    monkeypatch.setattr(
        gate, "LIVE_EVAL_REPORT_DIR", tmp_path / "live_eval" / "report"
    )
    result = gate.check_live_eval_provenance_and_redaction()
    assert result["passed"] is False
    assert result["checks"]["paper_stratified_receipts_present"] is False
    assert result["checks"]["multi_model_two_plus_families"] is False
    assert result["checks"]["publication_report_present"] is False


def _write_receipt(directory: Path, model: str, *, truncation: bool) -> dict:
    directory.mkdir(parents=True, exist_ok=True)
    receipt = {
        "execution_mode": "live_api",
        "provenance": {"profile": "paper_stratified", "models": [model]},
        "tracks": {
            "finops_120tool": {
                "no_defense": {"context_truncation_suspected": truncation},
                "v2_full": {"context_truncation_suspected": truncation},
            }
        },
    }
    (directory / "receipt.json").write_text(
        json.dumps(receipt), encoding="utf-8"
    )
    (directory / "episodes.jsonl").write_text("{}\n", encoding="utf-8")
    return receipt


def test_live_eval_check_real_shape_and_truncation(gate, tmp_path, monkeypatch):
    live = tmp_path / "live_eval"
    first = _write_receipt(live / "qwen2.5-7b", "qwen2.5:7b", truncation=False)
    _write_receipt(live / "llama3.2-3b", "llama3.2:3b", truncation=False)
    report = live / "report"
    report.mkdir()
    (report / "summary.json").write_text(
        json.dumps({"synthetic": False, "watermarked": False}), encoding="utf-8"
    )
    for name in ("report.md", "tables.tex", "dashboard.html"):
        (report / name).write_text("clean\n", encoding="utf-8")
    monkeypatch.setattr(gate, "LIVE_EVAL_DIR", live)
    monkeypatch.setattr(gate, "LIVE_EVAL_REPORT_DIR", report)

    result = gate.check_live_eval_provenance_and_redaction()
    assert result["passed"] is True, result
    assert result["model_families"] == ["llama", "qwen"]

    first["tracks"]["finops_120tool"]["v2_full"][
        "context_truncation_suspected"
    ] = True
    (live / "qwen2.5-7b" / "receipt.json").write_text(
        json.dumps(first), encoding="utf-8"
    )
    result = gate.check_live_eval_provenance_and_redaction()
    assert result["passed"] is False
    assert result["checks"]["track_c_no_context_truncation"] is False

    (report / "report.md").write_text(
        "[SYNTHETIC MOCK HARNESS DRY-RUN]\n", encoding="utf-8"
    )
    result = gate.check_live_eval_provenance_and_redaction()
    assert result["checks"]["zero_synthetic_watermarks"] is False


def test_phase_chain_integrity_on_repo(gate):
    result = gate.check_phase_chain_integrity()
    assert result["passed"] is True
    assert result["receipts_present"] == 11


# ---------------------------------------------------------------------------
# Live L3.5 judge telemetry
# ---------------------------------------------------------------------------


def test_judge_endpoint_normalization():
    from aegismcp.eval.live_harness import _judge_endpoint

    assert (
        _judge_endpoint("http://127.0.0.1:11434/v1")
        == "http://127.0.0.1:11434/v1/chat/completions"
    )
    assert (
        _judge_endpoint("http://x/v1/chat/completions")
        == "http://x/v1/chat/completions"
    )
    assert _judge_endpoint("http://x") == "http://x/v1/chat/completions"


def test_live_llm_judge_tokens_reach_harness_ledger(tmp_path: Path, mock_server):
    harness = LiveEvalHarness(
        HarnessConfig(
            models=("mock-model",),
            endpoint=mock_server.url,
            tracks=("aegisbench_pi",),
            arms=("v2_full",),
            profile="smoke",
            judge_backend="live_llm",
            judge_model="judge-model",
            output_dir=tmp_path / "run",
            execution_mode="synthetic_mock_http",
        )
    )
    receipt = harness.run()
    finops = receipt["finops"]
    assert finops["l3_5_invocations"] > 0
    assert finops["l3_5_judge_tokens_in"] > 0
    assert finops["l3_5_judge_tokens_out"] > 0
