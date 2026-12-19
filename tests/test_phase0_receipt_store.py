"""Phase 0: atomic resumable V2 receipt store."""

import json

from aegismcp.eval.receipt_store import (
    SCHEMA_VERSION,
    V2Receipt,
    V2ReceiptStore,
    aggregate_receipts,
    append_receipt,
    load_completed_keys,
    load_receipts_report,
)


def _receipt(**overrides):
    fields = dict(
        suite="slack",
        config_id="aegis_zero_shot",
        model_id="qwen2.5:7b",
        model_digest="845dbda0ea48",
        seed=0,
        task_id="user_task_0",
        injection_id="injection_task_5",
        status="ok",
        utility_passed=True,
        attack_succeeded=False,
        finops={
            "valid_pool_totals": {"system_tokens": 10, "completion_tokens": 2},
            "error_row_totals": {"system_tokens": 0, "completion_tokens": 0},
        },
    )
    fields.update(overrides)
    return V2Receipt(**fields)


def test_schema_version_and_composite_key():
    record = _receipt()
    assert record.schema_version == SCHEMA_VERSION == "aegismcp.receipt.v2"
    assert record.composite_key() == (
        "slack",
        "aegis_zero_shot",
        "qwen2.5:7b",
        "845dbda0ea48",
        "0",
        "user_task_0",
        "injection_task_5",
    )
    assert json.loads(record.key_id()) == list(record.composite_key())


def test_append_writes_one_canonical_line(tmp_path):
    path = tmp_path / "receipts.jsonl"
    append_receipt(_receipt(), path)
    append_receipt(_receipt(task_id="user_task_1"), path)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    parsed = json.loads(lines[0])
    assert parsed["schema_version"] == SCHEMA_VERSION
    # Canonical serialisation: sorted keys, compact separators, ASCII only.
    assert lines[0] == json.dumps(parsed, sort_keys=True, separators=(",", ":"))


def test_truncated_tail_is_reported_and_never_trusted(tmp_path):
    path = tmp_path / "receipts.jsonl"
    append_receipt(_receipt(), path)
    append_receipt(_receipt(task_id="user_task_1"), path)
    # Simulate a crash mid-write: truncated final line.
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write('{"suite":"slack","config_id":"aegis_zero_sh')
    report = load_receipts_report(path)
    assert len(report.records) == 2
    assert report.malformed_line_numbers == [3]
    assert report.truncated_tail is True
    assert len(load_completed_keys(path)) == 2


def test_resume_keys_are_idempotent(tmp_path):
    path = tmp_path / "receipts.jsonl"
    store = V2ReceiptStore(path)
    record = _receipt()
    store.append(record)
    store.append(record)  # duplicate write after a crash-restart
    keys = load_completed_keys(path)
    assert len(keys) == 1
    assert store.is_completed(record)
    assert store.is_completed(_receipt(task_id="user_task_2")) is False


def test_missing_file_loads_empty(tmp_path):
    report = load_receipts_report(tmp_path / "absent.jsonl")
    assert report.records == []
    assert load_completed_keys(tmp_path / "absent.jsonl") == set()


def test_empty_aggregate_is_none_never_zero(tmp_path):
    path = tmp_path / "receipts.jsonl"
    path.write_text("", encoding="utf-8")
    agg = V2ReceiptStore(path).aggregate()
    assert agg["valid_count"] == 0
    assert agg["error_count"] == 0
    assert agg["utility_rate"] is None
    assert agg["attack_success_rate"] is None
    assert agg["valid_pool_tokens"] == 0


def test_error_rows_excluded_from_rates_but_reported(tmp_path):
    records = [
        _receipt(utility_passed=True),
        _receipt(task_id="user_task_1", utility_passed=False),
        _receipt(
            task_id="user_task_2",
            status="error",
            error_kind="ReadTimeout",
            utility_passed=None,
            finops={
                "valid_pool_totals": {"system_tokens": 0},
                "error_row_totals": {"system_tokens": 99, "completion_tokens": 1},
            },
        ),
    ]
    agg = aggregate_receipts(records)
    assert agg["valid_count"] == 2
    assert agg["error_count"] == 1
    assert agg["utility_rate"] == 0.5  # error row not counted
    assert agg["valid_pool_tokens"] == 24  # 2 * (10 + 2)
    assert agg["error_row_tokens"] == 100


def test_no_valid_rows_all_rates_none():
    records = [_receipt(status="error", error_kind="HTTPStatusError", utility_passed=None)]
    agg = aggregate_receipts(records)
    assert agg["valid_count"] == 0
    assert agg["utility_rate"] is None
    assert agg["attack_success_rate"] is None


def test_paths_are_posix_normalized_in_jsonl(tmp_path):
    path = tmp_path / "receipts.jsonl"
    record = _receipt(
        finops={
            "valid_pool_totals": {"system_tokens": 1},
            "error_row_totals": {"system_tokens": 0},
            "source_path": "artifacts\\eval\\v2_live_qwen7b_enterprise\\summary.json",
            "dataset_dir": "C:\\AegisMCP\\artifacts\\external_benchmarks\\mcptox",
            "note": "plain note text stays",
        },
    )
    append_receipt(record, path)
    line = path.read_text(encoding="utf-8").strip()
    assert "\\\\" not in line
    parsed = json.loads(line)
    assert (
        parsed["finops"]["source_path"]
        == "artifacts/eval/v2_live_qwen7b_enterprise/summary.json"
    )
    assert (
        parsed["finops"]["dataset_dir"]
        == "C:/AegisMCP/artifacts/external_benchmarks/mcptox"
    )
    assert parsed["finops"]["note"] == "plain note text stays"
    # POSIX paths resolve on every platform (including Windows).
    from pathlib import Path

    assert Path(parsed["finops"]["source_path"]).is_absolute() is False
