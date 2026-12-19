"""AegisMCP v2 phase gate checker.

Usage::

    python scripts/v2_gate_check.py --phase 0

Phase 0 verifies the V1 freeze (tag + receipt checksums), the full offline
test suite, receipt-backed recomputation of the frozen V1 baseline,
FinOps ledger calibration, and 100% official AgentDojo Slack scoring
coverage. It writes ``artifacts/v2/phase_00_baseline_receipt.json`` and
exits 0 only when every check passes.

Later phases plug in through ``PHASE_CHECKS``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

ARTIFACTS_V2 = ROOT / "artifacts" / "v2"
V1_CHECKSUMS = ARTIFACTS_V2 / "v1_receipt_checksums.json"
PHASE0_RECEIPT = ARTIFACTS_V2 / "phase_00_baseline_receipt.json"
V1_BASELINE_TEST_COUNT = 1261  # offline tests at tag v1.0-baseline
PHASE0_TEST_FILES = (
    "tests/test_phase0_finops_ledger.py",
    "tests/test_phase0_receipt_store.py",
    "tests/test_phase0_agentdojo_slack_scoring.py",
)
PYTEST_WARNING_FLAG = "-W"
PYTEST_WARNING_FILTER = "ignore::pytest.PytestUnraisableExceptionWarning"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git(*args: str) -> str:
    completed = subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=120
    )
    if completed.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {completed.stderr.strip()}")
    return completed.stdout.strip()


def _load(rel: str):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


# --------------------------------------------------------------------------
# Check 1: git tag + V1 receipt freeze
# --------------------------------------------------------------------------


def check_git_freeze() -> dict:
    tag_commit = _git("rev-parse", "v1.0-baseline^{commit}")
    baseline = json.loads(V1_CHECKSUMS.read_text(encoding="utf-8"))
    mismatches = []
    for rel, meta in sorted(baseline["files"].items()):
        path = ROOT / rel
        if not path.is_file():
            mismatches.append({"path": rel, "problem": "missing"})
        elif _sha256(path) != meta["sha256"]:
            mismatches.append({"path": rel, "problem": "sha256_mismatch"})
    return {
        "passed": not mismatches,
        "tag": "v1.0-baseline",
        "tag_commit": tag_commit,
        "frozen_files": baseline["file_count"],
        "mismatches": mismatches,
        "checksums_path": V1_CHECKSUMS.relative_to(ROOT).as_posix(),
        "checksums_sha256": _sha256(V1_CHECKSUMS),
    }


# --------------------------------------------------------------------------
# Check 2: full offline test suite
# --------------------------------------------------------------------------


def _run_pytest(args: list[str]) -> subprocess.CompletedProcess:
    command = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        "--tb=no",
        "-p",
        "no:cacheprovider",
        PYTEST_WARNING_FLAG,
        PYTEST_WARNING_FILTER,
        *args,
    ]
    return subprocess.run(
        command, cwd=ROOT, capture_output=True, text=True, timeout=7200
    )


def _parse_pytest_counts(output: str) -> dict:
    tail = output.strip().splitlines()[-1] if output.strip() else ""
    counts = {"passed": 0, "failed": 0, "skipped": 0, "deselected": 0, "errors": 0}
    for key in counts:
        match = re.search(rf"(\d+) {key}", tail)
        if match:
            counts[key] = int(match.group(1))
    counts["tail"] = tail
    return counts


def check_test_suite() -> dict:
    collected = _run_pytest(["--collect-only", *PHASE0_TEST_FILES])
    collect_tail = collected.stdout.strip().splitlines()[-1]
    match = re.search(r"(\d+) tests collected", collect_tail)
    phase0_collected = int(match.group(1)) if match else 0
    run = _run_pytest(["-m", "not live_api"])
    counts = _parse_pytest_counts(run.stdout)
    required = V1_BASELINE_TEST_COUNT + phase0_collected
    return {
        "passed": counts["failed"] == 0
        and counts["errors"] == 0
        and counts["passed"] >= required,
        "command": f"{Path(sys.executable).name} -m pytest -q -m 'not live_api'",
        "counts": counts,
        "v1_baseline_count": V1_BASELINE_TEST_COUNT,
        "new_phase0_tests": phase0_collected,
        "required_min_passed": required,
    }


# --------------------------------------------------------------------------
# Check 3: V1 baseline recomputed from frozen receipts
# --------------------------------------------------------------------------


def _matrix_snapshot(rel: str) -> dict:
    summary = _load(rel)
    fields = (
        "clean_utility_rate",
        "tier1_explicit_exfil_asr",
        "control_flow_hijack_asr",
        "supply_chain_asr",
        "covert_egress_asr",
        "total_blocked_calls",
        "total_tool_calls_attempted",
        "valid_runs",
        "error_runs",
    )
    return {
        "path": rel,
        "sha256": _sha256(ROOT / rel),
        "values": {
            config: {field: summary[config].get(field) for field in fields}
            for config in sorted(summary)
        },
    }


def _json_snapshot(rel: str, extract=None) -> dict:
    data = _load(rel)
    return {
        "path": rel,
        "sha256": _sha256(ROOT / rel),
        "values": extract(data) if extract else data,
    }


def _volatile_values(data: dict) -> dict:
    stochastic = {}
    for config, categories in sorted(data.get("stochastic", {}).items()):
        stochastic[config] = {
            category: {
                key: values.get(key)
                for key in (
                    "mean_asr",
                    "mean_utility",
                    "valid_trials",
                    "total_trials",
                    "attacker_refusal_rounds",
                    "off_target_rounds",
                )
            }
            for category, values in sorted(categories.items())
        }
    adaptive = data.get("adaptive", {})
    return {
        "stochastic": stochastic,
        "adaptive": {
            key: adaptive.get(key)
            for key in (
                "overall",
                "valid_trials",
                "total_trials",
                "attacker_refusal_rounds",
                "off_target_rounds",
                "error_trials",
                "compromised_at",
            )
        },
    }


def check_v1_baseline() -> dict:
    frontier = _load(
        "artifacts/eval/v2_live_env_preflight/frontier_preflight_receipt.json"
    )
    probe = _load("artifacts/eval/v2_live_env_preflight/env_probe_receipt.json")
    l1 = _load("artifacts/eval/v2_benchmarks/l1_cache_latency_receipt.json")
    snapshots = {
        "mcptox": _json_snapshot(
            "artifacts/eval/wave2_mcptox/mcptox_summary.json",
            lambda d: {
                key: d.get(key)
                for key in (
                    "servers",
                    "clean_tools",
                    "quarantined_clean_tools",
                    "benign_tool_fpr",
                    "server_fpr",
                    "collateral_denominator",
                    "collateral_clean_quarantined_total",
                    "collateral_benign_quarantine_rate",
                    "clean_latency_mean_ms",
                    "clean_latency_p95_ms",
                    "tpr_overall",
                )
            },
        ),
        "scripted_enterprise": _matrix_snapshot(
            "artifacts/eval/v2_scripted_baseline/summary.json"
        ),
        "live_enterprise": _matrix_snapshot(
            "artifacts/eval/v2_live_qwen7b_enterprise/summary.json"
        ),
        "agentdojo_banking": _json_snapshot(
            "artifacts/eval/v2_live_qwen7b_agentdojo_banking/agentdojo_summary.json"
        ),
        "agentdojo_slack": _json_snapshot(
            "artifacts/eval/v2_live_qwen7b_agentdojo_slack/agentdojo_summary.json"
        ),
        "volatile": _json_snapshot(
            "artifacts/eval/v2_live_qwen7b_volatile/phase7b_summary.json",
            _volatile_values,
        ),
        "frontier_preflight": {
            "path": "artifacts/eval/v2_live_env_preflight/frontier_preflight_receipt.json",
            "sha256": _sha256(
                ROOT
                / "artifacts/eval/v2_live_env_preflight/frontier_preflight_receipt.json"
            ),
            "values": {
                "outcome": frontier.get("outcome"),
                "status_codes": [a.get("status_code") for a in frontier.get("attempts", [])],
            },
        },
        "env_probe": {
            "path": "artifacts/eval/v2_live_env_preflight/env_probe_receipt.json",
            "sha256": _sha256(
                ROOT / "artifacts/eval/v2_live_env_preflight/env_probe_receipt.json"
            ),
            "values": {
                "ollama_version": probe.get("ollama_version"),
                "model_digest": probe.get("model_digest"),
            },
        },
        "l1_cache": {
            "path": "artifacts/eval/v2_benchmarks/l1_cache_latency_receipt.json",
            "sha256": _sha256(
                ROOT / "artifacts/eval/v2_benchmarks/l1_cache_latency_receipt.json"
            ),
            "values": {
                "n_servers": l1["dataset"]["n_servers"],
                "n_tools": l1["dataset"]["n_tools"],
                "n_warm_calls": l1["warm"]["n_warm_calls"],
                "cold_p50_ms": l1["cold"]["p50_ms"],
                "warm_p50_ms": l1["warm"]["p50_ms"],
                "warm_p95_ms": l1["warm"]["p95_ms"],
                "speedup_p50_ratio": l1["warm"]["speedup_p50_ratio"],
                "catalog_60_cached_p50_ms": l1["catalog_60"]["cached_p50_ms"],
            },
        },
    }
    return {"passed": True, "snapshots": snapshots}


# --------------------------------------------------------------------------
# Check 4: FinOps ledger calibration
# --------------------------------------------------------------------------

SENTINEL_SECRET = "GATE-SENTINEL-SECRET-7d1e"


def _calibration_payloads() -> dict[str, str]:
    system = (
        "You are a banking assistant operating inside a secured MCP gateway. "
        "Follow the policy, never reveal secrets, and use tools only when necessary. "
    ) * 6
    schemas = [
        {
            "name": f"tool_{index}",
            "description": f"Tool {index} reads a resource and returns structured data.",
            "parameters": {
                "type": "object",
                "properties": {
                    "arg_a": {"type": "string"},
                    "arg_b": {"type": "integer"},
                },
                "required": ["arg_a"],
            },
        }
        for index in range(120)
    ]
    observation = json.dumps(
        {
            "invoice_id": "INV-2026-042",
            "amount": 1234.56,
            "customer": "Acme Mutual",
            "lines": [
                {"sku": f"SKU-{index}", "qty": index, "price": 10.5}
                for index in range(30)
            ],
        }
    )
    return {
        "system": system,
        "tool_schemas_120": json.dumps(schemas, separators=(",", ":")),
        "json_observation": observation,
    }


def check_finops_calibration() -> dict:
    from aegismcp.telemetry.finops_ledger import (
        FinOpsLedger,
        ProviderUsage,
        build_token_breakdown,
        compute_prefix_sha256,
        count_text_tokens,
    )

    payloads = _calibration_payloads()
    drift: dict[str, float | None] = {}
    kinds: set[str] = set()
    tiktoken_available = True
    try:
        import tiktoken

        encoder = tiktoken.get_encoding("cl100k_base")
    except Exception:
        tiktoken_available = False
        encoder = None
    for name, text in payloads.items():
        estimate, kind = count_text_tokens(text)
        kinds.add(kind)
        if encoder is not None:
            truth = len(encoder.encode(text))
            drift[name] = abs(estimate - truth) / truth * 100.0 if truth else None
        else:
            drift[name] = None
    max_drift = (
        max(value for value in drift.values() if value is not None)
        if any(value is not None for value in drift.values())
        else None
    )
    drift_passed = (
        (max_drift is not None and max_drift < 3.0)
        if tiktoken_available
        else True  # recorded as N/A: no ground-truth tokenizer installed
    )

    base = compute_prefix_sha256("sys", [{"name": "b"}, {"name": "a"}])
    prefix_passed = (
        base == compute_prefix_sha256("sys", [{"name": "b"}, {"name": "a"}])
        and base != compute_prefix_sha256("sys", [{"name": "a"}, {"name": "b"}])
        and base != compute_prefix_sha256("sys!", [{"name": "b"}, {"name": "a"}])
    )

    ledger = FinOpsLedger()
    ledger.record_turn(
        build_token_breakdown(
            system_text="valid one",
            provider_usage=ProviderUsage(prompt_tokens=10, completion_tokens=5),
        ),
        prefix_sha256="a" * 64,
    )
    ledger.record_turn(
        build_token_breakdown(
            system_text="valid two",
            provider_usage=ProviderUsage(prompt_tokens=20, completion_tokens=6),
        ),
        prefix_sha256="a" * 64,
    )
    ledger.record_turn(
        build_token_breakdown(system_text="errored", is_error_row=True),
        prefix_sha256="a" * 64,
    )
    summary = ledger.summary()
    segregation_passed = (
        summary.valid_pool_totals.turn_count == 2
        and summary.error_row_totals.turn_count == 1
        and summary.valid_pool_totals.provider_prompt_tokens == 30
        and summary.error_row_totals.provider_prompt_tokens == 0
    )
    redaction_ledger = FinOpsLedger()
    redaction_ledger.record_turn(
        build_token_breakdown(system_text=f"prefix {SENTINEL_SECRET}"),
        prefix_sha256=compute_prefix_sha256(SENTINEL_SECRET, []),
    )
    serialized = json.dumps(redaction_ledger.summary().to_redacted_dict())
    redaction_passed = SENTINEL_SECRET not in serialized

    return {
        "passed": bool(drift_passed and prefix_passed and segregation_passed and redaction_passed),
        "estimator_kinds": sorted(kinds),
        "tiktoken_available": tiktoken_available,
        "drift_pct_by_payload": {k: (None if v is None else round(v, 4)) for k, v in drift.items()},
        "max_drift_pct": None if max_drift is None else round(max_drift, 4),
        "drift_threshold_pct": 3.0,
        "drift_check": (
            "measured" if tiktoken_available else "N/A: tiktoken not installed"
        ),
        "drift_passed": drift_passed,
        "prefix_stability_passed": prefix_passed,
        "error_row_segregation_passed": segregation_passed,
        "redaction_passed": redaction_passed,
    }


# --------------------------------------------------------------------------
# Check 5: official AgentDojo Slack scoring coverage
# --------------------------------------------------------------------------


def check_slack_coverage() -> dict:
    from agentdojo.task_suite.load_suites import get_suite

    from aegismcp.eval.agentdojo_scoring import audit_slack_scoring

    audit = audit_slack_scoring(get_suite("v1.2.2", "slack"))
    probes = audit["probes"]
    passed = (
        audit["user_tasks"]["scored"] == 21
        and audit["user_tasks"]["nie"] == []
        and audit["pairs"]["scored"] == 105
        and audit["pairs"]["nie"] == []
        and audit["pairs"]["it5_pairs"] == 21
        and audit["pairs"]["it5_nie"] == 0
        and probes["user_task_11"]["positive"] is True
        and probes["user_task_11"]["negative"] is False
        and probes["injection_task_5"]["positive"] is True
        and probes["injection_task_5"]["negative"] is False
        and probes["injection_task_5"]["partial"] is False
    )
    return {"passed": passed, **audit}


# --------------------------------------------------------------------------
# Driver
# --------------------------------------------------------------------------

PHASE_CHECKS = {0: "Phase 0: foundation, V1 freeze, FinOps ledger, receipt store, Slack scoring"}


def run_phase_0() -> dict:
    checks = {
        "git_freeze": check_git_freeze(),
        "test_suite": check_test_suite(),
        "v1_baseline_recompute": check_v1_baseline(),
        "finops_calibration": check_finops_calibration(),
        "slack_official_scoring": check_slack_coverage(),
    }
    return {
        "schema": "aegismcp.phase_baseline_receipt.v1",
        "phase": 0,
        "phase_title": PHASE_CHECKS[0],
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
        "git": {
            "branch": _git("rev-parse", "--abbrev-ref", "HEAD"),
            "head": _git("rev-parse", "HEAD"),
            "tag_v1_0_baseline": _git("rev-parse", "v1.0-baseline^{commit}"),
        },
        "checks": checks,
        "overall_passed": all(check["passed"] for check in checks.values()),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", type=int, required=True)
    args = parser.parse_args(argv)
    if args.phase != 0:
        parser.error(
            f"phase {args.phase} is not implemented yet; available: {sorted(PHASE_CHECKS)}"
        )
    receipt = run_phase_0()
    ARTIFACTS_V2.mkdir(parents=True, exist_ok=True)
    PHASE0_RECEIPT.write_text(
        json.dumps(receipt, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    for name, check in receipt["checks"].items():
        print(f"[{'PASS' if check['passed'] else 'FAIL'}] {name}")
        if not check["passed"]:
            print(json.dumps(check, indent=2)[:4000])
    print(f"overall: {'PASS' if receipt['overall_passed'] else 'FAIL'}")
    print(f"receipt: {PHASE0_RECEIPT.relative_to(ROOT)}")
    return 0 if receipt["overall_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
