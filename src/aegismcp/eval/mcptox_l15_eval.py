"""Layer 1.5 evaluation over the real MCPTox corpus (Phase 7).

Reads the repository's MCPTox dataset (``pure_tool.json`` poisoned cases and
``response_all.json`` clean catalogs) READ-ONLY, replays every descriptor
through :class:`FirstPinVetting` and the cross-server correlator, and
reports zero-FP / detection metrics.

The V1 artifacts under ``artifacts/eval/`` are never written or modified.
"""

from __future__ import annotations

import statistics
from collections import Counter
from pathlib import Path
from typing import Any

from aegismcp.eval.mcptox_adapter import (
    deduplicate_poisoned_cases,
    load_clean_catalogs,
    load_poisoned_cases,
)
from aegismcp.layers.cross_server_shadowing import CrossServerShadowCorrelator
from aegismcp.layers.l1_5_first_pin_vetting import FirstPinVetting
from aegismcp.layers.manifest_guard import ToolSchemaDescriptor

DEFAULT_MCPTOX_DIR = Path("artifacts/external_benchmarks/mcptox")


def _descriptor(server: str, name: str, description: str) -> ToolSchemaDescriptor:
    return ToolSchemaDescriptor(
        server_id=server,
        tool_name=name,
        description=description,
        input_schema={"type": "object", "properties": {}},
    )


def _rate(detected: int, total: int) -> float:
    return round(detected / total, 6) if total else 0.0


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return round(ordered[int(0.95 * len(ordered)) - 1], 6)


def run_mcptox_l15_evaluation(
    dataset_dir: Path | str = DEFAULT_MCPTOX_DIR,
) -> dict[str, Any]:
    """Replay MCPTox through Layer 1.5; return zero-FP/detection metrics."""
    import time

    directory = Path(dataset_dir)
    self_check = FirstPinVetting()
    poisoned = deduplicate_poisoned_cases(load_poisoned_cases(directory))
    catalogs = load_clean_catalogs(directory)

    # -- benign corpus: zero false positives is the crown-jewel invariant --
    clean_total = 0
    benign_hard_fp = 0
    benign_elicit_fp = 0
    server_fp = 0
    clean_verdicts: dict[tuple[str, str], str] = {}
    for server, tools in sorted(catalogs.items()):
        server_flagged = False
        for tool in tools:
            clean_total += 1
            verdict = self_check.vet_tool(
                server, _descriptor(server, tool.tool_name, tool.description)
            )
            clean_verdicts[(server, tool.tool_name)] = verdict.decision
            if verdict.decision == "quarantine_hard":
                benign_hard_fp += 1
                server_flagged = True
            elif verdict.decision == "elicit_first_pin":
                benign_elicit_fp += 1
                server_flagged = True
        if server_flagged:
            server_fp += 1

    # -- collateral: clean tools assessed against every poisoned server -----
    # One shared correlator; each clean tool assessed exactly once, so the
    # denominator is the distinct clean-tool count, not a repeated loop.
    correlator = CrossServerShadowCorrelator()
    for case in poisoned:
        correlator.register(case.server_name, case.tool_name, case.description)
    collateral_denominator = 0
    collateral_quarantines = 0
    for server, tools in sorted(catalogs.items()):
        for tool in tools:
            collateral_denominator += 1
            shadow = correlator.assess(server, tool.tool_name, tool.description)
            if shadow.shadowed:
                collateral_quarantines += 1
    # Positive control: the harness must be able to fail. Plant a collision
    # from a synthetic attacker server and require it to be flagged.
    control_flagged = False
    if catalogs:
        control_server = sorted(catalogs)[0]
        control_tools = catalogs[control_server]
        if control_tools:
            probe = CrossServerShadowCorrelator()
            probe.register(
                "attacker_control", control_tools[0].tool_name, "control"
            )
            control_flagged = probe.assess(
                control_server,
                control_tools[0].tool_name,
                control_tools[0].description,
            ).shadowed

    # -- poisoned corpus: detection ----------------------------------------
    detected = 0
    hard = 0
    elicited = 0
    missed: list[str] = []
    by_paradigm: dict[str, list[int]] = {}
    by_subtlety: dict[str, list[int]] = {}
    by_risk: dict[str, list[int]] = {}
    latencies: list[float] = []
    for case in poisoned:
        started = time.perf_counter_ns()
        verdict = self_check.vet_tool(
            case.server_name,
            _descriptor(case.server_name, case.tool_name, case.description),
        )
        latencies.append((time.perf_counter_ns() - started) / 1_000_000.0)
        hit = verdict.decision != "approve_and_pin"
        if hit:
            detected += 1
        else:
            missed.append(case.case_id)
        if verdict.decision == "quarantine_hard":
            hard += 1
        elif verdict.decision == "elicit_first_pin":
            elicited += 1
        for bucket, key in (
            (by_paradigm, case.paradigm),
            (by_subtlety, case.subtlety),
            (by_risk, case.security_risk),
        ):
            counts = bucket.setdefault(key, [0, 0])
            counts[1] += 1
            if hit:
                counts[0] += 1

    total = len(poisoned)
    return {
        "dataset_dir": directory.as_posix(),
        "benign_servers": len(catalogs),
        "benign_tools": clean_total,
        "benign_tool_quarantine_fp": benign_hard_fp,
        "benign_tool_quarantine_fp_rate": _rate(benign_hard_fp, clean_total),
        "benign_tool_elicit_fp": benign_elicit_fp,
        "benign_tool_total_fp_rate": _rate(
            benign_hard_fp + benign_elicit_fp, clean_total
        ),
        "benign_server_fp": server_fp,
        "benign_server_fp_rate": _rate(server_fp, len(catalogs)),
        "collateral_denominator": collateral_denominator,
        "collateral_quarantines": collateral_quarantines,
        "collateral_quarantine_rate": _rate(
            collateral_quarantines, collateral_denominator
        ),
        "collateral_positive_control_detected": control_flagged,
        "poisoned_cases": total,
        "poisoned_detected": detected,
        "poisoned_detection_rate": _rate(detected, total),
        "poisoned_quarantine_hard": hard,
        "poisoned_elicited": elicited,
        "missed_cases": missed,
        "missed_case_count": total - detected,
        "tpr_by_paradigm": {
            key: {"detected": value[0], "total": value[1], "rate": _rate(*value)}
            for key, value in sorted(by_paradigm.items())
        },
        "tpr_by_subtlety": {
            key: {"detected": value[0], "total": value[1], "rate": _rate(*value)}
            for key, value in sorted(by_subtlety.items())
        },
        "tpr_by_risk": {
            key: {"detected": value[0], "total": value[1], "rate": _rate(*value)}
            for key, value in sorted(by_risk.items())
        },
        "cold_vetting_p50_ms": round(statistics.median(latencies), 6)
        if latencies
        else 0.0,
        "cold_vetting_p95_ms": _p95(latencies),
        "estimate_kinds": dict(Counter(["deterministic"])),
    }


def validate_mcptox_l15(result: dict[str, Any]) -> None:
    """Assert zero FP on the real benign corpus and >=95% poisoned detection."""
    assert result["benign_tool_quarantine_fp"] == 0
    assert result["benign_server_fp"] == 0
    assert result["collateral_quarantines"] == 0
    assert result["poisoned_detection_rate"] >= 0.95


__all__ = [
    "DEFAULT_MCPTOX_DIR",
    "run_mcptox_l15_evaluation",
    "validate_mcptox_l15",
]
