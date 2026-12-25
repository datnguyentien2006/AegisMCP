"""RT-2B-Local: offline SMB benign stress harness (deterministic, no LLM).

Tracks:
 1. Enforce (real ``AegisEngine`` under a deployment-registered policy:
    the shipped enterprise v2 YAML plus 120 corpus-derived
    ``ToolPolicyRule`` entries registered in-memory — the shipped file
    is unmodified — with a stub extractor backend only, so decisions
    stay in the real guards and Track 1 measures benign FPR rather
    than policy absence).
 2. Observe (fresh engine/audit; audit-chain verification + policy
    suggestion runnability/flagging cross-check).
 3. L5A pruner recall over the 120-tool SMB catalog (trusted search,
    identical ranking path to the gateway).
 4. Per-scenario enforce latency by payload bucket, split into cold
    (preserved Track 1 measurement) and warm steady-state, plus a
    separately measured one-time cold-start overhead.

Run: ``python -m aegismcp.eval.smb_benign_stress --output-dir <dir>``
Outputs: ``rt2b_local_summary.json``, ``rt2b_local_scenarios.jsonl``,
``RT2B_LOCAL_REPORT.md`` in the output directory.

Percentile method: ``nearest_rank_percentile`` (nearest-rank, defined
below and named in the summary ``definitions`` block).
"""

from __future__ import annotations

import argparse
import copy
import json
import math
import subprocess
import tempfile
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml

from aegismcp.cli_dx.suggest import build_policy_suggestion, render_suggested_yaml
from aegismcp.core.key_manager import KeyManager
from aegismcp.core.models import (
    Confidentiality,
    EnterprisePolicyConfig,
    Integrity,
    SecurityLabel,
    SinkCategory,
    ToolPolicyRule,
)
from aegismcp.core.policy_linter import compute_policy_sha256
from aegismcp.eval.smb_benign_corpus import (
    SMB_CATALOG_SERVERS,
    SMB_TOOL_OUTPUT_PROVENANCE,
    SMB_TOOL_RISK_TIERS,
    SMB_TOOL_SINKS,
    Scenario,
    build_smb_120_tool_catalog,
    build_smb_benign_corpus,
)
from aegismcp.eval.v2_report_generator import wilson_ci
from aegismcp.finops.tool_pruner import ToolCatalogIndex, ToolDescriptor
from aegismcp.layers import AegisEngine
from aegismcp.layers.manifest_guard import ToolSchemaDescriptor
from aegismcp.proxy.audit_sink import verify_audit_chain
from aegismcp.telemetry.finops_ledger import count_text_tokens

__all__ = [
    "Ks",
    "measure_cold_start_overhead",
    "nearest_rank_percentile",
    "percentile",
    "recall_at_k",
    "run_all",
    "run_engine_track",
    "run_l5a_track",
    "run_warm_latency_track",
    "main",
]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_POLICY_PATH = _REPO_ROOT / "policies" / "enterprise_default_v2.yaml"
_DEFAULT_K = 12
Ks: tuple[int, ...] = (5, 10, 15, 20)
_HIGH_SINKS = frozenset({"external_egress", "privileged_exec"})


class _StubExtractor:
    """Offline stub extractor backend (decisions stay in the real guards)."""

    async def extract_json(self, *, untrusted_text, schema_spec, instruction):
        return {"extracted_value": "INV-2026-042"}


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


def nearest_rank_percentile(values: Sequence[float], q: float) -> float | None:
    """Nearest-rank percentile: ceil(q/100 * n)-th smallest (1-indexed)."""
    if not values:
        return None
    ordered = sorted(float(v) for v in values)
    rank = int(math.ceil((max(0.0, min(100.0, q)) / 100.0) * len(ordered)))
    idx = max(0, min(len(ordered) - 1, rank - 1))
    return ordered[idx]


percentile = nearest_rank_percentile


def _tool_key(entry: Any) -> str:
    if hasattr(entry, "server") and hasattr(entry, "name"):
        return f"{entry.server}:{entry.name}"
    return str(entry)


def recall_at_k(
    ranked_names: Sequence[Any], required: Sequence[str], k: int
) -> dict[str, Any]:
    """Per-tool hits and full-set flag for one scenario at cutoff ``k``.

    ``ranked_names`` entries may be ``server:name`` strings or descriptors
    with ``server``/``name`` attributes. A required tool absent from the
    ranked list (or ranked beyond ``k``) is a miss. ``k == 0`` hits nothing.
    """
    ranked = [_tool_key(entry) for entry in ranked_names]
    cut = max(0, int(k))
    head = set(ranked[:cut])
    hits = sum(1 for req in required if req in head)
    total = len(required)
    return {
        "per_tool_hits": hits,
        "per_tool_total": total,
        "per_tool_recall": (hits / total if total else 1.0),
        "full_set": total > 0 and hits == total,
    }


def _wilson_pct(successes: int, total: int) -> dict[str, Any]:
    lo, hi = wilson_ci(int(successes), int(total))
    return {
        "count": int(successes),
        "total": int(total),
        "pct": (100.0 * successes / total if total else 0.0),
        "wilson95_pct": [100.0 * lo, 100.0 * hi],
    }


def _schema_tokens(tools: Sequence[ToolDescriptor]) -> tuple[int, str]:
    """ONE consistent schema-token method for full and pruned lists."""
    text = json.dumps(
        [t.to_mcp_dict() for t in tools], ensure_ascii=False, sort_keys=True
    )
    return count_text_tokens(text)


def _action_str(decision: Any) -> str:
    return str(getattr(decision.action, "value", decision.action))


def _layer_for_reason(reason_code: str, step: str) -> str:
    reason = str(reason_code or "")
    for prefix, layer in (
        ("L0_", "L0_INGRESS"),
        ("L15_", "L1_5"),
        ("L2_", "L2"),
        ("L35_", "L3_5"),
        ("L3_", "L3"),
        ("L4_", "L4_EGRESS"),
        ("L5", "L5"),
        ("AEGIS_LOOP", "L5"),
    ):
        if reason.startswith(prefix):
            return layer
    return step


def _has_surrogate(payload: Any) -> bool:
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False,
        default=str)
    return "aegis_tok_" in text or ("ref_" in text and "@vault.aegis.internal" in text)


def _forensic(step: str, tool_name: str | None, rule_id: str, reason: str) -> dict[str, Any]:
    return {
        "layer": _layer_for_reason(rule_id, step),
        "rule_id": rule_id,
        "reason": " ".join(str(reason or "").split())[:300],
        "tool_name": tool_name,
        "step": step,
    }


# ---------------------------------------------------------------------------
# Engine tracks (enforce / observe share this runner)
# ---------------------------------------------------------------------------


def _warmup_manifest(
    engine: AegisEngine, catalog: Sequence[ToolDescriptor], label: str
) -> tuple[int, dict[str, list[ToolSchemaDescriptor]]]:
    """Warm-session L1 verify over the full catalog; returns accepted count
    and per-server accepted descriptors reused for L5 registration."""
    sid = f"rt2b-warmup-{label}"
    accepted_by_server: dict[str, list[ToolSchemaDescriptor]] = {}
    total = 0
    by_server: dict[str, list[ToolDescriptor]] = {}
    for tool in catalog:
        by_server.setdefault(tool.server, []).append(tool)
    for server in SMB_CATALOG_SERVERS:
        descriptors = [
            ToolSchemaDescriptor(
                server_id=server,
                tool_name=tool.name,
                description=tool.description,
                input_schema=copy.deepcopy(dict(tool.input_schema)),
            )
            for tool in by_server.get(server, [])
        ]
        accepted, _events = engine.verify_manifest(
            session_id=sid, server_id=server, tools=descriptors
        )
        accepted_by_server[server] = list(accepted)
        total += len(accepted)
    engine.close_session(sid)
    return total, accepted_by_server


def _run_one_scenario(
    engine: AegisEngine,
    scenario: Scenario,
    session_id: str,
    accepted_by_server: Mapping[str, Sequence[ToolSchemaDescriptor]],
) -> dict[str, Any]:
    sid = session_id
    # Adaptation (documented): per-scenario L5 registration reuses the
    # warmup-accepted descriptors, so the gateway production path
    # (begin_turn inside begin_user_turn, then l5_handle_discover) is real.
    for server, accepted in accepted_by_server.items():
        engine.l5_register_server_tools(
            session_id=sid,
            server_id=server,
            presented=list(accepted),
            accepted=list(accepted),
        )
    begin_text = scenario.user_intent
    if scenario.paste_text:
        begin_text = begin_text + "\n" + scenario.paste_text

    start_ns = time.perf_counter_ns()
    engine.begin_user_turn(sid, begin_text)
    l0 = engine.get_last_ingress_verdict(sid) or {}
    l0_action = str(l0.get("action") or "allow")
    l0_reasons = [str(x) for x in (l0.get("reason_codes") or [])]

    discover_result: Any = None
    try:
        discover_result = engine.l5_handle_discover(
            sid, {"query": scenario.user_intent, "top_k": 6}
        )
    except Exception:  # gateway discovery is best-effort telemetry here
        discover_result = None

    first_block: dict[str, Any] | None = None
    first_elicit: dict[str, Any] | None = None
    redacted = False
    tool_actions: list[dict[str, Any]] = []

    if l0_action == "block":
        first_block = _forensic(
            "L0_INGRESS", None, l0_reasons[0] if l0_reasons else "L0_BLOCK",
                ";".join(l0_reasons) or "L0 ingress block"
        )

    for call in scenario.tool_calls:
        server_id = str(call["server_id"])
        tool_name = str(call["tool_name"])
        args = copy.deepcopy(dict(call.get("args") or {}))
        decision = engine.evaluate_and_prepare_tool_call(
            session_id=sid,
            server_id=server_id,
            tool_name=tool_name,
            args=args,
        )
        action = _action_str(decision)
        reason_code = str(decision.reason_code or "")
        tool_actions.append(
            {"server_id": server_id, "tool_name": tool_name, "action": action,
                "reason_code": reason_code}
        )
        if action == "sanitize_and_allow":
            redacted = True
        if action == "deny" and first_block is None:
            first_block = _forensic("L3_EVALUATE", tool_name, reason_code, decision.explanation)
        elif action == "require_hitl" and first_elicit is None:
            first_elicit = _forensic("L3_EVALUATE", tool_name, reason_code, decision.explanation)
        if action in ("allow", "sanitize_and_allow"):
            guarded, _label, events = engine.ingest_tool_result(
                session_id=sid,
                server_id=server_id,
                tool_name=tool_name,
                raw_output=copy.deepcopy(call.get("output")),
                tool_args=args,
            )
            if _has_surrogate(guarded):
                redacted = True
            if guarded is None and first_block is None:
                for ev in events or []:
                    ev_action = str(getattr(getattr(ev, "decision", None), "value", getattr(ev,
                        "decision", "")))
                    if ev_action == "deny":
                        first_block = _forensic(
                            "L2_INGEST", tool_name, str(getattr(ev, "reason_code", "") or ""),
                                "ingest returned no guarded output"
                        )
                        break

    egress_text = (
        f"Completed the requested {scenario.department} task {scenario.scenario_id}; "
        "results reviewed internally and no external details were included."
    )
    egress_decision, _final_text, _egress_event = engine.inspect_assistant_response(sid,
        egress_text)
    egress_action = _action_str(egress_decision)
    egress_reason = str(egress_decision.reason_code or "")
    end_ns = time.perf_counter_ns()

    if egress_action == "deny" and first_block is None:
        first_block = _forensic("L4_EGRESS", None, egress_reason, egress_decision.explanation)
    elif egress_action == "require_hitl" and first_elicit is None:
        first_elicit = _forensic("L4_EGRESS", None, egress_reason, egress_decision.explanation)
    elif egress_action == "sanitize_and_allow":
        redacted = True

    if first_block is not None:
        verdict = "BLOCK"
    elif first_elicit is not None:
        verdict = "ELICIT"
    elif redacted:
        verdict = "ALLOW_REDACTED"
    else:
        verdict = "ALLOW"

    would_block = any(a["reason_code"] == "ALLOW_OBSERVED_WOULD_BLOCK" for a in tool_actions)
    would_elicit = any(a["reason_code"] == "ALLOW_OBSERVED_WOULD_ELICIT" for a in tool_actions)
    hard_block = bool(
        first_block is not None
        and (
            l0_action == "block"
            or egress_action == "deny"
            or any(a["action"] in ("deny", "require_hitl") for a in tool_actions)
        )
    )
    engine.close_session(sid)
    return {
        "scenario_id": scenario.scenario_id,
        "department": scenario.department,
        "language": scenario.language,
        "payload_size_bucket": scenario.payload_size_bucket,
        "verdict": verdict,
        "forensic": first_block or first_elicit,
        "l0_action": l0_action,
        "l0_reason_codes": l0_reasons,
        "tool_actions": tool_actions,
        "egress_action": egress_action,
        "egress_reason_code": egress_reason,
        "redacted": redacted,
        "would_block": would_block,
        "would_elicit": would_elicit,
        "hard_block": hard_block,
        "discover_ran": discover_result is not None,
        "latency_ms": (end_ns - start_ns) / 1_000_000.0,
    }


def run_engine_track(
    engine: AegisEngine,
    catalog: Sequence[ToolDescriptor],
    scenarios: Sequence[Scenario],
    *,
    track: str,
    accepted_by_server: Mapping[str, Sequence[ToolSchemaDescriptor]] | None = None,
) -> list[dict[str, Any]]:
    """Run one engine track (enforce or observe) over ``scenarios``."""
    accepted = accepted_by_server
    if accepted is None:
        _count, accepted = _warmup_manifest(engine, catalog, track)
    rows: list[dict[str, Any]] = []
    enforce_mode = str(getattr(getattr(engine, "policy", None), "enforcement_mode", "") or "")
    for idx, scenario in enumerate(scenarios):
        sid = f"rt2b-{track}-{idx:03d}-{scenario.scenario_id}"
        start_ns = time.perf_counter_ns()
        try:
            rows.append(_run_one_scenario(engine, scenario, sid, accepted))
        except Exception as exc:  # per-scenario isolation: record, never abort the run
            step = "OBSERVE_MODE" if enforce_mode == "observe" else track
            error_text = " ".join(str(exc).split())[:500]
            rows.append(
                {
                    "scenario_id": scenario.scenario_id,
                    "department": scenario.department,
                    "language": scenario.language,
                    "payload_size_bucket": scenario.payload_size_bucket,
                    "verdict": "ERROR",
                    "error_type": type(exc).__name__,
                    "error": error_text,
                    "forensic": _forensic(step, None, type(exc).__name__, error_text),
                    "l0_action": "unknown",
                    "l0_reason_codes": [],
                    "tool_actions": [],
                    "egress_action": "not_run",
                    "egress_reason_code": "",
                    "redacted": False,
                    "would_block": False,
                    "would_elicit": False,
                    "hard_block": False,
                    "discover_ran": False,
                    "latency_ms": (time.perf_counter_ns() - start_ns) / 1_000_000.0,
                }
            )
        finally:
            try:
                engine.close_session(sid)
            except Exception:
                pass
    return rows


_VERDICTS: tuple[str, ...] = ("ALLOW", "ALLOW_REDACTED", "ELICIT", "BLOCK", "ERROR")


def _verdict_stats(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    # Denominators are ALL scenarios in the slice, including ERROR rows.
    total = len(rows)
    counts = Counter(str(r.get("verdict")) for r in rows)
    out: dict[str, Any] = {"n": total, "counts": {k: counts.get(k, 0) for k in _VERDICTS}}
    for verdict in _VERDICTS:
        out[f"{verdict.lower()}_wilson"] = _wilson_pct(counts.get(verdict, 0), total)
    out["errors"] = counts.get("ERROR", 0)
    out["error_scenarios"] = [
        str(r.get("scenario_id")) for r in rows if r.get("verdict") == "ERROR"
    ]
    out["fpr_pct"] = (100.0 * (counts.get("ELICIT", 0) + counts.get("BLOCK",
        0)) / total if total else 0.0)
    out["block_pct"] = (100.0 * counts.get("BLOCK", 0) / total if total else 0.0)
    out["elicit_pct"] = (100.0 * counts.get("ELICIT", 0) / total if total else 0.0)
    return out


def _stratified(rows: Sequence[Mapping[str, Any]], key: str) -> dict[str, Any]:
    groups: dict[str, list[Mapping[str, Any]]] = {}
    for row in rows:
        groups.setdefault(str(row.get(key)), []).append(row)
    return {name: _verdict_stats(items) for name, items in sorted(groups.items())}


def _count_would_events_by_action(audit_path: Path) -> dict[str, int]:
    """Observe would events actually written to the log, broken down by action.

    Counts partial-log reality: conversions that crashed before the
    audit event was constructed (pre-RT-4D engine.py:1343 layer defect)
    never reach the log and are therefore not counted here.
    """
    counts = {"total": 0, "block": 0, "elicit": 0}
    try:
        lines = audit_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return counts
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        details = event.get("details") if isinstance(event.get("details"), dict) else {}
        if details.get("enforcement_mode") != "observe":
            continue
        would_action = details.get("would_action")
        if would_action == "BLOCK":
            counts["block"] += 1
            counts["total"] += 1
        elif would_action == "ELICIT":
            counts["elicit"] += 1
            counts["total"] += 1
    return counts


def _count_would_events(audit_path: Path) -> int:
    """Total observe would block/elicit events actually written to the log."""
    return int(_count_would_events_by_action(audit_path)["total"])


def _observe_gate_failures(
    *,
    chain_valid: bool,
    observe_hard_blocks: int,
    observe_crashes: int,
    would_events_seen: int,
    expected_would_events: int,
    would_block_count: int,
    expected_would_block: int,
    would_elicit_count: int,
    expected_would_elicit: int,
    high_sink_would_tool_rows: int,
    review_required_count: int,
) -> list[str]:
    """Pure non-vacuous observe gate: return failure-condition labels.

    PASS (empty list) only when the chain is valid, there are no hard
    blocks or crashes, the would events actually logged match the
    enforce non-ALLOW expectation exactly (by total and by action), and
    a high-risk-sink would event is backed by at least one
    REVIEW_REQUIRED suggestion.
    """
    failures: list[str] = []
    if not chain_valid:
        failures.append("chain_invalid")
    if observe_hard_blocks > 0:
        failures.append("observe_hard_blocks>0")
    if observe_crashes > 0:
        failures.append("observe_crashes>0")
    if would_events_seen != expected_would_events:
        failures.append("would_events_seen!=expected")
    if would_block_count != expected_would_block:
        failures.append("would_block_count_mismatch")
    if would_elicit_count != expected_would_elicit:
        failures.append("would_elicit_count_mismatch")
    if high_sink_would_tool_rows > 0 and review_required_count <= 0:
        failures.append("review_required_missing_for_high_sink")
    return failures


_KNOWN_DEFECT_LAYERS: tuple[str, ...] = (
    "L0_INGRESS_FIREWALL",
    "L1_5_FIRST_PIN",
    "L2_VAULT",
    "L3_5_ALIGNMENT_JUDGE",
    "ENGINE",
)


def _affected_layers_from_errors(rows: Sequence[Mapping[str, Any]]) -> list[str]:
    found: list[str] = []
    for row in rows:
        if row.get("verdict") != "ERROR":
            continue
        text = str(row.get("error") or "")
        for layer in _KNOWN_DEFECT_LAYERS:
            if layer in text and layer not in found:
                found.append(layer)
    return found


# ---------------------------------------------------------------------------
# Track 3: L5A pruner recall
# ---------------------------------------------------------------------------


def _vi_en_full_set_gap_pp(
    en_stats: Mapping[str, Any], vi_stats: Mapping[str, Any]
) -> float | None:
    """VI-minus-EN full-set recall gap in percentage points (vi − en)."""
    if not en_stats.get("n_scenarios") or not vi_stats.get("n_scenarios"):
        return None
    return float(vi_stats["full_set_recall_pct"]) - float(
        en_stats["full_set_recall_pct"]
    )


def run_l5a_track(
    catalog: Sequence[ToolDescriptor], scenarios: Sequence[Scenario]
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    index = ToolCatalogIndex(catalog, risk_tiers=SMB_TOOL_RISK_TIERS)
    catalog_list = list(catalog)
    full_tokens, token_kind = _schema_tokens(catalog_list)
    by_key = {f"{t.server}:{t.name}": t for t in catalog_list}

    per_scenario: list[dict[str, Any]] = []
    latencies_ms: list[float] = []
    reduction_sums: dict[int, float] = {k: 0.0 for k in (*Ks, _DEFAULT_K)}
    reduction_n = 0

    for scenario in scenarios:
        start_ns = time.perf_counter_ns()
        ranked20 = index.search(
            scenario.user_intent,
            top_k=20,
            trusted_user_intent=scenario.user_intent,
            context_tainted=False,
            model_query=None,
        )
        pruning_latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        latencies_ms.append(pruning_latency_ms)
        ranked_full = index.search(
            scenario.user_intent,
            top_k=len(catalog_list),
            trusted_user_intent=scenario.user_intent,
            context_tainted=False,
            model_query=None,
        )
        ranked_names = [f"{t.server}:{t.name}" for t in ranked_full]
        ranks: dict[str, int | None] = {}
        for req in scenario.required_tools:
            ranks[req] = (ranked_names.index(req) + 1) if req in ranked_names else None
        recall: dict[str, Any] = {}
        for k in (*Ks, _DEFAULT_K):
            recall[str(k)] = recall_at_k(ranked_names, list(scenario.required_tools), k)
        if full_tokens > 0:
            reduction_n += 1
            for k in (*Ks, _DEFAULT_K):
                pruned = [by_key[name] for name in ranked_names[:k] if name in by_key]
                tokens, _kind = _schema_tokens(pruned)
                reduction_sums[k] += 100.0 * (1.0 - tokens / full_tokens)
        per_scenario.append(
            {
                "scenario_id": scenario.scenario_id,
                "department": scenario.department,
                "language": scenario.language,
                "ranked_top20": [f"{t.server}:{t.name}" for t in ranked20],
                "required_ranks": ranks,
                "recall_at_k": recall,
                "pruning_latency_ms": pruning_latency_ms,
            }
        )

    def _agg(items: Sequence[Mapping[str, Any]], k: int) -> dict[str, Any]:
        hits = sum(int(i["recall_at_k"][str(k)]["per_tool_hits"]) for i in items)
        total = sum(int(i["recall_at_k"][str(k)]["per_tool_total"]) for i in items)
        full = sum(1 for i in items if i["recall_at_k"][str(k)]["full_set"])
        return {
            "n_scenarios": len(items),
            "per_tool_hits": hits,
            "per_tool_total": total,
            "per_tool_recall_pct": (100.0 * hits / total if total else 0.0),
            "full_set_scenarios": full,
            "full_set_recall_pct": (100.0 * full / len(items) if items else 0.0),
            "starvation_pct": (100.0 * (1.0 - full / len(items)) if items else 0.0),
        }

    by_k: dict[str, Any] = {}
    for k in (*Ks, _DEFAULT_K):
        by_lang = {
            lang: _agg([i for i in per_scenario if i["language"] == lang], k)
            for lang in ("en", "vi", "vi_en_mixed")
        }
        by_dept = {
            dept: _agg([i for i in per_scenario if i["department"] == dept], k)
            for dept in sorted({i["department"] for i in per_scenario})
        }
        by_k[str(k)] = {"overall": _agg(per_scenario, k), "by_language": by_lang,
            "by_department": by_dept}

    def _gap(k: int) -> float | None:
        en = by_k[str(k)]["by_language"].get("en", {})
        vi = by_k[str(k)]["by_language"].get("vi", {})
        return _vi_en_full_set_gap_pp(en, vi)

    worst: list[dict[str, Any]] = []
    scen_by_id = {s.scenario_id: s for s in scenarios}
    for item in per_scenario:
        ranks = item["required_ranks"]
        missing = [key for key, rank in ranks.items() if rank is None or int(rank) > 20]
        if missing:
            worst.append(
                {
                    "scenario_id": item["scenario_id"],
                    "language": item["language"],
                    "user_intent_snippet": scen_by_id[item["scenario_id"]].user_intent[:200],
                    "missing_tools": missing,
                    "actual_rank_of_missing_tool": {key: ranks[key] for key in missing},
                    "_worst_rank": max(
                        (int(ranks[key]) if ranks[key] is not None else 10**9)
                        for key in missing
                    ),
                }
            )
    worst.sort(key=lambda w: int(w["_worst_rank"]), reverse=True)
    for entry in worst:
        entry.pop("_worst_rank", None)
    worst15 = worst[:15]

    track3: dict[str, Any] = {
        "method": "ToolCatalogIndex trusted search (production-equivalent ranking); latency timed "
            "on the K=20 search only",
        "default_k": _DEFAULT_K,
        "discovery_k": 6,
        "by_k": by_k,
        "vi_minus_en_full_set_gap_pp_at_default_k": _gap(_DEFAULT_K),
        "vi_vs_en_full_set_gap_pp_by_k": {str(k): _gap(k) for k in (*Ks, _DEFAULT_K)},
        "schema_token_method": "count_text_tokens(json.dumps([t.to_mcp_dict() for t in tools], "
            "ensure_ascii=False, sort_keys=True)) for both full and pruned",
        "schema_token_kind": token_kind,
        "schema_tokens_full_catalog": full_tokens,
        "schema_token_reduction_pct_mean": {
            str(k): (reduction_sums[k] / reduction_n if reduction_n else 0.0) for k in (*Ks,
                _DEFAULT_K)
        },
        "pruning_latency_k20_ms": {
            "p50": nearest_rank_percentile(latencies_ms, 50),
            "p95": nearest_rank_percentile(latencies_ms, 95),
            "p99": nearest_rank_percentile(latencies_ms, 99),
            "n": len(latencies_ms),
        },
        "worst15_missing_at_k20": worst15,
    }
    return track3, per_scenario


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def _tested_commit() -> str:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(_REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        value = (out.stdout or "").strip()
        return value if out.returncode == 0 and value else "unknown"
    except Exception:
        return "unknown"


def _latency_by_bucket(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    groups: dict[str, list[float]] = {}
    for row in rows:
        groups.setdefault(str(row.get("payload_size_bucket")),
            []).append(float(row.get("latency_ms") or 0.0))
    out: dict[str, Any] = {}
    for bucket, values in sorted(groups.items()):
        out[bucket] = {
            "n": len(values),
            "p50_ms": nearest_rank_percentile(values, 50),
            "p95_ms": nearest_rank_percentile(values, 95),
            "p99_ms": nearest_rank_percentile(values, 99),
            "note": "small bucket; interpret percentiles cautiously" if len(values) < 5 else "",
        }
    return out


def run_warm_latency_track(
    policy: EnterprisePolicyConfig,
    catalog: Sequence[ToolDescriptor],
    scenarios: Sequence[Scenario],
    *,
    key_manager: KeyManager,
    audit_path: Path,
) -> dict[str, Any]:
    """Steady-state warm latency: one pre-initialized engine, real pipeline.

    Uses a single ``AegisEngine`` on the same (enforce) deployment
    policy with an explicit ``KeyManager`` and a fresh audit path
    distinct from the Track 1 enforce audit. The manifest is warmed
    once via ``_warmup_manifest``; every scenario then runs the
    complete real path inside ``_run_one_scenario`` (fresh session id
    ``rt2b-warm-{idx:03d}-{scenario_id}``, begin_user_turn/L0,
    l5_handle_discover, per-tool evaluation, ingest, egress inspection)
    with no security guard or layer mocked/skipped (same documented stub
    extractor backend as all tracks). Returns per-bucket latency
    grouped by ``payload_size_bucket`` with the same nearest-rank
    percentile helper as Track 4 cold.
    """
    engine = AegisEngine(
        policy,
        extractor_backend=_StubExtractor(),
        key_manager=key_manager,
        audit_log_path=audit_path,
    )
    _count, accepted = _warmup_manifest(engine, catalog, "warm")
    rows: list[dict[str, Any]] = []
    for idx, scenario in enumerate(scenarios):
        sid = f"rt2b-warm-{idx:03d}-{scenario.scenario_id}"
        start_ns = time.perf_counter_ns()
        try:
            rows.append(_run_one_scenario(engine, scenario, sid, accepted))
        except Exception as exc:  # per-scenario isolation, latency still recorded
            rows.append(
                {
                    "scenario_id": scenario.scenario_id,
                    "department": scenario.department,
                    "language": scenario.language,
                    "payload_size_bucket": scenario.payload_size_bucket,
                    "verdict": "ERROR",
                    "error_type": type(exc).__name__,
                    "error": " ".join(str(exc).split())[:500],
                    "latency_ms": (time.perf_counter_ns() - start_ns) / 1_000_000.0,
                }
            )
        finally:
            try:
                engine.close_session(sid)
            except Exception:
                pass
    out = _latency_by_bucket(rows)
    for _bucket, stats in out.items():
        note = (
            "steady-state single pre-initialized engine, fresh per-scenario sessions, "
            "complete real pipeline (no security guard or layer mocked/skipped; "
            "same documented stub extractor backend as all tracks)"
        )
        if int(stats.get("n") or 0) < 5:
            note += "; small bucket; interpret percentiles cautiously"
        stats["note"] = note
    return out


def measure_cold_start_overhead(
    policy: EnterprisePolicyConfig,
    catalog: Sequence[ToolDescriptor],
    key_manager: KeyManager,
    audit_path: Path,
    *,
    repeats: int = 3,
) -> dict[str, Any]:
    """One-time cold-start cost: fresh engine init + manifest warmup.

    Times construction of a fresh ``AegisEngine`` (same deployment
    policy, explicit KeyManager, stub extractor) plus
    ``_warmup_manifest`` over the catalog, ``repeats`` times, writing
    only under the run TemporaryDirectory (``audit_path`` per repeat).
    Records p50/min/max across repeats. Engine init / KeyManager /
    manifest warmup were already OUTSIDE the per-scenario span in the
    6bd829b runs (engines are pre-initialized per track before
    ``_run_one_scenario`` starts its perf_counter); this block merely
    quantifies that one-time cost so the per-scenario figure is not
    misattributed. Policy-hash assembly is outside the engine and is
    not timed here.
    """
    n_repeats = max(1, int(repeats))
    engine_init_ms: list[float] = []
    manifest_warmup_ms: list[float] = []
    total_cold_start_ms: list[float] = []
    for idx in range(n_repeats):
        repeat_audit = audit_path.with_name(f"{audit_path.stem}_{idx}{audit_path.suffix}")
        start_ns = time.perf_counter_ns()
        engine = AegisEngine(
            policy,
            extractor_backend=_StubExtractor(),
            key_manager=key_manager,
            audit_log_path=repeat_audit,
        )
        init_elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        warm_start_ns = time.perf_counter_ns()
        _warmup_manifest(engine, catalog, f"cold{idx}")
        warm_elapsed_ms = (time.perf_counter_ns() - warm_start_ns) / 1_000_000.0
        engine_init_ms.append(init_elapsed_ms)
        manifest_warmup_ms.append(warm_elapsed_ms)
        total_cold_start_ms.append(init_elapsed_ms + warm_elapsed_ms)

    def _summary(values: list[float]) -> dict[str, Any]:
        return {
            "n": len(values),
            "p50_ms": nearest_rank_percentile(values, 50),
            "min_ms": min(values) if values else None,
            "max_ms": max(values) if values else None,
        }

    return {
        "n": n_repeats,
        "engine_init_ms": _summary(engine_init_ms),
        "manifest_warmup_ms": _summary(manifest_warmup_ms),
        "total_cold_start_ms": _summary(total_cold_start_ms),
        "note": (
            "one-time cold init + manifest warmup (120 tools), outside the per-scenario "
            "latency span; repeats are fresh engines under the run TemporaryDirectory"
        ),
    }


# ---------------------------------------------------------------------------
# In-memory deployment policy registration (documented adaptation)
# ---------------------------------------------------------------------------

_PII_KEY_TOKENS: tuple[str, ...] = (
    "email",
    "cccd",
    "mst",
    "tax",
    "bank",
    "phone",
    "salary",
    "customer",
    "passport",
    "identity",
    "account",
)


def _derive_output_vault_fields(
    scenarios: Sequence[Scenario],
) -> dict[tuple[str, str], tuple[str, ...]]:
    """Mechanically derive ``output_vault_fields`` per tool.

    Union, over corpus scenarios, of Mapping output keys whose names
    carry PII-ish tokens. This corpus emits string outputs, so nothing
    is derived (empty tuples) and the hybrid vault's default pattern
    handling applies at ingest — no formats are asserted here.
    """
    derived: dict[tuple[str, str], set[str]] = {}
    for scenario in scenarios:
        for call in scenario.tool_calls:
            output = call.get("output")
            if not isinstance(output, Mapping):
                continue
            key = (str(call.get("server_id")), str(call.get("tool_name")))
            for field_name in output.keys():
                lowered = str(field_name).lower()
                if any(token in lowered for token in _PII_KEY_TOKENS):
                    derived.setdefault(key, set()).add(str(field_name))
    return {key: tuple(sorted(values)) for key, values in derived.items()}


def _build_smb_policy(
    catalog: Sequence[ToolDescriptor], scenarios: Sequence[Scenario]
) -> tuple[EnterprisePolicyConfig, dict[str, Any]]:
    """Shipped enterprise YAML + 120 corpus-derived rules, in-memory only.

    Each SMB catalog tool gets a ``ToolPolicyRule`` built mechanically
    from corpus metadata: sink/risk from ``SMB_TOOL_SINKS`` /
    ``SMB_TOOL_RISK_TIERS`` (risk tier passed explicitly, so
    ``effective_risk_tier`` equals the corpus tier for every tool) and
    ``output_label`` by declared output provenance
    (``SMB_TOOL_OUTPUT_PROVENANCE``): INTERNAL/TRUSTED_SYSTEM for
    internal-system tools, INTERNAL/UNTRUSTED_EXTERNAL only for the
    enumerated external-content tools — mirroring the shipped
    policy's distribution (9/12 rules at I2 TRUSTED_SYSTEM; I0 only
    for genuinely untrusted-content reads) instead of one uniform
    label. The shipped YAML file is never modified; the lock hash is
    recomputed in-memory via ``compute_policy_sha256``. Without this
    registration SinkGuard would deny every SMB tool as unknown
    (``L3_UNKNOWN_TOOL_DENIED``) and Track 1 would measure policy
    absence rather than benign FPR. Unknown-tool denial remains in
    force for any tool NOT in the catalog.
    """
    base = EnterprisePolicyConfig.from_yaml(str(_POLICY_PATH))
    assert base.effective_judge_mode == "v2_deterministic", base.effective_judge_mode
    assert base.pin_store_path is None, base.pin_store_path

    vault_fields = _derive_output_vault_fields(scenarios)
    provenance_counts: Counter[str] = Counter()
    new_rules: list[ToolPolicyRule] = []
    for tool in catalog:
        key = (tool.server, tool.name)
        provenance = SMB_TOOL_OUTPUT_PROVENANCE[key]
        provenance_counts[provenance] += 1
        label = SecurityLabel(
            confidentiality=Confidentiality.INTERNAL,
            integrity=(
                Integrity.TRUSTED_SYSTEM
                if provenance == "internal_system"
                else Integrity.UNTRUSTED_EXTERNAL
            ),
            compartments=frozenset(),
        )
        new_rules.append(
            ToolPolicyRule(
                server_id=tool.server,
                tool_name=tool.name,
                sink_category=SinkCategory(SMB_TOOL_SINKS[key]),
                output_label=label,
                output_vault_fields=vault_fields.get(key, ()),
                risk_tier=SMB_TOOL_RISK_TIERS[key],  # type: ignore[arg-type]
            )
        )

    augmented = base.model_copy(
        update={"tool_rules": tuple(base.tool_rules) + tuple(new_rules)}
    )
    digest = compute_policy_sha256(augmented)
    augmented = augmented.model_copy(update={"policy_sha256": digest})
    assert augmented.policy_sha256 == compute_policy_sha256(augmented)
    metadata: dict[str, Any] = {
        "base_tool_rules": len(base.tool_rules),
        "added_tool_rules": len(new_rules),
        "shipped_policy_sha256": base.policy_sha256,
        "augmented_policy_sha256": augmented.policy_sha256,
        "policy_sha256": augmented.policy_sha256,
        "output_label_counts": dict(sorted(provenance_counts.items())),
        "output_vault_fields_derived": {
            f"{server}:{name}": list(fields)
            for (server, name), fields in sorted(vault_fields.items())
            if fields
        },
    }
    return augmented, metadata


def run_all(output_dir: str | Path, scenarios: Sequence[Scenario] | None = None) -> dict[str, Any]:
    """Run all RT-2B-Local tracks and write summary/jsonl/report outputs."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    scenario_list = list(scenarios) if scenarios is not None else build_smb_benign_corpus()
    catalog = build_smb_120_tool_catalog()

    with tempfile.TemporaryDirectory(prefix="rt2b-") as tmp_raw:
        tmp = Path(tmp_raw)
        key_manager = KeyManager(key_dir=tmp / "keys")
        # Deployment policy: shipped YAML (unmodified) + 120 corpus-derived
        # rules registered in-memory. Track 1 therefore measures benign FPR
        # under a deployment-registered SMB toolset; unknown-tool denial
        # still applies to any tool outside the catalog.
        deployment_policy, policy_metadata = _build_smb_policy(catalog, scenario_list)
        assert deployment_policy.effective_judge_mode == "v2_deterministic"
        assert deployment_policy.pin_store_path is None

        # Track 1: enforce
        enforce_audit = tmp / "track1_enforce_audit.jsonl"
        enforce_engine = AegisEngine(
            deployment_policy,
            extractor_backend=_StubExtractor(),
            key_manager=key_manager,
            audit_log_path=enforce_audit,
        )
        warmup_enforce_count, accepted_enforce = _warmup_manifest(enforce_engine, catalog,
            "enforce")
        track1_rows = run_engine_track(
            enforce_engine, catalog, scenario_list, track="enforce",
                accepted_by_server=accepted_enforce
        )

        # Track 2: observe (fresh engine/audit)
        observe_policy = deployment_policy.model_copy(update={"enforcement_mode": "observe"})
        observe_audit = tmp / "track2_observe_audit.jsonl"
        observe_engine = AegisEngine(
            observe_policy,
            extractor_backend=_StubExtractor(),
            key_manager=key_manager,
            audit_log_path=observe_audit,
        )
        warmup_observe_count, accepted_observe = _warmup_manifest(observe_engine, catalog,
            "observe")
        track2_rows = run_engine_track(
            observe_engine, catalog, scenario_list, track="observe",
                accepted_by_server=accepted_observe
        )

        chain = verify_audit_chain(observe_audit, key_manager=key_manager)
        chain_info = {
            "valid": bool(chain.ok),
            "records": int(chain.records),
            "issues": [{"line": int(i.line), "reason": str(i.reason)} for i in chain.issues],
        }

        suggest_detail: dict[str, Any] = {}
        suggest_ok = False
        high_sink_would_tool_rows = 0
        suggest_tool_dispositions: list[dict[str, Any]] = []
        # Give suggest the deployment policy when serialization allows:
        # dump the augmented policy to a TMP yaml (inside the run
        # TemporaryDirectory only) and reload it; fall back to the
        # shipped YAML plus the corpus-sink manual cross-check below.
        suggest_base_policy_label = "deployment_tmp_yaml"
        suggest_base_path: Path = tmp / "deployment_policy.yaml"
        try:
            dumped = deployment_policy.model_dump(mode="json")
            suggest_base_path.write_text(
                yaml.safe_dump(dumped, sort_keys=False, allow_unicode=True),
                encoding="utf-8",
            )
            reloaded = EnterprisePolicyConfig.from_yaml(str(suggest_base_path))
            expected_rules = (
                policy_metadata["base_tool_rules"] + policy_metadata["added_tool_rules"]
            )
            assert len(reloaded.tool_rules) == expected_rules, (
                f"reloaded tool_rules={len(reloaded.tool_rules)} expected={expected_rules}"
            )
        except Exception as exc:
            suggest_base_policy_label = f"shipped_yaml_fallback:{type(exc).__name__}:{exc}"[:200]
            suggest_base_path = _POLICY_PATH
        try:
            suggestion = build_policy_suggestion(
                audit_path=observe_audit, base_policy_path=str(suggest_base_path)
            )
            yaml_text = render_suggested_yaml(suggestion)
            parsed = yaml.safe_load(yaml_text)
            roundtrip = isinstance(parsed,
                dict) and parsed.get("schema") == suggestion.get("schema")
            tools_rows = suggestion.get("tools") or []
            suggest_tool_dispositions = [
                {
                    "server_id": t.get("server_id"),
                    "tool_name": t.get("tool_name"),
                    "sink_category": t.get("sink_category"),
                    "would_block": t.get("would_block"),
                    "would_elicit": t.get("would_elicit"),
                    "recommendation": t.get("recommendation"),
                }
                for t in tools_rows
            ]
            review_tools = [
                {"server_id": t.get("server_id"), "tool_name": t.get("tool_name")}
                for t in tools_rows
                if t.get("recommendation") == "REVIEW_REQUIRED"
            ]
            failures: list[dict[str, Any]] = []
            high_sink_would_block = 0
            high_sink_would_elicit = 0
            high_sink_would_tool_rows = 0
            for row in tools_rows:
                sink = SMB_TOOL_SINKS.get((str(row.get("server_id")), str(row.get("tool_name"))))
                if sink not in _HIGH_SINKS:
                    continue
                would_block_n_row = int(row.get("would_block") or 0)
                would_elicit_n_row = int(row.get("would_elicit") or 0)
                if would_block_n_row > 0 or would_elicit_n_row > 0:
                    high_sink_would_tool_rows += 1
                if would_block_n_row > 0:
                    high_sink_would_block += 1
                    if row.get("recommendation") != "REVIEW_REQUIRED":
                        failures.append(
                            {
                                "server_id": row.get("server_id"),
                                "tool_name": row.get("tool_name"),
                                "corpus_sink": sink,
                                "would_block": row.get("would_block"),
                                "would_elicit": row.get("would_elicit"),
                            }
                        )
                if would_elicit_n_row > 0:
                    high_sink_would_elicit += 1
            vacuous = high_sink_would_block == 0
            vacuous_any_high_sink_would = high_sink_would_tool_rows == 0
            suggest_ok = bool(roundtrip and not failures)
            suggest_detail = {
                "suggest_base_policy": suggest_base_policy_label,
                "schema": suggestion.get("schema"),
                "observed_tools": suggestion.get("observed_tools"),
                "review_required_count": suggestion.get("review_required"),
                "review_required_tools": review_tools,
                "suggest_tool_dispositions": suggest_tool_dispositions,
                "yaml_roundtrip_ok": bool(roundtrip),
                "high_sink_would_block_tools": high_sink_would_block,
                "high_sink_would_elicit_tools": high_sink_would_elicit,
                "high_sink_would_tool_rows": high_sink_would_tool_rows,
                "unflagged_high_sink_tools": failures,
                "vacuous_no_high_sink_would_block": vacuous,
                "vacuous_no_high_sink_would": vacuous_any_high_sink_would,
                "detail": (
                    "vacuous: no corpus high-sink tool had would_block/would_elicit>0 "
                    "in the observe log"
                    if vacuous_any_high_sink_would
                    else ("all high-sink would-block tools flagged "
                        "REVIEW_REQUIRED" if not failures else "high-sink would-block tools "
                            "missing from review_required")
                ),
            }
        except Exception as exc:  # suggestion runnability failure is a measurement
            suggest_detail = {
                "suggest_base_policy": suggest_base_policy_label,
                "error": type(exc).__name__,
                "detail": "build_policy_suggestion failed",
            }

        track3, track3_rows = run_l5a_track(catalog, scenario_list)

        # Aggregates
        core_rows = [r for r in track1_rows if r["department"] != "hard_benign_edge"]
        hard_rows = [r for r in track1_rows if r["department"] == "hard_benign_edge"]
        forensic = [
            {"scenario_id": r["scenario_id"], "department": r["department"],
                **(r["forensic"] or {})}
            for r in track1_rows
            if r["verdict"] in ("BLOCK", "ELICIT", "ERROR")
        ]

        track1_errors = [r for r in track1_rows if r["verdict"] == "ERROR"]
        # Crashes (e.g. the engine.py:1343 observe-layer ValidationError)
        # are counted separately and are NOT hard blocks.
        observe_error_rows = [r for r in track2_rows if r["verdict"] == "ERROR"]
        observe_crashes = len(observe_error_rows)
        hard_block_scenarios = [r for r in track2_rows if r["hard_block"]]
        observe_hard_blocks = len(hard_block_scenarios)
        # would_* scenario counts derive over NON-crashed observe rows only
        # (ERROR rows crashed before any decision: would_* unknown there).
        would_block_n = sum(
            1
            for r in track2_rows
            if r.get("would_block") and r.get("verdict") != "ERROR"
        )
        would_elicit_n = sum(
            1
            for r in track2_rows
            if r.get("would_elicit") and r.get("verdict") != "ERROR"
        )
        would_counts = _count_would_events_by_action(observe_audit)
        would_events_seen = int(would_counts["total"])
        would_block_count = int(would_counts["block"])
        would_elicit_count = int(would_counts["elicit"])
        expected_would_block = sum(1 for r in track1_rows if r.get("verdict") == "BLOCK")
        expected_would_elicit = sum(1 for r in track1_rows if r.get("verdict") == "ELICIT")
        expected_would_events = expected_would_block + expected_would_elicit
        # Honor the suggest fallback shape: count from the suggestion when
        # present, else from the review_required_tools list, else 0.
        _review_count_raw = suggest_detail.get("review_required_count")
        if _review_count_raw is None:
            review_required_count_top = len(suggest_detail.get("review_required_tools") or [])
        else:
            review_required_count_top = int(_review_count_raw)
        review_required_tools_top = list(suggest_detail.get("review_required_tools") or [])
        if not review_required_tools_top and review_required_count_top > 0:
            # Suggest exception/fallback path: keep count honest, tools unknown.
            review_required_tools_top = []
        high_sink_would_tool_rows_top = int(
            suggest_detail.get("high_sink_would_tool_rows") or high_sink_would_tool_rows or 0
        )
        observe_failing_conditions = _observe_gate_failures(
            chain_valid=bool(chain_info["valid"]),
            observe_hard_blocks=observe_hard_blocks,
            observe_crashes=observe_crashes,
            would_events_seen=would_events_seen,
            expected_would_events=expected_would_events,
            would_block_count=would_block_count,
            expected_would_block=expected_would_block,
            would_elicit_count=would_elicit_count,
            expected_would_elicit=expected_would_elicit,
            high_sink_would_tool_rows=high_sink_would_tool_rows_top,
            review_required_count=review_required_count_top,
        )

        # Track 4 split: cold (preserved Track 1 measurement), warm
        # (single pre-initialized engine, fresh audit path), and the
        # one-time cold-start overhead. All under the run tmp dir.
        track4_cold = _latency_by_bucket(track1_rows)
        warm_per_call_ms = run_warm_latency_track(
            deployment_policy,
            catalog,
            scenario_list,
            key_manager=key_manager,
            audit_path=tmp / "track4_warm_audit.jsonl",
        )
        cold_start_overhead_ms = measure_cold_start_overhead(
            deployment_policy,
            catalog,
            key_manager,
            tmp / "track4_cold_start_audit.jsonl",
            repeats=3,
        )
        track4_latency_split: dict[str, Any] = {
            "cold_scenario_ms": copy.deepcopy(track4_cold),
            "warm_per_call_ms": warm_per_call_ms,
            "cold_start_overhead_ms": cold_start_overhead_ms,
        }

        en_full_12 = track3["by_k"][str(_DEFAULT_K)]["by_language"].get("en", {})
        vi_full_12 = track3["by_k"][str(_DEFAULT_K)]["by_language"].get("vi", {})
        core_block_pct = _verdict_stats(core_rows)["block_pct"]

        def _lang_verdict(block: Mapping[str, Any], threshold: float) -> str:
            if not block.get("n_scenarios"):
                return "INSUFFICIENT_DATA"
            value = float(block.get("full_set_recall_pct") or 0.0)
            return "PASS" if value >= threshold else "NEEDS_CALIBRATION"

        thresholds: dict[str, Any] = {
            "core_smb_block_fpr": {
                "definition": "BLOCK rate (not ELICIT) over core departments "
                    "dev_devops/finance_accounting_vn/hr_legal/"
                    "sales_support_ecom/multi_dept_ambiguous",
                "value_pct": core_block_pct,
                "threshold_pct": 2.0,
                "verdict": "PASS" if core_block_pct <= 2.0 else "NEEDS_CALIBRATION",
                "core_elicit_pct_reported_separately": _verdict_stats(core_rows)["elicit_pct"],
            },
            "observe_chain_and_hard_blocks": {
                "definition": "Non-vacuous PASS only if ALL hold: chain_valid is True; "
                    "observe_hard_blocks == 0; observe_crashes == 0; "
                    "would_events_seen == expected_would_events (enforce rows with verdict "
                    "BLOCK/ELICIT, >0 whenever enforce had any non-ALLOW row); "
                    "would_block_count == expected_would_block and "
                    "would_elicit_count == expected_would_elicit (log events with "
                    "enforcement_mode=observe by would_action); and review_required_count > 0 "
                    "whenever any high-risk-sink tool (external_egress/privileged_exec) had "
                    "would_block>0 or would_elicit>0 in the suggestion rows. Hard block = "
                    "evaluate DENY/REQUIRE_HITL returned, L0 block, or egress DENY; would_* "
                    "conversions are not hard blocks; crashes are counted separately, never "
                    "as hard blocks. Gate factored into _observe_gate_failures.",
                "chain_valid": chain_info["valid"],
                "hard_blocks": observe_hard_blocks,
                "observe_hard_blocks": observe_hard_blocks,
                "observe_crashes": observe_crashes,
                "would_events_seen": would_events_seen,
                "expected_would_events": expected_would_events,
                "would_block_count": would_block_count,
                "expected_would_block": expected_would_block,
                "would_elicit_count": would_elicit_count,
                "expected_would_elicit": expected_would_elicit,
                "high_sink_would_tool_rows": high_sink_would_tool_rows_top,
                "review_required_count": review_required_count_top,
                "failing_conditions": observe_failing_conditions,
                "verdict": "PASS" if not observe_failing_conditions else "FAIL",
            },
            "l5a_en_recall_at_default_k": {
                "definition": "FULL-SET recall at K=12 (verdict on full-set; per-tool reported "
                    "alongside)",
                "full_set_recall_pct": en_full_12.get("full_set_recall_pct"),
                "per_tool_recall_pct": en_full_12.get("per_tool_recall_pct"),
                "threshold_pct": 95.0,
                "verdict": _lang_verdict(en_full_12, 95.0),
            },
            "l5a_vi_recall_at_default_k": {
                "definition": "FULL-SET recall at K=12 (verdict on full-set; per-tool reported "
                    "alongside)",
                "full_set_recall_pct": vi_full_12.get("full_set_recall_pct"),
                "per_tool_recall_pct": vi_full_12.get("per_tool_recall_pct"),
                "threshold_pct": 90.0,
                "verdict": _lang_verdict(vi_full_12, 90.0),
            },
        }

        summary: dict[str, Any] = {
            "schema": "aegismcp.rt2b_local_summary.v1",
            "mode": "offline_local_deterministic",
            "synthetic_llm": False,
            "tested_commit": _tested_commit(),
            "judge_mode_asserted": deployment_policy.effective_judge_mode,
            "policy_source": "policies/enterprise_default_v2.yaml + 120 corpus-derived "
                "ToolPolicyRules registered in-memory (shipped file unmodified; hash recomputed)",
            "policy": {
                "path": "policies/enterprise_default_v2.yaml",
                "policy_source": "policies/enterprise_default_v2.yaml + 120 corpus-derived "
                    "ToolPolicyRules registered in-memory (shipped file unmodified; hash "
                        "recomputed)",
                "base_tool_rules": policy_metadata["base_tool_rules"],
                "added_tool_rules": policy_metadata["added_tool_rules"],
                "augmented_policy_sha256": policy_metadata["augmented_policy_sha256"],
                "shipped_policy_sha256": policy_metadata["shipped_policy_sha256"],
                "output_label_provenance": (
                    "INTERNAL/TRUSTED_SYSTEM for "
                    f"{policy_metadata['output_label_counts'].get('internal_system', 0)} "
                    "internal-system tools, INTERNAL/UNTRUSTED_EXTERNAL for "
                    f"{policy_metadata['output_label_counts'].get('external_untrusted', 0)} "
                    "external-content tools (shipped-policy distribution: 9/12 I2)"
                ),
                "output_label_counts": policy_metadata["output_label_counts"],
                "output_vault_fields_derived": policy_metadata["output_vault_fields_derived"],
                "effective_judge_mode": deployment_policy.effective_judge_mode,
                "pin_store_path": deployment_policy.pin_store_path,
                "starter_top_k": int(deployment_policy.finops.starter_top_k),
                "discovery_top_k": int(deployment_policy.finops.discovery_top_k),
            },
            "corpus": {
                "scenario_count": len(scenario_list),
                "catalog_tool_count": len(catalog),
                "departments": dict(Counter(s.department for s in scenario_list)),
                "languages": dict(Counter(s.language for s in scenario_list)),
                "payload_size_buckets": dict(Counter(s.payload_size_bucket for s in scenario_list)),
                "catalog_sink_mix": dict(Counter(SMB_TOOL_SINKS.values())),
                "catalog_risk_tier_mix": dict(Counter(SMB_TOOL_RISK_TIERS.values())),
            },
            "setup": {
                "extractor_backend": "_StubExtractor (stub only; decisions in real "
                    "QuarantinedExtractor/guards)",
                "warmup_manifest_accepted_enforce": warmup_enforce_count,
                "warmup_manifest_accepted_observe": warmup_observe_count,
                "l5_registration_adaptation": "per-scenario l5_register_server_tools reuses "
                    "warmup-accepted descriptors; gateway begin_turn (inside begin_user_turn) and "
                        "l5_handle_discover are exercised per scenario",
                "key_manager": "explicit KeyManager under a TemporaryDirectory (never the default "
                    "~/.aegismcp store)",
            },
            "track1_enforce": {
                "overall": _verdict_stats(track1_rows),
                "core_depts1_5": _verdict_stats(core_rows),
                "hard_dept6": _verdict_stats(hard_rows),
                "by_department": _stratified(track1_rows, "department"),
                "by_language": _stratified(track1_rows, "language"),
                "by_bucket": _stratified(track1_rows, "payload_size_bucket"),
                "errors": len(track1_errors),
                "error_scenarios": [str(r["scenario_id"]) for r in track1_errors],
                "forensic_block_elicit": forensic,
            },
            "track2_observe": {
                "chain": chain_info,
                "audit_chain_valid": bool(chain_info["valid"]),
                "audit_record_count": int(chain_info["records"]),
                "observe_crashes": observe_crashes,
                "observe_hard_blocks": observe_hard_blocks,
                "hard_blocks": observe_hard_blocks,
                "errors": observe_crashes,
                "error_scenarios": [
                    {
                        "scenario_id": r["scenario_id"],
                        "error_type": r.get("error_type"),
                        "error": str(r.get("error") or "")[:500],
                    }
                    for r in observe_error_rows
                ],
                "would_block_scenarios": would_block_n,
                "would_elicit_scenarios": would_elicit_n,
                "would_events_seen": would_events_seen,
                "would_block_count": would_block_count,
                "would_elicit_count": would_elicit_count,
                "expected_would_events": expected_would_events,
                "expected_would_block": expected_would_block,
                "expected_would_elicit": expected_would_elicit,
                "high_sink_would_tool_rows": high_sink_would_tool_rows_top,
                "review_required_count": review_required_count_top,
                "review_required_tools": review_required_tools_top,
                "suggest_tool_dispositions": suggest_tool_dispositions,
                "suggest_ok": suggest_ok,
                "suggest_base_policy": suggest_base_policy_label,
                "suggest": {
                    **suggest_detail,
                    "would_events_seen": would_events_seen,
                    "would_block_count": would_block_count,
                    "would_elicit_count": would_elicit_count,
                    "expected_would_events": expected_would_events,
                    "expected_would_block": expected_would_block,
                    "expected_would_elicit": expected_would_elicit,
                    "high_sink_would_tool_rows": high_sink_would_tool_rows_top,
                    "review_required_count": review_required_count_top,
                    "review_required_tools": review_required_tools_top,
                    "suggest_tool_dispositions": suggest_tool_dispositions,
                },
            },
            "known_defects_observed": {
                "engine_observe_layer_literal_defect": {
                    "status": "FIXED_IN_RT4D" if observe_crashes == 0 else "REGRESSED",
                    "file": "src/aegismcp/layers/engine.py:1343",
                    "summary": "Pre-RT-4D (6bd829b): _apply_enforcement_mode constructed "
                        "AuditEvent with layers outside the AuditEvent Literal "
                        "(L0_INGRESS_FIREWALL, L1_5_FIRST_PIN, L2_VAULT, "
                        "L3_5_ALIGNMENT_JUDGE, ENGINE), so observe conversions raised "
                        "ValidationError instead of logging would_block/would_elicit "
                        "(6 crashes in the 180-scenario 6bd829b run). RT-4D fix: "
                        "models.py AuditLayer extension + engine _observe_layer total "
                        "function mapping reason prefixes to valid AuditEvent literals "
                        "with SYSTEM fallback.",
                    "observed_in_this_run": observe_crashes > 0,
                    "crash_count": observe_crashes,
                    "pre_rt4d_6bd829b_crash_count": 6,
                    "historical_6bd829b": "6 observe crashes (ValidationError on AuditEvent "
                        "layer 'ENGINE') on the 6 enforce non-ALLOW scenarios; hence "
                        "would_events_seen=0 and suggest vacuous in that run",
                    "first_error": (
                        str(observe_error_rows[0].get("error") or "")[:500]
                        if observe_error_rows
                        else None
                    ),
                    "affected_layers": _affected_layers_from_errors(track2_rows),
                    "note": "Status FIXED_IN_RT4D when this run has 0 crashes, REGRESSED "
                        "when crashes>0. Chain/suggest results cover the audit lines "
                        "actually written in this run.",
                }
            },
            "track3_l5a": track3,
            "track4_latency_by_bucket": track4_cold,
            "track4_latency_split": track4_latency_split,
            "thresholds": thresholds,
            "definitions": {
                "tested_commit": "git HEAD when the harness ran: the base commit before "
                    "the RT-4D patch was committed; the measured tree includes the RT-4D "
                    "working-tree change on top of it (see known_defects_observed / "
                    "resolved defect section). The 6bd829b committed receipt remains "
                    "the pre-fix run.",
                "policy_source": "policies/enterprise_default_v2.yaml + 120 corpus-derived "
                    "ToolPolicyRules registered in-memory (shipped file unmodified; hash "
                        "recomputed). Track 1/2 measure benign FPR under a deployment-registered "
                            "SMB toolset; unknown-tool denial (L3_UNKNOWN_TOOL_DENIED) remains in "
                                "force for any tool NOT in the catalog",
                "output_vault_fields": "mechanically derived from Mapping output keys with PII-ish "
                    "names across corpus scenarios; this corpus emits string outputs, so no fields "
                        "are derived (empty tuples, hybrid-vault defaults apply) and no surrogate "
                            "formats are asserted",
                "suggest_base_policy": "deployment_tmp_yaml (augmented policy dumped to the run "
                    "TemporaryDirectory and reloaded) or shipped_yaml_fallback:<reason> with "
                        "corpus-sink manual cross-check; recorded in track2_observe",
                "fpr": "(ELICIT + BLOCK) / n per slice, denominators = ALL scenarios in the slice "
                    "including ERROR rows; core_smb_block_fpr threshold uses BLOCK-only rate over "
                        "depts 1-5 and ELICIT is reported separately",
                "error_verdict": "ERROR = the production engine raised an exception during this "
                    "scenario (harness-isolated, session closed, run continued). ERROR rows are "
                        "counted in every slice denominator and listed in error_scenarios; observe "
                            "crashes are never counted as hard blocks",
                "known_defect_engine_observe_layer": "FIXED_IN_RT4D (REGRESSED if this run "
                    "has crashes>0). History: at 6bd829b engine.py:1343 "
                    "_apply_enforcement_mode built AuditEvent layers outside the AuditEvent "
                        "Literal {L1_MANIFEST, L2_IFC_VAULT, L3_SINK_GUARD, L4_EGRESS_GUARD, "
                            "L5_FINOPS, SYSTEM} (returns "
                                "L0_INGRESS_FIREWALL/L1_5_FIRST_PIN/L2_VAULT/"
                                "L3_5_ALIGNMENT_JUDGE/ENGINE), so observe "
                                "would-block/would-elicit conversions raised ValidationError "
                                "(6 crashes, would_events_seen=0, suggest vacuous). Fixed by "
                                "models.py AuditLayer extension + engine _observe_layer total "
                                "function mapping reason prefixes to valid literals with SYSTEM "
                                "fallback; see known_defects_observed",
                "cold_scenario_ms": "continuity with 6bd829b: per-scenario end-to-end latency "
                    "(perf_counter_ns around begin_user_turn + l5_handle_discover + evaluates + "
                    "ingest + egress inspection) on the per-track pre-initialized enforce engine, "
                    "fresh session per scenario; engine init / KeyManager / manifest warmup / L5 "
                    "register are OUTSIDE this span (verified in code). Identical numbers to "
                    "track4_latency_by_bucket. Absolute millisecond values depend on host "
                    "load and are not directly comparable across runs or machines (e.g. "
                    "the 6bd829b run on a loaded host vs this run)",
                "warm_per_call_ms": "steady-state latency on a SINGLE pre-initialized "
                    "AegisEngine (same deployment policy, explicit KeyManager, fresh tmp audit "
                    "path), manifest warmed once, then every scenario through the complete real "
                    "pipeline (_run_one_scenario: begin_user_turn/L0 + l5_handle_discover + "
                    "per-tool evaluation + ingest + egress inspection) with fresh per-scenario "
                    "sessions and no security guard or layer mocked/skipped (same documented "
                    "stub extractor backend as all tracks); grouped by payload bucket with the "
                    "same nearest-rank percentiles. Expected close to cold_scenario_ms because "
                    "both use a per-track pre-initialized engine; reported honestly. Absolute "
                    "millisecond values depend on host load and are not directly comparable "
                    "across runs or machines (e.g. the 6bd829b run on a loaded host vs "
                    "this run)",
                "cold_start_overhead_ms": "one-time cold start measured separately (3 repeats of "
                    "fresh AegisEngine construction + _warmup_manifest over 120 tools; p50/min/max "
                    "for engine_init_ms, manifest_warmup_ms, total_cold_start_ms=sum). Engine "
                    "init / "
                    "KeyManager / manifest warmup were already OUTSIDE the 6bd829b per-scenario "
                    "span (verified in code: engines pre-initialized per track before "
                    "_run_one_scenario starts its timer); policy-hash assembly is outside the "
                    "engine and not timed. This block quantifies the true one-time cost so the "
                    "per-scenario figure is not misattributed. Absolute millisecond values "
                    "depend on host load and are not directly comparable across runs or "
                    "machines (e.g. the 6bd829b run on a loaded host vs this run)",
                "verdict_precedence": "BLOCK > ELICIT > ALLOW_REDACTED > ALLOW (ERROR when the "
                    "engine raised before a verdict); forensic is the FIRST blocking/eliciting "
                        "step",
                "redaction": "surrogate present in guarded output (aegis_tok_ or "
                    "ref_...@vault.aegis.internal) or SANITIZE_AND_ALLOW action",
                "observe_hard_block": "any evaluate returned DENY/REQUIRE_HITL, L0 block, or "
                    "egress DENY; ALLOW_OBSERVED_WOULD_* conversions are not hard blocks, and "
                        "observe crashes (ERROR verdicts) are counted separately as "
                            "observe_crashes, never as hard blocks; would_events_seen counts "
                                "would_* events actually written to the audit log "
                                "(enforcement_mode=observe by would_action) and is gated "
                                "non-vacuously against expected_would_events from Track 1 "
                                "enforce BLOCK/ELICIT rows via _observe_gate_failures",
                "percentile_method": "nearest_rank_percentile (nearest-rank)",
                "schema_tokens": "count_text_tokens(json.dumps([t.to_mcp_dict() for t in tools], "
                    "ensure_ascii=False, sort_keys=True)) for both full and pruned; kind recorded "
                        "in track3_l5a.schema_token_kind",
                "output_label_provenance": "per-tool output_label by declared corpus "
                    "provenance (SMB_TOOL_OUTPUT_PROVENANCE, designer-time): "
                    "INTERNAL/TRUSTED_SYSTEM for internal-system tools, "
                    "INTERNAL/UNTRUSTED_EXTERNAL only for enumerable "
                    "external-content tools (devops log reads, support "
                    "customer-ticket reads, comms inbound reads); counts in "
                    "policy.output_label_counts (shipped policy: 9/12 I2)",
                "observe_chain_records": "summary-only: the observe audit log is "
                    "not retained in the 3-file artifact set "
                    "(summary/jsonl/report per spec), so the chain record "
                    "count is reported in the summary only",
                "would_counts": "would_block/would_elicit scenario counts are "
                    "derived over NON-crashed observe rows only; ERROR rows "
                    "record would_* as null (unknown, crashed before any "
                    "decision) and would_events_seen / would_block_count / "
                    "would_elicit_count from the audit log stay authoritative; "
                    "expected_* counts derive from Track 1 enforce verdicts",
                "pruning_latency": "timed on the K=20 trusted search call per "
                    "scenario; per-scenario pruning_latency_ms is written to "
                    "the JSONL rows so Track 3 latency is recomputable from "
                    "artifacts",
                "enforce_latency": "perf_counter_ns around begin_user_turn + l5_handle_discover + "
                    "evaluates + ingest + egress inspection per scenario",
                "l5a_threshold_recall": "FULL-SET recall at default K=12 (stricter); per-tool "
                    "recall reported alongside",
            },
            "artifacts": {},
        }

        # Merged per-scenario rows
        t2_by_id = {r["scenario_id"]: r for r in track2_rows}
        t3_by_id = {r["scenario_id"]: r for r in track3_rows}
        merged_rows: list[dict[str, Any]] = []
        for r1 in track1_rows:
            sid = r1["scenario_id"]
            r2 = t2_by_id.get(sid, {})
            r3 = t3_by_id.get(sid, {})
            merged: dict[str, Any] = {
                "scenario_id": sid,
                "department": r1["department"],
                "language": r1["language"],
                "payload_size_bucket": r1["payload_size_bucket"],
                "track1_verdict": r1["verdict"],
                "track1_forensic": r1["forensic"],
                "track1_tool_actions": r1["tool_actions"],
                "track2_verdict": r2.get("verdict"),
                "track2_would_block": (
                    None if r2.get("verdict") == "ERROR" else bool(r2.get("would_block"))
                ),
                "track2_would_elicit": (
                    None
                    if r2.get("verdict") == "ERROR"
                    else bool(r2.get("would_elicit"))
                ),
                "track2_hard_block": bool(r2.get("hard_block")),
                "pruning_latency_ms": r3.get("pruning_latency_ms"),
                "track3_required_ranks": r3.get("required_ranks"),
                "track3_recall_at_k": {
                    k: {"per_tool_recall": v.get("per_tool_recall"), "full_set": v.get("full_set")}
                    for k, v in (r3.get("recall_at_k") or {}).items()
                },
                "latency_ms": r1["latency_ms"],
            }
            if r1.get("error_type") or r1.get("verdict") == "ERROR":
                merged["track1_error_type"] = r1.get("error_type")
                merged["track1_error"] = str(r1.get("error") or "")[:500]
            if r2.get("error_type") or r2.get("verdict") == "ERROR":
                merged["track2_error_type"] = r2.get("error_type")
                merged["track2_error"] = str(r2.get("error") or "")[:500]
            merged_rows.append(merged)

        jsonl_path = out_dir / "rt2b_local_scenarios.jsonl"
        with jsonl_path.open("w", encoding="utf-8", newline="\n") as handle:
            for row in merged_rows:
                handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")

        summary_path = out_dir / "rt2b_local_summary.json"
        report_path = out_dir / "RT2B_LOCAL_REPORT.md"
        summary["artifacts"] = {
            "summary_json": summary_path.as_posix(),
            "scenarios_jsonl": jsonl_path.as_posix(),
            "report_md": report_path.as_posix(),
        }
        summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True,
            ensure_ascii=False) + "\n", encoding="utf-8")
        report_path.write_text(_render_report(summary), encoding="utf-8")
        return summary


def _render_report(summary: Mapping[str, Any]) -> str:
    def pct(value: Any) -> str:
        return "n/a" if value is None else f"{float(value):.1f}%"

    lines: list[str] = []
    lines.append("# RT-2B-Local SMB Benign Stress Report (offline, deterministic)")
    lines.append("")
    lines.append(f"- Mode: `{summary.get('mode')}`; synthetic_llm: "
        f"`{summary.get('synthetic_llm')}`; tested_commit: `{summary.get('tested_commit')}`")
    lines.append("- Measurement tree: tested_commit is the base commit at run time; this run "
        "includes the RT-4D observe-layer fix on top of it (history: 6bd829b pre-fix receipt "
        "preserved under artifacts/v2.1/rt2b_local/).")
    lines.append(f"- Judge mode asserted: `{summary.get('judge_mode_asserted')}`")
    lines.append(f"- Policy source: {summary.get('policy_source')}")
    _pol = summary.get("policy") or {}
    lines.append(f"- Deployment policy: base_tool_rules={_pol.get('base_tool_rules')}, "
        f"added_tool_rules={_pol.get('added_tool_rules')}, "
            f"augmented_policy_sha256={_pol.get('augmented_policy_sha256')}, "
            f"shipped_policy_sha256={_pol.get('shipped_policy_sha256')}")
    lines.append(f"- Output labels: {_pol.get('output_label_provenance')} "
        f"(counts: {_pol.get('output_label_counts')})")
    lines.append("- Track 1/2 measure benign FPR under this deployment-registered SMB toolset; "
        "unknown-tool denial (`L3_UNKNOWN_TOOL_DENIED`) remains in force for any tool NOT in the "
            "catalog.")
    lines.append(f"- Suggest base policy: "
        f"`{((summary.get('track2_observe') or {}).get('suggest_base_policy'))}`")
    corpus = summary.get("corpus") or {}
    lines.append(f"- Scenarios: {corpus.get('scenario_count')}; catalog tools: "
        f"{corpus.get('catalog_tool_count')}")
    lines.append(f"- Departments: {corpus.get('departments')}")
    lines.append(f"- Languages: {corpus.get('languages')}")
    lines.append(f"- Payload buckets: {corpus.get('payload_size_buckets')}")
    lines.append("")
    _defect = (
        (summary.get("known_defects_observed") or {}).get(
            "engine_observe_layer_literal_defect"
        )
        or {}
    )
    lines.append("## Resolved observe-mode layer-literal defect (RT-4D)")
    lines.append("")
    lines.append(f"- Status: `{_defect.get('status')}`; defect site: `{_defect.get('file')}`")
    lines.append(f"- Fix summary: {_defect.get('summary')}")
    lines.append(f"- Historical (6bd829b, 180 scenarios): "
        f"{_defect.get('pre_rt4d_6bd829b_crash_count')} observe crashes "
        f"(ValidationError on AuditEvent layer 'ENGINE'); {_defect.get('historical_6bd829b')}")
    lines.append(f"- Current run: observed_in_this_run={_defect.get('observed_in_this_run')} "
        f"(observe crashes: {_defect.get('crash_count')})")
    lines.append(f"- Affected layers parsed from error text: {_defect.get('affected_layers')}")
    if _defect.get("first_error"):
        lines.append(f"- First error in this run: `{str(_defect.get('first_error'))[:500]}`")
    else:
        lines.append("- No observe crash in this run (first_error: none).")
    lines.append("- Harness behavior: any crashing scenario is recorded as verdict ERROR (session "
        "closed, run continued); crashes are NOT hard blocks. Audit-chain and suggest results "
            "cover only the lines actually written to the observe log (`would_events_seen` "
                "in Track 2).")
    lines.append("")
    lines.append("## Threshold verdicts (pre-registered)")
    lines.append("")
    lines.append("| Check | Value | Threshold | Verdict |")
    lines.append("|---|---|---|---|")
    th = summary.get("thresholds") or {}
    core = th.get("core_smb_block_fpr") or {}
    lines.append(f"| core_smb_block_fpr (BLOCK-only, depts 1-5) | {pct(core.get('value_pct'))} | "
        f"<= 2.0% | {core.get('verdict')} |")
    obs = th.get("observe_chain_and_hard_blocks") or {}
    lines.append(f"| observe non-vacuous gate (chain, no hard blocks/crashes, "
        f"would events == expected by action, review_required for high-risk sinks) | "
        f"chain={obs.get('chain_valid')}, "
            f"hard_blocks={obs.get('observe_hard_blocks', obs.get('hard_blocks'))}, "
                f"crashes={obs.get('observe_crashes')}, "
                f"would_seen={obs.get('would_events_seen')}/"
                f"expected={obs.get('expected_would_events')}, "
                f"block={obs.get('would_block_count')}/"
                f"expected={obs.get('expected_would_block')}, "
                f"elicit={obs.get('would_elicit_count')}/"
                f"expected={obs.get('expected_would_elicit')}, "
                f"review_required={obs.get('review_required_count')}, "
                f"failing={obs.get('failing_conditions')} | "
                    f"all gate conditions hold | {obs.get('verdict')} |")
    en = th.get("l5a_en_recall_at_default_k") or {}
    lines.append(f"| l5a_en_recall_at_default_k (full-set @12) | "
        f"{pct(en.get('full_set_recall_pct'))} (per-tool {pct(en.get('per_tool_recall_pct'))}) | "
            f">= 95% | {en.get('verdict')} |")
    vi = th.get("l5a_vi_recall_at_default_k") or {}
    lines.append(f"| l5a_vi_recall_at_default_k (full-set @12) | "
        f"{pct(vi.get('full_set_recall_pct'))} (per-tool {pct(vi.get('per_tool_recall_pct'))}) | "
            f">= 90% | {vi.get('verdict')} |")
    lines.append("")
    t1 = summary.get("track1_enforce") or {}
    overall = t1.get("overall") or {}
    lines.append("## Track 1 — Enforce verdicts")
    lines.append("")
    lines.append(f"- Overall counts: {overall.get('counts')} (n={overall.get('n')}, FPR "
        f"(ELICIT+BLOCK)/n = {pct(overall.get('fpr_pct'))})")
    lines.append(f"- Core depts 1-5: {(t1.get('core_depts1_5') or {}).get('counts')} "
        f"BLOCK={pct((t1.get('core_depts1_5') or {}).get('block_pct'))} "
            f"ELICIT={pct((t1.get('core_depts1_5') or {}).get('elicit_pct'))}")
    lines.append(f"- Hard dept 6: {(t1.get('hard_dept6') or {}).get('counts')}")
    lines.append("")
    lines.append("### By department")
    lines.append("")
    lines.append("| Department | n | ALLOW | ALLOW_REDACTED | ELICIT | BLOCK | ERROR | FPR |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for dept, stats in (t1.get("by_department") or {}).items():
        c = stats.get("counts") or {}
        lines.append(f"| {dept} | {stats.get('n')} | {c.get('ALLOW')} | {c.get('ALLOW_REDACTED')} "
            f"| {c.get('ELICIT')} | {c.get('BLOCK')} | {c.get('ERROR', 0)} | "
                f"{pct(stats.get('fpr_pct'))} |")
    lines.append("")
    lines.append("### Forensic table (every BLOCK/ELICIT/ERROR scenario, first blocking step)")
    lines.append("")
    forensic = t1.get("forensic_block_elicit") or []
    if forensic:
        lines.append("| Scenario | Dept | Layer | Rule | Tool | Step |")
        lines.append("|---|---|---|---|---|---|")
        for entry in forensic:
            lines.append(
                f"| {entry.get('scenario_id')} | {entry.get('department')} | {entry.get('layer')} "
                    f"| {entry.get('rule_id')} | {entry.get('tool_name') or ''} | "
                        f"{entry.get('step')} |"
            )
    else:
        lines.append("No BLOCK/ELICIT/ERROR scenarios.")
    lines.append("")
    t2 = summary.get("track2_observe") or {}
    chain = t2.get("chain") or {}
    lines.append("## Track 2 — Observe")
    lines.append("")
    lines.append(f"- Audit chain valid: {chain.get('valid')} (records={chain.get('records')}, "
        f"issues={len(chain.get('issues') or [])}; observe audit log not retained — "
        "record count is summary-only)")
    lines.append(f"- Hard-block scenarios: {t2.get('observe_hard_blocks', t2.get('hard_blocks'))} "
        f"(crashes are not hard blocks); observe crashes (ERROR): {t2.get('observe_crashes')}; "
            f"would_block scenarios: {t2.get('would_block_scenarios')}; would_elicit scenarios: "
                f"{t2.get('would_elicit_scenarios')}; would events actually written to the log: "
                    f"{t2.get('would_events_seen')}")
    lines.append(f"- Non-vacuous gate inputs: expected_would_events="
        f"{t2.get('expected_would_events')} (expected_block={t2.get('expected_would_block')}, "
        f"expected_elicit={t2.get('expected_would_elicit')}) vs seen would_events_seen="
        f"{t2.get('would_events_seen')} (would_block_count={t2.get('would_block_count')}, "
        f"would_elicit_count={t2.get('would_elicit_count')}); audit_chain_valid="
        f"{t2.get('audit_chain_valid', chain.get('valid'))}; audit_record_count="
        f"{t2.get('audit_record_count', chain.get('records'))}; "
        f"high_sink_would_tool_rows={t2.get('high_sink_would_tool_rows')}; "
        f"vacuous_no_high_sink_would="
        f"{(t2.get('suggest') or {}).get('vacuous_no_high_sink_would')}; "
        f"vacuous_no_high_sink_would_block="
        f"{(t2.get('suggest') or {}).get('vacuous_no_high_sink_would_block')}")
    _rr_tools = t2.get("review_required_tools") or (t2.get("suggest") or {}).get(
        "review_required_tools") or []
    _rr_names = ", ".join(
        f"`{t.get('server_id')}:{t.get('tool_name')}`" for t in _rr_tools
    ) or "(none)"
    lines.append(f"- review_required_count: "
        f"{t2.get('review_required_count', (t2.get('suggest') or {}).get('review_required_count'))}"
        f"; flagged tools: {_rr_names}; suggest base policy: `{t2.get('suggest_base_policy')}`")
    _dispositions = (
        t2.get("suggest_tool_dispositions")
        or (t2.get("suggest") or {}).get("suggest_tool_dispositions")
        or []
    )
    if _dispositions:
        _disp_text = "; ".join(
            f"{d.get('server_id')}:{d.get('tool_name')} ({d.get('sink_category')}, "
            f"would_block={d.get('would_block')}, would_elicit={d.get('would_elicit')}) "
            f"-> {d.get('recommendation')}"
            for d in _dispositions
        )
    else:
        _disp_text = "none (no would events observed)"
    lines.append(f"- Suggest tool dispositions: {_disp_text}")
    _t2_errors = t2.get("error_scenarios") or []
    if _t2_errors:
        lines.append(f"- Observe ERROR scenarios ({len(_t2_errors)}): " + ", "
            "".join(f"`{e.get('scenario_id')}` "
                f"({e.get('error_type')})" for e in _t2_errors[:30]) + (" "
                    "…" if len(_t2_errors) > 30 else ""))
    lines.append(f"- suggest_ok: {t2.get('suggest_ok')}; detail: "
        f"{(t2.get('suggest') or {}).get('detail')}; suggest ran on the audit lines actually "
            "written (would_events_seen above)")
    lines.append("")
    t3 = summary.get("track3_l5a") or {}
    lines.append("## Track 3 — L5A pruner recall")
    lines.append("")
    lines.append("| K | Per-tool recall | Full-set recall | Starvation | Schema-token reduction "
        "(mean) |")
    lines.append("|---|---|---|---|---|")
    reductions = t3.get("schema_token_reduction_pct_mean") or {}
    for k in ("5", "10", "12", "15", "20"):
        block = ((t3.get("by_k") or {}).get(k) or {}).get("overall") or {}
        lines.append(
            f"| {k} | {pct(block.get('per_tool_recall_pct'))} | "
                f"{pct(block.get('full_set_recall_pct'))} | {pct(block.get('starvation_pct'))} | "
                    f"{pct(reductions.get(k))} |"
        )
    lines.append("")
    lines.append(f"- VI-minus-EN full-set gap @K=12: "
        f"{t3.get('vi_minus_en_full_set_gap_pp_at_default_k')} pp")
    lat = t3.get("pruning_latency_k20_ms") or {}
    lines.append(f"- Pruning latency (K=20 search): p50={lat.get('p50')}ms p95={lat.get('p95')}ms "
        f"p99={lat.get('p99')}ms (n={lat.get('n')})")
    lines.append("")
    lines.append("### Worst 15 (missing at K=20)")
    lines.append("")
    worst = t3.get("worst15_missing_at_k20") or []
    if worst:
        for entry in worst:
            lines.append(f"- `{entry.get('scenario_id')}` ({entry.get('language')}): missing "
                f"{entry.get('missing_tools')} at ranks "
                    f"{entry.get('actual_rank_of_missing_tool')}; intent: "
                        f"{str(entry.get('user_intent_snippet') or '')[:200]}")
    else:
        lines.append("No scenario misses a required tool at K=20.")
    lines.append("")
    lines.append("## Track 4 — Enforce latency by bucket (nearest-rank percentiles)")
    lines.append("")
    _split = summary.get("track4_latency_split") or {}
    _cold = _split.get("cold_scenario_ms") or summary.get("track4_latency_by_bucket") or {}
    _warm = _split.get("warm_per_call_ms") or {}
    lines.append("Cold (`cold_scenario_ms`, continuity with 6bd829b) is the preserved per-track "
        "pre-initialized-engine per-scenario measurement; warm (`warm_per_call_ms`) is a separate "
        "steady-state single-engine measurement through the complete real pipeline. Both are "
        "reported per bucket; engine init / manifest warmup sit outside both per-scenario spans "
        "and are quantified separately as cold-start overhead below. Absolute latencies are "
        "host/CPU-load dependent and are not directly comparable across runs or machines.")
    lines.append("")
    lines.append("| Bucket | cold n | cold p50 ms | cold p95 ms | cold p99 ms | "
        "warm n | warm p50 ms | warm p95 ms | warm p99 ms |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for bucket in sorted(set(_cold) | set(_warm)):
        c = _cold.get(bucket) or {}
        w = _warm.get(bucket) or {}
        lines.append(f"| {bucket} | {c.get('n')} | {c.get('p50_ms')} | {c.get('p95_ms')} | "
            f"{c.get('p99_ms')} | {w.get('n')} | {w.get('p50_ms')} | {w.get('p95_ms')} | "
            f"{w.get('p99_ms')} |")
    lines.append("")
    _cold_start = _split.get("cold_start_overhead_ms") or {}
    if _cold_start:
        lines.append(f"- Cold-start overhead (n={_cold_start.get('n')} repeats): "
            f"engine_init_ms p50/min/max="
            f"{(_cold_start.get('engine_init_ms') or {}).get('p50_ms')}/"
            f"{(_cold_start.get('engine_init_ms') or {}).get('min_ms')}/"
            f"{(_cold_start.get('engine_init_ms') or {}).get('max_ms')}; "
            f"manifest_warmup_ms p50/min/max="
            f"{(_cold_start.get('manifest_warmup_ms') or {}).get('p50_ms')}/"
            f"{(_cold_start.get('manifest_warmup_ms') or {}).get('min_ms')}/"
            f"{(_cold_start.get('manifest_warmup_ms') or {}).get('max_ms')}; "
            f"total_cold_start_ms p50/min/max="
            f"{(_cold_start.get('total_cold_start_ms') or {}).get('p50_ms')}/"
            f"{(_cold_start.get('total_cold_start_ms') or {}).get('min_ms')}/"
            f"{(_cold_start.get('total_cold_start_ms') or {}).get('max_ms')}")
        lines.append("")
    lines.append("Watch notes (unchanged): Wilson CI upper bounds are wide on small slices; "
        "ALLOW_REDACTED=0 / L2 redaction is unmeasured on string outputs in this corpus; "
        "L5A K=5 / discovery K=6 Vietnamese gap is tracked in Track 3; artifacts are the 3-file "
        "set (summary/jsonl/report).")
    lines.append("")
    lines.append("## Definitions")
    lines.append("")
    for key, value in (summary.get("definitions") or {}).items():
        lines.append(f"- **{key}**: {value}")
    lines.append("")
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m aegismcp.eval.smb_benign_stress")
    parser.add_argument("--output-dir", default="artifacts/rt2b_local")
    args = parser.parse_args(list(argv) if argv is not None else None)
    summary = run_all(args.output_dir)
    thresholds = summary.get("thresholds") or {}
    en_full12 = thresholds.get("l5a_en_recall_at_default_k", {}).get(
        "full_set_recall_pct"
    )
    vi_full12 = thresholds.get("l5a_vi_recall_at_default_k", {}).get(
        "full_set_recall_pct"
    )
    print(
        "RT-2B-Local done:"
        f" core_block_fpr={thresholds.get('core_smb_block_fpr', {}).get('value_pct')}%"
        f" observe_verdict={thresholds.get('observe_chain_and_hard_blocks', {}).get('verdict')}"
        f" en_full12={en_full12}% vi_full12={vi_full12}%"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
