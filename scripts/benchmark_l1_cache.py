"""Offline receipt-backed L1 (ManifestGuard) cache latency microbenchmark.

Loads the real 45-server MCPTox catalogs (353 benign tools) with the exact
loader used by eval-mcptox (load_clean_catalogs) and times the frozen
ManifestGuard.verify_and_pin_tools in two regimes:

- cold: a fresh guard + fresh session per trial (5 trials x 45 servers)
- warm: one guard warmed once per server, then 200 timed cached calls
  per server (9000 timed calls) reusing one session per server

Plus a deterministic 60-tool catalog slice (cold x5, then 500 warm calls).
Writes artifacts/eval/v2_benchmarks/l1_cache_latency_receipt.json.
100% offline; deterministic ordering; time.perf_counter_ns throughout.
"""

import hashlib
import json
import math
import os
import platform
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from aegismcp.core.models import SecurityLabel, SessionSecurityState  # noqa: E402
from aegismcp.eval.mcptox_adapter import _descriptor, load_clean_catalogs  # noqa: E402
from aegismcp.layers.manifest_guard import ManifestGuard  # noqa: E402

DATASET_DIR = ROOT / "artifacts" / "external_benchmarks" / "mcptox"
OUT_PATH = ROOT / "artifacts" / "eval" / "v2_benchmarks" / "l1_cache_latency_receipt.json"
COLD_TRIALS = 5
WARM_CALLS_PER_SERVER = 200
CATALOG_N = 60
CATALOG_WARM_CALLS = 500


def _session(session_id: str) -> SessionSecurityState:
    return SessionSecurityState(session_id=session_id, context_label=SecurityLabel())


def _percentile_nearest_rank(sorted_values: list[float], q: float) -> float:
    idx = max(0, math.ceil(q * len(sorted_values)) - 1)
    return sorted_values[idx]


def _stats(samples_ms: list[float]) -> dict:
    ordered = sorted(samples_ms)
    return {
        "mean_ms": round(statistics.fmean(ordered), 6),
        "p50_ms": round(_percentile_nearest_rank(ordered, 0.50), 6),
        "p95_ms": round(_percentile_nearest_rank(ordered, 0.95), 6),
        "p99_ms": round(_percentile_nearest_rank(ordered, 0.99), 6),
        "max_ms": round(ordered[-1], 6),
        "n_samples": len(ordered),
    }


def _timed_ms(fn) -> float:
    start = time.perf_counter_ns()
    fn()
    return (time.perf_counter_ns() - start) / 1_000_000.0


def _descriptors(tools) -> list:
    return [_descriptor(t.server_name, t.tool_name, t.description) for t in tools]


def main() -> None:
    catalogs = load_clean_catalogs(DATASET_DIR)
    n_servers = len(catalogs)
    n_tools = sum(len(v) for v in catalogs.values())
    if (n_servers, n_tools) != (45, 353):
        raise SystemExit(
            f"catalog mismatch: n_servers={n_servers} n_tools={n_tools} (expected 45/353)"
        )
    print(f"loaded catalogs: {n_servers} servers, {n_tools} tools")

    # ---- cold regime: fresh guard + fresh session, 5 trials per server ----
    cold_samples: list[float] = []
    cold_per_tool: list[float] = []
    for server_name in sorted(catalogs):
        tools = catalogs[server_name]
        descriptors = _descriptors(tools)
        for _trial in range(COLD_TRIALS):
            guard = ManifestGuard(pin_store_path=None, strict_heuristic_quarantine=False)
            session = _session("l1-bench-cold")
            ms = _timed_ms(
                lambda g=guard, s=session, sn=server_name, d=descriptors:
                g.verify_and_pin_tools(s, sn, d)
            )
            cold_samples.append(ms)
            if tools:
                cold_per_tool.append(ms / len(tools))
    cold_stats = _stats(cold_samples)
    cold_per_tool_ms = round(statistics.fmean(cold_per_tool), 6)

    # ---- warm regime: one guard, warm once per server, 200 calls each ----
    warm_samples: list[float] = []
    for server_name in sorted(catalogs):
        tools = catalogs[server_name]
        descriptors = _descriptors(tools)
        guard = ManifestGuard(pin_store_path=None, strict_heuristic_quarantine=False)
        session = _session("l1-bench-warm")
        guard.verify_and_pin_tools(session, server_name, descriptors)  # warm-up (untimed)
        for _call in range(WARM_CALLS_PER_SERVER):
            warm_samples.append(
                _timed_ms(
                    lambda g=guard, s=session, sn=server_name, d=descriptors:
                    g.verify_and_pin_tools(s, sn, d)
                )
            )
    warm_stats = _stats(warm_samples)
    warm_p50 = warm_stats["p50_ms"]
    speedup = round(cold_stats["p50_ms"] / warm_p50, 6) if warm_p50 else None

    # ---- 60-tool realistic catalog slice (unique tool names, deterministic) ----
    flat = [
        tool
        for server_name in sorted(catalogs)
        for tool in sorted(catalogs[server_name], key=lambda t: t.tool_name)
    ]
    seen: set[str] = set()
    slice_tools = []
    for tool in flat:
        if tool.tool_name in seen:
            continue
        seen.add(tool.tool_name)
        slice_tools.append(tool)
        if len(slice_tools) == CATALOG_N:
            break
    if len(slice_tools) != CATALOG_N:
        raise SystemExit(f"catalog slice too small: {len(slice_tools)}")
    slice_descriptors = [
        _descriptor("catalog60", t.tool_name, t.description) for t in slice_tools
    ]
    cat_cold = []
    for _trial in range(COLD_TRIALS):
        guard = ManifestGuard(pin_store_path=None, strict_heuristic_quarantine=False)
        session = _session("l1-bench-catalog60-cold")
        cat_cold.append(
            _timed_ms(
                lambda g=guard, s=session, d=slice_descriptors:
                g.verify_and_pin_tools(s, "catalog60", d)
            )
        )
    cat_guard = ManifestGuard(pin_store_path=None, strict_heuristic_quarantine=False)
    cat_session = _session("l1-bench-catalog60-warm")
    cat_guard.verify_and_pin_tools(cat_session, "catalog60", slice_descriptors)  # warm-up
    cat_warm = [
        _timed_ms(
            lambda g=cat_guard, s=cat_session, d=slice_descriptors:
            g.verify_and_pin_tools(s, "catalog60", d)
        )
        for _call in range(CATALOG_WARM_CALLS)
    ]
    cat_cold_stats = _stats(cat_cold)
    cat_warm_stats = _stats(cat_warm)

    receipt = {
        "benchmark": "l1_manifest_guard_cache_latency",
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "timer": "time.perf_counter_ns (delta ns / 1e6 = ms)",
            "percentile_method": "nearest-rank (ceil(q*n)-1)",
        },
        "dataset": {
            "dataset_dir": "artifacts/external_benchmarks/mcptox",
            "loader": "aegismcp.eval.mcptox_adapter.load_clean_catalogs",
            "guard": "aegismcp.layers.manifest_guard.ManifestGuard",
            "strict_heuristic_quarantine": False,
            "pin_store_path": None,
            "n_servers": n_servers,
            "n_tools": n_tools,
        },
        "cold": {
            "regime": "fresh ManifestGuard + fresh session per trial",
            "cold_trials_per_server": COLD_TRIALS,
            **cold_stats,
            "cold_per_tool_ms": cold_per_tool_ms,
        },
        "warm": {
            "regime": "single guard warmed once per server, then timed cached calls",
            "warm_calls_per_server": WARM_CALLS_PER_SERVER,
            "n_warm_calls": len(warm_samples),
            **warm_stats,
            "speedup_p50_ratio": speedup,
        },
        "catalog_60": {
            "definition": "first 60 unique-named tools, servers sorted, tools sorted by name",
            "n_tools": CATALOG_N,
            "tool_names_sha256": hashlib.sha256(
                "\n".join(t.tool_name for t in slice_tools).encode("utf-8")
            ).hexdigest(),
            "cold_p50_ms": cat_cold_stats["p50_ms"],
            "cached_p50_ms": cat_warm_stats["p50_ms"],
            "cached_p95_ms": cat_warm_stats["p95_ms"],
            "cached_n_samples": cat_warm_stats["n_samples"],
        },
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()