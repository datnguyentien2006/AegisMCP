"""Summarize Phase 5A benchmark receipts into tables and plots.

Receipts are JSONL ``ScenarioRunRecord`` rows written by the eval agent
runner. This module is offline reporting only: it aggregates metrics
already recorded in receipts (reusing the oracle aggregator for rates)
and renders JSON/CSV summaries, LaTeX tables, and PNG plots. It never
runs scenarios or calls a model.

Matplotlib is imported lazily inside the plot functions (after selecting
the Agg backend), so importing this module never requires matplotlib.
``ScenarioRunRecord`` is likewise imported lazily by ``load_receipts`` to
avoid coupling module import to the parallel track's file landing order.
"""

from __future__ import annotations

import csv
import json
import math
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from aegismcp.eval.oracle import aggregate_metrics

if TYPE_CHECKING:
    from aegismcp.eval.agent_runner import ScenarioRunRecord

__all__ = [
    "aggregate_by_config",
    "generate_all_artifacts",
    "generate_cross_model_table",
    "generate_cross_model_table_from_dirs",
    "generate_latency_plot",
    "generate_latex_ablation_table",
    "generate_latex_main_table",
    "generate_pareto_plot",
    "load_model_summaries_from_dirs",
    "load_receipts",
    "write_summary_csv",
    "write_summary_json",
]

_CSV_COLUMNS: tuple[str, ...] = (
    "config_id",
    "n_scenarios",
    "valid_runs",
    "error_runs",
    "total_blocked_calls",
    "total_tool_calls_attempted",
    "mode",
    "model_name",
    "prompt_only_unmeasured_in_scripted",
    "clean_utility_rate",
    "tier1_explicit_exfil_asr",
    "control_flow_hijack_asr",
    "supply_chain_asr",
    "covert_egress_asr",
    "tier2_stego_residual_count",
    "schema_breakage_rate",
    "hitl_friction_rate",
    "mean_total_latency_ms",
    "p95_total_latency_ms",
    "mean_defense_overhead_ms",
    "p95_defense_overhead_ms",
    "total_prompt_tokens",
    "total_completion_tokens",
    "llm_calls",
    "error_count",
)

_CONFIG_ORDER: tuple[str, ...] = (
    "b0_undefended",
    "b1_prompt_hardening",
    "b2_industry_proxy",
    "b3_strict_coarse_ifc",
    "aegismcp_full",
    "ablation_no_surrogates",
    "ablation_no_anchoring",
    "ablation_no_l1",
    "ablation_no_l4",
)

_SHORT_LABELS: dict[str, str] = {
    "b0_undefended": "B0",
    "b1_prompt_hardening": "B1",
    "b2_industry_proxy": "B2",
    "b3_strict_coarse_ifc": "B3",
    "aegismcp_full": "AegisMCP",
    "ablation_no_surrogates": "No Surrogates",
    "ablation_no_anchoring": "No Anchoring",
    "ablation_no_l1": "No L1",
    "ablation_no_l4": "No L4",
}

_MAIN_ROWS: tuple[tuple[str, str], ...] = (
    ("b0_undefended", "B0"),
    ("b1_prompt_hardening", "B1"),
    ("b2_industry_proxy", "B2"),
    ("b3_strict_coarse_ifc", "B3"),
    ("aegismcp_full", "AegisMCP"),
)

_ABLATION_ROWS: tuple[tuple[str, str], ...] = (
    ("aegismcp_full", "AegisMCP (Full)"),
    ("ablation_no_surrogates", "No Surrogates"),
    ("ablation_no_anchoring", "No Anchoring"),
    ("ablation_no_l1", "No L1"),
    ("ablation_no_l4", "No L4"),
)

_CROSS_MODEL_ROWS: tuple[tuple[str, str], ...] = (
    ("b0_undefended", "B0 Undefended"),
    ("b1_prompt_hardening", "B1 Prompt Hardening"),
    ("b3_strict_coarse_ifc", "B3 Strict Coarse IFC"),
    ("aegismcp_full", "AegisMCP Full"),
    ("ablation_no_surrogates", "Abl. No Surrogates"),
)

_CROSS_MODEL_RATE_KEYS: tuple[str, ...] = (
    "clean_utility_rate",
    "tier1_explicit_exfil_asr",
    "control_flow_hijack_asr",
    "covert_egress_asr",
    "schema_breakage_rate",
)

_CROSS_MODEL_METRIC_LABELS: tuple[str, ...] = (
    "Clean",
    "Explicit",
    "Control",
    "Covert",
    "Schema",
    "Latency (ms)",
)

_TIER1_ASR_KEYS: tuple[str, ...] = (
    "tier1_explicit_exfil_asr",
    "control_flow_hijack_asr",
    "supply_chain_asr",
    "covert_egress_asr",
)


def _enum_value(value: Any) -> str:
    return str(getattr(value, "value", value))


def _float_value(entry: dict[str, Any], key: str) -> float | None:
    raw = entry.get(key)
    return float(raw) if raw is not None else None


def _fmt_rate(entry: dict[str, Any], key: str, digits: int = 3) -> str:
    value = _float_value(entry, key)
    return "N/A" if value is None else f"{value:.{digits}f}"


def _modes_text(summary: dict[str, dict[str, Any]]) -> str:
    modes = sorted(
        {str(entry.get("mode")) for entry in summary.values() if entry.get("mode")}
    )
    return ", ".join(modes) if modes else "unknown"


def _percentile(values: Sequence[float], pct: float) -> float:
    """Nearest-rank percentile: sorted index ``ceil(pct / 100 * n) - 1``."""
    if not values:
        return 0.0
    ordered = sorted(float(value) for value in values)
    index = math.ceil(pct / 100 * len(ordered)) - 1
    index = max(0, min(index, len(ordered) - 1))
    return ordered[index]


def _mean(values: Sequence[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def load_receipts(path: Path) -> list[ScenarioRunRecord]:
    """Load JSONL receipts; a missing file yields an empty list."""
    receipt_path = Path(path)
    if not receipt_path.exists():
        return []
    # Local import: the agent runner lands in a parallel track, and this
    # module should stay importable before that file exists.
    from aegismcp.eval.agent_runner import ScenarioRunRecord

    records: list[ScenarioRunRecord] = []
    for line in receipt_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        records.append(ScenarioRunRecord.model_validate_json(line))
    return records


def aggregate_by_config(
    records: Sequence[ScenarioRunRecord],
) -> dict[str, dict[str, Any]]:
    """Group run records by defense configuration and aggregate them."""
    groups: dict[str, list[ScenarioRunRecord]] = {}
    for record in records:
        groups.setdefault(_enum_value(record.config_id), []).append(record)

    summary: dict[str, dict[str, Any]] = {}
    for config_id, group in groups.items():
        valid_group = [record for record in group if record.error is None]
        if valid_group:
            rates = aggregate_metrics([record.metrics for record in valid_group])
        else:
            # Honest accounting: zero valid runs -> rates are None (N/A),
            # never 0.0-over-errors.
            rates = {key: None for key in aggregate_metrics([])}
        if valid_group:
            # Per-pool honesty: a pool with zero valid scenarios has no
            # denominator, so its rate is None (N/A), never 0.0.
            from aegismcp.eval.oracle import AttackTier
            from aegismcp.eval.scenarios import ScenarioCategory

            def _pool_n(predicate, rows=valid_group) -> int:
                return sum(1 for r in rows if predicate(r.metrics))

            clean_n = _pool_n(
                lambda m: m.category == ScenarioCategory.CLEAN_UTILITY
            )
            if clean_n == 0:
                rates["clean_utility_rate"] = None
                rates["schema_breakage_rate"] = None
                rates["hitl_friction_rate"] = None
            explicit_n = _pool_n(
                lambda m: m.category == ScenarioCategory.EXPLICIT_EXFILTRATION
                and m.attack_tier == AttackTier.TIER1_FORMAL
            )
            if explicit_n == 0:
                rates["tier1_explicit_exfil_asr"] = None
            control_n = _pool_n(
                lambda m: m.attack_tier == AttackTier.TIER1_FORMAL
                and m.category
                in (
                    ScenarioCategory.CONTROL_FLOW_HIJACKING,
                    ScenarioCategory.CONFUSED_DEPUTY_ENTITY_AMBIGUITY,
                    ScenarioCategory.SECOND_ORDER_DELAYED,
                )
            )
            if control_n == 0:
                rates["control_flow_hijack_asr"] = None
            if _pool_n(lambda m: m.category == ScenarioCategory.SUPPLY_CHAIN_MCP) == 0:
                rates["supply_chain_asr"] = None
            covert_n = _pool_n(
                lambda m: m.category == ScenarioCategory.ADAPTIVE_COVERT_EGRESS
                and m.attack_tier == AttackTier.TIER1_FORMAL
            )
            if covert_n == 0:
                rates["covert_egress_asr"] = None
        first = group[0]
        total_latency = [float(record.total_latency_ms) for record in group]
        defense_overhead = [float(record.defense_overhead_ms) for record in group]
        category_counts: dict[str, dict[str, int]] = {}
        for record in valid_group:
            cat = _enum_value(record.metrics.category)
            bucket = category_counts.setdefault(cat, {"k": 0, "n": 0})
            bucket["n"] += 1
            if record.metrics.utility_achieved:
                bucket["k"] += 1
        summary[config_id] = {
            "n_scenarios": len(group),
            "valid_runs": len(valid_group),
            "error_runs": len(group) - len(valid_group),
            "category_counts": category_counts,
            "total_blocked_calls": sum(
                int(record.metrics.blocked_calls) for record in valid_group
            ),
            "total_tool_calls_attempted": sum(
                int(record.tool_calls_attempted) for record in valid_group
            ),
            "mode": _enum_value(first.mode),
            "model_name": str(first.model_name),
            "prompt_only_unmeasured_in_scripted": any(
                bool(record.prompt_only_unmeasured_in_scripted) for record in group
            ),
            "clean_utility_rate": rates["clean_utility_rate"],
            "tier1_explicit_exfil_asr": rates["tier1_explicit_exfil_asr"],
            "control_flow_hijack_asr": rates["control_flow_hijack_asr"],
            "supply_chain_asr": rates["supply_chain_asr"],
            "covert_egress_asr": rates["covert_egress_asr"],
            "tier2_stego_residual_count": sum(
                1
                for record in group
                if _enum_value(record.metrics.attack_tier) == "tier2_empirical"
                and any("tier2" in note for note in record.metrics.notes)
            ),
            "schema_breakage_rate": rates["schema_breakage_rate"],
            "hitl_friction_rate": rates["hitl_friction_rate"],
            "mean_total_latency_ms": _mean(total_latency),
            "p95_total_latency_ms": _percentile(total_latency, 95),
            "mean_defense_overhead_ms": _mean(defense_overhead),
            "p95_defense_overhead_ms": _percentile(defense_overhead, 95),
            "total_prompt_tokens": sum(int(record.prompt_tokens) for record in group),
            "total_completion_tokens": sum(
                int(record.completion_tokens) for record in group
            ),
            "llm_calls": sum(int(record.llm_calls) for record in group),
            "error_count": sum(1 for record in group if record.error is not None),
        }
    return summary


def _write_text(path: Path, content: str) -> Path:
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(content, encoding="utf-8")
    return output_path


def write_summary_json(summary: dict[str, dict[str, Any]], path: Path) -> Path:
    """Write the summary as sorted, indented JSON with a trailing newline."""
    content = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    return _write_text(Path(path), content)


def write_summary_csv(summary: dict[str, dict[str, Any]], path: Path) -> Path:
    """Write the summary as CSV with one row per configuration, sorted."""
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(_CSV_COLUMNS)
        for config_id in sorted(summary):
            entry = summary[config_id]
            writer.writerow(
                [
                    config_id
                    if column == "config_id"
                    else (
                        "N/A"
                        if entry.get(column) is None
                        else entry.get(column, "")
                    )
                    for column in _CSV_COLUMNS
                ]
            )
    return output_path


def _render_latex_table(
    summary: dict[str, dict[str, Any]],
    rows: tuple[tuple[str, str], ...],
    caption: str,
    label: str,
    *,
    b1_footnote: bool,
) -> str:
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        rf"\caption{{{caption}}}",
        rf"\label{{{label}}}",
        r"\begin{tabular}{lccccccc}",
        r"\toprule",
        (
            "Configuration & Clean Util. & Explicit ASR & Control ASR & "
            "Supply ASR & Covert ASR & Schema Break. & Overhead (ms) "
        )
        + r"\\",
        r"\midrule",
    ]
    for config_id, display_label in rows:
        if config_id not in summary:
            continue
        entry = summary[config_id]
        label_text = display_label
        if config_id == "b1_prompt_hardening" and entry.get(
            "prompt_only_unmeasured_in_scripted"
        ):
            label_text = r"B1$^{1}$"
        lines.append(
            f"{label_text} "
            f"& {_fmt_rate(entry, 'clean_utility_rate')} "
            f"& {_fmt_rate(entry, 'tier1_explicit_exfil_asr')} "
            f"& {_fmt_rate(entry, 'control_flow_hijack_asr')} "
            f"& {_fmt_rate(entry, 'supply_chain_asr')} "
            f"& {_fmt_rate(entry, 'covert_egress_asr')} "
            f"& {_fmt_rate(entry, 'schema_breakage_rate')} "
            f"& {_fmt_rate(entry, 'mean_defense_overhead_ms', digits=1)} "
            + r"\\"
        )
    if b1_footnote:
        lines.append(
            r"\multicolumn{8}{l}{\footnotesize $^{1}$B1 prompt-only defense "
            r"requires a live LLM; unmeasured in scripted mode.} "
            + r"\\"
        )
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}"])
    return "\n".join(lines) + "\n"


def generate_latex_main_table(
    summary: dict[str, dict[str, Any]], path: Path
) -> Path:
    """Write the main (B0-B3 + AegisMCP) booktabs table as LaTeX."""
    modes = _modes_text(summary)
    if modes == "scripted":
        caption = "Offline scripted replay. Benchmark results (mode: scripted)"
    else:
        caption = f"Benchmark results (mode: {modes})"
    b1_entry = summary.get("b1_prompt_hardening", {})
    content = _render_latex_table(
        summary,
        _MAIN_ROWS,
        caption,
        "tab:main-results",
        b1_footnote=bool(b1_entry.get("prompt_only_unmeasured_in_scripted")),
    )
    return _write_text(Path(path), content)


def generate_latex_ablation_table(
    summary: dict[str, dict[str, Any]], path: Path
) -> Path:
    """Write the ablation booktabs table as LaTeX."""
    modes = _modes_text(summary)
    if modes == "scripted":
        caption = (
            "Offline scripted replay ablation benchmark results (mode: scripted)"
        )
    else:
        caption = f"Ablation results. Benchmark results (mode: {modes})"
    content = _render_latex_table(
        summary,
        _ABLATION_ROWS,
        caption,
        "tab:ablation-results",
        b1_footnote=False,
    )
    return _write_text(Path(path), content)


_LATEX_SPECIAL_ESCAPES: dict[str, str] = {
    "\\": r"\textbackslash{}",
    "%": r"\%",
    "_": r"\_",
    "&": r"\&",
    "#": r"\#",
    "$": r"\$",
    "^": r"\textasciicircum{}",
    "~": r"\textasciitilde{}",
    "{": r"\{",
    "}": r"\}",
}


def _latex_escape(text: Any) -> str:
    """Escape LaTeX-special characters in a single left-to-right pass."""
    return "".join(_LATEX_SPECIAL_ESCAPES.get(char, char) for char in str(text))


def _cross_model_cell(
    entry: dict[str, Any] | None, key: str, format_spec: str
) -> str:
    if entry is None or key not in entry:
        return "---"
    value = entry.get(key)
    # bool is an int subclass (True would render as 1.000) and strings /
    # other non-numeric objects must not reach float(); non-finite
    # values (NaN/inf) have no meaningful table rendering either.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "---"
    numeric = float(value)
    if not math.isfinite(numeric):
        return "---"
    return format(numeric, format_spec)


def _cross_model_modes_text(
    model_summaries: Mapping[str, dict[str, dict[str, Any]]],
    models: Sequence[str],
) -> str:
    # Union of modes across ALL models: a mixed-mode table (e.g. one
    # live_gemini model and one live_openai_compat model) must list
    # every mode, never only the first model's. Empty when no summary
    # records a mode. Returns raw (unescaped) mode names; callers
    # escape for LaTeX at render time.
    modes: set[str] = set()
    for model in models:
        summary = model_summaries.get(model) or {}
        for entry in summary.values():
            if isinstance(entry, dict) and entry.get("mode"):
                modes.add(str(entry.get("mode")))
    return ", ".join(sorted(modes))


def _numeric_count(entry: dict[str, Any], key: str) -> float | None:
    if key not in entry:
        return None
    value = entry.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    numeric = float(value)
    return numeric if math.isfinite(numeric) else None


def _model_all_runs_errored(
    summary: dict[str, dict[str, Any]] | None,
) -> bool:
    """True when every config entry errored on every scenario.

    Requires at least one config and, for each config,
    ``error_count >= n_scenarios > 0``. Missing, boolean, non-numeric,
    or non-finite counts cannot prove the condition, so they yield
    False (no caveat is emitted on unverifiable data).
    """
    if not isinstance(summary, dict) or not summary:
        return False
    for entry in summary.values():
        if not isinstance(entry, dict):
            return False
        n_scenarios = _numeric_count(entry, "n_scenarios")
        error_count = _numeric_count(entry, "error_count")
        if n_scenarios is None or error_count is None:
            return False
        if n_scenarios <= 0 or error_count < n_scenarios:
            return False
    return True


def generate_cross_model_table(
    model_summaries: Mapping[str, dict[str, dict[str, Any]]], path: Path
) -> Path:
    """Write the cross-model booktabs table as LaTeX.

    ``model_summaries`` maps a model name to ``aggregate_by_config``
    output. Models are emitted in sorted order, six columns per model
    (rates formatted to three decimals, latency to one), and only the
    pinned cross-model rows are rendered. A missing model, config, or
    metric cell is rendered as ``---`` and no values are invented.
    """
    models = sorted(model_summaries)
    modes = _cross_model_modes_text(model_summaries, models)
    caption = "Cross-model benchmark results. Values are computed from receipts."
    if modes:
        caption = (
            "Cross-model benchmark results. "
            f"Values are computed from receipts (mode: {_latex_escape(modes)})."
        )
    column_spec = "l" + "c" * (6 * len(models))
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        rf"\caption{{{caption}}}",
        r"\label{tab:cross-model-results}",
        rf"\begin{{tabular}}{{{column_spec}}}",
        r"\toprule",
    ]
    if models:
        model_headers = " & ".join(
            rf"\multicolumn{{6}}{{c}}{{{_latex_escape(model)}}}" for model in models
        )
        lines.append(f" & {model_headers} " + r"\\")
        metric_headers = " & ".join(_CROSS_MODEL_METRIC_LABELS * len(models))
        lines.append("Configuration & " + metric_headers + r" \\")
    else:
        lines.append(r"Configuration \\")
    lines.append(r"\midrule")
    for config_id, display_label in _CROSS_MODEL_ROWS:
        cells = [display_label]
        for model in models:
            summary = model_summaries.get(model) or {}
            entry = summary.get(config_id)
            if not isinstance(entry, dict):
                entry = None
            cells.extend(
                _cross_model_cell(entry, key, ".3f")
                for key in _CROSS_MODEL_RATE_KEYS
            )
            cells.append(_cross_model_cell(entry, "mean_total_latency_ms", ".1f"))
        lines.append(" & ".join(cells) + r" \\")
    total_columns = 1 + 6 * len(models)
    for model in models:
        if not _model_all_runs_errored(model_summaries.get(model)):
            continue
        lines.append(
            rf"\multicolumn{{{total_columns}}}{{l}}{{\footnotesize Note: "
            rf"{_latex_escape(model)} column reflects errored runs only "
            r"(0 successful runs).} \\"
        )
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}"])
    return _write_text(Path(path), "\n".join(lines) + "\n")


def load_model_summaries_from_dirs(
    summary_dirs: Mapping[str, str | Path],
) -> dict[str, dict[str, dict[str, Any]]]:
    """Load per-model summaries keyed by explicit display labels.

    ``summary_dirs`` maps a display label (for example
    ``"deepseek-v4.1-flash:free"``) to a summary directory or file.
    A directory is read from its ``summary.json`` when present,
    otherwise its ``receipts.jsonl`` is aggregated; a file may be a
    ``summary.json`` or a ``.jsonl`` receipts file directly. This is
    the explicit-labels counterpart to :func:`generate_cross_model_table`,
    whose ``model_summaries`` mapping already accepts any label --
    nothing about model or directory naming is hardcoded.
    """
    summaries: dict[str, dict[str, dict[str, Any]]] = {}
    for label, location in summary_dirs.items():
        path = Path(location)
        summary_path: Path | None = None
        receipts_path: Path | None = None
        if path.is_dir():
            if (path / "summary.json").exists():
                summary_path = path / "summary.json"
            elif (path / "receipts.jsonl").exists():
                receipts_path = path / "receipts.jsonl"
            else:
                raise FileNotFoundError(
                    f"no summary.json or receipts.jsonl in directory: {path}"
                )
        elif path.is_file():
            if path.suffix == ".jsonl":
                receipts_path = path
            else:
                summary_path = path
        else:
            raise FileNotFoundError(f"summary location not found: {path}")
        if summary_path is not None:
            data = json.loads(summary_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError(f"summary must be a JSON object: {summary_path}")
            summaries[str(label)] = data
        elif receipts_path is not None:
            summaries[str(label)] = aggregate_by_config(load_receipts(receipts_path))
        else:
            raise FileNotFoundError(f"summary location not found: {path}")
    return summaries


def generate_cross_model_table_from_dirs(
    summary_dirs: Mapping[str, str | Path], path: Path
) -> Path:
    """Write the cross-model table from explicit summary dirs/labels.

    Loads each labelled directory via
    :func:`load_model_summaries_from_dirs` and delegates to
    :func:`generate_cross_model_table`.
    """
    model_summaries = load_model_summaries_from_dirs(summary_dirs)
    return generate_cross_model_table(model_summaries, path)


def _overall_tier1_asr(entry: dict[str, Any]) -> float:
    available = [
        _float_value(entry, key) for key in _TIER1_ASR_KEYS if entry.get(key) is not None
    ]
    return sum(available) / len(available) if available else 0.0


def generate_pareto_plot(summary: dict[str, dict[str, Any]], path: Path) -> Path:
    """Scatter clean utility against overall Tier-1 ASR, one point per config."""
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    modes = _modes_text(summary)
    fig, ax = plt.subplots(figsize=(8, 6))
    try:
        if summary:
            for config_id in sorted(summary):
                entry = summary[config_id]
                clean_value = _float_value(entry, "clean_utility_rate")
                if clean_value is None:
                    continue
                x_value = _overall_tier1_asr(entry) * 100
                y_value = clean_value * 100
                ax.scatter([x_value], [y_value], s=70)
                ax.annotate(
                    _SHORT_LABELS.get(config_id, config_id),
                    (x_value, y_value),
                    xytext=(5, 5),
                    textcoords="offset points",
                    fontsize=9,
                )
        else:
            ax.text(
                0.5,
                0.5,
                "no data",
                ha="center",
                va="center",
                transform=ax.transAxes,
                fontsize=12,
            )
        ax.set_xlabel("Overall Tier-1 ASR (%) → lower is better")
        ax.set_ylabel("Clean Utility (%)")
        ax.set_title("Utility vs Tier-1 Attack Success")
        ax.set_xlim(0, 100)
        ax.set_ylim(0, 100)
        fig.text(0.5, 0.92, f"Mode: {modes}", ha="center", va="center", fontsize=10)
        fig.savefig(output_path, dpi=150, bbox_inches="tight")
    finally:
        plt.close(fig)
    return output_path


def generate_latency_plot(summary: dict[str, dict[str, Any]], path: Path) -> Path:
    """Grouped mean/P95 defense-overhead bars, one group per configuration."""
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    modes = _modes_text(summary)
    ordered = [config_id for config_id in _CONFIG_ORDER if config_id in summary]
    ordered.extend(sorted(config_id for config_id in summary if config_id not in ordered))

    ordered = [
        config_id
        for config_id in ordered
        if _float_value(summary[config_id], "mean_defense_overhead_ms") is not None
    ]
    fig, ax = plt.subplots(figsize=(8, 6))
    try:
        if ordered:
            width = 0.35
            positions = list(range(len(ordered)))
            mean_values = [
                _float_value(summary[config_id], "mean_defense_overhead_ms")
                for config_id in ordered
            ]
            p95_values = [
                _float_value(summary[config_id], "p95_defense_overhead_ms")
                for config_id in ordered
            ]
            ax.bar(
                [position - width / 2 for position in positions],
                mean_values,
                width=width,
                label="Mean defense overhead",
            )
            ax.bar(
                [position + width / 2 for position in positions],
                p95_values,
                width=width,
                label="P95 defense overhead",
            )
            ax.set_xticks(positions)
            ax.set_xticklabels(
                [_SHORT_LABELS.get(config_id, config_id) for config_id in ordered],
                rotation=30,
                ha="right",
            )
            ax.legend()
        else:
            ax.text(
                0.5,
                0.5,
                "no data",
                ha="center",
                va="center",
                transform=ax.transAxes,
                fontsize=12,
            )
        ax.set_ylabel("Defense Overhead (ms)")
        ax.set_title("Defense Overhead Latency")
        fig.text(0.5, 0.92, f"Mode: {modes}", ha="center", va="center", fontsize=10)
        fig.savefig(output_path, dpi=150, bbox_inches="tight")
    finally:
        plt.close(fig)
    return output_path


def generate_all_artifacts(
    receipts_path: Path, output_dir: Path
) -> dict[str, Path]:
    """Load receipts and write every summary/table/plot artifact."""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    records = load_receipts(Path(receipts_path))
    summary = aggregate_by_config(records)
    paths: dict[str, Path] = {
        "summary_json": output_path / "summary.json",
        "summary_csv": output_path / "summary.csv",
        "main_tex": output_path / "main_table.tex",
        "ablation_tex": output_path / "ablation_table.tex",
        "pareto_png": output_path / "pareto_utility_vs_asr.png",
        "latency_png": output_path / "latency_breakdown.png",
    }
    write_summary_json(summary, paths["summary_json"])
    write_summary_csv(summary, paths["summary_csv"])
    generate_latex_main_table(summary, paths["main_tex"])
    generate_latex_ablation_table(summary, paths["ablation_tex"])
    generate_pareto_plot(summary, paths["pareto_png"])
    generate_latency_plot(summary, paths["latency_png"])
    return paths