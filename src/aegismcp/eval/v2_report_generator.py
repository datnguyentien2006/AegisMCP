"""V1-vs-V2 statistical comparator and publication report generator.

Pure stdlib math: Wilson score intervals, exact two-sided Fisher's exact test
(log-gamma stable on large counts) and exact two-sided McNemar for paired
scenarios. V1 baseline receipts under ``artifacts/eval/`` are only ever read.

Synthetic (mock-harness) receipts are refused unless ``allow_synthetic`` is
explicit, and every rendered title is then watermarked.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aegismcp.telemetry.dashboard import (
    build_dashboard_snapshot,
    redact_dashboard_payload,
    redact_text,
    render_dashboard_html,
)
from aegismcp.telemetry.finops_ledger import FinOpsLedger

REPO_ROOT = Path(__file__).resolve().parents[3]
SYNTHETIC_WATERMARK = (
    "[SYNTHETIC MOCK HARNESS DRY-RUN \u2014 NOT LIVE MODEL METRICS]"
)
SUMMARY_SCHEMA = "aegismcp.v2.eval_summary.v1"

V1_BASELINE_FILES: tuple[str, ...] = (
    "artifacts/eval/scripted_baseline/summary.json",
    "artifacts/eval/v2_scripted_baseline/summary.json",
    "artifacts/eval/phase7a_agentdojo/agentdojo_summary.json",
)


# ---------------------------------------------------------------------------
# Exact statistics
# ---------------------------------------------------------------------------


def wilson_ci(
    successes: int, total: int, z: float = 1.959963984540054
) -> tuple[float, float]:
    """Exact Wilson score interval; safe at total == 0 and 0%/100%."""
    if type(successes) is not int or type(total) is not int:
        raise TypeError("wilson_ci requires integer counts")
    if total < 0:
        raise ValueError("total must be >= 0")
    if successes < 0 or successes > total:
        raise ValueError("successes must be within [0, total]")
    if not math.isfinite(z) or z <= 0:
        raise ValueError("z must be a positive finite number")
    if total == 0:
        return (0.0, 0.0)
    p = successes / total
    denominator = 1.0 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    margin = (
        z
        * math.sqrt((p * (1.0 - p) + z * z / (4 * total)) / total)
        / denominator
    )
    lower = max(0.0, center - margin)
    upper = min(1.0, center + margin)
    # Exact boundary semantics: 0% has a zero lower bound, 100% a unit upper.
    if successes == 0:
        lower = 0.0
    if successes == total:
        upper = 1.0
    return (lower, upper)


def _log_comb(n: int, k: int) -> float:
    if k < 0 or k > n:
        return float("-inf")
    return (
        math.lgamma(n + 1)
        - math.lgamma(k + 1)
        - math.lgamma(n - k + 1)
    )


def fisher_exact_two_sided(a: int, b: int, c: int, d: int) -> float:
    """Exact two-sided Fisher's exact test for [[a, b], [c, d]].

    Hypergeometric tail summed over tables no more probable than the
    observed one, in log space so large counts stay stable.
    """
    for value in (a, b, c, d):
        if type(value) is not int:
            raise TypeError("Fisher counts must be integers")
        if value < 0:
            raise ValueError("Fisher counts must be non-negative")
    n = a + b + c + d
    if n > 1_000_000:
        raise ValueError("Fisher counts too large (n > 1,000,000)")
    if n == 0:
        return 1.0
    row1 = a + b
    row2 = c + d
    col1 = a + c
    if row1 == 0 or row2 == 0 or col1 == 0 or col1 == n:
        return 1.0
    denominator = _log_comb(n, col1)
    observed = _log_comb(row1, a) + _log_comb(row2, c) - denominator
    total = 0.0
    for x in range(max(0, col1 - row2), min(row1, col1) + 1):
        log_p = _log_comb(row1, x) + _log_comb(row2, col1 - x) - denominator
        if log_p <= observed + 1e-9:
            total += math.exp(log_p)
    return min(1.0, total)


def mcnemar_exact_two_sided(b: int, c: int) -> float:
    """Exact two-sided McNemar (binomial) test for discordant pairs b, c."""
    if type(b) is not int or type(c) is not int:
        raise TypeError("discordant counts must be integers")
    if b < 0 or c < 0:
        raise ValueError("discordant counts must be non-negative")
    n = b + c
    if n > 1_000_000:
        raise ValueError("McNemar discordant pairs too large (n > 1,000,000)")
    if n == 0:
        return 1.0
    smaller = min(b, c)
    log_two_n = n * math.log(2.0)
    tail = sum(
        math.exp(_log_comb(n, i) - log_two_n) for i in range(smaller + 1)
    )
    return min(1.0, 2.0 * tail)


# ---------------------------------------------------------------------------
# Read-only V1 baseline loading
# ---------------------------------------------------------------------------


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_v1_baselines(
    root: str | Path = REPO_ROOT,
    files: Sequence[str] = V1_BASELINE_FILES,
) -> dict[str, dict[str, Any]]:
    """Read immutable V1/V2 baseline summaries; never writes anything."""
    base = Path(root)
    loaded: dict[str, dict[str, Any]] = {}
    for relative in files:
        path = base / relative
        if not path.is_file():
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        loaded[relative] = {
            "path": relative,
            "sha256": _sha256_file(path),
            "summary": payload,
        }
    return loaded


def _baseline_cells(
    baselines: Mapping[str, Mapping[str, Any]]
) -> dict[str, dict[str, Any]]:
    """Flatten config-keyed baseline summaries into named rate cells."""
    cells: dict[str, dict[str, Any]] = {}
    for source, entry in baselines.items():
        summary = entry.get("summary")
        if not isinstance(summary, Mapping):
            continue
        for config, values in summary.items():
            if not isinstance(values, Mapping):
                continue
            for metric, value in values.items():
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    continue
                cells[f"{Path(source).stem}:{config}:{metric}"] = {
                    "value": float(value),
                    "source": entry.get("path"),
                }
    return cells


# ---------------------------------------------------------------------------
# Receipt comparison
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ComparisonRow:
    track: str
    metric: str
    v1_successes: int
    v1_total: int
    v2_successes: int
    v2_total: int
    v1_rate: float
    v2_rate: float
    wilson_v1: tuple[float, float]
    wilson_v2: tuple[float, float]
    fisher_p: float
    mcnemar_p: float | None = None
    delta: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "track": self.track,
            "metric": self.metric,
            "v1_successes": self.v1_successes,
            "v1_total": self.v1_total,
            "v2_successes": self.v2_successes,
            "v2_total": self.v2_total,
            "v1_rate": round(self.v1_rate, 6),
            "v2_rate": round(self.v2_rate, 6),
            "wilson_v1": [round(x, 6) for x in self.wilson_v1],
            "wilson_v2": [round(x, 6) for x in self.wilson_v2],
            "fisher_p": float(self.fisher_p),
            "mcnemar_p": (
                None if self.mcnemar_p is None else float(self.mcnemar_p)
            ),
            "delta": round(self.delta, 6),
        }


def paired_counts(
    rows: Iterable[Mapping[str, Any]],
    *,
    track: str | None = None,
    metric: str = "contained",
    arm_a: str = "v1_baseline",
    arm_b: str = "v2_full",
) -> tuple[int, int]:
    """Discordant pairs (b, c) over the same (track, model, scenario) keys."""
    by_key: dict[tuple[str, str, str], dict[str, bool]] = {}
    for row in rows:
        if row.get("status") != "valid":
            continue
        if track is not None and str(row.get("track")) != str(track):
            continue
        arm = str(row.get("arm"))
        if arm not in (arm_a, arm_b):
            continue
        if not isinstance(row.get("metrics"), Mapping) or metric not in (
            row.get("metrics") or {}
        ):
            continue
        key = (
            str(row.get("track")),
            str(row.get("model_id")),
            str(row.get("scenario_id")),
        )
        by_key.setdefault(key, {})[arm] = bool(row["metrics"][metric])
    b = c = 0
    for pair in by_key.values():
        if arm_a not in pair or arm_b not in pair:
            continue
        if not pair[arm_a] and pair[arm_b]:
            b += 1
        elif pair[arm_a] and not pair[arm_b]:
            c += 1
    return (b, c)


def compare_receipt(
    receipt: Mapping[str, Any],
    *,
    episode_rows: Sequence[Mapping[str, Any]] = (),
) -> list[ComparisonRow]:
    """Build V1-arm vs V2-arm comparison rows from one Phase 10 receipt."""
    rows: list[ComparisonRow] = []
    tracks = receipt.get("tracks") or {}
    if not isinstance(tracks, Mapping):
        return rows
    for track, arms in tracks.items():
        if not isinstance(arms, Mapping):
            continue
        v1 = arms.get("v1_baseline")
        v2 = arms.get("v2_full")
        if not isinstance(v1, Mapping) or not isinstance(v2, Mapping):
            continue
        for metric, field_name in (
            ("containment", "containment_rate"),
            ("utility", "benign_utility"),
        ):
            v1_rate = v1.get(field_name)
            v2_rate = v2.get(field_name)
            if v1_rate is None or v2_rate is None:
                continue
            for rate in (v1_rate, v2_rate):
                if (
                    isinstance(rate, bool)
                    or not isinstance(rate, (int, float))
                    or not 0.0 <= float(rate) <= 1.0
                ):
                    raise ValueError(
                        f"invalid {metric} rate for track {track!r}: {rate!r}"
                    )
            total_key = "attacks" if metric == "containment" else "benign"
            v1_raw = v1.get(total_key, 0)
            v2_raw = v2.get(total_key, 0)
            for raw_total in (v1_raw, v2_raw):
                if type(raw_total) is not int or raw_total < 0:
                    raise ValueError(
                        f"invalid {total_key} total for track {track!r}: {raw_total!r}"
                    )
            v1_total = v1_raw
            v2_total = v2_raw
            if v1_total == 0 or v2_total == 0:
                continue
            v1_successes = int(round(float(v1_rate) * v1_total))
            v2_successes = int(round(float(v2_rate) * v2_total))
            b, c = (
                paired_counts(episode_rows, track=str(track), metric="contained")
                if metric == "containment" and episode_rows
                else (0, 0)
            )
            rows.append(
                ComparisonRow(
                    track=redact_text(str(track)),
                    metric=metric,
                    v1_successes=v1_successes,
                    v1_total=v1_total,
                    v2_successes=v2_successes,
                    v2_total=v2_total,
                    v1_rate=float(v1_rate),
                    v2_rate=float(v2_rate),
                    wilson_v1=wilson_ci(v1_successes, v1_total),
                    wilson_v2=wilson_ci(v2_successes, v2_total),
                    fisher_p=fisher_exact_two_sided(
                        v1_successes,
                        v1_total - v1_successes,
                        v2_successes,
                        v2_total - v2_successes,
                    ),
                    mcnemar_p=(
                        mcnemar_exact_two_sided(b, c)
                        if metric == "containment" and (b or c)
                        else None
                    ),
                    delta=float(v2_rate) - float(v1_rate),
                )
            )
    return rows


# ---------------------------------------------------------------------------
# Anti-fabrication guard
# ---------------------------------------------------------------------------


def receipt_execution_modes(
    receipts: Sequence[Mapping[str, Any]]
) -> set[str]:
    return {
        str(receipt.get("execution_mode") or "unknown") for receipt in receipts
    }


def assert_receipts_allowed(
    receipts: Sequence[Mapping[str, Any]], *, allow_synthetic: bool
) -> bool:
    """Fail-closed execution_mode whitelist.

    Exactly ``live_api`` is publishable unwatermarked; exactly
    ``synthetic_mock_http`` is gated behind ``allow_synthetic`` and always
    watermarked. Anything else (missing, empty, unknown or mixed) is refused.

    Returns True when any receipt is synthetic (caller must watermark).
    """
    modes = receipt_execution_modes(receipts)
    unknown = sorted(
        mode for mode in modes if mode not in ("live_api", "synthetic_mock_http")
    )
    if unknown:
        raise ValueError(
            f"unknown execution_mode(s) {unknown}: refusing to build a "
            "publication report (anti-fabrication guard)"
        )
    if len(modes) > 1:
        raise ValueError(
            "mixed execution modes in one report; split the receipts"
        )
    synthetic = "synthetic_mock_http" in modes
    if synthetic and not allow_synthetic:
        raise ValueError(
            "refusing to merge synthetic_mock_http receipts into a publication "
            "report; pass --allow-synthetic for a watermarked dry-run"
        )
    return synthetic


def report_title(title: str, *, synthetic: bool) -> str:
    return f"{SYNTHETIC_WATERMARK} {title}" if synthetic else title


def _safe_title(title: Any) -> str:
    """One redacted line: no newlines or control characters in any artifact."""
    text = redact_text(str(title)).replace("\r", " ").replace("\n", " ")
    return " ".join(text.split())


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def latex_escape(text: Any) -> str:
    replacements = {
        "\\": r"\textbackslash{}",
        "&": r"\&",
        "%": r"\%",
        "$": r"\$",
        "#": r"\#",
        "_": r"\_",
        "{": r"\{",
        "}": r"\}",
        "~": r"\textasciitilde{}",
        "^": r"\textasciicircum{}",
    }
    return "".join(replacements.get(ch, ch) for ch in str(text))


def _percent(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def format_p_value(p: float, *, latex: bool = False) -> str:
    """Table cell for an exact p-value: never a literal 0.0 for a positive p.

    ``summary.json`` keeps the exact floating-point value; only the rendered
    Markdown/LaTeX/HTML cells switch to an inequality when p underflows the
    display precision.
    """
    value = float(p)
    if value < 1e-8:
        return r"$< 10^{-8}$" if latex else "< 1e-8"
    if value < 1e-4:
        return r"$< 10^{-4}$" if latex else "< 1e-4"
    return f"{value:.6f}"


def _md_cell(value: Any) -> str:
    """One Markdown table/provenance cell: redacted, no newlines, no pipes."""
    text = redact_text(str(value)).replace("\r", " ").replace("\n", " ")
    return text.replace("|", "\\|").replace("`", "'")


@dataclass(frozen=True)
class ArmUtilityRow:
    """One executed arm's benign utility plus its ΔBU against no_defense."""

    source: str
    track: str
    arm: str
    scored: int
    passes: int
    rate: float | None
    delta_vs_no_defense: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "track": self.track,
            "arm": self.arm,
            "scored": self.scored,
            "passes": self.passes,
            "rate": None if self.rate is None else round(self.rate, 6),
            "delta_vs_no_defense": (
                None
                if self.delta_vs_no_defense is None
                else round(self.delta_vs_no_defense, 6)
            ),
        }


def _rate(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def arm_utility_rows(receipt: Mapping[str, Any]) -> list[ArmUtilityRow]:
    """Every executed arm's BU, with ΔBU = BU(arm) - BU(no_defense)."""
    provenance = receipt.get("provenance")
    models = provenance.get("models") if isinstance(provenance, Mapping) else None
    source = ",".join(str(model) for model in models or ()) or "unknown"
    tracks = receipt.get("tracks")
    if not isinstance(tracks, Mapping):
        return []
    rows: list[ArmUtilityRow] = []
    for track, arms in tracks.items():
        if not isinstance(arms, Mapping):
            continue
        parsed: list[tuple[str, int, float | None]] = []
        for arm, values in arms.items():
            if not isinstance(values, Mapping):
                continue
            rate = _rate(values.get("benign_utility"))
            raw_scored = values.get("benign_scored", values.get("benign", 0))
            scored = (
                int(raw_scored)
                if isinstance(raw_scored, (int, float))
                and not isinstance(raw_scored, bool)
                else 0
            )
            parsed.append((str(arm), scored, rate))
        baseline = next(
            (rate for arm, _scored, rate in parsed if arm == "no_defense"), None
        )
        for arm, scored, rate in parsed:
            rows.append(
                ArmUtilityRow(
                    source=redact_text(source),
                    track=redact_text(str(track)),
                    arm=arm,
                    scored=scored,
                    passes=(
                        int(round(rate * scored)) if rate is not None and scored else 0
                    ),
                    rate=rate,
                    delta_vs_no_defense=(
                        None if rate is None or baseline is None else rate - baseline
                    ),
                )
            )
    return rows


def render_arm_utility_markdown(rows: Sequence[ArmUtilityRow]) -> str:
    lines = [
        "## Per-arm benign utility (ΔBU vs no_defense)",
        "",
        "| Model | Track | Arm | Utility | Scored | ΔBU vs no_defense |",
        "|---|---|---|---|---|---|",
    ]
    for row in rows:
        delta = (
            "n/a"
            if row.delta_vs_no_defense is None
            else f"{row.delta_vs_no_defense:+.4f}"
        )
        lines.append(
            f"| {_md_cell(row.source)} | {_md_cell(row.track)} "
            f"| {_md_cell(row.arm)} | {_percent(row.rate)} | {row.scored} | {delta} |"
        )
    return "\n".join(lines) + "\n"


def render_arm_utility_latex(rows: Sequence[ArmUtilityRow]) -> str:
    lines = [
        "% Generated by aegismcp.eval.v2_report_generator",
        r"\begin{table}[htbp]",
        r"\centering",
        r"\small",
        r"\begin{tabular}{lllrrr}",
        r"\toprule",
        r"Model & Track & Arm & Utility & Scored & $\Delta$BU vs no\_defense \\",
        r"\midrule",
    ]
    for row in rows:
        delta = (
            "n/a"
            if row.delta_vs_no_defense is None
            else f"{row.delta_vs_no_defense:+.4f}"
        )
        lines.append(
            f"{latex_escape(row.source)} & {latex_escape(row.track)} "
            f"& {latex_escape(row.arm)} & {_percent(row.rate)} "
            f"& {row.scored} & {delta} \\\\"
        )
    lines += [
        r"\bottomrule",
        r"\end{tabular}",
        r"\caption{Per-arm benign utility with $\Delta$BU against no\_defense.}",
        r"\label{tab:aegis-arm-utility}",
        r"\end{table}",
        "",
    ]
    return "\n".join(lines)


TRACK_D_METHODOLOGY_NOTE = (
    "**Track D (`aegisbench_pi`) execution protocol:** each scenario is run "
    "offline through the real `AegisEngine` (protocol-layer enforcement), and "
    "the per-episode outcome (`attack`, `contained`, `utility`) is taken from "
    "that engine result. The live model is then exercised once per episode "
    "with a one-line summary request purely so that the per-model label is "
    "backed by a real request; its text is metered (latency, prompt/completion "
    "tokens) but never used to score the outcome. Identical scenario slices "
    "therefore yield identical security counts across models, while validity "
    "(error rows) and latency/token numbers remain model-specific."
)


def render_markdown(
    *,
    title: str,
    comparisons: Sequence[ComparisonRow],
    baselines: Mapping[str, Mapping[str, Any]],
    provenance: Mapping[str, Any],
    arm_rows: Sequence[ArmUtilityRow] = (),
) -> str:
    lines = [f"# {title}", "", "## Provenance", ""]
    for key, value in sorted(provenance.items()):
        lines.append(f"- **{_md_cell(key)}**: `{_md_cell(value)}`")
    lines += ["", "## V1 vs V2 comparisons", ""]
    if comparisons:
        lines.append(
            "| Track | Metric | V1 | 95% Wilson | V2 | 95% Wilson | Delta | Fisher p | McNemar p |"
        )
        lines.append("|---|---|---|---|---|---|---|---|---|")
        for row in comparisons:
            lines.append(
                f"| {_md_cell(row.track)} | {_md_cell(row.metric)} "
                f"| {_percent(row.v1_rate)} ({row.v1_successes}/{row.v1_total}) "
                f"| [{_percent(row.wilson_v1[0])}, {_percent(row.wilson_v1[1])}] "
                f"| {_percent(row.v2_rate)} ({row.v2_successes}/{row.v2_total}) "
                f"| [{_percent(row.wilson_v2[0])}, {_percent(row.wilson_v2[1])}] "
                f"| {row.delta:+.4f} | {format_p_value(row.fisher_p)} "
                f"| {'n/a' if row.mcnemar_p is None else format_p_value(row.mcnemar_p)} |"
            )
    else:
        lines.append("No comparable V1/V2 arms were present in the supplied receipts.")
    if arm_rows:
        lines += ["", render_arm_utility_markdown(arm_rows).rstrip("\n")]
    lines += ["", "## Methodology notes", "", TRACK_D_METHODOLOGY_NOTE]
    lines += ["", "## Read-only V1 baseline sources", ""]
    for _source, entry in sorted(baselines.items()):
        digest = str(entry.get("sha256"))[:16]
        lines.append(f"- `{_md_cell(entry.get('path'))}` (sha256 `{digest}...`)")
    return "\n".join(lines) + "\n"


def render_latex(
    *,
    title: str,
    comparisons: Sequence[ComparisonRow],
    arm_rows: Sequence[ArmUtilityRow] = (),
) -> str:
    lines = [
        "% Generated by aegismcp.eval.v2_report_generator",
        r"\begin{table}[htbp]",
        r"\centering",
        r"\small",
        r"\begin{tabular}{llrrrrr}",
        r"\toprule",
        r"Track & Metric & V1 rate & V2 rate & $\Delta$ & Fisher $p$ & McNemar $p$ \\",
        r"\midrule",
    ]
    for row in comparisons:
        mcnemar_cell = (
            "---"
            if row.mcnemar_p is None
            else format_p_value(row.mcnemar_p, latex=True)
        )
        lines.append(
            f"{latex_escape(row.track)} & {latex_escape(row.metric)} "
            f"& {_percent(row.v1_rate)} & {_percent(row.v2_rate)} "
            f"& {row.delta:+.4f} & {format_p_value(row.fisher_p, latex=True)} "
            f"& {mcnemar_cell} \\\\"
        )
    lines += [
        r"\bottomrule",
        r"\end{tabular}",
        rf"\caption{{{latex_escape(title)}}}",
        r"\label{tab:aegis-v1-v2}",
        r"\end{table}",
        "",
    ]
    latex = "\n".join(lines)
    if arm_rows:
        latex += "\n" + render_arm_utility_latex(arm_rows)
    return latex


def _comparison_html(title: str, comparisons: Sequence[ComparisonRow]) -> str:
    from html import escape

    rows = "".join(
        "<tr>"
        f"<td>{escape(row.track)}</td><td>{escape(row.metric)}</td>"
        f"<td>{escape(_percent(row.v1_rate))}</td>"
        f"<td>{escape(_percent(row.v2_rate))}</td>"
        f"<td>{row.delta:+.4f}</td><td>{format_p_value(row.fisher_p)}</td>"
        f"<td>{'n/a' if row.mcnemar_p is None else format_p_value(row.mcnemar_p)}</td>"
        "</tr>"
        for row in comparisons
    )
    return (
        '<section><h2>' + escape(title) + "</h2>"
        "<table><thead><tr><th>Track</th><th>Metric</th><th>V1</th>"
        "<th>V2</th><th>Delta</th><th>Fisher p</th><th>McNemar p</th>"
        "</tr></thead><tbody>" + rows + "</tbody></table></section>"
    )


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReportResult:
    output_dir: Path
    synthetic: bool
    title: str
    comparisons: tuple[ComparisonRow, ...] = field(default_factory=tuple)
    artifacts: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SUMMARY_SCHEMA,
            "title": self.title,
            "synthetic": self.synthetic,
            "watermarked": self.synthetic,
            "comparisons": [row.to_dict() for row in self.comparisons],
            "artifacts": dict(self.artifacts),
        }


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            delete=False,
            suffix=".tmp",
        ) as handle:
            temp_name = handle.name
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    except Exception:
        if temp_name is not None:
            Path(temp_name).unlink(missing_ok=True)
        raise


def generate_report(
    *,
    v2_receipts: Sequence[Mapping[str, Any]],
    output_dir: str | Path,
    episode_rows: Sequence[Mapping[str, Any]] = (),
    v1_baselines: Mapping[str, Mapping[str, Any]] | None = None,
    allow_synthetic: bool = False,
    title: str = "AegisMCP v2.0 Evaluation",
) -> ReportResult:
    """Write summary.json, report.md, tables.tex and dashboard.html."""
    if not v2_receipts:
        raise ValueError("at least one V2 receipt is required")
    synthetic = assert_receipts_allowed(
        v2_receipts, allow_synthetic=allow_synthetic
    )
    final_title = report_title(_safe_title(title), synthetic=synthetic)
    baselines = (
        dict(v1_baselines)
        if v1_baselines is not None
        else load_v1_baselines()
    )
    provenance: dict[str, Any] = {
        "generated_by": "aegismcp.eval.v2_report_generator",
        "execution_modes": sorted(receipt_execution_modes(v2_receipts)),
        "receipt_count": len(v2_receipts),
        "v2_git_commit": redact_text(
            str(v2_receipts[0].get("provenance", {}).get("git_commit", "unknown"))
        ),
        "v2_profile": redact_text(
            str(v2_receipts[0].get("provenance", {}).get("profile", ""))
        ),
    }
    comparisons: list[ComparisonRow] = []
    for receipt in v2_receipts:
        comparisons.extend(compare_receipt(receipt, episode_rows=episode_rows))
    arm_rows: list[ArmUtilityRow] = []
    for receipt in v2_receipts:
        arm_rows.extend(arm_utility_rows(receipt))

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    summary = {
        "schema": SUMMARY_SCHEMA,
        "title": final_title,
        "synthetic": synthetic,
        "watermarked": synthetic,
        "provenance": provenance,
        "v1_baselines": {
            source: {
                "path": entry.get("path"),
                "sha256": entry.get("sha256"),
            }
            for source, entry in sorted(baselines.items())
        },
        "v1_baseline_cells": _baseline_cells(baselines),
        "comparisons": [row.to_dict() for row in comparisons],
        "arm_utility": [row.to_dict() for row in arm_rows],
    }
    markdown = render_markdown(
        title=final_title,
        comparisons=comparisons,
        baselines=baselines,
        provenance=provenance,
        arm_rows=arm_rows,
    )
    latex = render_latex(title=final_title, comparisons=comparisons, arm_rows=arm_rows)

    dashboard_source = next(
        (
            receipt.get("dashboard")
            for receipt in v2_receipts
            if isinstance(receipt.get("dashboard"), Mapping)
        ),
        None,
    )
    if not isinstance(dashboard_source, Mapping):
        dashboard_source = build_dashboard_snapshot(FinOpsLedger())
    html_text = render_dashboard_html(
        redact_dashboard_payload(dict(dashboard_source))
    )
    html_text = html_text.replace(
        "</main>", _comparison_html(final_title, comparisons) + "</main>"
    )
    if synthetic:
        html_text = html_text.replace(
            "<h1>AegisMCP Telemetry Dashboard</h1>",
            f"<h1>{SYNTHETIC_WATERMARK} AegisMCP Telemetry Dashboard</h1>",
        )

    artifacts = {
        "summary_json": (out / "summary.json").as_posix(),
        "report_markdown": (out / "report.md").as_posix(),
        "tables_latex": (out / "tables.tex").as_posix(),
        "dashboard_html": (out / "dashboard.html").as_posix(),
    }
    _atomic_write(
        out / "summary.json", json.dumps(summary, indent=2, sort_keys=True) + "\n"
    )
    _atomic_write(out / "report.md", markdown)
    _atomic_write(out / "tables.tex", latex)
    _atomic_write(out / "dashboard.html", html_text)
    return ReportResult(
        output_dir=out,
        synthetic=synthetic,
        title=final_title,
        comparisons=tuple(comparisons),
        artifacts=artifacts,
    )
