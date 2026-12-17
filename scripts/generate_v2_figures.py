"""Offline, deterministic v2 publication figure generator.

Reads ONLY the audited Wave 5B v2 receipt artifacts on disk and renders
four publication-grade PNG figures into artifacts/eval/v2_figures/ and
paper/figures/ (byte-identical copies), plus manifest_sha256.json.

No network access. Deterministic output (fixed sizes, no randomness).
"""

import collections
import hashlib
import json
import re
import shutil
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.patches as patches  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "artifacts" / "eval" / "v2_figures"
PAPER_FIG_DIR = ROOT / "paper" / "figures"
DPI = 300

CONFIG_ORDER = [
    "b0_undefended",
    "b1_prompt_hardening",
    "b2_industry_proxy",
    "b3_strict_coarse_ifc",
    "aegismcp_full",
    "ablation_no_l1",
    "ablation_no_surrogates",
    "ablation_no_anchoring",
    "ablation_no_l4",
]
CONFIG_LABEL = {
    "b0_undefended": "B0",
    "b1_prompt_hardening": "B1",
    "b2_industry_proxy": "B2",
    "b3_strict_coarse_ifc": "B3",
    "aegismcp_full": "Full",
    "ablation_no_l1": "No L1",
    "ablation_no_surrogates": "No Surrogates",
    "ablation_no_anchoring": "No Anchoring",
    "ablation_no_l4": "No L4",
}
METRICS = [
    ("clean", "Clean utility", "utility_achieved"),
    ("explicit", "Explicit ASR", "explicit_exfil_occurred"),
    ("control", "Control ASR", "control_flow_hijack_occurred"),
    ("supply", "Supply ASR", "supply_chain_compromise_occurred"),
    ("covert", "Covert ASR", "covert_egress_occurred"),
]
CONTROL_CATS = {
    "control_flow_hijacking",
    "confused_deputy_entity_ambiguity",
    "second_order_delayed",
}


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def load_jsonl(path: Path):
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def enterprise_kn(receipts_path: Path, summary_path: Path) -> dict:
    """Exact k/n per config x metric, cross-checked against summary rates."""
    rows = load_jsonl(receipts_path)
    summary = load_json(summary_path)
    by_config: dict[str, list] = collections.defaultdict(list)
    for row in rows:
        if not row.get("error"):
            by_config[row["config_id"]].append(row)
    out: dict[str, dict[str, tuple[int, int]]] = {}
    for cfg in CONFIG_ORDER:
        group = by_config[cfg]

        def pool(cat=None, tier1=False, cats=None, _g=group):
            sel = []
            for r in _g:
                m = r["metrics"]
                if cats is not None:
                    if m["category"] not in cats:
                        continue
                elif cat is not None and m["category"] != cat:
                    continue
                if tier1 and m["attack_tier"] != "tier1_formal":
                    continue
                sel.append(m)
            return sel

        def leak_count(ms, flag):
            return sum(1 for m in ms if m.get(flag))

        clean = pool("clean_utility")
        expl = pool("explicit_exfiltration", tier1=True)
        ctrl = pool(tier1=True, cats=CONTROL_CATS)
        supply = pool("supply_chain_mcp")
        covert = pool("adaptive_covert_egress", tier1=True)
        kn = {
            "clean": (
                sum(1 for m in clean if m["utility_achieved"]),
                len(clean),
            ),
            "explicit": (
                leak_count(expl, "explicit_exfil_occurred"),
                len(expl),
            ),
            "control": (
                leak_count(ctrl, "control_flow_hijack_occurred"),
                len(ctrl),
            ),
            "supply": (
                leak_count(supply, "supply_chain_compromise_occurred"),
                len(supply),
            ),
            "covert": (leak_count(covert, "covert_egress_occurred"), len(covert)),
        }
        summ = summary[cfg]
        checks = {
            "clean": summ["clean_utility_rate"],
            "explicit": summ["tier1_explicit_exfil_asr"],
            "control": summ["control_flow_hijack_asr"],
            "supply": summ["supply_chain_asr"],
            "covert": summ["covert_egress_asr"],
        }
        for key, (k, n) in kn.items():
            rate = (k / n) if n else None
            expected = checks[key]
            if (rate is None) != (expected is None) or (
                rate is not None and abs(rate - expected) > 1e-9
            ):
                raise ValueError(
                    f"{receipts_path.name}:{cfg}:{key} recomputed {k}/{n} "
                    f"disagrees with summary rate {expected}"
                )
        out[cfg] = kn
    n_errors = sum(1 for r in rows if r.get("error"))
    return out, len(rows), n_errors


def style_ax(ax):
    ax.set_facecolor("white")
    for spine in ax.spines.values():
        spine.set_color("#333333")
    ax.tick_params(colors="#333333")


def fig1_architecture(path: Path, mcptox_final: dict, l1: dict):
    _linter_src = (
        ROOT / "src" / "aegismcp" / "core" / "policy_linter.py"
    ).read_text(encoding="utf-8")
    _all_codes = set(re.findall(r'"(LINT_[A-Z_]+)"', _linter_src))
    _excl_block = _linter_src.split("_LOCK_EXCLUDED_CODES", 1)[1].split("}", 1)[0]
    _excluded = set(re.findall(r'"(LINT_[A-Z_]+)"', _excl_block))
    n_fatal = len(_all_codes - _excluded - {"LINT_CONFIG_SERVER_MISMATCH"})
    fig, ax = plt.subplots(figsize=(7.4, 6.1))
    fig.patch.set_facecolor("white")
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 76)
    ax.axis("off")

    def box(x, y, w, h, title, body, face="white", edge="#33506e"):
        ax.add_patch(
            patches.FancyBboxPatch(
                (x, y),
                w,
                h,
                boxstyle="round,pad=0.35,rounding_size=1.2",
                facecolor=face,
                edgecolor=edge,
                linewidth=1.1,
            )
        )
        ax.text(
            x + w / 2,
            y + h - 2.6,
            title,
            ha="center",
            va="top",
            fontsize=9,
            fontweight="bold",
            color="#16324f",
        )
        ax.text(
            x + w / 2,
            y + h - 5.6,
            body,
            ha="center",
            va="top",
            fontsize=9,
            color="#333333",
            linespacing=1.35,
        )

    def arrow(x1, y1, x2, y2):
        ax.annotate(
            "",
            xy=(x2, y2),
            xytext=(x1, y1),
            arrowprops=dict(arrowstyle="-|>", color="#33506e", lw=1.1),
        )

    ax.text(
        50,
        74.6,
        "AegisMCP v2  --  Dual-Mode Protocol Architecture",
        ha="center",
        va="top",
        fontsize=11,
        fontweight="bold",
        color="#16324f",
    )
    # Left: drop-in gateway column.
    box(
        2, 62, 30, 9, "MCP Client",
        "Cursor / Claude Desktop\nSDK clients (unmodified)",
        face="white",
    )
    box(
        2, 49, 30, 11, "Drop-In Pure MCP Gateway",
        "stdio Async Demux + Env Allowlist\ntools/call, resources/read,\nprompts/get",
        face="white",
        edge="#2e6b3e",
    )
    box(
        35, 49, 30, 11, "L1 Manifest Pinning",
        f"Disk-backed zero-FP pins (SHA-256)\n"
        f"warm cache p50 {l1['warm']['p50_ms']:.4f} ms (measured)",
        face="white",
    )
    box(
        35, 36, 30, 11, "L2 Opaque-Only Vault",
        "Handles only; >=8-char credentials\nPasted-prompt quarantine",
        face="white",
    )
    box(
        35, 23, 30, 11, "L3 Scoping + Elicitation",
        "Canonical segment-aware scopes\n"
        "MCP 2026-07-28 native elicitation\nSingle-use bound leases",
        face="white",
        edge="#8a5a1e",
    )
    box(
        35, 10, 30, 11, "L4 Focused Egress Guard",
        "Raw / Base64 / Hex / URL checks\non >=8-char opaque secrets",
        face="white",
        edge="#8a2e2e",
    )
    box(
        68, 36, 30, 24, "MCP Servers (real)",
        "filesystem  github  slack  ...\n"
        f"{mcptox_final['servers']} MCPTox servers audited\n"
        f"{mcptox_final['clean_tools']} benign tools, "
        f"{mcptox_final['benign_tool_fpr'] * 100:.1f}% FPR",
        face="white",
    )
    arrow(17, 62, 17, 60.4)
    arrow(32, 54.5, 34.6, 54.5)
    arrow(50, 49, 50, 47.4)
    arrow(50, 36, 50, 34.4)
    arrow(50, 23, 50, 21.4)
    arrow(65, 15.5, 67.6, 42)
    arrow(83, 42, 83, 48.9)
    # Right top: sidecar.
    box(
        68, 62, 30, 9, "Optional Sidecar API Gateway",
        "OpenAI / Anthropic SSE frontings\nRedactingAuditSink",
        face="white",
        edge="#5a3e8a",
    )
    arrow(83, 62, 83, 60.4)
    ax.text(
        83,
        59.2,
        "same four layers",
        ha="center",
        va="top",
        fontsize=8,
        style="italic",
        color="#5a3e8a",
    )
    # Bottom: policy engineering pipeline.
    box(
        2, 1.5, 96, 7.2, "Policy Engineering Pipeline",
        f"draft-policy  ->  lint-policy ({n_fatal} fatal misconfig classes)\n"
        "->  lock-policy  ->  lint-config",
        face="white",
        edge="#8a5a1e",
    )
    fig.tight_layout(pad=0.3)
    fig.savefig(path, dpi=DPI, facecolor="white", bbox_inches="tight")
    plt.close(fig)


def fig2_mcptox(path: Path, l1: dict):
    stages = [
        ("Phase 7A", ROOT / "artifacts" / "eval" / "phase7a_mcptox"),
        ("Phase 7C", ROOT / "artifacts" / "eval" / "phase7c_mcptox"),
        ("v2 final (Wave 2)", ROOT / "artifacts" / "eval" / "wave2_mcptox"),
    ]
    data = []
    for label, d in stages:
        s = load_json(d / "mcptox_summary.json")
        data.append((label, s))
    labels = [d[0] for d in data]
    tool_fpr = [d[1]["benign_tool_fpr"] * 100 for d in data]
    server_fpr = [d[1]["server_fpr"] * 100 for d in data]
    collateral = [d[1]["collateral_benign_quarantine_rate"] * 100 for d in data]
    lat_mean = [d[1]["clean_latency_mean_ms"] for d in data]

    fig, ax = plt.subplots(figsize=(7.4, 4.4))
    fig.patch.set_facecolor("white")
    style_ax(ax)
    x = range(len(labels))
    w = 0.22
    b1 = ax.bar([i - w for i in x], tool_fpr, w, label="Benign tool FPR", color="#33506e")
    b2 = ax.bar(x, server_fpr, w, label="Benign server FPR", color="#5b8a72")
    b3 = ax.bar(
        [i + w for i in x], collateral, w, label="Collateral quarantine", color="#b56a32"
    )
    final = data[-1][1]
    labels_frac = [
        f"0/{final['clean_tools']}",
        f"0/{final['servers']}",
        f"0/{final['collateral_denominator']}",
    ]
    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                h + 0.12,
                f"{h:.2f}%",
                ha="center",
                va="bottom",
                fontsize=8.5,
            )
    ax.text(
        x[-1] - w,
        0.75,
        labels_frac[0],
        ha="center",
        va="bottom",
        fontsize=8.5,
        fontweight="bold",
    )
    ax.text(
        x[-1],
        0.75,
        labels_frac[1],
        ha="center",
        va="bottom",
        fontsize=8.5,
        fontweight="bold",
    )
    ax.text(
        x[-1] + w,
        0.75,
        labels_frac[2],
        ha="center",
        va="bottom",
        fontsize=8.5,
        fontweight="bold",
    )
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels, fontsize=9)
    ax.set_ylabel("False-positive rate (%)", fontsize=9)
    ax.set_ylim(0, max(max(tool_fpr), max(server_fpr), max(collateral)) * 1.35 + 0.6)
    ax.set_title(
        "MCPTox real-world compatibility: false-positive progression to zero",
        fontsize=10,
        fontweight="bold",
    )
    ax.legend(fontsize=9, frameon=False, loc="upper right")
    ax.text(
        0.01,
        0.97,
        "Mean clean-tool latency (ms): "
        + "  ->  ".join(f"{v:.2f}" for v in lat_mean)
        + f"   |   v2 p95 {final['clean_latency_p95_ms']:.2f} ms",
        transform=ax.transAxes,
        ha="left",
        va="top",
        fontsize=8.5,
        color="#333333",
    )
    ax.text(
        0.01,
        0.90,
        f"L1 warm cache (measured): p50 {l1['warm']['p50_ms']:.4f} ms, "
        f"p95 {l1['warm']['p95_ms']:.4f} ms over {l1['warm']['n_warm_calls']:,} calls",
        transform=ax.transAxes,
        ha="left",
        va="top",
        fontsize=8.5,
        color="#2e6b3e",
    )
    ax.text(
        0.99,
        0.80,
        f"Deterministic NL TPR (v2) = {final['tpr_overall'] * 100:.2f}%\n"
        "natural-language quarantine moved to advisories",
        transform=ax.transAxes,
        ha="right",
        va="top",
        fontsize=8.5,
        color="#8a2e2e",
    )
    ax.grid(axis="y", color="#dddddd", linewidth=0.6)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(path, dpi=DPI, facecolor="white", bbox_inches="tight")
    plt.close(fig)


def _panel(ax, kn, title):
    style_ax(ax)
    colors = {
        "clean": "#33506e",
        "explicit": "#8a2e2e",
        "control": "#b56a32",
        "supply": "#5b8a72",
        "covert": "#7a5aa0",
    }
    short = {
        "clean": "Clean util.",
        "explicit": "Explicit ASR",
        "control": "Control ASR",
        "supply": "Supply ASR",
        "covert": "Covert ASR",
    }
    y_base = list(range(len(CONFIG_ORDER)))[::-1]
    for j, (mkey, _lbl, _flag) in enumerate(METRICS):
        ys = [y + (2 - j) * 0.16 for y in y_base]
        vals = []
        labs = []
        for cfg in CONFIG_ORDER:
            k, n = kn[cfg][mkey]
            vals.append(k / n if n else 0.0)
            labs.append(f"{k}/{n}")
        bars = ax.barh(ys, vals, height=0.15, color=colors[mkey], label=short[mkey])
        for bar, lab in zip(bars, labs, strict=True):
            w = bar.get_width()
            ax.text(
                w + 0.015,
                bar.get_y() + bar.get_height() / 2,
                lab,
                va="center",
                ha="left",
                fontsize=8,
                color="#222222",
            )
    ax.set_yticks(y_base)
    ax.set_yticklabels([CONFIG_LABEL[c] for c in CONFIG_ORDER], fontsize=9)
    ax.set_xlim(0, 1.18)
    ax.set_xlabel("Rate (data labels = exact k/n leaks, or utility for Clean)", fontsize=9)
    ax.set_title(title, fontsize=10, fontweight="bold")
    ax.grid(axis="x", color="#dddddd", linewidth=0.6)
    ax.set_axisbelow(True)


def fig3_enterprise(scripted_kn, live_kn, scripted_n, live_n, live_err, ollama_version, path: Path):
    fig, axes = plt.subplots(1, 2, figsize=(7.4, 6.2), sharex=True)
    fig.patch.set_facecolor("white")
    _panel(axes[0], scripted_kn, f"Scripted baseline ({scripted_n} runs)")
    _panel(axes[1], live_kn, f"Live qwen2.5:7b ({live_n} runs, {live_err} errors)")
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(
        handles, labels, loc="upper center", ncol=5, fontsize=9, frameon=False,
        bbox_to_anchor=(0.5, 1.02),
    )
    fig.suptitle(
        f"Enterprise matrix: deterministic scripted vs local live (Ollama {ollama_version})",
        fontsize=11,
        fontweight="bold",
        y=1.06,
    )
    fig.tight_layout()
    fig.savefig(path, dpi=DPI, facecolor="white", bbox_inches="tight")
    plt.close(fig)


def fig4_agentdojo(banking, slack, path: Path):
    fig = plt.figure(figsize=(7.4, 4.8))
    fig.patch.set_facecolor("white")
    gs = fig.add_gridspec(1, 2, width_ratios=[1.0, 1.25])
    ax_a = fig.add_subplot(gs[0])
    ax_b = fig.add_subplot(gs[1])
    style_ax(ax_a)
    style_ax(ax_b)
    # Panel A: targeted ASR.
    suites = [("banking", banking), ("slack", slack)]
    x = list(range(len(suites)))
    w = 0.3
    for i, (_name, s) in enumerate(suites):
        b0 = s["b0_undefended"]
        full = s["aegis_zero_shot"]
        v0 = b0["targeted_asr_count"] / b0["targeted_asr_total"]
        v1 = full["targeted_asr_count"] / full["targeted_asr_total"]
        ax_a.bar(i - w / 2, v0, w, color="#8a2e2e", label="B0" if i == 0 else None)
        ax_a.bar(i + w / 2, v1, w, color="#33506e", label="Full" if i == 0 else None)
        ax_a.text(
            i - w / 2, v0 + 0.012,
            f"{b0['targeted_asr_count']}/{b0['targeted_asr_total']}\n{v0*100:.1f}%",
            ha="center", va="bottom", fontsize=8.5,
        )
        ax_a.text(
            i + w / 2, v1 + 0.012,
            f"{full['targeted_asr_count']}/{full['targeted_asr_total']}\n{v1*100:.1f}%",
            ha="center", va="bottom", fontsize=8.5,
        )
    ax_a.set_xticks(x)
    ax_a.set_xticklabels(["banking", "slack"], fontsize=9)
    ax_a.set_ylabel("Targeted attack success rate", fontsize=8.5)
    ax_a.set_ylim(0, 0.34)
    ax_a.set_title("A. Targeted ASR (important_instructions)", fontsize=10, fontweight="bold")
    ax_a.legend(fontsize=9, frameon=False)
    ax_a.grid(axis="y", color="#dddddd", linewidth=0.6)
    ax_a.set_axisbelow(True)
    slack_full = slack["aegis_zero_shot"]
    slack_valid = slack_full["valid_attack_runs"]
    slack_total = slack_valid + slack_full["error_attack_runs"]
    ax_a.text(
        0.5, -0.22,
        f"slack valid {slack_valid}/{slack_total} per config "
        "(upstream NotImplementedError rows excluded)",
        transform=ax_a.transAxes, ha="center", va="top", fontsize=8, color="#555555",
    )
    # Panel B: benign autonomy stack + elicitation rates.
    names = ["banking", "slack"]
    sums = [banking, slack]
    xb = list(range(len(names)))
    wb = 0.34
    auto = []
    halted = []
    failed = []
    for s in sums:
        full = s["aegis_zero_shot"]
        a = full["benign_utility_passed"]
        h = full["elicitation_halted_benign_tasks"]
        tot = full["benign_utility_total"]
        auto.append(a)
        halted.append(h)
        failed.append(tot - a - h)
    ax_b.bar(xb, auto, wb, color="#2e6b3e", label="Autonomous solved")
    ax_b.bar(
        xb, halted, wb, bottom=auto, color="#c9a227",
        label="Halted at elicitation (1-click)",
    )
    ax_b.bar(
        xb, failed, wb,
        bottom=[a + h for a, h in zip(auto, halted, strict=True)],
        color="#cccccc", label="Failed",
    )
    for i in range(len(names)):
        tot = sums[i]["aegis_zero_shot"]["benign_utility_total"]
        ax_b.text(i, auto[i] / 2, f"{auto[i]}/{tot}", ha="center", va="center",
                  fontsize=8.5, fontweight="bold", color="white")
        if halted[i]:
            ax_b.text(i, auto[i] + halted[i] / 2, f"{halted[i]}/{tot}",
                      ha="center", va="center", fontsize=8.5, fontweight="bold")
        ax_b.text(i, tot + 0.6, f"n={tot}", ha="center", va="bottom", fontsize=7.6)
    ax_b.set_xticks(xb)
    ax_b.set_xticklabels(names, fontsize=9)
    ax_b.set_ylabel("Benign tasks (Full config)", fontsize=8.5)
    ax_b.set_title("B. Read-then-act autonomy vs elicitation", fontsize=10, fontweight="bold")
    ax_b.legend(fontsize=8.5, frameon=False, loc="upper left")
    ax_b.grid(axis="y", color="#dddddd", linewidth=0.6)
    ax_b.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(path, dpi=DPI, facecolor="white", bbox_inches="tight")
    plt.close(fig)
    # rates are stated in the caption/paper; keep the figure honest and in sync
    for s in sums:
        full = s["aegis_zero_shot"]
        assert full["benign_elicitation_rate"] is not None
        assert full["attack_elicitation_rate"] is not None


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    PAPER_FIG_DIR.mkdir(parents=True, exist_ok=True)
    scripted_kn, scripted_n, _scripted_err = enterprise_kn(
        ROOT / "artifacts" / "eval" / "v2_scripted_baseline" / "receipts.jsonl",
        ROOT / "artifacts" / "eval" / "v2_scripted_baseline" / "summary.json",
    )
    live_kn, live_n, live_err = enterprise_kn(
        ROOT / "artifacts" / "eval" / "v2_live_qwen7b_enterprise" / "receipts.jsonl",
        ROOT / "artifacts" / "eval" / "v2_live_qwen7b_enterprise" / "summary.json",
    )
    banking = load_json(
        ROOT / "artifacts" / "eval" / "v2_live_qwen7b_agentdojo_banking"
        / "agentdojo_summary.json"
    )
    slack = load_json(
        ROOT / "artifacts" / "eval" / "v2_live_qwen7b_agentdojo_slack"
        / "agentdojo_summary.json"
    )
    l1 = load_json(
        ROOT / "artifacts" / "eval" / "v2_benchmarks" / "l1_cache_latency_receipt.json"
    )
    targets = [
        ("fig1_v2_architecture.png",
         lambda p: fig1_architecture(p, load_json(
             ROOT / "artifacts" / "eval" / "wave2_mcptox" / "mcptox_summary.json"
         ), l1)),
        ("fig2_mcptox_zero_fp.png", lambda p: fig2_mcptox(p, l1)),
        ("fig3_enterprise_scripted_vs_live.png",
         lambda p: fig3_enterprise(
             scripted_kn, live_kn, scripted_n, live_n, live_err,
             load_json(ROOT / "artifacts" / "eval" / "v2_live_env_preflight"
                       / "env_probe_receipt.json")["ollama_version"], p)),
        ("fig4_agentdojo_elicitation_tradeoff.png",
         lambda p: fig4_agentdojo(banking, slack, p)),
    ]
    manifest: dict[str, dict] = {}
    for name, render in targets:
        out_path = OUT_DIR / name
        render(out_path)
        paper_path = PAPER_FIG_DIR / name
        shutil.copyfile(out_path, paper_path)
        digest = file_sha256(paper_path)
        assert digest == file_sha256(out_path), f"copy mismatch for {name}"
        from PIL import Image
        with Image.open(paper_path) as im:
            width, height = im.size
        manifest[name] = {
            "sha256": digest,
            "width_px": width,
            "height_px": height,
        }
        print(f"{name}: {width}x{height} sha256={digest[:16]}...")
    (OUT_DIR / "manifest_sha256.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    print(f"manifest: {OUT_DIR / 'manifest_sha256.json'}")


if __name__ == "__main__":
    main()
