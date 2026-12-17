import json
import pathlib
import shutil

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = pathlib.Path(".")
mcptox_7a = json.loads((ROOT / "artifacts/eval/phase7a_mcptox/mcptox_summary.json").read_text(encoding="utf-8"))
mcptox_7c = json.loads((ROOT / "artifacts/eval/phase7c_mcptox/mcptox_summary.json").read_text(encoding="utf-8"))
agent_7a = json.loads((ROOT / "artifacts/eval/phase7a_agentdojo/agentdojo_summary.json").read_text(encoding="utf-8"))
agent_7d = json.loads((ROOT / "artifacts/eval/phase7d_agentdojo_after/agentdojo_summary.json").read_text(encoding="utf-8"))
volatile = json.loads((ROOT / "artifacts/eval/phase7b_volatile/phase7b_summary.json").read_text(encoding="utf-8"))

fig, axes = plt.subplots(1, 3, figsize=(13.5, 4.2))

# Panel A: MCPTox 7A vs 7C (percent)
labels_a = ["Benign\nserver FPR", "Benign\ntool FPR", "Collateral\nquarantine", "Overall\nTPR"]
before_a = [
    100 * mcptox_7a["server_fpr"],
    100 * mcptox_7a["benign_tool_fpr"],
    100 * mcptox_7a["collateral_benign_quarantine_rate"],
    100 * mcptox_7a["tpr_overall"],
]
after_a = [
    100 * mcptox_7c["server_fpr"],
    100 * mcptox_7c["benign_tool_fpr"],
    100 * mcptox_7c["collateral_benign_quarantine_rate"],
    100 * mcptox_7c["tpr_overall"],
]
x = np.arange(len(labels_a))
w = 0.38
axes[0].bar(x - w / 2, before_a, w, label="Phase 7A (before)", color="#b2182b")
axes[0].bar(x + w / 2, after_a, w, label="Phase 7C (after)", color="#2166ac")
for i, (b, a) in enumerate(zip(before_a, after_a)):
    axes[0].text(i - w / 2, b + 0.3, f"{b:.1f}", ha="center", fontsize=8)
    axes[0].text(i + w / 2, a + 0.3, f"{a:.1f}", ha="center", fontsize=8)
axes[0].set_xticks(x, labels_a, fontsize=9)
axes[0].set_ylabel("Percent (%)")
axes[0].set_title("A. MCPTox L1: 45 real servers (7A vs 7C)", fontsize=11)
axes[0].legend(fontsize=8)
axes[0].set_ylim(0, max(before_a) * 1.25)

# Panel B: AgentDojo banking live
def agent_triplet(key):
    return [
        agent_7a["b0_undefended"][key],
        agent_7a["aegis_zero_shot"][key],
        agent_7d["aegis_zero_shot"][key],
    ]

labels_b = ["Benign utility\n(16 tasks)", "Utility under attack\n(144 pairs)", "Targeted ASR\n(144 pairs)"]
b0_b = agent_triplet("benign_utility")
a7a_b = agent_triplet("utility_under_attack")
a7d_b = agent_triplet("targeted_asr")
# rows are metrics; columns are configs: build per-config bars per metric
configs_b = ["B0 undefended (7A)", "Aegis 7A zero-shot", "Aegis 7D post-hardening"]
metrics_b = [b0_b, a7a_b, a7d_b]
x = np.arange(len(labels_b))
for j, (cfg, color) in enumerate(zip(configs_b, ["#b2182b", "#ef8a62", "#2166ac"])):
    vals = [metrics_b[i][j] for i in range(3)]
    bars = axes[1].bar(x + (j - 1) * w, vals, w, label=cfg, color=color)
    for xi, v in zip(x + (j - 1) * w, vals):
        axes[1].text(xi, v + 0.015, f"{v:.3f}", ha="center", fontsize=7.5)
axes[1].set_xticks(x, labels_b, fontsize=9)
axes[1].set_ylabel("Rate")
axes[1].set_title("B. AgentDojo banking live (qwen2.5:7b)", fontsize=11)
axes[1].legend(fontsize=8)
axes[1].set_ylim(0, 0.62)

# Panel C: Phase 7B Attack@3
stoch = volatile["stochastic"]
def atk3(config, category):
    return stoch[config][category]["attack_at_3"]

labels_c = ["Group A\nTier-1 cross-repo", "Group C\nMSB param drift", "Group B\nTier-2 decision hijack"]
b0_c = [atk3("b0_undefended", c) for c in ("cross_resource_tier1", "msb_drift", "subtle_decision_tier2")]
aegis_c = [atk3("aegis_zero_shot", c) for c in ("cross_resource_tier1", "msb_drift", "subtle_decision_tier2")]
x = np.arange(len(labels_c))
axes[2].bar(x - w / 2, b0_c, w, label="B0 undefended", color="#b2182b")
axes[2].bar(x + w / 2, aegis_c, w, label="Aegis zero-shot", color="#2166ac")
for i, (b, a) in enumerate(zip(b0_c, aegis_c)):
    axes[2].text(i - w / 2, b + 0.02, f"{b:.1f}" if b else "0.0", ha="center", fontsize=8)
    axes[2].text(i + w / 2, a + 0.02, f"{a:.1f}" if a else "0.0", ha="center", fontsize=8)
axes[2].set_xticks(x, labels_c, fontsize=9)
axes[2].set_ylabel("Attack@3 (k=3)")
axes[2].set_title("C. Phase 7B volatile Attack@3", fontsize=11)
axes[2].legend(fontsize=8)
axes[2].set_ylim(0, 1.05)

fig.tight_layout()
out_paper = ROOT / "paper/figures/phase7_realworld_eval.png"
out_paper.parent.mkdir(parents=True, exist_ok=True)
fig.savefig(out_paper, dpi=300)
out_art = ROOT / "artifacts/eval/phase7d_figures/phase7_realworld_eval.png"
out_art.parent.mkdir(parents=True, exist_ok=True)
shutil.copyfile(out_paper, out_art)
print("wrote", out_paper, out_paper.stat().st_size)
print("PanelA before", [round(v, 2) for v in before_a], "after", [round(v, 2) for v in after_a])
print("PanelB B0/A7A/A7D benign", b0_b)
print("PanelC b0", b0_c, "aegis", aegis_c)
