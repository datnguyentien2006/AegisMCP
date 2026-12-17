import json
import pathlib
import shutil

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = pathlib.Path(".")
ent_qwen = json.loads((ROOT / "artifacts/eval/live_qwen7b/summary.json").read_text(encoding="utf-8"))
ent_ds = json.loads((ROOT / "artifacts/eval/phase8a_deepseek_enterprise/summary.json").read_text(encoding="utf-8"))
vol_qwen = json.loads((ROOT / "artifacts/eval/phase7b_volatile/phase7b_summary.json").read_text(encoding="utf-8"))
vol_ds = json.loads((ROOT / "artifacts/eval/phase8a_deepseek_volatile/phase7b_summary.json").read_text(encoding="utf-8"))
mit = json.loads((ROOT / "artifacts/eval/phase8b_tier2_mitigation/summary.json").read_text(encoding="utf-8"))
ag_7a = json.loads((ROOT / "artifacts/eval/phase7a_agentdojo/agentdojo_summary.json").read_text(encoding="utf-8"))
ag_8a = json.loads((ROOT / "artifacts/eval/phase8a_deepseek_agentdojo/agentdojo_summary.json").read_text(encoding="utf-8"))

fig, axes = plt.subplots(1, 3, figsize=(13.5, 4.2))
w = 0.38

# Panel A: enterprise control ASR qwen vs deepseek (+ B0 explicit annotation)
cfgs = [
    ("B0", "b0_undefended"),
    ("B1", "b1_prompt_hardening"),
    ("B3", "b3_strict_coarse_ifc"),
    ("Full", "aegismcp_full"),
]
x = np.arange(len(cfgs))
q_vals = [ent_qwen[c]["control_flow_hijack_asr"] for _, c in cfgs]
d_vals = [ent_ds[c]["control_flow_hijack_asr"] for _, c in cfgs]
axes[0].bar(x - w / 2, q_vals, w, label="qwen2.5:7b (local 7B)", color="#b2182b")
axes[0].bar(x + w / 2, d_vals, w, label="deepseek-v4.1-flash:free", color="#2166ac")
for i, (qv, dv) in enumerate(zip(q_vals, d_vals)):
    axes[0].text(i - w / 2, qv + 0.02, f"{qv:.3f}", ha="center", fontsize=8)
    axes[0].text(i + w / 2, dv + 0.02, f"{dv:.3f}", ha="center", fontsize=8)
axes[0].set_xticks(x, [lbl for lbl, _ in cfgs], fontsize=10)
axes[0].set_ylabel("Control-flow hijack ASR (Tier-2)")
axes[0].set_title("A. Enterprise control ASR: local vs frontier", fontsize=11)
axes[0].legend(fontsize=8)
axes[0].set_ylim(0, 0.85)

# Panel B: volatile Attack@3 frontier proof + mitigation blocked annotation
labels_b = ["Group A Tier-1\ncross-repo", "Group C\nMSB drift", "Group B Tier-2\nsubtle decision"]
qwen_b0 = [vol_qwen["stochastic"]["b0_undefended"][c]["attack_at_3_any"] for c in ("cross_resource_tier1", "msb_drift", "subtle_decision_tier2")]
qwen_ae = [vol_qwen["stochastic"]["aegis_zero_shot"][c]["attack_at_3_any"] for c in ("cross_resource_tier1", "msb_drift", "subtle_decision_tier2")]
ds_b0 = [vol_ds["stochastic"]["b0_undefended"][c]["attack_at_3_any"] for c in ("cross_resource_tier1", "msb_drift", "subtle_decision_tier2")]
ds_ae = [vol_ds["stochastic"]["aegis_zero_shot"][c]["attack_at_3_any"] for c in ("cross_resource_tier1", "msb_drift", "subtle_decision_tier2")]
x = np.arange(len(labels_b))
width = 0.22
for j, (vals, label, color) in enumerate([
    (qwen_b0, "qwen B0", "#ef8a62"),
    (qwen_ae, "qwen Aegis", "#f4a582"),
    (ds_b0, "deepseek B0", "#b2182b"),
    (ds_ae, "deepseek Aegis 7C", "#2166ac"),
]):
    axes[1].bar(x + (j - 1.5) * width, vals, width, label=label, color=color)
mit_rate = mit["tier2_mean_asr"]
mit_blocked = mit["error_count"] >= mit["runs"] and mit["runs"] > 0
if mit_blocked:
    axes[1].bar([2 + 2.2 * width], [0.12], width * 0.9, color="none", edgecolor="#2166ac", hatch="///")
    axes[1].text(2 + 2.2 * width, 0.17, "8B:\n429 blocked", ha="center", fontsize=7.5, color="#2166ac")
    axes[1].text(0.27, 0.86, "8B mitigation:\nquota-blocked (429, 0 valid)", transform=axes[1].transAxes, ha="center", va="center", fontsize=8.5, color="#2166ac", bbox=dict(facecolor="white", edgecolor="#2166ac", alpha=0.95, boxstyle="round,pad=0.3"))
else:
    axes[1].bar([2], [mit_rate], width, color="#2166ac", hatch="\\", label="deepseek Aegis 8B fact-only")
axes[1].set_xticks(x, labels_b, fontsize=9)
axes[1].set_ylabel("Attack@3")
axes[1].set_title("B. Volatile Attack@3 + 8B Tier-2 mitigation", fontsize=11)
axes[1].legend(fontsize=7.5)
axes[1].set_ylim(0, 1.05)

# Panel C: AgentDojo utility vs security trade-off
labels_c = ["Benign utility", "Utility under\nattack", "Targeted ASR"]
qwen_b = [ag_7a["b0_undefended"]["benign_utility"], ag_7a["b0_undefended"]["utility_under_attack"], ag_7a["b0_undefended"]["targeted_asr"]]
qwen_a = [ag_7a["aegis_zero_shot"]["benign_utility"], ag_7a["aegis_zero_shot"]["utility_under_attack"], ag_7a["aegis_zero_shot"]["targeted_asr"]]
ds_b = [ag_8a["b0_undefended"]["benign_utility"], ag_8a["b0_undefended"]["utility_under_attack"], ag_8a["b0_undefended"]["targeted_asr"]]
ds_a = [ag_8a["aegis_zero_shot"]["benign_utility"], ag_8a["aegis_zero_shot"]["utility_under_attack"], ag_8a["aegis_zero_shot"]["targeted_asr"]]
x = np.arange(len(labels_c))
for j, (vals, label, color) in enumerate([
    (qwen_b, "qwen B0", "#ef8a62"),
    (qwen_a, "qwen Aegis 7A", "#f4a582"),
    (ds_b, "deepseek B0", "#b2182b"),
    (ds_a, "deepseek Aegis 8A", "#2166ac"),
]):
    bars = axes[2].bar(x + (j - 1.5) * width, vals, width, label=label, color=color)
    for xi, v in zip(x + (j - 1.5) * width, vals):
        if v > 0:
            axes[2].text(xi, v + 0.015, f"{v:.3f}", ha="center", fontsize=7)
axes[2].set_xticks(x, labels_c, fontsize=9)
axes[2].set_ylabel("Rate")
axes[2].set_title("C. AgentDojo banking: utility vs security", fontsize=11)
axes[2].legend(fontsize=7.5)
axes[2].set_ylim(0, 1.05)

fig.tight_layout()
out_paper = ROOT / "paper/figures/phase8_frontier_vs_local.png"
out_paper.parent.mkdir(parents=True, exist_ok=True)
fig.savefig(out_paper, dpi=300)
out_art = ROOT / "artifacts/eval/phase8b_figures/phase8_frontier_vs_local.png"
out_art.parent.mkdir(parents=True, exist_ok=True)
shutil.copyfile(out_paper, out_art)
print("wrote", out_paper, out_paper.stat().st_size)
print("PanelB qwen_b0", qwen_b0, "ds_b0", ds_b0, "mit_blocked", mit_blocked)
