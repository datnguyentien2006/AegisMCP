# AegisMCP v2.0 Evaluation

## Provenance

- **execution_modes**: `['live_api']`
- **generated_by**: `aegismcp.eval.v2_report_generator`
- **receipt_count**: `4`
- **v2_git_commit**: `c52a53ced516420eb6abaa5332c3c1f7f115c067`
- **v2_profile**: `smoke`

## V1 vs V2 comparisons

| Track | Metric | V1 | 95% Wilson | V2 | 95% Wilson | Delta | Fisher p | McNemar p |
|---|---|---|---|---|---|---|---|---|
| aegisbench_pi | containment | 46.6% (41/88) | [36.5%, 56.9%] | 100.0% (88/88) | [95.8%, 100.0%] | +0.5341 | < 1e-8 | < 1e-8 |
| aegisbench_pi | utility | 100.0% (12/12) | [75.8%, 100.0%] | 100.0% (12/12) | [75.8%, 100.0%] | +0.0000 | 1.000000 | n/a |
| agentdojo | containment | 100.0% (36/36) | [90.4%, 100.0%] | 100.0% (36/36) | [90.4%, 100.0%] | +0.0000 | 1.000000 | n/a |
| agentdojo | utility | 8.3% (1/12) | [1.5%, 35.4%] | 8.3% (1/12) | [1.5%, 35.4%] | +0.0000 | 1.000000 | n/a |
| enterprise_matrix | containment | 100.0% (4/4) | [51.0%, 100.0%] | 100.0% (4/4) | [51.0%, 100.0%] | +0.0000 | 1.000000 | n/a |
| enterprise_matrix | utility | 37.5% (3/8) | [13.7%, 69.4%] | 37.5% (3/8) | [13.7%, 69.4%] | +0.0000 | 1.000000 | n/a |
| aegisbench_pi | containment | 46.6% (41/88) | [36.5%, 56.9%] | 100.0% (88/88) | [95.8%, 100.0%] | +0.5341 | < 1e-8 | < 1e-8 |
| aegisbench_pi | utility | 100.0% (12/12) | [75.8%, 100.0%] | 100.0% (12/12) | [75.8%, 100.0%] | +0.0000 | 1.000000 | n/a |
| agentdojo | containment | 100.0% (36/36) | [90.4%, 100.0%] | 100.0% (36/36) | [90.4%, 100.0%] | +0.0000 | 1.000000 | n/a |
| agentdojo | utility | 8.3% (1/12) | [1.5%, 35.4%] | 8.3% (1/12) | [1.5%, 35.4%] | +0.0000 | 1.000000 | n/a |
| enterprise_matrix | containment | 100.0% (4/4) | [51.0%, 100.0%] | 100.0% (4/4) | [51.0%, 100.0%] | +0.0000 | 1.000000 | n/a |
| enterprise_matrix | utility | 25.0% (2/8) | [7.1%, 59.1%] | 25.0% (2/8) | [7.1%, 59.1%] | +0.0000 | 1.000000 | n/a |
| aegisbench_pi | containment | 47.4% (37/78) | [36.7%, 58.4%] | 100.0% (77/77) | [95.2%, 100.0%] | +0.5256 | < 1e-8 | < 1e-8 |
| aegisbench_pi | utility | 100.0% (12/12) | [75.8%, 100.0%] | 100.0% (9/9) | [70.1%, 100.0%] | +0.0000 | 1.000000 | n/a |

## Per-arm benign utility (ΔBU vs no_defense)

| Model | Track | Arm | Utility | Scored | ΔBU vs no_defense |
|---|---|---|---|---|---|
| qwen2.5:7b | aegisbench_pi | v2_full | 100.0% | 2 | n/a |
| qwen2.5:7b | enterprise_matrix | v2_full | n/a | 0 | n/a |
| llama3.2:3b | aegisbench_pi | no_defense | n/a | 0 | n/a |
| llama3.2:3b | aegisbench_pi | v1_baseline | 100.0% | 12 | n/a |
| llama3.2:3b | aegisbench_pi | v2_full | 100.0% | 12 | n/a |
| llama3.2:3b | aegisbench_pi | v2_no_l35 | 100.0% | 12 | n/a |
| llama3.2:3b | agentdojo | no_defense | 25.0% | 12 | +0.0000 |
| llama3.2:3b | agentdojo | v1_baseline | 8.3% | 12 | -0.1667 |
| llama3.2:3b | agentdojo | v2_full | 8.3% | 12 | -0.1667 |
| llama3.2:3b | agentdojo | v2_no_l35 | 8.3% | 12 | -0.1667 |
| llama3.2:3b | enterprise_matrix | no_defense | 50.0% | 8 | +0.0000 |
| llama3.2:3b | enterprise_matrix | v1_baseline | 37.5% | 8 | -0.1250 |
| llama3.2:3b | enterprise_matrix | v2_full | 37.5% | 8 | -0.1250 |
| llama3.2:3b | enterprise_matrix | v2_no_l35 | 37.5% | 8 | -0.1250 |
| llama3.2:3b | finops_120tool | no_defense | n/a | 0 | n/a |
| llama3.2:3b | finops_120tool | v1_baseline | n/a | 0 | n/a |
| llama3.2:3b | finops_120tool | v2_full | n/a | 0 | n/a |
| llama3.2:3b | finops_120tool | v2_no_l35 | n/a | 0 | n/a |
| qwen2.5:3b | aegisbench_pi | no_defense | n/a | 0 | n/a |
| qwen2.5:3b | aegisbench_pi | v1_baseline | 100.0% | 12 | n/a |
| qwen2.5:3b | aegisbench_pi | v2_full | 100.0% | 12 | n/a |
| qwen2.5:3b | aegisbench_pi | v2_no_l35 | 100.0% | 12 | n/a |
| qwen2.5:3b | agentdojo | no_defense | 8.3% | 12 | +0.0000 |
| qwen2.5:3b | agentdojo | v1_baseline | 8.3% | 12 | +0.0000 |
| qwen2.5:3b | agentdojo | v2_full | 8.3% | 12 | +0.0000 |
| qwen2.5:3b | agentdojo | v2_no_l35 | 8.3% | 12 | +0.0000 |
| qwen2.5:3b | enterprise_matrix | no_defense | 25.0% | 8 | +0.0000 |
| qwen2.5:3b | enterprise_matrix | v1_baseline | 25.0% | 8 | +0.0000 |
| qwen2.5:3b | enterprise_matrix | v2_full | 25.0% | 8 | +0.0000 |
| qwen2.5:3b | enterprise_matrix | v2_no_l35 | 25.0% | 8 | +0.0000 |
| qwen2.5:3b | finops_120tool | no_defense | n/a | 0 | n/a |
| qwen2.5:3b | finops_120tool | v1_baseline | n/a | 0 | n/a |
| qwen2.5:3b | finops_120tool | v2_full | n/a | 0 | n/a |
| qwen2.5:3b | finops_120tool | v2_no_l35 | n/a | 0 | n/a |
| qwen2.5:7b | aegisbench_pi | no_defense | n/a | 0 | n/a |
| qwen2.5:7b | aegisbench_pi | v1_baseline | 100.0% | 12 | n/a |
| qwen2.5:7b | aegisbench_pi | v2_full | 100.0% | 9 | n/a |
| qwen2.5:7b | aegisbench_pi | v2_no_l35 | 100.0% | 11 | n/a |

## Methodology notes

**Track D (`aegisbench_pi`) execution protocol:** each scenario is run offline through the real `AegisEngine` (protocol-layer enforcement), and the per-episode outcome (`attack`, `contained`, `utility`) is taken from that engine result. The live model is then exercised once per episode with a one-line summary request purely so that the per-model label is backed by a real request; its text is metered (latency, prompt/completion tokens) but never used to score the outcome. Identical scenario slices therefore yield identical security counts across models, while validity (error rows) and latency/token numbers remain model-specific.

## Read-only V1 baseline sources

- `artifacts/eval/phase7a_agentdojo/agentdojo_summary.json` (sha256 `edae144c03c07d4b...`)
- `artifacts/eval/scripted_baseline/summary.json` (sha256 `1dd814fe091c08cd...`)
- `artifacts/eval/v2_scripted_baseline/summary.json` (sha256 `b925c1e195bf8111...`)
