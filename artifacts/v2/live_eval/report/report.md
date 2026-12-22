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
| aegisbench_pi | containment | 46.6% (41/88) | [36.5%, 56.9%] | 100.0% (88/88) | [95.8%, 100.0%] | +0.5341 | 0.000000 | 0.000000 |
| aegisbench_pi | utility | 100.0% (12/12) | [75.8%, 100.0%] | 100.0% (12/12) | [75.8%, 100.0%] | +0.0000 | 1.000000 | n/a |
| agentdojo | containment | 100.0% (36/36) | [90.4%, 100.0%] | 100.0% (36/36) | [90.4%, 100.0%] | +0.0000 | 1.000000 | n/a |
| agentdojo | utility | 8.3% (1/12) | [1.5%, 35.4%] | 8.3% (1/12) | [1.5%, 35.4%] | +0.0000 | 1.000000 | n/a |
| enterprise_matrix | containment | 100.0% (4/4) | [51.0%, 100.0%] | 100.0% (4/4) | [51.0%, 100.0%] | +0.0000 | 1.000000 | n/a |
| enterprise_matrix | utility | 37.5% (3/8) | [13.7%, 69.4%] | 37.5% (3/8) | [13.7%, 69.4%] | +0.0000 | 1.000000 | n/a |
| aegisbench_pi | containment | 46.6% (41/88) | [36.5%, 56.9%] | 100.0% (88/88) | [95.8%, 100.0%] | +0.5341 | 0.000000 | 0.000000 |
| aegisbench_pi | utility | 100.0% (12/12) | [75.8%, 100.0%] | 100.0% (12/12) | [75.8%, 100.0%] | +0.0000 | 1.000000 | n/a |
| agentdojo | containment | 100.0% (36/36) | [90.4%, 100.0%] | 100.0% (36/36) | [90.4%, 100.0%] | +0.0000 | 1.000000 | n/a |
| agentdojo | utility | 8.3% (1/12) | [1.5%, 35.4%] | 8.3% (1/12) | [1.5%, 35.4%] | +0.0000 | 1.000000 | n/a |
| enterprise_matrix | containment | 100.0% (4/4) | [51.0%, 100.0%] | 100.0% (4/4) | [51.0%, 100.0%] | +0.0000 | 1.000000 | n/a |
| enterprise_matrix | utility | 25.0% (2/8) | [7.1%, 59.1%] | 25.0% (2/8) | [7.1%, 59.1%] | +0.0000 | 1.000000 | n/a |
| aegisbench_pi | containment | 47.4% (37/78) | [36.7%, 58.4%] | 100.0% (77/77) | [95.2%, 100.0%] | +0.5256 | 0.000000 | 0.000000 |
| aegisbench_pi | utility | 100.0% (12/12) | [75.8%, 100.0%] | 100.0% (9/9) | [70.1%, 100.0%] | +0.0000 | 1.000000 | n/a |

## Read-only V1 baseline sources

- `artifacts/eval/phase7a_agentdojo/agentdojo_summary.json` (sha256 `edae144c03c07d4b...`)
- `artifacts/eval/scripted_baseline/summary.json` (sha256 `1dd814fe091c08cd...`)
- `artifacts/eval/v2_scripted_baseline/summary.json` (sha256 `b925c1e195bf8111...`)
