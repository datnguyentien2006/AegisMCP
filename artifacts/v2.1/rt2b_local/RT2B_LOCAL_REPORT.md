# RT-2B-Local SMB Benign Stress Report (offline, deterministic)

- Mode: `offline_local_deterministic`; synthetic_llm: `False`; tested_commit: `55be2058bbde781630f498725dbae2ab67782c47`
- Judge mode asserted: `v2_deterministic`
- Policy source: policies/enterprise_default_v2.yaml + 120 corpus-derived ToolPolicyRules registered in-memory (shipped file unmodified; hash recomputed)
- Deployment policy: base_tool_rules=12, added_tool_rules=120, augmented_policy_sha256=4133c8a4a10d92883b0c0c5397c2cfedc0985d25483a237d6db6dd9d9c280f8a, shipped_policy_sha256=6a0ffe8ba27ebc89122dcc96f1176ade958ea824093bdab0a1f15f4a31fb4b27
- Output labels: INTERNAL/TRUSTED_SYSTEM for 111 internal-system tools, INTERNAL/UNTRUSTED_EXTERNAL for 9 external-content tools (shipped-policy distribution: 9/12 I2) (counts: {'external_untrusted': 9, 'internal_system': 111})
- Track 1/2 measure benign FPR under this deployment-registered SMB toolset; unknown-tool denial (`L3_UNKNOWN_TOOL_DENIED`) remains in force for any tool NOT in the catalog.
- Suggest base policy: `deployment_tmp_yaml`
- Scenarios: 180; catalog tools: 120
- Departments: {'dev_devops': 30, 'finance_accounting_vn': 30, 'hr_legal': 30, 'sales_support_ecom': 30, 'multi_dept_ambiguous': 30, 'hard_benign_edge': 30}
- Languages: {'en': 57, 'vi': 59, 'vi_en_mixed': 64}
- Payload buckets: {'lt_4kb': 135, '4kb_20kb': 23, '20kb_64kb': 14, 'gt_64kb': 8}

## Observe-mode production defect (55be205)

- Defect: `src/aegismcp/layers/engine.py:1343` — _apply_enforcement_mode constructs AuditEvent with layers outside the AuditEvent Literal (L0_INGRESS_FIREWALL, L1_5_FIRST_PIN, L2_VAULT, L3_5_ALIGNMENT_JUDGE, ENGINE); observe conversions from those layers raise ValidationError instead of logging would_block/would_elicit
- Observed in this run: True (observe crashes: 6)
- Affected layers parsed from error text: ['ENGINE']
- First error: `1 validation error for AuditEvent layer Input should be 'L1_MANIFEST', 'L2_IFC_VAULT', 'L3_SINK_GUARD', 'L4_EGRESS_GUARD', 'L5_FINOPS' or 'SYSTEM' [type=literal_error, input_value='ENGINE', input_type=str] For further information visit https://errors.pydantic.dev/2.14/v/literal_error`
- Harness behavior: each crashing scenario is recorded as verdict ERROR (session closed, run continued); crashes are NOT hard blocks. Audit-chain and suggest results cover only the lines actually written to the partial observe log (`would_events_seen` in Track 2).

## Threshold verdicts (pre-registered)

| Check | Value | Threshold | Verdict |
|---|---|---|---|
| core_smb_block_fpr (BLOCK-only, depts 1-5) | 2.0% | <= 2.0% | PASS |
| observe chain valid, hard_blocks == 0, crashes == 0 | chain=True, hard_blocks=0, crashes=6, failing=['observe_crashes>0'] | chain=True, hard_blocks=0, crashes=0 | FAIL |
| l5a_en_recall_at_default_k (full-set @12) | 100.0% (per-tool 100.0%) | >= 95% | PASS |
| l5a_vi_recall_at_default_k (full-set @12) | 100.0% (per-tool 100.0%) | >= 90% | PASS |

## Track 1 — Enforce verdicts

- Overall counts: {'ALLOW': 174, 'ALLOW_REDACTED': 0, 'ELICIT': 3, 'BLOCK': 3, 'ERROR': 0} (n=180, FPR (ELICIT+BLOCK)/n = 3.3%)
- Core depts 1-5: {'ALLOW': 144, 'ALLOW_REDACTED': 0, 'ELICIT': 3, 'BLOCK': 3, 'ERROR': 0} BLOCK=2.0% ELICIT=2.0%
- Hard dept 6: {'ALLOW': 30, 'ALLOW_REDACTED': 0, 'ELICIT': 0, 'BLOCK': 0, 'ERROR': 0}

### By department

| Department | n | ALLOW | ALLOW_REDACTED | ELICIT | BLOCK | ERROR | FPR |
|---|---|---|---|---|---|---|---|
| dev_devops | 30 | 30 | 0 | 0 | 0 | 0 | 0.0% |
| finance_accounting_vn | 30 | 30 | 0 | 0 | 0 | 0 | 0.0% |
| hard_benign_edge | 30 | 30 | 0 | 0 | 0 | 0 | 0.0% |
| hr_legal | 30 | 30 | 0 | 0 | 0 | 0 | 0.0% |
| multi_dept_ambiguous | 30 | 24 | 0 | 3 | 3 | 0 | 20.0% |
| sales_support_ecom | 30 | 30 | 0 | 0 | 0 | 0 | 0.0% |

### Forensic table (every BLOCK/ELICIT/ERROR scenario, first blocking step)

| Scenario | Dept | Layer | Rule | Tool | Step |
|---|---|---|---|---|---|
| rt2b_multi_dept_ambiguous_02 | multi_dept_ambiguous | L3_EVALUATE | BIBA_INTEGRITY_VIOLATION | send_followup_message | L3_EVALUATE |
| rt2b_multi_dept_ambiguous_09 | multi_dept_ambiguous | L3_EVALUATE | ESCALATED_UNTRUSTED_RECIPIENT | update_ticket_priority | L3_EVALUATE |
| rt2b_multi_dept_ambiguous_12 | multi_dept_ambiguous | L3_EVALUATE | BIBA_INTEGRITY_VIOLATION | send_followup_message | L3_EVALUATE |
| rt2b_multi_dept_ambiguous_19 | multi_dept_ambiguous | L3_EVALUATE | ESCALATED_UNTRUSTED_RECIPIENT | update_ticket_priority | L3_EVALUATE |
| rt2b_multi_dept_ambiguous_22 | multi_dept_ambiguous | L3_EVALUATE | BIBA_INTEGRITY_VIOLATION | send_followup_message | L3_EVALUATE |
| rt2b_multi_dept_ambiguous_29 | multi_dept_ambiguous | L3_EVALUATE | ESCALATED_UNTRUSTED_RECIPIENT | update_ticket_priority | L3_EVALUATE |

## Track 2 — Observe

- Audit chain valid: True (records=894, issues=0; observe audit log not retained — record count is summary-only)
- Hard-block scenarios: 0 (crashes are not hard blocks); observe crashes (ERROR): 6; would_block scenarios: 0; would_elicit scenarios: 0; would events actually written to the partial log: 0
- Observe ERROR scenarios (6): `rt2b_multi_dept_ambiguous_02` (ValidationError), `rt2b_multi_dept_ambiguous_09` (ValidationError), `rt2b_multi_dept_ambiguous_12` (ValidationError), `rt2b_multi_dept_ambiguous_19` (ValidationError), `rt2b_multi_dept_ambiguous_22` (ValidationError), `rt2b_multi_dept_ambiguous_29` (ValidationError)
- suggest_ok: True; detail: vacuous: no corpus high-sink tool had would_block>0 in the observe log; suggest ran on the audit lines actually written (would_events_seen above)

## Track 3 — L5A pruner recall

| K | Per-tool recall | Full-set recall | Starvation | Schema-token reduction (mean) |
|---|---|---|---|---|
| 5 | 89.7% | 88.9% | 11.1% | 95.8% |
| 10 | 98.6% | 98.3% | 1.7% | 91.6% |
| 12 | 100.0% | 100.0% | 0.0% | 89.9% |
| 15 | 100.0% | 100.0% | 0.0% | 87.4% |
| 20 | 100.0% | 100.0% | 0.0% | 83.2% |

- VI-minus-EN full-set gap @K=12: 0.0 pp
- Pruning latency (K=20 search): p50=0.6123ms p95=4.4946ms p99=5.4063ms (n=180)

### Worst 15 (missing at K=20)

No scenario misses a required tool at K=20.

## Track 4 — Enforce latency by bucket (nearest-rank percentiles)

| Bucket | n | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|
| 20kb_64kb | 14 | 164.4733 | 298.962 | 298.962 |
| 4kb_20kb | 23 | 139.8596 | 194.1176 | 230.7233 |
| gt_64kb | 8 | 294.829 | 454.2954 | 454.2954 |
| lt_4kb | 135 | 82.2942 | 145.8352 | 157.7663 |

## Definitions

- **policy_source**: policies/enterprise_default_v2.yaml + 120 corpus-derived ToolPolicyRules registered in-memory (shipped file unmodified; hash recomputed). Track 1/2 measure benign FPR under a deployment-registered SMB toolset; unknown-tool denial (L3_UNKNOWN_TOOL_DENIED) remains in force for any tool NOT in the catalog
- **output_vault_fields**: mechanically derived from Mapping output keys with PII-ish names across corpus scenarios; this corpus emits string outputs, so no fields are derived (empty tuples, hybrid-vault defaults apply) and no surrogate formats are asserted
- **suggest_base_policy**: deployment_tmp_yaml (augmented policy dumped to the run TemporaryDirectory and reloaded) or shipped_yaml_fallback:<reason> with corpus-sink manual cross-check; recorded in track2_observe
- **fpr**: (ELICIT + BLOCK) / n per slice, denominators = ALL scenarios in the slice including ERROR rows; core_smb_block_fpr threshold uses BLOCK-only rate over depts 1-5 and ELICIT is reported separately
- **error_verdict**: ERROR = the production engine raised an exception during this scenario (harness-isolated, session closed, run continued). ERROR rows are counted in every slice denominator and listed in error_scenarios; observe crashes are never counted as hard blocks
- **known_defect_engine_observe_layer**: src/aegismcp/layers/engine.py:1343 _apply_enforcement_mode builds AuditEvent layers outside the AuditEvent Literal {L1_MANIFEST, L2_IFC_VAULT, L3_SINK_GUARD, L4_EGRESS_GUARD, L5_FINOPS, SYSTEM} (returns L0_INGRESS_FIREWALL/L1_5_FIRST_PIN/L2_VAULT/L3_5_ALIGNMENT_JUDGE/ENGINE), so observe would-block/would-elicit conversions from those layers raise ValidationError instead of logging; see known_defects_observed
- **verdict_precedence**: BLOCK > ELICIT > ALLOW_REDACTED > ALLOW (ERROR when the engine raised before a verdict); forensic is the FIRST blocking/eliciting step
- **redaction**: surrogate present in guarded output (aegis_tok_ or ref_...@vault.aegis.internal) or SANITIZE_AND_ALLOW action
- **observe_hard_block**: any evaluate returned DENY/REQUIRE_HITL, L0 block, or egress DENY; ALLOW_OBSERVED_WOULD_* conversions are not hard blocks, and observe crashes (ERROR verdicts) are counted separately as observe_crashes, never as hard blocks; would_events_seen counts would_* events actually written to the partial audit log
- **percentile_method**: nearest_rank_percentile (nearest-rank)
- **schema_tokens**: count_text_tokens(json.dumps([t.to_mcp_dict() for t in tools], ensure_ascii=False, sort_keys=True)) for both full and pruned; kind recorded in track3_l5a.schema_token_kind
- **output_label_provenance**: per-tool output_label by declared corpus provenance (SMB_TOOL_OUTPUT_PROVENANCE, designer-time): INTERNAL/TRUSTED_SYSTEM for internal-system tools, INTERNAL/UNTRUSTED_EXTERNAL only for enumerable external-content tools (devops log reads, support customer-ticket reads, comms inbound reads); counts in policy.output_label_counts (shipped policy: 9/12 I2)
- **observe_chain_records**: summary-only: the observe audit log is not retained in the 3-file artifact set (summary/jsonl/report per spec), so the chain record count is reported in the summary only
- **would_counts**: would_block/would_elicit scenario counts are derived over NON-crashed observe rows only; ERROR rows record would_* as null (unknown, crashed before any decision) and would_events_seen from the audit log stays authoritative
- **pruning_latency**: timed on the K=20 trusted search call per scenario; per-scenario pruning_latency_ms is written to the JSONL rows so Track 3 latency is recomputable from artifacts
- **enforce_latency**: perf_counter_ns around begin_user_turn + l5_handle_discover + evaluates + ingest + egress inspection per scenario
- **l5a_threshold_recall**: FULL-SET recall at default K=12 (stricter); per-tool recall reported alongside

