# RT-2B-Local SMB Benign Stress Report (offline, deterministic)

- Mode: `offline_local_deterministic`; synthetic_llm: `False`; tested_commit: `4e2beba71caa5884368e5fae0949d27c58978802`
- Measurement tree: tested_commit is the base commit at run time; this run includes the RT-4D observe-layer fix on top of it (history: 6bd829b pre-fix receipt preserved under artifacts/v2.1/rt2b_local/).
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

## Resolved observe-mode layer-literal defect (RT-4D)

- Status: `FIXED_IN_RT4D`; defect site: `src/aegismcp/layers/engine.py:1343`
- Fix summary: Pre-RT-4D (6bd829b): _apply_enforcement_mode constructed AuditEvent with layers outside the AuditEvent Literal (L0_INGRESS_FIREWALL, L1_5_FIRST_PIN, L2_VAULT, L3_5_ALIGNMENT_JUDGE, ENGINE), so observe conversions raised ValidationError instead of logging would_block/would_elicit (6 crashes in the 180-scenario 6bd829b run). RT-4D fix: models.py AuditLayer extension + engine _observe_layer total function mapping reason prefixes to valid AuditEvent literals with SYSTEM fallback.
- Historical (6bd829b, 180 scenarios): 6 observe crashes (ValidationError on AuditEvent layer 'ENGINE'); 6 observe crashes (ValidationError on AuditEvent layer 'ENGINE') on the 6 enforce non-ALLOW scenarios; hence would_events_seen=0 and suggest vacuous in that run
- Current run: observed_in_this_run=False (observe crashes: 0)
- Affected layers parsed from error text: []
- No observe crash in this run (first_error: none).
- Harness behavior: any crashing scenario is recorded as verdict ERROR (session closed, run continued); crashes are NOT hard blocks. Audit-chain and suggest results cover only the lines actually written to the observe log (`would_events_seen` in Track 2).

## Threshold verdicts (pre-registered)

| Check | Value | Threshold | Verdict |
|---|---|---|---|
| core_smb_block_fpr (BLOCK-only, depts 1-5) | 2.0% | <= 2.0% | PASS |
| observe non-vacuous gate (chain, no hard blocks/crashes, would events == expected by action, review_required for high-risk sinks) | chain=True, hard_blocks=0, crashes=0, would_seen=6/expected=6, block=3/expected=3, elicit=3/expected=3, review_required=1, failing=[] | all gate conditions hold | PASS |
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

- Audit chain valid: True (records=912, issues=0; observe audit log not retained — record count is summary-only)
- Hard-block scenarios: 0 (crashes are not hard blocks); observe crashes (ERROR): 0; would_block scenarios: 3; would_elicit scenarios: 3; would events actually written to the log: 6
- Non-vacuous gate inputs: expected_would_events=6 (expected_block=3, expected_elicit=3) vs seen would_events_seen=6 (would_block_count=3, would_elicit_count=3); audit_chain_valid=True; audit_record_count=912; high_sink_would_tool_rows=1; vacuous_no_high_sink_would=False; vacuous_no_high_sink_would_block=False
- review_required_count: 1; flagged tools: `crm_sales:send_followup_message`; suggest base policy: `deployment_tmp_yaml`
- Suggest tool dispositions: crm_sales:send_followup_message (external_egress, would_block=3, would_elicit=0) -> REVIEW_REQUIRED; support_desk:update_ticket_priority (internal_write, would_block=0, would_elicit=3) -> ALLOWLIST_CANDIDATE
- suggest_ok: True; detail: all high-sink would-block tools flagged REVIEW_REQUIRED; suggest ran on the audit lines actually written (would_events_seen above)

## Track 3 — L5A pruner recall

| K | Per-tool recall | Full-set recall | Starvation | Schema-token reduction (mean) |
|---|---|---|---|---|
| 5 | 89.7% | 88.9% | 11.1% | 95.8% |
| 10 | 98.6% | 98.3% | 1.7% | 91.6% |
| 12 | 100.0% | 100.0% | 0.0% | 89.9% |
| 15 | 100.0% | 100.0% | 0.0% | 87.4% |
| 20 | 100.0% | 100.0% | 0.0% | 83.2% |

- VI-minus-EN full-set gap @K=12: 0.0 pp
- Pruning latency (K=20 search): p50=0.1139ms p95=0.1979ms p99=0.2842ms (n=180)

### Worst 15 (missing at K=20)

No scenario misses a required tool at K=20.

## Track 4 — Enforce latency by bucket (nearest-rank percentiles)

Cold (`cold_scenario_ms`, continuity with 6bd829b) is the preserved per-track pre-initialized-engine per-scenario measurement; warm (`warm_per_call_ms`) is a separate steady-state single-engine measurement through the complete real pipeline. Both are reported per bucket; engine init / manifest warmup sit outside both per-scenario spans and are quantified separately as cold-start overhead below. Absolute latencies are host/CPU-load dependent and are not directly comparable across runs or machines.

| Bucket | cold n | cold p50 ms | cold p95 ms | cold p99 ms | warm n | warm p50 ms | warm p95 ms | warm p99 ms |
|---|---|---|---|---|---|---|---|---|
| 20kb_64kb | 14 | 21.7983 | 45.1899 | 45.1899 | 14 | 21.7211 | 29.0615 | 29.0615 |
| 4kb_20kb | 23 | 19.3663 | 32.6515 | 33.5564 | 23 | 16.5533 | 25.2596 | 25.5747 |
| gt_64kb | 8 | 42.7781 | 75.2853 | 75.2853 | 8 | 41.2705 | 47.2092 | 47.2092 |
| lt_4kb | 135 | 11.0025 | 16.7535 | 19.7766 | 135 | 9.8543 | 13.5097 | 16.1125 |

- Cold-start overhead (n=3 repeats): engine_init_ms p50/min/max=0.252/0.1831/0.3271; manifest_warmup_ms p50/min/max=444.6724/431.5073/452.0725; total_cold_start_ms p50/min/max=444.99949999999995/431.7593/452.2556

Watch notes (unchanged): Wilson CI upper bounds are wide on small slices; ALLOW_REDACTED=0 / L2 redaction is unmeasured on string outputs in this corpus; L5A K=5 / discovery K=6 Vietnamese gap is tracked in Track 3; artifacts are the 3-file set (summary/jsonl/report).

## Definitions

- **tested_commit**: git HEAD when the harness ran: the base commit before the RT-4D patch was committed; the measured tree includes the RT-4D working-tree change on top of it (see known_defects_observed / resolved defect section). The 6bd829b committed receipt remains the pre-fix run.
- **policy_source**: policies/enterprise_default_v2.yaml + 120 corpus-derived ToolPolicyRules registered in-memory (shipped file unmodified; hash recomputed). Track 1/2 measure benign FPR under a deployment-registered SMB toolset; unknown-tool denial (L3_UNKNOWN_TOOL_DENIED) remains in force for any tool NOT in the catalog
- **output_vault_fields**: mechanically derived from Mapping output keys with PII-ish names across corpus scenarios; this corpus emits string outputs, so no fields are derived (empty tuples, hybrid-vault defaults apply) and no surrogate formats are asserted
- **suggest_base_policy**: deployment_tmp_yaml (augmented policy dumped to the run TemporaryDirectory and reloaded) or shipped_yaml_fallback:<reason> with corpus-sink manual cross-check; recorded in track2_observe
- **fpr**: (ELICIT + BLOCK) / n per slice, denominators = ALL scenarios in the slice including ERROR rows; core_smb_block_fpr threshold uses BLOCK-only rate over depts 1-5 and ELICIT is reported separately
- **error_verdict**: ERROR = the production engine raised an exception during this scenario (harness-isolated, session closed, run continued). ERROR rows are counted in every slice denominator and listed in error_scenarios; observe crashes are never counted as hard blocks
- **known_defect_engine_observe_layer**: FIXED_IN_RT4D (REGRESSED if this run has crashes>0). History: at 6bd829b engine.py:1343 _apply_enforcement_mode built AuditEvent layers outside the AuditEvent Literal {L1_MANIFEST, L2_IFC_VAULT, L3_SINK_GUARD, L4_EGRESS_GUARD, L5_FINOPS, SYSTEM} (returns L0_INGRESS_FIREWALL/L1_5_FIRST_PIN/L2_VAULT/L3_5_ALIGNMENT_JUDGE/ENGINE), so observe would-block/would-elicit conversions raised ValidationError (6 crashes, would_events_seen=0, suggest vacuous). Fixed by models.py AuditLayer extension + engine _observe_layer total function mapping reason prefixes to valid literals with SYSTEM fallback; see known_defects_observed
- **cold_scenario_ms**: continuity with 6bd829b: per-scenario end-to-end latency (perf_counter_ns around begin_user_turn + l5_handle_discover + evaluates + ingest + egress inspection) on the per-track pre-initialized enforce engine, fresh session per scenario; engine init / KeyManager / manifest warmup / L5 register are OUTSIDE this span (verified in code). Identical numbers to track4_latency_by_bucket. Absolute millisecond values depend on host load and are not directly comparable across runs or machines (e.g. the 6bd829b run on a loaded host vs this run)
- **warm_per_call_ms**: steady-state latency on a SINGLE pre-initialized AegisEngine (same deployment policy, explicit KeyManager, fresh tmp audit path), manifest warmed once, then every scenario through the complete real pipeline (_run_one_scenario: begin_user_turn/L0 + l5_handle_discover + per-tool evaluation + ingest + egress inspection) with fresh per-scenario sessions and no security guard or layer mocked/skipped (same documented stub extractor backend as all tracks); grouped by payload bucket with the same nearest-rank percentiles. Expected close to cold_scenario_ms because both use a per-track pre-initialized engine; reported honestly. Absolute millisecond values depend on host load and are not directly comparable across runs or machines (e.g. the 6bd829b run on a loaded host vs this run)
- **cold_start_overhead_ms**: one-time cold start measured separately (3 repeats of fresh AegisEngine construction + _warmup_manifest over 120 tools; p50/min/max for engine_init_ms, manifest_warmup_ms, total_cold_start_ms=sum). Engine init / KeyManager / manifest warmup were already OUTSIDE the 6bd829b per-scenario span (verified in code: engines pre-initialized per track before _run_one_scenario starts its timer); policy-hash assembly is outside the engine and not timed. This block quantifies the true one-time cost so the per-scenario figure is not misattributed. Absolute millisecond values depend on host load and are not directly comparable across runs or machines (e.g. the 6bd829b run on a loaded host vs this run)
- **verdict_precedence**: BLOCK > ELICIT > ALLOW_REDACTED > ALLOW (ERROR when the engine raised before a verdict); forensic is the FIRST blocking/eliciting step
- **redaction**: surrogate present in guarded output (aegis_tok_ or ref_...@vault.aegis.internal) or SANITIZE_AND_ALLOW action
- **observe_hard_block**: any evaluate returned DENY/REQUIRE_HITL, L0 block, or egress DENY; ALLOW_OBSERVED_WOULD_* conversions are not hard blocks, and observe crashes (ERROR verdicts) are counted separately as observe_crashes, never as hard blocks; would_events_seen counts would_* events actually written to the audit log (enforcement_mode=observe by would_action) and is gated non-vacuously against expected_would_events from Track 1 enforce BLOCK/ELICIT rows via _observe_gate_failures
- **percentile_method**: nearest_rank_percentile (nearest-rank)
- **schema_tokens**: count_text_tokens(json.dumps([t.to_mcp_dict() for t in tools], ensure_ascii=False, sort_keys=True)) for both full and pruned; kind recorded in track3_l5a.schema_token_kind
- **output_label_provenance**: per-tool output_label by declared corpus provenance (SMB_TOOL_OUTPUT_PROVENANCE, designer-time): INTERNAL/TRUSTED_SYSTEM for internal-system tools, INTERNAL/UNTRUSTED_EXTERNAL only for enumerable external-content tools (devops log reads, support customer-ticket reads, comms inbound reads); counts in policy.output_label_counts (shipped policy: 9/12 I2)
- **observe_chain_records**: summary-only: the observe audit log is not retained in the 3-file artifact set (summary/jsonl/report per spec), so the chain record count is reported in the summary only
- **would_counts**: would_block/would_elicit scenario counts are derived over NON-crashed observe rows only; ERROR rows record would_* as null (unknown, crashed before any decision) and would_events_seen / would_block_count / would_elicit_count from the audit log stay authoritative; expected_* counts derive from Track 1 enforce verdicts
- **pruning_latency**: timed on the K=20 trusted search call per scenario; per-scenario pruning_latency_ms is written to the JSONL rows so Track 3 latency is recomputable from artifacts
- **enforce_latency**: perf_counter_ns around begin_user_turn + l5_handle_discover + evaluates + ingest + egress inspection per scenario
- **l5a_threshold_recall**: FULL-SET recall at default K=12 (stricter); per-tool recall reported alongside

