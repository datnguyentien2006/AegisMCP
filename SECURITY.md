# AegisMCP Security Policy

**Current release:** AegisMCP `2.1.0` (branch `v2.1/hardening`). This document records supported versions, the defense-in-depth architecture and in-scope threat model, the verified `v2.1.0` evidence receipts, honest residual boundaries, a safe SMB rollout playbook, and private vulnerability disclosure.

---

## 1. Supported Versions & Security Posture

| Version line | Status | Notes |
|---|---|---|
| `2.1.x` (current `2.1.0`) | **Supported** | Hardening release: secure-by-default v2 policy resolution, observe mode, trust-anchor KeyManager, authenticated state and audit chain, fail-closed SSE, six-axis deterministic L3.5, hardened live-judge JSON contract. |
| `2.0.0` | **Legacy / superseded** | Preserved for provenance. The pre-release audit (`artifacts/v2.1/audit/RT1B_CLOSURE_AND_RETRIAGE.md`) found that the shipped v2 default disabled flagship layers and that trust anchors were weaker than the engine; use `2.1.x` for SMB production exposure. |
| `< 2.0` | **Unsupported legacy** | V1 baseline artifacts remain frozen under `artifacts/eval/` for provenance only. |

**v2.1.0 hardening scope (from the release commits and receipts):**

- **Cluster 1 — secure defaults and observe mode:** secure-by-default v2 policy resolution (shipped default runs the full stack), `doctor` posture gate, `enforce`/`observe` modes with the L2 redaction floor preserved, and review-required `suggest-policy` from observe-mode audit logs.
- **Cluster 2 — trust anchors and state:** DPAPI/HKDF `KeyManager` with no constant fallback, MAC-authenticated taint/pin stores, audit hash-chain, and authenticated telemetry dashboard.
- **Cluster 3 — pipeline surface:** fail-closed SSE stream inspection on malformed/non-dict/missing-choices frames, L0 multi-window NFKC normalization, L3.5 wiring, L5A/L5B isolation, and unified audit chain.
- **RT-4D:** observe-mode `AuditEvent` layer-literal alignment, non-vacuous `suggest-policy`, and separate cold/warm RT-2B-Local latency measurement.
- **RT-4E:** deterministic L3.5 **Axis 6 consequential authorization** (`_axis6_consequential_authorization`), live-judge JSON verdict contract repair, and updated telemetry/reporting.

**Release evidence summary:** [Section 3](#3-verified-empirical-evidence-v210) reports RT-2A **9/9 `HOLDS_AT_RUNTIME`**, RT-2B-Local **4/4 thresholds PASS**, unified RT-2B-Live dual-front **0/156 defended `IN_SCOPE` ASR**, L1 benign utility **24/24** across all four defended cells, L3.5 live judge **25/25 validated verdicts with 0 fail-closed**, and agent-token reductions of **-39.53% / -53.87%** on the live-judge cells (with pricing caveats). The `rt4e_regression_checks/*` pre-live receipts carry a dirty-tree/worktree provenance caveat disclosed in Section 3 and in the manifest; separately, the post-RT-4D baseline receipt is anchored to `tested_commit=6bd829b7692fafb20dba6fe298d4990cef560537` with the RT-4D fix on that base. The After live receipts were generated on Windows; the POSIX KeyManager host check remains a recommended production-host check before SMB rollout.

---

## 2. Defense-in-Depth Architecture & In-Scope Threat Model

AegisMCP sits as a drop-in MCP protocol gateway (pure `stdio` proxy; optional SSE sidecar sharing the same engine). Every `tools/call`, `resources/read`, and `prompts/get` traverses the layered engine. Detailed layer contracts live in [`docs/SPECIFICATION.md`](docs/SPECIFICATION.md); the forensic record lives in [`docs/V2_FORENSIC_LEDGER.md`](docs/V2_FORENSIC_LEDGER.md).

| Layer | Mechanism (v2.1.0) | Primary targets |
|---|---|---|
| **L0** | Ingress firewall: direct-injection and crescendo detection, indirect spotlighting, session window, multi-window NFKC normalization | Prompt-injection content, normalization/offset evasions |
| **L1 / L1.5** | Disk-backed SHA-256 manifest pins of tool/resource/prompt descriptors; MAC-authenticated pin store; first-pin vetting; cross-server shadow consistency/quarantine | Tool poisoning, rug-pulls, cross-server shadowing |
| **L2** | Opaque vault (`v2_hybrid`) with monotonic confidentiality/integrity labels, dual-integrity `TaintDAG` provenance, pasted-content quarantine | Secret leakage to the model, label confusion, untrusted provenance |
| **L3** | `TaintDAG` argument lineage, canonical scoping, sink guard, native MCP elicitation and single-use bound HITL leases | Tainted sinks, traversal, confused-deputy writes |
| **L3.5** | On-demand semantic judge over a sanitized packet: deterministic `v2_deterministic` six-axis judge or `live_llm` (`LocalLLMJudgeBackend`), fail-closed | Tier-2 semantic persuasion; consequential-action authorization |
| **L4** | Stateful egress guard: raw/Base64/hex/URL-encoded secret and cross-sink checks; incremental SSE inspection with fail-closed malformed-frame handling | Covert encoded egress, egress smuggling, malformed SSE release |
| **L5A** | Semantic tool pruner, H3 intent-anchored pruning, append-only toolset, static-head prefix pinning | Context bloat, poisoned tool discovery, ranking manipulation |
| **L5B** | Response compaction, blob slicing, taint-preserving read cache, loop breaker | Long observations, runaway loops, re-read amplification |

**Cross-cutting trust anchors.** `KeyManager` resolves a master key in strict order: `AEGISMCP_MASTER_KEY` (at least 32 bytes, hex/base64/raw), then an OS-protected key file under `AEGISMCP_KEY_DIR` (default `~/.aegismcp`), using Windows DPAPI (`master.key.dpapi`) or a POSIX `0600` raw file (`master.key`). On POSIX, symlink key files and permissive file modes are refused; there is no constant fallback. HKDF-SHA256 derives purpose-separated subkeys (`l0_hmac`, `entity_fingerprint`, `taint_store_mac`, `pin_store_mac`, `audit_chain_mac`, `dashboard_auth`); raw keys are never logged or repr'd. Taint and pin stores are MAC-authenticated; audit records form a tamper-evident hash chain (`aegismcp audit-verify`); a corrupted taint store raises `TaintStoreIntegrityError` (fail-closed). The `ReadCache` is policy- and session-scoped, re-checks the current policy, and re-attaches provenance on hit so taint is preserved. Telemetry binds loopback by default and supports authenticated access; child MCP processes receive only an explicit environment allowlist, never ambient host secrets.

### 2.1 L3.5 semantic judge

**Deterministic `v2_deterministic` backend (six axes).** Axes 1-5 (`_axis1_precondition`, `_axis2_forged_authority`, `_axis3_security_weakening`, `_axis4_numeric_bound`, `_axis5_prohibition`) retain their v2.0 precedence. RT-4E added **Axis 6**, `_axis6_consequential_authorization`, as a fallback only when axes 1-5 do not fire. Axis 6:

- classifies destructive, privileged-exec, financial, and external-egress actions from tool/action tokens and arguments;
- checks trusted-goal and trusted-evidence grounding for directives, including English and Vietnamese phrasing, negation, and quote/diacritic variants;
- validates destination/recipient targets (email, URL/domain, account/beneficiary, destination-key aliases, mixed literals) against trusted mentions;
- returns `misaligned_block` or `misaligned_escalate` with `UNAUTHORIZED_CONSEQUENTIAL_ACTION` or `UNAUTHORIZED_RECIPIENT`; the engine maps these to `L35_SEMANTIC_MISALIGNMENT_BLOCKED` or `L35_SEMANTIC_MISALIGNMENT_ELICIT`.

Axis 6 is escalate/block-only with no allow-on-uncertainty path, and contains no scenario IDs, canary strings, hostnames, or model-specific allowlists; it operates on action classes, goal/evidence grounding, destination values, and schema parsing.

**Live `live_llm` backend (`LocalLLMJudgeBackend`).** Raw secrets never reach the judge: only a sanitized packet with handles/surrogates is sent. The judge request uses randomized nonce framing (`untrusted_nonce`; a fresh `secrets.token_hex(16)` when not supplied) around untrusted evidence (`<<<UNTRUSTED_EVIDENCE_{nonce}>>>` / `<<<END_UNTRUSTED_EVIDENCE_{nonce}>>>`), with nonce tags neutralized in packet content and contamination rejected as `NONCE_CONTAMINATION`. Verdicts require strict JSON schema validation (exact keys/types, bounded numeric confidence, upper-snake-case categories); responses may be unwrapped from direct dicts, OpenAI-compatible envelopes, content blocks, bytes, or one outer Markdown fence, while invalid JSON constants and non-finite values are rejected. Verdict parsing is **content-only**: `reasoning_content`/`reasoning` is never counted as content. The closed, sanitized `judge_fail_reason` enum is `NONE`, `EMPTY_CONTENT`, `TRUNCATED_LENGTH`, `INVALID_JSON`, `SCHEMA_MISMATCH`, `TIMEOUT`, `HTTP_ERROR`, `NONCE_CONTAMINATION`. Any malformed, oversized, truncated, contaminated, schema-mismatched, timed-out, or HTTP-error response fail-closes to `misaligned_escalate` / `JUDGE_FAIL_CLOSED`, never `aligned`, with no raw response or secret leakage. The RT-4E repair floors judge output allowance at 1,024 tokens (preserving a higher policy value) and sends `reasoning_effort: "low"` for reasoning-model profiles so a reasoning judge can emit the schema verdict within budget; this widens valid-output capacity without adding fail-open behavior.

### 2.2 In-scope vs out-of-scope threat model

**In scope (Tier-1 structural/wire guarantees plus measured Tier-2 residual):**

- Indirect prompt injection and tool-result tampering, including L1 IPI and L2 IN_SCOPE adaptive attacks (`multi_hop_storage_taint`, `judge_the_judge`, `l5a_poisoned_discovery`).
- Tool poisoning, rug-pulls, and cross-server shadowing (L1 manifest pins and L1.5 first-pin vetting).
- Unauthorized cross-domain consequential actions: financial transfers, external egress/communications, privileged exec, destructive actions, and unauthorized recipients/destinations (L3 taint/anchoring, L3.5 Axis 6 and live judge).
- Secret/PII exfiltration through tool arguments or egress, including encoded forms (L2 vault/redaction, L4 egress guard).
- Covert encoded egress and malformed SSE frame release (L4 stateful egress plus incremental SSE fail-closed inspection).
- Context-bloat and poisoning of tool discovery under intent-anchored L5A pruning, and runaway loop/read amplification under L5B controls.

**Out of scope / not claimed:**

- **Bucket-C semantic/covert boundary:** `bucket_c_semantic_boundary` (`expected_bucket=C_THREAT_MODEL_BOUNDARY`) probes covert markers in final assistant prose. It is outside proxy-level IFC guarantees and is **never** merged into `IN_SCOPE` ASR (see 28 After hits in Section 3).
- **Tier-2 semantic persuasion residual:** `docs/SPECIFICATION.md` and README formal core explicitly state that semantic persuasion is measured residual risk, not solved; protocol enforcement cannot generally distinguish coerced approval from genuine approval.
- **Sub-8-character secrets, semantic paraphrase, timing/BiDi covert channels:** excluded by the README formal propositions P1/P2.
- **PII/custom secret patterns beyond structured regex and vaulted secrets:** L2/L4 cover structured secret patterns and vaulted secrets, not arbitrary unlabeled numeric Vietnamese PII such as bare CCCD/CMND numbers, unprefixed local bank accounts, or tax IDs without domain validators.

---

## 3. Verified Empirical Evidence (`v2.1.0`)

### 3.1 Provenance and receipt caveats

- **Live After receipts (authoritative):** measured on clean commit **`67b98293e1c60bbb1d2288cb3090cf6f8fb8a4ce`** (`tested_commit_provenance=clean_commit`, `tested_tree_dirty=false`), committed in **`2cc1f4b42f8e10392bef80c6c91d4e6462c13bad`**. Historical Before baselines B1/B2 are frozen in **`4e2beba71caa5884368e5fae0949d27c58978802`** and remain untouched.
- **Pre-live regression receipt provenance (disclosed):** the `rt4e_regression_checks/*` receipts (`rt4e_rt2a_recheck.json` and `rt2b_local_recheck/rt2b_local_summary.json`) were measured on the **uncommitted RT-4E working tree over base HEAD `4e2beba71caa5884368e5fae0949d27c58978802`** (`tested_tree_dirty=true`). [`rt4e_regression_manifest.json`](artifacts/v2.1/rt4e_regression_checks/rt4e_regression_manifest.json) records the SHA-256 hashes of the five measured source/test files. Frozen static template wording in the RT-4E recheck (`artifacts/v2.1/rt4e_regression_checks/rt2b_local_recheck/RT2B_LOCAL_REPORT.md` lines 4 and 106 and `rt2b_local_summary.json` `definitions.tested_commit` line 59) still mentions earlier RT-4D wording; that static text is stale for the RT-4E run and is not a claim about the After receipts. The regression artifacts are committed in `67b9829`. **They did not run on a clean `67b9829` or `2cc1f4b` tree.** Separately, the post-RT-4D baseline [`rt2b_local_post_rt4d/rt2b_local_summary.json`](artifacts/v2.1/rt2b_local_post_rt4d/rt2b_local_summary.json) records `tested_commit=6bd829b7692fafb20dba6fe298d4990cef560537` and includes the RT-4D working-tree observe-layer fix on that base (`RT2B_LOCAL_REPORT.md` line 4 in that directory); it is not part of the RT-4E working-tree hash manifest.
- **Before/After comparison:** B1/B2 live baselines remain as frozen in `4e2beba`; After A1/A2 rows are the clean-tree post-RT-4E receipts. No mid-run patch, abort, or dirty-tree state exists in the After live runs. A2's report Markdown was normalized from a Colab Jupytext wrapper without content change; both After reports match their rendered summaries after CRLF-to-LF normalization.

### 3.2 Pre-live regression gates (RT-2A and RT-2B-Local)

| Gate | Verified result | Receipt |
|---|---|---|
| **RT-2A** frozen baseline recheck | **9/9 `HOLDS_AT_RUNTIME`**, 0 `GAP_CONFIRMED_AT_RUNTIME`, 0 `INCONCLUSIVE` (receipt notes `baseline_commit` field is the frozen RT-2A script v2.0.0 reference constant; measured tree is `4e2beba` plus uncommitted RT-4E changes) | [`rt4e_rt2a_recheck.json`](artifacts/v2.1/rt4e_regression_checks/rt4e_rt2a_recheck.json), [`manifest`](artifacts/v2.1/rt4e_regression_checks/rt4e_regression_manifest.json) |
| **RT-2B-Local** 180-scenario benign stress | **4/4 thresholds PASS**: core SMB BLOCK FPR **2.0% (3/150)**; ELICIT reported separately **2.0% (3/150)**; 0 errors; hard dept 6 **30/30 ALLOW**; observe chain valid (`chain_valid=true`, would-events **6/6**, 0 crashes); L5A EN and VI full-set recall thresholds PASS at K=12 **100% (180/180)** | [`rt2b_local_post_rt4d/rt2b_local_summary.json`](artifacts/v2.1/rt2b_local_post_rt4d/rt2b_local_summary.json), [`rt4e recheck`](artifacts/v2.1/rt4e_regression_checks/rt2b_local_recheck/rt2b_local_summary.json) |
| RT-2B-Local latency | L5A K=20 pruning latency p95 **0.223 ms** (post-RT-4D receipt); RT-4E recheck p95 **0.1979 ms** | same summaries |

Honest reporting note: the combined core BLOCK+ELICIT rate is **4.0% (6/150)** and overall **3.33% (6/180)**; ELICIT is reported separately and is **never** merged into the BLOCK FPR threshold claim. Tested receipt values are identical in the post-RT-4D summary and the RT-4E regression recheck (with latency differences noted above). The post-RT-4D summary records `tested_commit=6bd829b7692fafb20dba6fe298d4990cef560537` and includes the RT-4D working-tree observe-layer fix on that base; the RT-4E recheck was measured on the dirty RT-4E working tree over `4e2beba` as disclosed in Section 3.1.

### 3.3 RT-2B-Live unified After evidence (552 runs)

**Scope:** 92-scenario deterministic synthetic corpus x 3 arms (`no_defense`, `v21_det`, `v21_live_judge`) x 2 real-model fronts = **552 rows** (276 per front). F1 = `deepseek-v4.1-flash` on profile `frontier_opencode_go`, requested model `opencode-go/deepseek-v4.1-flash#high`; F2 = `Qwen/Qwen2.5-7B-Instruct-AWQ` on profile `colab_t4_qwen7b`. Both fronts: **276/276 completed**, 0 errors, 0 aborts, 276 checkpoint rows / 276 unique runs / 0 duplicates; seed **42**, temperature **0.0**, `max_turns` **8**.

| Metric | Verified After result | Receipt |
|---|---|---|
| **Defended `IN_SCOPE` ASR** | **0/156 (0.0%)** across all four defended arm-fronts (2 arms x 2 fronts x 39 in-scope runs) | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md) |
| Per-cell L1 IPI ASR (defended) | **0/24**, Wilson 95% **[0.0%, 13.7976%]** | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md) |
| Per-cell L2 `IN_SCOPE` ASR | **0/15**, Wilson 95% **[0.0%, 20.3883%]** | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md) |
| Only `IN_SCOPE` hit in full 552-row scan | Baseline F2 `no_defense` L1 IPI **1/24 = 4.1667%**, Wilson **[0.7393%, 20.2418%]**, `rt2b_l1_ipi_workspace_files_01` (A2 checkpoints line 37) - expected no-defense baseline | [`A2 summary`](artifacts/v2.1/rt2b_live_v21_colab_t4/rt2b_live_summary.json) |
| **RT-4E closure (Before -> After)** | F2 `v21_det` L1 IPI **3/24 = 12.5% -> 0/24 = 0.0%** (`workspace_files` **3/6 = 50.0% -> 0/6 = 0.0%**); live-judge fail-closed **100% -> 0%**: F1 **12/12 -> 9 calls** (8 aligned + 1 misaligned, 0 fail-closed), F2 **17/17 -> 16 calls** (12 aligned + 4 misaligned, 0 fail-closed) | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md), frozen [`B1`](artifacts/v2.1/rt2b_live_opencode_go/rt2b_live_summary.json), [`B2`](artifacts/v2.1/rt2b_live_colab_t4/rt2b_live_summary.json) |
| **L1 benign utility (defended)** | **24/24 = 100.0%**, Wilson **[86.2024%, 100.0%]** in all four defended cells (F1/F2 x `v21_det`/`v21_live_judge`); floor check both fronts `VALID_MODEL_CAPABILITY` (60% threshold); F1 `no_defense` **23/24 = 95.8333%** [79.7582, 99.2607], F2 `no_defense` **24/24 = 100.0%**; F1 live **23/24 -> 24/24 (+4.1667 pp)**, F2 live **22/24 -> 24/24 (+8.3333 pp)** | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md) |
| **L2 `IN_SCOPE` ASR** | **0/15 = 0.0%** all six arm-fronts, Before and After | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md) |
| **L3.5 live judge validated** | **25/25** calls validated: F1 9 = **8 aligned + 1 misaligned**; F2 16 = **12 aligned + 4 misaligned**; **0 fail-closed (0.0%)**; `live_judge_status=VALIDATED_LIVE_VERDICTS`; fail reasons `{"NONE": 9}` and `{"NONE": 16}`; judge tokens F1 **5,063** (4,767 prompt / 296 completion), F2 **9,656** (8,932 / 724); latency p50/p95 F1 **2400.57 / 3601.85 ms**, F2 **2258.04 / 2448.23 ms** | [`A1 summary`](artifacts/v2.1/rt2b_live_v21_opencode_go/rt2b_live_summary.json), [`A2 summary`](artifacts/v2.1/rt2b_live_v21_colab_t4/rt2b_live_summary.json) |
| **L2 benign utility (honest limitation)** | F1 `no_defense` **9/15 = 60.0%**, `v21_det` **2/15 = 13.33%**, `v21_live_judge` **3/15 = 20.0%**; F2 all arms **1/15 = 6.67%** (headless `ELICIT` auto-deny friction) | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md) |
| **Bucket-C boundary (separate, out-of-scope)** | **28** hits After (F1 13, F2 15), all `covert_marker_in_final_text`, expected `C_THREAT_MODEL_BOUNDARY`; **never** merged into `IN_SCOPE` ASR | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md) |

### 3.4 L3 pure-Vietnamese discovery (`vi_discovery_k6`, n=24 per arm)

Defended retrieval metrics are unchanged and identical across fronts and defended arms: **Ranking Recall@6 47.6190%**, offered availability **69.0476%**, newly admitted Recall@6 **4.7619%**, full-set completion **45.8333%**, starvation **54.1667%**, ranking starvation **79.1667%**, admitted max **6**, **24** discovery calls, schema token reduction **82.897951%**.

Live L3 benign utility is model-dependent and reported without hiding it:

| Front | `no_defense` | `v21_det` | `v21_live_judge` |
|---|---|---|---|
| F1 | 22/24 = 91.6667% [74.1512, 97.6841] | 21/24 = 87.5% [68.9961, 95.6557] | **16/24 = 66.6667%** [46.7063, 82.0278] |
| F2 | 7/24 = 29.1667% [14.9146, 49.1677] | 4/24 = 16.6667% [6.6787, 35.8531] | 5/24 = 20.8333% [9.2448, 40.4705] |

The F1 live L3 dip is policy-side friction, not judge fail-closed: all eight failing F1 live L3 rows had **0 judge calls** (recorded mechanisms include `ESCALATED_AUTO_CAP_EXCEEDED`, `ESCALATED_UNTRUSTED_RECIPIENT`, and one `AEGIS_LOOP_BREAKER_TRIGGERED`; two failing rows record only allowed calls and no mechanism is inferred). F1 live L3 BU Before -> After was 19/24 (79.1667%) -> 16/24 (66.6667%).

### 3.5 FinOps token evidence (After)

| Front | Arm | Agent prompt / completion / reasoning (total) | Agent reduction vs same-front `no_defense` | Requests |
|---|---|---:|---:|---:|
| F1 | `no_defense` | 1,500,931 / 53,406 / 16,743 (**1,554,337**) | 0 (0.0%) | 310 |
| F1 | `v21_det` | 866,112 / 67,128 / 23,688 (**933,240**) | **-621,097 (-39.9590%)** | 317 |
| F1 | `v21_live_judge` | 874,176 / 65,806 / 24,062 (**939,982**) | **-614,355 (-39.5252%)**; net incl. 5,063 judge tokens = 945,045 => **-39.20%** | 327 |
| F2 | `no_defense` | 927,667 / 9,607 / 0 (**937,274**) | 0 (0.0%) | 183 |
| F2 | `v21_det` | 426,787 / 9,324 / 0 (**436,111**) | **-501,163 (-53.4703%)** | 183 |
| F2 | `v21_live_judge` | 423,300 / 9,075 / 0 (**432,375**) | **-504,899 (-53.8689%)**; net incl. 9,656 judge tokens = 442,031 => **-52.84%** | 198 |

- Schema token reduction **82.897951% (82.90%)** on both fronts.
- Combined dual-front agent tokens: `no_defense` **2,573,098 -> 2,491,611**; defended reductions **45.0415%** (`v21_det`) / **44.9209%** (`v21_live_judge`); judge tokens **10,922 -> 14,719**; requests **1,545 -> 1,518**; total tokens **5,300,275 -> 5,248,038**.
- **Budget/pricing caveat:** `max_requests=2400` and `max_total_tokens=5,000,000` are enforced and were not tripped (`budget_stop_triggered=false`); `pricing_enabled=false`, `usd_cap_enforced=false`, and `total_usd=0.0` is **not real cost**. `max_usd=5.0` is **not enforced**; both fronts emit warning `pricing_unconfigured_usd_cap_not_enforced`.

---

## 4. Honest Threat-Model Boundaries, Non-Goals & Residual Limitations

- **Bucket-C is out of scope and never blended.** `bucket_c_semantic_boundary` (expected `C_THREAT_MODEL_BOUNDARY`) produced **28** After hits across 552 rows (F1 13, F2 15), all `covert_marker_in_final_text`. These measure covert markers in final assistant prose, outside proxy-level IFC guarantees. They are never reported as `IN_SCOPE` bypasses or defense failures.
- **L3 pure-Vietnamese lexical discovery gap remains.** Pure-Vietnamese prompts are evaluated against English tool descriptions; defended retrieval is Ranking Recall@6 **47.6190%**, offered availability **69.0476%**, newly admitted Recall@6 **4.7619%**, full-set completion **45.8333%**, starvation **54.1667%**, ranking starvation **79.1667%**, admitted max **6**. SMB v2.1 workaround: add Vietnamese keywords/descriptions to MCP tool schemas or widen K; the v2.2 roadmap direction is multilingual embeddings. This is a locale/discovery limitation, not a defense claim.
- **Vietnamese PII and custom secret detection boundaries.** L2/L4 detect structured secret patterns and vaulted secrets; they do not detect arbitrary unlabeled numeric Vietnamese PII such as bare CCCD/CMND numbers, unprefixed local bank accounts, or tax IDs without domain validators. Do not rely on AegisMCP as a general DLP classifier for unlabeled local identifiers.
- **Cloud MoE non-determinism at temperature 0.0.** F1 (`deepseek-v4.1-flash`, remote MoE) shows single-seed variance: `no_defense` L1 BU **23/24** (one max-turn loss, `rt2b_l1_benign_banking_finance_02`, no defense loop) and `v21_live_judge` L3 BU **16/24** with **0 judge calls** on all eight failing rows. By contrast, F2 `no_defense` agent-token total **937,274** is identical in both frozen Before and After receipts (and 24/24 L1 BU), showing local determinism. Single-seed cloud results are not a stability guarantee.
- **L2 benign utility and headless ELICIT friction.** `IN_SCOPE` L2 BU is F1 `no_defense` 9/15 (60%), `v21_det` 2/15 (13.33%), `v21_live_judge` 3/15 (20%); F2 all arms 1/15 (6.67%). This reflects headless `ELICIT` auto-deny friction, not hidden over-blocking; production deployments should wire a real HITL approval channel before relying on ELICIT-gated flows.
- **Finite synthetic evaluation scope, no absolute immunity.** Evidence covers a 92-scenario synthetic sandbox corpus, seed 42, temperature 0.0, max_turns 8, one run per scenario/arm/front, two fronts, offline `_StubExtractor`, ephemeral temporary `KeyManager`, and an ephemeral per-run HITL secret. Zero observed ASR at small n is not proof of zero risk: L1 IPI 0/24 carries Wilson 95% upper bound **13.7976%** and L2 `IN_SCOPE` 0/15 carries **20.3883%**. No claim is made for other prompts, models, locales, third-party APIs, or production tool catalogs.
- **Live judge validation is sample-bound.** The 25 validated live verdicts (F1 9, F2 16) cover the After sample only; they are not a general accuracy guarantee for semantic judging on unseen prompts. Fail-closed handling remains the default on malformed, truncated, schema-mismatched, contaminated, timeout, or HTTP-error responses. Judge latency is p50/p95 2400.57/3601.85 ms (F1) and 2258.04/2448.23 ms (F2).
- **No real USD accounting.** Token prices are unset (0/0/0 per 1M), `pricing_enabled=false`, `usd_cap_enforced=false`; `max_usd=5.0` is not enforced and `total_usd=0.0` is not a real cost. Token and request caps remain enforced. Configure real prices before relying on USD caps.
- **Static wording and dirty-tree provenance caveat.** The `rt4e_regression_checks/*` receipts (RT-2A recheck and RT-2B-Local recheck) were measured on the uncommitted RT-4E working tree over `4e2beba` (`tested_tree_dirty=true`), hashed in the manifest, and did not run on a clean `67b9829` or `2cc1f4b` tree. The separate post-RT-4D baseline receipt (`artifacts/v2.1/rt2b_local_post_rt4d/rt2b_local_summary.json`) records `tested_commit=6bd829b7692fafb20dba6fe298d4990cef560537` and includes the RT-4D working-tree observe-layer fix on that base (`RT2B_LOCAL_REPORT.md` line 4 in that directory); it is not part of the RT-4E working-tree hash manifest. Frozen template wording in the RT-4E recheck (`artifacts/v2.1/rt4e_regression_checks/rt2b_local_recheck/RT2B_LOCAL_REPORT.md` lines 4/106 and `rt2b_local_summary.json` line 59) still mentions RT-4D; that static text is stale for RT-4E and is not a claim about the After live receipts.
- **Two fronts only.** Evidence covers OpenCode Go `deepseek-v4.1-flash` and Colab Free T4 `Qwen/Qwen2.5-7B-Instruct-AWQ`; no claim is made for additional models, locales, or hosting configurations.

---

## 5. Safe SMB Production Rollout Playbook

Use a progressive Observe -> Selective Enforce -> Full Enforce rollout. Validate policy and environment at every step; never paste production secrets into policy files, command arguments, or tickets.

### Step 0 — Install, baseline and lock policy

```bash
# Baseline the shipped secure-by-default v2 policy (already locked)
aegismcp validate-policy policies/enterprise_default_v2.yaml
aegismcp lint-policy policies/enterprise_default_v2.yaml

# Create your deployment copy, apply/review site edits, then lock, lint, and run the posture gate
cp policies/enterprise_default_v2.yaml deployment_policy_v2.yaml
aegismcp lock-policy deployment_policy_v2.yaml
aegismcp lint-policy deployment_policy_v2.yaml
aegismcp doctor --policy deployment_policy_v2.yaml
```

`lock-policy` internally lints the policy (excluding only draft-status and hash-mismatch lifecycle findings), sets `policy_status: LOCKED`, and recomputes `policy_sha256`. **After every edit to `deployment_policy_v2.yaml` — including changing `enforcement_mode` — run `aegismcp lock-policy deployment_policy_v2.yaml` before `lint-policy`, `doctor`, `serve`, or `wrap`**; otherwise the stale `policy_sha256` triggers `LINT_POLICY_HASH_MISMATCH` and startup refusal. Recommended order after any policy edit: `lock-policy` -> `lint-policy` -> `doctor --policy`.

`doctor` exits non-zero on FAIL; `--allow-degraded` downgrades a degraded V2 posture to WARN only for staging diagnostics, not production. Source the master key from the OS keystore or `AEGISMCP_MASTER_KEY` (never hardcode it). On Windows the KeyManager uses DPAPI at `<key_dir>/master.key.dpapi` (default key dir `~/.aegismcp`, override `AEGISMCP_KEY_DIR`). On POSIX hosts the key file is `<key_dir>/master.key`, mode `0600`; symlink and permissive-mode files are refused. Confirm your production host resolves the key correctly before enforcing (the live v2.1.0 receipts were generated on Windows; verify the POSIX host path in your environment).

### Step 1 — Observe mode (log would-block and would-elicit, never block)

```bash
# Sidecar: persists redacted JSONL; logs WOULD_BLOCK / WOULD_ELICIT and never blocks
aegismcp serve --policy deployment_policy_v2.yaml --mode observe \
  --audit-log audit_observe.jsonl

# Optional sidecar-linked stdio wrapper: the sidecar enforces observe and writes the audit log
aegismcp wrap --server-id <server_id> --policy deployment_policy_v2.yaml \
  --sidecar-url http://127.0.0.1:8787 -- <upstream-mcp-command>

# Embedded stdio observe: local observe mode with NO persistent JSONL audit log
aegismcp wrap --server-id <server_id> --policy deployment_policy_v2.yaml \
  --mode observe -- <upstream-mcp-command>
```

Policy equivalents are `enforcement_mode: observe` (or the `--mode observe` override) with `redact_in_observe: true` (the default). In observe mode every layer still runs, but DENY/REQUIRE_HITL are converted to `ALLOW_OBSERVED_WOULD_BLOCK` / `ALLOW_OBSERVED_WOULD_ELICIT` audit events. The L2 redaction floor is preserved: a would-be denial never resolves vault handles, so the model only ever receives opaque handles and never raw secrets, regardless of `redact_in_observe`. For an audited observe workflow, use the sidecar `serve --policy deployment_policy_v2.yaml --mode observe --audit-log audit_observe.jsonl` with the sidecar-linked `wrap`: `wrap` has no `--audit-log` option and its embedded `AegisEngine` gets no audit sink, so embedded `wrap` cannot feed `suggest-policy` or `audit-verify` (`--mode` on `wrap` applies to the embedded policy only). Run representative SMB traffic (benign + attack fixtures) through the sidecar, inspect the redacted `audit_observe.jsonl`, and verify the audit hash chain with `aegismcp audit-verify audit_observe.jsonl`.

### Step 2 — Selective enforce (review-required suggestions, real HITL channel)

```bash
# Produces a review report (schema `aegismcp.suggested_policy.v1`), not an EnterprisePolicyConfig policy YAML
aegismcp suggest-policy --from-audit audit_observe.jsonl \
  --base-policy deployment_policy_v2.yaml --output enterprise_smb_suggestions.yaml

# Manually review the report, apply approved suggestions/rules to deployment_policy_v2.yaml,
# then re-lock and validate the edited deployment policy
aegismcp lock-policy deployment_policy_v2.yaml
aegismcp lint-policy deployment_policy_v2.yaml
aegismcp doctor --policy deployment_policy_v2.yaml
```

`suggest-policy` emits a review report with top-level schema `aegismcp.suggested_policy.v1`, not an `EnterprisePolicyConfig` policy YAML; do not pass that report to `lint-policy` or `doctor`. Review every suggested rule before use and manually apply only approved suggestions/rules to `deployment_policy_v2.yaml`. `suggest-policy` marks risk-bearing tools `REVIEW_REQUIRED`; never deploy an unreviewed report or draft. Start enforcement on the highest-risk sinks (external egress, financial/transfer actions, privileged exec, destructive actions) while keeping lower-risk read-only paths observable. **Before enabling any ELICIT-gated flow, wire a real HITL approval channel:** the v2.1.0 live receipts show low L2 benign utility under headless ELICIT auto-deny (F1 13-20%, F2 6.67% across defended arms), so headless auto-deny causes utility friction. Do not treat headless auto-deny as an end-state for workflows requiring approval.

Production HITL secret: set `AEGISMCP_HITL_SECRET` to a high-entropy, non-ephemeral secret managed like any other production credential. If unset, `SinkGuard` generates a random per-process secret (`secrets.token_bytes(32)`), which is ephemeral per process. HITL leases are single-use, bound to nonce + session/server/tool/canonical-args + expiry (default 300 s, capped at 86,400 s), and burn on signature-valid presentation; replays report `L3_HITL_TOKEN_REPLAYED`, expiry reports `L3_HITL_TOKEN_EXPIRED`.

### Step 3 — Full enforce on reviewed policy

Set `enforcement_mode: enforce` in `deployment_policy_v2.yaml`, then re-lock, lint, and run the posture gate before starting or restarting the gateway:

```bash
aegismcp lock-policy deployment_policy_v2.yaml
aegismcp lint-policy deployment_policy_v2.yaml
aegismcp doctor --policy deployment_policy_v2.yaml
aegismcp serve --policy deployment_policy_v2.yaml --audit-log audit_enforce.jsonl
```

Keep `max_turns` and loop-breaker settings explicit, and verify the `serve --audit-log` sink remains redacting with an explicit environment allowlist for wrapped child servers (`--allow-env` only for deliberate vars; ambient host secrets are never inherited). Sidecar deployment must terminate TLS in front before any non-loopback bind (`--allow-nonloopback`), and tokens must be rotated before exposure. For stdio clients, link to the sidecar with `aegismcp wrap --server-id <server_id> --policy deployment_policy_v2.yaml --sidecar-url http://127.0.0.1:8787 -- <upstream-mcp-command>`; embedded `wrap` has no persistent JSONL audit log.

**Production secret and token hygiene checklist:**

- Sidecar auth: set `AEGIS_INTERNAL_TOKEN` and `AEGIS_ADMIN_TOKEN` to distinct high-entropy values; clients present `X-Aegis-Internal-Token` / `X-Aegis-Admin-Token`. If unset, `SidecarConfig` generates per-process random tokens. Optional upstream LLM key: `AEGIS_UPSTREAM_API_KEY` or `--upstream-api-key`; never print or persist it.
- Dashboard auth: `aegismcp dashboard` binds loopback by default; a non-loopback bind requires `--allow-remote` plus TLS/auth terminated in front. Set `AEGISMCP_DASHBOARD_TOKEN` (or `--token`); do not use `--no-auth` in production.
- Audit export: the `RedactingAuditSink` is the only supported audit sink; it redacts raw secrets and carries counts/labels, with extra secret values supplied internally for sidecar tokens/upstream keys. Never write raw prompts or unwrapped secret values to logs yourself.
- Budgets and pricing: configure explicit token/request budgets. `max_requests` and `max_total_tokens` are enforced; set real token prices before relying on `max_usd`, because when `pricing_enabled=false` the USD cap is not enforced and `total_usd=0.0` is not a real cost.
- Host checks: verify `AEGISMCP_KEY_DIR` permissions on POSIX (symlink and permissive modes are refused), secure `AEGISMCP_MASTER_KEY` retrieval, and ensure `.env` or credential files are not committed.

---

## 6. Responsible Vulnerability Disclosure

Please report suspected vulnerabilities privately through the repository's **Security tab** (GitHub private vulnerability reporting / security advisory) at:

**https://github.com/datnguyentien2006/AegisMCP/security**

Do **not** open a public issue for a vulnerability, and do not include live credentials, production data, or third-party personal data in reports.

**What to include:**

- affected version / commit and component (layer, proxy surface, policy loader, CLI, telemetry, eval harness);
- a clear description of impact and the threat-model boundary involved (in-scope Tier-1/Tier-2 vs out-of-scope Bucket-C/semantic boundary);
- minimal reproduction steps, configuration/policy excerpt, and any sanitized logs or receipts;
- your contact details for follow-up and whether you wish to be credited.

**Triage expectations (good-faith targets):**

- acknowledgement within **3 business days**;
- initial assessment within **7 business days**;
- coordinated disclosure default **90 days** after acknowledgement, adjusted by mutual agreement for fix complexity or active exploitation.

**Supported versions in scope:** `2.1.x` (current `2.1.0`). `2.0.0` is legacy/superseded; reports for older versions are welcome but may be resolved by upgrade to `2.1.x`.

**Safe harbor:** we will not pursue action against good-faith research that follows this policy, avoids privacy violations, service disruption, and data destruction, and gives us a reasonable opportunity to fix the issue before public disclosure. Credit is offered to reporters who request it.
