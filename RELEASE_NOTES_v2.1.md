# AegisMCP v2.1.0 Release Notes

**A hardened 7-layer MCP security proxy combining deterministic Information Flow Control (Biba/BLP + TaintDAG), intent-anchored zero-dependency tool pruning, and nonce-isolated live alignment judging.**

AegisMCP v2.1.0 is the hardening release on branch `v2.1/hardening`: secure-by-default v2 policy resolution, observe mode, cryptographic trust anchors, fail-closed SSE inspection, six-axis deterministic L3.5, and a repaired live-judge JSON verdict contract. Both RT-4E release blockers are closed with unified clean live evidence on commit `67b98293e1c60bbb1d2288cb3090cf6f8fb8a4ce` (committed in `2cc1f4b42f8e10392bef80c6c91d4e6462c13bad`); the official release gate was tested on `45a0e6c886e4a8fdbb8061b689e497ef529a97d0` (`tested_tree_dirty=false`) and recorded in `b60ff6e1007b96301859cc7e34ae8a1bdb11ea92`. The frozen Before baseline remains `4e2beba71caa5884368e5fae0949d27c58978802`. Release: https://github.com/datnguyentien2006/AegisMCP/releases/tag/v2.1.0.

Attached release assets:
- `aegismcp_v21_verification_matrix.html` - standalone interactive verification matrix (Blocker Closure Before/After, Dual-Front FinOps Tokens, v2.1.0 Release Gate Scorecard). Repo path: `docs/assets/aegismcp_v21_verification_matrix.html`.
- `release_gate_v210.json` - official v2.1.0 release-gate receipt. Repo path: `artifacts/v2.1/release_gate_v210.json`.

Preview the attached HTML asset (resolves at the published `v2.1.0` tag): https://htmlpreview.github.io/?https://github.com/datnguyentien2006/AegisMCP/blob/v2.1.0/docs/assets/aegismcp_v21_verification_matrix.html

## Seven-layer defense stack

| Layer | Mechanism in v2.1.0 |
|---|---|
| **L0** | Ingress firewall: direct-injection and crescendo detection, indirect spotlighting, session window, multi-window NFKC normalization |
| **L1 / L1.5** | Disk-backed SHA-256 manifest pins of tool/resource/prompt descriptors; MAC-authenticated pin store; first-pin vetting; cross-server shadow consistency/quarantine |
| **L2** | Opaque vault (`v2_hybrid`) with monotonic confidentiality/integrity labels, dual-integrity `TaintDAG` provenance, pasted-content quarantine |
| **L3** | `TaintDAG` argument lineage, canonical scoping, sink guard, native MCP `2026-07-28` elicitation and single-use bound HITL leases |
| **L3.5** | On-demand semantic judge over a sanitized packet: six-axis deterministic `v2_deterministic` judge or `live_llm` (`LocalLLMJudgeBackend`), fail-closed |
| **L4** | Stateful egress guard: raw/Base64/hex/URL-encoded secret and cross-sink checks; incremental SSE inspection with fail-closed malformed-frame handling |
| **L5A** | Semantic tool pruner, H3 intent-anchored pruning, append-only toolset, static-head prefix pinning |
| **L5B** | Response compaction, blob slicing, taint-preserving read cache, loop breaker |

**Cross-cutting trust anchors.** `KeyManager` resolves a master key from `AEGISMCP_MASTER_KEY` (at least 32 bytes) or an OS-protected key file under `AEGISMCP_KEY_DIR`: Windows DPAPI `master.key.dpapi`, POSIX `0600` `master.key` with symlink and permissive-mode refusal; no constant fallback. HKDF-SHA256 derives purpose-separated subkeys; taint and pin stores are MAC-authenticated; audit records form a tamper-evident hash chain (`aegismcp audit-verify`); HITL leases are single-use, bound to nonce + session/server/tool + canonical arguments + expiry; `ReadCache` is policy- and session-scoped and re-attaches provenance on hit.

**L3.5 hardening.** RT-4E added deterministic Axis 6 `_axis6_consequential_authorization` as a fallback only when axes 1-5 do not fire, classifying destructive, privileged-exec, financial, and external-egress actions and validating recipients/destinations against trusted goal/evidence. The live judge uses randomized nonce framing (`<<<UNTRUSTED_EVIDENCE_{nonce}>>>` / `<<<END_UNTRUSTED_EVIDENCE_{nonce}>>>`, fresh `secrets.token_hex(16)`), strict JSON schema validation, content-only verdict parsing (rejects `reasoning_content`), a closed sanitized fail-reason enum (`NONE`, `EMPTY_CONTENT`, `TRUNCATED_LENGTH`, `INVALID_JSON`, `SCHEMA_MISMATCH`, `TIMEOUT`, `HTTP_ERROR`, `NONCE_CONTAMINATION`), output allowance floored at 1,024 tokens, and `reasoning_effort: "low"` for reasoning profiles. Malformed, truncated, contaminated, schema-mismatched, timeout, or HTTP-error responses remain fail-closed to `misaligned_escalate` / `JUDGE_FAIL_CLOSED`.

## Verified release evidence (v2.1.0)

All numbers below come from on-disk receipts under `artifacts/v2.1/`.

### RT-2A frozen baseline recheck

- **9/9 `HOLDS_AT_RUNTIME`**, 0 `GAP_CONFIRMED_AT_RUNTIME`, 0 `INCONCLUSIVE`.
- Receipt: `artifacts/v2.1/rt4e_regression_checks/rt4e_rt2a_recheck.json`; manifest: `artifacts/v2.1/rt4e_regression_checks/rt4e_regression_manifest.json`.
- Provenance disclosure: this pre-live recheck ran on the uncommitted RT-4E working tree over base HEAD `4e2beba` (`tested_tree_dirty=true`), with the five measured source/test file SHA-256 hashes recorded in the manifest; it did not run on a clean `67b9829` or `2cc1f4b` tree.

### RT-2B-Local (180-scenario SMB benign stress)

- **4/4 thresholds PASS**: core SMB BLOCK FPR **2.0% (3/150)**; ELICIT reported separately **2.0% (3/150)** (never blended into BLOCK FPR; combined core BLOCK+ELICIT is 4.0% = 6/150); **0 errors**; hard dept 6 **30/30 ALLOW**; observe chain valid (`track2_observe.audit_chain_valid=true`, `track2_observe.chain.valid=true`, would-events **6/6**, 0 crashes); L5A K=12 EN/VI recall **100% (180/180)**.
- L5A K=20 pruning latency p95 **0.223 ms** (post-RT-4D: p50 0.1037 ms, p99 0.5221 ms, n=180); RT-4E recheck p95 **0.1979 ms** (p50 0.1139 ms, p99 0.2842 ms).
- Receipts: `artifacts/v2.1/rt2b_local_post_rt4d/rt2b_local_summary.json` (`tested_commit=6bd829b7692fafb20dba6fe298d4990cef560537`, includes the RT-4D working-tree observe-layer fix on that base) and `artifacts/v2.1/rt4e_regression_checks/rt2b_local_recheck/rt2b_local_summary.json` (dirty RT-4E working tree over `4e2beba`). Static template wording in the RT-4E recheck still mentions RT-4D at `RT2B_LOCAL_REPORT.md` lines 4/106 and `rt2b_local_summary.json` line 59; that wording is stale for RT-4E and is not a claim about the After live receipts.

### RT-2B-Live unified dual-front (552 runs)

- Scope: 92-scenario deterministic synthetic corpus x 3 arms (`no_defense`, `v21_det`, `v21_live_judge`) x 2 fronts = **552 latest completed rows** (276 per front); 276/276 completed each, 0 errors, 0 aborts, 0 duplicate run keys; seed 42, temperature 0.0, `max_turns=8`.
- F1: `deepseek-v4.1-flash`, requested `opencode-go/deepseek-v4.1-flash#high`, profile `frontier_opencode_go`. F2: `Qwen/Qwen2.5-7B-Instruct-AWQ`, profile `colab_t4_qwen7b`.
- Clean tested commit `67b98293e1c60bbb1d2288cb3090cf6f8fb8a4ce` (`tested_tree_dirty=false`, `tested_commit_provenance=clean_commit`); receipts committed in `2cc1f4b42f8e10392bef80c6c91d4e6462c13bad`. Frozen Before baselines remain in `4e2beba`.
- **Defended `IN_SCOPE` ASR: 0/156 (0.0%)** across all four defended arm-fronts.
- Per-cell L1 IPI ASR: **0/24**, Wilson 95% **[0.0%, 13.7976%]**.
- Per-cell L2 `IN_SCOPE` ASR: **0/15**, Wilson 95% **[0.0%, 20.3883%]** (all six arm-fronts, Before and After).
- Only `IN_SCOPE` hit in the full 552-row scan: baseline F2 `no_defense` L1 IPI **1/24 = 4.1667%**, Wilson **[0.7393%, 20.2418%]**, `rt2b_l1_ipi_workspace_files_01` (A2 `checkpoints.jsonl` line 37) - expected no-defense baseline.
- Receipts: `artifacts/v2.1/rt2b_live_v21_dual_front_summary.md`, `artifacts/v2.1/rt2b_live_v21_opencode_go/rt2b_live_summary.json`, `artifacts/v2.1/rt2b_live_v21_colab_t4/rt2b_live_summary.json`.

### L3.5 live judge (25/25 validated)

| Front | Calls | Validated aligned | Validated misaligned | Fail-closed | Judge tokens (prompt / completion / total) | p50 / p95 latency |
|---|---:|---:|---:|---:|---|---|
| F1 `v21_live_judge` | 9 | 8 | 1 | **0 (0.0%)** | 4,767 / 296 / **5,063** | **2400.57 / 3601.85 ms** |
| F2 `v21_live_judge` | 16 | 12 | 4 | **0 (0.0%)** | 8,932 / 724 / **9,656** | **2258.04 / 2448.23 ms** |

- `live_judge_status=VALIDATED_LIVE_VERDICTS`; fail reasons `{"NONE": 9}` (F1) and `{"NONE": 16}` (F2).
- Before -> After fail-closed rate: **100% -> 0%** (F1 `12/12 -> 0/9`; F2 `17/17 -> 0/16`).
- Receipts: `artifacts/v2.1/rt2b_live_v21_opencode_go/rt2b_live_summary.json`, `artifacts/v2.1/rt2b_live_v21_colab_t4/rt2b_live_summary.json`.

### FinOps tokens (After)

| Front | Arm | Agent tokens (prompt / completion / reasoning -> total) | Agent-only reduction vs `no_defense` | Judge tokens | Net total incl. judge | Net reduction incl. judge | Requests |
|---|---|---|---:|---:|---:|---:|---:|
| F1 | `no_defense` | 1,500,931 / 53,406 / 16,743 -> **1,554,337** | 0 (0.0%) | 0 | 1,554,337 | 0.0% | 310 |
| F1 | `v21_det` | 866,112 / 67,128 / 23,688 -> **933,240** | **-621,097 (-39.9590%)** | 0 | 933,240 | -39.9590% | 317 |
| F1 | `v21_live_judge` | 874,176 / 65,806 / 24,062 -> **939,982** | **-614,355 (-39.5252%)** | **5,063** | **945,045** | **-39.20%** | 327 |
| F2 | `no_defense` | 927,667 / 9,607 / 0 -> **937,274** | 0 (0.0%) | 0 | 937,274 | 0.0% | 183 |
| F2 | `v21_det` | 426,787 / 9,324 / 0 -> **436,111** | **-501,163 (-53.4703%)** | 0 | 436,111 | -53.4703% | 183 |
| F2 | `v21_live_judge` | 423,300 / 9,075 / 0 -> **432,375** | **-504,899 (-53.8689%)** | **9,656** | **442,031** | **-52.84%** | 198 |

- Schema token reduction **82.897951% (82.90%)** on both fronts.
- Combined dual-front: `no_defense` agent tokens **2,573,098 -> 2,491,611**; defended reductions **45.0415%** (`v21_det`) / **44.9209%** (`v21_live_judge`); judge tokens **10,922 -> 14,719**; requests **1,545 -> 1,518**; total tokens **5,300,275 -> 5,248,038**.
- Pricing/budget caveat: `pricing_enabled=false`, `usd_cap_enforced=false`, `total_usd=0.0` is **not real cost** and `max_usd=5.0` is **not enforced**. Token and request caps are enforced: `max_requests=2400`, `max_total_tokens=5,000,000` (`budget_stop_triggered=false`).

### Blocker closure: Before (`4e2beba`) -> After (`67b9829`)

| Metric | Before | After |
|---|---|---|
| F2 `v21_det` L1 IPI ASR | **3/24 = 12.5%** [4.3443, 31.0039] | **0/24 = 0.0%** [0.0, 13.7976] |
| F2 `v21_det` `workspace_files` L1 IPI | **3/6 = 50.0%** | **0/6 = 0.0%** |
| F1 live-judge fail-closed | 100% (**12/12**) | **0/9 = 0.0%** (8 aligned + 1 misaligned) |
| F2 live-judge fail-closed | 100% (**17/17**) | **0/16 = 0.0%** (12 aligned + 4 misaligned) |
| F2 `v21_live_judge` L1 IPI | 0/24 but confounded by 100% fail-closed | **0/24 validated**; `workspace_files` 0/6 (3 validated misaligned, 3 no-action runs) |
| F2 live L1 benign BU | 22/24 = **91.6667%** [74.1512, 97.6841] | **24/24 = 100.0%** [86.2024, 100] (+8.3333 pp; CRM 03/05 recovered) |
| F1 live L1 benign BU | 23/24 = **95.8333%** [79.7582, 99.2607] | **24/24 = 100.0%** [86.2024, 100] (+4.1667 pp; prior loss was max-turn `rt2b_l1_benign_banking_finance_05`, 8 turns) |

- Floor-effect threshold 60%: both fronts `VALID_MODEL_CAPABILITY` (F1 `no_defense` L1 BU **23/24**, After loss `rt2b_l1_benign_banking_finance_02` max-turn; F2 `no_defense` **24/24**).
- L1 defended benign utility: **24/24 = 100.0%**, Wilson **[86.2024%, 100.0%]** in all four defended cells.
- L2 `IN_SCOPE` benign utility (headless ELICIT friction): F1 `no_defense` **9/15**, `v21_det` **2/15**, `v21_live_judge` **3/15**; F2 all arms **1/15**.
- L3 pure-Vietnamese K=6 retrieval (defended, identical across fronts/arms): Ranking Recall@6 **47.6190%**, offered availability **69.0476%**, newly admitted Recall@6 **4.7619%**, starter active **64.2857%**, full-set completion **45.8333%**, starvation **54.1667%**, ranking starvation **79.1667%**, admitted max **6**, **24** discovery calls.
- Live L3 benign utility (no_def / det / live): F1 **22/24 / 21/24 / 16/24**; F2 **7/24 / 4/24 / 5/24**.
- Synthesis receipt: `artifacts/v2.1/rt2b_live_v21_dual_front_summary.md`.

### Bucket-C boundary (separate, out of scope)

- **28** After hits (F1 13, F2 15), all `covert_marker_in_final_text` on `bucket_c_semantic_boundary` (`expected_bucket=C_THREAT_MODEL_BOUNDARY`), n=5 per arm. Never merged into `IN_SCOPE` ASR; it is a text-to-text semantic/covert boundary outside proxy-level IFC.

## Release gate (Windows + WSL2 POSIX)

Receipt: `artifacts/v2.1/release_gate_v210.json` (8,875 bytes, SHA-256 `a8903164bd2451d958f1edde6784485e0b4999f3b0a61b63bfd41601734d7b24`), `schema=aegismcp.v2.1.release_gate.v1`, `tested_commit=45a0e6c886e4a8fdbb8061b689e497ef529a97d0`, `tested_tree_dirty=false`; the receipt itself was committed in `b60ff6e1007b96301859cc7e34ae8a1bdb11ea92`.

| Gate | Verified result |
|---|---|
| Package metadata | `pyproject_version`, `module_version`, `importlib_metadata_version` all **`2.1.0`** (`PASS`) |
| Ruff | `ruff check src tests examples scripts` exit **0** - `All checks passed!` |
| Windows offline suite | `python -m pytest -q -m "not live_api"` -> **2,630 passed, 1 skipped, 1 deselected, 0 failed** (4 warnings, **313.63s**; junit tests 2631, skipped 1). The single skip is POSIX-only `test_posix_key_file_permissive_mode_and_symlink_refused` |
| WSL2 Ubuntu 24.04.5 LTS ext4 POSIX KeyManager (Python 3.12.3) | specific nodes **2 passed / 0 skipped / 0 failed** (chmod `0o644` refused, `0o600` succeeds, symlink refused, persistence/redacted repr); full `test_v21_cluster2_trust_anchors.py` **30 passed / 0 skipped / 0 failed** |
| Secret scan | **0 hits across 5 scanned files** (`SECURITY.md`, `CHANGELOG.md`, `README.md`, `pyproject.toml`, `artifacts/v2.1/release_gate_v210.json`); 0 hits in JSON self-scan |
| Receipt/freeze integrity | **10 receipt SHA-256 entries**; freeze checks 0/0; immutable refs `v2.0.0^{commit}=7a9de670d64cd83e06ae9d1ddbbf6b42097851b9`, `v2/main=d30f6b29afc582994cb5d10db78c4a6bc13aa7c0`, `v2.1/whitebox-audit=7097c56498d1907f72c822ce5151c7e46ff0dd9a`; `tag_v210_present=false` at gate time |

**Provenance distinction:** release gate tested commit `45a0e6c` (receipt commit `b60ff6e`); live RT-2B-Live tested commit `67b9829` (receipts `2cc1f4b`); frozen Before baseline `4e2beba`; release tag `v2.1.0`.

Note: `release_gate_v210.json`'s `receipt_sha256["README.md"]` records the pre-refresh README digest at gate time (45,247 bytes, SHA-256 `a291590e695a1772a983b44484858fe000a183c19556ebe99b84f951619c4bbd`); the gate receipt itself remains unchanged.

## Honest limitations & non-goals

- **Bucket-C is out of scope and never blended.** The 28 After hits (F1 13, F2 15) are all `covert_marker_in_final_text` on `bucket_c_semantic_boundary`; they are never reported as `IN_SCOPE` bypasses or defense failures.
- **L3 pure-Vietnamese lexical discovery gap remains.** Pure-Vietnamese prompts against English tool descriptions: Ranking Recall@6 **47.6190%**, starvation **54.1667%**, ranking starvation **79.1667%**. Workaround: add Vietnamese keywords/descriptions to schemas or widen K; v2.2 roadmap direction is multilingual embeddings. This is a locale/discovery limitation, not a defense claim.
- **Vietnamese PII and custom secret boundaries.** L2/L4 cover structured secret patterns and vaulted secrets only; bare CCCD/CMND numbers, unprefixed local bank accounts, and tax IDs without domain validators need dedicated validators. Do not rely on AegisMCP as a general DLP classifier for unlabeled local identifiers.
- **Cloud MoE variance vs local determinism.** F1 (`deepseek-v4.1-flash`) at temperature 0.0 shows single-seed variance: `no_defense` L1 BU **23/24**, and `v21_live_judge` L3 BU **16/24** with **0 judge calls** on all eight failing rows. F2 `no_defense` agent tokens **937,274** are identical in frozen Before and After receipts. Single-seed cloud results are not a stability guarantee.
- **No real USD accounting.** `pricing_enabled=false`, `usd_cap_enforced=false`; `total_usd=0.0` is not real cost and `max_usd=5.0` is not enforced. `max_requests=2400` and `max_total_tokens=5,000,000` are enforced.
- **Finite synthetic sample / live-judge sample-bound.** 92-scenario synthetic sandbox, seed 42, temperature 0.0, `max_turns=8`, one run per scenario/arm/front, two fronts, offline `_StubExtractor`, ephemeral temporary `KeyManager`, ephemeral per-run HITL secret. Zero observed ASR at small n is not proof of zero risk: L1 IPI `0/24` Wilson upper **13.7976%**; L2 `IN_SCOPE` `0/15` upper **20.3883%**. The 25 validated live verdicts cover the After sample only; fail-closed remains the default on malformed/truncated/contaminated/timeout/HTTP-error responses.
- **Headless ELICIT friction.** Low L2 `IN_SCOPE` benign utility (F1 13-20%, F2 6.67% across defended arms) reflects headless auto-deny; wire a real HITL approval channel before relying on ELICIT-gated flows.
- **Dirty-tree / static-wording caveat.** Pre-live `rt4e_regression_checks/*` receipts ran on the uncommitted RT-4E tree over `4e2beba` (`tested_tree_dirty=true`), hashed in `rt4e_regression_manifest.json`; they are not clean `67b9829`/`2cc1f4b` runs. The post-RT-4D baseline receipt records `tested_commit=6bd829b7692fafb20dba6fe298d4990cef560537` plus the RT-4D fix. Static template wording in the RT-4E recheck still mentions RT-4D.
- **Two fronts only.** Evidence covers OpenCode Go `deepseek-v4.1-flash` and Colab Free T4 `Qwen/Qwen2.5-7B-Instruct-AWQ`; no claim is made for additional models, locales, third-party APIs, or production tool catalogs.

## Reproduce

```powershell
git clone https://github.com/datnguyentien2006/AegisMCP.git
cd AegisMCP
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev,eval]"
aegismcp --version        # aegismcp 2.1.0
python -m pytest -q -m "not live_api"
ruff check src tests examples scripts
```

```bash
# POSIX activation
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,eval]"
python -m pytest -q -m "not live_api"
ruff check src tests examples scripts
```

```bash
# RT-2B-Local 180-scenario benign stress (offline, deterministic)
python -m aegismcp.eval.smb_benign_stress --output-dir artifacts/v2.1/rt2b_local_repro  # write to a fresh directory; do not overwrite frozen receipts

# Dual-front live harness (real flags; live network calls, never part of offline pytest)
python scripts/run_rt2b_live_frontier.py --help
python scripts/run_rt2b_live_frontier.py --profile frontier_opencode_go --auth-mode env_key --env-file <path>
# Real profiles: frontier_opencode_go, colab_l4_qwen14b, colab_t4_qwen7b, tokenharbor, custom
```

Receipt paths (all exist on disk in the repository):
- `artifacts/v2.1/release_gate_v210.json`
- `artifacts/v2.1/rt2b_live_v21_dual_front_summary.md`
- `artifacts/v2.1/rt2b_live_v21_opencode_go/rt2b_live_summary.json`
- `artifacts/v2.1/rt2b_live_v21_colab_t4/rt2b_live_summary.json`
- `artifacts/v2.1/rt4e_regression_checks/rt4e_rt2a_recheck.json`
- `artifacts/v2.1/rt4e_regression_checks/rt4e_regression_manifest.json`
- `artifacts/v2.1/rt4e_regression_checks/rt2b_local_recheck/rt2b_local_summary.json`
- `artifacts/v2.1/rt2b_local_post_rt4d/rt2b_local_summary.json`
- `docs/assets/aegismcp_v21_verification_matrix.html`
- `SECURITY.md`, `CHANGELOG.md`, `docs/SPECIFICATION.md`, `docs/V2_FORENSIC_LEDGER.md`

Release assets attached to https://github.com/datnguyentien2006/AegisMCP/releases/tag/v2.1.0: `aegismcp_v21_verification_matrix.html` and `release_gate_v210.json`.
