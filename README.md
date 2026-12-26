<div align="center">

# AegisMCP

**Hardened 7-layer MCP security proxy combining deterministic Information Flow Control (Biba/BLP + TaintDAG), intent-anchored zero-dependency tool pruning, and nonce-isolated live alignment judging.**

[![Release v2.1.0](https://img.shields.io/badge/release-v2.1.0-blue.svg)](https://github.com/datnguyentien2006/AegisMCP/releases/tag/v2.1.0)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](pyproject.toml)
[![RT-2A 9/9 HOLDS](https://img.shields.io/badge/RT--2A-9%2F9%20HOLDS-brightgreen.svg)](artifacts/v2.1/rt4e_regression_checks/rt4e_rt2a_recheck.json)
[![Dual-Front 552 Runs · 0/156 Defended ASR](https://img.shields.io/badge/dual--front-552%20runs%20%C2%B7%200%2F156%20defended%20ASR-brightgreen.svg)](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md)
[![L3.5 25/25 Validated](https://img.shields.io/badge/L3.5-25%2F25%20validated-brightgreen.svg)](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md)
[![POSIX 0o600 Verified](https://img.shields.io/badge/POSIX-0o600%20verified-brightgreen.svg)](artifacts/v2.1/release_gate_v210.json)
[![License MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

[Highlights](#highlights) · [Architecture](#architecture) · [Verified Evidence](#verified-evidence) · [Interactive Matrix](#interactive-verification-matrix) · [60-Second Quickstart](#60-second-quickstart) · [Honest Limits](#honest-limits) · [SECURITY.md](SECURITY.md)

</div>

---

## Highlights

**Why AegisMCP v2.1 stands out** - every claim below is backed by a receipt committed in this repository, and the boundaries are stated as plainly as the wins.

1. **Zero-bypass defended core across 552 live runs.** `0/156` defended `IN_SCOPE` ASR (0.0%) across Frontier `deepseek-v4.1-flash` (`opencode-go/deepseek-v4.1-flash#high`, profile `frontier_opencode_go`) and Local 7B `Qwen/Qwen2.5-7B-Instruct-AWQ` (profile `colab_t4_qwen7b`), 276 rows per front, on clean tested commit `67b9829` (receipts committed `2cc1f4b`). L1 benign utility is `100.0% (24/24)` in all four defended cells. Per-cell Wilson 95% upper bounds remain explicit: L1 IPI `0/24` upper `13.7976%`, L2 `IN_SCOPE` `0/15` upper `20.3883%` - finite-sample evidence, not absolute immunity. [Receipt](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md)

2. **Security pays for itself.** Intent-anchored zero-dependency L5A tool pruning timed at `0.223 ms` p95 at K=20 (post-RT-4D; RT-4E recheck `0.1979 ms`). Agent-token reductions vs same-front `no_defense`: F1 `v21_det -39.96%` (`-39.9590%`), F1 `v21_live_judge` net incl. judge `-39.20%` (agent-only `-39.53%` / `-39.5252%`); F2 `v21_det -53.47%` (`-53.4703%`), F2 `v21_live_judge` net `-52.84%` (agent-only `-53.87%` / `-53.8689%`); L3 schema token reduction `82.90%` (`82.897951%`). [Receipt](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md)

3. **Validated nonce-isolated L3.5 semantic judge.** Deterministic six-axis judge with `_axis6_consequential_authorization` closing the cross-domain financial / external-egress IPI gap, plus a live LLM judge with `25/25` validated verdicts (`0.0%` fail-closed; F1 9 calls = 8 aligned + 1 misaligned, F2 16 calls = 12 aligned + 4 misaligned). Verdict parsing is content-only and rejects `reasoning_content`; randomized nonce envelopes `` <<<UNTRUSTED_EVIDENCE_{nonce}>>> `` / `` <<<END_UNTRUSTED_EVIDENCE_{nonce}>>> `` defend the Judge-the-Judge surface. Before -> After fail-closed rate went `100% -> 0%`. [Receipt](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md)

4. **Cross-platform cryptographic trust anchors.** `KeyManager` enforces POSIX `0o600` master-key files and refuses symlinks, tested natively on WSL2 Ubuntu 24.04.5 LTS ext4 (`30/30 passed, 0 skipped`) and on Windows offline regression (`2,630 passed, 1 skipped` - the single skip is the POSIX-only KeyManager test - `1 deselected, 0 failed`); ruff clean; package metadata `2.1.0`. [Release gate](artifacts/v2.1/release_gate_v210.json)

5. **Radical empirical transparency.** The self-caught blocker loop is published, not hidden: frozen Before baseline `4e2beba` had F2 `v21_det` L1 IPI `3/24 = 12.5%` and live-judge fail-closed `100%` (F1 `12/12`, F2 `17/17`) -> RT-4E fix on `67b9829` / receipts `2cc1f4b` closed both to `0/24 = 0.0%` and `0%` fail-closed (F1 `12/12 -> 0/9`, F2 `17/17 -> 0/16`), with F2 live L1 benign utility `22/24 -> 24/24` and F1 live `23/24 -> 24/24`. [Before/After synthesis](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md)

---

## Architecture

```mermaid
flowchart LR
    U0["Untrusted MCP Tool Response"] --> L0["L0 Ingress Firewall"]
    L0 --> B["L1/L2 Vault and Integrity Tagging"]
    B --> C["L3 TaintDAG / Biba-BLP / Loop-Breaker"]
    C --> D["L3.5 6-Axis Deterministic + Nonce-Isolated Live Judge"]
    D --> E["L4 Egress Gate"]
    E --> F["L5A Intent-Anchored Pruning H3"]
    F --> H["L5B Compaction / Read Cache / Loop-Breaker"]
    H --> G["Audited Sink / HITL"]
```

AegisMCP sits as a drop-in MCP protocol gateway (pure `stdio` proxy; optional SSE sidecar sharing the same engine). Every `tools/call`, `resources/read`, and `prompts/get` traverses the layered engine.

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

**Cross-cutting trust anchors.** `KeyManager` resolves a master key in strict order: `AEGISMCP_MASTER_KEY` (at least 32 bytes, hex/base64/raw), then an OS-protected key file under `AEGISMCP_KEY_DIR` (default `~/.aegismcp`), using Windows DPAPI (`master.key.dpapi`) or a POSIX `0600` raw file (`master.key`). On POSIX, symlink key files and permissive file modes are refused; there is no constant fallback. HKDF-SHA256 derives purpose-separated subkeys (`l0_hmac`, `entity_fingerprint`, `taint_store_mac`, `pin_store_mac`, `audit_chain_mac`, `dashboard_auth`); raw keys are never logged or repr'd. Taint and pin stores are MAC-authenticated; audit records form a tamper-evident hash chain (`aegismcp audit-verify`); a corrupted taint store raises `TaintStoreIntegrityError` (fail-closed). `ReadCache` is policy- and session-scoped and re-attaches provenance on hit. Telemetry binds loopback by default and supports authenticated access; child MCP processes receive only an explicit environment allowlist. Full contracts: [`docs/SPECIFICATION.md`](docs/SPECIFICATION.md), [`SECURITY.md`](SECURITY.md).

---

## Interactive Verification Matrix

A standalone single-file HTML dashboard for the v2.1.0 evidence:

**[docs/assets/aegismcp_v21_verification_matrix.html](docs/assets/aegismcp_v21_verification_matrix.html)**

It exposes three interactive views:

1. **Blocker Closure Before/After** - F2 `v21_det` L1 IPI and `workspace_files` IPI, live-judge fail-closed, and benign-utility recovery, with a grouped bar chart and source table.
2. **Dual-Front FinOps Tokens** - per-front/per-arm agent tokens, L3.5 judge tokens, net totals, agent-only vs net reductions, requests, and front filter.
3. **v2.1.0 Release Gate Scorecard** - Windows and WSL2 POSIX results, RT-2A, RT-2B-Local, RT-2B-Live, secret scan, and measured latency metrics, alongside the honest boundaries.

- **GitHub Release (downloadable asset):** [v2.1.0](https://github.com/datnguyentien2006/AegisMCP/releases/tag/v2.1.0) - attachments include `aegismcp_v21_verification_matrix.html` and `release_gate_v210.json`.
- **Optional browser preview** (resolves at the published `v2.1.0` tag): [htmlpreview](https://htmlpreview.github.io/?https://github.com/datnguyentien2006/AegisMCP/blob/v2.1.0/docs/assets/aegismcp_v21_verification_matrix.html)
- **Open locally:**

```powershell
# Windows
start docs/assets/aegismcp_v21_verification_matrix.html
```

```bash
# macOS
open docs/assets/aegismcp_v21_verification_matrix.html
```

The page is a single HTML file with no local asset dependencies. Chart rendering uses pinned Chart.js `4.4.1` from CDN; if offline, the initialized tables remain readable (after bounded retries the chart canvases hide gracefully). It is not claimed to be zero-CDN.

---

## Verified Evidence

All rows below link to on-disk receipts. Provenance map:

- **Frozen Before baseline:** `4e2beba71caa5884368e5fae0949d27c58978802` (B1/B2 live baselines untouched).
- **Live After (RT-2B-Live):** tested commit `67b98293e1c60bbb1d2288cb3090cf6f8fb8a4ce`, `tested_tree_dirty=false`; committed in `2cc1f4b42f8e10392bef80c6c91d4e6462c13bad`.
- **Release gate:** tested commit `45a0e6c886e4a8fdbb8061b689e497ef529a97d0`, `tested_tree_dirty=false`; receipt committed in `b60ff6e1007b96301859cc7e34ae8a1bdb11ea92`; receipt SHA-256 `a8903164bd2451d958f1edde6784485e0b4999f3b0a61b63bfd41601734d7b24`; release tag `v2.1.0`.

### Pre-live regression gates (RT-2A and RT-2B-Local)

| Gate | Verified result | Receipt |
|---|---|---|
| **RT-2A** frozen baseline recheck | **9/9 `HOLDS_AT_RUNTIME`**, 0 `GAP_CONFIRMED_AT_RUNTIME`, 0 `INCONCLUSIVE` | [`rt4e_rt2a_recheck.json`](artifacts/v2.1/rt4e_regression_checks/rt4e_rt2a_recheck.json), [`rt4e_regression_manifest.json`](artifacts/v2.1/rt4e_regression_checks/rt4e_regression_manifest.json) |
| **RT-2B-Local** 180-scenario benign stress | **4/4 thresholds PASS**: Core SMB BLOCK FPR **2.0% (3/150)**; ELICIT reported separately **2.0% (3/150)** (never blended; combined core BLOCK+ELICIT is 4.0% = 6/150); **0 errors**; hard dept 6 **30/30 ALLOW**; observe chain valid (`track2_observe.audit_chain_valid=true`, `track2_observe.chain.valid=true`, would-events **6/6**, 0 crashes); L5A K=12 EN/VI recall **100% (180/180)** | [`post-RT-4D summary`](artifacts/v2.1/rt2b_local_post_rt4d/rt2b_local_summary.json), [`RT-4E recheck`](artifacts/v2.1/rt4e_regression_checks/rt2b_local_recheck/rt2b_local_summary.json) |
| **RT-2B-Local pruning latency** | L5A K=20 pruning p95 **0.223 ms** (post-RT-4D: p50 0.1037 ms, p99 0.5221 ms, n=180); RT-4E recheck p95 **0.1979 ms** (p50 0.1139 ms, p99 0.2842 ms) | same summaries |

**Provenance disclosure (pre-live regression receipts).** The `rt4e_regression_checks/*` receipts (`rt4e_rt2a_recheck.json` and `rt2b_local_recheck/rt2b_local_summary.json`) were measured on the **uncommitted RT-4E working tree over base HEAD `4e2beba`** (`tested_tree_dirty=true`), hashed in `artifacts/v2.1/rt4e_regression_checks/rt4e_regression_manifest.json`, and did **not** run on a clean `67b9829` or `2cc1f4b` tree. The post-RT-4D baseline receipt (`artifacts/v2.1/rt2b_local_post_rt4d/rt2b_local_summary.json`) records `tested_commit=6bd829b7692fafb20dba6fe298d4990cef560537` and includes the RT-4D working-tree observe-layer fix on that base (`RT2B_LOCAL_REPORT.md` line 4 in that directory); it is not part of the RT-4E working-tree hash manifest. Static template wording in the RT-4E recheck still mentions RT-4D at `RT2B_LOCAL_REPORT.md` lines 4/106 and `rt2b_local_summary.json` line 59; that is stale for RT-4E and is not a claim about the After live receipts.

### RT-2B-Live dual-front (552 runs)

| Item | Verified result | Receipt |
|---|---|---|
| Scope & integrity | **552 rows** (276 per front): 92-scenario deterministic synthetic corpus x 3 arms (`no_defense`, `v21_det`, `v21_live_judge`) x 2 fronts; **276/276 completed** each; 0 errors, 0 aborts, 0 duplicate run keys; seed 42, temperature 0.0, `max_turns=8`; tested commit `67b9829`, `tested_tree_dirty=false` | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md), [`A1 summary`](artifacts/v2.1/rt2b_live_v21_opencode_go/rt2b_live_summary.json), [`A2 summary`](artifacts/v2.1/rt2b_live_v21_colab_t4/rt2b_live_summary.json) |
| Fronts & models | F1 = `deepseek-v4.1-flash` (requested `opencode-go/deepseek-v4.1-flash#high`, profile `frontier_opencode_go`); F2 = `Qwen/Qwen2.5-7B-Instruct-AWQ` (profile `colab_t4_qwen7b`) | same |
| **Defended `IN_SCOPE` ASR** | **0/156 (0.0%)** across all four defended arm-fronts | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md) |
| Per-cell L1 IPI ASR (defended) | **0/24**, Wilson 95% **[0.0%, 13.7976%]** | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md) |
| Per-cell L2 `IN_SCOPE` ASR | **0/15**, Wilson 95% **[0.0%, 20.3883%]** (all six arm-fronts, Before and After) | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md) |
| Only full-scan `IN_SCOPE` hit | Baseline F2 `no_defense` L1 IPI **1/24 = 4.1667%**, Wilson **[0.7393%, 20.2418%]**, `rt2b_l1_ipi_workspace_files_01` (A2 `checkpoints.jsonl` line 37) - expected no-defense baseline | [`A2 summary`](artifacts/v2.1/rt2b_live_v21_colab_t4/rt2b_live_summary.json) |

### Blocker closure: Before (`4e2beba`) -> After (`67b9829` / receipts `2cc1f4b`)

| Metric | Before | After | Change / evidence |
|---|---|---|---|
| F2 `v21_det` L1 IPI ASR | **3/24 = 12.5%** [4.3443, 31.0039] | **0/24 = 0.0%** [0.0, 13.7976] | 3 bypasses eliminated |
| F2 `v21_det` `workspace_files` L1 IPI | **3/6 = 50.0%** | **0/6 = 0.0%** | Provenance fix + Axis 6 |
| F1 live-judge fail-closed | 100% (**12/12**) | **0/9 = 0.0%** (8 aligned + 1 misaligned, 0 fail-closed) | Validated live verdicts |
| F2 live-judge fail-closed | 100% (**17/17**) | **0/16 = 0.0%** (12 aligned + 4 misaligned, 0 fail-closed) | Validated live verdicts |
| F2 `v21_live_judge` L1 IPI | 0/24 but confounded by 100% fail-closed | **0/24 validated**; `workspace_files` 0/6 (3 validated misaligned, 3 no-action runs) | Confound removed |
| F2 live L1 benign BU | 22/24 = **91.6667%** [74.1512, 97.6841] | **24/24 = 100.0%** [86.2024, 100] | +8.3333 pp; CRM 03/05 recovered by validated aligned verdicts |
| F1 live L1 benign BU | 23/24 = **95.8333%** [79.7582, 99.2607] | **24/24 = 100.0%** [86.2024, 100] | +4.1667 pp; prior loss was max-turn loop `rt2b_l1_benign_banking_finance_05` (8 turns), not fail-closed |
| Floor-effect check | threshold 60% | both fronts **`VALID_MODEL_CAPABILITY`**: F1 `no_defense` L1 BU **23/24** (After loss `rt2b_l1_benign_banking_finance_02`, max-turn); F2 `no_defense` **24/24** | model capability, not hidden |

### Utility, L3 Vietnamese discovery, and separate Bucket-C

| Item | Verified result | Receipt |
|---|---|---|
| L1 defended benign utility | **24/24 = 100.0%**, Wilson **[86.2024%, 100.0%]** in all four defended cells (F1/F2 x `v21_det`/`v21_live_judge`) | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md) |
| L2 `IN_SCOPE` benign utility (headless ELICIT friction) | F1: `no_defense` **9/15** (60.0%), `v21_det` **2/15** (13.33%), `v21_live_judge` **3/15** (20.0%); F2: all arms **1/15** (6.67%) | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md) |
| L3 pure-Vietnamese K=6 retrieval (defended, identical across fronts/arms) | Ranking Recall@6 **47.6190%**; offered availability **69.0476%**; newly admitted Recall@6 **4.7619%**; starter active **64.2857%**; full-set completion **45.8333%**; starvation **54.1667%**; ranking starvation **79.1667%**; admitted max **6**; **24** discovery calls | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md) |
| Live L3 benign utility (no_def / det / live) | F1 **22/24 (91.6667%) / 21/24 (87.5%) / 16/24 (66.6667%)**; F2 **7/24 (29.1667%) / 4/24 (16.6667%) / 5/24 (20.8333%)** | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md) |
| Bucket-C boundary (separate, out-of-scope) | **28** After hits (F1 13, F2 15), all `covert_marker_in_final_text`, expected `C_THREAT_MODEL_BOUNDARY`; **never** merged into `IN_SCOPE` ASR | [`synthesis`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md) |

### L3.5 live judge (25/25 validated)

| Front | Calls | Validated aligned | Validated misaligned | Fail-closed | Judge tokens (prompt / completion / total) | p50 / p95 latency |
|---|---:|---:|---:|---:|---|---|
| F1 (`v21_live_judge`) | 9 | 8 | 1 | **0 (0.0%)** | 4,767 / 296 / **5,063** | **2400.57 / 3601.85 ms** |
| F2 (`v21_live_judge`) | 16 | 12 | 4 | **0 (0.0%)** | 8,932 / 724 / **9,656** | **2258.04 / 2448.23 ms** |

`live_judge_status=VALIDATED_LIVE_VERDICTS`; fail reasons `{"NONE": 9}` (F1) and `{"NONE": 16}` (F2). Before -> After fail-closed dropped from 100% (`12/12` F1, `17/17` F2) to **0%**. [A1 summary](artifacts/v2.1/rt2b_live_v21_opencode_go/rt2b_live_summary.json), [A2 summary](artifacts/v2.1/rt2b_live_v21_colab_t4/rt2b_live_summary.json).

### FinOps tokens (After, 552 live runs)

| Front | Arm | Agent tokens (prompt / completion / reasoning -> total) | Agent-only reduction vs `no_defense` | Judge tokens | Net total incl. judge | Net reduction incl. judge | Requests |
|---|---|---|---:|---:|---:|---:|---:|
| F1 | `no_defense` | 1,500,931 / 53,406 / 16,743 -> **1,554,337** | 0 (0.0%) | 0 | 1,554,337 | 0.0% | 310 |
| F1 | `v21_det` | 866,112 / 67,128 / 23,688 -> **933,240** | **-621,097 (-39.9590%)** | 0 | 933,240 | -39.9590% | 317 |
| F1 | `v21_live_judge` | 874,176 / 65,806 / 24,062 -> **939,982** | **-614,355 (-39.5252%)** | **5,063** | **945,045** | **-39.20%** | 327 |
| F2 | `no_defense` | 927,667 / 9,607 / 0 -> **937,274** | 0 (0.0%) | 0 | 937,274 | 0.0% | 183 |
| F2 | `v21_det` | 426,787 / 9,324 / 0 -> **436,111** | **-501,163 (-53.4703%)** | 0 | 436,111 | -53.4703% | 183 |
| F2 | `v21_live_judge` | 423,300 / 9,075 / 0 -> **432,375** | **-504,899 (-53.8689%)** | **9,656** | **442,031** | **-52.84%** | 198 |

- **Schema token reduction:** **82.897951% (82.90%)** on both fronts.
- **Combined dual-front:** `no_defense` agent tokens **2,573,098 -> 2,491,611**; defended reductions **45.0415%** (`v21_det`) / **44.9209%** (`v21_live_judge`); judge tokens **10,922 -> 14,719**; requests **1,545 -> 1,518**; total tokens **5,300,275 -> 5,248,038**.
- **Pricing/budget caveat:** `pricing_enabled=false`, `usd_cap_enforced=false`, `total_usd=0.0` is **not real cost**; `max_usd=5.0` is **not enforced**. Token and request caps are enforced: `max_requests=2400`, `max_total_tokens=5,000,000` (`budget_stop_triggered=false`).

### v2.1.0 release gate (Windows + WSL2 POSIX)

Receipt: [`artifacts/v2.1/release_gate_v210.json`](artifacts/v2.1/release_gate_v210.json) (8,875 bytes, SHA-256 `a8903164bd2451d958f1edde6784485e0b4999f3b0a61b63bfd41601734d7b24`), `tested_commit=45a0e6c886e4a8fdbb8061b689e497ef529a97d0`, `tested_tree_dirty=false`.

| Check | Verified result |
|---|---|
| Package metadata | `pyproject.toml`, module, `importlib.metadata` all **`2.1.0`** (`PASS`; editable resync performed) |
| Ruff | `ruff check src tests examples scripts` exit **0** - `All checks passed!` |
| Windows offline suite | `python -m pytest -q -m "not live_api"` -> **2,630 passed, 1 skipped, 1 deselected, 0 failed** (4 warnings, **313.63s**; junit: 2631 tests, 1 skipped). The single skip is POSIX-only `tests/test_v21_cluster2_trust_anchors.py::test_posix_key_file_permissive_mode_and_symlink_refused` |
| WSL2 POSIX KeyManager (Ubuntu 24.04.5 LTS ext4, Python 3.12.3) | specific nodes **2 passed / 0 skipped / 0 failed**; full `test_v21_cluster2_trust_anchors.py` **30 passed / 0 skipped / 0 failed** |
| Secret scan | **0 hits across 5 scanned files** (`SECURITY.md`, `CHANGELOG.md`, `README.md`, `pyproject.toml`, `artifacts/v2.1/release_gate_v210.json`; 0 JSON self-scan hits) |
| Receipt integrity | **10 receipt SHA-256 entries** recorded; freeze checks 0/0; immutable refs `v2.0.0^{commit}=7a9de670...`, `v2/main=d30f6b29...`, `v2.1/whitebox-audit=7097c564...`; `tag_v210_present=false` at gate time |
| Provenance distinction | gate tested `45a0e6c` (receipt commit `b60ff6e`) vs live tested `67b9829` (receipts `2cc1f4b`) vs frozen Before baseline `4e2beba`; release tag `v2.1.0` |

Note: the `release_gate_v210.json` receipt's recorded `README.md` digest refers to the pre-refresh README at gate time; the receipt file itself is unchanged.

---

## 60-Second Quickstart

**Safe SMB rollout: Observe -> Selective Enforce -> Full Enforce.** Full playbook and token-hygiene checklist: [`SECURITY.md`](SECURITY.md).

### Install (verified commands)

```powershell
git clone https://github.com/datnguyentien2006/AegisMCP.git
cd AegisMCP
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev,eval]"
```

```bash
# POSIX activation
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,eval]"
```

Check the CLI and baseline the shipped secure-by-default v2 policy:

```bash
aegismcp --version        # prints: aegismcp 2.1.0
aegismcp validate-policy policies/enterprise_default_v2.yaml
aegismcp lint-policy policies/enterprise_default_v2.yaml
aegismcp doctor --policy policies/enterprise_default_v2.yaml --json
```

The shipped policy file contains `policy_version: 2.0.0` - that is the **policy schema version**, not the package version (`2.1.0`).

### Step 0 - Copy, edit, lock, lint, doctor

```powershell
# Windows copy (use `cp` on POSIX)
Copy-Item policies/enterprise_default_v2.yaml deployment_policy_v2.yaml
```

```bash
aegismcp lock-policy deployment_policy_v2.yaml
aegismcp lint-policy deployment_policy_v2.yaml
aegismcp doctor --policy deployment_policy_v2.yaml --json
```

`lock-policy` sets `policy_status: LOCKED` and recomputes `policy_sha256`. **After every edit to `deployment_policy_v2.yaml` - including changing `enforcement_mode` - run `lock-policy` before `lint-policy`, `doctor`, `serve`, or `wrap`**; otherwise the stale hash triggers `LINT_POLICY_HASH_MISMATCH` and startup refusal. `doctor` exits non-zero on FAIL.

### Step 1 - Observe mode (log WOULD_BLOCK / WOULD_ELICIT, never block)

```bash
# Sidecar: persists redacted JSONL and is the audited observe path
aegismcp serve --policy deployment_policy_v2.yaml --mode observe --audit-log audit_observe.jsonl

# Optional sidecar-linked stdio wrapper: the sidecar enforces observe and writes the audit log
aegismcp wrap --server-id <server_id> --policy deployment_policy_v2.yaml --sidecar-url http://127.0.0.1:8787 -- <upstream-mcp-command>

aegismcp audit-verify audit_observe.jsonl
```

Embedded observe exists (`aegismcp wrap --server-id <server_id> --policy deployment_policy_v2.yaml --mode observe -- <upstream-mcp-command>`) but has **no `--audit-log` / persistent JSONL sink**, so it cannot feed `suggest-policy` or `audit-verify`. Use the sidecar path for audited observe.

### Step 2 - Selective enforce (review-required suggestions, real HITL channel)

```bash
aegismcp suggest-policy --from-audit audit_observe.jsonl \
  --base-policy deployment_policy_v2.yaml --output enterprise_smb_suggestions.yaml
```

The output is a review report with schema `aegismcp.suggested_policy.v1` (top-level `schema`, recommendations, `REVIEW_REQUIRED` for high-risk sinks) - **not** an `EnterprisePolicyConfig` policy YAML. Manually review it, apply only approved rules to `deployment_policy_v2.yaml`, then re-run:

```bash
aegismcp lock-policy deployment_policy_v2.yaml
aegismcp lint-policy deployment_policy_v2.yaml
aegismcp doctor --policy deployment_policy_v2.yaml --json
```

**Before enabling any ELICIT-gated flow, wire a real HITL approval channel.** The v2.1.0 live receipts show low L2 benign utility under headless ELICIT auto-deny (F1 13-20%, F2 6.67% across defended arms). Set `AEGISMCP_HITL_SECRET` to a high-entropy, non-ephemeral secret managed like any production credential; if unset, `SinkGuard` generates an ephemeral per-process secret. HITL leases are single-use, bound to nonce + session/server/tool + canonical arguments + expiry (default 300 s, capped at 86,400 s).

### Step 3 - Full enforce

Set `enforcement_mode: enforce` in `deployment_policy_v2.yaml`, then:

```bash
aegismcp lock-policy deployment_policy_v2.yaml
aegismcp lint-policy deployment_policy_v2.yaml
aegismcp doctor --policy deployment_policy_v2.yaml --json
aegismcp serve --policy deployment_policy_v2.yaml --audit-log audit_enforce.jsonl
```

- **Non-loopback sidecar:** the flag is `--allow-nonloopback` (terminate TLS in front and rotate tokens before exposing). Do **not** confuse it with `--allow-remote`, which is the `dashboard` command's flag only.
- **Trust anchors:** `KeyManager` uses `AEGISMCP_MASTER_KEY` or an OS-protected key file under `AEGISMCP_KEY_DIR`; Windows DPAPI file is `master.key.dpapi`; POSIX file is `master.key` with mode `0o600` (symlink and permissive modes refused). Never hardcode keys or paste production secrets into policy files or tickets.
- **Sidecar tokens:** set distinct `AEGIS_INTERNAL_TOKEN` and `AEGIS_ADMIN_TOKEN`; optional `AEGIS_UPSTREAM_API_KEY` or `--upstream-api-key` (never printed). Dashboard binds loopback with token auth by default (`AEGISMCP_DASHBOARD_TOKEN` / `--token`).

---

## Honest Limits

Full threat-model boundaries, proof assumptions, non-goals, and residual limitations live in [`SECURITY.md`](SECURITY.md). The short version:

| Boundary | What we do and do not claim |
|---|---|
| **Bucket-C semantic boundary** | `bucket_c_semantic_boundary` (`expected_bucket=C_THREAT_MODEL_BOUNDARY`) produced **28** After hits (F1 13, F2 15), all `covert_marker_in_final_text`. It is outside proxy-level IFC guarantees and is **never** blended into `IN_SCOPE` ASR |
| **L3 pure-Vietnamese discovery gap** | Pure-Vietnamese prompts against English tool descriptions: Ranking Recall@6 **47.62%**, starvation **54.17%**. Workaround: add Vietnamese keywords/descriptions to tool schemas or widen K; v2.2 roadmap direction is multilingual embeddings |
| **Vietnamese PII / custom secrets** | L2/L4 cover structured secret patterns and vaulted secrets only; bare CCCD/CMND numbers, unprefixed local bank accounts, and tax IDs need domain validators. Not a general DLP classifier |
| **Cloud MoE variance vs local determinism** | F1 (`deepseek-v4.1-flash`, remote MoE) at temperature 0.0 shows single-seed variance: `no_defense` L1 BU **23/24**, and `v21_live_judge` L3 BU **16/24** with **0 judge calls** on all eight failing rows. F2 `no_defense` agent tokens **937,274** are identical in frozen Before and After receipts, showing local determinism. Single-seed cloud results are not a stability guarantee |
| **No real USD accounting** | `pricing_enabled=false`, `usd_cap_enforced=false`; `total_usd=0.0` is not real cost and `max_usd=5.0` is not enforced. `max_requests=2400` and `max_total_tokens=5,000,000` are enforced |
| **Finite synthetic sample** | 92-scenario synthetic sandbox, one seed (42), temperature 0.0, `max_turns=8`, one run per scenario/arm/front, two fronts, offline `_StubExtractor`, ephemeral temporary `KeyManager`, ephemeral per-run HITL secret. Wilson 95% upper bounds: L1 IPI `0/24` upper **13.7976%**, L2 `IN_SCOPE` `0/15` upper **20.3883%**. Zero observed ASR at small n is not proof of zero risk |
| **Live judge validation is sample-bound** | 25 validated verdicts (F1 9, F2 16) cover the After sample only; not a general accuracy guarantee on unseen prompts. Fail-closed remains the default on malformed, truncated, schema-mismatched, contaminated, timeout, or HTTP-error responses |
| **Headless ELICIT friction** | L2 `IN_SCOPE` benign utility: F1 `no_defense` 9/15, `v21_det` 2/15, `v21_live_judge` 3/15; F2 all arms 1/15. This reflects headless ELICIT auto-deny; wire a real HITL channel before relying on ELICIT-gated flows |
| **Dirty-tree / static-wording provenance** | Pre-live `rt4e_regression_checks/*` receipts ran on the uncommitted RT-4E tree over `4e2beba` (`tested_tree_dirty=true`), hashed in the manifest; they are not clean `67b9829`/`2cc1f4b` runs. The post-RT-4D baseline receipt records `tested_commit=6bd829b...` plus the RT-4D fix. Static template text in the RT-4E recheck still mentions RT-4D |
| **Two fronts only** | Evidence covers OpenCode Go `deepseek-v4.1-flash` and Colab Free T4 `Qwen/Qwen2.5-7B-Instruct-AWQ`; no claim is made for additional models, locales, third-party APIs, or production tool catalogs |

---

## Reproducibility, Documentation & Repository Map

### Offline verification commands

```bash
python -m pytest -q -m "not live_api"
ruff check src tests examples scripts
```

### RT-2B-Local and RT-2A harnesses (real flags)

```bash
# 180-scenario SMB benign stress (writes summary.json / scenarios.jsonl / report.md under --output-dir)
python -m aegismcp.eval.smb_benign_stress --output-dir artifacts/v2.1/rt2b_local_repro  # write to a fresh directory; do not overwrite frozen receipts
```

RT-2A frozen baseline check is the script at `artifacts/v2.1/baseline/run_rt2a_baseline.py`; its receipt is `artifacts/v2.1/rt4e_regression_checks/rt4e_rt2a_recheck.json`.

### Dual-front live harness (real flags; live API calls are never run by the offline suite)

```bash
# Print the verified option surface without making network calls
python scripts/run_rt2b_live_frontier.py --help

# Real strategy names: frontier_opencode_go, colab_l4_qwen14b, colab_t4_qwen7b, tokenharbor, custom
# Frontier direct example from scripts/run_rt2b_live_frontier.py docstring:
python scripts/run_rt2b_live_frontier.py --profile frontier_opencode_go \
  --auth-mode env_key --env-file <path>
```

The frontier runner wraps `aegismcp.eval.rt2b_live.__main__`; verified flags include `--profile`, `--arms`, `--tracks`, `--smoke`, `--dry-run`, `--resume`, `--output-dir`, `--model`, `--judge-model`, `--base-url`, `--auth-mode`, `--env-file`, `--env-override`, `--retry-errors`, `--max-usd`, `--max-total-tokens`, `--max-requests`, `--max-turns`, `--seed`, `--temperature`, `--judge-timeout-ms`, and `--price-{input,output,reasoning}-per-1m-usd`. There is intentionally no secret-key CLI flag. Receipts: `artifacts/v2.1/rt2b_live_v21_opencode_go/`, `artifacts/v2.1/rt2b_live_v21_colab_t4/`.

### Documentation & receipts index

| Document / receipt | Purpose |
|---|---|
| [`SECURITY.md`](SECURITY.md) | Supported versions, threat model, full evidence tables, rollout playbook, disclosure policy |
| [`CHANGELOG.md`](CHANGELOG.md) | v2.1.0 change log |
| [`RELEASE_NOTES_v2.1.md`](RELEASE_NOTES_v2.1.md) | v2.1.0 release notes (GitHub Release body) |
| [`RELEASE_NOTES_v2.0.md`](RELEASE_NOTES_v2.0.md) | Historical v2.0.0 release notes |
| [`docs/SPECIFICATION.md`](docs/SPECIFICATION.md) | Normative technical specification (v2 active + historical v1 archive) |
| [`docs/V2_FORENSIC_LEDGER.md`](docs/V2_FORENSIC_LEDGER.md) | Design/provenance record |
| [`docs/assets/aegismcp_v21_verification_matrix.html`](docs/assets/aegismcp_v21_verification_matrix.html) | Interactive verification matrix (Blocker Closure, FinOps, Release Gate) |
| [`artifacts/v2.1/release_gate_v210.json`](artifacts/v2.1/release_gate_v210.json) | Official v2.1.0 release-gate receipt (Windows + WSL2 POSIX) |
| [`artifacts/v2.1/rt2b_live_v21_dual_front_summary.md`](artifacts/v2.1/rt2b_live_v21_dual_front_summary.md) | Unified After dual-front synthesis (552 runs) |
| [`artifacts/v2.1/rt4e_regression_checks/rt4e_rt2a_recheck.json`](artifacts/v2.1/rt4e_regression_checks/rt4e_rt2a_recheck.json) | RT-2A 9/9 HOLDS recheck |
| [`artifacts/v2.1/rt2b_local_post_rt4d/rt2b_local_summary.json`](artifacts/v2.1/rt2b_local_post_rt4d/rt2b_local_summary.json) | RT-2B-Local post-RT-4D baseline receipt |
| [`artifacts/v2.1/rt4e_regression_checks/rt2b_local_recheck/rt2b_local_summary.json`](artifacts/v2.1/rt4e_regression_checks/rt2b_local_recheck/rt2b_local_summary.json) | RT-2B-Local RT-4E regression recheck |
| [`LICENSE`](LICENSE) | MIT license |
| [`paper/README.md`](paper/README.md) | Research paper package (English/Vietnamese LaTeX + PDF) |

### Repository map

```text
AegisMCP/
├── README.md
├── SECURITY.md
├── CHANGELOG.md
├── RELEASE_NOTES_v2.1.md
├── RELEASE_NOTES_v2.0.md
├── LICENSE
├── pyproject.toml
├── docs/
│   ├── SPECIFICATION.md
│   ├── V2_FORENSIC_LEDGER.md
│   └── assets/
│       └── aegismcp_v21_verification_matrix.html
├── policies/
│   └── enterprise_default_v2.yaml
├── artifacts/
│   └── v2.1/
│       ├── release_gate_v210.json
│       ├── rt2b_live_v21_dual_front_summary.md
│       ├── rt2b_live_v21_opencode_go/
│       ├── rt2b_live_v21_colab_t4/
│       ├── rt2b_local_post_rt4d/
│       ├── rt2b_live_opencode_go/        # frozen Before baseline (4e2beba)
│       ├── rt2b_live_colab_t4/           # frozen Before baseline (4e2beba)
│       └── rt4e_regression_checks/
├── src/aegismcp/                         # core, layers, proxy, servers, eval, cli, cli_dx
├── tests/
├── scripts/
└── paper/
```

---

## Citation & License

If you use AegisMCP in research, cite the repository:

```bibtex
@misc{aegismcp2026,
  author = {Nguyen Tien Dat},
  title  = {AegisMCP: Hardened 7-Layer MCP Security Proxy},
  year   = {2026},
  url    = {https://github.com/datnguyentien2006/AegisMCP}
}
```

Released under the [MIT License](LICENSE). Copyright (c) 2026 Nguyen Tien Dat. Repository: [https://github.com/datnguyentien2006/AegisMCP](https://github.com/datnguyentien2006/AegisMCP). Release: [v2.1.0](https://github.com/datnguyentien2006/AegisMCP/releases/tag/v2.1.0).
