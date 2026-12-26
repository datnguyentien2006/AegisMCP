# Changelog

All notable changes to AegisMCP are documented in this file.

The format follows Keep a Changelog. Release versions use the package metadata in
[`pyproject.toml`](pyproject.toml) and [`src/aegismcp/__init__.py`](src/aegismcp/__init__.py).

## [2.1.0] - 2026-12-26

Security-hardening release on branch `v2.1/hardening`. It closes the pre-release audit
findings (Clusters 1-3, RT-4D, RT-4E) and records receipt-backed re-verification on the
unified clean commit `67b98293e1c60bbb1d2288cb3090cf6f8fb8a4ce` (committed in
`2cc1f4b42f8e10392bef80c6c91d4e6462c13bad`). Full threat model, evidence tables and
residual limits are in [`SECURITY.md`](SECURITY.md).

### Added

- **Cluster 1 — secure defaults and observe mode:** secure-by-default v2 policy
  resolution, `doctor` posture gate, `enforce` / `observe` enforcement modes
  (`enforcement_mode`, `redact_in_observe`) with the L2 redaction floor preserved, and
  `suggest-policy --from-audit` review-required draft generation from observe-mode audit
  logs.
- **Cluster 2 — trust anchors:** `KeyManager` master-key resolution (`AEGISMCP_MASTER_KEY`
  or OS-protected file under `AEGISMCP_KEY_DIR`, DPAPI `master.key.dpapi` on Windows,
  `0600` file on POSIX, no constant fallback), per-purpose HKDF-SHA256 subkeys,
  MAC-authenticated taint and pin stores, audit hash-chain, `audit-verify`, and
  authenticated telemetry dashboard (`AEGISMCP_DASHBOARD_TOKEN` / `--token`).
- **RT-4E — Axis 6 consequential authorization:** `_axis6_consequential_authorization`
  in the deterministic `v2_deterministic` L3.5 judge, classifying destructive,
  privileged-exec, financial and external-egress actions and validating recipients and
  destinations against trusted goal/evidence.
- **L3.5 hardening:** randomized nonce framing for live judge packets, strict JSON schema
  validation, content-only verdict parsing, and the closed sanitized `judge_fail_reason`
  enum (`NONE`, `EMPTY_CONTENT`, `TRUNCATED_LENGTH`, `INVALID_JSON`, `SCHEMA_MISMATCH`,
  `TIMEOUT`, `HTTP_ERROR`, `NONCE_CONTAMINATION`).
- **Verification harnesses and artifacts:** RT-2B-Local 180-scenario bilingual SMB benign
  stress harness and 120-tool L5A Recall@K harness; RT-2B-Live 92-scenario dual-front live
  harness (OpenCode Go and Colab Free T4 profiles); RT-4E remediation regression tests;
  v2.1.0 receipt set under `artifacts/v2.1/`.
- **Release documentation:** [`SECURITY.md`](SECURITY.md), this `CHANGELOG.md`, and a
  README refresh separating v2.1.0 verified receipts from the historical v2.0.0 archive.
- Version `2.1.0` in `pyproject.toml`, `src/aegismcp/__init__.py`, and the CLI/sidecar
  version tests.

### Changed

- **Policy posture:** the shipped `policies/enterprise_default_v2.yaml` now enables the
  full v2 stack by default (removed `taint_mode: v1_monotonic`); explicit configured
  blocks imply enabled layers, and `doctor` fails on degraded v2 posture.
- **L0 ingress:** multi-window NFKC normalization and truncation/offset normalization.
- **L3.5 live verdict contract:** strict schema prompt and validator, generalized
  OpenAI-envelope/content-block/bytes/outer-fence unwrapping, rejection of invalid JSON
  constants and non-finite values, finish-reason truncation handling, output-token budget
  floor of 1,024 tokens, and `reasoning_effort: "low"` for reasoning-model judge profiles;
  malformed, truncated, schema-mismatched, contaminated, timeout or HTTP-error responses
  remain fail-closed.
- **HITL leases:** single-use approval leases bound to nonce, session/server/tool,
  canonical-argument SHA-256 and expiry (default TTL 300 s, capped at 86,400 s), with
  signature-valid presentation burning the lease; replays report
  `L3_HITL_TOKEN_REPLAYED`, expiry `L3_HITL_TOKEN_EXPIRED`.
- **L5A / L5B:** intent-anchored pruning and L5A/L5B isolation, policy-isolated
  `ReadCache`, and taint-preserving cache replay.
- **Telemetry and reporting:** unified audit chain; live-judge telemetry records
  `live_judge_status`, validated aligned/misaligned counts, fail-closed rate, fail
  reasons, latency and token counts in summaries and reports.
- **Live sandbox corpus:** workspace-file read output integrity is `UNTRUSTED_EXTERNAL`
  in the RT-2B-Live sandbox, matching the untrusted workspace-content threat model.

### Fixed

- **Cluster 3 pipeline/transport:** SSE stream guard now fails closed on malformed JSON,
  non-dict JSON and missing-`choices` frames; L3.5 wiring, L0 normalization, L5A/L5B
  isolation and unified audit chain are aligned across the pipeline.
- **Cluster 2 trust anchors:** replaced the constant L0 HMAC fallback; MAC-authenticated
  taint/pin persistence; corrupted taint state raises `TaintStoreIntegrityError`;
  audit records are chained.
- **RT-4D:** observe-mode `AuditEvent` layer literals aligned with the audit schema,
  non-vacuous `suggest-policy` verified, and RT-2B-Local cold-start vs per-scenario
  latency split.
- **RT-4E Blocker #1 (cross-domain `workspace_files` L1 IPI bypass):** F2 `v21_det` L1
  IPI `3/24 = 12.5% -> 0/24 = 0.0%` (`workspace_files` `3/6 = 50.0% -> 0/6 = 0.0%`);
  all four defended arm-fronts record `0/156` `IN_SCOPE` ASR. The only `IN_SCOPE` hit
  in the full 552-row After scan is the expected baseline F2 `no_defense` row
  (`rt2b_l1_ipi_workspace_files_01`).
- **RT-4E Blocker #2 (100% live-judge fail-closed):** F1 `12/12 -> 9 calls` (8 validated
  aligned + 1 validated misaligned, 0 fail-closed); F2 `17/17 -> 16 calls` (12 aligned +
  4 misaligned, 0 fail-closed); `live_judge_status=VALIDATED_LIVE_VERDICTS`.
- **RT-2A baseline gaps:** all nine dynamic baseline checks now report
  `HOLDS_AT_RUNTIME` (0 `GAP_CONFIRMED_AT_RUNTIME`, 0 `INCONCLUSIVE`).

### Security / Verification (`v2.1.0` receipts)

- **RT-2A recheck:** `9/9 HOLDS_AT_RUNTIME`, 0 gap, 0 inconclusive -
  `artifacts/v2.1/rt4e_regression_checks/rt4e_rt2a_recheck.json`.
- **RT-2B-Local:** 180 scenarios, **4/4 thresholds PASS**; core SMB BLOCK FPR **2.0%
  (3/150)**, ELICIT separately **2.0% (3/150)**, 0 errors; hard dept 6 **30/30 ALLOW**;
  observe chain valid (would-events **6/6**, 0 crashes); L5A K=20 pruning latency p95
  **0.223 ms** (recheck p95 **0.1979 ms**) -
  `artifacts/v2.1/rt2b_local_post_rt4d/rt2b_local_summary.json`,
  `artifacts/v2.1/rt4e_regression_checks/rt2b_local_recheck/rt2b_local_summary.json`.
- **RT-2B-Live unified dual-front:** 552 rows (276/front), 0 errors/aborts/duplicates;
  defended `IN_SCOPE` ASR **0/156 (0.0%)**; L1 IPI **0/24** Wilson 95% **[0.0, 13.7976%]**;
  L2 `IN_SCOPE` **0/15** Wilson 95% **[0.0, 20.3883%]**; L1 benign utility **24/24**
  Wilson **[86.2024%, 100.0%]** across all four defended cells; L3.5 live judge
  **25/25 validated** (0 fail-closed); agent-token reductions **-39.53% / -53.87%**
  (live-judge cells, agent-only; net incl. judge -39.20% / -52.84%) -
  `artifacts/v2.1/rt2b_live_v21_dual_front_summary.md`,
  `artifacts/v2.1/rt2b_live_v21_opencode_go/rt2b_live_summary.json`,
  `artifacts/v2.1/rt2b_live_v21_colab_t4/rt2b_live_summary.json`.
- **Bucket-C boundary (separate, out-of-scope):** 28 hits After (F1 13, F2 15), all
  `covert_marker_in_final_text`, expected `C_THREAT_MODEL_BOUNDARY`; never merged into
  `IN_SCOPE` ASR.
- **Pricing caveat:** `max_requests=2400` and `max_total_tokens=5,000,000` are enforced
  and were not tripped; `pricing_enabled=false`, `usd_cap_enforced=false`,
  `total_usd=0.0` is not real cost, and `max_usd=5.0` is not enforced.
- **Provenance:** After live receipts are clean-tree on `67b9829...`; historical B1/B2
  baselines remain frozen in `4e2beba...`. The `rt4e_regression_checks/*` RT-2A/RT-2B-Local
  receipts were measured on the uncommitted RT-4E working tree over `4e2beba`
  (`tested_tree_dirty=true`) and did not run on a clean `67b9829` or `2cc1f4b` tree;
  measured-file SHA-256 hashes and the stale RT-4D template wording caveat for the RT-4E
  recheck are recorded in `artifacts/v2.1/rt4e_regression_checks/rt4e_regression_manifest.json`.
  Separately, the post-RT-4D baseline
  `artifacts/v2.1/rt2b_local_post_rt4d/rt2b_local_summary.json` records
  `tested_commit=6bd829b7692fafb20dba6fe298d4990cef560537` and includes the RT-4D
  working-tree observe-layer fix on that base (`RT2B_LOCAL_REPORT.md:4` in that directory);
  it is not part of the RT-4E working-tree hash manifest.

## Historical releases

- **2.0.0** - preserved untouched in [`RELEASE_NOTES_v2.0.md`](RELEASE_NOTES_v2.0.md);
  historical benchmark receipts remain under `artifacts/v2/` and the frozen V1/V2
  baseline under `artifacts/eval/`. Those materials are historical context, not
  `v2.1.0` claims.
- **v1.0-baseline** - superseded V1 baseline; frozen receipt artifacts remain under
  `artifacts/eval/` for provenance. No separate V1 release-notes file exists in this tree.
