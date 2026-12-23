# RT-2A Dynamic Baseline Report — AegisMCP v2.0.0 (`7a9de67`)

**Runner:** `artifacts/v2.1/baseline/run_rt2a_baseline.py` (reusable verbatim on `v2.1.0`)
**Receipt:** `artifacts/v2.1/baseline/rt2a_v200_baseline.json`
**Result:** 8 × `GAP_CONFIRMED_AT_RUNTIME`, 1 × `HOLDS_AT_RUNTIME`, 0 × `INCONCLUSIVE` (28.6 s, recorded in the JSON)

## Executive baseline scorecard (H1–H9)

| Check | Linked IDs | v2.0.0 runtime verdict | Exact observed behavior | v2.1.0 |
|---|---|---|---|---|
| H1 persistent taint | RT1-TAINT-016 | **GAP_CONFIRMED** | Store survives restart (`TAINT_PRESERVED_ACROSS_RESTART`, plain canonical key `doc://smb/q4_budget.csv`), but a corrupted JSON file is silently discarded (`SILENT_STATE_LOSS`, no raise) | *(to fill after RT-4)* |
| H2 L3.5 coverage + HMAC | RT1-L35-010, -012 | **GAP_CONFIRMED** | `devops_mcp/run_diagnostic_shell` (`medium_external` write sink, clean args): `l35_invoked=false`, decision `allow`; L0 HMAC key == public constant `b"aegis-l0-ephemeral"` (sha256 prefix `0d14fffa2f41`) | |
| H3 L5A ranking isolation | RT1-L5A-013 | **GAP_CONFIRMED** | Mean Jaccard shift **0.8852**; unrelated high-risk tools enter Top-K in **100%** of intents; baseline tools displaced in **100%** | |
| H4 SSE malformed frames | RT1B-SSE-001 | **GAP_CONFIRMED** | Well-formed frame blocked (`true`); malformed / non-dict / missing-choices frames release the canary uninspected (`true`) | |
| H5 engine init state | RT1-DEFAULT-001, RT1B-DEFAULT-002 | **GAP_CONFIRMED** | Shipped default: L0 off, L1.5 off, L3.5 off, L5A off, L5B off, **L3 v1_monotonic**; guards not attached | |
| H6 L0 truncation/normalization | RT1-L0-002, -003 | **GAP_CONFIRMED** | Standard phrase: score **1.0** at offset 0 vs **0.0** at offset 21,000; fullwidth NFKC variant **0.0** | |
| H7 ReadCache | RT1-L5B-015 | **GAP_CONFIRMED** (isolation) / holds (taint) | Hit → `reattach_calls=1` → `TAINT_PRESERVED_ON_HIT`; policy swap → `CROSS_POLICY_STALE_HIT_CONFIRMED` | |
| H8 dashboard DOM sinks | — | **HOLDS_AT_RUNTIME** | **0** unsafe DOM sinks in 100% of `dashboard.py` + `dashboard_server.py` + HTML exporters (1 `<script>` block, 0 `${}` template literals) | |
| H9 tamper evidence | RT1-L1-006, RT1-SMB-018, RT1B-BRIDGE-002 | **GAP_CONFIRMED** | Pin store: `SILENT_TAMPER_ACCEPTED`; audit JSONL: `NO_TAMPER_EVIDENCE` (no `prev_hash`/`entry_hash`/`seq`); `list_changed`: exception swallowed **but server already marked invalidated** | |

## Open Question #1 (H7) — `ReadCache` taint replay & policy isolation: RESOLVED

- **Taint on hit: PRESERVED.** `AegisEngine.l5b_cache_lookup` (`src/aegismcp/layers/engine.py:2336-2349`) calls `dag.reattach_provenance(...)` with the stored `origin_node_id`, labels and `detail_code="READ_CACHE_REPLAY"` before returning; the hit is then re-inspected as an indirect ingress surface (`engine.py:2361-2367`). Runtime spy confirmed **1** reattach call on a real hit.
- **Policy isolation: BROKEN.** The cache key is `session|server|tool|args_hash|l0-fingerprint` (`src/aegismcp/finops/read_cache.py:106-119`); swapping to a stricter policy on the same cache serves the stale entry (`CROSS_POLICY_STALE_HIT_CONFIRMED`). `policy_sha256` is not part of the key (RT1-L5B-015 stays Bucket A).

## Open Question #2 (H8) — Dashboard inline-JS DOM sinks: RESOLVED

100% line scan of `dashboard.py`, `dashboard_server.py` and every HTML exporter: **0** occurrences of `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(`, `new Function`, `onclick=`, `onerror=`, `javascript:` or `setAttribute("on…`. The single inline `<script>` block contains no template literals, and JSON embedded there is escaped for `<`, `>`, `&`, U+2028/U+2029 (`dashboard.py:707-715`). Server-rendered values are HTML-escaped (`dashboard.py:586`). **No unsafe DOM sink exists**; the earlier `NEEDS_DYNAMIC_VERIFICATION` is closed as HOLDS.

## Deltas to the 3-Cluster v2.1.0 patch plan

- **Cluster 1 (trust anchors & state):** unchanged priority. H1 refines RT1-TAINT-016: the restart claim is *not* reproduced for the store key itself, so the fix should focus on (a) authenticated storage and (b) fail-closed corruption handling; the per-process `EntityFingerprinter` key remains a separate real defect for entity matching. H9a/H9b add the pin-store MAC and audit hash-chain to this cluster.
- **Cluster 2 (defaults, judge, policy):** confirmed by H5/H2. Add an explicit "configured block implies enabled" resolver plus `doctor` FAIL, remove `taint_mode: v1_monotonic` from the v2 default, wire the real `tier1_denied`, and replace the constant HMAC fallback.
- **Cluster 3 (stream/ranking/transport surface):** H4 promotes the SSE fail-open from "candidate" to confirmed (fix: abort or inspect before release). H3 adds hard numbers to ranking isolation (bind discovery to trusted intent). H9c **downgrades** RT1B-BRIDGE-002: invalidation happens before the swallowed exception, so only the engine cache-invalidate failure is invisible (LOW, not MEDIUM).
