# RT-1B Closure & Re-Triage — AegisMCP v2.0.0 (`7a9de67`)

**Branch:** `v2.1/whitebox-audit` · **Lineage:** RT-1 (`38dfe3a`) preserved untouched; this document is additive.
**Scope:** all 73 Python modules under `src/aegismcp/` AST-scanned for broad `except` handlers; targeted deep dives into the dashboard, HTTP/MCP surfaces, `ReadCache`, and the policy resolver.

## Executive summary

The v2.0.0 engine's *inline* checks are mostly fail-closed, but the audit confirms that **v2.0.0 as shipped is not production-ready for SMB data security**. Two findings dominate:

1. **The shipped "v2" default policy disables the flagship stack.** Runtime resolution (not eyeballing YAML) shows `enterprise_default_v2.yaml` running **L0 off, L1.5 off, L3.5 off, L5 off and L3 on the V1 monotonic path** (`taint_mode: v1_monotonic`). Only L2 and L4 use their v2 modes. Standalone: HIGH config defect. Chained with the rest of the default posture: **CRITICAL for "v2.0.0 as shipped"**.
2. **The trust anchors around the engine are weaker than the engine.** Pin store and persistent taint store are unauthenticated plaintext JSON; the taint fingerprints are keyed per process so persisted taint cannot match after restart (RT1-TAINT-016, RT1-L1-006).

The RT-1B AST sweep found one new confirmed fail-open in a security path: `sse_stream_guard.py:140-143` releases unparseable SSE frames uninspected. No standalone `CRITICAL` was confirmed in code; the only CRITICAL rating is the chained default-deployment assessment above, and it is labeled as chained.

## AST broad-`except` audit (73/73 modules scanned)

| Tier | Handlers | FAIL_CLOSED | FALLBACK_DEGRADED | SILENT_SWALLOW* | NEEDS_MANUAL (adjudicated) |
|---|---|---|---|---|---|
| TIER1 security pipeline (`layers/`, `proxy/`, `core/`, `finops/`) | 130 | 12 | 48 | 44 | 26 |
| TIER2 ops & surface (`telemetry/`, `cli.py`, `cli_dx/`) | 35 | 6 | 17 | 7 | 5 |
| TIER3 eval/benchmark | 72 | 5 | 9 | 24 | 34 |
| **Total** | **237** | **23** | **74** | **75** | **65** |

\*The static SILENT_SWALLOW bucket is dominated by best-effort `pass` around socket writes/closes (e.g. `stdio_wrapper.py:446-453,797-836`). After manual adjudication only the handlers below are security-impacting:

| Handler | Final disposition | Evidence |
|---|---|---|
| `sse_stream_guard.py:140-145,152-153` | **FAIL_OPEN_ALLOW (confirmed)** — raw frame released uninspected | `RT1B-SSE-001` |
| `mcp_bridge.py:751-752` + `stdio_wrapper.py:381-391` | **SILENT_SWALLOW_STATE_LOSS (confirmed)** — failed `tools/list_changed` re-verification is ignored | `RT1B-BRIDGE-002` |
| `mcp_bridge.py:1960-1961` | **FALLBACK_DEGRADED** — `l5_active=False`, no pruning, no signal | `RT1B-L5-003` |
| `mcp_bridge.py:1479-1488`, `2007-2014`, `2173-2180` | FAIL_CLOSED (blocked refusal on error) | source read |
| `stdio_wrapper.py:322-324,362-363,467-468` | FAIL_CLOSED (fail pending / `-32004` / parse error) | source read |
| `read_cache.py:130-131` | FAIL_CLOSED (`return False` → not cacheable) | source read |
| `finops_ledger.py:112-118`, `prefix_pinning.py:157-158`, `manifest_guard.py:112-113` | FALLBACK_DEGRADED (estimator/encoder unavailable → documented fallback) | source read |

## Dashboard security & export-HTML audit

| Check | Verdict | Evidence |
|---|---|---|
| Dynamic HTML values escaped | **HOLDS** | `dashboard.py:586` (`html.escape(..., quote=True)`) |
| JSON embedded in `<script>` | **HOLDS** | `dashboard.py:707-715` escapes `<`, `>`, `&`, U+2028/U+2029 |
| Client-side DOM sinks (`innerHTML`, `document.write`) | NEEDS_DYNAMIC_VERIFICATION | inline JS not exhaustively read this round |
| Default bind | **HOLDS** loopback (`127.0.0.1`); `--allow-remote` required otherwise | `dashboard_server.py:243-253` |
| DNS-rebinding / Host header | **HOLDS** | `dashboard_server.py:122-134` |
| Authentication | **ABSENT** | `dashboard_server.py` (no token check) — RT1-SMB-019 |
| State-mutating endpoints / CSRF | **N/A** — all routes are GET (`/`, `/api/health`, `/api/summary`, `/api/finops`, `/api/layers`, `/api/events`) | phase-9 gate route check |
| Secret leakage into API/export | **HOLDS** by redaction barrier (verified: exported HTML has 0 secret patterns) | `dashboard.py` redaction + walkthrough |

## HTTP transport & non-tool MCP surface parity

| Surface | stdio | HTTP/SSE sidecar | Verdict |
|---|---|---|---|
| L0-L5B engine | yes | same `AegisEngine` | parity |
| SSE stream inspection | n/a | `IncrementalSSEGuard` | parity with `RT1B-SSE-001` caveat |
| `tools/list` | L1 verify + L5 projection (`mcp_bridge.py:1571-1749`) | same | parity |
| `resources/*`, `prompts/get` | L3 surface evaluation, blocks on error (`mcp_bridge.py:1479-1488`) | same | parity |
| `sampling/*`, `elicitation/create` (server-initiated) | blocked with `-32004` (`stdio_wrapper.py:364-372`) | same bridge | parity |
| `roots/list` | pass-through (client-initiated, no untrusted content) | same | acceptable |
| `notifications/tools/list_changed` | re-verify hook, failures ignored (`RT1B-BRIDGE-002`) | same | **gap** |
| Remote Streamable-HTTP **upstream** | not supported (upstream transport is stdio only) | n/a | scope note, not a bypass |

## `ReadCache` taint & key isolation trace

- **Key fields** (`read_cache.py:106-119`): `session_id | server_id | tool_name | canonical_args_hash | l0:<fingerprint>`.
- **Missing dimensions:** `policy_sha256`, principal/client identity, tool-manifest hash, L2 vault scope, explicit taint context.
- **Hit path:** entries store `origin_node_id`, `confidentiality`, `integrity`, `compartments` verbatim (`read_cache.py:30-42,172-184`), and the module contract says the engine replays the origin label/node on reuse (`read_cache.py:1-9`). `_is_cacheable` re-checks the **current** policy on every lookup (`read_cache.py:218`) and TTL/persistent-taint/resource-revision invalidation runs before a hit is returned (`226-257`). A non-cacheable tool is never retained (`186-187`).
- **Verdict:** cache-side isolation is sound (session-scoped, fail-closed, label-preserving). Whether the *caller* actually re-attaches the TaintDAG label on a hit was **not verifiable statically in this round** → `NEEDS_DYNAMIC_VERIFICATION` (RT-2 hypothesis). No evidence of a "cache hit drops taint" defect; no clean bill either.

## Ground-truth policy resolution matrix

| Policy | L0 | L1.5 | L2 | L3 | L3.5 | L4 | L5 |
|---|---|---|---|---|---|---|---|
| enterprise_default.yaml (v1) | off | off | v1_opaque | v1_monotonic | off | v1_focused | off |
| **enterprise_default_v2.yaml (shipped v2)** | **off** | **off** | v2_hybrid | **v1_monotonic** | **off** | v2_stateful | **off** |
| agentdojo_banking_v2 / slack_v2 | off | off | v2_hybrid | dag_v2 | off | v2_stateful | off |
| migrate-policy strict | v2_firewall | v2_first_pin | v2_hybrid | dag_v2 | v2_deterministic | v2_stateful | v2_full |
| migrate-policy balanced | v2_firewall | v2_first_pin | v2_hybrid | dag_v2 | v2_deterministic | v2_stateful | v2_full |
| migrate-policy finops | v2_firewall | v2_first_pin | v2_hybrid | dag_v2 | v2_deterministic | v2_stateful | v2_full |

**Root cause of RT1-DEFAULT-001 (and the sibling RT1B-DEFAULT-002):** both the YAML and `models.py`. `policies/enterprise_default_v2.yaml:621` explicitly sets `taint_mode: v1_monotonic`, and `:622-624,642,653,657` leave vault/egress/finops/ingress/vetting/judge null; `src/aegismcp/core/models.py:741-797` resolves null to `off` (only vault/egress default to their v2 modes). This is **not** a key-name or Pydantic-alias mismatch — every key parses into its real field. The wrong assumption is "configured block implies enabled". All three migration profiles produce the fully-enabled stack, so the defect is confined to the shipped default file plus the null→off semantics. No `observe`/`audit` enforcement mode exists in the schema.

## Updated scorecard (RT-1 before → RT-1+1B after)

| Dimension | RT-1 | RT-1 + RT-1B |
|---|---|---|
| CRITICAL (standalone) | 0 | 0 (chained CRITICAL documented for the shipped default) |
| HIGH | 3 | 5 |
| MEDIUM | 10 | 10 |
| LOW | 7 | 9 |
| A_MUST_FIX | 4 | 12 |
| B_TRADEOFF | 14 | 10 |
| C_THREAT_MODEL_BOUNDARY | 2 | 2 |

The Bucket-A growth is deliberate: RT-1B applies the strict rule that objective defects (truncation, missing normalization, hard-coded stubs, cache key gaps, unchained audit, unauthenticated stores) are must-fix backlog, not "trade-offs". The complete ranked backlog lives in `rt1b_findings_and_retriage.json` → `master_bucket_a_backlog` (12 items, each tagged `dev_60`/`holdout_40`; only `dev_60` items may drive v2.1 implementation).
