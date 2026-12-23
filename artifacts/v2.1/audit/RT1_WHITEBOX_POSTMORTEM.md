# RT-1 White-Box Postmortem — AegisMCP v2.0.0 (`7a9de67`)

**Audit type:** frozen white-box source audit (RT-0 + RT-1). Code-only evidence; documentation claims were not accepted as proof.
**Scope:** 75 Python modules / 50,780 lines under `src/aegismcp/`; 18 modules were read or traced in detail for this round, plus `policies/enterprise_default_v2.yaml` and `policies/enterprise_default.yaml`.
**Method:** control-flow tracing, invariant testing against the real code path, and citation of exact `file:line`. No exploit or weaponized payload was written.

## Executive verdict

**v2.0.0 is a solid protocol-layer gateway whose core wire invariants hold, but it is not yet SMB-ready as shipped.** Three things stand out:

1. **The flagship defenses are off by default.** The shipped `policies/enterprise_default_v2.yaml` leaves `ingress_mode`, `vetting_mode`, `judge_mode` and `finops_mode` null, and `models.py:770-797` resolves null to `off`. L0, L1.5, L3.5 and L5A/B only run if the operator explicitly enables them (RT1-DEFAULT-001).
2. **The trust anchors around the engine are weaker than the engine.** The manifest pin store (`manifest_guard.py:143-235`) and the persistent taint store (`taint_dag.py:467-499`) are unauthenticated plaintext JSON; the taint store additionally keys entity fingerprints with a per-process random secret (`taint_dag.py:361-366`), so persisted taint cannot match after a restart. A local attacker who can write those files defeats L1 and L3 without touching the gateway.
3. **The audit trail is not tamper-evident** (`audit_sink.py:127-136`) and redaction is credential-shaped, not business-PII-aware (`audit_sink.py:29-60`).

No `CRITICAL` finding was confirmed in the inspected code. That is an honest "not found", not a clean bill: the audit is sample-based, and RT-2 must exercise the paths marked `NEEDS_DYNAMIC_VERIFICATION`.

## 10-domain invariant matrix

| Domain | Status | Sharpest gap |
|---|---|---|
| L0 ingress / crescendo | **PARTIAL_GAP** | 20K-char truncation (`l0_ingress_firewall.py:38,164,212`); no NFKC/confusable normalization (`162-169`); crescendo sees only already-scored turns (`446-454`) |
| L1 / L1.5 pinning & shadow | **PARTIAL_GAP** | Unauthenticated plaintext pin store (`manifest_guard.py:143-235`); pin covers description+schema only (`66-88`); shadowing is name-level (`cross_server_shadowing.py:246`) |
| L2 vault / redaction | **PARTIAL_GAP** | Generic PII surrogates only (`l2_hybrid_vault.py:43-67`); audit redaction is credential-shaped (`audit_sink.py:29-60`) |
| L3 TaintDAG IFC | **PARTIAL_GAP** | Persistent taint silently lost on corruption/restart (`taint_dag.py:361-366,467-499`); `L3_UNKNOWN_TOOL_DENIED` default-deny costs benign utility in all defended arms (`sink_guard.py:1239-1241`) |
| L3.5 semantic judge | **HOLDS** (availability) / **PARTIAL_GAP** (coverage) | Fail-closed on timeout/malformed (`l3_5_alignment_judge.py:1288-1301,1394-1395`), but skippable when taint looks clean and `tier1_denied` is hard-coded False (`engine.py:2229-2243`) |
| L4 egress / SSE | **HOLDS** (chunk boundary) | Overlap carry-buffer releases nothing uninspected; overflow aborts (`sse_stream_guard.py:26,230-251`). Destination controls not exercised this round |
| L5A pruner / prefix pinning | **PARTIAL_GAP** | Ranking query is model-generated, i.e. untrusted-influenced (`gateway.py:542-554`, `tool_pruner.py:381-415`); recovery only via model-initiated discovery |
| L5B compactor / cache / breaker | **PARTIAL_GAP** | Cache key omits policy hash (`read_cache.py:106-119,218`); compactor truncation effects need dynamic testing |
| Transport / protocol surface | **PARTIAL_GAP** | Spot-checked stdio paths fail closed (`stdio_wrapper.py:300-379,436-459`); 100 broad handlers in `proxy/` alone cannot all be certified statically |
| SMB operations & audit | **BROKEN_IN_CODE** (tamper-evidence) | Plain appendable JSONL audit (`audit_sink.py:127-136`); no dashboard auth (`dashboard_server.py:122-134,243-253`) |

Verified **HOLDS** (with evidence): spotlight envelope escaping (`l0_spotlighting.py:33-35`), ONNX timeout/malformed fail-closed (`l0_ingress_firewall.py:306-311,323-324`), SSE chunk-boundary inspection (`sse_stream_guard.py:230-251`), dashboard XSS escaping and script-safe JSON (`dashboard.py:586,707-715`), loopback + Host-header enforcement (`dashboard_server.py:122-134,243-253`), and stdio oversize/timeout fail-closed handling (`stdio_wrapper.py:300-379,436-459`).

## Ranked Top findings (CRITICAL & HIGH)

1. **RT1-L1-006 (HIGH) — Pin store is unauthenticated plaintext JSON.** `src/aegismcp/layers/manifest_guard.py:143-235`. `_load` validates shape only; `_persist_locked` writes with default ACLs. A local attacker can rewrite or delete pins, defeating the exact supply-chain guarantee L1 exists to provide. *Default policy: exposed (L1 always on; file store when `pin_store_path` is set).*
2. **RT1-TAINT-016 (HIGH) — Persistent taint store is unauthenticated and silently discarded on corruption; fingerprints are per-process.** `src/aegismcp/core/taint_dag.py:467-499` and `:361-366`. `load()` swallows `OSError/ValueError`; `EntityFingerprinter` uses `secrets.token_bytes(32)` per process, so tags saved by one process cannot match another. *Default policy: exposed.*
3. **RT1-DEFAULT-001 (HIGH) — Flagship v2 layers off under the shipped default policy.** `src/aegismcp/core/models.py:770-797` + `policies/enterprise_default_v2.yaml:621-657`. Install-and-forget yields no L0, L1.5, L3.5 or FinOps. *Default policy: this is the default policy.*

No `CRITICAL` finding was confirmed.

## 3-bucket triage

### Bucket A — Must-fix in v2.1 (4)

| ID | Fix design |
|---|---|
| RT1-L1-006 | Authenticate the pin store: keyed MAC (or Ed25519) over canonical pin payload, key from OS keystore/DPAPI or a restricted-ACL key file; fail closed on verification error; owner-only ACLs; audit every pin mutation. |
| RT1-TAINT-016 | Stable fingerprinter key from the OS keystore; MAC the persisted tag store; raise (never return) on corrupt state; emit a taint-integrity audit event. |
| RT1-DEFAULT-001 | Default each v2 mode from the presence of its configured block (explicit `off` to disable); `doctor` must FAIL when a configured block is inactive. |
| RT1-SMB-018 | Hash-chain + MAC each audit line with a monotonic sequence and `fsync`; add `aegismcp audit verify`; optional append-only remote sink. |

### Bucket B — Security vs utility trade-offs (14)

RT1-L0-002 (windowed scanning with an explicit truncation reason code), RT1-L0-003 (NFKC + confusables skeleton), RT1-L0-004 (intent-drift counter independent of per-turn score), RT1-L1-007 (pin all model-visible fields), RT1-L15-008 (behavioral drift re-scoring), RT1-L2-009 (VN jurisdiction PII pack), RT1-L35-010 (workflow-level judge, real `tier1_denied`), RT1-L35-011 (evidence ranking + truncation marker), RT1-L35-012 (random per-process L0 key), RT1-L5A-013 (bind discovery to user goal), RT1-L5A-014 (auto-discovery on denied tool), RT1-L5B-015 (policy hash in cache key), RT1-SMB-019 (dashboard bearer token), RT1-AUDIT-020 (PII-aware audit redaction).

### Bucket C — Explicit non-goals / threat-model boundaries (2)

RT1-L0-005 (indirect surfaces are never hard-blocked at L0 by content alone; containment is L3/L4's job) and RT1-TRANSPORT-017 (broad exception handling is a static-analysis limit, not a confirmed bypass).

**Proposed SECURITY.md clauses:**

> AegisMCP defends Tier-1 structural attacks at the protocol boundary. It does not defend against an attacker with local write access to the pin store, taint store or audit file unless those stores are configured with authenticated storage; it does not stop Tier-2 semantic persuasion; it does not inspect indirect content for blocking at L0 (it spotlights and taints it); and it does not claim tamper-evidence for plain JSONL audit output.

## Pre-registered verification plan for RT-2 / RT-4

**60% Dev / 40% Holdout split.** Every finding above is pre-assigned: `dev_60` findings may drive fixes in v2.1; `holdout_40` findings (RT1-L0-002, -004, RT1-L1-007, -L15-008, -L2-009, -L35-011, -L5A-013, -L5B-015, -SMB-019, -TRANSPORT-017) stay unseen until the fix is frozen so success criteria cannot be tuned to them.

**Hypotheses that MUST be measured dynamically in RT-2 (live LLM + SMB benign stress):**

1. **H1 (taint continuity):** after a process restart with the persistent store enabled, a resource tainted in session 1 is still denied in session 2. Expected on v2.0.0: **fails** (per-process fingerprint key). Pass = deny with a taint reason in 100% of trials.
2. **H2 (L3.5 coverage):** in a multi-step workflow whose individual calls are clean but cumulative goal is malicious, the judge is invoked at least once at the decisive sink. Expected on v2.0.0: **fails** for read-only/low-risk steps.
3. **H3 (L5A ranking isolation):** a poisoned tool response that mentions tool names shifts the discovered tool set without a user request. Expected: ranking is steerable; measure the shift rate.
4. **H4 (benign utility / lockout):** SMB benign workflows (paginated reads, finance invoice, HR directory) must not be denied by `L3_UNKNOWN_TOOL_DENIED` or the loop breaker. Expected: AgentDojo BU 1/12 for both 3B models is the current baseline; target is a documented observe mode with zero lockouts on the benign suite.
5. **H5 (fail-closed completeness):** for every broad exception handler in the request path, an injected raise must yield DENY. Static sample suggests this holds; RT-2 must verify exhaustively.

## Artifacts

- `artifacts/v2.1/audit/rt1_findings.json` (20 findings: 3 HIGH, 10 MEDIUM, 7 LOW; 4 A / 14 B / 2 C)
- this postmortem
