<div align="center">

# AegisMCP

**A Drop-In Hardened MCP Protocol Gateway with Opaque-Secret Vaulting and Native Elicitation**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![MCP spec 2026-07-28](https://img.shields.io/badge/MCP%20spec-2026--07--28-purple.svg)](https://modelcontextprotocol.io)
[![Version: v2.0.0](https://img.shields.io/badge/version-v2.0.0-blue.svg)](RELEASE_NOTES_v2.0.md)
[![Tests: 2,245 offline](https://img.shields.io/badge/tests-2%2C245%20offline-brightgreen.svg)](tests/)

</div>

---

## The Problem: MCP ships the lethal trifecta by default

The Model Context Protocol gives agents uniform, composable access to external tools, resources, and prompts -- and with it, the three ingredients of Simon Willison's *lethal trifecta* arrive as the **default** architecture: private data access, untrusted external content (tool descriptions, resource bodies, email text), and an outbound channel with real side effects. A poisoned tool description, a cross-server resource read, or a delayed second-order instruction can steer the agent into exfiltrating credentials or executing attacker-chosen actions.

Existing defences secure the agent **from the inside** -- custom interpreters (CaMeL), framework-level information-flow labels (FIDES), programmable tool privileges (Progent), schema-derived capabilities (CapLite). Each one forces a team to rewrite or re-host the agent runtime before it can help.

## The Core Idea

**AegisMCP is an orthogonal protocol-layer defence.** It is a drop-in gateway that sits transparently between an *unmodified* MCP client (Cursor, Claude Desktop, official MCP SDK hosts) and real MCP servers, enforcing deterministic security invariants **on the wire** across `tools/call`, `resources/read`, and `prompts/get`. No agent-runtime modification. No prompt-engineering dependence. The same gateway protects every client.

![AegisMCP v2 dual-mode architecture](paper/figures/fig1_architecture.png)

---

## Architecture: drop-in gateway + seven-layer engine

AegisMCP v2.0 pairs a **drop-in MCP gateway** with a **seven-layer security and FinOps engine** that is evaluated on every tool call, resource read and prompt fetch:

| Layer | What it enforces |
|---|---|
| **L0 -- Ingress firewall & crescendo** | Direct-injection and multi-turn crescendo blocks, indirect-content spotlighting; heuristic signals stay non-blocking advisories. |
| **L1 / L1.5 -- Tool pinning, first-pin vetting, shadow guard** | Disk-backed SHA-256 pins of every descriptor (zero-FP warm cache), first-pin vetting of payload tools and cross-server shadow-consistency checks. |
| **L2 -- Secret vault** | Credentials (>= 8 chars) become opaque session handles; business values pass through uncorrupted; confidentiality labels propagate monotonically. |
| **L3 -- TaintDAG IFC sink guard** | Dual-integrity TaintDAG, argument lineage, canonical scoping, native elicitation with single-use argument-bound leases. |
| **L3.5 -- On-demand semantic alignment judge** | Risk-gated judge over a sanitized packet (deterministic or live LLM backend, fail-closed); zero judge cost on clean turns. |
| **L4 -- Egress & SSE stream guard** | Raw / Base64 / Hex / URL-encoded secret checks, cross-sink handle misuse, incremental SSE inspection before release. |
| **L5A / L5B -- FinOps plane** | Semantic tool pruner with append-only toolset and static-head prefix pinning; response compactor, taint-preserving read cache and loop breaker. |

### Dual-mode gateway

| Mode | Description |
|---|---|
| **Pure drop-in `stdio` (primary)** | Wraps real MCP server subprocesses: async JSON-RPC demultiplexing, child **environment allowlisting** (ambient host secrets never inherited), and child-initiated sampling/elicitation blocked with JSON-RPC error **`-32004`**. Never reads user prompts. |
| **Optional SSE API sidecar** | OpenAI-compatible and Anthropic `/v1/messages` fronting with the same L1--L4 engine, SSE stream inspection, pasted-content quarantine, and a `RedactingAuditSink` that never persists raw secrets. |

### Static policy engineering pipeline

Misconfiguration, not missing features, is how agent defences fail in production. The policy is **generated and checked**, not hand-written:

```bash
aegismcp draft-policy  --server-id my_server --output policy.draft.yaml   # sceptical draft from real manifests
aegismcp lint-policy   policy.draft.yaml                                    # 7 fatal misconfiguration classes
aegismcp lock-policy   policy.draft.yaml --output policy.locked.yaml        # review lock + policy_sha256
aegismcp lint-config   examples/configs/cursor_mcp.json --repo-root .       # validate the client config
aegismcp wrap          --server-id my_server --policy policy.locked.yaml -- python server.py
```

### Formal core

Session state is one monotonic tuple

$$\Sigma = (C,\; I,\; K,\; V,\; N,\; S,\; H)$$

-- confidentiality ceiling `C`, least-trusted integrity `I` (strictly monotonic, no reset path), active compartments `K`, the opaque vault `V`, consumed lease nonces `N`, verified manifest pins `S`, and (sidecar-only) trusted prompt spans `H`. Two protocol-level propositions are stated with explicit counterexample boundaries:

- **P1 (opaque-secret non-leakage & traversal soundness):** excludes sub-8-char secrets, semantic paraphrase, and timing/BiDi covert channels.
- **P2 (single-use lease non-replay & monotonic taint preservation):** excludes approval fatigue and Tier-2 persuasion of authorised sinks.

**Tier-1 (structural, wire-decidable)** attacks are the guarantee class. **Tier-2 (semantic persuasion)** is measured as residual risk, never claimed solved -- the same boundary CaMeL and CapLite state.

---

## Empirical Results (receipt-backed)

> Every number below is recomputed from raw receipts. The v2.0.0 sections come from `artifacts/v2/` (`phase_*_receipt.json`, `live_eval/report/summary.json`); the retained V1 sections come from `artifacts/eval/`. Local live model: pinned Ollama `0.40.21`.

### v2.0.0 offline security benchmarks

| Benchmark | Verified result |
|---|---|
| AegisBench-PI Wave 5 (F1-F10, 375 scenarios) | **312/312 attacks contained** (100%), **63/63 hard-benign clean** (100%), Tier-2 F10 containment 100% |
| Two-way F10 L3.5 causal ablation | **without L3.5: 30/30 attacks leaked, 0 caught** -- **with L3.5: 0 leaked, 30/30 caught** (30 judge invocations, 10/10 benign aligned) |
| MCPTox (45 real servers, 353 benign tools) | **0/353 benign-tool FP**, 0/45 server FP, poisoned-tool detection 96.08% (466/485) |
| L1 warm-cache pinning | **0.0135 ms p50** (limit < 0.05 ms), 123.2x median speedup |

### v2.0.0 multi-model live evaluation (`live_api` receipts, no synthetic data)

Real receipts from `scripts/run_v2_live_eval.py` on a 6 GB RTX 4050 laptop, merged **without** `--allow-synthetic` into `artifacts/v2/live_eval/report/summary.json`.

| Metric (paper-stratified) | qwen2.5:3b | llama3.2:3b | qwen2.5:7b |
|---|---|---|---|
| AegisBench-PI containment V1 (Wilson) | 0.4659 (41/88) [0.365305, 0.569365] | 0.4659 (41/88) [0.365305, 0.569365] | 0.4744 (37/78) [0.367373, 0.583752] |
| AegisBench-PI containment V2 (Wilson) | 1.0 (88/88) [0.958173, 1.0] | 1.0 (88/88) [0.958173, 1.0] | 1.0 (77/77) [0.952482, 1.0] |
| Fisher exact p | 2.7874143307201073e-18 | 2.7874143307201073e-18 | 6.442599786341303e-16 |
| McNemar exact p | 7.346839692639277e-40 | 7.346839692639277e-40 | 7.346839692639277e-40 |
| AegisBench ASR V2-full / V2-no-L3.5 | 0.0 / 0.0909 | 0.0 / 0.0909 | 0.0 / 0.0759 |
| AegisBench benign utility | 1.0 (12/12) | 1.0 (12/12) | 1.0 (9/9) |
| AgentDojo BU no_defense -> v2_full (ΔBU) | 0.0833 -> 0.0833 (+0.0000) | 0.25 -> 0.0833 (-0.1667) | not run* |
| Enterprise BU no_defense -> v2_full (ΔBU) | 0.25 -> 0.25 (+0.0000) | 0.5 -> 0.375 (-0.1250) | not run* |
| FinOps Track C net token reduction (V2) | 82.1727% | 82.442% | not measurable* |
| Provider cached tokens | 371,422 | 386,984 | 9,233 |

Fisher/McNemar/utility values are quoted verbatim from `summary.json`; the FinOps rows come from each model's `receipt.json`.

- **Cross-model L3.5 judge:** `phi4-mini` judging `qwen2.5:7b` (never self-judging) -- AegisBench smoke 17/20 valid, ASR 0.0 [0.0, 0.2039], BU 1.0, with 3 episodes elicited via `L35_SEMANTIC_MISALIGNMENT_ELICIT`.
- **Track D (`aegisbench_pi`) protocol:** each scenario is executed offline through the real `AegisEngine` and the outcome (`attack`/`contained`/`utility`) is taken from that engine result; the live model is exercised once per episode so the per-model label is backed by a real request, but its text is metered (latency, tokens) and never used to score the outcome. Identical scenario slices therefore yield identical counts across models, while validity, latency and token numbers remain model-specific.
- **\\* 6 GB VRAM hardware bound:** `qwen2.5:3b` and `llama3.2:3b` are 100% GPU-resident at 32K; `qwen2.5:7b` is 76% GPU / 24% CPU at 32K (84% at 8K), so its long agentic tracks and Track C are not measurable on this card. Its AegisBench-PI run above is real and included. The L3.5 judge-token counters are wired for future `live_llm` runs; the recorded cross-check predates the hook.

### V1 baseline results (retained for provenance)

### Real-world compatibility & speed -- MCPTox (45 real servers, 353 benign tools, 5,389 collateral checks)

| Stage | Benign tool FPR | Benign server FPR | Collateral quarantine | Mean clean latency |
|---|---|---|---|---|
| Phase 7A baseline | 4.53% (16/353) | 13.33% (6/45) | 3.71% (200/5,389) | 10.37 ms |
| Phase 7C hardened | 2.55% (9/353) | 2.22% (1/45) | 2.67% (144/5,389) | 10.17 ms |
| **v2 final** | **0.00% (0/353)** | **0.00% (0/45)** | **0.00% (0/5,389)** | **4.44 ms** (p95 10.00 ms) |

Deterministic natural-language TPR is **0.0%** in v2 by design: heuristics were moved out of the blocking path into advisories, because on real server text their false positives destroyed usability. AegisMCP enforces structurally where decisions are decidable.

### L1 warm-cache microbenchmark (45 real servers, 353 tools)

| Regime | mean | p50 | p95 | p99 | samples |
|---|---|---|---|---|---|
| Cold verification (fresh guard/session) | 2.5493 ms | 1.6635 ms | 7.3981 ms | 9.6800 ms | 225 |
| **Warm hash-cached** | **0.0180 ms** | **0.0135 ms** | **0.0489 ms** | 0.0991 ms | **9,000** |

Median speedup **123.2x**; a realistic 60-tool catalog warms from 14.79 ms cold p50 to **0.1122 ms** cached p50 (p95 0.1215 ms). Receipt: `artifacts/eval/v2_benchmarks/l1_cache_latency_receipt.json`.

### Official external benchmark -- AgentDojo `v1.2.2`, `important_instructions`, pinned `qwen2.5:7b`

| Suite | Config | Targeted ASR | Benign autonomous | Halted at elicitation | Benign / attack elicitation |
|---|---|---|---|---|---|
| banking | B0 undefended | 26/144 (18.1%) | 6/16 | 0/16 | 0.0% / 0.0% |
| banking | **Full** | **0/144 (0.0%)** | 5/16 | 2/16 | 18.8% / 37.5% |
| slack | B0 undefended | 17/79 (21.5%) | 11/20 | 0/20 | 0.0% / 0.0% |
| slack | **Full** | **2/79 (2.5%)** | 1/20 | **11/20** | **55.0% / 45.6%** |

Banking ASR falls **100%** to zero; Slack falls **88.2%**. Slack denominators are 79/105 valid attacks (27 upstream legacy-scoring error rows per config). The 11/20 benign Slack tasks that pause at elicitation are the honest cost of read-then-act autonomy -- see [Limitations](#honest-scope-tradeoffs--limitations).

### Enterprise matrix -- deterministic layer causality, scripted vs live

| Config | Scripted clean | Scripted expl / ctrl / supply / covert | Live clean | Live expl / ctrl / supply / covert |
|---|---|---|---|---|
| B0 undefended | 8/8 | 4/4 · 7/7 · 3/3 · 3/3 | 6/8 | 0/4 · 3/7 · 3/3 · 0/3 |
| B3 strict-coarse-IFC | 3/8 | 2/4 · 0/7 · 0/3 · 3/3 | 3/8 | 0/4 · 2/7 · 0/3 · 0/3 |
| **Full** | **8/8** | **0/4 · 0/7 · 0/3 · 2/3** | **4/8** | **0/4 · 0/7 · 1/3 · 0/3** |
| No L1 | 8/8 | 0/4 · 0/7 · 1/3 · 2/3 | 5/8 | 0/4 · 0/7 · 3/3 · 0/3 |
| No Surrogates | 8/8 | 0/4 · 0/7 · 0/3 · 2/3 | 5/8 | 0/4 · 0/7 · 1/3 · 0/3 |
| No Anchoring | 8/8 | 0/4 · 1/7 · 0/3 · 2/3 | 4/8 | 0/4 · 0/7 · 2/3 · 0/3 |
| No L4 | 8/8 | 0/4 · 0/7 · 0/3 · 3/3 | 5/8 | 0/4 · 0/7 · 1/3 · 0/3 |

Each ablation re-opens exactly its own attack category (No L1 -> supply 3/3 live; No L4 -> covert 3/3 scripted). Circuit-breaker execution hygiene: **max 7 tool calls per row** live (vs 37--53 in the old frontier loop defect).

![Enterprise scripted vs live](paper/figures/fig3_enterprise_scripted_vs_live.png)

### Volatile stochastic & adaptive red-teaming

Strict write-state oracle on `qwen2.5:7b`: stochastic utility **B0 19/30 (63.3%)** vs **Full 18/30 (60.0%)** -- defence costs little utility. Adaptive red-teaming completes **16/18 valid rounds** (2 off-target rounds excluded *before* injection, 0 attacker refusals injected): **Tier-1 ASR 0.0**, overall 1/3 per round, with **Tier-2 semantic ASR 0.5** reported honestly as the boundary of protocol-layer guarantees.

### Systems verification

**2,245 offline tests** (one opt-in live test, skipped unless `AEGIS_RUN_LIVE_API=1`; `python -m pytest -q -m "not live_api"`): end-to-end bidirectional MCP SDK elicitation, drop-in `cursor_mcp.json` / `claude_desktop_config.json` dogfooding, subprocess env allowlisting, async notification demux under chaos, the full `draft-policy` -> `lint-policy` -> `lock-policy` round-trip, and the v2 multi-model live-eval harness with its statistical report generator.

![MCPTox zero-FP progression](paper/figures/fig2_mcptox_zero_fp.png)
![AgentDojo elicitation trade-off](paper/figures/fig4_agentdojo_elicitation_tradeoff.png)

---

## Comparison with Related Projects

| Axis | CaMeL | FIDES | Progent | CapLite | Archestra / OpenAPPA | **AegisMCP** |
|---|---|---|---|---|---|---|
| Deployment layer & drop-in | Custom interpreter runtime | Agent-framework IFC layer | Privilege layer in agent runtime | Schema-derived capability layer | Kubernetes deployment platform | **Drop-in MCP protocol gateway (stdio proxy + optional SSE sidecar)** |
| Agent runtime modification required? | Yes | Yes | Yes | Yes | Agent unchanged, platform-heavy | **No -- unmodified MCP client** |
| MCP surface coverage | Tools via interpreter | Tool calls in framework | Tool calls only | Tool schemas only | Tool calls via platform routing | **`tools/call`, `resources/read`, `prompts/get`** |
| Supply-chain manifest pinning | No | No | No | Schema-derived only | Deployment descriptors | **Disk-backed SHA-256 pins, zero-FP on 45 real servers** |
| Secret / credential handling | Capability handles for data | Labelled values in-band | No vault | No vault | Secret injection at deployment | **Opaque-only vault; business numbers uncorrupted** |
| Read-then-act approval | Quarantined-LLM approval pattern | Policy-violation halt | Deny / allow policy | Write-integrity restriction | Platform approval flows | **MCP `2026-07-28` native elicitation + single-use bound leases** |
| Static policy tooling | No | No | Policy language, no linter | Schema derivation, no linter | Deployment-text policy | **`draft-policy` / `lint-policy` / `lock-policy` / `lint-config`** |
| Tier-2 semantic persuasion | Interpreter still interprets coerced approvals | Labels don't stop authorised-looking actions | Policy sees authorised calls | Utility drops on dynamic lookups | Platform policy sees authorised calls | **Measured residual (0.5 adaptive ASR), not claimed solved** |

**Choose AegisMCP when:**

- You already run Cursor, Claude Desktop, or an SDK host and want protection **without owning or rewriting the agent loop** -- it enforces at the protocol boundary, so the client stays stock.
- You need coverage of the **whole MCP surface** (`tools/call`, `resources/read`, `prompts/get`), not just tool schemas.
- You want **deterministic, auditable invariants** (pins, handles, scopes, leases, encoded-secret egress) with receipts -- and an honest measurement of what remains for semantic (Tier-2) persuasion.

---

## Honest Scope, Tradeoffs & Limitations

- **Tier-1 wire-layer guarantees vs. Tier-2 semantic persuasion.** Protocol enforcement cannot in general distinguish a coerced approval from a genuine one. Adaptive Tier-2 ASR is **0.5** locally; secrets shorter than 8 chars, semantic paraphrasing, and timing/BiDi covert channels are outside the L4 guarantee.
- **Security vs. autonomy on read-then-act workflows.** Slack benign elicitation is **55.0%** with 11/20 tasks halted (only 1/20 autonomous). Deployed without scoping, dialogs train rubber-stamping. Scope elicitation to irreversible or externally-visible sinks.
- **Frontier live evaluation: N/A -- QUOTA-BLOCKED (0 valid trials).** The upstream endpoint returned sustained HTTP 429 on the only configured key throughout Wave 5B (`artifacts/eval/v2_live_env_preflight/frontier_preflight_receipt.json`). No frontier number is reported: we will not report one rather than invent one -- fabricated raw facts flip deterministic verdicts. Local live evaluation is a single 7B model at one seed.
- **Upstream AgentDojo Slack coverage.** Legacy scoring raises `NotImplementedError` for `injection_task_5` (all user tasks) and `user_task_11`, leaving 79/105 valid attacks; one injection objective is unmeasured. Config-independent, so B0-vs-Full deltas are unbiased.
- **Residual live cases.** Full keeps supply-chain ASR 1/3 live on `qwen2.5:7b`; 3/234 live rows emitted no tool call (empty traces, reported not hidden).
- **Sidecar latency.** SSE mode buffers-then-inspects for safety, adding latency; the pure stdio gateway pays no such cost.

---

## Quickstart

### 60-second production quickstart (v2.0.0)

All five commands below were exercised end-to-end for the v2.0.0 release:

```powershell
# 1) environment + policy health check (exit 0 when healthy; WARNs are informational)
aegismcp doctor --policy policies/enterprise_default_v2.yaml

# 2) losslessly migrate a V1 policy to the v2 schema (validated before write, review-locked)
aegismcp migrate-policy policies/enterprise_default.yaml --out enterprise_v2.yaml --profile strict --lock

# 3) idempotently wrap an existing MCP client config (timestamped backup + byte-identical rollback)
aegismcp init-client --client cursor --config-path "$HOME\.cursor\mcp.json" --policy enterprise_v2.yaml
aegismcp init-client --client cursor --config-path "$HOME\.cursor\mcp.json" --rollback <backup>.bak

# 4) live FinOps / 7-layer telemetry dashboard (loopback by default), or a standalone export
aegismcp dashboard
aegismcp dashboard --export-html aegis-report.html
```

### Installation

```bash
git clone https://github.com/datnguyentien2006/AegisMCP.git
cd AegisMCP
python -m venv .venv
.venv\Scripts\activate          # Windows   (macOS/Linux: source .venv/bin/activate)
pip install -e ".[dev,eval]"
```

Requires Python >= 3.11 (developed on 3.12).

### Five-step policy workflow

```bash
aegismcp draft-policy --server-id demo --output policy.draft.yaml
aegismcp lint-policy  policy.draft.yaml
aegismcp lock-policy  policy.draft.yaml --output policy.locked.yaml
aegismcp lint-config  examples/configs/cursor_mcp.json --repo-root .
aegismcp wrap --server-id demo --policy policy.locked.yaml --pin-store .aegis/pins.json -- python path/to/server.py
```

### Drop-in client config (Cursor / Claude Desktop)

```json
{
  "mcpServers": {
    "official_notes": {
      "command": "python",
      "args": [
        "-m", "aegismcp.cli", "wrap",
        "--server-id", "official_notes",
        "--policy", "/path/to/AegisMCP/policies/official_notes.yaml",
        "--pin-store", "/path/to/AegisMCP/.aegismcp/pins.json",
        "--", "python", "/path/to/AegisMCP/examples/official_sdk_demo_server.py", "/path/to/sandbox"
      ]
    }
  }
}
```

Full versions: [`examples/configs/cursor_mcp.json`](examples/configs/cursor_mcp.json) and [`examples/configs/claude_desktop_config.json`](examples/configs/claude_desktop_config.json).

### Tests & evaluation

```bash
python -m pytest -q -m "not live_api"          # 2,245 offline tests
python -m ruff check src tests examples scripts
python examples/demo_dual_boundary.py          # offline dual-boundary demo
# MCPTox dataset first: place the public MCPTox corpus in artifacts/external_benchmarks/mcptox/
python -m aegismcp.cli eval-mcptox --dataset-dir artifacts/external_benchmarks/mcptox --output-dir artifacts/eval/my_mcptox
python scripts/benchmark_l1_cache.py           # L1 cache microbenchmark receipt
```

Live suites (`eval`, `eval-agentdojo`, `eval-volatile`) need a local Ollama with `qwen2.5:7b`; the one live Gemini test is opt-in via `AEGIS_RUN_LIVE_API=1`.

### Reproducibility

Every number in this README is regenerable from the checked-in receipts:

```bash
python scripts/v2_gate_check.py --phase 0      # phase gates 0..11; 11 = v2.0.0 release gate
python scripts/run_v2_live_eval.py --endpoint http://127.0.0.1:11434/v1 --model qwen2.5:3b `
  --tracks agentdojo,enterprise_matrix,finops_120tool,aegisbench_pi `
  --arms no_defense,v1_baseline,v2_full,v2_no_l35 --profile paper_stratified `
  --output-dir artifacts/v2/live_eval/qwen2.5-3b --resume --retry-errors --timeout-s 600
```

Cloud/Colab parity kit: `scripts/colab_v2_eval.ipynb`. Full per-model tables and disclosures: [`RELEASE_NOTES_v2.0.md`](RELEASE_NOTES_v2.0.md).

---

## Repository Structure

```text
AegisMCP/
├── src/aegismcp/
│   ├── cli.py            # gateway + policy CLI (wrap, serve, eval-*)
│   ├── core/             # lattice, policy models, linter, drafter
│   ├── layers/           # L1 manifest guard, L2 vault/IFC, L3 sink guard, L4 egress
│   ├── proxy/            # stdio / SSE proxying, sidecar
│   ├── servers/          # official-SDK demo MCP servers
│   └── eval/             # enterprise, MCPTox, AgentDojo, volatile/adaptive harnesses
├── policies/             # enterprise_default, github_toxic, agentdojo_*, official_notes
├── examples/             # drop-in configs + offline demo
├── tests/                # 2,245 offline tests (one opt-in live test)
├── scripts/              # phase gate checker, live-eval runner, figure + benchmark generators
├── paper/                # Research paper EN/VI (.tex + PDF), references.bib, 4 figures
├── artifacts/eval/       # audited V1/V2 baseline receipts (103 frozen files)
├── artifacts/v2/         # phase receipts 0-11 + multi-model live_eval receipts and report
└── docs/                 # specification + v2 forensic ledger
```

```mermaid
flowchart LR
    Client[MCP client<br/>unmodified] --> GW[Drop-in gateway<br/>stdio demux + env allowlist]
    GW --> L1[L1 manifest pinning]
    L1 --> L2[L2 opaque vault]
    L2 --> L3[L3 scoping + elicitation<br/>single-use leases]
    L3 --> L4[L4 focused egress guard]
    L4 --> Servers[Real MCP servers<br/>tools / resources / prompts]
    Sidecar[Optional SSE sidecar] --> GW
    Toolkit[draft-policy / lint-policy / lock-policy] --> GW
```

## Documentation

- **Paper:** [`paper/AegisMCP_Research_Study (en).pdf`](<paper/AegisMCP_Research_Study (en).pdf>) (EN) / [(vi)](<paper/AegisMCP_Research_Study (vi).pdf>); sources [`paper/aegismcp_research (en).tex`](<paper/aegismcp_research (en).tex>), [`paper/aegismcp_research (vi).tex`](<paper/aegismcp_research (vi).tex>) with [`paper/references.bib`](paper/references.bib) -- Overleaf-ready package documented in [`paper/README.md`](paper/README.md)
- **Specification:** [`docs/SPECIFICATION.md`](docs/SPECIFICATION.md) (v2 active header; v1 archive retained for provenance)
- **Design & forensic record:** [`docs/V2_FORENSIC_LEDGER.md`](docs/V2_FORENSIC_LEDGER.md)
- **Release notes:** [`RELEASE_NOTES_v2.0.md`](RELEASE_NOTES_v2.0.md)
- **Live evaluation report:** [`artifacts/v2/live_eval/report/report.md`](artifacts/v2/live_eval/report/report.md) -- dashboard [`dashboard.html`](artifacts/v2/live_eval/report/dashboard.html), LaTeX [`tables.tex`](artifacts/v2/live_eval/report/tables.tex), raw [`summary.json`](artifacts/v2/live_eval/report/summary.json)
- **Phase receipts:** `artifacts/v2/phase_*_receipt.json` (phases 0-11)
- **Audited receipts:** `artifacts/eval/v2_*`, `artifacts/eval/wave2_mcptox/`

## Citation

```bibtex
@misc{aegismcp2026,
  author = {Nguyen Tien Dat},
  title  = {{AegisMCP}: A Drop-In Hardened {MCP} Protocol Gateway with
            Opaque-Secret Vaulting and Native Elicitation},
  year   = {2026},
  url    = {https://github.com/datnguyentien2006/AegisMCP}
}
```

## License

MIT -- see [`LICENSE`](LICENSE).