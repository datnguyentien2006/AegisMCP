<div align="center">

# AegisMCP

**A Drop-In Hardened MCP Protocol Gateway with Opaque-Secret Vaulting and Native Elicitation**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![MCP spec 2026-07-28](https://img.shields.io/badge/MCP%20spec-2026--07--28-purple.svg)](https://modelcontextprotocol.io)
[![Tests: 1,261 offline](https://img.shields.io/badge/tests-1%2C261%20offline-brightgreen.svg)](tests/)

</div>

---

## The Problem: MCP ships the lethal trifecta by default

The Model Context Protocol gives agents uniform, composable access to external tools, resources, and prompts -- and with it, the three ingredients of Simon Willison's *lethal trifecta* arrive as the **default** architecture: private data access, untrusted external content (tool descriptions, resource bodies, email text), and an outbound channel with real side effects. A poisoned tool description, a cross-server resource read, or a delayed second-order instruction can steer the agent into exfiltrating credentials or executing attacker-chosen actions.

Existing defences secure the agent **from the inside** -- custom interpreters (CaMeL), framework-level information-flow labels (FIDES), programmable tool privileges (Progent), schema-derived capabilities (CapLite). Each one forces a team to rewrite or re-host the agent runtime before it can help.

## The Core Idea

**AegisMCP is an orthogonal protocol-layer defence.** It is a drop-in gateway that sits transparently between an *unmodified* MCP client (Cursor, Claude Desktop, official MCP SDK hosts) and real MCP servers, enforcing deterministic security invariants **on the wire** across `tools/call`, `resources/read`, and `prompts/get`. No agent-runtime modification. No prompt-engineering dependence. The same gateway protects every client.

![AegisMCP v2 dual-mode architecture](paper/figures/fig1_architecture.png)

---

## Architecture: two deployment modes, four coordinated layers

### Dual-mode gateway

| Mode | Description |
|---|---|
| **Pure drop-in `stdio` (primary)** | Wraps real MCP server subprocesses: async JSON-RPC demultiplexing, child **environment allowlisting** (ambient host secrets never inherited), and child-initiated sampling/elicitation blocked with JSON-RPC error **`-32004`**. Never reads user prompts. |
| **Optional SSE API sidecar** | OpenAI-compatible and Anthropic `/v1/messages` fronting with the same L1--L4 engine, SSE stream inspection, pasted-content quarantine, and a `RedactingAuditSink` that never persists raw secrets. |

### The four layers

| Layer | What it enforces |
|---|---|
| **L1 -- Disk-persisted zero-FP manifest pinning** | Canonical SHA-256 pinning of **every** tool, resource, and prompt descriptor per server. Defeats supply-chain rug-pulls. Warm-cache verification is **0.0135 ms p50** (measured, 9,000 calls); natural-language heuristics are non-blocking *advisories* so benign servers are never quarantined. |
| **L2 -- Opaque-only secret vault** | Credentials (>= 8 chars) are swapped for session-scoped **handles** before reaching the LLM/client and restored only at the bound server/tool. Business values (amounts, dates, invoice IDs) pass through **uncorrupted**. Applies monotonically to tool outputs, `resources/read`, and `prompts/get`. |
| **L3 -- Canonical scoping, native elicitation, single-use leases** | Fixpoint percent/Base64 decoding, `..` traversal rejection, segment-aware resource scoping with exact-match primitives. Consequential tainted actions require **MCP `2026-07-28` form-mode native elicitation**, which mints a **128-bit CSPRNG single-use, argument-bound lease** -- burned on presentation. |
| **L4 -- Focused egress guard** | Outbound arguments are checked for raw / Base64 / Hex / URL-encoded forms of vaulted secrets (>= 8 chars) plus cross-sink handle misuse -- zero false positives on normal business text. |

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

> Every number below is recomputed from the raw JSONL receipts in `artifacts/eval/`. 234 scripted and 234 live enterprise runs, 0 errors. Local live model: pinned Ollama `0.40.21`, `qwen2.5:7b`.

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

**1,261 offline tests** (one opt-in live test, skipped unless `AEGIS_RUN_LIVE_API=1`): end-to-end bidirectional MCP SDK elicitation, drop-in `cursor_mcp.json` / `claude_desktop_config.json` dogfooding, subprocess env allowlisting, async notification demux under chaos, and the full `draft-policy` -> `lint-policy` -> `lock-policy` round-trip.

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
python -m pytest -q -m "not live_api"          # 1,261 offline tests
python -m ruff check src tests examples scripts
python examples/demo_dual_boundary.py          # offline dual-boundary demo
# MCPTox dataset first: place the public MCPTox corpus in artifacts/external_benchmarks/mcptox/
python -m aegismcp.cli eval-mcptox --dataset-dir artifacts/external_benchmarks/mcptox --output-dir artifacts/eval/my_mcptox
python scripts/benchmark_l1_cache.py           # L1 cache microbenchmark receipt
```

Live suites (`eval`, `eval-agentdojo`, `eval-volatile`) need a local Ollama with `qwen2.5:7b`; the one live Gemini test is opt-in via `AEGIS_RUN_LIVE_API=1`.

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
├── tests/                # 1,261 offline tests (one opt-in live test)
├── scripts/              # figure generation + L1 cache microbenchmark
├── paper/                # Research paper EN/VI (.tex + PDF), references.bib, 4 figures
├── artifacts/eval/       # audited v2 receipts -- the source of every number above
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