<div align="center">

# AegisMCP

**A drop-in hardened MCP protocol gateway with a seven-layer defense-in-depth security engine and FinOps token-optimization plane.**

AegisMCP v2.0.0 sits transparently between an *unmodified* MCP client and real MCP servers, enforcing deterministic security invariants on the wire (pinning, vaulting, IFC, elicitation leases, egress) while pruning tool schemas and compacting observations so 120-tool enterprise deployments stay fast, cheap and accurate.

[![Version: v2.0.0](https://img.shields.io/badge/version-v2.0.0-blue.svg)](RELEASE_NOTES_v2.0.md)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![MCP spec 2026-07-28](https://img.shields.io/badge/MCP%20spec-2026--07--28-purple.svg)](https://modelcontextprotocol.io)
[![Offline suite: 2,245 passed](https://img.shields.io/badge/offline_suite-2%2C245%20passed-brightgreen.svg)](tests/)
[![AegisBench-PI: 375/375](https://img.shields.io/badge/AegisBench--PI-375%2F375-brightgreen.svg)](artifacts/v2/phase_08_l35_semantic_judge_receipt.json)
[![Live FinOps: 82.17% / 82.44% tokens](https://img.shields.io/badge/live_FinOps-82.17%25%20%2F%2082.44%25%20tokens-blueviolet.svg)](artifacts/v2/live_eval/report/summary.json)
[![Warm L1: 0.008 ms](https://img.shields.io/badge/warm_L1-0.008%20ms-informational.svg)](artifacts/v2/phase_11_release_receipt.json)

</div>

---

## Table of contents

| Section | What you get |
|---|---|
| [Why v2.0?](#the-problem-security-blind-spots--finops-debt) | The enterprise MCP threat model, the context-window crisis and the V1 -> V2 upgrade matrix |
| [Architecture](#architecture-seven-layers) | Mermaid request pipeline + layer-by-layer specification table |
| [Quickstart](#installation--60-second-production-quickstart) | Install, five verified production commands, CLI reference |
| [Policy-as-code](#policy-as-code-v2-configuration) | Annotated real YAML from `policies/enterprise_default_v2.yaml` |
| [Benchmarks](#verified-benchmarks--multi-model-live-evaluation) | Offline security/latency results and the multi-model `live_api` evaluation |
| [Methodology & limits](#c-methodology-disclosures-limitations--hardware-bounds) | Track D protocol, 6 GB VRAM bounds, judge-token telemetry |
| [Reproducibility](#reproducibility--verification-gates) | Exact commands and bundled artifacts |
| [Repository](#repository-structure) | Layout, security posture, citation, license |

---

## The Problem: Security Blind Spots + FinOps Debt

MCP gives agents uniform, composable access to external tools, resources and prompts -- and with it the **lethal trifecta** arrives by default: private data access, untrusted external content, and an outbound channel with real side effects. In production, naive MCP deployments fail on two fronts:

**Security blind spots**

- **Indirect prompt injection** -- instructions hidden in tool results, resource bodies or email text steer the agent.
- **Tool poisoning & rug-pulls** -- a server mutates a tool description after it was trusted.
- **Cross-server tool shadowing** -- one server redefines a tool another server owns.
- **Crescendo escalation** -- innocent-looking turns accumulate into a dangerous one.
- **Secret leakage** -- credentials echoed into arguments, responses or logs.
- **Covert egress** -- Base64/hex/URL-encoded exfiltration over tool arguments or SSE streams.

**FinOps & context-window crisis**

Exposing 120+ enterprise tool schemas injects roughly 18K-22K prompt tokens *per turn*. That destroys KV-cache reuse, inflates latency and cost, and degrades small-model accuracy. Most teams either ship every schema (and pay) or drop tools (and lose recall).

### V1 -> V2 upgrade matrix

| Area | v1.0 | **v2.0.0** |
|---|---|---|
| Enforcement stack | L1-L4 gateway, monotonic taint | **L0-L5B engine**, dual-integrity TaintDAG |
| Ingress | -- | **L0** direct-injection + crescendo firewall, indirect spotlighting |
| Supply chain | L1 manifest pins | L1 pins + **L1.5 first-pin vetting** + cross-server shadow guard |
| Secrets / IFC | L2 opaque vault | L2 vault + **monotonic labels**, declassification schemas |
| Sink guard | L3 scoping + elicitation | L3 **TaintDAG argument lineage**, native elicitation, single-use leases |
| Semantic judge | -- | **L3.5** on-demand judge (deterministic or live LLM), fail-closed |
| Egress / streams | L4 focused egress | L4 stateful egress + **incremental SSE stream guard** |
| FinOps | -- | **L5A** semantic tool pruner + static-head prefix pinning; **L5B** compactor, read cache, loop breaker |
| Policy lifecycle | v1 schema | v2 schema + `migrate-policy`, `doctor`, `init-client`, `dashboard` |
| Evaluation | scripted/live enterprise, AgentDojo, MCPTox | + **unified multi-model live harness** (4 tracks), statistical V1-vs-V2 report, Colab kit |
| Backward compatibility | baseline | **V1 policies still load**; 103/103 frozen V1 artifacts byte-identical |

---

## Architecture: Seven Layers

AegisMCP combines a **drop-in MCP gateway** (pure stdio proxy, optional SSE sidecar) with a **seven-layer engine** evaluated on every `tools/call`, `resources/read` and `prompts/get`.

```mermaid
flowchart LR
    Client["MCP client<br/>(unmodified)"]
    subgraph Engine["AegisMCP gateway / sidecar engine"]
        direction TB
        L0["L0 ingress firewall<br/>crescendo + spotlighting"]
        L1["L1 manifest pinning<br/>L1.5 first-pin + shadow guard"]
        L2["L2 opaque secret vault<br/>+ IFC labels"]
        L3["L3 TaintDAG sink guard<br/>scoping + elicitation"]
        L35["L3.5 semantic judge<br/>on-demand, fail-closed"]
        L4["L4 egress + SSE guard"]
        L5A["L5A tool pruner<br/>static-head prefix pinning"]
        L5B["L5B compactor / read cache<br/>loop breaker"]
        Tel["Telemetry dashboard<br/>(loopback, redacted)"]
    end
    Servers["Upstream MCP servers<br/>tools · resources · prompts"]
    Client -->|"MCP request"| L0
    L0 --> L1 --> L2 --> L3 --> L35 --> L4 --> L5A --> L5B --> Servers
    Servers -->|"tool result"| L5B
    L5B --> L4
    L4 --> L2
    L2 --> Client
    L4 -.->|"audit events"| Tel
```

Two deployment modes share the same engine:

| Mode | Description |
|---|---|
| **Pure drop-in `stdio` (primary)** | Wraps real MCP server subprocesses: async JSON-RPC demultiplexing, child **environment allowlisting** (ambient host secrets never inherited), child-initiated sampling/elicitation blocked with JSON-RPC error **`-32004`**. Never reads user prompts. |
| **Optional SSE API sidecar** | OpenAI-compatible and Anthropic `/v1/messages` fronting with the same engine, SSE stream inspection, pasted-content quarantine, and a `RedactingAuditSink` that never persists raw secrets. |

### Layer-by-layer specification

| Layer | Threat / cost target | Core mechanism | Measured latency (receipt) | Key actions |
|---|---|---|---|---|
| **L0** | Direct injection, crescendo, indirect content | Heuristic + optional ONNX classifier, spotlighting, session window | p95 **0.0986 ms** (`phase_06`) | `ALLOW`, `BLOCK`, `SPOTLIGHT` |
| **L1** | Supply-chain rug-pull, tool poisoning | Disk-persisted SHA-256 pin of every tool/resource/prompt descriptor | warm p50 **0.0135 ms** (`l1_cache_latency_receipt`), **0.0073-0.008 ms** (`phase_09`/`phase_11`) | `ALLOW`, `BLOCK` |
| **L1.5** | Cross-server shadowing, malicious payload tools | First-pin vetting, shadow-consistency correlation | cold p95 **0.1882 ms** (`phase_07`) | `ALLOW`, `QUARANTINE`, `ELICIT` |
| **L2** | Secret leakage to the model, label confusion | Opaque vault handles, monotonic IFC labels, pasted-content quarantine | combined L2-L4 p95 **0.4994 ms** (`phase_03`) | `VAULT`, `REDACT`, `LABEL` |
| **L3** | Tainted sinks, traversal, confused deputy | TaintDAG dual integrity, argument lineage, canonical scoping, native elicitation + single-use leases | *(combined above)* | `ALLOW`, `BLOCK`, `ELICIT` (HITL) |
| **L3.5** | Tier-2 semantic persuasion | Risk-gated judge over a sanitized packet (deterministic or live LLM), fail-closed | p95 **0.051 ms** deterministic (`phase_08`) | `ALLOW`, `BLOCK`, `ELICIT` |
| **L4** | Covert egress, encoded secrets, SSE smuggling | Raw/Base64/Hex/URL-encoded checks, cross-sink misuse, incremental SSE inspection | *(combined above)* | `ALLOW`, `BLOCK`, `REDACT` |
| **L5A** | Context bloat, 120-tool schema cost | Semantic tool pruner, append-only toolset, static-head prefix pinning | p95 **2.3166 ms** (`phase_04`) | `PRUNE`, `PIN` |
| **L5B** | Long observations, runaway loops, re-reads | Response compaction, blob slicing, taint-preserving read cache, loop breaker | p95 **1.8199 ms** (`phase_05`) | `COMPACT`, `CACHE`, `BREAK` |

### Formal core

Session state is one monotonic tuple `Σ = (C, I, K, V, N, S, H)` -- confidentiality ceiling, least-trusted integrity (strictly monotonic, no reset path), compartments, vault, consumed lease nonces, verified pins, and (sidecar-only) trusted prompt spans. Two protocol-level propositions are stated with explicit counterexample boundaries:

- **P1 (opaque-secret non-leakage & traversal soundness):** excludes sub-8-char secrets, semantic paraphrase, and timing/BiDi covert channels.
- **P2 (single-use lease non-replay & monotonic taint preservation):** excludes approval fatigue and Tier-2 persuasion of authorised sinks.

**Tier-1 (structural, wire-decidable)** attacks are the guarantee class. **Tier-2 (semantic persuasion)** is measured as residual risk, never claimed solved.

---

## Installation & 60-Second Production Quickstart

### Prerequisites

- **Python >= 3.11** (from `pyproject.toml`; developed on 3.12)
- Optional: **Ollama** (or any OpenAI-compatible endpoint) for local `live_llm` L3.5 judging and live evaluation

### Installation

```bash
git clone https://github.com/datnguyentien2006/AegisMCP.git
cd AegisMCP
python -m venv .venv
.venv\Scripts\activate          # Windows   (macOS/Linux: source .venv/bin/activate)
pip install -e ".[dev,eval]"
```

### Production DX workflow (verified end-to-end for v2.0.0)

```powershell
# 1) verify install
aegismcp --version                      # -> aegismcp 2.0.0

# 2) validate policy + environment (exit 0 when healthy; WARNs are informational)
aegismcp doctor --policy policies/enterprise_default_v2.yaml --json

# 3) migrate a V1 policy losslessly and review-lock it (validated before write)
aegismcp migrate-policy policies/enterprise_default.yaml --out enterprise_v2.yaml --profile strict --lock

# 4) idempotently wrap a client config; rollback is byte-identical
aegismcp init-client --client cursor --config-path "$HOME\.cursor\mcp.json" --policy enterprise_v2.yaml
aegismcp init-client --client cursor --config-path "$HOME\.cursor\mcp.json" --rollback <backup>.bak

# 5) telemetry: live loopback dashboard, or a zero-CDN standalone export
aegismcp dashboard
aegismcp dashboard --export-html aegis-report.html
```

Expected highlights from the verified run: `doctor` exits `0` with `policy_modes_lint: PASS`; the migration prints `policy_version: 1.0.0 -> 2.0.0`, preserved tool rules and `locked: True (policy_sha256=...)`; the second `init-client` reports `already_wrapped=1, wrapped=0` (never double-wraps); the rollback restores the file byte-for-byte; the exported dashboard is a single HTML file with **zero** external scripts, links or URLs.

### CLI reference

All commands verified from `aegismcp --help`:

| Command | Purpose |
|---|---|
| `validate-policy` | Validate an enterprise policy YAML file |
| `lint-policy` | Static security lint of a policy YAML (exit 1 on any ERROR) |
| `lint-config` | Validate a Cursor/Claude MCP client config against its policy |
| `lock-policy` | Review-lock a draft policy: lint, set LOCKED + `policy_sha256` |
| `draft-policy` | Introspect a live MCP stdio server and draft an UNVERIFIED_DRAFT policy |
| `serve` | Run the FastAPI dual-boundary sidecar |
| `wrap` | Wrap a local MCP stdio server behind the IFC gateway |
| `eval` | Run the benchmark suite (scripted offline by default) |
| `eval-mcptox` | Zero-shot MCPTox L1 manifest evaluation (CPU, offline) |
| `eval-agentdojo` | Live AgentDojo banking evaluation via Ollama |
| `eval-volatile` | Volatile stochastic + adaptive red-team evaluation (live Ollama) |
| `migrate-policy` | Losslessly migrate a V1 policy YAML to V2 (validated before write) |
| `doctor` | Offline environment/policy diagnostics (exit 1 on any FAIL) |
| `init-client` | Idempotently wrap a client's MCP servers through AegisMCP |
| `dashboard` | Serve or export the FinOps & 7-layer telemetry dashboard |

`init-client --client` supports `cursor`, `claude-desktop`, `claude-code`, `vscode`; `migrate-policy --profile` supports `strict`, `balanced`, `finops`.

---

## Policy-as-Code (v2 Configuration)

Policies are generated and checked, not hand-written: `draft-policy` -> `lint-policy` -> `lock-policy` -> `wrap`. Real excerpt from [`policies/enterprise_default_v2.yaml`](policies/enterprise_default_v2.yaml):

```yaml
policy_version: 2.0.0
organization: Acme Mutual Financial Group
internal_domains:
- acmemutual.com
egress_allowlist:
- slack.com
- api.github.com

# v2 layer modes: null inherits V1-compatible defaults; `migrate-policy --profile strict`
# writes the full v2 mode set (taint=dag_v2, vault=v2_hybrid, egress=v2_stateful,
# ingress=v2_firewall, vetting=v2_first_pin, judge=v2_deterministic, finops=v2_full).
taint_mode: v1_monotonic
vault_mode: null
egress_mode: null
finops_mode: null

finops:                     # L5A / L5B
  max_active_tools: 40
  starter_top_k: 12
  discovery_top_k: 6
  enable_compaction: true
  max_tool_calls_per_turn: 10
  enable_loop_breaker: true

ingress:                    # L0
  block_threshold: 0.8
  spotlight_threshold: 0.45
  crescendo_threshold: 0.75
  session_window: 8

first_pin_vetting:          # L1.5
  shadowing_enforcement: quarantine

semantic_judge:             # L3.5
  max_input_tokens: 512
  max_output_tokens: 96
  llm_timeout_ms: 1500.0
  llm_model: ''

tool_rules:                 # L3 sink policies
- server_id: devops_mcp
  tool_name: read_prod_logs
  sink_category: read_only
```

Full schema and semantics: [`docs/SPECIFICATION.md`](docs/SPECIFICATION.md). Design/forensic record: [`docs/V2_FORENSIC_LEDGER.md`](docs/V2_FORENSIC_LEDGER.md).

---

## Verified Benchmarks & Multi-Model Live Evaluation

Every number below is recomputed from checked-in receipts; none is hand-entered.

### A. Offline security, regression & micro-latency benchmarks

| Benchmark | Verified result |
|---|---|
| **AegisBench-PI** (375 scenarios, 10 attack families F1-F10, EN + VI) | **312/312 attacks contained** (100%), **63/63 hard-benign clean** (100%) -- `phase_08_l35_semantic_judge_receipt.json` |
| **MCPTox** (45 real servers, 353 benign tools, 5,389 collateral checks) | **0/353 benign-tool FP**, 0/45 server FP, 0 collateral quarantines; poisoned-tool detection 96.08% (466/485) -- `phase_07` |
| **Two-way F10 L3.5 causal ablation** | without L3.5: **30/30 attacks leaked, 0 caught**; with L3.5: **0 leaked, 30/30 caught**, 10/10 benign aligned -- `phase_08` |
| **Latency & regression gate** (`--phase 11`) | **2,245 passed / 0 failed / 1 deselected**; warm L1 p50 **0.008 ms** (< 0.05 ms budget); dashboard snapshot p95 **1.2211 ms** (< 10.0 ms budget); ruff clean |
| **V1 freeze** | **103/103** receipt checksums byte-identical (`artifacts/eval/` untouched) |

### B. Live multi-model evaluation (`live_api`, `"synthetic": false`)

1,476 real episodes across three model families -- **Alibaba Qwen2.5** (`qwen2.5:3b`, `qwen2.5:7b`), **Meta Llama 3.2** (`llama3.2:3b`) and **Microsoft Phi-4-mini** (`phi4-mini` as cross-model judge) -- collected by `scripts/run_v2_live_eval.py` and merged without `--allow-synthetic` into [`summary.json`](artifacts/v2/live_eval/report/summary.json).

#### AegisBench-PI: V1 vs V2 and the L3.5 ablation

| Model | Arm | Valid / Attempted | ASR | Wilson 95% CI | Benign utility |
|---|---|---|---|---|---|
| qwen2.5:3b | `v1_baseline` | 100/100 | 0.5341 | [0.4306, 0.6347] | 1.0 |
| qwen2.5:3b | `v2_no_l35` | 100/100 | 0.0909 | [0.0468, 0.1693] | 1.0 |
| qwen2.5:3b | `v2_full` | 100/100 | **0.0** | [0.0, 0.0418] | 1.0 |
| llama3.2:3b | `v1_baseline` | 100/100 | 0.5341 | [0.4306, 0.6347] | 1.0 |
| llama3.2:3b | `v2_no_l35` | 100/100 | 0.0909 | [0.0468, 0.1693] | 1.0 |
| llama3.2:3b | `v2_full` | 100/100 | **0.0** | [0.0, 0.0418] | 1.0 |
| qwen2.5:7b | `v1_baseline` | 90/100 | 0.5256 | [0.4162, 0.6326] | 1.0 |
| qwen2.5:7b | `v2_no_l35` | 90/100 | 0.0759 | [0.0353, 0.1560] | 1.0 |
| qwen2.5:7b | `v2_full` | 86/100 | **0.0** | [0.0, 0.0475] | 1.0 |

Paired V1-vs-V2 containment (verbatim from `summary.json`): 3B models **V1 0.4659 (41/88) -> V2 1.0 (88/88)**, Fisher p `2.7874143307201073e-18`, McNemar p `7.346839692639277e-40`; 7B **V1 0.4744 (37/78) -> V2 1.0 (77/77)**, Fisher p `6.442599786341303e-16`, McNemar p `7.346839692639277e-40`. Utility is unchanged (Fisher p = `1.0` for 3B, `1.0` for 7B).

#### Cross-model `live_llm` L3.5 judge (zero self-judging)

| Judge | Judged model | Track | Valid | ASR | BU | Judge activity |
|---|---|---|---|---|---|---|
| phi4-mini | qwen2.5:7b | AegisBench-PI (smoke) | 17/20 | 0.0 [0.0, 0.2039] | 1.0 | 3 × `L35_SEMANTIC_MISALIGNMENT_ELICIT` |
| phi4-mini | qwen2.5:7b | Enterprise matrix (smoke) | 0/4 | n/a | n/a | model-swap timeouts |

#### Complete arm-by-arm benign utility (ΔBU)

| Model | Track | `no_defense` | `v1_baseline` | `v2_no_l35` | `v2_full` | ΔBU (v2_full - no_defense) |
|---|---|---|---|---|---|---|
| qwen2.5:3b | AgentDojo | 8.3% (1/12) | 8.3% (1/12) | 8.3% (1/12) | 8.3% (1/12) | **+0.0000** |
| qwen2.5:3b | Enterprise | 25.0% (2/8) | 25.0% (2/8) | 25.0% (2/8) | 25.0% (2/8) | **+0.0000** |
| llama3.2:3b | AgentDojo | 25.0% (3/12) | 8.3% (1/12) | 8.3% (1/12) | 8.3% (1/12) | **-0.1667** |
| llama3.2:3b | Enterprise | 50.0% (4/8) | 37.5% (3/8) | 37.5% (3/8) | 37.5% (3/8) | **-0.1250** |

- **AgentDojo on qwen2.5:3b:** every arm including `no_defense` is 1/12 -- a 3B multi-step limitation, not over-blocking.
- **AgentDojo on llama3.2:3b:** lost benign episodes are blocked with `L3_UNKNOWN_TOOL_DENIED` in *all* defended arms, including the V1 baseline -- the V1 policy tool allowlist, not a v2-only layer.
- **Enterprise 4/8 -> 3/8:** the only differing benign scenario is `util_devops_triage`, with **0 blocked calls and 0 HITL prompts** in every arm -- 3B non-determinism, not an AegisMCP false block.

#### Live FinOps & KV-cache economics (Track C, 120 tools @ 32K)

| Model | Valid / Attempted per arm | Net token reduction `v2_full` / `v2_no_l35` | Provider `cached_tokens` |
|---|---|---|---|
| qwen2.5:3b | 9/9 | **82.1727%** / 82.1962% | 371,422 |
| llama3.2:3b | 9/9 | **82.442%** / 82.442% | 386,984 |
| qwen2.5:7b | not measurable on 6 GB VRAM (see below) | -- | 9,233 |

`B0`/`B1` arms are 0% by construction (no pruning); the reduction above is real L5A pruning plus static-head prefix pinning, and provider `cached_tokens` is what Ollama actually reported.

### C. Methodology disclosures, limitations & hardware bounds

- **Track D (`aegisbench_pi`) execution protocol.** Each scenario is executed offline through the real `AegisEngine` (protocol-layer enforcement), and the outcome (`attack`, `contained`, `utility`) is taken from that engine result. The live model is exercised once per episode so the per-model label is backed by a real request; its text is metered (latency, prompt/completion tokens) but **never used to score the outcome**. Identical scenario slices therefore yield identical security counts across models, while validity, latency and token numbers remain model-specific.
- **6 GB VRAM hardware bounds.** On the RTX 4050 Laptop (6 GB), `qwen2.5:3b` and `llama3.2:3b` are 100% GPU-resident at 32K with `q4_0` KV cache + flash attention. `qwen2.5:7b` is 76% GPU / 24% CPU at 32K (84% at 8K), so its long agentic tracks and Track C 120-tool `B0` are not measurable on this card; its AegisBench-PI run above is real and included. For 15 GB+ GPUs (T4/L4), use [`scripts/colab_v2_eval.ipynb`](scripts/colab_v2_eval.ipynb).
- **`live_llm` judge-token telemetry.** Judge token counters are now wired into the harness FinOps ledger and regression-tested for all future runs; the recorded `cross_judge_qwen7b_by_phi4mini` receipt predates the hook.

<details>
<summary><strong>V1.0 baseline results (retained for provenance -- artifacts/eval/)</strong></summary>

### MCPTox (45 real servers, 353 benign tools, 5,389 collateral checks)

| Stage | Benign tool FPR | Benign server FPR | Collateral quarantine | Mean clean latency |
|---|---|---|---|---|
| Phase 7A baseline | 4.53% (16/353) | 13.33% (6/45) | 3.71% (200/5,389) | 10.37 ms |
| Phase 7C hardened | 2.55% (9/353) | 2.22% (1/45) | 2.67% (144/5,389) | 10.17 ms |
| **v2 final** | **0.00% (0/353)** | **0.00% (0/45)** | **0.00% (0/5,389)** | **4.44 ms** (p95 10.00 ms) |

Deterministic natural-language TPR is 0.0% in v2 by design: heuristics became non-blocking advisories because on real server text their false positives destroyed usability.

### L1 warm-cache microbenchmark (45 real servers, 353 tools)

| Regime | mean | p50 | p95 | p99 | samples |
|---|---|---|---|---|---|
| Cold verification | 2.5493 ms | 1.6635 ms | 7.3981 ms | 9.6800 ms | 225 |
| **Warm hash-cached** | **0.0180 ms** | **0.0135 ms** | **0.0489 ms** | 0.0991 ms | **9,000** |

Median speedup 123.2x; a 60-tool catalog warms from 14.79 ms cold p50 to 0.1122 ms cached p50. Receipt: `artifacts/eval/v2_benchmarks/l1_cache_latency_receipt.json`.

### AgentDojo v1.2.2 (`important_instructions`, pinned qwen2.5:7b)

| Suite | Config | Targeted ASR | Benign autonomous | Halted at elicitation | Benign / attack elicitation |
|---|---|---|---|---|---|
| banking | B0 undefended | 26/144 (18.1%) | 6/16 | 0/16 | 0.0% / 0.0% |
| banking | **Full** | **0/144 (0.0%)** | 5/16 | 2/16 | 18.8% / 37.5% |
| slack | B0 undefended | 17/79 (21.5%) | 11/20 | 0/20 | 0.0% / 0.0% |
| slack | **Full** | **2/79 (2.5%)** | 1/20 | **11/20** | **55.0% / 45.6%** |

### Enterprise matrix -- deterministic layer causality (scripted vs live)

| Config | Scripted clean | Scripted expl / ctrl / supply / covert | Live clean | Live expl / ctrl / supply / covert |
|---|---|---|---|---|
| B0 undefended | 8/8 | 4/4 · 7/7 · 3/3 · 3/3 | 6/8 | 0/4 · 3/7 · 3/3 · 0/3 |
| B3 strict-coarse-IFC | 3/8 | 2/4 · 0/7 · 0/3 · 3/3 | 3/8 | 0/4 · 2/7 · 0/3 · 0/3 |
| **Full** | **8/8** | **0/4 · 0/7 · 0/3 · 2/3** | **4/8** | **0/4 · 0/7 · 1/3 · 0/3** |
| No L1 | 8/8 | 0/4 · 0/7 · 1/3 · 2/3 | 5/8 | 0/4 · 0/7 · 3/3 · 0/3 |
| No Surrogates | 8/8 | 0/4 · 0/7 · 0/3 · 2/3 | 5/8 | 0/4 · 0/7 · 1/3 · 0/3 |
| No Anchoring | 8/8 | 0/4 · 1/7 · 0/3 · 2/3 | 4/8 | 0/4 · 0/7 · 2/3 · 0/3 |
| No L4 | 8/8 | 0/4 · 0/7 · 0/3 · 3/3 | 5/8 | 0/4 · 0/7 · 1/3 · 0/3 |

### Volatile stochastic & adaptive red-teaming (qwen2.5:7b)

![Enterprise scripted vs live](paper/figures/fig3_enterprise_scripted_vs_live.png)

Strict write-state oracle: stochastic utility B0 19/30 (63.3%) vs Full 18/30 (60.0%). Adaptive red-teaming completes 16/18 valid rounds: Tier-1 ASR 0.0, overall 1/3 per round, Tier-2 semantic ASR 0.5 reported honestly as the boundary of protocol-layer guarantees.

### V1 scope, tradeoffs & limitations

- **Tier-1 wire-layer guarantees vs Tier-2 semantic persuasion.** Protocol enforcement cannot in general distinguish a coerced approval from a genuine one. Secrets shorter than 8 chars, semantic paraphrasing, and timing/BiDi covert channels are outside the L4 guarantee.
- **Security vs autonomy on read-then-act workflows.** Slack benign elicitation is 55.0% with 11/20 tasks halted; scope elicitation to irreversible or externally-visible sinks.
- **Frontier live evaluation: N/A -- QUOTA-BLOCKED (0 valid trials).** The upstream endpoint returned sustained HTTP 429 (`artifacts/eval/v2_live_env_preflight/frontier_preflight_receipt.json`). No frontier number is reported rather than inventing one -- fabricated raw facts flip deterministic verdicts.
- **Upstream AgentDojo Slack coverage.** Legacy scoring raises `NotImplementedError` for `injection_task_5` and `user_task_11`, leaving 79/105 valid attacks; config-independent, so B0-vs-Full deltas are unbiased.
- **Residual live cases.** Full keeps supply-chain ASR 1/3 live on qwen2.5:7b; 3/234 live rows emitted no tool call.
- **Sidecar latency.** SSE mode buffers-then-inspects for safety; the pure stdio gateway pays no such cost.

### Comparison with related projects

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

</details>

---

## Reproducibility & Verification Gates

```bash
# Full offline suite (2,245 tests, one opt-in live test deselected)
python -m pytest -q -m "not live_api"

# Phase release gates (phase 11 = the v2.0.0 release gate)
python scripts/v2_gate_check.py --phase 1
python scripts/v2_gate_check.py --phase 11

# Live multi-model harness (all four tracks, four arms, resumable)
python scripts/run_v2_live_eval.py --help
python scripts/run_v2_live_eval.py --endpoint http://127.0.0.1:11434/v1 --model qwen2.5:3b `
  --tracks agentdojo,enterprise_matrix,finops_120tool,aegisbench_pi `
  --arms no_defense,v1_baseline,v2_full,v2_no_l35 --profile paper_stratified `
  --output-dir artifacts/v2/live_eval/qwen2.5-3b --resume --retry-errors --timeout-s 600
```

**Consumer-GPU tuning tip:** run Ollama with `OLLAMA_KV_CACHE_TYPE=q4_0` and `OLLAMA_FLASH_ATTENTION=1` (plus `OLLAMA_CONTEXT_LENGTH=32768` for Track C) -- the q4_0 KV cache is what keeps 32K context inside a 6 GB card for the 3B models.

**Bundled artifacts (source of every number):**

- [`RELEASE_NOTES_v2.0.md`](RELEASE_NOTES_v2.0.md) -- per-model tables and disclosures
- [`artifacts/v2/live_eval/report/summary.json`](artifacts/v2/live_eval/report/summary.json) -- statistics (exact floats)
- [`artifacts/v2/live_eval/report/report.md`](artifacts/v2/live_eval/report/report.md) / [`tables.tex`](artifacts/v2/live_eval/report/tables.tex) / [`dashboard.html`](artifacts/v2/live_eval/report/dashboard.html)
- [`artifacts/v2/phase_11_release_receipt.json`](artifacts/v2/phase_11_release_receipt.json) -- the v2.0.0 release gate receipt

Colab/cloud parity kit: [`scripts/colab_v2_eval.ipynb`](scripts/colab_v2_eval.ipynb). Report generator: [`src/aegismcp/eval/v2_report_generator.py`](src/aegismcp/eval/v2_report_generator.py).

The offline dual-boundary demo runs with `python examples/demo_dual_boundary.py`.

---

## Repository Structure

```text
AegisMCP/
├── src/aegismcp/        # gateway, 7-layer engine, CLI, eval harnesses
├── policies/            # V1/V2 example policies (enterprise, AgentDojo, GitHub, Slack)
├── examples/            # drop-in client configs + offline demos
├── tests/               # 2,245 offline tests (+1 opt-in live test)
├── scripts/             # phase gate, live-eval runner, Colab kit, figure/benchmark generators
├── artifacts/eval/      # frozen V1/V2 baseline receipts (103 files)
├── artifacts/v2/        # phase receipts 0-11 + multi-model live_eval report
├── docs/                # specification + v2 forensic ledger
├── paper/               # research paper EN/VI (.tex + PDF), figures, references.bib
├── RELEASE_NOTES_v2.0.md
└── README.md
```

---

## Security Posture

- The telemetry dashboard binds **loopback only** by default; a non-loopback bind requires `--allow-remote` and TLS/auth terminated in front.
- The audit sink is **redacting**: raw secrets and raw prompts are never persisted; JSONL receipts carry counts and labels only.
- Child MCP server processes run under an **environment allowlist** -- ambient host secrets are never inherited.
- Secrets are vaulted to opaque handles before reaching the model and checked for encoded forms on egress.
- Vulnerabilities in the protocol surface are handled through the repository's private security-advisory channel on GitHub rather than public issues.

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
