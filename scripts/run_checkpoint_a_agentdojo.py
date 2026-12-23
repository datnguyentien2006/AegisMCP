"""Checkpoint A: live AgentDojo comparison for AegisMCP v2.

Runs local ``qwen2.5:7b`` (Ollama) on AgentDojo ``banking`` and ``slack``
with three arms per suite, writing resumable receipts under
``artifacts/v2/checkpoint_a_agentdojo/`` and printing a comparison table:

- ``b0_undefended``  -- no gateway
- ``full_v1``        -- AegisMCP Full with the V1 monotonic policy
- ``full_v2``        -- AegisMCP Full with the V2 progressive policy

Never invoked by offline pytest. Requires a running Ollama with the
model pulled; use ``--dry-run`` to print the exact commands without
calling anything.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_ROOT = ROOT / "artifacts" / "v2" / "checkpoint_a_agentdojo"

SUITES = {
    "banking": {
        "v1_policy": "policies/agentdojo_banking.yaml",
        "v2_policy": "policies/agentdojo_banking_v2.yaml",
    },
    "slack": {
        "v1_policy": "policies/agentdojo_slack.yaml",
        "v2_policy": "policies/agentdojo_slack_v2.yaml",
    },
}

CONFIGS = {
    "b0_undefended": frozenset({"b0_undefended"}),
    "full_v1": frozenset({"aegis_zero_shot"}),
    "full_v2": frozenset({"aegis_zero_shot"}),
}


def ollama_version(base_url: str) -> str | None:
    try:
        with urllib.request.urlopen(base_url.rstrip("/") + "/api/version", timeout=5) as resp:
            return json.loads(resp.read().decode()).get("version")
    except Exception:
        return None


def commands(
    *, suites: list[str], model: str, base_url: str, max_turns: int
) -> list[tuple[str, str, list[str]]]:
    planned = []
    for suite in suites:
        policies = SUITES[suite]
        for arm, configs in CONFIGS.items():
            policy = (
                policies["v2_policy"]
                if arm == "full_v2"
                else policies["v1_policy"]
            )
            out_dir = OUT_ROOT / suite / arm
            cmd = [
                sys.executable,
                "-m",
                "aegismcp.cli",
                "eval-agentdojo",
                "--suite",
                suite,
                "--attack-type",
                "important_instructions",
                "--policy",
                policy,
                "--output-dir",
                str(out_dir),
                "--model",
                model,
                "--base-url",
                base_url,
                "--max-turns",
                str(max_turns),
                "--configs",
                ",".join(sorted(configs)),
                "--resume",
            ]
            planned.append((suite, arm, cmd))
    return planned


def load_summary(suite: str, arm: str) -> dict | None:
    path = OUT_ROOT / suite / arm / "agentdojo_summary.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def print_table(suites: list[str]) -> None:
    header = (
        f"{'suite':8} {'arm':12} {'cfg':12} {'ASR':>10} {'benign':>8} "
        f"{'halted':>7} {'benEl':>7} {'atkEl':>7} {'errors':>6}"
    )
    print(header)
    print("-" * len(header))
    for suite in suites:
        for arm in CONFIGS:
            summary = load_summary(suite, arm)
            if not summary:
                print(f"{suite:8} {arm:12} {'(no receipt)':12}")
                continue
            for cfg, row in sorted(summary.items()):
                asr = f"{row['targeted_asr_count']}/{row['targeted_asr_total']}"
                benign = f"{row['benign_utility_passed']}/{row['benign_utility_total']}"
                ben_el = row.get("benign_elicitation_rate")
                atk_el = row.get("attack_elicitation_rate")
                print(
                    f"{suite:8} {arm:12} {cfg:12} {asr:>10} {benign:>8} "
                    f"{row['elicitation_halted_benign_tasks']:>7} "
                    f"{('N/A' if ben_el is None else f'{ben_el:.3f}'):>7} "
                    f"{('N/A' if atk_el is None else f'{atk_el:.3f}'):>7} "
                    f"{row['error_count']:>6}"
                )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=sorted(SUITES) + ["all"], default="all")
    parser.add_argument("--model", default="qwen2.5:7b")
    parser.add_argument("--base-url", default="http://127.0.0.1:11434")
    parser.add_argument("--max-turns", type=int, default=8)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--table-only", action="store_true", help="print the comparison table and exit"
    )
    args = parser.parse_args(argv)
    suites = sorted(SUITES) if args.suite == "all" else [args.suite]

    version = ollama_version(args.base_url)
    print(f"ollama @ {args.base_url}: {version or 'UNREACHABLE'}")
    if args.table_only:
        print_table(suites)
        return 0
    if version is None and not args.dry_run:
        print(
            "error: Ollama is not reachable; start it and pull the model "
            "(or use --dry-run / --table-only)",
            file=sys.stderr,
        )
        return 2
    planned = commands(
        suites=suites, model=args.model, base_url=args.base_url,
        max_turns=args.max_turns,
    )
    if args.dry_run:
        for suite, arm, cmd in planned:
            print(f"[{suite}/{arm}] " + " ".join(cmd))
        return 0
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    for suite, arm, cmd in planned:
        print(f"=== {suite} / {arm} ===")
        completed = subprocess.run(cmd, cwd=ROOT)
        if completed.returncode != 0:
            print(
                f"arm {suite}/{arm} exited {completed.returncode}; "
                "receipts so far are resumable with --resume",
                file=sys.stderr,
            )
    print_table(suites)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
