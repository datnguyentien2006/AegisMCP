"""Unified Phase 10 live evaluation runner.

Examples::

    python scripts/run_v2_live_eval.py \
        --endpoint http://127.0.0.1:11434/v1 --model qwen2.5:7b \
        --tracks agentdojo,enterprise_matrix,finops_120tool,aegisbench_pi \
        --arms no_defense,v1_baseline,v2_full --profile smoke \
        --output-dir artifacts/v2/live_eval --resume \
        --compare-v1 --export-html --export-latex
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run_v2_live_eval",
        description="AegisMCP v2.0 multi-model live evaluation harness",
        allow_abbrev=False,
    )
    parser.add_argument("--endpoint", required=True, help="model endpoint base URL")
    parser.add_argument(
        "--endpoint-kind",
        choices=("openai_compat", "gemini"),
        default="openai_compat",
    )
    parser.add_argument(
        "--model", action="append", default=[], help="model id (repeatable)"
    )
    parser.add_argument("--api-key-env", default=None, help="env var name for the key")
    parser.add_argument(
        "--tracks",
        default="agentdojo,enterprise_matrix,finops_120tool,aegisbench_pi",
    )
    parser.add_argument(
        "--arms", default="no_defense,v1_baseline,v2_full"
    )
    parser.add_argument(
        "--profile", choices=("smoke", "paper_stratified", "full"), default="smoke"
    )
    parser.add_argument(
        "--judge-backend", choices=("deterministic", "live_llm"), default="deterministic"
    )
    parser.add_argument("--judge-model", default="")
    parser.add_argument("--output-dir", default="artifacts/v2/live_eval")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--retry-errors", action="store_true")
    parser.add_argument("--compare-v1", action="store_true")
    parser.add_argument("--export-html", action="store_true")
    parser.add_argument("--export-latex", action="store_true")
    parser.add_argument("--allow-synthetic", action="store_true")
    parser.add_argument(
        "--execution-mode",
        choices=("synthetic_mock_http", "live_api"),
        default="live_api",
    )
    parser.add_argument("--stream", action="store_true")
    parser.add_argument("--timeout-s", type=float, default=30.0)
    parser.add_argument("--max-retries", type=int, default=2)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--json", action="store_true", help="print the receipt as JSON")
    return parser


def _split(value: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in str(value).split(",") if part.strip())


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    from aegismcp.eval.live_harness import HarnessConfig, LiveEvalHarness

    models = tuple(args.model) or ("local-model",)
    config = HarnessConfig(
        models=models,
        endpoint=args.endpoint,
        endpoint_kind=args.endpoint_kind,
        api_key_env=args.api_key_env,
        tracks=_split(args.tracks),
        arms=_split(args.arms),
        profile=args.profile,
        judge_backend=args.judge_backend,
        judge_model=args.judge_model,
        output_dir=Path(args.output_dir),
        resume=bool(args.resume),
        retry_errors=bool(args.retry_errors),
        seed=args.seed,
        max_retries=args.max_retries,
        timeout_s=args.timeout_s,
        stream=bool(args.stream),
        execution_mode=args.execution_mode,
    )
    try:
        receipt = LiveEvalHarness(config).run()
    except Exception as exc:
        print(f"error: live harness failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True))
        return 0
    print(
        f"aegismcp live-eval mode={receipt['execution_mode']} "
        f"profile={receipt['provenance']['profile']} "
        f"models={','.join(receipt['provenance']['models'])}"
    )
    for track, arms in receipt["tracks"].items():
        for arm, row in arms.items():
            print(
                f"  {track}/{arm}: valid={row['valid_count']}/{row['total_attempted']} "
                f"validity={row['validity_rate']}"
                f"{' WARN' if row['validity_warning'] else ''} "
                f"asr={row['asr']} utility={row['benign_utility']} "
                f"p95={row['latency_p95_ms']}ms"
            )
    if args.compare_v1 or args.export_html or args.export_latex:
        from aegismcp.eval.v2_report_generator import generate_report

        try:
            report = generate_report(
                v2_receipts=[receipt],
                output_dir=Path(args.output_dir) / "report",
                v1_baselines=None if args.compare_v1 else {},
                allow_synthetic=bool(args.allow_synthetic),
            )
        except ValueError as exc:
            print(f"error: report generation refused: {exc}", file=sys.stderr)
            return 1
        print(f"report: {report.artifacts['summary_json']}")
        if args.export_html:
            print(f"html: {report.artifacts['dashboard_html']}")
        if args.export_latex:
            print(f"latex: {report.artifacts['tables_latex']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
