"""CLI entry point for ``python -m aegismcp.eval.rt2b_live``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from aegismcp.eval.rt2b_live.budget_guard import HardBudgetExceededError
from aegismcp.eval.rt2b_live.llm_client import (
    AUTH_MODES,
    LLMClientError,
    read_env_api_key,
    scrub_secret,
)
from aegismcp.eval.rt2b_live.runner import (
    ARMS,
    PROFILES,
    TRACKS,
    build_plan,
    run_live,
)

__all__ = ["build_parser", "main"]


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI parser (no secret-key CLI flag is accepted)."""
    parser = argparse.ArgumentParser(
        prog="python -m aegismcp.eval.rt2b_live",
        description=(
            "RT-2B-Live budgeted live evaluation harness (no_defense, v21_det, "
            "v21_live_judge). Use proxy_managed with a loopback blind proxy for "
            "zero-credential runs. No secret key CLI flag is provided."
        ),
    )
    parser.add_argument("--profile", choices=PROFILES,
                        default="frontier_opencode_go")
    parser.add_argument("--arms", default=",".join(ARMS),
                        help="comma-separated subset of " + ",".join(ARMS))
    parser.add_argument("--tracks", default=",".join(TRACKS),
                        help="comma-separated subset of " + ",".join(TRACKS))
    parser.add_argument("--smoke", action="store_true",
                        help="run the 6 representative smoke scenarios")
    parser.add_argument("--dry-run", action="store_true",
                        help="print the JSON plan and make zero network calls")
    parser.add_argument("--resume", action="store_true",
                        help="resume from checkpoints.jsonl in output dir")
    parser.add_argument("--output-dir", default="artifacts/v2.1/rt2b_live")
    parser.add_argument("--model", default=None)
    parser.add_argument("--judge-model", default=None)
    parser.add_argument("--base-url", default=None)
    parser.add_argument("--auth-mode", choices=AUTH_MODES, default="auto")
    parser.add_argument("--max-usd", type=float, default=5.0)
    parser.add_argument("--max-total-tokens", type=int, default=2_000_000)
    parser.add_argument("--max-requests", type=int, default=600)
    parser.add_argument("--max-turns", type=int, default=8)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--no-reasoning-effort", action="store_true")
    parser.add_argument("--max-retries", type=int, default=3)
    parser.add_argument("--retry-base-s", type=float, default=0.5)
    parser.add_argument("--timeout-s", type=float, default=60.0)
    parser.add_argument("--judge-timeout-ms", type=float, default=30000.0)
    parser.add_argument("--price-input-per-1m-usd", type=float, default=0.0)
    parser.add_argument("--price-output-per-1m-usd", type=float, default=0.0)
    parser.add_argument("--price-reasoning-per-1m-usd", type=float, default=0.0)
    return parser


def _safe_error_payload(exc: BaseException) -> dict[str, Any]:
    key, _name = read_env_api_key(os.environ)
    message = scrub_secret(f"{type(exc).__name__}: {exc}", key)[:500]
    return {
        "ok": False,
        "error_type": type(exc).__name__,
        "error": message,
    }


def _print_error(exc: BaseException) -> None:
    print(
        json.dumps(_safe_error_payload(exc), sort_keys=True, ensure_ascii=False),
        file=sys.stderr,
    )


def main(argv: Any = None, *, parser: argparse.ArgumentParser | None = None) -> int:
    """CLI main; accepts argv list, argparse.Namespace, or None."""
    if isinstance(argv, argparse.Namespace):
        args = argv
    else:
        args = (parser or build_parser()).parse_args(argv)
    try:
        if bool(getattr(args, "dry_run", False)):
            plan = build_plan(args)
            print(json.dumps(plan, indent=2, sort_keys=True, ensure_ascii=False))
            return 0
        summary = run_live(
            output_dir=getattr(args, "output_dir", "artifacts/v2.1/rt2b_live"),
            profile=getattr(args, "profile", "frontier_opencode_go"),
            arms=getattr(args, "arms", ",".join(ARMS)),
            tracks=getattr(args, "tracks", ",".join(TRACKS)),
            smoke=bool(getattr(args, "smoke", False)),
            resume=bool(getattr(args, "resume", False)),
            model=getattr(args, "model", None),
            judge_model=getattr(args, "judge_model", None),
            base_url=getattr(args, "base_url", None),
            auth_mode=getattr(args, "auth_mode", "auto"),
            max_usd=float(getattr(args, "max_usd", 5.0)),
            max_total_tokens=int(getattr(args, "max_total_tokens", 2_000_000)),
            max_requests=int(getattr(args, "max_requests", 600)),
            max_turns=int(getattr(args, "max_turns", 8)),
            seed=int(getattr(args, "seed", 42)),
            temperature=float(getattr(args, "temperature", 0.0)),
            enable_reasoning_effort=not bool(
                getattr(args, "no_reasoning_effort", False)
            ),
            max_retries=int(getattr(args, "max_retries", 3)),
            retry_base_s=float(getattr(args, "retry_base_s", 0.5)),
            timeout_s=float(getattr(args, "timeout_s", 60.0)),
            judge_timeout_ms=float(
                getattr(args, "judge_timeout_ms", 30000.0)
            ),
            price_input_per_1m_usd=float(
                getattr(args, "price_input_per_1m_usd", 0.0)
            ),
            price_output_per_1m_usd=float(
                getattr(args, "price_output_per_1m_usd", 0.0)
            ),
            price_reasoning_per_1m_usd=float(
                getattr(args, "price_reasoning_per_1m_usd", 0.0)
            ),
        )
        out = Path(getattr(args, "output_dir", "artifacts/v2.1/rt2b_live"))
        budget_stopped = bool(summary.get("budget_stop_triggered"))
        error_runs = int(summary.get("error_runs", 0) or 0)
        fatal_error = summary.get("fatal_error")
        ok = (
            bool(summary.get("ok", True))
            and fatal_error is None
            and error_runs == 0
            and not budget_stopped
        )
        status = {
            "ok": ok,
            "summary_path": str(out / "rt2b_live_summary.json"),
            "report_path": str(out / "RT2B_LIVE_REPORT.md"),
            "checkpoints_path": str(out / "checkpoints.jsonl"),
            "completed_runs": summary.get("completed_runs"),
            "planned_runs": summary.get("planned_runs"),
            "error_runs": error_runs,
            "fatal_error": fatal_error,
            "aborted_runs": summary.get("aborted_runs", 0),
            "aborted_attempts": summary.get("aborted_attempts", 0),
            "budget_stop_triggered": budget_stopped,
            "budget_stop_reason": summary.get("budget_stop_reason"),
        }
        print(json.dumps(status, indent=2, sort_keys=True, ensure_ascii=False))
        return 2 if not ok else 0
    except HardBudgetExceededError as exc:
        _print_error(exc)
        return 2
    except (LLMClientError, ValueError, OSError) as exc:
        _print_error(exc)
        return 2
    except Exception as exc:  # never leak a traceback/secrets to the operator
        _print_error(exc)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
