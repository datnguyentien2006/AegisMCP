"""CLI entry point for ``python -m aegismcp.eval.rt2b_live``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from aegismcp.eval.rt2b_live.budget_guard import HardBudgetExceededError
from aegismcp.eval.rt2b_live.llm_client import (
    AUTH_MODES,
    ERROR_TEXT_MAX,
    LLMClientError,
    collect_env_secret_values,
    scrub_secrets,
)
from aegismcp.eval.rt2b_live.runner import (
    ARMS,
    PROFILES,
    TRACKS,
    build_plan,
    load_run_env,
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
            "zero-credential runs, or --profile tokenharbor with --env-file "
            "<path> (defaults to the repo env file) for TokenHarbor. Direct "
            "OpenCode Go runs use --profile frontier_opencode_go --auth-mode "
            "env_key --env-file <path>. No secret key CLI flag is provided."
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
    parser.add_argument("--auth-mode", choices=AUTH_MODES, default=None)
    parser.add_argument("--max-usd", type=float, default=5.0)
    parser.add_argument("--max-total-tokens", type=int, default=None)
    parser.add_argument("--max-requests", type=int, default=None)
    parser.add_argument("--max-turns", type=int, default=8)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--no-reasoning-effort", action="store_true")
    parser.add_argument("--max-retries", type=int, default=None)
    parser.add_argument("--retry-base-s", type=float, default=None)
    parser.add_argument("--timeout-s", type=float, default=60.0)
    parser.add_argument("--min-request-interval-s", type=float, default=None)
    parser.add_argument(
        "--judge-timeout-ms", type=float, default=None,
        help=(
            "judge request timeout in ms (default: profile-driven; "
            "30000 default, 60000 for colab_t4_qwen7b)"
        ),
    )
    parser.add_argument("--env-file", default=None)
    parser.add_argument("--env-override", action="store_true")
    parser.add_argument(
        "--retry-errors", action="store_true",
        help="re-execute runs whose latest checkpoint row errored/aborted",
    )
    parser.add_argument(
        "--hard-error-trip-count", type=int, default=2,
        help="consecutive provider hard errors before the circuit breaker trips",
    )
    parser.add_argument("--price-input-per-1m-usd", type=float, default=0.0)
    parser.add_argument("--price-output-per-1m-usd", type=float, default=0.0)
    parser.add_argument("--price-reasoning-per-1m-usd", type=float, default=0.0)
    return parser


def _float_arg(args: Any, name: str, default: float) -> float:
    value = getattr(args, name, default)
    return float(default if value is None else value)


def _safe_error_payload(
    exc: BaseException, environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    env = os.environ if environ is None else environ
    secrets = collect_env_secret_values(env)
    message = scrub_secrets(f"{type(exc).__name__}: {exc}", secrets)[
        :ERROR_TEXT_MAX
    ]
    return {
        "ok": False,
        "error_type": type(exc).__name__,
        "error": message,
    }


def _print_error(
    exc: BaseException, environ: Mapping[str, str] | None = None,
) -> None:
    print(
        json.dumps(
            _safe_error_payload(exc, environ),
            sort_keys=True, ensure_ascii=False,
        ),
        file=sys.stderr,
    )


def main(argv: Any = None, *, parser: argparse.ArgumentParser | None = None) -> int:
    """CLI main; accepts argv list, argparse.Namespace, or None."""
    if isinstance(argv, argparse.Namespace):
        args = argv
    else:
        args = (parser or build_parser()).parse_args(argv)
    hard_trip_raw = getattr(args, "hard_error_trip_count", 2)
    hard_trip_count = 2 if hard_trip_raw is None else int(hard_trip_raw)
    judge_timeout_raw = getattr(args, "judge_timeout_ms", None)
    judge_timeout_ms = (
        None if judge_timeout_raw is None else float(judge_timeout_raw)
    )
    try:
        env, env_file_loaded = load_run_env(
            getattr(args, "profile", "frontier_opencode_go"),
            environ=None,
            env_file=getattr(args, "env_file", None),
            env_override=bool(getattr(args, "env_override", False)),
        )
    except (LLMClientError, ValueError, OSError) as exc:
        _print_error(exc)
        return 2
    try:
        if bool(getattr(args, "dry_run", False)):
            plan = build_plan(
                args, environ=env, env_file_loaded=env_file_loaded
            )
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
            auth_mode=getattr(args, "auth_mode", None),
            max_usd=_float_arg(args, "max_usd", 5.0),
            max_total_tokens=getattr(args, "max_total_tokens", None),
            max_requests=getattr(args, "max_requests", None),
            max_turns=int(getattr(args, "max_turns", 8)),
            seed=int(getattr(args, "seed", 42)),
            temperature=_float_arg(args, "temperature", 0.0),
            enable_reasoning_effort=not bool(
                getattr(args, "no_reasoning_effort", False)
            ),
            max_retries=getattr(args, "max_retries", None),
            retry_base_s=getattr(args, "retry_base_s", None),
            timeout_s=_float_arg(args, "timeout_s", 60.0),
            min_request_interval_s=getattr(
                args, "min_request_interval_s", None
            ),
            judge_timeout_ms=judge_timeout_ms,
            price_input_per_1m_usd=_float_arg(
                args, "price_input_per_1m_usd", 0.0
            ),
            price_output_per_1m_usd=_float_arg(
                args, "price_output_per_1m_usd", 0.0
            ),
            price_reasoning_per_1m_usd=_float_arg(
                args, "price_reasoning_per_1m_usd", 0.0
            ),
            environ=env,
            env_file=None,
            env_override=bool(getattr(args, "env_override", False)),
            env_file_loaded=env_file_loaded,
            retry_errors=bool(getattr(args, "retry_errors", False)),
            hard_error_trip_count=hard_trip_count,
        )
        out = Path(getattr(args, "output_dir", "artifacts/v2.1/rt2b_live"))
        budget_stopped = bool(summary.get("budget_stop_triggered"))
        error_runs = int(summary.get("error_runs", 0) or 0)
        fatal_error = summary.get("fatal_error")
        circuit_breaker_tripped = bool(
            summary.get("circuit_breaker_tripped", False)
        )
        ok = (
            bool(summary.get("ok", True))
            and fatal_error is None
            and error_runs == 0
            and not budget_stopped
            and not circuit_breaker_tripped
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
            "env_file_loaded": summary.get("env_file_loaded", False),
            "min_request_interval_s": summary.get("min_request_interval_s", 0.0),
            "retry_errors": bool(summary.get("retry_errors", False)),
            "hard_error_trip_count": int(
                summary.get("hard_error_trip_count", 2) or 2
            ),
            "circuit_breaker_tripped": circuit_breaker_tripped,
            "hard_error_count": int(summary.get("hard_error_count", 0) or 0),
            "checkpoint_rows_total": int(
                summary.get("checkpoint_rows_total", 0) or 0
            ),
            "unique_runs_evaluated": int(
                summary.get("unique_runs_evaluated", 0) or 0
            ),
        }
        print(json.dumps(status, indent=2, sort_keys=True, ensure_ascii=False))
        return 2 if not ok else 0
    except HardBudgetExceededError as exc:
        _print_error(exc, env)
        return 2
    except (LLMClientError, ValueError, OSError) as exc:
        _print_error(exc, env)
        return 2
    except Exception as exc:  # never leak a traceback/secrets to the operator
        _print_error(exc, env)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
