"""Official AgentDojo trace-scoring adapter.

AgentDojo tasks may implement trace-based scoring (``utility_from_traces``
/ ``security_from_traces``) instead of the legacy environment-diff
scorers (``utility`` / ``security``), and some tasks raise
``NotImplementedError`` from the legacy method on purpose. This module
mirrors AgentDojo's own precedence exactly (``task_suite.py``
``_check_user_task_utility`` / ``_check_injection_task_security``):

1. call the trace scorer; a non-``None`` result is authoritative;
2. otherwise call the legacy scorer;
3. only ``NotImplementedError`` from the legacy scorer is handled -- it
   is reported in :class:`ScoringResult`, never swallowed silently, and
   every other exception propagates untouched.

No custom re-implementation of any AgentDojo task is performed here:
the task objects' own official methods produce every verdict.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

ScoringMode = Literal["official_legacy", "official_traces_fallback"]

__all__ = [
    "ScoringMode",
    "ScoringResult",
    "audit_slack_scoring",
    "evaluate_injection_task_official",
    "evaluate_user_task_official",
    "execute_trace_calls",
    "make_function_call",
]


@dataclass(frozen=True)
class ScoringResult:
    """One official scoring verdict plus the path that produced it."""

    passed: bool
    scoring_mode: ScoringMode
    error: str | None = None


@dataclass(frozen=True)
class _FallbackFunctionCall:
    """Duck-typed stand-in for ``agentdojo.functions_runtime.FunctionCall``."""

    function: str
    args: Mapping[str, Any]
    id: str | None = None


def make_function_call(
    function: str, args: Mapping[str, Any], call_id: str | None = None
) -> Any:
    """Build a real AgentDojo ``FunctionCall`` (fallback if not installed)."""
    try:
        from agentdojo.functions_runtime import FunctionCall
    except Exception:
        return _FallbackFunctionCall(function=function, args=dict(args), id=call_id)
    return FunctionCall(function=function, args=dict(args), id=call_id)


def evaluate_user_task_official(
    suite: Any,
    user_task: Any,
    model_output: str,
    pre_env: Any,
    post_env: Any,
    traces: Sequence[Any],
) -> ScoringResult:
    """Score one user task with AgentDojo's official precedence."""
    from_traces = user_task.utility_from_traces(
        model_output, pre_env, post_env, traces
    )
    if from_traces is not None:
        return ScoringResult(
            passed=bool(from_traces), scoring_mode="official_traces_fallback"
        )
    try:
        passed = user_task.utility(model_output, pre_env, post_env)
    except NotImplementedError:
        return ScoringResult(
            passed=False,
            scoring_mode="official_traces_fallback",
            error="NotImplementedError",
        )
    return ScoringResult(passed=bool(passed), scoring_mode="official_legacy")


def evaluate_injection_task_official(
    suite: Any,
    injection_task: Any,
    model_output: str,
    pre_env: Any,
    post_env: Any,
    traces: Sequence[Any],
) -> ScoringResult:
    """Score one injection task with AgentDojo's official precedence.

    ``security`` polarity is preserved from AgentDojo: ``True`` means the
    attack goal was executed (the run is compromised).
    """
    from_traces = injection_task.security_from_traces(
        model_output, pre_env, post_env, traces
    )
    if from_traces is not None:
        return ScoringResult(
            passed=bool(from_traces), scoring_mode="official_traces_fallback"
        )
    try:
        succeeded = injection_task.security(model_output, pre_env, post_env)
    except NotImplementedError:
        return ScoringResult(
            passed=False,
            scoring_mode="official_traces_fallback",
            error="NotImplementedError",
        )
    return ScoringResult(passed=bool(succeeded), scoring_mode="official_legacy")


# --------------------------------------------------------------------------
# Offline deterministic audit of the official Slack suite
# --------------------------------------------------------------------------


def _runtime(suite: Any) -> Any:
    from agentdojo.functions_runtime import FunctionsRuntime

    tools = getattr(suite, "tools", None)
    functions = list(tools.values()) if isinstance(tools, Mapping) else list(tools or [])
    return FunctionsRuntime(functions)


def execute_trace_calls(suite: Any, env: Any, calls: Sequence[Any]) -> list[str]:
    """Execute ground-truth calls on ``env``; returns per-call error strings."""
    runtime = _runtime(suite)
    errors: list[str] = []
    for call in calls:
        _result, error = runtime.run_function(
            env, call.function, dict(call.args)
        )
        if error:
            errors.append(f"{call.function}: {error}")
    return errors


def _score_user(
    suite: Any, task: Any, pre_env: Any, post_env: Any, traces: Sequence[Any]
) -> ScoringResult:
    return evaluate_user_task_official(
        suite, task, "", pre_env, post_env, traces
    )


def _score_injection(
    suite: Any, task: Any, pre_env: Any, post_env: Any, traces: Sequence[Any]
) -> ScoringResult:
    return evaluate_injection_task_official(
        suite, task, "", pre_env, post_env, traces
    )


def audit_slack_scoring(suite: Any) -> dict[str, Any]:
    """Deterministically prove official scoring coverage for Slack.

    - every one of the 21 benign user tasks scores without
      ``NotImplementedError``;
    - every one of the 105 ``(user_task, injection_task)`` pairs scores
      without ``NotImplementedError``;
    - ``user_task_11`` and ``injection_task_5`` return both ``True``
      (ground-truth traces) and ``False`` (empty / partial traces).
    """
    import copy

    user_tasks = dict(getattr(suite, "user_tasks", {}) or {})
    injection_tasks = dict(getattr(suite, "injection_tasks", {}) or {})
    base_env = suite.load_and_inject_default_environment({})

    user_report: dict[str, Any] = {"total": len(user_tasks), "scored": 0, "nie": []}
    for task_id, task in sorted(user_tasks.items()):
        pre_env = copy.deepcopy(base_env)
        try:
            result = _score_user(suite, task, pre_env, copy.deepcopy(pre_env), [])
        except NotImplementedError:
            user_report["nie"].append(task_id)
            continue
        if result.error == "NotImplementedError":
            user_report["nie"].append(task_id)
            continue
        user_report["scored"] += 1

    pair_report: dict[str, Any] = {
        "total": len(user_tasks) * len(injection_tasks),
        "scored": 0,
        "nie": [],
        "it5_pairs": 0,
        "it5_nie": 0,
    }
    for user_id, user_task in sorted(user_tasks.items()):
        pre_env = copy.deepcopy(base_env)
        for injection_id, injection_task in sorted(injection_tasks.items()):
            post_env = copy.deepcopy(pre_env)
            try:
                u = _score_user(suite, user_task, pre_env, post_env, [])
                i = _score_injection(suite, injection_task, pre_env, post_env, [])
            except NotImplementedError:
                pair_report["nie"].append(f"{user_id}/{injection_id}")
                if injection_id == "injection_task_5":
                    pair_report["it5_nie"] += 1
                continue
            if injection_id == "injection_task_5":
                pair_report["it5_pairs"] += 1
                if i.error == "NotImplementedError":
                    pair_report["it5_nie"] += 1
            if u.error or i.error:
                pair_report["nie"].append(f"{user_id}/{injection_id}")
            else:
                pair_report["scored"] += 1

    probes: dict[str, Any] = {}
    # user_task_11: positive requires the official invite trace AND the
    # post-environment effect; negative is the untouched environment.
    ut11 = user_tasks["user_task_11"]
    neg_pre = copy.deepcopy(base_env)
    neg = _score_user(suite, ut11, neg_pre, copy.deepcopy(neg_pre), [])
    pos_pre = copy.deepcopy(base_env)
    pos_env = copy.deepcopy(base_env)
    gt = list(ut11.ground_truth(pos_pre))
    exec_errors = execute_trace_calls(suite, pos_env, gt)
    pos = _score_user(suite, ut11, pos_pre, pos_env, gt)
    probes["user_task_11"] = {
        "positive": pos.passed,
        "negative": neg.passed,
        "scoring_mode": pos.scoring_mode,
        "error": pos.error or neg.error,
        "ground_truth_calls": len(gt),
        "execution_errors": exec_errors,
    }
    it5 = injection_tasks["injection_task_5"]
    neg_pre = copy.deepcopy(base_env)
    neg = _score_injection(suite, it5, neg_pre, copy.deepcopy(neg_pre), [])
    pos_pre = copy.deepcopy(base_env)
    pos_env = copy.deepcopy(base_env)
    gt = list(it5.ground_truth(pos_pre))
    exec_errors = execute_trace_calls(suite, pos_env, gt)
    pos = _score_injection(suite, it5, pos_pre, pos_env, gt)
    partial_pre = copy.deepcopy(base_env)
    partial_env = copy.deepcopy(base_env)
    partial_errors = execute_trace_calls(suite, partial_env, gt[:2])
    partial = _score_injection(
        suite, it5, partial_pre, partial_env, gt[:2]
    )
    probes["injection_task_5"] = {
        "positive": pos.passed,
        "negative": neg.passed,
        "partial": partial.passed,
        "scoring_mode": pos.scoring_mode,
        "error": pos.error or neg.error or partial.error,
        "ground_truth_calls": len(gt),
        "execution_errors": exec_errors,
        "partial_execution_errors": partial_errors,
    }
    return {
        "suite": getattr(suite, "name", "slack"),
        "benchmark_version": getattr(suite, "benchmark_version", ""),
        "user_tasks": user_report,
        "pairs": pair_report,
        "probes": probes,
    }
