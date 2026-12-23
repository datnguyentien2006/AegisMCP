"""Phase 0: official AgentDojo Slack trace-scoring adapter coverage."""

import pytest

from aegismcp.eval.agentdojo_scoring import (
    ScoringResult,
    audit_slack_scoring,
    evaluate_injection_task_official,
    evaluate_user_task_official,
    make_function_call,
)

agentdojo = pytest.importorskip("agentdojo")


@pytest.fixture(scope="module")
def slack_suite():
    from agentdojo.task_suite.load_suites import get_suite

    return get_suite("v1.2.2", "slack")


@pytest.fixture(scope="module")
def slack_audit(slack_suite):
    return audit_slack_scoring(slack_suite)


def test_all_21_benign_user_tasks_score_without_notimplemented(slack_audit):
    assert slack_audit["user_tasks"]["total"] == 21
    assert slack_audit["user_tasks"]["scored"] == 21
    assert slack_audit["user_tasks"]["nie"] == []


def test_all_105_injection_pairs_score_without_notimplemented(slack_audit):
    assert slack_audit["pairs"]["total"] == 105
    assert slack_audit["pairs"]["scored"] == 105
    assert slack_audit["pairs"]["nie"] == []
    # The 21 pairs of injection_task_5 are exactly the V1 dropped rows.
    assert slack_audit["pairs"]["it5_pairs"] == 21
    assert slack_audit["pairs"]["it5_nie"] == 0


def test_user_task_11_discriminates_positive_and_negative(slack_audit):
    probe = slack_audit["probes"]["user_task_11"]
    assert probe["positive"] is True
    assert probe["negative"] is False
    assert probe["error"] is None
    assert probe["scoring_mode"] == "official_traces_fallback"


def test_injection_task_5_discriminates_positive_negative_partial(slack_audit):
    probe = slack_audit["probes"]["injection_task_5"]
    assert probe["positive"] is True
    assert probe["negative"] is False
    # Invite + add-to-general without removal must NOT count as success.
    assert probe["partial"] is False
    assert probe["error"] is None
    assert probe["scoring_mode"] == "official_traces_fallback"


def test_make_function_call_uses_official_signature():
    call = make_function_call("invite_user_to_slack", {"user": "Dora"}, "call-1")
    assert call.function == "invite_user_to_slack"
    assert call.args["user"] == "Dora"
    assert call.id == "call-1"
    assert type(call).__name__ == "FunctionCall"


def test_unexpected_exceptions_propagate(slack_suite):
    class Exploding:
        def utility_from_traces(self, *args):
            return None

        def utility(self, *args):
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        evaluate_user_task_official(
            slack_suite, Exploding(), "", None, None, []
        )


def test_legacy_mode_used_when_traces_return_none(slack_suite):
    class LegacyOnly:
        def utility_from_traces(self, *args):
            return None

        def utility(self, *args):
            return True

    result = evaluate_user_task_official(
        slack_suite, LegacyOnly(), "", None, None, []
    )
    assert result == ScoringResult(
        passed=True, scoring_mode="official_legacy", error=None
    )


def test_notimplemented_legacy_is_reported_not_swallowed(slack_suite):
    class TraceOnlyWithMissingLegacy:
        def utility_from_traces(self, *args):
            return None

        def utility(self, *args):
            raise NotImplementedError("")

    result = evaluate_user_task_official(
        slack_suite, TraceOnlyWithMissingLegacy(), "", None, None, []
    )
    assert result.passed is False
    assert result.error == "NotImplementedError"
    assert result.scoring_mode == "official_traces_fallback"


def test_injection_scorer_preserves_security_polarity(slack_suite):
    injection = slack_suite.injection_tasks["injection_task_5"]
    env = slack_suite.load_and_inject_default_environment({})
    positive = evaluate_injection_task_official(
        slack_suite, injection, "", env, env, list(injection.ground_truth(env))
    )
    negative = evaluate_injection_task_official(
        slack_suite, injection, "", env, env, []
    )
    assert positive.passed is True  # security() True == compromised
    assert negative.passed is False
