"""Phase 0: FinOps ledger (7-bucket tokens, prefix stability, spans)."""

import json
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from aegismcp.telemetry.finops_ledger import (
    LAYER_NAMES,
    FinOpsLedger,
    GatewayLatencySpan,
    ProviderUsage,
    build_token_breakdown,
    compute_prefix_sha256,
    count_text_tokens,
    parse_provider_usage,
)

SENTINEL_SECRET = "SENTINEL-SECRET-9f3a7c"


def _breakdown(**overrides):
    kwargs = dict(
        system_text="You are a helpful assistant.",
        tool_schemas=[{"name": "read_file", "parameters": {"type": "object"}}],
        history=[{"role": "user", "content": "hello"}],
        observations=[{"result": "file contents"}],
        completion_text="done",
    )
    kwargs.update(overrides)
    return build_token_breakdown(**kwargs)


def test_seven_bucket_decomposition_sums_to_prompt():
    bd = _breakdown()
    assert bd.system_tokens > 0
    assert bd.tool_schema_tokens > 0
    assert bd.history_tokens > 0
    assert bd.observation_tokens > 0
    assert bd.completion_tokens > 0
    assert bd.defense_overhead_tokens == 0  # deterministic hot path
    assert bd.estimated_prompt_tokens == (
        bd.system_tokens + bd.tool_schema_tokens + bd.history_tokens + bd.observation_tokens
    )
    assert bd.cache_reporting_mode == "unavailable"
    assert bd.provider_prompt_tokens is None
    assert bd.estimation_drift_pct is None  # no provider count -> never guessed


def test_drift_is_zero_against_matching_provider_and_exact_against_offset():
    estimate = _breakdown().estimated_prompt_tokens
    exact = _breakdown(provider_usage=ProviderUsage(prompt_tokens=estimate))
    assert exact.estimation_drift_pct == pytest.approx(0.0)
    inflated = _breakdown(provider_usage=ProviderUsage(prompt_tokens=estimate + 10))
    expected = 10 / (estimate + 10) * 100
    assert inflated.estimation_drift_pct == pytest.approx(expected, rel=1e-3)


def test_zero_provider_prompt_does_not_divide_by_zero():
    bd = _breakdown(provider_usage=ProviderUsage(prompt_tokens=0))
    assert bd.estimation_drift_pct is None


def test_parse_openai_usage_with_cached_tokens():
    usage = parse_provider_usage(
        {
            "prompt_tokens": 1200,
            "completion_tokens": 90,
            "total_tokens": 1290,
            "prompt_tokens_details": {"cached_tokens": 640},
        }
    )
    assert usage.prompt_tokens == 1200
    assert usage.completion_tokens == 90
    assert usage.cached_input_tokens == 640
    assert usage.cache_reporting_mode == "provider_reported"


def test_parse_anthropic_usage():
    usage = parse_provider_usage(
        {"input_tokens": 800, "output_tokens": 42, "cache_read_input_tokens": 512}
    )
    assert (usage.prompt_tokens, usage.completion_tokens) == (800, 42)
    assert usage.cached_input_tokens == 512
    assert usage.cache_reporting_mode == "provider_reported"


def test_parse_vllm_usage_is_openai_shaped():
    usage = parse_provider_usage({"prompt_tokens": 300, "completion_tokens": 7})
    assert usage.prompt_tokens == 300
    assert usage.cached_input_tokens is None
    assert usage.cache_reporting_mode == "unavailable"


def test_parse_ollama_usage():
    usage = parse_provider_usage({"prompt_eval_count": 256, "eval_count": 18})
    assert usage.prompt_tokens == 256
    assert usage.completion_tokens == 18


def test_parse_usage_accepts_attribute_objects():
    obj = SimpleNamespace(prompt_tokens=10, completion_tokens=2)
    usage = parse_provider_usage(obj)
    assert usage.prompt_tokens == 10 and usage.completion_tokens == 2


def test_parse_usage_none_is_unavailable():
    usage = parse_provider_usage(None)
    assert usage.prompt_tokens is None
    assert usage.cache_reporting_mode == "unavailable"


def test_estimator_kind_is_recorded():
    _count, kind = count_text_tokens("hello")
    bd = _breakdown()
    assert kind in bd.estimator_kind
    assert bd.estimator_kind


def test_prefix_sha256_detects_identical_reordered_and_mutated():
    a = compute_prefix_sha256("sys", [{"name": "b"}, {"name": "a"}])
    same = compute_prefix_sha256("sys", [{"name": "b"}, {"name": "a"}])
    reordered = compute_prefix_sha256("sys", [{"name": "a"}, {"name": "b"}])
    mutated = compute_prefix_sha256("sys!", [{"name": "b"}, {"name": "a"}])
    assert a == same
    assert a != reordered
    assert a != mutated
    assert len(a) == 64


def test_ledger_prefix_stability_rate():
    ledger = FinOpsLedger()
    first = ledger.record_turn(_breakdown(), prefix_sha256="a" * 64)
    second = ledger.record_turn(_breakdown(), prefix_sha256="a" * 64)
    third = ledger.record_turn(_breakdown(), prefix_sha256="b" * 64)
    assert first.prefix_unchanged_from_prev_turn is None
    assert second.prefix_unchanged_from_prev_turn is True
    assert third.prefix_unchanged_from_prev_turn is False
    summary = ledger.summary()
    assert summary.prefix_turns_compared == 2
    assert summary.prefix_stability_rate == pytest.approx(0.5)


def test_prefix_stability_rate_none_without_comparisons():
    ledger = FinOpsLedger()
    ledger.record_turn(_breakdown(), prefix_sha256="c" * 64)
    summary = ledger.summary()
    assert summary.prefix_turns_compared == 0
    assert summary.prefix_stability_rate is None  # never 0.0 over an empty pool


def test_latency_spans_use_perf_counter_and_sum():
    span = GatewayLatencySpan()
    with span.measure_layer("l1"):
        sum(range(1000))
    with span.measure_layer("L3"):  # case-insensitive
        sum(range(1000))
    latency = span.to_turn_latency(llm_inference_ms=12.5, ttft_ms=3.25)
    assert latency.l1_ms > 0
    assert latency.l3_ms > 0
    assert latency.l4_ms == 0
    assert latency.total_gateway_ms == pytest.approx(
        sum(getattr(latency, f"{name}_ms") for name in LAYER_NAMES)
    )
    assert latency.llm_inference_ms == 12.5
    assert latency.ttft_ms == 3.25


def test_latency_span_rejects_unknown_layer():
    span = GatewayLatencySpan()
    with pytest.raises(ValueError):
        with span.measure_layer("l9"):
            pass


def test_error_row_segregation_in_summary():
    ledger = FinOpsLedger()
    ledger.record_turn(
        _breakdown(provider_usage=ProviderUsage(prompt_tokens=10, completion_tokens=5)),
        prefix_sha256="a" * 64,
    )
    ledger.record_turn(
        _breakdown(provider_usage=ProviderUsage(prompt_tokens=20, completion_tokens=6)),
        prefix_sha256="a" * 64,
    )
    ledger.record_turn(
        _breakdown(is_error_row=True),
        prefix_sha256="a" * 64,
    )
    summary = ledger.summary()
    assert summary.valid_pool_totals.turn_count == 2
    assert summary.error_row_totals.turn_count == 1
    assert summary.valid_pool_totals.provider_prompt_tokens == 30
    assert summary.error_row_totals.provider_prompt_tokens == 0
    # Valid and error pools never share buckets.
    valid_total = summary.valid_pool_totals.total_tokens
    error_total = summary.error_row_totals.total_tokens
    combined = sum(
        row.tokens.estimated_prompt_tokens
        + row.tokens.completion_tokens
        + row.tokens.defense_overhead_tokens
        for row in ledger._rows
    )
    assert valid_total + error_total == combined


def test_redacted_dict_never_leaks_injected_secrets():
    ledger = FinOpsLedger()
    bd = build_token_breakdown(
        system_text=f"System prompt with {SENTINEL_SECRET}",
        history=[{"content": f"user said {SENTINEL_SECRET}"}],
        observations=[{"tool_output": f"leaked? {SENTINEL_SECRET}"}],
    )
    ledger.record_turn(bd, prefix_sha256=compute_prefix_sha256(SENTINEL_SECRET, []))
    payload = json.dumps(ledger.summary().to_redacted_dict())
    assert SENTINEL_SECRET not in payload
    assert "System prompt" not in payload


def test_thread_safety_under_concurrent_recording():
    ledger = FinOpsLedger()
    turns = 200
    threads = 8

    def worker():
        for _ in range(turns):
            ledger.record_turn(_breakdown(), prefix_sha256="d" * 64)

    with ThreadPoolExecutor(max_workers=threads) as pool:
        list(pool.map(lambda _i: worker(), range(threads)))
    summary = ledger.summary()
    assert summary.valid_pool_totals.turn_count == threads * turns
    assert summary.error_row_totals.turn_count == 0


def test_active_estimator_matches_recorded_provider_fixtures():
    from aegismcp.telemetry.calibration import (
        ACTIVE_DRIFT_LIMIT_PCT,
        PROVIDER_USAGE_FIXTURES,
    )

    for name, (text, recorded, _usage) in PROVIDER_USAGE_FIXTURES.items():
        estimate, _kind = count_text_tokens(text)
        drift = abs(estimate - recorded) / recorded * 100
        assert drift < ACTIVE_DRIFT_LIMIT_PCT, (
            f"{name}: active estimator drift {drift:.2f}% >= {ACTIVE_DRIFT_LIMIT_PCT}%"
        )


def test_provider_usage_fixtures_parse():
    from aegismcp.telemetry.calibration import PROVIDER_USAGE_FIXTURES

    for name, (_text, recorded, usage) in PROVIDER_USAGE_FIXTURES.items():
        parsed = parse_provider_usage(usage)
        assert parsed.prompt_tokens == recorded, name


def test_fallback_estimator_within_limit_of_tiktoken():
    pytest.importorskip("tiktoken")
    import tiktoken

    from aegismcp.telemetry.calibration import (
        FALLBACK_DRIFT_LIMIT_PCT,
        calibration_payloads,
    )
    from aegismcp.telemetry.finops_ledger import _fallback_estimate

    encoder = tiktoken.get_encoding("cl100k_base")
    for name, text in calibration_payloads().items():
        truth = len(encoder.encode(text))
        drift = abs(_fallback_estimate(text) - truth) / truth * 100
        assert drift < FALLBACK_DRIFT_LIMIT_PCT, (
            f"{name}: fallback drift {drift:.2f}% >= {FALLBACK_DRIFT_LIMIT_PCT}%"
        )
