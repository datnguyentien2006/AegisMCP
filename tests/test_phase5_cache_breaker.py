"""Phase 5: taint-preserving read cache and smart loop breaker."""

import json
from collections.abc import Callable
from typing import Any

from aegismcp.core.models import (
    Confidentiality,
    EnterprisePolicyConfig,
    Integrity,
    SecurityLabel,
    ToolPolicyRule,
)
from aegismcp.finops.read_cache import TaintPreservingReadCache
from aegismcp.finops.smart_breaker import SmartLoopBreaker


def _make_policy(
    *, policy_status: str = "LOCKED", second_server: bool = False
) -> EnterprisePolicyConfig:
    rules = [
        ToolPolicyRule(
            server_id="srv",
            tool_name="read_tool",
            sink_category="read_only",
            output_label=SecurityLabel(),
        ),
        ToolPolicyRule(
            server_id="srv",
            tool_name="write_tool",
            sink_category="internal_write",
            output_label=SecurityLabel(),
        ),
    ]
    if second_server:
        rules.append(
            ToolPolicyRule(
                server_id="srv2",
                tool_name="read_tool",
                sink_category="read_only",
                output_label=SecurityLabel(),
            )
        )
    return EnterprisePolicyConfig(
        policy_version="2.0.0",
        organization="t",
        declassification_schemas={},
        tool_rules=tuple(rules),
        policy_status=policy_status,  # type: ignore[arg-type]
    )


def _make_cache(
    *,
    policy_status: str = "LOCKED",
    second_server: bool = False,
    ttl_seconds: float = 120.0,
    max_entries: int = 128,
    clock: Callable[[], float] | None = None,
) -> TaintPreservingReadCache:
    return TaintPreservingReadCache(
        _make_policy(policy_status=policy_status, second_server=second_server),
        ttl_seconds=ttl_seconds,
        max_entries=max_entries,
        clock=clock,
    )


def _store(cache: TaintPreservingReadCache, args_hash: str = "h1", **overrides: Any):
    kwargs: dict[str, Any] = {
        "origin_node_id": "node-1",
        "confidentiality": Confidentiality.CONFIDENTIAL,
        "integrity": Integrity.UNTRUSTED_EXTERNAL,
        "compartments": frozenset({"finance"}),
    }
    kwargs.update(overrides)
    return cache.store(
        kwargs.pop("session_id", "s1"),
        kwargs.pop("server_id", "srv"),
        kwargs.pop("tool_name", "read_tool"),
        args_hash,
        kwargs.pop("value", "payload"),
        **kwargs,
    )


def test_locked_read_only_caches_and_hit_returns_origin_label():
    now = [1000.0]
    cache = _make_cache(clock=lambda: now[0])
    assert cache.is_cacheable("srv", "read_tool")

    entry = _store(cache, "h1", value={"rows": 3})
    # Security-dimension segments are length-prefixed (label:{len}#{value}).
    assert entry.key == "s1|srv|read_tool|h1|l0:3#off|pol:4#none"

    lookup = cache.lookup("s1", "srv", "read_tool", "h1")
    assert lookup.hit
    assert lookup.reason == "HIT"
    assert lookup.entry is not None
    assert lookup.entry.value == {"rows": 3}
    assert lookup.entry.origin_node_id == "node-1"
    assert lookup.entry.confidentiality == Confidentiality.CONFIDENTIAL
    assert lookup.entry.integrity == Integrity.UNTRUSTED_EXTERNAL
    assert lookup.entry.compartments == frozenset({"finance"})
    assert lookup.entry.stored_at == 1000.0


def test_non_read_only_tool_not_cached():
    cache = _make_cache()
    assert not cache.is_cacheable("srv", "write_tool")
    assert not cache.is_cacheable("srv", "missing_tool")

    _store(cache, "h1", tool_name="write_tool", value="written")
    assert cache.stats()["entries"] == 0

    lookup = cache.lookup("s1", "srv", "write_tool", "h1")
    assert not lookup.hit
    assert lookup.entry is None
    assert lookup.reason == "NOT_CACHEABLE"


def test_unlocked_policy_not_cached():
    cache = _make_cache(policy_status="UNVERIFIED_DRAFT")
    assert not cache.is_cacheable("srv", "read_tool")

    _store(cache, "h1")
    assert cache.stats()["entries"] == 0

    lookup = cache.lookup("s1", "srv", "read_tool", "h1")
    assert not lookup.hit
    assert lookup.reason == "NOT_CACHEABLE"


def test_ttl_expiry_evicts():
    now = [1000.0]
    cache = _make_cache(ttl_seconds=10.0, clock=lambda: now[0])
    _store(cache, "h1")

    now[0] = 1009.0
    assert cache.lookup("s1", "srv", "read_tool", "h1").reason == "HIT"

    now[0] = 1011.0
    expired = cache.lookup("s1", "srv", "read_tool", "h1")
    assert not expired.hit
    assert expired.reason == "EXPIRED"
    assert cache.stats()["entries"] == 0
    assert cache.stats()["evictions"] == 1
    assert cache.lookup("s1", "srv", "read_tool", "h1").reason == "MISS"


def test_max_entries_lru_eviction():
    cache = _make_cache(max_entries=2, clock=lambda: 1000.0)
    _store(cache, "hA")
    _store(cache, "hB")
    assert cache.lookup("s1", "srv", "read_tool", "hA").hit

    _store(cache, "hC")
    assert cache.lookup("s1", "srv", "read_tool", "hB").reason == "MISS"
    assert cache.lookup("s1", "srv", "read_tool", "hA").hit
    assert cache.lookup("s1", "srv", "read_tool", "hC").hit
    assert cache.stats()["entries"] == 2
    assert cache.stats()["evictions"] == 1


def test_invalidate_server_removes_only_that_server():
    cache = _make_cache(second_server=True)
    _store(cache, "h1")
    _store(cache, "h2", server_id="srv2")

    assert cache.invalidate_server("srv") == 1
    assert cache.lookup("s1", "srv", "read_tool", "h1").reason == "MISS"
    assert cache.lookup("s1", "srv2", "read_tool", "h2").hit
    assert cache.stats()["entries"] == 1
    assert cache.stats()["invalidations"] == 1
    assert cache.invalidate_server("nope") == 0
    assert cache.stats()["invalidations"] == 1


def test_invalidate_resources_removes_overlapping_entries():
    cache = _make_cache()
    _store(cache, "h1", resource_keys=("res1", "res2"))
    _store(cache, "h2", resource_keys=("res3",))

    assert cache.invalidate_resources(["res2"]) == 1
    assert cache.lookup("s1", "srv", "read_tool", "h1").reason == "MISS"
    assert cache.lookup("s1", "srv", "read_tool", "h2").hit
    assert cache.invalidate_resources([]) == 0
    assert cache.stats()["invalidations"] == 1


def test_persistent_taint_evicts():
    cache = _make_cache()
    _store(cache, "h1", resource_keys=("res1",))

    assert cache.lookup(
        "s1", "srv", "read_tool", "h1", persistent_tag=lambda key: False
    ).hit
    tainted = cache.lookup(
        "s1", "srv", "read_tool", "h1", persistent_tag=lambda key: key == "res1"
    )
    assert not tainted.hit
    assert tainted.reason == "PERSISTENT_TAINT"
    assert cache.stats()["entries"] == 0
    assert cache.lookup("s1", "srv", "read_tool", "h1").reason == "MISS"


def test_resource_revision_mismatch_evicts():
    cache = _make_cache()
    _store(cache, "h1", resource_keys=("doc1",), revision=3)

    assert cache.lookup(
        "s1", "srv", "read_tool", "h1", resource_revision=lambda key: 3
    ).hit
    revised = cache.lookup(
        "s1", "srv", "read_tool", "h1", resource_revision=lambda key: 4
    )
    assert not revised.hit
    assert revised.reason == "RESOURCE_REVISED"
    assert cache.stats()["entries"] == 0
    assert cache.lookup(
        "s1", "srv", "read_tool", "h1", resource_revision=lambda key: 3
    ).reason == "MISS"


def test_stats_counters():
    cache = _make_cache(max_entries=2, clock=lambda: 1000.0)
    _store(cache, "hA")
    _store(cache, "hB")
    assert cache.lookup("s1", "srv", "read_tool", "hA").hit
    assert cache.lookup("s1", "srv", "read_tool", "hX").reason == "MISS"
    _store(cache, "hC")
    assert cache.stats() == {
        "entries": 2,
        "hits": 1,
        "misses": 1,
        "evictions": 1,
        "invalidations": 0,
    }

    assert cache.invalidate_server("srv") == 2
    assert cache.stats() == {
        "entries": 0,
        "hits": 1,
        "misses": 1,
        "evictions": 1,
        "invalidations": 2,
    }


def test_breaker_trips_on_two_identical_blocked_calls():
    breaker = SmartLoopBreaker()
    first = breaker.record("srv", "tool", "hash-a", "blocked")
    assert not first.tripped
    assert first.reason == ""
    assert first.calls_in_turn == 1

    second = breaker.record("srv", "tool", "hash-a", "blocked")
    assert second.tripped
    assert second.reason == "BLOCKED_REPEAT"
    assert second.calls_in_turn == 2
    assert second.calls_avoided == 0
    assert breaker.tripped


def test_breaker_trips_on_three_consecutive_blocked_same_tool():
    breaker = SmartLoopBreaker()
    assert not breaker.record("srv", "tool", "h1", "blocked").tripped
    assert not breaker.record("srv", "tool", "h2", "blocked").tripped

    third = breaker.record("srv", "tool", "h3", "blocked")
    assert third.tripped
    assert third.reason == "BLOCKED_REPEAT"
    assert third.calls_in_turn == 3


def test_breaker_trips_on_three_schema_errors():
    breaker = SmartLoopBreaker()
    assert not breaker.record("srv", "tool", "h1", "schema_error").tripped
    assert not breaker.record("srv", "tool", "h2", "schema_error").tripped

    third = breaker.record("srv", "tool", "h3", "schema_error")
    assert third.tripped
    assert third.reason == "SCHEMA_ERROR_REPEAT"
    assert third.calls_in_turn == 3


def test_breaker_trips_on_abab_oscillation():
    breaker = SmartLoopBreaker()
    for args_hash in ("hash-a", "hash-b", "hash-a"):
        assert not breaker.record("srv", "tool", args_hash, "allowed").tripped

    fourth = breaker.record("srv", "tool", "hash-b", "allowed")
    assert fourth.tripped
    assert fourth.reason == "OSCILLATION"
    assert fourth.calls_in_turn == 4


def test_breaker_hard_ceiling_at_10_eleven_not_executed():
    breaker = SmartLoopBreaker()
    executed = 0
    tripping = None
    for attempt in range(15):
        decision = breaker.check("srv", "tool")
        if decision.tripped:
            tripping = decision
            break
        executed += 1
        breaker.record("srv", "tool", f"hash-{attempt}", "allowed")

    assert executed == 10
    assert breaker.calls_in_turn == 10
    assert tripping is not None
    assert tripping.reason == "HARD_CALL_CEILING"
    assert tripping.calls_in_turn == 10
    assert tripping.calls_avoided == 1
    assert breaker.calls_avoided == 1


def test_breaker_reset_new_turn_and_calls_avoided_accumulates():
    breaker = SmartLoopBreaker()
    breaker.record("srv", "tool", "hash-a", "blocked")
    assert breaker.record("srv", "tool", "hash-a", "blocked").tripped

    avoided_check = breaker.check("srv", "tool")
    assert avoided_check.tripped
    assert avoided_check.reason == "BLOCKED_REPEAT"
    assert avoided_check.calls_avoided == 1

    avoided_record = breaker.record("srv", "tool", "hash-b", "allowed")
    assert avoided_record.tripped
    assert avoided_record.calls_in_turn == 2
    assert avoided_record.calls_avoided == 2

    breaker.reset_turn()
    assert not breaker.tripped
    assert breaker.calls_in_turn == 0
    assert breaker.calls_avoided == 2

    fresh = breaker.record("srv", "tool", "hash-c", "allowed")
    assert not fresh.tripped
    assert fresh.calls_in_turn == 1
    assert fresh.calls_avoided == 2
    assert not breaker.check("srv", "tool").tripped
    assert breaker.calls_avoided == 2


def test_breaker_redacted_notice_contains_no_args():
    breaker = SmartLoopBreaker()
    breaker.record("srv-sentinel", "tool-sentinel", "SENTINEL-ARGS-HASH", "blocked")
    decision = breaker.record(
        "srv-sentinel", "tool-sentinel", "SENTINEL-ARGS-HASH", "blocked"
    )

    payload = decision.to_redacted_dict()
    blob = json.dumps(payload)
    assert "SENTINEL-ARGS-HASH" not in blob
    assert "srv-sentinel" not in blob
    assert "tool-sentinel" not in blob
    assert payload["tripped"] is True
    assert payload["aegis_loop_breaker"] == "AEGIS_LOOP_BREAKER_TRIGGERED"
    assert payload["breaker_reason"] == "BLOCKED_REPEAT"
    assert payload["calls_in_turn"] == 2

    fresh = SmartLoopBreaker().check("srv", "tool").to_redacted_dict()
    assert fresh["tripped"] is False
    assert fresh["calls_in_turn"] == 0
