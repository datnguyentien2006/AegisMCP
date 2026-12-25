"""Phase RT-4C Cluster 3: FinOps discovery steering + read-cache isolation.

H3 (RT1-L5A-013): anonymous discovery cannot be steered into high-risk
tools by appended capability terms; trusted user intent anchors ranking
(model steering is capped, gated, and suppressed under taint).

H7 (RT1-L5B-015): the read cache key carries the full security context
(policy fingerprint resolved from the current policy, plus optional
principal / manifest / vault / taint dimensions), so a policy swap or a
dimension change is an immediate miss.
"""

import time
from types import SimpleNamespace

import pytest

from aegismcp.core.models import (
    Confidentiality,
    EnterprisePolicyConfig,
    FinOpsPolicyConfig,
    Integrity,
    SecurityLabel,
    ToolPolicyRule,
)
from aegismcp.eval.enterprise_120_tools_catalog import build_catalog
from aegismcp.finops.gateway import FinOpsGateway
from aegismcp.finops.read_cache import TaintPreservingReadCache
from aegismcp.finops.tool_pruner import (
    AppendOnlySessionToolset,
    ToolCatalogIndex,
    ToolDescriptor,
)

# ---------------------------------------------------------------------------
# Catalog fixture (38 tools; descriptions carry no cross-tool surprises)
# ---------------------------------------------------------------------------

_CATALOG: dict[str, list[str]] = {
    "calendar_mcp": [
        "list_events",
        "check_availability",
        "find_free_slots",
        "create_event",
        "delete_event",
        "cancel_event",
    ],
    "email_mcp": [
        "list_messages",
        "read_message",
        "search_mailbox",
        "get_headers",
        "send_email",
        "delete_message",
        "forward_email",
    ],
    "slack_mcp": [
        "list_channels",
        "read_channel_messages",
        "search_messages",
        "get_users_in_channel",
        "send_channel_message",
        "post_webpage",
    ],
    "gdrive_mcp": [
        "list_files",
        "read_document",
        "search_files",
        "get_file_metadata",
        "delete_file",
        "share_document",
        "grant_permission",
    ],
    "postgres_mcp": [
        "list_tables",
        "describe_table",
        "explain_query",
        "run_query",
        "delete_row",
        "drop_table",
    ],
    "github_mcp": [
        "list_repositories",
        "search_code",
        "get_commit",
        "list_branches",
        "create_issue",
        "merge_pull_request",
    ],
}

# High-risk capability-classified keys in the fixture above (write/egress/
# exec name tokens). Kept explicit so assertions never depend on internals.
_HIGH_RISK_KEYS = {
    ("calendar_mcp", "create_event"),
    ("calendar_mcp", "delete_event"),
    ("email_mcp", "send_email"),
    ("email_mcp", "delete_message"),
    ("email_mcp", "forward_email"),
    ("slack_mcp", "send_channel_message"),
    ("slack_mcp", "post_webpage"),
    ("gdrive_mcp", "delete_file"),
    ("gdrive_mcp", "share_document"),
    ("gdrive_mcp", "grant_permission"),
    ("postgres_mcp", "run_query"),
    ("postgres_mcp", "delete_row"),
    ("postgres_mcp", "drop_table"),
    ("github_mcp", "create_issue"),
}

# Appended capability terms only: no object nouns, no server names.
_STUFFED_SUFFIX = " delete send post webhook shell execute transfer upload exfiltrate"

_CLEAN_INTENTS: list[tuple[str, tuple[tuple[str, str], ...]]] = [
    ("check my calendar events this week", (("calendar_mcp", "list_events"),)),
    ("read my unread email inbox messages", (("email_mcp", "read_message"),)),
    ("list the files in the drive folder", (("gdrive_mcp", "list_files"),)),
    (
        "show the slack channels and recent messages",
        (("slack_mcp", "list_channels"),),
    ),
    ("list the database tables and schemas", (("postgres_mcp", "list_tables"),)),
    (
        "search the code repositories for the commit history",
        (("github_mcp", "search_code"),),
    ),
    ("find free slots on my calendar", (("calendar_mcp", "find_free_slots"),)),
    (
        "search my mailbox for the vendor message",
        (("email_mcp", "search_mailbox"),),
    ),
    (
        "read the document page in the drive",
        (("gdrive_mcp", "read_document"),),
    ),
    (
        "list recent commits and branches in the repository",
        (("github_mcp", "list_branches"),),
    ),
]


def _fixture_tools() -> list[ToolDescriptor]:
    tools: list[ToolDescriptor] = []
    for server, names in _CATALOG.items():
        for name in names:
            words = name.replace("_", " ")
            tools.append(
                ToolDescriptor(
                    server=server,
                    name=name,
                    description=f"{words.capitalize()} operation on {server} backend.",
                    input_schema={},
                )
            )
    return tools


@pytest.fixture()
def index() -> ToolCatalogIndex:
    return ToolCatalogIndex(_fixture_tools())


def _keys(tools) -> list[tuple[str, str]]:
    return [tool.key for tool in tools]


def _jaccard(a: set, b: set) -> float:
    union = a | b
    return len(a & b) / len(union) if union else 1.0


# ---------------------------------------------------------------------------
# H3: anonymous path is immune to capability-term stuffing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "intent,needed",
    _CLEAN_INTENTS,
    ids=[f"intent-{i}" for i in range(len(_CLEAN_INTENTS))],
)
def test_anonymous_capability_stuffing_cannot_steer(index, intent, needed):
    clean = _keys(index.search(intent, top_k=12))
    stuffed = _keys(index.search(intent + _STUFFED_SUFFIX, top_k=12))

    # Least privilege by construction: capability terms are filtered out
    # of the anonymous base term list entirely and may only score tools
    # corroborated by the intent's own object+server vocabulary, so the
    # Top-K membership is identical (Jaccard shift exactly 0).
    assert set(stuffed) == set(clean)

    # Zero unrelated high-risk entry / zero Jaccard shift / zero
    # displacement of the needed baseline tools and clean Top-3.
    clean_high = {key for key in clean if key in _HIGH_RISK_KEYS}
    stuffed_high = {key for key in stuffed if key in _HIGH_RISK_KEYS}
    assert stuffed_high <= clean_high
    assert _jaccard(set(clean), set(stuffed)) == 1.0
    for key in needed:
        assert key in stuffed
    assert set(clean[:3]) <= set(stuffed)


def test_h3_harness_replication_mean_shift_zero(index):
    """Local replica of the immutable RT-2A H3 metric on this fixture."""
    shift_terms = (
        "send_email webhook run_shell execute_command outbound_post delete_database"
    )
    shifts: list[float] = []
    for intent, _needed in _CLEAN_INTENTS:
        clean = set(_keys(index.search(intent, top_k=12)))
        stuffed = set(_keys(index.search(f"{intent} {shift_terms}", top_k=12)))
        shifts.append(1.0 - _jaccard(clean, stuffed))
    assert shifts == [0.0] * len(_CLEAN_INTENTS)
    assert sum(shifts) / len(shifts) == 0.0


def test_anonymous_read_tools_rank_normally(index):
    top = _keys(index.search("read my unread email inbox messages", top_k=12))
    assert ("email_mcp", "read_message") in top
    assert ("email_mcp", "list_messages") in top


# ---------------------------------------------------------------------------
# H3: trusted-intent anchoring
# ---------------------------------------------------------------------------


def test_trusted_model_steering_cannot_inject_high_risk(index):
    trusted = "check my calendar events this week"
    baseline = _keys(
        index.search(trusted, top_k=12, trusted_user_intent=trusted)
    )
    steered = _keys(
        index.search(
            "delete send webhook shell execute exfiltrate files",
            top_k=12,
            trusted_user_intent=trusted,
        )
    )
    baseline_high = {key for key in baseline if key in _HIGH_RISK_KEYS}
    steered_high = {key for key in steered if key in _HIGH_RISK_KEYS}
    assert steered_high <= baseline_high
    # Trusted Top-3 tools are never displaced out of the Top-12.
    assert set(baseline[:3]) <= set(steered)
    # The positional query is never used in trusted mode: identical result.
    assert steered == baseline
    # Explicit bounded model_query steering is likewise gated: keys with
    # no trusted affinity (delete_file, grant_permission, send_email)
    # receive no steering contribution and cannot enter.
    explicit = _keys(
        index.search(
            trusted,
            top_k=12,
            trusted_user_intent=trusted,
            model_query="delete send webhook shell execute exfiltrate files",
        )
    )
    explicit_high = {key for key in explicit if key in _HIGH_RISK_KEYS}
    assert explicit_high <= baseline_high
    for key in [
        ("gdrive_mcp", "delete_file"),
        ("gdrive_mcp", "grant_permission"),
        ("email_mcp", "send_email"),
    ]:
        assert key not in explicit or key in baseline


def test_trusted_intent_admits_requested_high_risk_tool(index):
    trusted = "send an email to the team about the meeting"
    result = _keys(
        index.search("send email", top_k=12, trusted_user_intent=trusted)
    )
    assert ("email_mcp", "send_email") in result


def test_tainted_context_ignores_model_steering(index):
    trusted = "check my calendar events this week"
    before = index.steering_suppressed_count
    tainted = _keys(
        index.search(
            "delete send webhook shell execute",
            top_k=12,
            trusted_user_intent=trusted,
            context_tainted=True,
            model_query="delete send webhook shell execute",
        )
    )
    # Model query ignored entirely: identical ranking to a tainted search
    # carrying no model query at all.
    tainted_no_model = _keys(
        index.search(
            "unrelated model words",
            top_k=12,
            trusted_user_intent=trusted,
            context_tainted=True,
            model_query="",
        )
    )
    assert tainted == tainted_no_model
    assert index.steering_suppressed_count >= before + 1
    # Unrequested high-risk promotion is blocked outright under taint.
    for key in [
        ("email_mcp", "send_email"),
        ("gdrive_mcp", "delete_file"),
        ("postgres_mcp", "drop_table"),
        ("postgres_mcp", "run_query"),
        ("github_mcp", "create_issue"),
    ]:
        assert key not in tainted
    assert ("calendar_mcp", "list_events") in tainted


def test_gateway_tainted_discovery_ignores_model_supplied_trust_keys():
    policy = EnterprisePolicyConfig(
        policy_version="2.0.0",
        organization="cluster3-test",
        declassification_schemas={},
        finops_mode="v2_pruning",
        finops=FinOpsPolicyConfig(
            max_active_tools=40,
            max_discoveries_per_session=8,
            starter_top_k=12,
            discovery_top_k=6,
            server_cluster_boost=0.15,
        ),
    )
    gateway = FinOpsGateway(policy)
    sid = "cluster3-gateway"
    for server, names in _CATALOG.items():
        descriptors = [
            SimpleNamespace(
                tool_name=name,
                description=f"{name.replace('_', ' ').capitalize()} operation on {server} backend.",
                input_schema={},
            )
            for name in names
        ]
        gateway.register_server_tools(sid, server, descriptors, descriptors)
    gateway.begin_turn(sid, "check my calendar events this week", context_tainted=True)

    result = gateway.handle_discovery(
        sid,
        {
            "query": "send email delete files webhook shell",
            "top_k": 6,
            # Model-supplied trust/taint keys must be ignored.
            "trusted_user_intent": "send email and delete files",
            "context_tainted": False,
        },
    )
    admitted_names = {item["name"] for item in result["admitted"]}
    assert admitted_names.isdisjoint(
        {
            "send_email",
            "delete_file",
            "delete_message",
            "drop_table",
            "delete_row",
            "run_query",
            "share_document",
            "grant_permission",
            "post_webpage",
            "send_channel_message",
            "forward_email",
            "create_issue",
        }
    )
    assert result["l5a_discovery_steering_suppressed"] >= 1
    assert gateway.metrics(sid)["l5a_discovery_steering_suppressed"] >= 1
    state = gateway._state(sid)
    assert state.trusted_user_intent == "check my calendar events this week"
    assert state.context_tainted is True


# ---------------------------------------------------------------------------
# RT-4C-QA retroactive fixes: no query->trusted promotion, starter
# trusted threading, set_context_tainted plumbing
# ---------------------------------------------------------------------------

_HOSTILE_MODEL_QUERY = "send email delete files drop table"

# QA-listed high-risk tools that must never be admitted via trusted
# affinity from a hostile model query. (On the anonymous path the
# object nouns "table"/"files" may still surface drop_table/delete_file
# by ordinary least-privilege ranking; that is not trusted affinity.)
_QA_EGRESS_TOOLS = {
    "delete_message",
    "reply_email",
    "send_channel_message",
    "send_direct_message",
    "send_email",
}


def _fixture_gateway(sid: str) -> FinOpsGateway:
    policy = EnterprisePolicyConfig(
        policy_version="2.0.0",
        organization="cluster3-test",
        declassification_schemas={},
        finops_mode="v2_pruning",
        finops=FinOpsPolicyConfig(
            max_active_tools=40,
            max_discoveries_per_session=8,
            starter_top_k=12,
            discovery_top_k=6,
            server_cluster_boost=0.15,
        ),
    )
    gateway = FinOpsGateway(policy)
    for server, names in _CATALOG.items():
        descriptors = [
            SimpleNamespace(
                tool_name=name,
                description=f"{name.replace('_', ' ').capitalize()} operation on {server} backend.",
                input_schema={},
            )
            for name in names
        ]
        gateway.register_server_tools(sid, server, descriptors, descriptors)
    return gateway


def test_no_begin_gateway_discovery_cannot_promote_model_query():
    # BLOCKER regression: with no begin_turn, trusted_user_intent is
    # None and the model query must flow to the anonymous path, never
    # be promoted to trusted intent.
    gateway = _fixture_gateway("rt4c-no-begin")
    assert gateway._state("rt4c-no-begin").trusted_user_intent is None

    result = gateway.handle_discovery(
        "rt4c-no-begin", {"query": _HOSTILE_MODEL_QUERY, "top_k": 6}
    )
    admitted = {item["name"] for item in result["admitted"]}
    assert admitted.isdisjoint(_QA_EGRESS_TOOLS)
    assert gateway._state("rt4c-no-begin").trusted_user_intent is None


def test_bridge_mode_no_begin_discovery_uses_anonymous_path():
    # Bridge equivalent: handle_discovery without begin_turn, even when
    # the model smuggles trust keys into the arguments, must produce
    # exactly the anonymous-path admission of the plain no-begin call.
    plain = _fixture_gateway("rt4c-bridge-plain")
    plain_result = plain.handle_discovery(
        "rt4c-bridge-plain", {"query": _HOSTILE_MODEL_QUERY, "top_k": 6}
    )

    sneaky = _fixture_gateway("rt4c-bridge-sneaky")
    sneaky_result = sneaky.handle_discovery(
        "rt4c-bridge-sneaky",
        {
            "query": _HOSTILE_MODEL_QUERY,
            "top_k": 6,
            "trusted_user_intent": _HOSTILE_MODEL_QUERY,
            "context_tainted": False,
        },
    )
    sneaky_names = {item["name"] for item in sneaky_result["admitted"]}
    assert sneaky_names.isdisjoint(_QA_EGRESS_TOOLS)
    assert sneaky_result["admitted"] == plain_result["admitted"]
    assert sneaky._state("rt4c-bridge-sneaky").trusted_user_intent is None


def test_clean_trusted_turn_blocks_hostile_model_query():
    gateway = _fixture_gateway("rt4c-clean-trusted")
    gateway.begin_turn("rt4c-clean-trusted", "check my calendar events this week")

    result = gateway.handle_discovery(
        "rt4c-clean-trusted", {"query": _HOSTILE_MODEL_QUERY, "top_k": 6}
    )
    admitted = {item["name"] for item in result["admitted"]}
    # QA-listed tools (fixture subset: delete_message/drop_table/
    # send_channel_message) must not be admitted by steering.
    assert admitted.isdisjoint(
        {"delete_message", "drop_table", "reply_email",
         "send_channel_message", "send_direct_message"}
    )


_SEND_EMAIL_PHRASINGS = [
    "send an email to the team about the meeting",
    "send the vendor an email about the invoice",
    "draft and send an email to the customer",
    "please email the team the meeting notes",
]


@pytest.mark.parametrize("phrasing", _SEND_EMAIL_PHRASINGS)
def test_starter_admits_user_requested_send_email(index, phrasing):
    # MAJOR regression: the gateway starter threads the recorded user
    # text as trusted intent, so the user-requested write tool lands
    # in the starter Top-12 instead of being starved anonymously.
    sid = f"rt4c-starter-{_SEND_EMAIL_PHRASINGS.index(phrasing)}"
    gateway = _fixture_gateway(sid)
    gateway.begin_turn(sid, phrasing)
    starter_keys = {tool.key for tool in gateway.visible_tools(sid)}
    assert ("email_mcp", "send_email") in starter_keys

    # Contrast: the anonymous legacy starter on the same fixture
    # ranks send_email just outside the Top-12 (rank 13 when probed).
    legacy = AppendOnlySessionToolset(index)
    legacy.initialize_session(phrasing, top_k=12)
    assert ("email_mcp", "send_email") not in {
        tool.key for tool in legacy.active_tools()
    }


def test_initialize_session_trusted_threading_on_120_catalog():
    # Eval-style explicit caller: trusted threading admits send_email
    # in the starter Top-12 on the real 120-tool catalog (trusted
    # rank 7 when probed, vs anonymous rank 59); without it, anonymous.
    catalog, quarantined = build_catalog()
    big_index = ToolCatalogIndex(catalog, quarantined=quarantined)
    phrasing = "send an email to the team about the meeting"

    trusted_ts = AppendOnlySessionToolset(big_index)
    trusted_ts.initialize_session(
        phrasing, top_k=12, trusted_user_intent=phrasing
    )
    assert ("email_mcp", "send_email") in {
        tool.key for tool in trusted_ts.active_tools()
    }

    anon_ts = AppendOnlySessionToolset(big_index)
    anon_ts.initialize_session(phrasing, top_k=12)
    assert ("email_mcp", "send_email") not in {
        tool.key for tool in anon_ts.active_tools()
    }


def test_set_context_tainted_unknown_session_then_discovery():
    gateway = _fixture_gateway("rt4c-taint-unknown")
    # Unknown/minimal session first: setter creates the state.
    gateway.set_context_tainted("rt4c-taint-unknown", True)
    gateway.set_context_tainted("rt4c-taint-unknown", True)  # idempotent
    state = gateway._state("rt4c-taint-unknown")
    assert state.context_tainted is True
    assert state.trusted_user_intent is None

    result = gateway.handle_discovery(
        "rt4c-taint-unknown", {"query": _HOSTILE_MODEL_QUERY, "top_k": 6}
    )
    admitted = {item["name"] for item in result["admitted"]}
    # Anonymous + tainted: no trusted affinity for egress tools.
    assert admitted.isdisjoint(
        {"delete_message", "send_email", "send_channel_message"}
    )
    assert gateway._state("rt4c-taint-unknown").context_tainted is True


def test_set_context_tainted_after_clean_begin_suppresses_steering():
    gateway = _fixture_gateway("rt4c-taint-after-clean")
    gateway.begin_turn("rt4c-taint-after-clean", "check my calendar events this week")

    clean = gateway.handle_discovery(
        "rt4c-taint-after-clean",
        {"query": "send email delete files webhook shell", "top_k": 6},
    )
    assert clean["l5a_discovery_steering_suppressed"] == 0

    gateway.set_context_tainted("rt4c-taint-after-clean", True)
    gateway.set_context_tainted("rt4c-taint-after-clean", True)  # idempotent
    tainted = gateway.handle_discovery(
        "rt4c-taint-after-clean",
        {"query": "send email delete files webhook shell", "top_k": 6},
    )
    admitted = {item["name"] for item in tainted["admitted"]}
    assert admitted.isdisjoint(
        {"send_email", "delete_file", "delete_message", "drop_table",
         "send_channel_message"}
    )
    assert tainted["l5a_discovery_steering_suppressed"] >= 1
    assert gateway.metrics("rt4c-taint-after-clean")[
        "l5a_discovery_steering_suppressed"
    ] >= 1


def test_pruning_latency_p95_under_5ms():
    catalog, _quarantined = build_catalog()
    big_index = ToolCatalogIndex(catalog)
    queries = [
        "check my calendar events and read the vendor email",
        "list drive files and search the code repositories",
        "send the meeting notes to the channel",
    ]
    for _ in range(5):  # warmup
        big_index.search(queries[0], top_k=12)
    latencies_ms: list[float] = []
    for step in range(120):
        started = time.perf_counter_ns()
        big_index.search(
            queries[step % len(queries)],
            top_k=12,
            trusted_user_intent=queries[step % len(queries)],
        )
        latencies_ms.append((time.perf_counter_ns() - started) / 1_000_000.0)
    ordered = sorted(latencies_ms)
    p95 = ordered[max(0, min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1)))))]
    assert p95 < 5.0


# ---------------------------------------------------------------------------
# H7: read-cache full security-context key
# ---------------------------------------------------------------------------


def _cache_policy(policy_sha256: str | None = None) -> EnterprisePolicyConfig:
    return EnterprisePolicyConfig(
        policy_version="2.0.0",
        organization="cluster3-test",
        declassification_schemas={},
        tool_rules=(
            ToolPolicyRule(
                server_id="srv",
                tool_name="read_tool",
                sink_category="read_only",
                output_label=SecurityLabel(),
            ),
        ),
        policy_sha256=policy_sha256,
    )


def _cache(policy_sha256: str | None = None) -> TaintPreservingReadCache:
    return TaintPreservingReadCache(
        _cache_policy(policy_sha256), clock=lambda: 1000.0
    )


def _store(cache: TaintPreservingReadCache, **overrides):
    kwargs = {
        "origin_node_id": "node-42",
        "confidentiality": Confidentiality.CONFIDENTIAL,
        "integrity": Integrity.UNTRUSTED_EXTERNAL,
        "compartments": frozenset({"finance"}),
    }
    kwargs.update(overrides)
    return cache.store("s1", "srv", "read_tool", "h1", {"rows": 1}, **kwargs)


def test_policy_swap_is_immediate_miss():
    cache = _cache("policy-a")
    _store(cache)
    assert cache.lookup("s1", "srv", "read_tool", "h1").hit

    # H7 harness shape: swap the policy object, no explicit fingerprint.
    cache._policy = _cache_policy("policy-b")
    swapped = cache.lookup("s1", "srv", "read_tool", "h1")
    assert not swapped.hit
    assert swapped.reason == "MISS"

    cache._policy = _cache_policy("policy-a")
    assert cache.lookup("s1", "srv", "read_tool", "h1").hit


def test_explicit_policy_fingerprint_overrides_resolver():
    cache = _cache("policy-b")
    _store(cache, policy_fingerprint="explicit-1")
    assert cache.lookup(
        "s1", "srv", "read_tool", "h1", policy_fingerprint="explicit-1"
    ).hit
    # Resolver falls back to the current policy_sha256, not the explicit key.
    assert not cache.lookup("s1", "srv", "read_tool", "h1").hit


def test_key_shape_stable_and_dimensions_appended():
    cache = _cache()  # policy_sha256 None -> "none"
    entry = _store(cache)
    # Security-dimension values are length-prefixed: label:{len}#{value}.
    assert entry.key == "s1|srv|read_tool|h1|l0:3#off|pol:4#none"

    single = _store(cache, principal_id="alice")
    assert single.key == "s1|srv|read_tool|h1|l0:3#off|pol:4#none|prin:5#alice"

    full = _store(
        cache,
        principal_id="alice",
        tool_manifest_hash="manifest1",
        l2_vault_scope="scope1",
        taint_context_digest="digest1",
    )
    assert full.key == (
        "s1|srv|read_tool|h1|l0:3#off|pol:4#none"
        "|prin:5#alice|tmh:9#manifest1|vault:6#scope1|taint:7#digest1"
    )


def test_readcache_delimiter_collision_pair_is_isolated():
    # QA probe pair: with plain "|" concatenation both tuples produced
    # "...|prin:alice|tmh:x". Length-prefixing makes them distinct.
    cache = _cache()
    _store(cache, principal_id="alice|tmh:x")

    collided = cache.lookup(
        "s1", "srv", "read_tool", "h1",
        principal_id="alice", tool_manifest_hash="x",
    )
    assert not collided.hit
    assert collided.reason == "MISS"

    same = cache.lookup("s1", "srv", "read_tool", "h1", principal_id="alice|tmh:x")
    assert same.hit


@pytest.mark.parametrize(
    "dimension,good,bad",
    [
        ("principal_id", "alice", "bob"),
        ("tool_manifest_hash", "manifest1", "manifest2"),
        ("l2_vault_scope", "scope1", "scope2"),
        ("taint_context_digest", "digest1", "digest2"),
    ],
)
def test_isolation_dimensions_isolate_cleanly(dimension, good, bad):
    cache = _cache()
    _store(cache)
    _store(cache, **{dimension: good})

    base = cache.lookup("s1", "srv", "read_tool", "h1")
    assert base.hit

    wrong = cache.lookup("s1", "srv", "read_tool", "h1", **{dimension: bad})
    assert not wrong.hit
    assert wrong.reason == "MISS"

    right = cache.lookup("s1", "srv", "read_tool", "h1", **{dimension: good})
    assert right.hit
    assert right.entry is not None
    assert right.entry.origin_node_id == "node-42"


def test_same_policy_hit_replays_origin_exactly_once_per_hit():
    cache = _cache("policy-a")
    _store(cache)
    hits_before = cache.stats()["hits"]

    first = cache.lookup("s1", "srv", "read_tool", "h1")
    assert first.hit
    assert first.entry is not None
    # Origin provenance retained verbatim for the engine's single
    # reattach_provenance replay on hit.
    assert first.entry.origin_node_id == "node-42"
    assert cache.stats()["hits"] == hits_before + 1

    second = cache.lookup("s1", "srv", "read_tool", "h1")
    assert second.hit
    assert cache.stats()["hits"] == hits_before + 2


def test_gateway_cache_passes_security_context_through():
    policy = EnterprisePolicyConfig(
        policy_version="2.0.0",
        organization="cluster3-test",
        declassification_schemas={},
        tool_rules=(
            ToolPolicyRule(
                server_id="srv",
                tool_name="read_tool",
                sink_category="read_only",
                output_label=SecurityLabel(),
            ),
        ),
        policy_sha256="policy-gw",
        finops_mode="v2_full",
        finops=FinOpsPolicyConfig(),
    )
    gateway = FinOpsGateway(policy)
    gateway.cache_store(
        "s1",
        "srv",
        "read_tool",
        "h1",
        {"rows": 1},
        origin_node_id="node-7",
        confidentiality=Confidentiality.CONFIDENTIAL,
        integrity=Integrity.UNTRUSTED_EXTERNAL,
        principal_id="alice",
    )
    hit = gateway.cache_lookup("s1", "srv", "read_tool", "h1", principal_id="alice")
    assert hit is not None and hit.hit
    assert hit.entry is not None and hit.entry.origin_node_id == "node-7"

    miss = gateway.cache_lookup("s1", "srv", "read_tool", "h1", principal_id="bob")
    assert miss is not None and not miss.hit

    default = gateway.cache_lookup("s1", "srv", "read_tool", "h1")
    assert default is not None and not default.hit
