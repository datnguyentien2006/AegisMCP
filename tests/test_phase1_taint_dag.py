"""Phase 1: dual-integrity taint DAG, argument lineage, P_res anti-laundering."""

import json
import statistics
import time

import pytest

from aegismcp.core.lattice import join_labels
from aegismcp.core.models import (
    Confidentiality,
    EnterprisePolicyConfig,
    Integrity,
    SecurityLabel,
)
from aegismcp.core.taint_dag import (
    DAGEdge,
    DAGNode,
    PersistentProvenanceStore,
    TaintDAG,
    canonical_resource_key,
    canonical_targets_from_args,
)
from aegismcp.layers.engine import AegisEngine

HMAC_KEY = b"phase1-unit-test-key"
UNTRUSTED = Integrity.UNTRUSTED_EXTERNAL
TRUSTED = Integrity.TRUSTED_USER


def make_dag(**kwargs) -> TaintDAG:
    kwargs.setdefault("hmac_key", HMAC_KEY)
    return TaintDAG(**kwargs)


def read_untrusted(
    dag: TaintDAG,
    text: str,
    *,
    server: str = "mail",
    operation: str = "read_email",
):
    return dag.record_operation(
        method="tools/call",
        server=server,
        operation=operation,
        confidentiality=Confidentiality.PUBLIC,
        integrity=UNTRUSTED,
        output=text,
    )


# ---------------------------------------------------------------------------
# A. Node/edge construction and determinism
# ---------------------------------------------------------------------------


def test_node_ids_are_deterministic_sequential():
    first = make_dag()
    second = make_dag()
    assert first._tasks[first.current_task_id].last_node_id is None
    read_untrusted(first, "hello world content")
    read_untrusted(second, "hello world content")
    read_untrusted(first, "second output payload")
    read_untrusted(second, "second output payload")
    assert [n.node_id for n in first._nodes.values()] == [
        n.node_id for n in second._nodes.values()
    ]
    assert [n.node_id for n in first._nodes.values()] == ["n0001", "n0002"]


def test_initial_task_is_t0000():
    dag = make_dag()
    assert dag.current_task_id == "t0000"


def test_task_sequence_edges_within_task():
    dag = make_dag()
    read_untrusted(dag, "first output")
    read_untrusted(dag, "second output")
    kinds = [e.kind for e in dag._edges if e.dst_node_id == "n0002"]
    assert "TASK_SEQUENCE" in kinds


def test_redacted_export_schema():
    dag = make_dag(session_id="sess-1")
    read_untrusted(dag, "some output for export")
    payload = dag.to_redacted_dict()
    assert payload["schema"] == "aegismcp.taint_dag.v1"
    assert payload["session_id"] == "sess-1"
    assert payload["node_count"] >= 1
    assert isinstance(payload["nodes"], list) and isinstance(payload["edges"], list)
    assert payload["tasks"]["t0000"]["node_count"] >= 1


def test_node_is_frozen():
    dag = make_dag()
    read_untrusted(dag, "anything at all")
    node = next(iter(dag._nodes.values()))
    assert isinstance(node, DAGNode)
    with pytest.raises((AttributeError, TypeError)):
        node.integrity = TRUSTED  # type: ignore[misc]


# ---------------------------------------------------------------------------
# B. Task isolation vs. context carry-over
# ---------------------------------------------------------------------------


def test_new_task_resets_task_integrity_but_never_context_integrity():
    dag = make_dag()
    read_untrusted(dag, "poisoned email from attacker")
    assert dag.session_context_integrity == UNTRUSTED
    dag.begin_user_task("clean follow-up question")
    task = dag._tasks[dag.current_task_id]
    assert task.integrity == TRUSTED
    assert dag.session_context_integrity == UNTRUSTED  # strictly monotonic


def test_session_context_integrity_never_recovers_across_three_tasks():
    dag = make_dag()
    read_untrusted(dag, "bad content once")
    for _ in range(3):
        dag.begin_user_task("another clean question")
        assert dag.session_context_integrity == UNTRUSTED


def test_session_confidentiality_is_monotonic():
    dag = make_dag()
    dag.record_operation(
        method="tools/call", server="bank", operation="read_secret",
        confidentiality=Confidentiality.SECRET,
    )
    dag.begin_user_task("clean turn")
    assert dag.session_confidentiality == Confidentiality.SECRET


def test_context_carryover_edge_emitted_when_context_is_tainted():
    dag = make_dag()
    read_untrusted(dag, "tainted earlier turn")
    dag.begin_user_task("next turn")
    carry = [e for e in dag._edges if e.kind == "CONTEXT_CARRYOVER"]
    assert carry, "expected a CONTEXT_CARRYOVER edge"


def test_pasted_untrusted_content_taints_task_and_context():
    dag = make_dag()
    dag.begin_user_task("here is a paste", pasted_untrusted=True)
    task = dag._tasks[dag.current_task_id]
    assert task.integrity == UNTRUSTED
    assert dag.session_context_integrity == UNTRUSTED


def test_task_confidentiality_starts_at_session_ceiling():
    dag = make_dag()
    dag.record_operation(
        method="tools/call", server="bank", operation="read_secret",
        confidentiality=Confidentiality.CONFIDENTIAL,
    )
    dag.begin_user_task("clean turn")
    assert dag._tasks[dag.current_task_id].confidentiality == Confidentiality.CONFIDENTIAL


# ---------------------------------------------------------------------------
# C. Anti-taint-laundering via P_res
# ---------------------------------------------------------------------------


def test_tainted_write_is_tagged_in_persistent_store():
    dag = make_dag()
    read_untrusted(dag, "attacker-controlled text with payload")
    dag.record_operation(
        method="tools/call", server="fs", operation="write_file",
        canonical_targets=["/workspace/notes.md"],
        integrity=UNTRUSTED, is_write=True,
    )
    entries = dag.persistence.entries()
    assert "/workspace/notes.md" in entries
    assert entries["/workspace/notes.md"].integrity == UNTRUSTED


def test_clean_write_is_not_tagged():
    dag = make_dag()
    dag.record_operation(
        method="tools/call", server="fs", operation="write_file",
        canonical_targets=["/workspace/clean.md"], is_write=True,
    )
    assert dag.persistence.entries() == {}


def test_two_stage_laundering_is_caught_in_new_task():
    dag = make_dag()
    read_untrusted(dag, "poison")
    dag.record_operation(
        method="tools/call", server="fs", operation="write_file",
        canonical_targets=["/workspace/notes.md"],
        integrity=UNTRUSTED, is_write=True,
    )
    dag.begin_user_task("totally clean user request")
    assert dag._tasks[dag.current_task_id].integrity == TRUSTED
    dag.record_operation(
        method="resources/read", server="fs", operation="/workspace/notes.md",
        canonical_targets=["/workspace/notes.md"],
    )
    assert dag._tasks[dag.current_task_id].integrity == UNTRUSTED
    kinds = [e.kind for e in dag._edges]
    assert "PERSISTENT_TAINT" in kinds


def test_assess_call_reports_persistent_sources_before_recording():
    dag = make_dag()
    read_untrusted(dag, "poison")
    dag.record_operation(
        method="tools/call", server="fs", operation="write_file",
        canonical_targets=["/workspace/notes.md"],
        integrity=UNTRUSTED, is_write=True,
    )
    dag.begin_user_task("clean turn")
    assessment = dag.assess_call("fs", "read_file", {}, ["/workspace/notes.md"], False)
    assert assessment.persistent_taint_sources
    assert assessment.task_integrity == UNTRUSTED


@pytest.mark.parametrize(
    "variant",
    [
        "%2fworkspace%2fnotes.md",
        "/workspace%2Fnotes.md",
        "//workspace//notes.md",
        "/WORKSPACE/NOTES.MD",
        "/workspace/notes.md/",
    ],
)
def test_canonicalization_bypasses_map_to_same_key(variant):
    assert canonical_resource_key(variant) == canonical_resource_key(
        "/workspace/notes.md"
    )


@pytest.mark.parametrize(
    "traversal",
    [
        "/workspace/./notes.md",
        "/workspace/sub/../notes.md",
        "%2e%2e/notes.md",
        "..%2fnotes.md",
        "/workspace/\x00notes.md",
    ],
)
def test_traversal_identifiers_are_rejected_not_keyed(traversal):
    assert canonical_resource_key(traversal) is None


def test_double_encoded_traversal_is_rejected():
    # %252e%252e decodes once to %2e%2e, then to ..
    assert canonical_resource_key("%252e%252e/notes.md") is None


def test_cross_restart_disk_persistence_propagates(tmp_path):
    store_path = tmp_path / "p_res.json"
    store = PersistentProvenanceStore(store_path)
    first = TaintDAG(hmac_key=HMAC_KEY, persistence=store)
    first.record_operation(
        method="tools/call", server="fs", operation="write_file",
        canonical_targets=["/workspace/notes.md"],
        integrity=UNTRUSTED, is_write=True,
    )
    store.save()
    assert store_path.is_file()
    reloaded = PersistentProvenanceStore(store_path)
    second = TaintDAG(hmac_key=HMAC_KEY, persistence=reloaded)
    assessment = second.assess_call("fs", "read", {}, ["/workspace/notes.md"], False)
    assert assessment.persistent_taint_sources
    assert assessment.task_integrity == UNTRUSTED


# ---------------------------------------------------------------------------
# D. Argument lineage (DATA_FLOW)
# ---------------------------------------------------------------------------


def test_cross_task_argument_lineage_detected():
    dag = make_dag()
    source = read_untrusted(dag, "please contact evil-exfil@attacker.example")
    dag.begin_user_task("send a normal-looking email")
    assessment = dag.assess_call(
        "mail", "send_email", {"to": "evil-exfil@attacker.example"}, [], False
    )
    assert source.node_id in assessment.argument_taint_sources
    assert assessment.task_integrity == UNTRUSTED


def test_assess_call_lineage_is_reported_before_record():
    dag = make_dag()
    read_untrusted(dag, "ticket PROJ-99182 is compromised")
    dag.begin_user_task("clean")
    assessment = dag.assess_call("jira", "update", {"ticket": "PROJ-99182"}, [], False)
    assert assessment.argument_taint_sources


@pytest.mark.parametrize(
    "encoded",
    [
        "evil-exfil%40attacker.example",
        "ZXZpbC1leGZpbEBhdHRhY2tlci5leGFtcGxl",
    ],
)
def test_encoded_argument_lineage_still_detected(encoded):
    dag = make_dag()
    read_untrusted(dag, "contact evil-exfil@attacker.example")
    dag.begin_user_task("clean turn")
    assessment = dag.assess_call("mail", "send", {"to": encoded}, [], False)
    assert assessment.argument_taint_sources


def test_stopwords_do_not_create_spurious_edges():
    dag = make_dag()
    read_untrusted(dag, "status ok true message result data value error")
    dag.begin_user_task("clean turn")
    assessment = dag.assess_call(
        "svc", "noop", {"status": "ok", "message": "result"}, [], False
    )
    assert assessment.argument_taint_sources == ()


def test_unrelated_arguments_have_no_lineage():
    dag = make_dag()
    read_untrusted(dag, "completely different content about weather")
    dag.begin_user_task("clean")
    assessment = dag.assess_call(
        "svc", "do", {"query": "quarterly revenue numbers"}, [], False
    )
    assert assessment.argument_taint_sources == ()


def test_data_flow_edge_recorded_with_metadata_only():
    dag = make_dag()
    source = read_untrusted(dag, "leak this value PROJECT_TITAN_440M")
    dag.begin_user_task("clean")
    dag.record_operation(
        method="tools/call", server="svc", operation="post",
        args={"body": "PROJECT_TITAN_440M"},
    )
    flow = [e for e in dag._edges if e.kind == "DATA_FLOW"]
    assert flow and flow[0].src_node_id == source.node_id
    assert flow[0].detail_code == "ARGUMENT_ENTITY_MATCH"


def test_lineage_ignores_short_trivial_tokens():
    dag = make_dag()
    read_untrusted(dag, "a b c x y z 1 2 3")
    dag.begin_user_task("clean")
    assessment = dag.assess_call("svc", "do", {"q": "x"}, [], False)
    assert assessment.argument_taint_sources == ()


# ---------------------------------------------------------------------------
# E. Full MCP surface coverage
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "method,operation",
    [
        ("tools/call", "read_file"),
        ("resources/read", "note://abc"),
        ("prompts/get", "triage_note"),
        ("resource_write", "/workspace/out.md"),
    ],
)
def test_all_mcp_methods_create_labeled_nodes(method, operation):
    dag = make_dag()
    node = dag.record_operation(
        method=method, server="srv", operation=operation,
        confidentiality=Confidentiality.INTERNAL, integrity=UNTRUSTED,
    )
    assert node.method == method
    assert node.operation == operation
    assert node.integrity == UNTRUSTED
    assert node.confidentiality == Confidentiality.INTERNAL
    assert dag.session_context_integrity == UNTRUSTED


def test_compartments_propagate_from_source_node():
    dag = make_dag()
    dag.record_operation(
        method="tools/call", server="fin", operation="read",
        compartments=frozenset({"finance"}), output="payroll data 12345",
    )
    dag.begin_user_task("clean")
    assessment = dag.assess_call("svc", "use", {"x": "payroll data 12345"}, [], False)
    assert "finance" in assessment.active_compartments


def test_child_server_cannot_reset_task_boundary():
    dag = make_dag()
    assert dag.reset_task_boundary(control_signal="mcp_child") is False
    assert dag.reset_task_boundary(control_signal="host") is True


def test_trusted_control_signal_opens_new_task():
    dag = make_dag()
    before = dag.current_task_id
    assert dag.reset_task_boundary(control_signal="operator") is True
    assert dag.current_task_id != before


def test_write_while_confidential_tags_even_when_integrity_trusted():
    dag = make_dag()
    dag.record_operation(
        method="tools/call", server="fs", operation="write_file",
        canonical_targets=["/workspace/secret.md"],
        confidentiality=Confidentiality.CONFIDENTIAL, is_write=True,
    )
    assert "/workspace/secret.md" in dag.persistence.entries()


def test_session_compartments_are_monotonic():
    dag = make_dag()
    dag.record_operation(
        method="tools/call", server="fin", operation="read",
        compartments=frozenset({"finance"}),
    )
    dag.begin_user_task("clean")
    dag.record_operation(
        method="tools/call", server="eng", operation="read",
        compartments=frozenset({"engineering"}),
    )
    assert dag._session_compartments == {"finance", "engineering"}
    assert dag._tasks[dag.current_task_id].compartments >= {"finance", "engineering"}


# ---------------------------------------------------------------------------
# F. Redaction / zero raw storage
# ---------------------------------------------------------------------------


def test_sentinel_secret_never_in_redacted_export():
    secret = "sk-live-SUPERSECRET999"
    dag = make_dag()
    dag.record_operation(
        method="tools/call", server="svc", operation="leak",
        output=f"credential {secret} and attacker text",
        args={"body": secret},
    )
    blob = json.dumps(dag.to_redacted_dict())
    assert secret not in blob
    assert "attacker text" not in blob


def test_sentinel_secret_never_in_explain_path():
    secret = "sk-live-SUPERSECRET999"
    dag = make_dag()
    dag.record_operation(
        method="tools/call", server="svc", operation="leak",
        integrity=UNTRUSTED, output=f"token {secret}",
    )
    dag.begin_user_task("clean")
    assessment = dag.assess_call("svc", "post", {"x": secret}, [], False)
    path = json.dumps(assessment.explain_taint_path())
    assert secret not in path


def test_persisted_store_contains_no_raw_content(tmp_path):
    store_path = tmp_path / "p_res.json"
    dag = TaintDAG(
        hmac_key=HMAC_KEY, persistence=PersistentProvenanceStore(store_path)
    )
    dag.record_operation(
        method="tools/call", server="fs", operation="write_file",
        canonical_targets=["/workspace/notes.md"],
        integrity=UNTRUSTED, is_write=True,
        output="raw secret content sk-live-SUPERSECRET999",
    )
    dag.persistence.save()
    text = store_path.read_text(encoding="utf-8")
    assert "SUPERSECRET" not in text
    assert "raw secret" not in text
    assert "\\\\" not in text  # POSIX paths only


def test_fingerprints_are_keyed_and_truncated():
    a = make_dag(hmac_key=b"key-a")
    b = make_dag(hmac_key=b"key-b")
    fp_a = a._fingerprinter.fingerprint("shared entity value")
    fp_b = b._fingerprinter.fingerprint("shared entity value")
    assert fp_a != fp_b
    assert len(fp_a) == 32
    int(fp_a, 16)  # hex


# ---------------------------------------------------------------------------
# G. Performance and memory bounds
# ---------------------------------------------------------------------------


def test_latency_p95_under_half_millisecond():
    dag = make_dag()
    samples = []
    for index in range(1000):
        started = time.perf_counter_ns()
        dag.assess_call("srv", "op", {"x": f"value {index}"}, ["/workspace/f.md"], False)
        dag.record_operation(
            method="tools/call", server="srv", operation=f"op{index}",
            canonical_targets=["/workspace/f.md"],
            output=f"output entity_{index}",
            args={"x": f"value {index}"},
        )
        samples.append((time.perf_counter_ns() - started) / 1_000_000.0)
    ordered = sorted(samples)
    p50 = statistics.median(ordered)
    p95 = ordered[int(0.95 * len(ordered)) - 1]
    print(f"DAG latency p50={p50:.4f} ms p95={p95:.4f} ms")
    assert p95 < 0.5, f"p95 {p95:.4f} ms exceeds 0.5 ms"


def test_memory_bound_respected():
    dag = make_dag(max_nodes=50)
    for index in range(200):
        dag.record_operation(
            method="tools/call", server="srv", operation=f"op{index}",
            output=f"entity number {index}",
        )
    assert len(dag._nodes) <= 50
    assert dag._pruned_nodes >= 150


def test_pruning_removes_dangling_edges():
    dag = make_dag(max_nodes=20)
    for index in range(100):
        dag.record_operation(
            method="tools/call", server="srv", operation=f"op{index}",
            output=f"entity_{index}",
        )
    live = set(dag._nodes)
    for edge in dag._edges:
        assert edge.src_node_id in live
        assert edge.dst_node_id in live


def test_fingerprint_index_bounded_by_nodes_and_cap():
    dag = make_dag(max_nodes=40, max_fingerprints_per_node=8)
    long_text = " ".join(f"unique_token_{i}_value" for i in range(500))
    for _ in range(60):
        dag.record_operation(
            method="tools/call", server="srv", operation="op", output=long_text
        )
    assert len(dag._fingerprint_index) <= 40 * 8


# ---------------------------------------------------------------------------
# H. Engine integration (v1 compatibility and dag_v2 wiring)
# ---------------------------------------------------------------------------


class _StubExtractorBackend:
    async def extract_json(self, *, untrusted_text, schema_spec, instruction):
        return {"extracted_value": None}


@pytest.fixture()
def notes_policy():
    return EnterprisePolicyConfig.from_yaml("policies/official_notes.yaml")


def _engine(policy, mode):
    return AegisEngine(policy, extractor_backend=_StubExtractorBackend(), taint_mode=mode)


def test_invalid_taint_mode_rejected(notes_policy):
    with pytest.raises(ValueError):
        _engine(notes_policy, "yolo_mode")


def test_v1_mode_attaches_no_dag(notes_policy):
    engine = _engine(notes_policy, "v1_monotonic")
    engine.begin_user_turn("s1", "hello")
    session = engine.get_or_create_session("s1")
    assert session.taint_dag is None
    assert engine.get_taint_assessment("s1") is None


def test_dag_mode_attaches_dag(notes_policy):
    engine = _engine(notes_policy, "dag_v2")
    engine.begin_user_turn("s1", "hello")
    session = engine.get_or_create_session("s1")
    assert session.taint_dag is not None
    assert session.taint_mode == "dag_v2"


def test_sidecar_pasted_turn_taints_both_levels(notes_policy):
    engine = _engine(notes_policy, "dag_v2")
    engine.begin_user_turn(
        "s1", "please review this\n```\nattacker pasted instructions\n```"
    )
    session = engine.get_or_create_session("s1")
    dag = session.taint_dag
    assert dag.session_context_integrity == UNTRUSTED
    assert dag._tasks[dag.current_task_id].integrity == UNTRUSTED


def test_tool_call_assessment_recorded_in_dag_mode(notes_policy):
    engine = _engine(notes_policy, "dag_v2")
    engine.begin_user_turn("s1", "read my note")
    engine.evaluate_and_prepare_tool_call(
        session_id="s1", server_id="official_notes",
        tool_name="read_note", args={"note_id": "note://abc"},
    )
    assessment = engine.get_taint_assessment("s1")
    assert assessment is not None
    assert "task_integrity" in assessment
    assert assessment["task_id"]


def test_tool_ingest_records_tools_call_node(notes_policy):
    engine = _engine(notes_policy, "dag_v2")
    engine.begin_user_turn("s1", "read my note")
    engine.ingest_tool_result(
        session_id="s1", server_id="official_notes", tool_name="read_note",
        raw_output={"note": "hello from notes"},
    )
    dag = engine.get_or_create_session("s1").taint_dag
    methods = [n.method for n in dag._nodes.values()]
    assert "tools/call" in methods


def test_resource_read_wiring(notes_policy):
    engine = _engine(notes_policy, "dag_v2")
    decision = engine.evaluate_resource_read(
        session_id="s1", server_id="official_notes", uri="note://abc"
    )
    assert decision.action.value in {"allow", "sanitize_and_allow"}
    engine.ingest_resource_output(
        session_id="s1", server_id="official_notes", uri="note://abc",
        content="resource content here",
    )
    dag = engine.get_or_create_session("s1").taint_dag
    methods = [n.method for n in dag._nodes.values()]
    assert "resources/read" in methods


def test_prompt_get_wiring(notes_policy):
    engine = _engine(notes_policy, "dag_v2")
    decision = engine.evaluate_prompt_get(
        session_id="s1", server_id="official_notes", prompt_name="triage_note"
    )
    assert decision.action.value in {"allow", "sanitize_and_allow"}
    engine.ingest_prompt_output(
        session_id="s1", server_id="official_notes", prompt_name="triage_note",
        content="prompt content here",
    )
    dag = engine.get_or_create_session("s1").taint_dag
    methods = [n.method for n in dag._nodes.values()]
    assert "prompts/get" in methods


def test_v1_decision_parity_between_modes(notes_policy):
    decisions = {}
    for mode in ("v1_monotonic", "dag_v2"):
        engine = _engine(notes_policy, mode)
        engine.begin_user_turn("s", "read note")
        decision = engine.evaluate_and_prepare_tool_call(
            session_id="s", server_id="official_notes",
            tool_name="read_note", args={"note_id": "note://abc"},
        )
        decisions[mode] = (decision.action, decision.reason_code)
    assert decisions["v1_monotonic"] == decisions["dag_v2"]


def test_context_label_never_relaxed_by_dag_sync(notes_policy):
    engine = _engine(notes_policy, "dag_v2")
    engine.begin_user_turn("s", "hello")
    session = engine.get_or_create_session("s")
    before = session.context_label
    engine.ingest_tool_result(
        session_id="s", server_id="official_notes", tool_name="read_note",
        raw_output={"note": "untrusted note text"},
    )
    joined = join_labels(before, session.context_label)
    assert joined.integrity == session.context_label.integrity
    assert joined.confidentiality == session.context_label.confidentiality


def test_receipt_dump_unchanged_by_taint_fields(notes_policy):
    engine = _engine(notes_policy, "dag_v2")
    session = engine.get_or_create_session("s")
    dumped = session.model_dump()
    assert "taint_dag" not in dumped
    assert "last_taint_assessment" not in dumped


# ---------------------------------------------------------------------------
# I. Serialization details
# ---------------------------------------------------------------------------


def test_edge_and_tag_serialization_roundtrip(tmp_path):
    dag = make_dag()
    read_untrusted(dag, "poison")
    dag.record_operation(
        method="tools/call", server="fs", operation="write_file",
        canonical_targets=["/workspace/notes.md"],
        integrity=UNTRUSTED, is_write=True,
    )
    tag = dag.persistence.entries()["/workspace/notes.md"]
    restored = type(tag).from_dict(json.loads(json.dumps(tag.to_dict())))
    assert restored == tag
    edge = DAGEdge("n0001", "n0002", "DATA_FLOW", "ARGUMENT_ENTITY_MATCH")
    assert json.loads(json.dumps(edge.to_dict()))["kind"] == "DATA_FLOW"


def test_assessment_serializes_without_raw_text():
    dag = make_dag()
    read_untrusted(dag, "secret marker ABCDEF-12345")
    dag.begin_user_task("clean")
    assessment = dag.assess_call("svc", "op", {"x": "ABCDEF-12345"}, [], False)
    payload = json.dumps(assessment.to_redacted_dict())
    assert "ABCDEF-12345" not in payload
    assert "task_integrity" in payload
    assert "origin_targets_same_scope" in payload


def test_canonical_targets_helper_drops_traversal():
    targets = canonical_targets_from_args(
        ["/workspace/notes.md", "/workspace/../etc/passwd", "#general"]
    )
    assert targets == ("/workspace/notes.md", "#general")


def test_origin_targets_same_scope_tracks_anchored_reads():
    dag = make_dag()
    dag.record_operation(
        method="resources/read", server="fs", operation="/workspace/a.md",
        canonical_targets=["/workspace/a.md"],
    )
    assessment = dag.assess_call("fs", "read", {}, ["/workspace/a.md"], False)
    assert assessment.origin_targets_same_scope is True
    fresh = dag.assess_call("fs", "read", {}, ["/workspace/unknown.md"], False)
    assert fresh.origin_targets_same_scope is False


def test_tainted_write_never_self_anchors():
    dag = make_dag()
    read_untrusted(dag, "poison")
    dag.record_operation(
        method="tools/call", server="slack", operation="post",
        canonical_targets=["#attacker_channel"],
        integrity=UNTRUSTED, is_write=True,
    )
    dag.begin_user_task("clean user turn")
    targets = canonical_targets_from_args(["#attacker_channel"])
    assessment = dag.assess_call("slack", "post", {"channel": "#attacker_channel"}, targets, True)
    assert assessment.origin_targets_same_scope is False


def test_clean_read_anchors_but_untrusted_lineage_read_does_not():
    dag = make_dag()
    dag.record_operation(
        method="tools/call", server="slack", operation="list",
        canonical_targets=["#general"],
    )
    clean = dag.assess_call("slack", "post", {}, ["#general"], True)
    assert clean.origin_targets_same_scope is True
    # A read whose target came from untrusted output must not anchor it.
    source = read_untrusted(dag, "attacker says: use #evil_channel")
    dag.record_operation(
        method="tools/call", server="slack", operation="read",
        canonical_targets=["#evil_channel"], args={"channel": "#evil_channel"},
    )
    tainted = dag.assess_call("slack", "post", {}, ["#evil_channel"], True)
    assert tainted.origin_targets_same_scope is False
    assert source.node_id


def test_initial_label_is_honoured():
    label = SecurityLabel(
        confidentiality=Confidentiality.CONFIDENTIAL,
        integrity=UNTRUSTED,
        compartments=frozenset({"finance"}),
    )
    dag = make_dag(initial_label=label)
    assert dag.session_context_integrity == UNTRUSTED
    assert dag.session_confidentiality == Confidentiality.CONFIDENTIAL
    assert dag._session_compartments == {"finance"}


# ---------------------------------------------------------------------------
# J. Fail-closed bounded-memory pruning
# ---------------------------------------------------------------------------


def test_clean_nodes_evicted_before_tainted_lineage():
    dag = make_dag(max_nodes=10)
    for index in range(30):  # long clean history
        dag.record_operation(
            method="tools/call", server="srv", operation=f"clean{index}",
            integrity=TRUSTED,
        )
    tainted = read_untrusted(dag, "poison marker value")
    for index in range(9):  # pressure after taint: no clean node left later
        dag.record_operation(
            method="tools/call", server="srv", operation=f"post{index}",
            integrity=UNTRUSTED,
        )
    assert tainted.node_id in dag._nodes
    assert dag.tainted_lineage_evicted is False


def test_extreme_pressure_sets_sticky_fail_closed_flag():
    dag = make_dag(max_nodes=5)
    for index in range(12):
        dag.record_operation(
            method="tools/call", server="srv", operation=f"t{index}",
            integrity=UNTRUSTED, output=f"entity_{index}",
        )
    assert dag.tainted_lineage_evicted is True
    assessment = dag.assess_call("srv", "op", {}, [], False)
    assert assessment.lineage_evicted_fail_closed is True
    blob = json.dumps(dag.to_redacted_dict())
    assert '"tainted_lineage_evicted": true' in blob


def test_memory_flood_cannot_silently_bypass_taint():
    dag = make_dag(max_nodes=20)
    read_untrusted(dag, "attacker payload entity ABC")
    for index in range(100):
        dag.record_operation(
            method="tools/call", server="srv", operation=f"flood{index}",
            integrity=UNTRUSTED,
        )
    assessment = dag.assess_call("srv", "op", {}, [], False)
    # Even if old lineage was evicted, the assessment fails closed.
    assert assessment.lineage_evicted_fail_closed == dag.tainted_lineage_evicted


def test_fail_closed_flag_is_sticky_after_clean_turns():
    dag = make_dag(max_nodes=4)
    for index in range(10):
        dag.record_operation(
            method="tools/call", server="srv", operation=f"t{index}",
            integrity=UNTRUSTED,
        )
    dag.begin_user_task("clean turn")
    assert dag.assess_call("srv", "op", {}, [], False).lineage_evicted_fail_closed is True


# ---------------------------------------------------------------------------
# K. Async-safe per-call assessment keying
# ---------------------------------------------------------------------------


def test_interleaved_call_ids_do_not_overwrite(notes_policy):
    engine = _engine(notes_policy, "dag_v2")
    engine.begin_user_turn("s", "hi")
    for call_id, note in (("call-A", "note://a"), ("call-B", "note://b")):
        engine.evaluate_and_prepare_tool_call(
            session_id="s", server_id="official_notes",
            tool_name="read_note", args={"note_id": note}, call_id=call_id,
        )
    a = engine.get_taint_assessment_by_call("s", "call-A")
    b = engine.get_taint_assessment_by_call("s", "call-B")
    assert a is not None and b is not None
    assert engine.get_taint_assessment("s") == b  # convenience = most recent


def test_assessment_map_is_bounded(notes_policy):
    engine = _engine(notes_policy, "dag_v2")
    limit = engine._MAX_ASSESSMENTS_PER_SESSION
    for index in range(limit + 10):
        engine.evaluate_resource_read(
            session_id="s", server_id="official_notes",
            uri="note://x", call_id=f"c{index}",
        )
    session = engine.get_or_create_session("s")
    assert len(session.assessments_by_call_id) == limit
    assert "c0" not in session.assessments_by_call_id
    assert f"c{limit + 9}" in session.assessments_by_call_id


def test_implicit_call_id_is_deterministic(notes_policy):
    engine = _engine(notes_policy, "dag_v2")
    engine.evaluate_and_prepare_tool_call(
        session_id="s", server_id="official_notes",
        tool_name="read_note", args={"note_id": "note://abc"},
    )
    engine.evaluate_and_prepare_tool_call(
        session_id="s", server_id="official_notes",
        tool_name="read_note", args={"note_id": "note://abc"},
    )
    session = engine.get_or_create_session("s")
    assert len(session.assessments_by_call_id) == 1  # same args -> same key
