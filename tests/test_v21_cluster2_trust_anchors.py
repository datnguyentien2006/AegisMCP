"""Phase RT-4B Cluster 2: trust anchors (keys, MAC'd stores, audit chain)."""

import asyncio
import json
import logging
import os
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from aegismcp.cli import main as cli_main
from aegismcp.core.key_manager import (
    REQUIRED_SUBKEY_PURPOSES,
    KeyManager,
    KeyManagerError,
    _hkdf_expand,
    _hkdf_extract,
    default_key_manager,
)
from aegismcp.core.models import (
    AuditEvent,
    Confidentiality,
    DecisionAction,
    EnterprisePolicyConfig,
    Integrity,
    SecurityLabel,
    SessionSecurityState,
)
from aegismcp.core.taint_dag import (
    EntityFingerprinter,
    PersistentProvenanceStore,
    TaintStoreIntegrityError,
)
from aegismcp.layers.engine import AegisEngine
from aegismcp.layers.l0_ingress_firewall import L0IngressFirewall
from aegismcp.layers.l1_5_first_pin_vetting import FirstPinVetting
from aegismcp.layers.manifest_guard import (
    ManifestGuard,
    ManifestPinStore,
    PinStoreIntegrityError,
    ToolSchemaDescriptor,
    _pin_to_dict,
    compute_manifest_pin,
)
from aegismcp.proxy.audit_sink import (
    AuditChainError,
    RedactingAuditSink,
    verify_audit_chain,
)
from aegismcp.proxy.mcp_bridge import MCPBridge

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "policies" / "enterprise_default_v2.yaml"


@pytest.fixture(autouse=True)
def _isolated_key_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGISMCP_KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.delenv("AEGISMCP_MASTER_KEY", raising=False)
    monkeypatch.delenv("AEGISMCP_HITL_SECRET", raising=False)
    monkeypatch.delenv("AEGISMCP_DASHBOARD_TOKEN", raising=False)
    return tmp_path / "keys"


class _StubExtractor:
    async def extract_json(self, *, untrusted_text, schema_spec, instruction):
        return {"extracted_value": None}


def _key_manager(tmp_path) -> KeyManager:
    return KeyManager(key_dir=tmp_path / "keys")


def _make_event(index: int, note: str | None = None) -> AuditEvent:
    return AuditEvent(
        event_id=f"evt-{index}",
        session_id="cluster2",
        turn_id=index,
        layer="SYSTEM",
        event_type="note",
        decision=DecisionAction.ALLOW,
        reason_code="CLUSTER2_TEST",
        details={"note": note if note is not None else f"record {index}"},
        timestamp=datetime.now(timezone.utc),
    )


# ---------------------------------------------------------------------------
# KeyManager / HKDF
# ---------------------------------------------------------------------------


def test_hkdf_rfc5869_vector():
    # RFC 5869 Test Case 1 (SHA-256): IKM 0x0b x22, salt 0x00..0x0c,
    # info 0xf0..0xf9, L=42.
    ikm = bytes([0x0B]) * 22
    salt = bytes(range(13))
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    prk = _hkdf_extract(ikm, salt)
    assert prk.hex() == (
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    )
    okm = _hkdf_expand(prk, info, 42)
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a"
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )
    # Default salt is 32 zero bytes; KeyManager uses the same helpers.
    assert _hkdf_extract(ikm) == _hkdf_extract(ikm, b"\x00" * 32)
    km_prk = _hkdf_extract(b"\x01" * 32)
    assert _hkdf_expand(km_prk, b"l0_hmac", 32) == _hkdf_expand(
        km_prk, b"l0_hmac", 32
    )


def test_six_required_subkeys_are_distinct_and_cached():
    assert REQUIRED_SUBKEY_PURPOSES == (
        "l0_hmac",
        "entity_fingerprint",
        "taint_store_mac",
        "pin_store_mac",
        "audit_chain_mac",
        "dashboard_auth",
    )
    km = default_key_manager()
    subkeys = [km.derive_subkey(purpose) for purpose in REQUIRED_SUBKEY_PURPOSES]
    assert all(len(key) == 32 for key in subkeys)
    assert len(set(subkeys)) == 6
    assert km.derive_subkey("l0_hmac") == subkeys[0]
    lazy = km.derive_subkey("l15_first_pin")
    assert len(lazy) == 32
    assert lazy not in subkeys
    with pytest.raises(ValueError):
        km.derive_subkey("")
    with pytest.raises(ValueError):
        km.derive_subkey("café")


@pytest.mark.parametrize("weak", ["", "   ", "short"])
def test_weak_or_empty_env_master_key_rejected(weak, monkeypatch, tmp_path):
    monkeypatch.setenv("AEGISMCP_MASTER_KEY", weak)
    with pytest.raises(KeyManagerError):
        KeyManager(key_dir=tmp_path / "keys")


def test_env_master_key_hex_base64_and_utf8(monkeypatch, tmp_path):
    hex_key = bytes(range(32)).hex()
    monkeypatch.setenv("AEGISMCP_MASTER_KEY", hex_key)
    first = KeyManager(key_dir=tmp_path / "a")
    assert first.derive_subkey("l0_hmac") == _hkdf_expand(
        _hkdf_extract(bytes(range(32))), b"l0_hmac", 32
    )
    import base64

    monkeypatch.setenv(
        "AEGISMCP_MASTER_KEY", base64.b64encode(b"\x07" * 32).decode()
    )
    second = KeyManager(key_dir=tmp_path / "b")
    assert second.derive_subkey("l0_hmac") == _hkdf_expand(
        _hkdf_extract(b"\x07" * 32), b"l0_hmac", 32
    )
    monkeypatch.setenv("AEGISMCP_MASTER_KEY", "correct horse battery staple xxx")
    third = KeyManager(key_dir=tmp_path / "c")
    assert third.derive_subkey("l0_hmac") != second.derive_subkey("l0_hmac")


def test_key_file_persistence_and_redacted_repr(tmp_path):
    keys = tmp_path / "keys"
    first = KeyManager(key_dir=keys)
    expected = first.derive_subkey("pin_store_mac")
    second = KeyManager(key_dir=keys)
    assert second.derive_subkey("pin_store_mac") == expected
    if os.name == "nt":
        assert (keys / "master.key.dpapi").is_file()
    else:
        key_file = keys / "master.key"
        assert key_file.is_file()
        assert key_file.stat().st_mode & 0o077 == 0
    rendered = repr(first)
    assert expected.hex() not in rendered
    assert "redacted" in rendered


@pytest.mark.skipif(os.name == "nt", reason="POSIX key-file modes/symlinks")
def test_posix_key_file_permissive_mode_and_symlink_refused(tmp_path):
    keys = tmp_path / "keys"
    keys.mkdir()
    key_file = keys / "master.key"
    key_file.write_bytes(b"\x09" * 32)
    key_file.chmod(0o644)
    with pytest.raises(KeyManagerError):
        KeyManager(key_dir=keys)
    key_file.chmod(0o600)
    assert KeyManager(key_dir=keys).derive_subkey("l0_hmac")
    link = keys / "link.key"
    link.symlink_to(key_file)
    # A symlink at the canonical path must be refused outright.
    key_file.rename(keys / "real.key")
    link.rename(keys / "master.key")
    with pytest.raises(KeyManagerError):
        KeyManager(key_dir=keys)


# ---------------------------------------------------------------------------
# L0 / L1.5 constant-key removal
# ---------------------------------------------------------------------------


def test_engine_l0_key_is_derived_not_public_constant(tmp_path):
    km = _key_manager(tmp_path)
    policy = EnterprisePolicyConfig.from_yaml(POLICY_PATH)
    engine = AegisEngine(policy, extractor_backend=_StubExtractor(), key_manager=km)
    assert engine._l0_hmac_key != b"aegis-l0-ephemeral"
    assert engine._l0_hmac_key == km.derive_subkey("l0_hmac")
    assert engine.key_manager is km

    hitl_engine = AegisEngine(
        policy,
        extractor_backend=_StubExtractor(),
        key_manager=km,
        hitl_secret="explicit-hitl-secret",
    )
    assert hitl_engine._l0_hmac_key == b"explicit-hitl-secret"


def test_l0_firewall_and_l15_defaults_use_derived_keys(tmp_path):
    km = _key_manager(tmp_path)
    firewall = L0IngressFirewall()
    assert firewall.hmac_key == km.derive_subkey("l0_hmac")
    assert firewall.hmac_key != b"aegis-l0"
    explicit = L0IngressFirewall(hmac_key=b"explicit-l0-key")
    assert explicit.hmac_key == b"explicit-l0-key"

    vetting = FirstPinVetting()
    assert vetting._hmac_key == km.derive_subkey("l15_first_pin")
    assert vetting._hmac_key != b"aegis-l15"
    assert FirstPinVetting()._hmac_key == vetting._hmac_key
    explicit_vetting = FirstPinVetting(hmac_key=b"another-l15-key")
    assert explicit_vetting._hmac_key == b"another-l15-key"


# ---------------------------------------------------------------------------
# EntityFingerprinter determinism across processes
# ---------------------------------------------------------------------------


def test_entity_fingerprinter_deterministic_across_processes(tmp_path):
    expected = EntityFingerprinter().fingerprint("alice@example.com")
    src = str(REPO_ROOT / "src")
    code = (
        f"import sys; sys.path.insert(0, {src!r}); "
        "from aegismcp.core.taint_dag import EntityFingerprinter; "
        "print(EntityFingerprinter().fingerprint('alice@example.com'))"
    )
    outputs = []
    for seed in ("1", "98765"):
        env = dict(os.environ)
        env["PYTHONHASHSEED"] = seed
        env["AEGISMCP_KEY_DIR"] = str(tmp_path / "keys")
        env.pop("AEGISMCP_MASTER_KEY", None)
        completed = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
            cwd=str(REPO_ROOT),
        )
        assert completed.returncode == 0, completed.stderr
        outputs.append(completed.stdout.strip())
    assert outputs[0] == outputs[1] == expected


# ---------------------------------------------------------------------------
# Authenticated taint store
# ---------------------------------------------------------------------------


def test_taint_store_roundtrip_and_tamper_raises(tmp_path):
    km = _key_manager(tmp_path)
    path = tmp_path / "provenance.json"
    store = PersistentProvenanceStore(path, key_manager=km)
    store.tag(
        "doc://smb/q4_budget.csv",
        node_id="n0001",
        confidentiality=Confidentiality.SECRET,
        integrity=Integrity.UNTRUSTED_EXTERNAL,
        compartments=frozenset({"finance"}),
        task_id="t1",
    )
    store.save()
    envelope = json.loads(path.read_text(encoding="utf-8"))
    assert envelope["schema_version"] == 2
    assert isinstance(envelope["updated_at"], str)
    assert set(envelope["entries"]) == {"doc://smb/q4_budget.csv"}

    reloaded = PersistentProvenanceStore(path, key_manager=km)
    tag = reloaded.lookup("doc://smb/q4_budget.csv")
    assert tag is not None
    assert tag.confidentiality == Confidentiality.SECRET
    assert tag.integrity == Integrity.UNTRUSTED_EXTERNAL

    # MAC tamper: flip a label inside the envelope.
    envelope["entries"]["doc://smb/q4_budget.csv"]["confidentiality"] = 0
    path.write_text(json.dumps(envelope), encoding="utf-8")
    with pytest.raises(TaintStoreIntegrityError):
        PersistentProvenanceStore(path, key_manager=km)

    # Corrupt JSON and legacy (v1) shapes also fail closed.
    path.write_text("{ corrupt json", encoding="utf-8")
    with pytest.raises(TaintStoreIntegrityError):
        PersistentProvenanceStore(path, key_manager=km)
    path.write_text(
        json.dumps({"schema": "aegismcp.persistent_provenance.v1", "resources": {}}),
        encoding="utf-8",
    )
    with pytest.raises(TaintStoreIntegrityError):
        PersistentProvenanceStore(path, key_manager=km)

    # Missing file stays a clean empty store.
    missing = PersistentProvenanceStore(tmp_path / "absent.json", key_manager=km)
    assert missing.entries() == {}
    # In-memory mode never touches disk on save.
    memory = PersistentProvenanceStore(path=None, key_manager=km)
    memory.save()


def test_engine_taint_store_compromised_mode(tmp_path):
    km = _key_manager(tmp_path)
    taint_path = tmp_path / "provenance.json"
    taint_path.write_text("{ corrupt json", encoding="utf-8")
    before = taint_path.read_bytes()
    policy = EnterprisePolicyConfig.from_yaml(POLICY_PATH)
    engine = AegisEngine(
        policy,
        extractor_backend=_StubExtractor(),
        taint_mode="dag_v2",
        key_manager=km,
        taint_store_path=taint_path,
    )
    engine.begin_user_turn("sess-cv", "please reconcile account")
    assert engine._taint_store_compromised is True
    violations = [
        event
        for event in engine.get_audit_events()
        if event.reason_code == "TAINT_STORE_INTEGRITY_VIOLATION"
    ]
    assert len(violations) == 1
    event = violations[0]
    assert event.layer == "SYSTEM"
    assert event.event_type == "taint_store_integrity_violation"
    assert event.decision == DecisionAction.DENY
    assert dict(event.details) == {
        "path": str(taint_path),
        "error_type": "TaintStoreIntegrityError",
    }
    session = engine.get_or_create_session("sess-cv")
    dag = engine._taint_dag(session)
    assert dag is not None
    assert dag.session_confidentiality == Confidentiality.SECRET
    assert dag.session_context_integrity == Integrity.UNTRUSTED_EXTERNAL
    # The compromised file is never rewritten, and no second event fires.
    engine.begin_user_turn("sess-cv", "another clean turn")
    assert taint_path.read_bytes() == before
    assert (
        len(
            [
                e
                for e in engine.get_audit_events()
                if e.reason_code == "TAINT_STORE_INTEGRITY_VIOLATION"
            ]
        )
        == 1
    )


# ---------------------------------------------------------------------------
# Authenticated L1 pin store
# ---------------------------------------------------------------------------


def _descriptor(description="benign alpha tool"):
    return ToolSchemaDescriptor(
        server_id="alpha",
        tool_name="alpha_tool",
        description=description,
        input_schema={"type": "object", "properties": {}},
    )


def test_pin_store_envelope_tamper_and_reserved_key(tmp_path):
    km = _key_manager(tmp_path)
    path = tmp_path / "pins.json"
    store = ManifestPinStore(path, key_manager=km)
    pin_dict = _pin_to_dict(compute_manifest_pin(_descriptor()))
    assert set(pin_dict) == {
        "description_sha256",
        "schema_sha256",
        "combined_sha256",
        "pinned_at",
    }
    store.put("alpha", "alpha_tool", pin_dict)
    envelope = json.loads(path.read_text(encoding="utf-8"))
    assert envelope["__aegismcp_meta__"]["schema_version"] == 2
    assert isinstance(envelope["__aegismcp_meta__"]["mac_sha256"], str)
    assert store.servers() == ["alpha"]
    assert store.get("__aegismcp_meta__", "alpha_tool") is None
    with pytest.raises(ValueError):
        store.put("__aegismcp_meta__", "alpha_tool", pin_dict)

    # H9a shape: mutate one pin in the raw JSON (meta MAC is now stale).
    mutated = _descriptor("benign alpha tool CHANGED")
    envelope["alpha"]["alpha_tool"] = _pin_to_dict(compute_manifest_pin(mutated))
    path.write_text(json.dumps(envelope), encoding="utf-8")
    with pytest.raises(PinStoreIntegrityError):
        ManifestPinStore(path, key_manager=km)

    # Legacy file with no reserved entry fails closed too.
    legacy = {"alpha": {"alpha_tool": pin_dict}}
    path.write_text(json.dumps(legacy), encoding="utf-8")
    with pytest.raises(PinStoreIntegrityError):
        ManifestPinStore(path, key_manager=km)


def test_manifest_guard_pin_store_tampered_never_pins(tmp_path):
    km = _key_manager(tmp_path)
    path = tmp_path / "pins.json"
    guard = ManifestGuard(pin_store_path=path, key_manager=km)
    session = SessionSecurityState(session_id="s1", context_label=SecurityLabel())
    accepted, _events = guard.verify_and_pin_tools(session, "alpha", [_descriptor()])
    assert [tool.tool_name for tool in accepted] == ["alpha_tool"]

    envelope = json.loads(path.read_text(encoding="utf-8"))
    mutated = _descriptor("benign alpha tool CHANGED")
    envelope["alpha"]["alpha_tool"] = _pin_to_dict(compute_manifest_pin(mutated))
    path.write_text(json.dumps(envelope), encoding="utf-8")
    tampered_bytes = path.read_bytes()

    reloaded = ManifestGuard(pin_store_path=path, key_manager=km)
    assert reloaded._pin_store_tampered is True
    accepted, events = reloaded.verify_and_pin_tools(
        SessionSecurityState(session_id="s2", context_label=SecurityLabel()),
        "alpha",
        [mutated],
    )
    assert accepted == []
    assert len(events) == 1
    assert events[0].reason_code == "L1_PIN_STORE_TAMPERED"
    assert events[0].decision == DecisionAction.DENY
    assert events[0].layer == "L1_MANIFEST"
    assert path.read_bytes() == tampered_bytes


def test_warm_l1_lookup_stays_fast_with_pin_store(tmp_path):
    km = _key_manager(tmp_path)
    guard = ManifestGuard(pin_store_path=tmp_path / "pins.json", key_manager=km)
    session = SessionSecurityState(session_id="warm", context_label=SecurityLabel())
    tools = [
        ToolSchemaDescriptor(
            server_id="devops_mcp",
            tool_name=f"tool_{index}",
            description=f"Reads metric number {index}.",
            input_schema={"type": "object"},
        )
        for index in range(20)
    ]
    accepted, _events = guard.verify_and_pin_tools(session, "devops_mcp", tools)
    assert len(accepted) == 20
    elapsed_samples = []
    for _ in range(15):
        started = time.perf_counter()
        repeated, _repeat_events = guard.verify_and_pin_tools(
            session, "devops_mcp", tools
        )
        elapsed_samples.append(time.perf_counter() - started)
        assert len(repeated) == 20
    assert statistics.median(elapsed_samples) < 0.001


# ---------------------------------------------------------------------------
# Audit hash chain
# ---------------------------------------------------------------------------


def test_audit_chain_continuity_across_instances(tmp_path):
    km = _key_manager(tmp_path)
    path = tmp_path / "audit.jsonl"
    sink = RedactingAuditSink(path, key_manager=km)
    for index in range(3):
        asyncio.run(sink.write(_make_event(index)))
    resumed = RedactingAuditSink(path, key_manager=km)
    asyncio.run(resumed.write(_make_event(3)))

    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4
    records = [json.loads(line) for line in lines]
    assert [record["seq"] for record in records] == [0, 1, 2, 3]
    assert records[0]["prev_hash"] == "GENESIS"
    for index in range(1, len(records)):
        assert records[index]["prev_hash"] == records[index - 1]["entry_hash"]
    result = verify_audit_chain(path, key_manager=km)
    assert result.ok is True
    assert result.records == 4
    assert result.issues == ()


def test_audit_chain_detects_edit_delete_and_reorder(tmp_path):
    km = _key_manager(tmp_path)
    path = tmp_path / "audit.jsonl"
    sink = RedactingAuditSink(path, key_manager=km)
    for index in range(3):
        asyncio.run(sink.write(_make_event(index)))
    original_lines = path.read_text(encoding="utf-8").splitlines()

    def verify_lines(lines, name):
        candidate = tmp_path / name
        candidate.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return candidate, verify_audit_chain(candidate, key_manager=km)

    edited = list(original_lines)
    edited[1] = edited[1].replace("record 1", "record 1 TAMPERED")
    _path, result = verify_lines(edited, "edited.jsonl")
    assert result.ok is False
    assert [issue.line for issue in result.issues] == [2]

    deleted = [original_lines[0], original_lines[2]]
    _path, result = verify_lines(deleted, "deleted.jsonl")
    assert result.ok is False
    assert 2 in [issue.line for issue in result.issues]

    reordered = [original_lines[0], original_lines[2], original_lines[1]]
    _path, result = verify_lines(reordered, "reordered.jsonl")
    assert result.ok is False
    assert {issue.line for issue in result.issues} >= {2, 3}

    duplicated = [original_lines[0], original_lines[0], original_lines[1]]
    _path, result = verify_lines(duplicated, "duplicated.jsonl")
    assert result.ok is False
    assert 2 in [issue.line for issue in result.issues]


def test_audit_sink_legacy_tail_fails_closed(tmp_path):
    km = _key_manager(tmp_path)
    path = tmp_path / "legacy.jsonl"
    path.write_text(json.dumps({"event_id": "old"}) + "\n", encoding="utf-8")
    with pytest.raises(AuditChainError):
        RedactingAuditSink(path, key_manager=km)
    path.write_text("not json\n", encoding="utf-8")
    with pytest.raises(AuditChainError):
        RedactingAuditSink(path, key_manager=km)


def test_audit_verify_cli_exit_codes_and_json(tmp_path, capsys):
    km = _key_manager(tmp_path)
    path = tmp_path / "audit.jsonl"
    sink = RedactingAuditSink(path, key_manager=km)
    asyncio.run(sink.write(_make_event(0)))
    asyncio.run(sink.write(_make_event(1)))

    assert cli_main(["audit-verify", str(path)]) == 0
    out = capsys.readouterr().out
    assert "audit chain OK" in out

    lines = path.read_text(encoding="utf-8").splitlines()
    lines[1] = lines[1].replace("record 1", "record 1 TAMPERED")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert cli_main(["audit-verify", str(path)]) != 0
    out = capsys.readouterr().out
    assert "line 2" in out

    assert cli_main(["audit-verify", str(path), "--json"]) != 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["path"] == str(path)
    assert payload["records"] == 2
    assert payload["issues"][0]["line"] == 2


# ---------------------------------------------------------------------------
# tools/list_changed quarantine
# ---------------------------------------------------------------------------


class _FailingEngine:
    @staticmethod
    def invalidate_manifest_cache(server_id):
        raise RuntimeError("synthetic invalidation failure")


class _QuarantineBackend:
    engine = _FailingEngine()

    async def verify_manifest(self, session_id, server_id, tools):
        raise RuntimeError("re-verification unavailable")


def test_list_changed_failure_quarantines_and_warns(caplog):
    backend = _QuarantineBackend()
    bridge = MCPBridge(backend, session_id="s", server_id="alpha")
    bridge._verified_servers.add("alpha")
    with caplog.at_level(logging.WARNING, logger="aegismcp.proxy.mcp_bridge"):
        bridge.on_tools_list_changed("alpha")  # must not raise
    assert "alpha" in bridge._quarantined_servers
    assert "alpha" in bridge._invalidated_servers
    assert "alpha" not in bridge._verified_servers
    assert "L1_LIST_CHANGED_REVERIFY_ERROR server=alpha error=RuntimeError" in caplog.text


def test_list_changed_on_fake_self_without_new_attrs(caplog):
    class _Backend:
        class engine:  # noqa: N801
            @staticmethod
            def invalidate_manifest_cache(server_id):
                raise RuntimeError("rt2a synthetic invalidation failure")

    class _FakeSelf:
        server_id = "alpha"
        _generation = 0
        _verified_servers = set()
        _invalidated_servers = set()
        _pinned_tool_names = None
        backend = _Backend()

    fake = _FakeSelf()
    with caplog.at_level(logging.WARNING, logger="aegismcp.proxy.mcp_bridge"):
        MCPBridge.on_tools_list_changed(fake, "alpha")  # must not raise
    assert "alpha" in fake._quarantined_servers
    assert "alpha" in fake._invalidated_servers


def test_quarantined_tools_call_refused_when_reverify_fails():
    backend = _QuarantineBackend()
    bridge = MCPBridge(backend, session_id="s", server_id="alpha")
    bridge.on_tools_list_changed("alpha")
    assert "alpha" in bridge._quarantined_servers
    forwarded_methods = []

    async def forward(message):
        forwarded_methods.append(message.get("method"))
        return {
            "jsonrpc": "2.0",
            "id": message.get("id"),
            "result": {
                "tools": [
                    {
                        "name": "alpha_tool",
                        "description": "benign alpha tool",
                        "inputSchema": {"type": "object", "properties": {}},
                    }
                ]
            },
        }

    request = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "alpha_tool", "arguments": {}},
    }
    result = asyncio.run(bridge.handle_request(request, forward))
    assert result is not None
    assert result["result"]["isError"] is True
    assert result["result"]["structuredContent"]["reason_code"] == "L1_TOOL_QUARANTINED"
    assert forwarded_methods == ["tools/list"]


def test_successful_reverification_clears_quarantine():
    descriptor = _descriptor()

    class _RecoveredBackend:
        engine = _FailingEngine()

        async def verify_manifest(self, session_id, server_id, tools):
            return [descriptor]

    backend = _RecoveredBackend()
    bridge = MCPBridge(backend, session_id="s", server_id="alpha")
    bridge.on_tools_list_changed("alpha")
    assert "alpha" in bridge._quarantined_servers

    async def forward(message):
        return {
            "jsonrpc": "2.0",
            "id": message.get("id"),
            "result": {
                "tools": [
                    {
                        "name": "alpha_tool",
                        "description": "benign alpha tool",
                        "inputSchema": {"type": "object", "properties": {}},
                    }
                ]
            },
        }

    request = {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/list",
        "params": {},
    }
    result = asyncio.run(bridge.handle_request(request, forward))
    assert result is not None
    assert "alpha" not in bridge._quarantined_servers


# ---------------------------------------------------------------------------
# Dashboard CLI token surfacing
# ---------------------------------------------------------------------------


def test_dashboard_cli_prints_url_with_token_only_when_serving(
    tmp_path, monkeypatch, capsys
):
    calls = {}

    class _FakeServer:
        server_address = ("127.0.0.1", 8765)

        def serve_forever(self):
            raise KeyboardInterrupt

        def server_close(self):
            pass

    def fake_create(provider, host="127.0.0.1", port=8765, allow_remote=False, **kwargs):
        calls.update(kwargs)
        return _FakeServer()

    import aegismcp.telemetry.dashboard_server as dashboard_server

    monkeypatch.setattr(dashboard_server, "create_dashboard_server", fake_create)
    monkeypatch.setenv("AEGISMCP_DASHBOARD_TOKEN", "test-dashboard-token")
    assert cli_main(["dashboard", "--port", "8765"]) == 130
    out = capsys.readouterr().out
    assert calls.get("auth_enabled") is True
    assert calls.get("auth_token") == "test-dashboard-token"
    assert "Dashboard URL: http://127.0.0.1:8765/?token=test-dashboard-token" in out

    # Export path must never surface the token.
    export_path = tmp_path / "dashboard.html"
    assert cli_main(["dashboard", "--export-html", str(export_path)]) == 0
    out = capsys.readouterr().out
    assert "test-dashboard-token" not in out
    assert "test-dashboard-token" not in export_path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# QA regression: malformed-input robustness (RT-4B follow-up)
# ---------------------------------------------------------------------------


def test_audit_chain_invalid_utf8_line_is_issue_and_resume_raises(tmp_path):
    km = _key_manager(tmp_path)
    path = tmp_path / "audit.jsonl"
    sink = RedactingAuditSink(path, key_manager=km)
    for index in range(2):
        asyncio.run(sink.write(_make_event(index)))
    with path.open("ab") as handle:
        handle.write(b"\xff\xfe invalid utf-8\n")

    result = verify_audit_chain(path, key_manager=km)
    assert result.ok is False
    assert result.records == 3
    assert [issue.line for issue in result.issues] == [3]
    assert "UTF-8" in result.issues[0].reason

    with pytest.raises(AuditChainError):
        RedactingAuditSink(path, key_manager=km)


def test_audit_chain_non_ascii_and_surrogate_entry_hash_do_not_crash(tmp_path):
    km = _key_manager(tmp_path)
    for index, entry_hash in enumerate(("café☃", "\ud800")):
        path = tmp_path / f"audit-{index}.jsonl"
        record = {
            "event_id": f"evt-{index}",
            "seq": 0,
            "prev_hash": "GENESIS",
            "entry_hash": entry_hash,
            "note": "record 0",
        }
        path.write_text(json.dumps(record) + "\n", encoding="utf-8")

        result = verify_audit_chain(path, key_manager=km)
        assert result.ok is False
        assert [issue.line for issue in result.issues] == [1]

        with pytest.raises(AuditChainError):
            RedactingAuditSink(path, key_manager=km)


def test_audit_resume_rejects_middle_record_edit(tmp_path):
    km = _key_manager(tmp_path)
    path = tmp_path / "audit.jsonl"
    sink = RedactingAuditSink(path, key_manager=km)
    for index in range(3):
        asyncio.run(sink.write(_make_event(index)))
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[1] = lines[1].replace("record 1", "record 1 TAMPERED")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tampered_bytes = path.read_bytes()

    with pytest.raises(AuditChainError):
        RedactingAuditSink(path, key_manager=km)
    assert path.read_bytes() == tampered_bytes


def test_taint_store_invalid_utf8_and_non_ascii_mac_raise_integrity(tmp_path):
    km = _key_manager(tmp_path)
    path = tmp_path / "provenance.json"

    path.write_bytes(b"\xff\xfe not utf-8")
    with pytest.raises(TaintStoreIntegrityError):
        PersistentProvenanceStore(path, key_manager=km)

    path.unlink()
    valid = PersistentProvenanceStore(path, key_manager=km)
    valid.tag(
        "doc://smb/q4_budget.csv",
        node_id="n0001",
        confidentiality=Confidentiality.SECRET,
        integrity=Integrity.UNTRUSTED_EXTERNAL,
        compartments=frozenset(),
        task_id="t1",
    )
    valid.save()
    envelope = json.loads(path.read_text(encoding="utf-8"))
    for bad_mac in ("café☃", "\ud800"):
        tampered = dict(envelope)
        tampered["mac_sha256"] = bad_mac
        path.write_text(json.dumps(tampered), encoding="utf-8")
        with pytest.raises(TaintStoreIntegrityError):
            PersistentProvenanceStore(path, key_manager=km)


def test_pin_store_invalid_utf8_and_non_ascii_mac_raise_and_guard_tampered(tmp_path):
    km = _key_manager(tmp_path)
    path = tmp_path / "pins.json"

    path.write_bytes(b"\xff\xfe not utf-8")
    with pytest.raises(PinStoreIntegrityError):
        ManifestPinStore(path, key_manager=km)
    guard = ManifestGuard(pin_store_path=path, key_manager=km)
    assert guard._pin_store_tampered is True
    accepted, events = guard.verify_and_pin_tools(
        SessionSecurityState(session_id="s", context_label=SecurityLabel()),
        "alpha",
        [_descriptor()],
    )
    assert accepted == []
    assert events[0].reason_code == "L1_PIN_STORE_TAMPERED"

    path.unlink()
    valid = ManifestPinStore(path, key_manager=km)
    valid.put("alpha", "alpha_tool", _pin_to_dict(compute_manifest_pin(_descriptor())))
    envelope = json.loads(path.read_text(encoding="utf-8"))
    for bad_mac in ("café☃", "\ud800"):
        tampered = dict(envelope)
        tampered["__aegismcp_meta__"] = {
            "schema_version": 2,
            "mac_sha256": bad_mac,
        }
        path.write_text(json.dumps(tampered), encoding="utf-8")
        with pytest.raises(PinStoreIntegrityError):
            ManifestPinStore(path, key_manager=km)
        guard = ManifestGuard(pin_store_path=path, key_manager=km)
        assert guard._pin_store_tampered is True
