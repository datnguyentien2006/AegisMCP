"""Phase 9: production DX -- policy migration, doctor, client setup, dashboard."""

import json
import socket
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
import yaml

from aegismcp.cli import main
from aegismcp.cli_dx.doctor import render_doctor_json, run_doctor
from aegismcp.cli_dx.migrator import MigrationError, migrate_policy_v1_to_v2
from aegismcp.cli_dx.setup_ide import SetupError, init_mcp_client, rollback_mcp_client
from aegismcp.core.models import AuditEvent, EnterprisePolicyConfig
from aegismcp.core.policy_linter import lint_policy
from aegismcp.layers.engine import AegisEngine
from aegismcp.telemetry.dashboard import (
    build_dashboard_snapshot,
    load_ledger_export,
    redact_dashboard_payload,
    render_dashboard_html,
)
from aegismcp.telemetry.dashboard_server import (
    SECURITY_HEADERS,
    create_dashboard_server,
    is_loopback_host,
)
from aegismcp.telemetry.finops_ledger import (
    FinOpsLedger,
    TurnLatency,
    TurnTokenBreakdown,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICIES = REPO_ROOT / "policies"
V2_POLICY = POLICIES / "enterprise_default_v2.yaml"
V1_POLICIES = sorted(
    path
    for path in POLICIES.glob("*.yaml")
    if EnterprisePolicyConfig.from_yaml(path).policy_version.startswith("1")
)
V2_MODES = {
    "effective_taint_mode": "dag_v2",
    "effective_vault_mode": "v2_hybrid",
    "effective_egress_mode": "v2_stateful",
    "effective_ingress_mode": "v2_firewall",
    "effective_vetting_mode": "v2_first_pin",
    "effective_judge_mode": "v2_deterministic",
    "effective_finops_mode": "v2_full",
}


# ---------------------------------------------------------------------------
# Shared fixtures / builders
# ---------------------------------------------------------------------------


def _ledger() -> FinOpsLedger:
    ledger = FinOpsLedger()
    ledger.record_pruning(
        tool_schema_tokens_unpruned=1200,
        tool_schema_tokens_pruned=500,
        tools_total=40,
        tools_exposed=12,
        discovery_calls=2,
        prefix_bytes_shared_ratio=1.0,
        kv_block_reuse_ratio=0.97,
        latency=TurnLatency(l5_ms=0.4),
    )
    ledger.record_l5b(
        observation_tokens_raw=900,
        observation_tokens_compacted=300,
        blobs_created=2,
        blob_slices_read=3,
        read_cache_hits=4,
        read_cache_misses=1,
        read_cache_tokens_saved=120,
        loop_breaker_triggers=2,
        loop_calls_avoided=5,
    )
    ledger.record_l0(
        direct_blocks=3,
        crescendo_blocks=1,
        indirect_spotlights=2,
        latency=TurnLatency(l0_ms=1.2),
    )
    ledger.record_l15(
        quarantined=1,
        elicited=2,
        shadows_blocked=1,
        latency=TurnLatency(l15_ms=0.3),
    )
    ledger.record_l35(
        invocations=4,
        blocks=2,
        elicits=1,
        judge_tokens_in=300,
        judge_tokens_out=40,
        latency=TurnLatency(l3_5_ms=0.2),
    )
    ledger.record_vault_tokens_saved(150)
    ledger.record_turn(
        TurnTokenBreakdown(
            system_tokens=100,
            tool_schema_tokens=50,
            history_tokens=20,
            observation_tokens=30,
            cached_input_tokens=40,
            completion_tokens=10,
        ),
        prefix_sha256="ab" * 32,
        latency=TurnLatency(total_gateway_ms=2.0),
    )
    return ledger


def _audit_event(**overrides: Any) -> AuditEvent:
    base: dict[str, Any] = {
        "event_id": "evt-1",
        "session_id": "sess-1",
        "turn_id": 1,
        "layer": "L3_SINK_GUARD",
        "event_type": "tool_call_blocked",
        "server_id": "slack_mcp",
        "tool_name": "post_message",
        "decision": "deny",
        "reason_code": "BIBA_INTEGRITY_VIOLATION",
        "details": {
            "argument_taint_sources": ["n0001"],
            "path": [{"node_id": "n0001", "operation": "read_external_message"}],
        },
        "timestamp": datetime.now(timezone.utc),
    }
    base.update(overrides)
    return AuditEvent(**base)


def _snapshot(**kwargs: Any) -> dict[str, Any]:
    events = kwargs.pop("audit_events", None)
    session_stats = kwargs.pop("session_stats", None)
    return build_dashboard_snapshot(
        kwargs.pop("ledger", None) or _ledger(),
        audit_events=events,
        session_stats=session_stats,
    )


# ---------------------------------------------------------------------------
# migrate-policy
# ---------------------------------------------------------------------------


def test_migrate_all_real_v1_policies_exist():
    assert len(V1_POLICIES) >= 5


@pytest.mark.parametrize("source", V1_POLICIES, ids=lambda path: path.name)
def test_migrate_real_v1_policy_lints_clean(source: Path, tmp_path: Path):
    destination = tmp_path / f"{source.stem}_v2.yaml"
    result = migrate_policy_v1_to_v2(source, output_path=destination)
    migrated = EnterprisePolicyConfig.from_yaml(destination)
    assert migrated.policy_version == "2.0.0"
    assert result.tool_rules == len(migrated.tool_rules)
    assert [f for f in lint_policy(migrated) if f.severity == "ERROR"] == []


@pytest.mark.parametrize("source", V1_POLICIES, ids=lambda path: path.name)
def test_migrate_preserves_every_existing_field(source: Path, tmp_path: Path):
    before = EnterprisePolicyConfig.from_yaml(source)
    destination = tmp_path / "out.yaml"
    migrate_policy_v1_to_v2(source, output_path=destination)
    after = EnterprisePolicyConfig.from_yaml(destination)
    assert after.tool_rules == before.tool_rules
    assert after.resource_rules == before.resource_rules
    assert after.prompt_rules == before.prompt_rules
    assert after.internal_domains == before.internal_domains
    assert after.egress_allowlist == before.egress_allowlist
    assert after.declassification_schemas == before.declassification_schemas
    assert after.organization == before.organization


def test_migrate_strict_profile_enables_all_v2_layers(tmp_path: Path):
    destination = tmp_path / "strict.yaml"
    result = migrate_policy_v1_to_v2(V1_POLICIES[0], output_path=destination)
    migrated = EnterprisePolicyConfig.from_yaml(destination)
    for prop, expected in V2_MODES.items():
        assert getattr(migrated, prop) == expected, prop
    assert result.effective_modes == {
        key.replace("effective_", "").replace("_mode", ""): value
        for key, value in V2_MODES.items()
    }


def test_migrate_balanced_profile_uses_balanced_finops(tmp_path: Path):
    destination = tmp_path / "balanced.yaml"
    migrate_policy_v1_to_v2(
        V1_POLICIES[0], output_path=destination, profile="balanced"
    )
    migrated = EnterprisePolicyConfig.from_yaml(destination)
    assert migrated.effective_finops_mode == "v2_full"
    assert migrated.finops.blob_threshold_tokens == 1800
    assert migrated.finops.read_cache_ttl_seconds == 180.0


def test_migrate_finops_profile_is_aggressive(tmp_path: Path):
    destination = tmp_path / "finops.yaml"
    migrate_policy_v1_to_v2(
        V1_POLICIES[0], output_path=destination, profile="finops"
    )
    migrated = EnterprisePolicyConfig.from_yaml(destination)
    assert migrated.effective_finops_mode == "v2_full"
    assert migrated.finops.max_active_tools == 24
    assert migrated.finops.blob_threshold_tokens == 900
    assert migrated.finops.read_cache_max_entries == 256


def test_migrate_lock_sets_verified_policy_sha(tmp_path: Path):
    destination = tmp_path / "locked.yaml"
    result = migrate_policy_v1_to_v2(
        V1_POLICIES[0], output_path=destination, lock=True
    )
    assert result.locked is True
    assert result.policy_sha256
    migrated = EnterprisePolicyConfig.from_yaml(destination)
    assert migrated.policy_sha256 == result.policy_sha256
    assert migrated.policy_status == "LOCKED"
    assert [f for f in lint_policy(migrated) if f.severity == "ERROR"] == []


def test_migrate_out_never_touches_source(tmp_path: Path):
    source = tmp_path / "source.yaml"
    source.write_bytes(V1_POLICIES[0].read_bytes())
    original = source.read_bytes()
    migrate_policy_v1_to_v2(source, output_path=tmp_path / "out.yaml")
    assert source.read_bytes() == original


def test_migrate_in_place_rewrites_source(tmp_path: Path):
    source = tmp_path / "source.yaml"
    source.write_bytes(V1_POLICIES[0].read_bytes())
    migrate_policy_v1_to_v2(source, in_place=True)
    assert EnterprisePolicyConfig.from_yaml(source).policy_version == "2.0.0"


def test_migrate_rejects_out_and_in_place(tmp_path: Path):
    with pytest.raises(MigrationError, match="mutually exclusive"):
        migrate_policy_v1_to_v2(
            V1_POLICIES[0], output_path=tmp_path / "x.yaml", in_place=True
        )


def test_migrate_requires_explicit_destination():
    with pytest.raises(MigrationError, match="never overwritten implicitly"):
        migrate_policy_v1_to_v2(V1_POLICIES[0])


def test_migrate_corrupt_yaml_raises(tmp_path: Path):
    broken = tmp_path / "broken.yaml"
    broken.write_text("policy_version: [unclosed\n", encoding="utf-8")
    with pytest.raises(MigrationError, match="corrupt"):
        migrate_policy_v1_to_v2(broken, output_path=tmp_path / "out.yaml")
    assert not (tmp_path / "out.yaml").exists()


def test_migrate_non_mapping_yaml_raises(tmp_path: Path):
    broken = tmp_path / "list.yaml"
    broken.write_text("- just\n- a list\n", encoding="utf-8")
    with pytest.raises(MigrationError, match="mapping"):
        migrate_policy_v1_to_v2(broken, output_path=tmp_path / "out.yaml")


def test_migrate_missing_file_raises(tmp_path: Path):
    with pytest.raises(MigrationError, match="not found"):
        migrate_policy_v1_to_v2(tmp_path / "nope.yaml", output_path=tmp_path / "o.yaml")


def test_migrate_failed_atomic_replace_leaves_no_partial_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import aegismcp.cli_dx.migrator as migrator

    def _boom(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(migrator.os, "replace", _boom)
    destination = tmp_path / "out.yaml"
    with pytest.raises(OSError):
        migrate_policy_v1_to_v2(V1_POLICIES[0], output_path=destination)
    assert not destination.exists()
    assert list(tmp_path.glob("*.tmp")) == []


def test_migrate_already_v2_preserves_rules_and_lints_clean(tmp_path: Path):
    before = EnterprisePolicyConfig.from_yaml(V2_POLICY)
    destination = tmp_path / "v2.yaml"
    migrate_policy_v1_to_v2(V2_POLICY, output_path=destination)
    migrated = EnterprisePolicyConfig.from_yaml(destination)
    assert migrated.policy_version == "2.0.0"
    assert migrated.tool_rules == before.tool_rules
    assert migrated.resource_rules == before.resource_rules
    assert [f for f in lint_policy(migrated) if f.severity == "ERROR"] == []


def test_migrate_json_summary(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    destination = tmp_path / "out.yaml"
    assert (
        main(
            [
                "migrate-policy",
                str(V1_POLICIES[0]),
                "--out",
                str(destination),
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == "aegismcp.dx.policy_migration.v1"
    assert payload["after_version"] == "2.0.0"
    assert payload["effective_modes"]["finops"] == "v2_full"


def test_migrate_cli_corrupt_yaml_exit_code(tmp_path: Path):
    broken = tmp_path / "broken.yaml"
    broken.write_text("policy_version: [unclosed\n", encoding="utf-8")
    assert main(["migrate-policy", str(broken), "--out", str(tmp_path / "o.yaml")]) == 1


# ---------------------------------------------------------------------------
# doctor
# ---------------------------------------------------------------------------


def test_doctor_healthy_v2_policy_exit_zero():
    report = run_doctor(policy_path=V2_POLICY)
    assert report.exit_code == 0
    assert report.failed == ()
    names = [check.name for check in report.checks]
    assert names == [
        "python_dependencies",
        "accelerator",
        "policy_modes_lint",
        "policy_integrity",
        "v2_posture",
        "security_posture",
        "client_config",
        "audit_sink",
        "engine_smoke",
    ]


def test_doctor_json_schema():
    payload = json.loads(render_doctor_json(run_doctor(policy_path=V2_POLICY)))
    assert payload["schema"] == "aegismcp.dx.doctor.v1"
    assert payload["ok"] is True
    assert payload["exit_code"] == 0
    assert len(payload["checks"]) == 9
    modes = payload["checks"][2]["data"]["effective_modes"]
    policy = EnterprisePolicyConfig.from_yaml(V2_POLICY)
    for prop in (
        "effective_taint_mode",
        "effective_vault_mode",
        "effective_egress_mode",
        "effective_ingress_mode",
        "effective_vetting_mode",
        "effective_judge_mode",
        "effective_finops_mode",
    ):
        assert modes[prop] == getattr(policy, prop), prop


def test_doctor_missing_policy_file_fails(tmp_path: Path):
    report = run_doctor(policy_path=tmp_path / "missing.yaml")
    assert report.exit_code == 1
    assert any(check.name == "policy_modes_lint" for check in report.failed)


def test_doctor_invalid_policy_content_fails(tmp_path: Path):
    broken = tmp_path / "broken.yaml"
    broken.write_text("policy_version: '2.0.0'\n", encoding="utf-8")
    report = run_doctor(policy_path=broken)
    assert report.exit_code == 1


def test_doctor_v2_disabled_layer_warns(tmp_path: Path):
    policy = EnterprisePolicyConfig.from_yaml(V2_POLICY)
    downgraded = policy.model_copy(
        update={
            "ingress_mode": "off",
            "vetting_mode": "off",
            "judge_mode": "off",
            "finops_mode": "off",
        }
    )
    weakened = tmp_path / "weakened.yaml"
    weakened.write_text(
        yaml.safe_dump(downgraded.model_dump(mode="json")), encoding="utf-8"
    )
    report = run_doctor(policy_path=weakened)
    posture = next(c for c in report.checks if c.name == "security_posture")
    assert posture.status == "WARN"
    assert "effective_ingress_mode" in posture.data["disabled"]


def test_doctor_v1_policy_posture_is_pass():
    report = run_doctor(policy_path=V1_POLICIES[0])
    posture = next(c for c in report.checks if c.name == "security_posture")
    assert posture.status == "PASS"


def test_doctor_unlocked_policy_warns(tmp_path: Path):
    policy = EnterprisePolicyConfig.from_yaml(V1_POLICIES[0])
    unlocked = tmp_path / "unlocked.yaml"
    unlocked.write_text(
        yaml.safe_dump(
            policy.model_copy(update={"policy_sha256": None}).model_dump(mode="json")
        ),
        encoding="utf-8",
    )
    report = run_doctor(policy_path=unlocked)
    integrity = next(c for c in report.checks if c.name == "policy_integrity")
    assert integrity.status == "WARN"


def test_doctor_malformed_client_config_fails(tmp_path: Path):
    config = tmp_path / "client.json"
    config.write_text("{not json", encoding="utf-8")
    report = run_doctor(policy_path=V2_POLICY, client_config_path=config)
    client = next(c for c in report.checks if c.name == "client_config")
    assert client.status == "FAIL"
    assert report.exit_code == 1


def test_doctor_valid_client_config_passes(tmp_path: Path):
    config = tmp_path / "client.json"
    config.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "wrapped": {
                        "command": "python",
                        "args": [
                            "-m", "aegismcp.cli", "wrap",
                            "--server-id", "srv", "--policy", "p.yaml", "--", "node",
                        ],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    report = run_doctor(policy_path=V2_POLICY, client_config_path=config)
    client = next(c for c in report.checks if c.name == "client_config")
    assert client.status == "PASS"


def test_doctor_accelerator_is_advisory_only(monkeypatch: pytest.MonkeyPatch):
    import aegismcp.cli_dx.doctor as doctor_mod

    real = doctor_mod.importlib.import_module

    def _missing(name, *args, **kwargs):
        if name == "onnxruntime":
            raise ImportError("onnxruntime missing")
        return real(name, *args, **kwargs)

    monkeypatch.setattr(doctor_mod.importlib, "import_module", _missing)
    assert doctor_mod._check_accelerator().status == "WARN"

    class _FakeOnnx:
        __version__ = "9.9.9"

    monkeypatch.setattr(
        doctor_mod.importlib,
        "import_module",
        lambda name, *a, **k: _FakeOnnx() if name == "onnxruntime" else real(name, *a, **k),
    )
    assert doctor_mod._check_accelerator().status == "PASS"


def test_doctor_audit_sink_self_check_passes(tmp_path: Path):
    report = run_doctor(policy_path=V2_POLICY, audit_dir=tmp_path / "audit")
    sink = next(c for c in report.checks if c.name == "audit_sink")
    assert sink.status == "PASS"


def test_doctor_makes_no_network_calls(monkeypatch: pytest.MonkeyPatch):
    def _boom(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(urllib.request, "urlopen", _boom)
    monkeypatch.setattr(socket, "create_connection", _boom)
    report = run_doctor(policy_path=V2_POLICY)
    assert report.exit_code == 0


def test_doctor_cli_exit_codes(capsys: pytest.CaptureFixture[str]):
    assert main(["doctor", "--policy", str(V2_POLICY), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert main(["doctor", "--policy", str(Path("missing-policy.yaml")), "--json"]) == 1


# ---------------------------------------------------------------------------
# init-client
# ---------------------------------------------------------------------------


def _client_config(tmp_path: Path, *, servers: dict[str, Any]) -> Path:
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    return path


@pytest.mark.parametrize("client", ["cursor", "claude-desktop", "claude-code", "vscode"])
def test_init_client_wraps_stdio_for_each_client(client: str, tmp_path: Path):
    config = _client_config(
        tmp_path,
        servers={"github": {"command": "npx", "args": ["-y", "server-github"]}},
    )
    if client == "vscode":
        payload = json.loads(config.read_text(encoding="utf-8"))
        config.write_text(
            json.dumps({"servers": payload["mcpServers"]}), encoding="utf-8"
        )
    result = init_mcp_client(
        client,
        config,
        policy_path=V2_POLICY,
        python_exe="python3",
        dry_run=False,
    )
    key = "servers" if client == "vscode" else "mcpServers"
    payload = json.loads(config.read_text(encoding="utf-8"))
    entry = payload[key]["github"]
    assert result.wrapped == 1
    assert entry["command"] == "python3"
    assert entry["args"][:3] == ["-m", "aegismcp.cli", "wrap"]
    assert "wrap" in entry["args"]
    assert "--server-id" in entry["args"]
    assert "github" in entry["args"]
    assert "--policy" in entry["args"]
    assert str(V2_POLICY.resolve().as_posix()) in entry["args"]
    assert entry["args"][entry["args"].index("--") + 1 :] == ["npx", "-y", "server-github"]


def test_init_client_is_idempotent_on_double_run(tmp_path: Path):
    config = _client_config(
        tmp_path, servers={"srv": {"command": "node", "args": ["server.js"]}}
    )
    first = init_mcp_client("cursor", config, policy_path=V2_POLICY)
    after_first = config.read_bytes()
    second = init_mcp_client("cursor", config, policy_path=V2_POLICY)
    assert first.wrapped == 1
    assert second.wrapped == 0
    assert second.already_wrapped == 1
    assert second.changed is False
    assert config.read_bytes() == after_first


def test_init_client_is_idempotent_on_triple_run(tmp_path: Path):
    config = _client_config(
        tmp_path, servers={"srv": {"command": "node", "args": ["server.js"]}}
    )
    for _ in range(3):
        init_mcp_client("cursor", config, policy_path=V2_POLICY)
    entry = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]["srv"]
    assert entry["args"].count("wrap") == 1
    assert len([arg for arg in entry["args"] if arg == "--server-id"]) == 1


def test_init_client_dry_run_writes_nothing(tmp_path: Path):
    config = _client_config(
        tmp_path, servers={"srv": {"command": "node", "args": ["server.js"]}}
    )
    original = config.read_bytes()
    result = init_mcp_client("cursor", config, policy_path=V2_POLICY, dry_run=True)
    assert result.wrapped == 1
    assert result.dry_run is True
    assert config.read_bytes() == original
    assert list(tmp_path.glob("*.bak")) == []


def test_init_client_creates_missing_config(tmp_path: Path):
    config = tmp_path / "fresh.json"
    result = init_mcp_client("claude-desktop", config, policy_path=V2_POLICY)
    assert result.wrapped == 0
    payload = json.loads(config.read_text(encoding="utf-8"))
    assert payload == {"mcpServers": {}}


def test_init_client_malformed_json_fails_without_corruption(tmp_path: Path):
    config = tmp_path / "broken.json"
    config.write_text("{not json", encoding="utf-8")
    with pytest.raises(SetupError, match="not valid JSON"):
        init_mcp_client("cursor", config, policy_path=V2_POLICY)
    assert config.read_text(encoding="utf-8") == "{not json"


def test_init_client_creates_timestamped_backup(tmp_path: Path):
    config = _client_config(
        tmp_path, servers={"srv": {"command": "node", "args": ["server.js"]}}
    )
    original = config.read_bytes()
    result = init_mcp_client("cursor", config, policy_path=V2_POLICY)
    assert result.backup_path is not None
    assert result.backup_path.name.endswith(".bak")
    assert result.backup_path.read_bytes() == original


def test_init_client_rollback_is_byte_identical(tmp_path: Path):
    config = _client_config(
        tmp_path,
        servers={
            "srv": {
                "command": "node",
                "args": ["server.js"],
                "env": {"API_KEY": "value-1"},
            }
        },
    )
    original = config.read_bytes()
    result = init_mcp_client("cursor", config, policy_path=V2_POLICY)
    assert config.read_bytes() != original
    rollback = rollback_mcp_client(config, result.backup_path)
    assert rollback.rolled_back is True
    assert config.read_bytes() == original


def test_init_client_rollback_missing_backup(tmp_path: Path):
    config = _client_config(tmp_path, servers={})
    with pytest.raises(SetupError, match="backup not found"):
        rollback_mcp_client(config, tmp_path / "missing.bak")


def test_init_client_preserves_env_and_skips_remote(tmp_path: Path):
    config = _client_config(
        tmp_path,
        servers={
            "stdio": {
                "command": "node",
                "args": ["a.js"],
                "env": {"API_KEY": "secret-value"},
            },
            "remote": {"url": "https://example.com/mcp"},
        },
    )
    result = init_mcp_client("cursor", config, policy_path=V2_POLICY)
    payload = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]
    assert result.wrapped == 1
    assert result.skipped_non_stdio == 1
    assert payload["stdio"]["env"] == {"API_KEY": "secret-value"}
    assert payload["remote"] == {"url": "https://example.com/mcp"}


def test_init_client_preserves_unknown_top_level_keys(tmp_path: Path):
    config = tmp_path / "mcp.json"
    config.write_text(
        json.dumps(
            {
                "mcpServers": {"srv": {"command": "node"}},
                "inputs": [{"id": "x"}],
                "custom": {"keep": True},
            }
        ),
        encoding="utf-8",
    )
    init_mcp_client("cursor", config, policy_path=V2_POLICY)
    payload = json.loads(config.read_text(encoding="utf-8"))
    assert payload["inputs"] == [{"id": "x"}]
    assert payload["custom"] == {"keep": True}


def test_init_client_cli_json_never_prints_env_values(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    config = _client_config(
        tmp_path,
        servers={
            "srv": {
                "command": "node",
                "args": ["server.js"],
                "env": {"API_KEY": "sk-super-secret-value"},
            }
        },
    )
    assert (
        main(
            [
                "init-client",
                "--client",
                "cursor",
                "--config-path",
                str(config),
                "--policy",
                str(V2_POLICY),
                "--json",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "sk-super-secret-value" not in out
    payload = json.loads(out)
    assert payload["wrapped"] == 1
    assert payload["plan"][0]["env_keys"] == ["API_KEY"]


def test_init_client_cli_requires_client(tmp_path: Path):
    assert main(["init-client", "--config-path", str(tmp_path / "x.json")]) == 2


def test_init_client_cli_rollback(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    config = _client_config(
        tmp_path, servers={"srv": {"command": "node", "args": ["server.js"]}}
    )
    original = config.read_bytes()
    result = init_mcp_client("cursor", config, policy_path=V2_POLICY)
    assert (
        main(
            [
                "init-client",
                "--config-path",
                str(config),
                "--rollback",
                str(result.backup_path),
                "--json",
            ]
        )
        == 0
    )
    assert config.read_bytes() == original
    payload = json.loads(capsys.readouterr().out)
    assert payload["rolled_back"] is True
    assert payload["backup_path"].endswith(".bak")


# ---------------------------------------------------------------------------
# dashboard: snapshot
# ---------------------------------------------------------------------------


def test_snapshot_schema_and_finops_kpis():
    snapshot = _snapshot()
    assert snapshot["schema"] == "aegismcp.dashboard.snapshot.v1"
    finops = snapshot["finops"]
    for key in (
        "raw_tokens",
        "net_tokens",
        "token_reduction_pct",
        "usd_saved_uncached",
        "usd_saved_kv_cached",
        "real_json_prefix_share",
        "kv_block_reuse_ratio",
        "read_cache_hit_rate",
        "loop_breaker_halted_loops",
        "compaction_bytes_saved",
    ):
        assert key in finops
    assert finops["net_tokens"] == _ledger().summary().valid_pool_totals.total_tokens
    assert finops["loop_breaker_halted_loops"] == 2
    assert finops["real_json_prefix_share"] == 1.0
    assert finops["read_cache_hit_rate"] == pytest.approx(0.8)


def test_snapshot_reads_summary_not_parallel_pipeline():
    ledger = _ledger()
    summary = ledger.summary()
    snapshot = build_dashboard_snapshot(ledger)
    assert snapshot["finops"]["net_tokens"] == summary.valid_pool_totals.total_tokens
    assert snapshot["counters"]["turns"] == summary.valid_pool_totals.turn_count
    assert snapshot["layers"]["L3_5"]["invocations"] == summary.l3_5_invocations
    assert snapshot["layers"]["L5A_5B"]["read_cache_hits"] == summary.read_cache_hits


def test_snapshot_has_all_seven_layer_groups():
    snapshot = _snapshot()
    assert list(snapshot["layers"]) == [
        "L0",
        "L1_L1_5",
        "L2",
        "L3",
        "L3_5",
        "L4",
        "L5A_5B",
    ]
    for block in snapshot["layers"].values():
        assert {"total_ms", "p50_ms", "p95_ms", "p99_ms", "events"} <= set(block)


def test_snapshot_layer_latency_percentiles_from_samples():
    snapshot = _snapshot(
        session_stats={"layer_latency_ms": {"L0": [1.0, 2.0, 3.0, 4.0]}}
    )
    l0 = snapshot["layers"]["L0"]
    assert l0["p50_ms"] == 2.0
    assert l0["p95_ms"] == 4.0
    assert l0["p99_ms"] == 4.0


def test_snapshot_counts_audit_events_per_layer():
    events = [
        _audit_event(event_id=f"e{i}", layer="L3_SINK_GUARD" if i % 2 else "L4_EGRESS_GUARD")
        for i in range(10)
    ]
    snapshot = _snapshot(audit_events=events)
    assert snapshot["layers"]["L3"]["events"] == 5
    assert snapshot["layers"]["L4"]["events"] == 5
    assert snapshot["event_count"] == 10


def test_snapshot_event_feed_is_bounded_and_redacted():
    events = [_audit_event(event_id=f"e{i}") for i in range(150)]
    snapshot = _snapshot(audit_events=events)
    assert snapshot["event_count"] == 100
    first = snapshot["events"][0]
    assert set(first) == {
        "timestamp",
        "layer",
        "action",
        "reason_codes",
        "server",
        "tool",
        "taint_path_summary",
        "verdict_hash",
    }
    assert len(first["verdict_hash"]) == 16


def test_snapshot_event_taint_summary_has_no_path_text():
    snapshot = _snapshot(audit_events=[_audit_event()])
    summary = snapshot["events"][0]["taint_path_summary"]
    assert "argument_taint_sources=n0001" in summary
    assert "path_nodes=1" in summary


def test_snapshot_barrier_strips_forbidden_fields():
    payload = {
        "raw_prompt": "user secret prompt",
        "nested": {
            "raw_payload": "tool output",
            "raw_secret": "value",
            "keep": 1,
            "note": "Bearer abcdefgh12345678",
        },
    }
    redacted = redact_dashboard_payload(payload)
    blob = json.dumps(redacted)
    assert "raw_prompt" not in blob
    assert "raw_payload" not in blob
    assert "raw_secret" not in blob
    assert "user secret prompt" not in blob
    assert "abcdefgh12345678" not in blob
    assert redacted["nested"]["keep"] == 1


def test_snapshot_redacts_secret_in_event_fields():
    snapshot = _snapshot(
        audit_events=[
            _audit_event(
                server_id="Bearer abcdefgh12345678",
                tool_name="sk-" + "live-ABCDEFGH12345678",
            )
        ]
    )
    blob = json.dumps(snapshot)
    assert "abcdefgh12345678" not in blob
    assert "live-ABCDEFGH12345678" not in blob


def test_snapshot_is_deterministic():
    events = [_audit_event(event_id=f"e{i}") for i in range(5)]
    assert _snapshot(audit_events=events) == _snapshot(audit_events=events)


def test_snapshot_rejects_no_raw_prompt_or_payload():
    snapshot = _snapshot(
        audit_events=[
            _audit_event(
                details={
                    "raw_prompt": "TOP-SECRET-PROMPT",
                    "raw_payload": "TOP-SECRET-PAYLOAD",
                    "argument_taint_sources": ["n1"],
                }
            )
        ]
    )
    blob = json.dumps(snapshot)
    assert "TOP-SECRET-PROMPT" not in blob
    assert "TOP-SECRET-PAYLOAD" not in blob


def test_snapshot_p95_latency_under_10ms():
    ledger = _ledger()
    events = [_audit_event(event_id=f"e{i}", server_id=f"srv{i % 5}") for i in range(1000)]
    samples = []
    for _ in range(40):
        started = time.perf_counter_ns()
        build_dashboard_snapshot(ledger, events)
        samples.append((time.perf_counter_ns() - started) / 1_000_000.0)
    ordered = sorted(samples)
    p95 = ordered[int(0.95 * len(ordered)) - 1]
    assert p95 < 10.0, p95


# ---------------------------------------------------------------------------
# dashboard: HTML
# ---------------------------------------------------------------------------


def test_html_is_self_contained_zero_cdn():
    html = render_dashboard_html(_snapshot())
    assert "http://" not in html
    assert "https://" not in html
    assert "<script src" not in html
    assert "@import" not in html
    assert "<style>" in html
    assert "<svg" in html


def test_html_escapes_xss_in_event_fields():
    snapshot = _snapshot(
        audit_events=[
            _audit_event(
                server_id="<script>alert(1)</script>",
                tool_name='"><img src=x onerror=alert(2)>',
                reason_code="<b>bold</b>",
            )
        ]
    )
    html = render_dashboard_html(snapshot)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img src=x onerror=alert(2)>" not in html
    assert "<b>bold</b>" not in html


def test_html_json_block_escapes_script_close():
    snapshot = _snapshot(
        audit_events=[_audit_event(server_id="</script><script>alert(1)</script>")]
    )
    html = render_dashboard_html(snapshot)
    assert "</script><script>alert(1)" not in html
    assert "\\u003c/script\\u003e" in html


def test_html_renders_kpis_layers_and_feed():
    html = render_dashboard_html(_snapshot(audit_events=[_audit_event()]))
    assert "AegisMCP Telemetry Dashboard" in html
    assert "Token reduction" in html
    assert "L3_5" in html
    assert "BIBA_INTEGRITY_VIOLATION" in html
    assert "Redacted decision feed" in html


def test_html_filter_form_is_server_side():
    html = render_dashboard_html(_snapshot())
    assert '<form class="filters" method="get" action="/">' in html
    assert 'name="layer"' in html
    assert 'name="action"' in html


# ---------------------------------------------------------------------------
# dashboard: HTTP server
# ---------------------------------------------------------------------------


@pytest.fixture()
def dashboard_server():
    snapshot = _snapshot(
        audit_events=[
            _audit_event(event_id="e1", layer="L3_SINK_GUARD", decision="deny"),
            _audit_event(event_id="e2", layer="L4_EGRESS_GUARD", decision="allow"),
        ]
    )
    # Existing dashboard HTTP tests below send unauthenticated requests.
    server = create_dashboard_server(
        snapshot, host="127.0.0.1", port=0, auth_enabled=False
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _get(server, path: str) -> tuple[int, dict[str, str], bytes]:
    port = server.server_address[1]
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}{path}", timeout=10
        ) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


@pytest.mark.parametrize(
    "path",
    ["/", "/api/health", "/api/summary", "/api/finops", "/api/layers", "/api/events"],
)
def test_dashboard_endpoint_returns_200(dashboard_server, path: str):
    status, headers, body = _get(dashboard_server, path)
    assert status == 200, body[:200]
    if path.startswith("/api/"):
        assert json.loads(body) is not None
        assert headers["Content-Type"].startswith("application/json")
    else:
        assert headers["Content-Type"].startswith("text/html")


@pytest.mark.parametrize(
    "path",
    ["/", "/api/health", "/api/summary", "/api/finops", "/api/layers", "/api/events"],
)
def test_dashboard_security_headers_on_every_route(dashboard_server, path: str):
    _status, headers, _body = _get(dashboard_server, path)
    for key, value in SECURITY_HEADERS.items():
        assert headers.get(key) == value, key
    assert "Content-Security-Policy" in headers
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert "X-Content-Type-Options" in headers
    assert "X-Frame-Options" in headers
    assert "Cache-Control" in headers


def test_dashboard_health_payload(dashboard_server):
    _status, _headers, body = _get(dashboard_server, "/api/health")
    payload = json.loads(body)
    assert payload["status"] == "ok"
    assert payload["version"]


def test_dashboard_finops_and_layers_payloads(dashboard_server):
    _s, _h, finops_body = _get(dashboard_server, "/api/finops")
    finops = json.loads(finops_body)
    assert finops["net_tokens"] == _ledger().summary().valid_pool_totals.total_tokens
    _s, _h, layers_body = _get(dashboard_server, "/api/layers")
    layers = json.loads(layers_body)
    assert layers["L3_5"]["invocations"] == 4


def test_dashboard_summary_payload(dashboard_server):
    _s, _h, body = _get(dashboard_server, "/api/summary")
    payload = json.loads(body)
    assert "finops" in payload
    assert "counters" in payload
    assert payload["event_count"] == 2


def test_dashboard_events_query_filters(dashboard_server):
    _s, _h, body = _get(
        dashboard_server, "/api/events?layer=L3_SINK_GUARD&action=deny&limit=5"
    )
    payload = json.loads(body)
    assert payload["filter"] == {"layer": "L3_SINK_GUARD", "action": "deny", "limit": 5}
    assert len(payload["events"]) == 1
    assert payload["events"][0]["layer"] == "L3_SINK_GUARD"


def test_dashboard_events_limit_is_bounded(dashboard_server):
    _s, _h, body = _get(dashboard_server, "/api/events?limit=10000")
    payload = json.loads(body)
    assert payload["filter"]["limit"] == 100


def test_dashboard_html_query_filters(dashboard_server):
    status, _headers, body = _get(dashboard_server, "/?layer=L4_EGRESS_GUARD")
    text = body.decode("utf-8")
    assert status == 200
    assert "L4_EGRESS_GUARD" in text


def test_dashboard_unknown_route_404_with_headers(dashboard_server):
    status, headers, body = _get(dashboard_server, "/api/nope")
    assert status == 404
    assert headers["X-Frame-Options"] == "DENY"
    assert json.loads(body)["error"] == "not_found"


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1", "127.5.5.5"])
def test_loopback_hosts_accepted(host: str):
    assert is_loopback_host(host) is True


@pytest.mark.parametrize("host", ["0.0.0.0", "10.0.0.5", "example.com", "::"])
def test_non_loopback_hosts_rejected(host: str):
    assert is_loopback_host(host) is False
    with pytest.raises(ValueError, match="non-loopback"):
        create_dashboard_server({}, host=host, port=0)


def test_allow_remote_flag_permits_non_loopback(monkeypatch: pytest.MonkeyPatch):
    from http.server import ThreadingHTTPServer

    captured: dict[str, Any] = {}

    def _fake_init(self, address, handler):
        captured["address"] = address

    monkeypatch.setattr(ThreadingHTTPServer, "__init__", _fake_init)
    from aegismcp.telemetry.dashboard_server import DashboardHTTPServer

    DashboardHTTPServer(("203.0.113.5", 8765), {}, allow_remote=True)
    assert captured["address"] == ("203.0.113.5", 8765)


# ---------------------------------------------------------------------------
# dashboard: ledger export + CLI
# ---------------------------------------------------------------------------


def test_ledger_export_jsonl_roundtrip(tmp_path: Path):
    row = {
        "tokens": TurnTokenBreakdown(system_tokens=10, completion_tokens=5).model_dump(),
        "prefix_sha256": "ab" * 32,
    }
    export = tmp_path / "ledger.jsonl"
    export.write_text(json.dumps(row) + "\n", encoding="utf-8")
    ledger = load_ledger_export(export)
    summary = ledger.summary()
    assert summary.valid_pool_totals.turn_count == 1
    assert summary.valid_pool_totals.system_tokens == 10


def test_ledger_export_json_object(tmp_path: Path):
    payload = {
        "turns": [
            {
                "tokens": TurnTokenBreakdown(observation_tokens=7).model_dump(),
                "prefix_sha256": "cd" * 32,
            }
        ],
        "l35": [{"invocations": 2, "blocks": 1}],
        "l0": [{"direct_blocks": 1}],
        "vault_tokens_saved": 42,
    }
    export = tmp_path / "ledger.json"
    export.write_text(json.dumps(payload), encoding="utf-8")
    summary = load_ledger_export(export).summary()
    assert summary.l3_5_invocations == 2
    assert summary.l0_direct_blocks == 1
    assert summary.vault_tokens_saved == 42


def test_dashboard_cli_export_html(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    export = tmp_path / "ledger.jsonl"
    export.write_text(
        json.dumps(
            {
                "tokens": TurnTokenBreakdown(system_tokens=5).model_dump(),
                "prefix_sha256": "ab" * 32,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    output = tmp_path / "dashboard.html"
    assert (
        main(
            [
                "dashboard",
                "--ledger",
                str(export),
                "--export-html",
                str(output),
                "--json",
            ]
        )
        == 0
    )
    assert output.is_file()
    text = output.read_text(encoding="utf-8")
    assert "AegisMCP Telemetry Dashboard" in text
    payload = json.loads(capsys.readouterr().out)
    assert payload["exported"].endswith("dashboard.html")


def test_dashboard_cli_json_snapshot(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    assert main(["dashboard", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == "aegismcp.dashboard.snapshot.v1"


def test_dashboard_cli_rejects_non_loopback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    assert main(["dashboard", "--host", "0.0.0.0"]) == 2
    assert "refusing non-loopback" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# CLI backward compatibility + session lifecycle
# ---------------------------------------------------------------------------


def test_cli_version_backward_compatible(capsys: pytest.CaptureFixture[str]):
    assert main(["--version"]) == 0
    assert "aegismcp" in capsys.readouterr().out


def test_cli_v1_commands_still_work():
    assert main(["validate-policy", str(POLICIES / "enterprise_default.yaml")]) == 0
    assert main(["lint-policy", str(V2_POLICY)]) == 0


def test_cli_unknown_command_returns_2(capsys: pytest.CaptureFixture[str]):
    assert main(["definitely-not-a-command"]) == 2


def test_close_all_sessions_releases_layer_state():
    engine = AegisEngine(EnterprisePolicyConfig.from_yaml(V2_POLICY))
    for session_id in ("sess-a", "sess-b"):
        engine.begin_user_turn(session_id, "hello")
        engine._record_judge_verdict(session_id, {"verdict": "aligned"})
    # A judge-only session without an IFC session must be released too.
    engine._record_judge_verdict("ghost-only", {"verdict": "aligned"})
    assert engine.close_all_sessions() == 3
    assert engine.ifc_manager.session_ids() == ()
    assert engine.get_judge_verdicts("sess-a") == []
    assert engine.get_judge_verdicts("ghost-only") == []
    assert engine.close_all_sessions() == 0


def test_sidecar_registers_shutdown_teardown():
    from aegismcp.proxy.sidecar import SidecarConfig, create_sidecar_app

    engine = AegisEngine(EnterprisePolicyConfig.from_yaml(V2_POLICY))
    app = create_sidecar_app(engine, SidecarConfig())
    assert app.router.on_shutdown


def test_termination_hooks_install_without_error():
    from aegismcp.cli import _install_termination_hooks

    _install_termination_hooks()


# ---------------------------------------------------------------------------
# Regression: migrator losslessness / atomicity / clobber guards
# ---------------------------------------------------------------------------


def test_migrate_preserves_unrelated_v2_subconfigs(tmp_path: Path):
    base = EnterprisePolicyConfig.from_yaml(V1_POLICIES[0])
    customized = base.model_copy(
        update={
            "ingress": base.ingress.model_copy(
                update={"block_threshold": 0.11, "session_window": 99}
            ),
            "semantic_judge": base.semantic_judge.model_copy(
                update={"max_input_tokens": 4242}
            ),
            "first_pin_vetting": base.first_pin_vetting.model_copy(
                update={"shadowing_enforcement": "elicit"}
            ),
            "finops": base.finops.model_copy(
                update={"max_blobs_per_session": 77}
            ),
        }
    )
    source = tmp_path / "source.yaml"
    source.write_text(
        yaml.safe_dump(customized.model_dump(mode="json")), encoding="utf-8"
    )
    destination = tmp_path / "out.yaml"
    migrate_policy_v1_to_v2(source, output_path=destination)
    migrated = EnterprisePolicyConfig.from_yaml(destination)
    assert migrated.ingress.block_threshold == 0.11
    assert migrated.ingress.session_window == 99
    assert migrated.semantic_judge.max_input_tokens == 4242
    assert migrated.first_pin_vetting.shadowing_enforcement == "elicit"
    assert migrated.finops.max_blobs_per_session == 77


def test_migrate_rejects_destination_alias_of_source(tmp_path: Path):
    source = tmp_path / "policy.yaml"
    source.write_bytes(V1_POLICIES[0].read_bytes())
    with pytest.raises(MigrationError, match="resolves to the source"):
        migrate_policy_v1_to_v2(source, output_path=tmp_path / "." / "policy.yaml")


def test_migrate_lock_failure_leaves_destination_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import aegismcp.cli_dx.migrator as migrator
    from aegismcp.core.models import LintFinding

    finding = LintFinding(
        severity="ERROR",
        code="LINT_TEST",
        target="policy",
        message="boom",
        remediation="fix",
    )
    monkeypatch.setattr(
        migrator, "lock_policy_yaml", lambda path: ("", (finding,))
    )
    source = tmp_path / "source.yaml"
    source.write_bytes(V1_POLICIES[0].read_bytes())
    destination = tmp_path / "destination.yaml"
    with pytest.raises(MigrationError, match="could not be locked"):
        migrate_policy_v1_to_v2(source, output_path=destination, lock=True)
    assert not destination.exists()
    assert list(tmp_path.glob("*.locktmp")) == []


def test_migrate_lock_failure_in_place_keeps_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import aegismcp.cli_dx.migrator as migrator
    from aegismcp.core.models import LintFinding

    finding = LintFinding(
        severity="ERROR",
        code="LINT_TEST",
        target="policy",
        message="boom",
        remediation="fix",
    )
    monkeypatch.setattr(
        migrator, "lock_policy_yaml", lambda path: ("", (finding,))
    )
    source = tmp_path / "source.yaml"
    original = V1_POLICIES[0].read_bytes()
    source.write_bytes(original)
    with pytest.raises(MigrationError):
        migrate_policy_v1_to_v2(source, in_place=True, lock=True)
    assert source.read_bytes() == original


# ---------------------------------------------------------------------------
# Regression: init-client structure / data preservation
# ---------------------------------------------------------------------------


def test_init_client_rejects_non_list_args(tmp_path: Path):
    config = _client_config(
        tmp_path, servers={"srv": {"command": "node", "args": "server.js"}}
    )
    with pytest.raises(SetupError, match="non-list 'args'"):
        init_mcp_client("cursor", config, policy_path=V2_POLICY)


def test_init_client_rejects_non_object_env(tmp_path: Path):
    config = _client_config(
        tmp_path, servers={"srv": {"command": "node", "env": ["A=1"]}}
    )
    with pytest.raises(SetupError, match="non-object 'env'"):
        init_mcp_client("cursor", config, policy_path=V2_POLICY)


def test_init_client_rejects_missing_policy(tmp_path: Path):
    with pytest.raises(SetupError, match="policy file not found"):
        init_mcp_client(
            "cursor", tmp_path / "config.json", policy_path=tmp_path / "nope.yaml"
        )


def test_init_client_wrap_detection_is_structural(tmp_path: Path):
    config = _client_config(
        tmp_path,
        servers={
            "helper": {
                "command": "node",
                "args": ["aegismcp-helper.js", "wrap", "--server-id", "srv"],
            },
            "real": {
                "command": "python",
                "args": [
                    "-M", "AEGISMCP.CLI", "WRAP",
                    "--server-id", "real", "--policy", "p.yaml", "--", "node",
                ],
            },
        },
    )
    result = init_mcp_client("cursor", config, policy_path=V2_POLICY)
    payload = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]
    assert result.wrapped == 1
    assert result.already_wrapped == 1
    assert [arg.lower() for arg in payload["real"]["args"]].count("wrap") == 1
    assert payload["helper"]["args"][:3] == ["-m", "aegismcp.cli", "wrap"]


def test_init_client_vscode_http_type_skipped(tmp_path: Path):
    config = tmp_path / "vscode.json"
    config.write_text(
        json.dumps(
            {"servers": {"s": {"type": "http", "command": "node", "args": []}}}
        ),
        encoding="utf-8",
    )
    result = init_mcp_client("vscode", config, policy_path=V2_POLICY)
    assert result.skipped_non_stdio == 1
    assert result.wrapped == 0


def test_init_client_handles_mixed_case_keys(tmp_path: Path):
    config = tmp_path / "mixed.json"
    config.write_text(
        json.dumps(
            {"mcpServers": {"s": {"Command": "node", "Args": ["server.js"]}}}
        ),
        encoding="utf-8",
    )
    result = init_mcp_client("cursor", config, policy_path=V2_POLICY)
    entry = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]["s"]
    assert result.wrapped == 1
    assert entry["command"] != "node"
    assert "server.js" in entry["args"]


def test_init_client_preserves_utf8_bom(tmp_path: Path):
    config = tmp_path / "bom.json"
    config.write_bytes(
        b"\xef\xbb\xbf"
        + json.dumps(
            {"mcpServers": {"s": {"command": "node", "args": ["a.js"]}}}
        ).encode("utf-8")
    )
    init_mcp_client("cursor", config, policy_path=V2_POLICY)
    assert config.read_bytes().startswith(b"\xef\xbb\xbf")


def test_backups_never_overwrite_each_other(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import aegismcp.cli_dx.setup_ide as setup

    class _FixedDatetime:
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 1, 2, 3, 4, 5, 6, tzinfo=timezone.utc)

    config = tmp_path / "config.json"
    config.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(setup, "datetime", _FixedDatetime)
    first = setup._write_exclusive_backup(config)
    second = setup._write_exclusive_backup(config)
    assert first != second
    assert first.read_text(encoding="utf-8") == "{}"
    assert second.read_text(encoding="utf-8") == "{}"


def test_rollback_rejects_non_bak_file(tmp_path: Path):
    config = tmp_path / "config.json"
    config.write_text("{}", encoding="utf-8")
    notes = tmp_path / "notes.txt"
    notes.write_text("not a backup", encoding="utf-8")
    with pytest.raises(SetupError, match=".bak"):
        rollback_mcp_client(config, notes)


# ---------------------------------------------------------------------------
# Regression: dashboard redaction / robustness / server error paths
# ---------------------------------------------------------------------------


def test_redaction_barrier_camel_case_and_secret_keys():
    payload = {
        "rawPrompt": "x",
        "RawPayload": "y",
        "credential_value": "z",
        "system_prompt": "p",
        "my_token_value": "t",
        "raw_output_text": "o",
        "raw_tokens": 5,
        "judge_tokens_in": 7,
        "sk-" + "liveABCDEFGH12345678": "value-as-key",
        "keep": 1,
    }
    redacted = redact_dashboard_payload(payload)
    for key in (
        "rawPrompt",
        "RawPayload",
        "credential_value",
        "system_prompt",
        "my_token_value",
        "raw_output_text",
    ):
        assert key not in redacted
    assert redacted["raw_tokens"] == 5
    assert redacted["judge_tokens_in"] == 7
    assert redacted["keep"] == 1
    assert all(not str(key).startswith("sk-") for key in redacted)


def test_event_field_lengths_bounded():
    snapshot = _snapshot(audit_events=[_audit_event(tool_name="A" * 200000)])
    event = snapshot["events"][0]
    assert len(event["tool"]) <= 128
    assert event["tool"].endswith("...")


def test_ledger_export_size_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import aegismcp.telemetry.dashboard as dashboard

    export = tmp_path / "big.jsonl"
    export.write_text("x" * 100, encoding="utf-8")
    monkeypatch.setattr(dashboard, "_MAX_LEDGER_EXPORT_BYTES", 10)
    with pytest.raises(ValueError, match="too large"):
        load_ledger_export(export)


def test_html_survives_non_numeric_and_escapes_values():
    snapshot = {
        "finops": {},
        "counters": {"turns": "<script>alert(9)</script>"},
        "layers": {
            "L0": {
                "p95_ms": "not-a-number",
                "total_ms": "<script>alert(9)</script>",
                "blocks": "x",
            }
        },
        "events": ["not-a-mapping"],
    }
    text = render_dashboard_html(snapshot)
    assert "<script>alert(9)</script>" not in text
    assert "&lt;script&gt;alert(9)&lt;/script&gt;" in text


def test_error_paths_carry_security_headers(dashboard_server):
    import http.client

    port = dashboard_server.server_address[1]
    for method in ("POST", "HEAD"):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request(method, "/api/health")
        response = conn.getresponse()
        response.read()
        headers = dict(response.getheaders())
        conn.close()
        assert response.status == 405, method
        assert headers.get("X-Frame-Options") == "DENY", method
        assert headers.get("X-Content-Type-Options") == "nosniff", method


def test_foreign_host_header_rejected(dashboard_server):
    import http.client

    port = dashboard_server.server_address[1]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", "/api/health", headers={"Host": "evil.example.com"})
    response = conn.getresponse()
    body = response.read()
    headers = dict(response.getheaders())
    conn.close()
    assert response.status == 403
    assert headers.get("X-Frame-Options") == "DENY"
    assert b"host_not_allowed" in body


def test_snapshot_provider_error_returns_500_json():
    def _boom():
        raise RuntimeError("provider failed")

    # Unauthenticated provider-error check (auth has its own suite).
    server = create_dashboard_server(_boom, host="127.0.0.1", port=0, auth_enabled=False)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, headers, body = _get(server, "/api/health")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert status == 500
    assert headers["X-Frame-Options"] == "DENY"
    assert json.loads(body)["error"] == "internal_error"


def test_ipv6_bind_is_rejected_clearly():
    with pytest.raises(ValueError, match="IPv6 bind"):
        create_dashboard_server({}, host="::1", port=0)


# ---------------------------------------------------------------------------
# Regression: doctor safety
# ---------------------------------------------------------------------------


def test_doctor_never_deletes_preexisting_probe(tmp_path: Path):
    audit = tmp_path / "audit"
    audit.mkdir()
    sentinel = audit / ".doctor_probe.jsonl"
    sentinel.write_text("SENTINEL-PREEXISTING", encoding="utf-8")
    report = run_doctor(policy_path=V2_POLICY, audit_dir=audit)
    sink = next(c for c in report.checks if c.name == "audit_sink")
    assert sink.status == "PASS"
    assert sentinel.read_text(encoding="utf-8") == "SENTINEL-PREEXISTING"


def test_doctor_runs_inside_a_running_event_loop():
    import asyncio

    async def driver():
        return run_doctor(policy_path=V2_POLICY)

    report = asyncio.run(driver())
    sink = next(c for c in report.checks if c.name == "audit_sink")
    assert sink.status == "PASS"


def test_doctor_probe_live_without_endpoint_warns():
    report = run_doctor(policy_path=V2_POLICY, probe_live=True)
    probe = next(c for c in report.checks if c.name == "live_probe")
    assert probe.status == "WARN"
    assert report.exit_code == 0


# ---------------------------------------------------------------------------
# Regression round 2
# ---------------------------------------------------------------------------


def test_redaction_barrier_credential_class_keys():
    payload = {
        "apiKey": "plainsecretvalue123",
        "private_key": "x",
        "credentials": "y",
        "passwd": "z",
        "authValue": "w",
        "keep": 1,
    }
    assert redact_dashboard_payload(payload) == {"keep": 1}


def test_redaction_barrier_acronym_and_concatenated_keys():
    payload = {
        "access_key": "x",
        "access-key": "x",
        "accessKeyId": "x",
        "APIKey": "x",
        "apikey": "x",
        "privatekey": "x",
        "secretkey": "x",
        "keep": 1,
    }
    assert redact_dashboard_payload(payload) == {"keep": 1}


def test_migrate_lock_creates_destination_parent(tmp_path: Path):
    destination = tmp_path / "nested" / "dir" / "out.yaml"
    result = migrate_policy_v1_to_v2(
        V1_POLICIES[0], output_path=destination, lock=True
    )
    assert destination.exists()
    assert result.policy_sha256


def test_close_all_sessions_covers_every_registry():
    engine = AegisEngine(EnterprisePolicyConfig.from_yaml(V2_POLICY))
    engine._shadow_correlators["ghost-1"] = object()
    engine._l15_passed["ghost-2"] = set()
    engine._last_l0_verdicts["ghost-3"] = object()
    assert engine.close_all_sessions() == 3
    assert engine._shadow_correlators == {}
    assert engine._l15_passed == {}
    assert engine._last_l0_verdicts == {}


def test_html_survives_malformed_finops_and_reason_codes():
    snapshot = {
        "finops": {
            "real_json_prefix_share": "<script>alert(1)</script>",
            "kv_block_reuse_ratio": ["x"],
        },
        "events": [{"reason_codes": 5}],
        "layers": {"L0": {}},
    }
    text = render_dashboard_html(snapshot)
    assert "<script>alert(1)</script>" not in text


@pytest.mark.parametrize(
    "endpoint", ["https://judge.example:99999/v1", "http://[::1/v1"]
)
def test_doctor_probe_live_malformed_endpoint_warns(
    tmp_path: Path, endpoint: str
):
    policy = EnterprisePolicyConfig.from_yaml(V2_POLICY)
    broken = policy.model_copy(
        update={
            "semantic_judge": policy.semantic_judge.model_copy(
                update={"llm_endpoint_url": endpoint}
            )
        }
    )
    path = tmp_path / "broken.yaml"
    path.write_text(
        yaml.safe_dump(broken.model_dump(mode="json")), encoding="utf-8"
    )
    report = run_doctor(policy_path=path, probe_live=True)
    probe = next(c for c in report.checks if c.name == "live_probe")
    assert probe.status == "WARN"


def test_init_client_skips_camel_case_http_url(tmp_path: Path):
    config = tmp_path / "config.json"
    config.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "s": {"command": "node", "httpUrl": "https://example.com/mcp"}
                }
            }
        ),
        encoding="utf-8",
    )
    result = init_mcp_client("cursor", config, policy_path=V2_POLICY)
    assert result.skipped_non_stdio == 1
    assert result.wrapped == 0


def test_doctor_client_config_structural_wrap_detection(tmp_path: Path):
    config = tmp_path / "config.json"
    config.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "helper": {
                        "command": "node",
                        "args": ["aegismcp-helper.js", "wrap"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    report = run_doctor(policy_path=V2_POLICY, client_config_path=config)
    client = next(c for c in report.checks if c.name == "client_config")
    assert client.status == "WARN"
    assert client.data["unwrapped"] == 1
    assert client.data["wrapped"] == 0


def test_ipv6_bracket_bind_is_rejected_clearly():
    with pytest.raises(ValueError, match="IPv6 bind"):
        create_dashboard_server({}, host="[::1]", port=0)


def test_terminated_signal_exit_codes():
    from aegismcp.cli import _Terminated

    assert _Terminated(15).exit_code == 143
    assert _Terminated(2).exit_code == 130
