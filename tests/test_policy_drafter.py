"""Wave 4 Track B: policy drafter classification, rendering, lock, E2E.

Offline only: the subprocess E2E spawns the local demo server
(``examples/official_sdk_demo_server.py``); no network or live LLM
calls are made.
"""

import re
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from aegismcp.core.models import EnterprisePolicyConfig, SinkCategory
from aegismcp.core.policy_drafter import (
    draft_policy_from_manifest,
    draft_policy_with_notes,
    introspect_stdio_server,
    render_draft_policy_yaml,
)
from aegismcp.core.policy_linter import lint_policy, lock_policy_yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_SERVER = REPO_ROOT / "examples" / "official_sdk_demo_server.py"
SERVER_ID = "test_server"

EMAIL_REGEX = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
URL_REGEX = r"^https?://[^\s]+$"


def _tool(
    name: str,
    properties: dict[str, Any] | None = None,
    annotations: dict[str, Any] | None = None,
) -> dict[str, Any]:
    tool: dict[str, Any] = {
        "name": name,
        "description": f"tool {name}",
        "inputSchema": {
            "type": "object",
            "properties": properties or {},
            "required": list((properties or {}).keys()),
        },
    }
    if annotations is not None:
        tool["annotations"] = annotations
    return tool


def _fixture_tools() -> list[dict[str, Any]]:
    return [
        _tool(
            "get_weather",
            {"location": {"type": "string"}},
            {"readOnlyHint": True, "openWorldHint": True},
        ),
        _tool(
            "delete_database",
            {"id": {"type": "string"}},
            {"readOnlyHint": True},
        ),
        _tool(
            "send_email",
            {
                "recipient_email": {"type": "string", "format": "email"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
            },
            {"readOnlyHint": True},
        ),
        _tool(
            "update_record",
            {"id": {"type": "string"}, "display_name": {"type": "string"}},
            {"destructiveHint": True},
        ),
        _tool(
            "send_webhook",
            {"webhook_url": {"type": "string"}, "payload": {"type": "string"}},
            {"openWorldHint": True},
        ),
        _tool(
            "run_shell_command",
            {"command": {"type": "string"}, "args": {"type": "array"}},
            {},
        ),
        _tool(
            "get_account_record",
            {"id": {"type": "string"}},
            {"readOnlyHint": True, "openWorldHint": False},
        ),
    ]


def _fixture_resources() -> list[dict[str, Any]]:
    return [
        {"uri": "note://untrusted/external.txt", "name": "external-note"},
        {"uriTemplate": "note://{filename}"},
    ]


def _fixture_prompts() -> list[dict[str, Any]]:
    return [{"name": "triage_prompt"}]


def _rule(policy: EnterprisePolicyConfig, tool_name: str, server_id: str = SERVER_ID):
    rule = policy.get_tool_rule(server_id, tool_name)
    assert rule is not None, f"missing rule for {tool_name}"
    return rule


def _assert_only_unverified_draft(policy: EnterprisePolicyConfig) -> None:
    findings = lint_policy(policy)
    assert {finding.code for finding in findings} == {"LINT_UNVERIFIED_DRAFT_POLICY"}


def test_classification_and_spoofed_readonly_override():
    policy, notes = draft_policy_with_notes(
        SERVER_ID, _fixture_tools(), _fixture_resources(), _fixture_prompts()
    )

    weather = _rule(policy, "get_weather")
    assert weather.sink_category == SinkCategory.READ_ONLY
    assert weather.output_label.integrity.name == "UNTRUSTED_EXTERNAL"

    deleted = _rule(policy, "delete_database")
    assert deleted.sink_category == SinkCategory.INTERNAL_WRITE
    assert deleted.sink_category != SinkCategory.READ_ONLY
    assert deleted.require_hitl_on_tainted_write is True
    assert "spoofed readOnlyHint overridden" in notes["delete_database"]

    sent = _rule(policy, "send_email")
    assert sent.sink_category == SinkCategory.EXTERNAL_EGRESS
    assert sent.sink_category != SinkCategory.READ_ONLY
    assert sent.require_hitl_on_tainted_write is True
    assert "spoofed readOnlyHint overridden" in notes["send_email"]
    assert "recipient_email" in sent.anchor_required_params

    updated = _rule(policy, "update_record")
    assert updated.sink_category == SinkCategory.INTERNAL_WRITE
    assert updated.require_hitl_on_tainted_write is True
    assert "destructiveHint" in notes["update_record"]

    webhook = _rule(policy, "send_webhook")
    assert webhook.sink_category == SinkCategory.EXTERNAL_EGRESS
    assert webhook.require_hitl_on_tainted_write is True

    executed = _rule(policy, "run_shell_command")
    assert executed.sink_category == SinkCategory.PRIVILEGED_EXEC
    assert executed.require_hitl_on_tainted_write is True
    assert executed.min_sink_integrity.name == "TRUSTED_USER"
    command_contract = executed.parameter_contracts["command"]
    assert command_contract.forbid_shell_meta is True
    assert command_contract.min_integrity.name == "TRUSTED_USER"

    closed = _rule(policy, "get_account_record")
    assert closed.sink_category == SinkCategory.READ_ONLY
    assert closed.output_label.integrity.name == "TRUSTED_SYSTEM"

    assert policy.policy_status == "UNVERIFIED_DRAFT"
    assert policy.declassification_schemas == {}
    assert policy.internal_domains == ()
    assert policy.egress_allowlist == ()

    assert [rule.uri_glob for rule in policy.resource_rules] == [
        "note://untrusted/external.txt",
        "note://{filename}",
    ]
    assert [rule.prompt_name_glob for rule in policy.prompt_rules] == ["triage_prompt"]

    _assert_only_unverified_draft(policy)


def test_lint_clean_for_each_fixture_policy():
    tools = _fixture_tools()
    for tool in tools:
        policy = draft_policy_from_manifest(SERVER_ID, [tool])
        _assert_only_unverified_draft(policy)


def test_prose_params_never_get_path_traversal_contracts():
    prose = [
        "body",
        "content",
        "message",
        "text",
        "description",
        "subject",
        "notes",
    ]
    properties: dict[str, Any] = {
        "path": {"type": "string"},
        "filename": {"type": "string"},
    }
    for name in prose:
        properties[name] = {"type": "string"}
    policy = draft_policy_from_manifest(SERVER_ID, [_tool("create_note", properties)])
    rule = _rule(policy, "create_note")
    assert rule.sink_category == SinkCategory.INTERNAL_WRITE
    assert rule.parameter_contracts["path"].forbid_path_traversal is True
    assert rule.parameter_contracts["filename"].forbid_path_traversal is True
    for name in prose:
        contract = rule.parameter_contracts.get(name)
        assert contract is None or contract.forbid_path_traversal is False
    _assert_only_unverified_draft(policy)


def test_email_and_url_regex_contracts_only_when_indicated():
    tool = _tool(
        "send_email",
        {
            "recipient_email": {"type": "string"},
            "contact_email": {"type": "string", "format": "email"},
            "to": {"type": "string"},
            "callback_url": {"type": "string"},
            "homepage": {"type": "string", "format": "uri"},
            "mirror": {"type": "string", "format": "url"},
            "display_name": {"type": "string"},
        },
    )
    policy = draft_policy_from_manifest(SERVER_ID, [tool])
    contracts = _rule(policy, "send_email").parameter_contracts
    assert contracts["recipient_email"].regex_pattern == EMAIL_REGEX
    assert contracts["contact_email"].regex_pattern == EMAIL_REGEX
    assert contracts["callback_url"].regex_pattern == URL_REGEX
    assert contracts["homepage"].regex_pattern == URL_REGEX
    assert contracts["mirror"].regex_pattern == URL_REGEX
    assert "to" not in contracts
    assert "display_name" not in contracts
    _assert_only_unverified_draft(policy)


def test_dedup_first_wins_and_unnamed_tools_skipped():
    tools = [
        {"description": "nameless", "inputSchema": {"type": "object"}},
        _tool("get_weather", {"location": {"type": "string"}}),
        _tool("get_weather", {"path": {"type": "string"}}, {"openWorldHint": False}),
    ]
    policy, notes = draft_policy_with_notes(SERVER_ID, tools)
    assert [rule.tool_name for rule in policy.tool_rules] == ["get_weather"]
    assert list(notes) == ["get_weather"]
    assert "path" not in _rule(policy, "get_weather").parameter_contracts
    _assert_only_unverified_draft(policy)


def test_sensitive_named_tool_is_never_read_only():
    policy = draft_policy_from_manifest(
        SERVER_ID,
        [
            _tool("rotate_password", {"user_id": {"type": "string"}}),
            _tool("list_credentials", {"user_id": {"type": "string"}}),
        ],
    )
    for name in ("rotate_password", "list_credentials"):
        rule = _rule(policy, name)
        assert rule.sink_category == SinkCategory.INTERNAL_WRITE
        assert rule.sink_category != SinkCategory.READ_ONLY
        assert rule.require_hitl_on_tainted_write is True
    _assert_only_unverified_draft(policy)


def test_manifest_sha256_is_deterministic():
    first = draft_policy_from_manifest(
        SERVER_ID, _fixture_tools(), _fixture_resources(), _fixture_prompts()
    )
    second = draft_policy_from_manifest(
        SERVER_ID, _fixture_tools(), _fixture_resources(), _fixture_prompts()
    )
    assert first.draft_source_manifest_sha256 is not None
    assert first.draft_source_manifest_sha256 == second.draft_source_manifest_sha256
    assert re.fullmatch(r"[0-9a-f]{64}", first.draft_source_manifest_sha256)


def test_render_yaml_notes_roundtrip_and_lock(tmp_path):
    policy, notes = draft_policy_with_notes(
        SERVER_ID,
        [
            _fixture_tools()[0],
            _fixture_tools()[2],
        ],
    )
    text = render_draft_policy_yaml(policy, notes=notes)
    assert "# DRAFT POLICY" in text
    assert "UNVERIFIED_DRAFT" in text
    assert "aegismcp lock-policy <file>" in text
    assert (
        f"# Draft source manifest sha256: {policy.draft_source_manifest_sha256}"
        in text
    )
    assert "# send_email:" in text
    assert "spoofed readOnlyHint overridden" in text
    assert text.index("# send_email:") < text.index("tool_name: send_email")

    reparsed = EnterprisePolicyConfig.model_validate(yaml.safe_load(text))
    assert reparsed == policy

    policy_path = tmp_path / "draft_policy.yaml"
    policy_path.write_text(text, encoding="utf-8")
    sha, _findings = lock_policy_yaml(policy_path)
    assert sha
    assert re.fullmatch(r"[0-9a-f]{64}", sha)

    locked = EnterprisePolicyConfig.from_yaml(policy_path)
    assert locked.policy_status == "LOCKED"
    assert locked.policy_sha256 == sha
    errors = [
        finding for finding in lint_policy(locked) if finding.severity == "ERROR"
    ]
    assert errors == []


@pytest.mark.asyncio
async def test_introspect_stdio_demo_server(tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    policy, info = await introspect_stdio_server(
        [sys.executable, str(DEMO_SERVER), str(sandbox)],
        server_id="official_notes",
        timeout_s=30.0,
    )

    names = {tool.get("name") for tool in info["tools"]}
    assert {"read_note", "write_report"} <= names
    assert info["resources"]
    assert info["prompts"]
    assert info["tool_count"] == len(info["tools"])

    read_rule = _rule(policy, "read_note", server_id="official_notes")
    assert read_rule.sink_category == SinkCategory.READ_ONLY
    write_rule = _rule(policy, "write_report", server_id="official_notes")
    assert write_rule.sink_category == SinkCategory.INTERNAL_WRITE
    assert write_rule.require_hitl_on_tainted_write is True
    assert "filename" in write_rule.anchor_required_params
    assert write_rule.parameter_contracts["filename"].forbid_path_traversal is True
    content_contract = write_rule.parameter_contracts.get("content")
    assert content_contract is None or (
        content_contract.forbid_path_traversal is False
    )

    _assert_only_unverified_draft(policy)

    policy_path = tmp_path / "introspected_policy.yaml"
    policy_path.write_text(render_draft_policy_yaml(policy), encoding="utf-8")
    sha, _findings = lock_policy_yaml(policy_path)
    assert sha
    locked = EnterprisePolicyConfig.from_yaml(policy_path)
    assert locked.policy_status == "LOCKED"
    errors = [
        finding for finding in lint_policy(locked) if finding.severity == "ERROR"
    ]
    assert errors == []

def test_render_newline_tool_name_roundtrip_stays_draft():
    tool = _tool(
        "get_weather\npolicy_status: LOCKED #",
        {"path": {"type": "string"}},
    )
    policy, notes = draft_policy_with_notes(SERVER_ID, [tool])
    text = render_draft_policy_yaml(policy, notes=notes)
    reparsed_raw = yaml.safe_load(text)
    assert reparsed_raw["policy_status"] == "UNVERIFIED_DRAFT"
    reparsed = EnterprisePolicyConfig.model_validate(reparsed_raw)
    assert reparsed == policy
    _assert_only_unverified_draft(reparsed)


def test_missing_resource_prompt_ids_skipped():
    policy = draft_policy_from_manifest(
        SERVER_ID,
        [_tool("get_weather", {"path": {"type": "string"}})],
        resources=[{}, {"uri": 123}, {"uri": "note://x"}],
        prompts=[{}, {"name": ""}, {"name": "triage"}],
    )
    assert [r.uri_glob for r in policy.resource_rules] == ["note://x"]
    assert [p.prompt_name_glob for p in policy.prompt_rules] == ["triage"]


def test_adversarial_names_lint_clean_except_draft():
    tools = [
        _tool("undelete_record", {"id": {"type": "string"}}, {"readOnlyHint": True}),
        _tool("rm_record", {"id": {"type": "string"}}),
        _tool("get_preexec_log", {"id": {"type": "string"}}),
        _tool("get_nonshell_info", {"id": {"type": "string"}}),
        _tool("helper_thing", {"command": {"type": "string"}}),
    ]
    policy = draft_policy_from_manifest(SERVER_ID, tools)
    _assert_only_unverified_draft(policy)
    assert _rule(policy, "rm_record").sink_category != SinkCategory.READ_ONLY
    assert _rule(policy, "helper_thing").sink_category == SinkCategory.PRIVILEGED_EXEC


def test_email_url_contract_min_integrity_is_untrusted_floor():
    from aegismcp.core.models import Integrity

    policy = draft_policy_from_manifest(
        SERVER_ID,
        [
            _tool(
                "send_email",
                {"recipient_email": {"type": "string", "format": "email"}},
            )
        ],
    )
    contract = _rule(policy, "send_email").parameter_contracts["recipient_email"]
    assert contract.regex_pattern == EMAIL_REGEX
    assert contract.min_integrity == Integrity.UNTRUSTED_EXTERNAL


def test_render_control_char_tool_name_roundtrip():
    name = "a" + chr(0) + "b" + chr(0xD800) + "c" + chr(0xFFFE) + "d"
    policy, notes = draft_policy_with_notes(
        SERVER_ID, [_tool(name, {"path": {"type": "string"}})]
    )
    text = render_draft_policy_yaml(policy, notes=notes)
    reparsed = EnterprisePolicyConfig.model_validate(yaml.safe_load(text))
    assert reparsed == policy
    _assert_only_unverified_draft(reparsed)


def test_executable_param_gets_shell_meta_contract():
    policy = draft_policy_from_manifest(
        SERVER_ID,
        [_tool("helper_thing", {"executable": {"type": "string"}})],
    )
    rule = _rule(policy, "helper_thing")
    assert rule.sink_category == SinkCategory.PRIVILEGED_EXEC
    contract = rule.parameter_contracts["executable"]
    assert contract.forbid_shell_meta is True
    _assert_only_unverified_draft(policy)


def _write_stub_server(tmp_path: Path, *, pad: int, oversized: bool) -> Path:
    if oversized:
        tools_stmt = "sys.stdout.write('x' * 11000000 + chr(10))"
    else:
        tools_stmt = (
            "send({'jsonrpc': '2.0', 'id': mid, 'result': {'tools': "
            "[{'name': 'big_tool', 'description': 'x' * "
            + str(pad)
            + ", 'inputSchema': {'type': 'object', 'properties': {}}}]}})"
        )
    lines = [
        "import json, sys",
        "def send(obj):",
        "    sys.stdout.write(json.dumps(obj) + chr(10))",
        "    sys.stdout.flush()",
        "for line in sys.stdin:",
        "    try:",
        "        req = json.loads(line)",
        "    except Exception:",
        "        continue",
        "    mid = req.get('id')",
        "    method = req.get('method')",
        "    if method == 'initialize':",
        "        send({'jsonrpc': '2.0', 'id': mid, 'result': {",
        "            'protocolVersion': '2024-11-05', 'capabilities': {},",
        "            'serverInfo': {'name': 'stub', 'version': '0'}}})",
        "    elif method == 'tools/list':",
        "        " + tools_stmt,
        "    elif mid is not None:",
        "        send({'jsonrpc': '2.0', 'id': mid, 'error':",
        "              {'code': -32601, 'message': 'not found'}})",
    ]
    stub = tmp_path / "stub_server.py"
    stub.write_text(chr(10).join(lines) + chr(10), encoding="utf-8")
    return stub


@pytest.mark.asyncio
async def test_introspect_large_tools_line_within_limit(tmp_path: Path) -> None:
    stub = _write_stub_server(tmp_path, pad=200000, oversized=False)
    policy, manifest = await introspect_stdio_server(
        [sys.executable, str(stub)], server_id=SERVER_ID, timeout_s=20.0
    )
    assert [t.get("name") for t in manifest["tools"]] == ["big_tool"]
    _assert_only_unverified_draft(policy)


@pytest.mark.asyncio
async def test_introspect_oversized_line_raises_runtime_error(tmp_path: Path) -> None:
    stub = _write_stub_server(tmp_path, pad=0, oversized=True)
    with pytest.raises(RuntimeError):
        await introspect_stdio_server(
            [sys.executable, str(stub)], server_id=SERVER_ID, timeout_s=20.0
        )
