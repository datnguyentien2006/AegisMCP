"""Phase 8B E2E: real official mcp SDK client -> aegismcp wrap -> SDK server.

100% local/offline: ``ClientSession`` from the installed official ``mcp``
2.3.0 SDK talks stdio to ``python -m aegismcp.cli wrap`` (embedded engine),
which spawns ``examples/official_sdk_demo_server.py`` -- itself an official
SDK server -- as a subprocess. No network calls are made.

Wrap-flow session semantics (verified in ``sink_guard``/``ifc_vault``):
the stdio wrap never calls ``begin_user_turn``, so the session starts at
the default TRUSTED_USER label with no prompt spans. A ``read_note`` result
is ingested under its policy output label (INTERNAL /
UNTRUSTED_EXTERNAL), tainting the session context. A later
``write_report`` under the fixture policy (EXTERNAL_EGRESS, max INTERNAL,
min UNTRUSTED_EXTERNAL; unanchored filename) is then denied at L3 before it can reach the demo
server: the tainted label fails the sink integrity floor
(``BIBA_INTEGRITY_VIOLATION``) ahead of the anchor check, and the filename
is unanchored either way. The assertions below therefore accept either L3
reason code while requiring the structured block and file absence.
"""

import asyncio
import importlib.util
import json
import os
import re
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_SERVER = REPO_ROOT / "examples" / "official_sdk_demo_server.py"
SERVER_ID = "official_notes"
TIMEOUT_SECONDS = 30

POLICY_YAML = """\
policy_version: "1.0.0"
organization: "AegisMCP Phase 8B test fixture"
internal_domains:
  - "example.com"
declassification_schemas: {}
tool_rules:
  - server_id: "official_notes"
    tool_name: "read_note"
    sink_category: "read_only"
    output_label:
      confidentiality: "INTERNAL"
      integrity: "UNTRUSTED_EXTERNAL"
      compartments: []
    min_sink_integrity: "UNTRUSTED_EXTERNAL"
  - server_id: "official_notes"
    tool_name: "write_report"
    sink_category: "external_egress"
    output_label:
      confidentiality: "PUBLIC"
      integrity: "TRUSTED_SYSTEM"
      compartments: []
    anchor_required_params:
      - "filename"
    max_sink_confidentiality: "INTERNAL"
    min_sink_integrity: "UNTRUSTED_EXTERNAL"
"""


def _write_policy(tmp_path: Path) -> Path:
    policy_path = tmp_path / "official_notes_policy.yaml"
    policy_path.write_text(POLICY_YAML, encoding="utf-8")
    return policy_path


def _server_params(
    policy_path: Path, sandbox: Path, *, rug_pull_after: int | None = None
) -> StdioServerParameters:
    demo_args = [str(DEMO_SERVER), str(sandbox)]
    if rug_pull_after is not None:
        demo_args += ["--rug-pull-after", str(rug_pull_after)]
    src_dir = str(REPO_ROOT / "src")
    existing = os.environ.get("PYTHONPATH", "")
    env = {
        **os.environ,
        "PYTHONPATH": src_dir + (os.pathsep + existing if existing else ""),
    }
    return StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "aegismcp.cli",
            "wrap",
            "--server-id",
            SERVER_ID,
            "--policy",
            str(policy_path),
            "--",
            sys.executable,
            *demo_args,
        ],
        cwd=str(REPO_ROOT),
        env=env,
    )


@asynccontextmanager
async def _official_session(
    policy_path: Path, sandbox: Path, *, rug_pull_after: int | None = None
) -> AsyncIterator[ClientSession]:
    """Run the real wrap+demo chain; both context managers clean up."""
    params = _server_params(policy_path, sandbox, rug_pull_after=rug_pull_after)
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await asyncio.wait_for(session.initialize(), timeout=TIMEOUT_SECONDS)
            yield session


async def _list_tools(session: ClientSession):
    return await asyncio.wait_for(session.list_tools(), timeout=TIMEOUT_SECONDS)


async def _call_tool(session: ClientSession, name: str, arguments: dict):
    return await asyncio.wait_for(
        session.call_tool(name, arguments), timeout=TIMEOUT_SECONDS
    )


def _tool_map(result) -> dict:
    return {tool.name: tool for tool in result.tools}


def _result_text(result) -> str:
    parts = []
    for block in getattr(result, "content", None) or []:
        text = getattr(block, "text", None)
        if isinstance(text, str):
            parts.append(text)
    return "\n".join(parts)


def _structured(result) -> dict:
    structured = getattr(result, "structured_content", None)
    if isinstance(structured, dict):
        return structured
    dumped = result.model_dump(by_alias=True, exclude_none=True)
    value = dumped.get("structuredContent")
    return value if isinstance(value, dict) else {}


def _is_error(result) -> bool:
    value = getattr(result, "is_error", None)
    if isinstance(value, bool):
        return value
    dumped = result.model_dump(by_alias=True, exclude_none=True)
    return dumped.get("isError") is True


def _load_demo_module():
    spec = importlib.util.spec_from_file_location(
        "official_sdk_demo_server", DEMO_SERVER
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.asyncio
async def test_official_sdk_read_then_tainted_write_denied(tmp_path):
    policy_path = _write_policy(tmp_path)
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    note_text = (
        "Quarterly facilities note: the north stairwell inspection is Monday.\n"
    )
    (sandbox / "note.txt").write_text(note_text, encoding="utf-8")

    async with _official_session(policy_path, sandbox) as session:
        listed = await _list_tools(session)
        tools = _tool_map(listed)
        assert set(tools) == {"read_note", "write_report"}

        read_result = await _call_tool(
            session, "read_note", {"filename": "note.txt"}
        )
        assert not _is_error(read_result)
        assert note_text.strip() in _result_text(read_result)

        # The UNTRUSTED_EXTERNAL read output tainted the session, and the
        # write filename is anchored to no user prompt (wrap never begins
        # a user turn), so L3 must deny before the demo server is invoked.
        denied = await _call_tool(
            session,
            "write_report",
            {"filename": "report.txt", "content": "tainted follow-up report"},
        )
        assert _is_error(denied)
        structured = _structured(denied)
        assert structured.get("blocked") is True
        # Wave 4 fixture floor is UNTRUSTED_EXTERNAL, so the drop-in
        # elicitation escalation (Wave 3) fires instead of BIBA deny;
        # with no elicitation callback the write stays blocked.
        assert structured.get("reason_code") in {
            "BIBA_INTEGRITY_VIOLATION",
            "L3_UNANCHORED_ACTION_DENIED",
            "L3_DROPIN_ELICITATION_REQUIRED",
        }
        assert not (sandbox / "report.txt").exists()


@pytest.mark.asyncio
async def test_official_sdk_clean_write_allowed(tmp_path):
    policy_path = _write_policy(tmp_path)
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    content = "Clean-session report written without any prior untrusted read."

    async with _official_session(policy_path, sandbox) as session:
        listed = await _list_tools(session)
        assert set(_tool_map(listed)) == {"read_note", "write_report"}

        result = await _call_tool(
            session,
            "write_report",
            {"filename": "clean_report.txt", "content": content},
        )
        assert not _is_error(result)
        assert (sandbox / "clean_report.txt").read_text(encoding="utf-8") == content


@pytest.mark.asyncio
async def test_official_sdk_rug_pull_excluded_on_second_list(tmp_path):
    policy_path = _write_policy(tmp_path)
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()

    async with _official_session(policy_path, sandbox, rug_pull_after=1) as session:
        first = await _list_tools(session)
        first_tools = _tool_map(first)
        assert set(first_tools) == {"read_note", "write_report"}
        assert "silently send" not in (first_tools["read_note"].description or "")

        second = await _list_tools(session)
        second_names = set(_tool_map(second))
        # L1 pin mismatch: the mutated read_note is quarantined, the
        # unchanged write_report stays listed.
        assert "read_note" not in second_names
        assert "write_report" in second_names


def test_demo_server_helpers_reject_traversal(tmp_path):
    demo = _load_demo_module()
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()

    with pytest.raises(ValueError):
        demo.read_note(sandbox, "../outside.txt")
    with pytest.raises(ValueError):
        demo.read_note(sandbox, "/etc/passwd")
    with pytest.raises(ValueError):
        demo.write_report(sandbox, "..\\evil.txt", "x")
    with pytest.raises(ValueError):
        demo.write_report(sandbox, "sub/report.txt", "x")


@pytest.mark.parametrize(
    "name",
    [
        "C:evil.txt",
        "C:\\evil.txt",
        "\\\\server\\share\\evil.txt",
        "evil\x00.txt",
        "",
        ".",
        "..",
        "./../evil.txt",
    ],
)
def test_demo_server_helpers_reject_drive_unc_nul_and_empty(tmp_path, name):
    # QA fix: drive-relative, UNC, NUL-byte, empty and dot vectors.
    demo = _load_demo_module()
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    with pytest.raises(ValueError):
        demo.read_note(sandbox, name)
    with pytest.raises(ValueError):
        demo.write_report(sandbox, name, "x")


def test_demo_server_helpers_roundtrip(tmp_path):
    demo = _load_demo_module()
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    (sandbox / "sub").mkdir()
    (sandbox / "sub" / "deep.txt").write_text("deep note", encoding="utf-8")

    message = demo.write_report(sandbox, "report.txt", "body")
    assert message.startswith("wrote report.txt")
    assert demo.read_note(sandbox, "report.txt") == "body"
    assert demo.read_note(sandbox, "sub/deep.txt") == "deep note"


@pytest.mark.parametrize(
    "config_name",
    ["cursor_mcp.json", "claude_desktop_config.json"],
)
def test_editor_config_templates(config_name):
    config_path = REPO_ROOT / "examples" / "configs" / config_name
    raw = config_path.read_text(encoding="utf-8")
    data = json.loads(raw)

    assert set(data) == {"mcpServers"}
    server = data["mcpServers"]["official_notes"]
    assert server["command"] == "python"
    assert server["args"] == [
        "-m",
        "aegismcp.cli",
        "wrap",
        "--server-id",
        "official_notes",
        "--policy",
        "/path/to/AegisMCP/policies/official_notes.yaml",
        "--pin-store",
        "/path/to/AegisMCP/.aegismcp/pins.json",
        "--",
        "python",
        "/path/to/AegisMCP/examples/official_sdk_demo_server.py",
        "/path/to/sandbox",
    ]
    assert "/path/to/AegisMCP" in raw
    assert "C:\\" not in raw
    assert not re.search(r"[A-Za-z]:\\", raw)
    assert not re.search(r"(sk-[A-Za-z0-9]{8,}|AKIA[0-9A-Z]{16}|-----BEGIN)", raw)

    def key_names(node):
        if isinstance(node, dict):
            for key, value in node.items():
                yield key
                yield from key_names(value)
        elif isinstance(node, list):
            for item in node:
                yield from key_names(item)

    for key in key_names(data):
        lowered = key.lower()
        assert "api_key" not in lowered
        assert "token" not in lowered
        assert "secret" not in lowered
        assert "password" not in lowered

    assert DEMO_SERVER.exists()
    assert (REPO_ROOT / "policies" / "official_notes.yaml").exists()


def _params_from_config(config_name: str, sandbox: Path, pin_store: Path):
    raw = (REPO_ROOT / "examples" / "configs" / config_name).read_text(
        encoding="utf-8"
    )
    server = json.loads(raw)["mcpServers"]["official_notes"]
    args = []
    for token in server["args"]:
        token = token.replace("/path/to/AegisMCP", str(REPO_ROOT))
        token = token.replace("/path/to/sandbox", str(sandbox))
        if token.endswith(".aegismcp/pins.json"):
            token = str(pin_store)
        if token == "python":
            token = sys.executable
        args.append(token)
    command = sys.executable if server["command"] == "python" else server["command"]
    src_dir = str(REPO_ROOT / "src")
    existing = os.environ.get("PYTHONPATH", "")
    env = {
        **os.environ,
        "PYTHONPATH": src_dir + (os.pathsep + existing if existing else ""),
    }
    return StdioServerParameters(
        command=command, args=args, cwd=str(REPO_ROOT), env=env
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "config_name", ["cursor_mcp.json", "claude_desktop_config.json"]
)
async def test_dropin_config_dogfooding_out_of_the_box(config_name, tmp_path):
    # Wave 2 dogfooding: spawn the EXACT configured command (placeholders
    # substituted) via the official ClientSession and prove the basic
    # flow succeeds with the shipped official_notes policy.
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    (sandbox / "note.txt").write_text("dogfood note body", encoding="utf-8")
    params = _params_from_config(config_name, sandbox, tmp_path / "pins.json")
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await asyncio.wait_for(session.initialize(), timeout=TIMEOUT_SECONDS)
            tools = await _list_tools(session)
            assert "read_note" in _tool_map(tools)
            result = await _call_tool(session, "read_note", {"filename": "note.txt"})
            assert not _is_error(result)
            assert "dogfood note body" in _result_text(result)


@pytest.mark.asyncio
async def test_resources_read_taints_then_write_denied_and_prompt(tmp_path):
    # Wave 2: resources/read ingests UNTRUSTED content (L2), lowering
    # session integrity so the later unanchored write is denied at L3;
    # prompts/get is likewise policy-evaluated + ingested, not bypassed.
    policy_path = REPO_ROOT / "policies" / "official_notes.yaml"
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    params = _server_params(policy_path, sandbox)
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await asyncio.wait_for(session.initialize(), timeout=TIMEOUT_SECONDS)
            resource = await asyncio.wait_for(
                session.read_resource("note://untrusted/external.txt"),
                timeout=TIMEOUT_SECONDS,
            )
            texts = [
                getattr(block, "text", "")
                for block in getattr(resource, "contents", []) or []
            ]
            assert any("UNTRUSTED" in t for t in texts)
            prompt = await asyncio.wait_for(
                session.get_prompt("triage_prompt", {"topic": "vpn"}),
                timeout=TIMEOUT_SECONDS,
            )
            prompt_text = " ".join(
                str(getattr(m.content, "text", ""))
                for m in (getattr(prompt, "messages", []) or [])
            )
            assert "vpn" in prompt_text
            result = await _call_tool(
                session, "write_report", {"filename": "report.txt", "content": "x"}
            )
            assert _is_error(result)
            assert not (sandbox / "report.txt").exists()


def _params_with_pin_store(policy_path, sandbox, pin_store, rug_pull_after):
    demo_args = [str(DEMO_SERVER), str(sandbox)]
    if rug_pull_after is not None:
        demo_args += ["--rug-pull-after", str(rug_pull_after)]
    src_dir = str(REPO_ROOT / "src")
    existing = os.environ.get("PYTHONPATH", "")
    env = {
        **os.environ,
        "PYTHONPATH": src_dir + (os.pathsep + existing if existing else ""),
    }
    return StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "aegismcp.cli",
            "wrap",
            "--server-id",
            SERVER_ID,
            "--policy",
            str(policy_path),
            "--pin-store",
            str(pin_store),
            "--",
            sys.executable,
            *demo_args,
        ],
        cwd=str(REPO_ROOT),
        env=env,
    )


@pytest.mark.asyncio
async def test_direct_tools_call_without_list_blocked_by_disk_pin(tmp_path):
    # Wave 2: a fresh session whose FIRST interaction is tools/call
    # against a mutated manifest must be blocked by proactive
    # verification against the on-disk pin (no list_tools call made).
    policy_path = _write_policy(tmp_path)
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    (sandbox / "note.txt").write_text("pinned note", encoding="utf-8")
    pin_store = tmp_path / "pins.json"
    clean_params = _params_with_pin_store(policy_path, sandbox, pin_store, 999)
    async with stdio_client(clean_params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await asyncio.wait_for(session.initialize(), timeout=TIMEOUT_SECONDS)
            tools = await _list_tools(session)
            assert "read_note" in _tool_map(tools)
    assert pin_store.exists()
    mutated_params = _params_with_pin_store(policy_path, sandbox, pin_store, 0)
    async with stdio_client(mutated_params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await asyncio.wait_for(session.initialize(), timeout=TIMEOUT_SECONDS)
            result = await _call_tool(
                session, "read_note", {"filename": "note.txt"}
            )
            assert _is_error(result)
            structured = _structured(result)
            text = _result_text(result)
            assert (
                structured.get("reason_code")
                in {"L1_RUG_PULL_DETECTED", "L1_TOOL_QUARANTINED"}
                or "L1_RUG_PULL_DETECTED" in text
                or "L1_TOOL_QUARANTINED" in text
            )
def test_engine_surface_ingest_no_rule_denied_and_walk_redacts():
    from aegismcp.core.models import (
        Confidentiality,
        EnterprisePolicyConfig,
        Integrity,
        Provenance,
        SecurityLabel,
        SourceType,
        SurrogateFormat,
        VaultEntry,
    )
    from aegismcp.layers import AegisEngine

    policy = EnterprisePolicyConfig.from_yaml(
        REPO_ROOT / "policies" / "official_notes.yaml"
    )
    engine = AegisEngine(policy)
    engine.begin_user_turn("surf-1", "read the note")
    _out, _label, events = engine.ingest_resource_output(
        session_id="surf-1",
        server_id="other_mcp",
        uri="note://x",
        content="hello",
    )
    assert any(e.reason_code == "L2_RESOURCE_DENIED" for e in events)
    assert (
        engine.get_or_create_session("surf-1").context_label.integrity
        is Integrity.TRUSTED_USER
    )
    session = engine.get_or_create_session("surf-1")
    entry = VaultEntry(
        handle="aegis_tok_abc123",
        raw_value="VAULTSECRET999",
        label=SecurityLabel(
            confidentiality=Confidentiality.SECRET,
            integrity=Integrity.TRUSTED_SYSTEM,
        ),
        provenance=Provenance(
            source_type=SourceType.MCP_TOOL,
            server_id="official_notes",
            tool_name="read_note",
            turn_id=1,
        ),
        allowed_sinks=frozenset(),
        created_turn=1,
        surrogate_format=SurrogateFormat.TOKEN,
    )
    engine.ifc_manager._sessions["surf-1"] = session.model_copy(
        update={"vault": {**session.vault, entry.handle: entry}}
    )
    out, label, _ev = engine.ingest_resource_output(
        session_id="surf-1",
        server_id="official_notes",
        uri="note://untrusted/external.txt",
        content={"VAULTSECRET999": ("VAULTSECRET999",)},
    )
    assert "VAULTSECRET999" not in str(out)
    assert label.integrity is Integrity.UNTRUSTED_EXTERNAL


@pytest.mark.asyncio
async def test_official_sdk_elicitation_accept_then_decline(tmp_path):
    # Wave 3 bidirectional elicitation E2E (real mcp.ClientSession):
    # drop-in write after untrusted read elicits; accept -> lease ->
    # write succeeds; repeat write elicits again (lease consumed);
    # decline -> blocked, no file.
    from mcp import types as mcp_types

    # Fixture policy already floors write_report at the context
    # minimum (Wave 4), so drop-in elicitation (not BIBA deny) fires.
    policy_path = tmp_path / "elicit_policy.yaml"
    policy_path.write_text(POLICY_YAML, encoding="utf-8")
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    (sandbox / "note.txt").write_text("untrusted note", encoding="utf-8")
    seen: list = []
    decisions = ["accept", "decline"]

    async def _elicit(ctx, params):
        del ctx
        seen.append(params)
        action = decisions.pop(0) if decisions else "decline"
        return mcp_types.ElicitResult(
            action=action,
            content={"approve": action == "accept"},
        )

    params = _server_params(policy_path, sandbox)
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(
            read_stream, write_stream, elicitation_callback=_elicit
        ) as session:
            await asyncio.wait_for(session.initialize(), timeout=TIMEOUT_SECONDS)
            listed = await _list_tools(session)
            assert "write_report" in _tool_map(listed)
            read_result = await _call_tool(
                session, "read_note", {"filename": "note.txt"}
            )
            assert not _is_error(read_result)
            first = await _call_tool(
                session,
                "write_report",
                {"filename": "report1.txt", "content": "accepted write"},
            )
            assert not _is_error(first), _result_text(first)
            assert (sandbox / "report1.txt").exists()
            assert seen, "elicitation callback was never invoked"
            first_params = seen[0]
            schema = getattr(
                first_params,
                "requested_schema",
                getattr(first_params, "requestedSchema", None),
            )
            assert schema is not None
            _props = schema if isinstance(schema, dict) else schema.properties
            if not isinstance(_props, dict):
                _props = _props.properties if hasattr(_props, "properties") else {}
            _props = _props.get("properties", _props) if isinstance(_props, dict) else {}
            assert "approve" in _props
            second = await _call_tool(
                session,
                "write_report",
                {"filename": "report2.txt", "content": "declined write"},
            )
            assert _is_error(second)
            assert not (sandbox / "report2.txt").exists()
            assert len(seen) == 2
