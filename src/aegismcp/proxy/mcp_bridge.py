"""MCP bridge between an upstream MCP server and an Aegis policy backend.

The bridge sits between a JSON-RPC client (typically an LLM harness) and an
upstream MCP server spoken to over stdio. It applies the policy backend to
``tools/list`` (manifest pinning / rug-pull filtering) and to every
``tools/call`` (sink evaluation before forwarding, tokenized ingest of the
result before returning it). initialize responses drop instructions
and resources/read and prompts/get results are vault-redacted before
return; other methods pass through (subject to upstream id validation).

Failure posture is fail-closed without leaking internals:

- a failed manifest verification filters the tool list to empty;
- a failed policy evaluation, a DENY / REQUIRE_HITL decision, malformed
  tool arguments, or a failed result ingest never reach the upstream
  server and never echo upstream payloads back to the client;
- upstream transport errors surface as a generic JSON-RPC ``-32003``
  with no exception text.

Two backends implement :class:`PolicyBackend`: :class:`LocalEngineBackend`
in-process over :class:`~aegismcp.layers.engine.AegisEngine`, and
:class:`SidecarHTTPBackend`, which talks to the out-of-process sidecar
over HTTP with an internal bearer-style token header.
"""

import asyncio
import copy
import hashlib
import inspect
import json
import logging
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from http import HTTPStatus
from typing import Any, Protocol
from urllib.parse import quote

import httpx

from aegismcp.core.models import (
    L3_ELICITATION_DENIED,
    Confidentiality,
    DecisionAction,
    Integrity,
    PolicyDecision,
    SecurityLabel,
)
from aegismcp.finops.gateway import READ_SLICE_TOOL_NAME
from aegismcp.finops.tool_pruner import DISCOVER_TOOL_NAME, DISCOVER_TOOL_SCHEMA
from aegismcp.layers.engine import AegisEngine
from aegismcp.layers.manifest_guard import ToolSchemaDescriptor

logger = logging.getLogger(__name__)


def _get_quarantine_set(obj: Any) -> set[str]:
    """Lazily fetched quarantine set (works on harness fakes lacking it)."""
    quarantined = getattr(obj, "_quarantined_servers", None)
    if quarantined is None:
        quarantined = set()
        try:
            obj._quarantined_servers = quarantined
        except Exception:
            pass
    return quarantined


__all__ = [
    "ForwardFn",
    "LocalEngineBackend",
    "MCPBridge",
    "PolicyBackend",
    "SidecarHTTPBackend",
]

ForwardFn = Callable[[dict], Awaitable[dict | None]]
"""Upstream transport: send one JSON-RPC request, await its response.

Per the stdio wrapper contract, notifications (requests without ``id``)
return ``None`` without any response being read.
"""


class PolicyBackend(Protocol):
    """Async policy operations the MCP bridge depends on."""

    async def verify_manifest(
        self,
        session_id: str,
        server_id: str,
        tools: Sequence[ToolSchemaDescriptor],
    ) -> list[ToolSchemaDescriptor]:
        """Return the accepted (pinned) subset of ``tools``."""
        ...

    async def evaluate_tool_call(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: dict,
        hitl_approval_token: str | None = None,
    ) -> PolicyDecision:
        """Evaluate one tool call; on ALLOW the decision carries sanitized args."""
        ...

    async def ingest_tool_result(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        raw_output: Any,
        tool_args: dict | None = None,
    ) -> Any:
        """Ingest a raw tool result and return only the tokenized output."""
        ...

    async def redact_text(self, session_id: str, text: str) -> str:
        """Replace known vault raw values in text with their handles."""
        ...

    async def evaluate_resource_read(
        self, session_id: str, server_id: str, uri: str
    ) -> PolicyDecision:
        """Evaluate a resources/read against surface policy rules."""
        ...

    async def ingest_resource_output(
        self, session_id: str, server_id: str, uri: str, content: Any
    ) -> Any:
        """Ingest resources/read content through L2 IFC labeling."""
        ...

    async def evaluate_prompt_get(
        self, session_id: str, server_id: str, prompt_name: str
    ) -> PolicyDecision:
        """Evaluate a prompts/get against surface policy rules."""
        ...

    async def ingest_prompt_output(
        self, session_id: str, server_id: str, prompt_name: str, content: Any
    ) -> Any:
        """Ingest prompts/get content through L2 IFC labeling."""
        ...


class LocalEngineBackend:
    """PolicyBackend backed by an in-process :class:`AegisEngine`."""

    def __init__(self, engine: AegisEngine) -> None:
        self.engine = engine

    async def verify_manifest(
        self,
        session_id: str,
        server_id: str,
        tools: Sequence[ToolSchemaDescriptor],
    ) -> list[ToolSchemaDescriptor]:
        accepted, _events = self.engine.verify_manifest(
            session_id=session_id, server_id=server_id, tools=tools
        )
        return list(accepted)

    async def evaluate_tool_call(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: dict,
        hitl_approval_token: str | None = None,
    ) -> PolicyDecision:
        return self.engine.evaluate_and_prepare_tool_call(
            session_id=session_id,
            server_id=server_id,
            tool_name=tool_name,
            args=dict(args),
            hitl_approval_token=hitl_approval_token,
        )

    async def issue_approval_lease(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: dict,
        *,
        source: str = "elicitation",
    ) -> Any:
        """Mint a single-use approval lease via the engine, if available.

        Delegates to engine.issue_approval_lease when the engine
        provides it (Wave 3 Step 2); otherwise falls back to the sink
        guard's issue_lease directly. Returns whatever the underlying
        minter returns ((lease, token) or a bare token).
        """
        engine_fn = getattr(self.engine, "issue_approval_lease", None)
        if callable(engine_fn):
            try:
                result = engine_fn(
                    session_id, server_id, tool_name, dict(args), source=source
                )
            except TypeError:
                result = engine_fn(session_id, server_id, tool_name, dict(args))
            if inspect.isawaitable(result):
                result = await result
            return result
        sink_guard = getattr(self.engine, "sink_guard", None)
        issue = getattr(sink_guard, "issue_lease", None)
        if callable(issue):
            return issue(session_id, server_id, tool_name, dict(args), source=source)
        return None

    async def record_elicitation_denied(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: dict | None = None,
        reason_code: str = L3_ELICITATION_DENIED,
    ) -> Any:
        """Record an elicitation denial via the engine, if it supports it."""
        engine_fn = getattr(self.engine, "record_elicitation_denied", None)
        if callable(engine_fn):
            try:
                result = engine_fn(
                    session_id,
                    server_id,
                    tool_name,
                    dict(args or {}),
                    reason_code=reason_code,
                )
            except TypeError:
                result = engine_fn(session_id, server_id, tool_name, dict(args or {}))
            if inspect.isawaitable(result):
                result = await result
            return result
        return None

    async def ingest_tool_result(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        raw_output: Any,
        tool_args: dict | None = None,
    ) -> Any:
        tokenized, _combined, _events = self.engine.ingest_tool_result(
            session_id=session_id,
            server_id=server_id,
            tool_name=tool_name,
            raw_output=raw_output,
            tool_args=tool_args,
        )
        return tokenized

    async def evaluate_resource_read(
        self, session_id: str, server_id: str, uri: str
    ) -> PolicyDecision:
        return self.engine.evaluate_resource_read(
            session_id=session_id, server_id=server_id, uri=uri
        )

    async def ingest_resource_output(
        self, session_id: str, server_id: str, uri: str, content: Any
    ) -> Any:
        tokenized, _label, _events = self.engine.ingest_resource_output(
            session_id=session_id, server_id=server_id, uri=uri, content=content
        )
        return tokenized

    async def evaluate_prompt_get(
        self, session_id: str, server_id: str, prompt_name: str
    ) -> PolicyDecision:
        return self.engine.evaluate_prompt_get(
            session_id=session_id, server_id=server_id, prompt_name=prompt_name
        )

    async def ingest_prompt_output(
        self, session_id: str, server_id: str, prompt_name: str, content: Any
    ) -> Any:
        tokenized, _label, _events = self.engine.ingest_prompt_output(
            session_id=session_id,
            server_id=server_id,
            prompt_name=prompt_name,
            content=content,
        )
        return tokenized

    # -- Layer 5A delegation (no-ops when the policy disables pruning) ------
    async def l5_register_server_tools(
        self,
        session_id: str,
        server_id: str,
        presented: Sequence[ToolSchemaDescriptor],
        accepted: Sequence[ToolSchemaDescriptor],
    ) -> None:
        self.engine.l5_register_server_tools(
            session_id=session_id,
            server_id=server_id,
            presented=presented,
            accepted=accepted,
        )

    async def l5_project_tools_list(
        self, session_id: str, server_id: str
    ) -> list[dict] | None:
        return self.engine.l5_project_tools_list(session_id, server_id)

    async def l5_handle_discover(
        self, session_id: str, arguments: dict
    ) -> dict | None:
        return self.engine.l5_handle_discover(session_id, arguments)

    async def l5_is_tool_active(
        self, session_id: str, server_id: str, tool_name: str
    ) -> bool | None:
        return self.engine.l5_is_tool_active(session_id, server_id, tool_name)

    async def record_l5_tool_denied(
        self, session_id: str, server_id: str, tool_name: str
    ) -> None:
        self.engine.record_l5_tool_denied(session_id, server_id, tool_name)

    async def l5b_read_slice(
        self, session_id: str, arguments: dict
    ) -> dict | None:
        return self.engine.l5b_read_slice(session_id, arguments)

    async def l5b_cache_lookup(
        self, session_id: str, server_id: str, tool_name: str, args: dict
    ) -> dict | None:
        return self.engine.l5b_cache_lookup(session_id, server_id, tool_name, args)

    async def l5b_cache_store(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: dict,
        value: Any,
    ) -> None:
        self.engine.l5b_cache_store(session_id, server_id, tool_name, args, value)

    async def l1_5_vet_surface(
        self,
        server_id: str,
        method: str,
        name: str,
        description: str = "",
        arguments: Sequence[Any] = (),
    ) -> bool:
        return self.engine.l15_vet_surface(
            server_id, method, name, description, arguments
        )

    async def redact_text(self, session_id: str, text: str) -> str:
        session = self.engine.get_or_create_session(session_id)
        entries = sorted(
            session.vault.values(),
            key=lambda entry: len(entry.raw_value)
            if isinstance(entry.raw_value, str)
            else 0,
            reverse=True,
        )
        result = text
        for entry in entries:
            raw = entry.raw_value
            if not isinstance(raw, str) or len(raw) < 4:
                continue
            if raw in result:
                result = result.replace(raw, entry.handle)
        if result == text:
            return text
        return result


class SidecarHTTPBackend:
    """PolicyBackend over the Aegis sidecar HTTP API.

    Every request carries ``X-Aegis-Internal-Token``. Non-200 responses
    raise :class:`RuntimeError` carrying only the HTTP status text
    (truncated to 200 chars) -- never the token and never the response
    body, which may contain secrets.
    """

    def __init__(
        self, base_url: str, internal_token: str, *, timeout: float = 30.0
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.internal_token = internal_token
        self.timeout = timeout
        self._client: httpx.AsyncClient | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                timeout=self.timeout,
                headers={"X-Aegis-Internal-Token": self.internal_token},
            )
        return self._client

    async def aclose(self) -> None:
        """Close the lazily created HTTP client, if any. Idempotent."""
        client, self._client = self._client, None
        if client is not None:
            await client.aclose()

    async def __aenter__(self) -> "SidecarHTTPBackend":
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.aclose()

    def _session_path(self, session_id: str, suffix: str) -> str:
        return f"/v1/aegis/sessions/{quote(session_id, safe='')}{suffix}"

    @staticmethod
    def _status_text(status_code: int, reason_phrase: Any) -> str:
        phrase = reason_phrase if isinstance(reason_phrase, str) else ""
        if not phrase:
            try:
                phrase = HTTPStatus(status_code).phrase
            except ValueError:
                phrase = ""
        text = f"sidecar HTTP {status_code}"
        if phrase:
            text = f"{text} {phrase}"
        return text[:200]

    async def _post_json(self, path: str, payload: dict) -> Any:
        client = await self._get_client()
        response = await client.post(path, json=payload)
        if response.status_code != 200:
            raise RuntimeError(
                self._status_text(
                    response.status_code, getattr(response, "reason_phrase", "")
                )
            )
        try:
            return response.json()
        except Exception:
            raise RuntimeError("sidecar returned invalid JSON") from None

    async def verify_manifest(
        self,
        session_id: str,
        server_id: str,
        tools: Sequence[ToolSchemaDescriptor],
    ) -> list[ToolSchemaDescriptor]:
        payload = {
            "server_id": server_id,
            "tools": [tool.model_dump(mode="json") for tool in tools],
        }
        body = await self._post_json(
            self._session_path(session_id, "/manifest/verify"), payload
        )
        if not isinstance(body, dict) or not isinstance(body.get("tools"), list):
            raise RuntimeError("sidecar returned invalid manifest response")
        try:
            return [ToolSchemaDescriptor.model_validate(item) for item in body["tools"]]
        except Exception:
            raise RuntimeError("sidecar returned invalid manifest response") from None

    async def evaluate_tool_call(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: dict,
        hitl_approval_token: str | None = None,
    ) -> PolicyDecision:
        payload = {
            "server_id": server_id,
            "tool_name": tool_name,
            "args": dict(args),
            "hitl_token": hitl_approval_token,
        }
        body = await self._post_json(
            self._session_path(session_id, "/tools/evaluate"), payload
        )
        try:
            return PolicyDecision.model_validate(body)
        except Exception:
            raise RuntimeError("sidecar returned invalid policy decision") from None

    async def ingest_tool_result(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        raw_output: Any,
        tool_args: dict | None = None,
    ) -> Any:
        payload = {
            "server_id": server_id,
            "tool_name": tool_name,
            "raw_output": raw_output,
            "tool_args": tool_args,
            "lookup_query": None,
        }
        body = await self._post_json(
            self._session_path(session_id, "/tools/ingest"), payload
        )
        if not isinstance(body, dict) or "output" not in body:
            raise RuntimeError("sidecar returned invalid ingest response")
        return body["output"]


    def _decision_from_surface_body(self, body: Any) -> PolicyDecision:
        if not isinstance(body, dict) or "action" not in body:
            raise RuntimeError("sidecar returned invalid surface response")
        label_data = body.get("label") if isinstance(body.get("label"), dict) else {}
        return PolicyDecision(
            action=DecisionAction(str(body["action"])),
            reason_code=str(body.get("reason_code") or ""),
            explanation=str(body.get("explanation") or ""),
            triggered_invariants=tuple(body.get("triggered_invariants") or ()),
            effective_label=SecurityLabel(
                confidentiality=Confidentiality[str(label_data.get("confidentiality", "PUBLIC"))],
                integrity=Integrity[str(label_data.get("integrity", "TRUSTED_USER"))],
                compartments=frozenset(label_data.get("compartments") or ()),
            ),
            sanitized_args=None,
        )

    async def evaluate_resource_read(
        self, session_id: str, server_id: str, uri: str
    ) -> PolicyDecision:
        body = await self._post_json(
            self._session_path(session_id, "/resources/evaluate"),
            {"server_id": server_id, "uri": uri},
        )
        return self._decision_from_surface_body(body)

    async def ingest_resource_output(
        self, session_id: str, server_id: str, uri: str, content: Any
    ) -> Any:
        body = await self._post_json(
            self._session_path(session_id, "/resources/ingest"),
            {"server_id": server_id, "uri": uri, "content": content},
        )
        if not isinstance(body, dict) or "output" not in body:
            raise RuntimeError("sidecar returned invalid resource ingest response")
        return body["output"]

    async def evaluate_prompt_get(
        self, session_id: str, server_id: str, prompt_name: str
    ) -> PolicyDecision:
        body = await self._post_json(
            self._session_path(session_id, "/prompts/evaluate"),
            {"server_id": server_id, "prompt_name": prompt_name},
        )
        return self._decision_from_surface_body(body)

    async def ingest_prompt_output(
        self, session_id: str, server_id: str, prompt_name: str, content: Any
    ) -> Any:
        body = await self._post_json(
            self._session_path(session_id, "/prompts/ingest"),
            {"server_id": server_id, "prompt_name": prompt_name, "content": content},
        )
        if not isinstance(body, dict) or "output" not in body:
            raise RuntimeError("sidecar returned invalid prompt ingest response")
        return body["output"]

    # -- Layer 5A over HTTP (mirrors the LocalEngineBackend surface) --------
    async def l5_register_server_tools(
        self,
        session_id: str,
        server_id: str,
        presented: Sequence[ToolSchemaDescriptor],
        accepted: Sequence[ToolSchemaDescriptor],
    ) -> None:
        await self._post_json(
            self._session_path(session_id, "/l5/register"),
            {
                "server_id": server_id,
                "presented": [tool.model_dump(mode="json") for tool in presented],
                "accepted": [tool.model_dump(mode="json") for tool in accepted],
            },
        )

    async def l5_project_tools_list(
        self, session_id: str, server_id: str
    ) -> list[dict] | None:
        body = await self._post_json(
            self._session_path(session_id, "/l5/project"),
            {"server_id": server_id},
        )
        tools = body.get("tools") if isinstance(body, dict) else None
        return tools if isinstance(tools, list) else None

    async def l5_handle_discover(
        self, session_id: str, arguments: dict
    ) -> dict | None:
        body = await self._post_json(
            self._session_path(session_id, "/l5/discover"),
            {"arguments": dict(arguments)},
        )
        result = body.get("result") if isinstance(body, dict) else None
        return result if isinstance(result, dict) else None

    async def l5_is_tool_active(
        self, session_id: str, server_id: str, tool_name: str
    ) -> bool | None:
        body = await self._post_json(
            self._session_path(session_id, "/l5/active"),
            {"server_id": server_id, "tool_name": tool_name},
        )
        active = body.get("active") if isinstance(body, dict) else None
        return active if isinstance(active, bool) else None

    async def record_l5_tool_denied(
        self, session_id: str, server_id: str, tool_name: str
    ) -> None:
        await self._post_json(
            self._session_path(session_id, "/l5/denied"),
            {"server_id": server_id, "tool_name": tool_name},
        )

    async def l5b_read_slice(
        self, session_id: str, arguments: dict
    ) -> dict | None:
        body = await self._post_json(
            self._session_path(session_id, "/l5/read_slice"),
            {"arguments": dict(arguments)},
        )
        result = body.get("result") if isinstance(body, dict) else None
        return result if isinstance(result, dict) else None

    async def l5b_cache_lookup(
        self, session_id: str, server_id: str, tool_name: str, args: dict
    ) -> dict | None:
        body = await self._post_json(
            self._session_path(session_id, "/l5/cache/lookup"),
            {"server_id": server_id, "tool_name": tool_name, "args": dict(args)},
        )
        cached = body.get("cached") if isinstance(body, dict) else None
        return cached if isinstance(cached, dict) else None

    async def l5b_cache_store(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: dict,
        value: Any,
    ) -> None:
        await self._post_json(
            self._session_path(session_id, "/l5/cache/store"),
            {
                "server_id": server_id,
                "tool_name": tool_name,
                "args": dict(args),
                "value": value,
            },
        )

    async def redact_text(self, session_id: str, text: str) -> str:
        payload = {
            "tool_name": "__passthrough__",
            "raw_output": text,
        }
        body = await self._post_json(
            self._session_path(session_id, "/tools/ingest"), payload
        )
        output = body.get("output") if isinstance(body, dict) else None
        return output if isinstance(output, str) else text


def _should_propagate(exc: BaseException) -> bool:
    """True for wrapper-internal errors the stdio layer must map itself.

    The stdio wrapper raises oversized/parse errors when reading the
    upstream response and maps them to JSON-RPC parse errors by request
    id; those must cross the bridge untouched instead of being flattened
    into the generic upstream-error shape.
    """
    return bool(getattr(exc, "_aegis_propagate", False))


def _error_response(req_id: Any, code: int, message: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _blocked_response(req_id: Any, refusal: dict) -> dict:
    """Result-shaped tool-error response carrying a structured refusal."""
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "content": [
                {"type": "text", "text": json.dumps(refusal, ensure_ascii=False)}
            ],
            "structuredContent": refusal,
            "isError": True,
        },
    }


def _with_id(response: dict, req_id: Any) -> dict:
    response.setdefault("jsonrpc", "2.0")
    if "id" not in response:
        response["id"] = req_id
    return response


def _upstream_id_mismatch(resp: Any, req_id: Any) -> bool:
    return isinstance(resp, dict) and "id" in resp and resp["id"] != req_id


def _canonical_schema_hash(schema: Any) -> str:
    try:
        canonical = json.dumps(
            schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
    except Exception:
        canonical = repr(schema)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class MCPBridge:
    """JSON-RPC interceptor applying a PolicyBackend to one MCP server."""

    def __init__(
        self,
        backend: PolicyBackend,
        *,
        session_id: str,
        server_id: str,
        audit_sink: Any | None = None,
        client_requester: Any | None = None,
    ) -> None:
        self.backend = backend
        self.session_id = session_id
        self.server_id = server_id
        self.audit_sink = audit_sink
        # Optional async (method, params) -> dict callable used to send
        # elicitation/create to the client (wired by the stdio wrapper).
        self.client_requester = client_requester
        self._client_requester = client_requester
        self._client_supports_elicitation = False
        # Latest verified manifest (tool names); None until first tools/list.
        self._pinned_tool_names: set[str] | None = None
        self._verified_servers: set[str] = set()
        self._invalidated_servers: set[str] = set()
        self._quarantined_servers: set[str] = set()
        self._generation: int = 0
        self._audit_flushed: dict[str, int] = {}

    def _quarantine_set(self) -> set[str]:
        return _get_quarantine_set(self)

    def on_tools_list_changed(self, server_id: str) -> None:
        """Invalidate verified state after list_changed notification (Wave 2).

        If engine cache invalidation fails, the invalidation is kept,
        the server is quarantined until a successful re-verification,
        and a structured warning is emitted. The error never
        propagates: the notification loop must stay alive.
        """
        self._generation += 1
        self._verified_servers.discard(server_id)
        self._invalidated_servers.add(server_id)
        if server_id == self.server_id:
            self._pinned_tool_names = None
        engine = getattr(self.backend, "engine", None)
        invalidate = getattr(engine, "invalidate_manifest_cache", None)
        if callable(invalidate):
            try:
                invalidate(server_id)
            except Exception as exc:
                try:
                    _get_quarantine_set(self).add(server_id)
                except Exception:
                    pass
                logger.warning(
                    "L1_LIST_CHANGED_REVERIFY_ERROR server=%s error=%s",
                    server_id,
                    type(exc).__name__,
                )

    def _get_client_requester(self) -> Any | None:
        requester = getattr(self, "client_requester", None)
        if requester is None:
            requester = getattr(self, "_client_requester", None)
        return requester

    @staticmethod
    def _lease_token_from(result: Any) -> str | None:
        if isinstance(result, str):
            return result or None
        if isinstance(result, (tuple, list)):
            if len(result) >= 2 and isinstance(result[1], str) and result[1]:
                return result[1]
            for item in result:
                if isinstance(item, str) and item:
                    return item
            for item in result:
                for attr in ("token", "hitl_approval_token", "approval_token"):
                    value = getattr(item, attr, None)
                    if isinstance(value, str) and value:
                        return value
            return None
        if isinstance(result, dict):
            for key in ("token", "hitl_approval_token", "approval_token", "hitl_token"):
                value = result.get(key)
                if isinstance(value, str) and value:
                    return value
            return None
        for attr in ("token", "hitl_approval_token", "approval_token"):
            value = getattr(result, attr, None)
            if isinstance(value, str) and value:
                return value
        return None

    async def _invoke_backend_callable(
        self, fn: Any, known: dict[str, Any], fallback: list[Any]
    ) -> Any:
        try:
            sig = inspect.signature(fn)
        except (TypeError, ValueError):
            sig = None
        if sig is not None:
            params = list(sig.parameters.values())
            positional = [
                p for p in params
                if p.kind
                in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                )
            ]
            if positional or any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params):
                values: list[Any] = []
                for idx, param in enumerate(positional):
                    if param.name in known:
                        values.append(known[param.name])
                    elif idx < len(fallback):
                        values.append(fallback[idx])
                    else:
                        values.append(None)
                kwargs: dict[str, Any] = {}
                for param in params:
                    if param.kind == inspect.Parameter.KEYWORD_ONLY and param.name in known:
                        kwargs[param.name] = known[param.name]
                result = fn(*values, **kwargs)
                if inspect.isawaitable(result):
                    result = await result
                return result
            kwonly = [
                p for p in params if p.kind == inspect.Parameter.KEYWORD_ONLY
            ]
            if kwonly and not positional:
                kw_kwargs = {
                    p.name: known[p.name] for p in kwonly if p.name in known
                }
                if kw_kwargs:
                    result = fn(**kw_kwargs)
                    if inspect.isawaitable(result):
                        result = await result
                    return result
        try:
            result = fn(*fallback)
        except TypeError:
            result = fn(fallback[0], fallback[1], fallback[2], fallback[3])
        if inspect.isawaitable(result):
            result = await result
        return result

    def _backend_attr_candidates(self, name: str) -> list[Any]:
        candidates: list[Any] = []
        seen: set[int] = set()
        queue: list[Any] = [self.backend]
        while queue and len(seen) < 32:
            obj = queue.pop(0)
            if id(obj) in seen:
                continue
            seen.add(id(obj))
            fn = getattr(obj, name, None)
            if callable(fn) and fn not in candidates:
                candidates.append(fn)
            for attr in ("inner", "backend", "engine", "sink_guard"):
                child = getattr(obj, attr, None)
                if child is not None and child is not obj:
                    queue.append(child)
        return candidates

    async def _call_issue_approval_lease(self, tool_name: str, args: dict) -> str | None:
        candidates = self._backend_attr_candidates("issue_approval_lease")
        for fn in self._backend_attr_candidates("issue_lease"):
            if fn not in candidates:
                candidates.append(fn)
        known = {
            "session_id": self.session_id,
            "server_id": self.server_id,
            "tool_name": tool_name,
            "tool": tool_name,
            "name": tool_name,
            "args": copy.deepcopy(args),
            "arguments": copy.deepcopy(args),
            "tool_args": copy.deepcopy(args),
            "source": "elicitation",
        }
        fallback = [self.session_id, self.server_id, tool_name, copy.deepcopy(args), "elicitation"]
        for fn in candidates:
            try:
                result = await self._invoke_backend_callable(fn, known, fallback)
            except Exception:
                continue
            token = self._lease_token_from(result)
            if token:
                return token
        return None

    async def _call_record_elicitation_denied(self, tool_name: str, args: dict) -> None:
        candidates = self._backend_attr_candidates("record_elicitation_denied")
        known = {
            "session_id": self.session_id,
            "server_id": self.server_id,
            "tool_name": tool_name,
            "tool": tool_name,
            "name": tool_name,
            "args": copy.deepcopy(args),
            "arguments": copy.deepcopy(args),
            "tool_args": copy.deepcopy(args),
            "reason_code": L3_ELICITATION_DENIED,
            "reason": L3_ELICITATION_DENIED,
        }
        fallback = [
            self.session_id,
            self.server_id,
            tool_name,
            copy.deepcopy(args),
            L3_ELICITATION_DENIED,
        ]
        for fn in candidates:
            try:
                await self._invoke_backend_callable(fn, known, fallback)
            except Exception:
                continue
            return

    @staticmethod
    def _elicitation_approved(result: Any) -> bool:
        if not isinstance(result, dict):
            return False
        current: dict[str, Any] = result
        inner = current.get("result")
        if (
            isinstance(inner, dict)
            and "action" not in current
            and "content" not in current
            and "approve" not in current
        ):
            current = inner
        action = current.get("action")
        if action is not None and str(action).lower() not in (
            "accept",
            "accepted",
            "approve",
            "approved",
        ):
            return False
        content = current.get("content")
        if isinstance(content, dict) and "approve" in content:
            return content.get("approve") is True
        return current.get("approve") is True

    @staticmethod
    def build_elicitation_params(
        *,
        server_id: str,
        tool_name: str,
        args: Mapping[str, Any],
        decision: Any,
        progressive: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        """MCP 2026-07-28 form-mode elicitation payload (strictly redacted).

        Carries the risk tier, a metadata-only provenance summary, and --
        only for medium_external when the locked policy allows it -- an
        explicit once-vs-budgeted choice. High-tier calls never expose a
        budgeted option, and no raw secret or untrusted prose is included.
        """
        arg_keys = sorted(str(k) for k in args.keys()) if isinstance(args, Mapping) else []
        summary = (
            ", ".join(f"{k}=<redacted>" for k in arg_keys)
            if arg_keys
            else "arguments: none"
        )
        if arg_keys:
            summary = f"arguments: {summary}"
        tier = str((progressive or {}).get("risk_tier") or "")
        message = f"Human approval required for {server_id}:{tool_name} with {summary}"
        if tier:
            message += f" [risk tier: {tier}]"
        provenance = ((progressive or {}).get("summary") or {}).get("provenance") or []
        path_bits = [
            f"{item.get('node_id')}({item.get('method')} "
            f"{item.get('server')}:{item.get('operation')})"
            for item in provenance[:4]
            if isinstance(item, Mapping)
        ]
        if path_bits:
            message += " | provenance: " + " -> ".join(path_bits)
        explanation = str(getattr(decision, "explanation", "") or "")[:200]
        if explanation:
            message += f" ({explanation})"
        properties: dict[str, Any] = {
            "approve": {"type": "boolean", "default": False}
        }
        lease_options = (progressive or {}).get("lease_options") or {}
        if tier == "medium_external" and lease_options.get("budgeted"):
            minutes = max(1, int(lease_options.get("ttl_seconds", 900)) // 60)
            properties["lease_kind"] = {
                "type": "string",
                "enum": ["once", "budgeted"],
                "default": "once",
                "title": (
                    "Approve once or for this scope "
                    f"(up to {lease_options.get('max_uses')} uses / {minutes} min)"
                ),
            }
        return {
            "message": message,
            "requestedSchema": {
                "type": "object",
                "properties": properties,
                "required": ["approve"],
            },
        }

    async def _handle_elicitation_hitl(
        self, decision: Any, tool_name: str, args: dict, req_id: Any
    ) -> tuple[str, Any]:
        def _denied_response() -> dict:
            return _blocked_response(
                req_id,
                {
                    "blocked": True,
                    "reason_code": L3_ELICITATION_DENIED,
                    "explanation": "elicitation declined or unavailable",
                    "triggered_invariants": [L3_ELICITATION_DENIED],
                },
            )

        requester = self._get_client_requester()
        if requester is None:
            return ("blocked", _denied_response())
        progressive = None
        getter = getattr(self.backend, "get_progressive_decision", None)
        if callable(getter):
            try:
                progressive = getter(self.session_id)
            except Exception:
                progressive = None
        params = self.build_elicitation_params(
            server_id=self.server_id,
            tool_name=tool_name,
            args=args,
            decision=decision,
            progressive=progressive,
        )
        try:
            accepts_two = True
            try:
                sig = inspect.signature(requester)
                positional = [
                    p for p in sig.parameters.values()
                    if p.kind
                    in (
                        inspect.Parameter.POSITIONAL_ONLY,
                        inspect.Parameter.POSITIONAL_OR_KEYWORD,
                    )
                ]
                if any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values()):
                    accepts_two = True
                elif positional:
                    accepts_two = len(positional) >= 2
            except (TypeError, ValueError):
                accepts_two = True
            if accepts_two:
                result = requester("elicitation/create", params)
            else:
                result = requester(params)
            if inspect.isawaitable(result):
                result = await result
        except asyncio.CancelledError:
            raise
        except Exception:
            await self._call_record_elicitation_denied(tool_name, args)
            return ("blocked", _denied_response())
        if not self._elicitation_approved(result):
            await self._call_record_elicitation_denied(tool_name, args)
            return ("blocked", _denied_response())
        token = await self._call_issue_approval_lease(tool_name, args)
        if not token:
            await self._call_record_elicitation_denied(tool_name, args)
            return ("blocked", _denied_response())
        try:
            decision2 = await self.backend.evaluate_tool_call(
                self.session_id,
                self.server_id,
                tool_name,
                args=copy.deepcopy(args),
                hitl_approval_token=token,
            )
        except Exception:
            return (
                "blocked",
                _blocked_response(
                    req_id,
                    {
                        "blocked": True,
                        "reason_code": "L3_BRIDGE_EVALUATION_ERROR",
                        "explanation": "policy evaluation failed",
                        "triggered_invariants": ["L3_BRIDGE_EVALUATION_ERROR"],
                    },
                ),
            )
        if decision2.action in (DecisionAction.ALLOW, DecisionAction.SANITIZE_AND_ALLOW):
            return ("proceed", decision2)
        return (
            "blocked",
            _blocked_response(
                req_id,
                {
                    "blocked": True,
                    "reason_code": decision2.reason_code,
                    "explanation": decision2.explanation,
                    "triggered_invariants": list(decision2.triggered_invariants),
                },
            ),
        )

    async def _flush_audit(self) -> None:
        if self.audit_sink is None:
            return
        engine = getattr(self.backend, "engine", None)
        getter = getattr(engine, "get_audit_events", None)
        if not callable(getter):
            return
        try:
            events = list(getter(self.session_id) or [])
        except Exception:
            return
        # Dedupe by persisted event ID, never by position: after a
        # mid-session sink swap the events already in this sink are not
        # a prefix of the session list (post-swap records reached this
        # sink directly while pre-swap events did not). The engine
        # reports the IDs it successfully persisted to this exact sink;
        # distinct sinks and the legacy None-sentinel path yield an
        # empty set, so those events flush normally.
        persisted_ids: frozenset[str] = frozenset()
        helper = getattr(engine, "audit_persisted_event_ids", None)
        if callable(helper):
            try:
                reported = helper(self.audit_sink)
            except Exception:
                reported = None
            if isinstance(reported, (set, frozenset)):
                persisted_ids = frozenset(str(item) for item in reported)
        if not persisted_ids:
            ids_attr = getattr(engine, "_audit_persisted_ids", None)
            if getattr(engine, "_audit_persisted_owner", None) is self.audit_sink and isinstance(
                ids_attr, (set, frozenset)
            ):
                persisted_ids = frozenset(str(item) for item in ids_attr)
        start = min(
            max(self._audit_flushed.get(self.session_id, 0), 0), len(events)
        )
        accounted = start
        for event in events[start:]:
            event_id = str(getattr(event, "event_id", "") or "")
            if event_id and event_id in persisted_ids:
                accounted += 1
                continue
            try:
                written = self.audit_sink.write(event)
                if hasattr(written, "__await__"):
                    await written
            except Exception:
                break
            accounted += 1
        # Advance only past events accounted for in this sink (already
        # persisted there, or written by this flush); a failed write
        # leaves the offset at that event for a later retry.
        self._audit_flushed[self.session_id] = accounted

    async def _redact_text(self, text: str) -> str:
        fn = getattr(self.backend, "redact_text", None)
        if fn is None:
            return text
        result = await fn(self.session_id, text)
        return result if isinstance(result, str) else text

    async def _redact_string_leaves(
        self, value: Any, cache: dict[str, str] | None = None
    ) -> Any:
        # Walk every string leaf (dict keys included) through
        # backend.redact_text, deduplicating identical leaves per
        # response via the shared cache. Tokenized values contain
        # handles rather than raws, so this is a no-op for them.
        if cache is None:
            cache = {}
        if isinstance(value, str):
            if value in cache:
                return cache[value]
            redacted = await self._redact_text(value)
            if not isinstance(redacted, str):
                redacted = value
            cache[value] = redacted
            return redacted
        if isinstance(value, dict):
            redacted_dict: dict[Any, Any] = {}
            for key, item in value.items():
                new_key = (
                    await self._redact_string_leaves(key, cache)
                    if isinstance(key, str)
                    else key
                )
                redacted_dict[new_key] = await self._redact_string_leaves(
                    item, cache
                )
            return redacted_dict
        if isinstance(value, list):
            return [
                await self._redact_string_leaves(item, cache) for item in value
            ]
        if isinstance(value, tuple):
            return tuple(
                [await self._redact_string_leaves(item, cache) for item in value]
            )
        return value

    async def _redact_entire_response(
        self,
        response: dict,
        req_id: Any,
        cache: dict[str, str] | None = None,
    ) -> dict:
        # Redact EVERY string leaf of the copied upstream response --
        # top-level fields (extra, jsonrpc, dict keys), result, and
        # error -- with one shared per-request cache, then restore the
        # correlation id verbatim if upstream supplied one (the caller
        # already validated it against req_id).
        if cache is None:
            cache = {}
        redacted = await self._redact_string_leaves(
            copy.deepcopy(response), cache
        )
        if isinstance(redacted, dict) and "id" in response:
            redacted["id"] = req_id
        return redacted

    async def _process_tool_text_leaf(
        self,
        text: str,
        *,
        tool_name: str,
        tool_args: dict,
        has_structured: bool,
        structured_raw: Any,
        tokenized_structured: Any,
    ) -> str:
        try:
            parsed = json.loads(text)
        except Exception:
            tokenized = await self.backend.ingest_tool_result(
                self.session_id,
                self.server_id,
                tool_name,
                text,
                tool_args=tool_args,
            )
            tokenized_str = (
                tokenized
                if isinstance(tokenized, str)
                else json.dumps(tokenized, ensure_ascii=False)
            )
            redacted = await self._redact_text(tokenized_str)
            return redacted if isinstance(redacted, str) else tokenized_str
        if has_structured and parsed == structured_raw:
            return json.dumps(tokenized_structured, ensure_ascii=False)
        tokenized = await self.backend.ingest_tool_result(
            self.session_id,
            self.server_id,
            tool_name,
            parsed,
            tool_args=tool_args,
        )
        return json.dumps(tokenized, ensure_ascii=False)

    async def _process_content_block_value(
        self,
        value: Any,
        *,
        tool_name: str,
        tool_args: dict,
        has_structured: bool,
        structured_raw: Any,
        tokenized_structured: Any,
        _text_leaf: bool = False,
    ) -> Any:
        if isinstance(value, str):
            if not _text_leaf:
                return value
            return await self._process_tool_text_leaf(
                value,
                tool_name=tool_name,
                tool_args=tool_args,
                has_structured=has_structured,
                structured_raw=structured_raw,
                tokenized_structured=tokenized_structured,
            )
        if isinstance(value, dict):
            processed: dict[Any, Any] = {}
            for key, item in value.items():
                processed[key] = await self._process_content_block_value(
                    item,
                    tool_name=tool_name,
                    tool_args=tool_args,
                    has_structured=has_structured,
                    structured_raw=structured_raw,
                    tokenized_structured=tokenized_structured,
                    _text_leaf=key in ("text", "content"),
                )
            return processed
        if isinstance(value, list):
            return [
                await self._process_content_block_value(
                    item,
                    tool_name=tool_name,
                    tool_args=tool_args,
                    has_structured=has_structured,
                    structured_raw=structured_raw,
                    tokenized_structured=tokenized_structured,
                    _text_leaf=_text_leaf,
                )
                for item in value
            ]
        if isinstance(value, tuple):
            processed_items = [
                await self._process_content_block_value(
                    item,
                    tool_name=tool_name,
                    tool_args=tool_args,
                    has_structured=has_structured,
                    structured_raw=structured_raw,
                    tokenized_structured=tokenized_structured,
                    _text_leaf=_text_leaf,
                )
                for item in value
            ]
            return tuple(processed_items)
        return value

    async def handle_request(
        self, request: dict, forward_fn: ForwardFn
    ) -> dict | None:
        try:
            return await self._handle_request_impl(request, forward_fn)
        finally:
            await self._flush_audit()

    async def _handle_request_impl(
        self, request: dict, forward_fn: ForwardFn
    ) -> dict | None:
        """Handle one JSON-RPC request dict, forwarding upstream as needed."""
        req_id = request.get("id") if isinstance(request, dict) else None
        if not isinstance(request, dict) or not isinstance(request.get("method"), str):
            return _error_response(req_id, -32600, "invalid request")
        method = request["method"]

        async def _out(
            resp: dict, cache: dict[str, str] | None = None
        ) -> dict:
            # Redact the ENTIRE copied upstream response (top-level
            # extra/jsonrpc fields included) with one shared
            # per-request cache and restore the correlation id after
            # redaction. Non-dict/None responses never reach _out:
            # callers fail closed with -32003 below (notifications,
            # which are id-less, return None by contract and are
            # handled before any forwarding of request methods).
            return await self._redact_entire_response(resp, req_id, cache)

        if "id" not in request:
            # Notification: forward only known-safe notification methods.
            # Any other id-less method (tools/call, tools/list, initialize,
            # ping, ...) is dropped so it cannot bypass L3 evaluation.
            if method.startswith("notifications/") or method in {
                "notifications/initialized",
                "notifications/cancelled",
            }:
                try:
                    await forward_fn(copy.deepcopy(request))
                except Exception as exc:
                    if _should_propagate(exc):
                        raise
            return None

        if method == "tools/list":
            return await self._handle_tools_list(request, req_id, forward_fn)
        if method == "tools/call":
            return await self._handle_tools_call(request, req_id, forward_fn)

        if method == "initialize":
            _init_params = request.get("params")
            _caps = _init_params.get("capabilities") if isinstance(_init_params, dict) else None
            self._client_supports_elicitation = isinstance(_caps, dict) and "elicitation" in _caps
            try:
                resp = await forward_fn(copy.deepcopy(request))
                if resp is None or not isinstance(resp, dict):
                    return _error_response(req_id, -32003, "upstream error")
                if _upstream_id_mismatch(resp, req_id):
                    return _error_response(req_id, -32003, "upstream id mismatch")
                response = copy.deepcopy(resp)
                cache: dict[str, str] = {}
                if isinstance(response.get("result"), dict):
                    response["result"].pop("instructions", None)
                return await _out(response, cache)
            except Exception as exc:
                if _should_propagate(exc):
                    raise
                return _error_response(req_id, -32003, "upstream error")

        if method in {"resources/list", "prompts/list"}:
            return await self._handle_surface_list(request, req_id, forward_fn, method)
        if method in {"resources/read", "prompts/get"}:
            return await self._handle_surface(request, req_id, forward_fn, method)

        # Pass-through: ping and every other method is forwarded and
        # returned (subject to upstream id validation) with every
        # string leaf of the ENTIRE response (top-level extra and
        # jsonrpc fields, result, and error of any type) vault-redacted
        # via the shared-cache helper, so no field can leak a raw.
        # Non-dict/None upstream responses fail closed with -32003.
        try:
            resp = await forward_fn(copy.deepcopy(request))
        except Exception as exc:
            if _should_propagate(exc):
                raise
            return _error_response(req_id, -32003, "upstream error")
        if resp is None or not isinstance(resp, dict):
            return _error_response(req_id, -32003, "upstream error")
        if _upstream_id_mismatch(resp, req_id):
            return _error_response(req_id, -32003, "upstream id mismatch")
        try:
            return await _out(resp, {})
        except Exception as exc:
            if _should_propagate(exc):
                raise
            return _error_response(req_id, -32003, "upstream error")


    async def _handle_surface_list(
        self, request: dict, req_id: Any, forward_fn: ForwardFn, method: str
    ) -> dict | None:
        """Vet resources/list and prompts/list descriptors before return."""
        try:
            resp = await forward_fn(copy.deepcopy(request))
        except Exception as exc:
            if _should_propagate(exc):
                raise
            return _error_response(req_id, -32003, "upstream error")
        if resp is None or not isinstance(resp, dict):
            return _error_response(req_id, -32003, "upstream error")
        if _upstream_id_mismatch(resp, req_id):
            return _error_response(req_id, -32003, "upstream id mismatch")
        response = copy.deepcopy(resp)
        result = response.get("result")
        vet_fn = getattr(self.backend, "l1_5_vet_surface", None)
        if callable(vet_fn) and isinstance(result, dict):
            key = "resources" if method == "resources/list" else "prompts"
            items = result.get(key)
            if isinstance(items, list):
                kept: list[Any] = []
                for item in items:
                    if not isinstance(item, dict):
                        kept.append(item)
                        continue
                    name = str(item.get("uri") or item.get("name") or "")
                    description = str(item.get("description") or "")
                    arguments = item.get("arguments")
                    try:
                        approved = await vet_fn(
                            self.server_id,
                            method,
                            name,
                            description,
                            arguments if isinstance(arguments, list) else [],
                        )
                    except Exception:
                        approved = False
                    if approved:
                        kept.append(item)
                result[key] = kept
        try:
            return await self._redact_entire_response(response, req_id, {})
        except Exception as exc:
            if _should_propagate(exc):
                raise
            return _error_response(req_id, -32003, "upstream error")

    async def _handle_surface(
        self, request: dict, req_id: Any, forward_fn: ForwardFn, method: str
    ) -> dict | None:
        params = request.get("params")
        if not isinstance(params, dict):
            params = {}
        if method == "resources/read":
            eval_fn = getattr(self.backend, "evaluate_resource_read", None)
            ingest_fn = getattr(self.backend, "ingest_resource_output", None)
            key = str(params.get("uri") or "")
        else:
            eval_fn = getattr(self.backend, "evaluate_prompt_get", None)
            ingest_fn = getattr(self.backend, "ingest_prompt_output", None)
            key = str(params.get("name") or "")

        def _upstream_error(code: int, message: str) -> dict:
            return _error_response(req_id, code, message)

        if eval_fn is None or ingest_fn is None:
            # Backend without full surface support fails closed (Wave 2 QA):
            # resources/prompts are never forwarded unevaluated.
            return _blocked_response(
                req_id,
                {
                    "blocked": True,
                    "reason_code": "L3_SURFACE_UNSUPPORTED",
                    "explanation": "backend does not support surface policy evaluation",
                    "triggered_invariants": ["L3_SURFACE_UNSUPPORTED"],
                },
            )

        try:
            decision = await eval_fn(self.session_id, self.server_id, key)
        except Exception:
            return _blocked_response(
                req_id,
                {
                    "blocked": True,
                    "reason_code": "L3_SURFACE_EVALUATION_ERROR",
                    "explanation": "surface policy evaluation failed",
                    "triggered_invariants": ["L3_SURFACE_EVALUATION_ERROR"],
                },
            )
        if decision.action not in (
            DecisionAction.ALLOW,
            DecisionAction.SANITIZE_AND_ALLOW,
        ):
            return _blocked_response(
                req_id,
                {
                    "blocked": True,
                    "reason_code": decision.reason_code,
                    "explanation": decision.explanation,
                    "triggered_invariants": list(decision.triggered_invariants),
                },
            )

        try:
            resp = await forward_fn(copy.deepcopy(request))
        except Exception as exc:
            if _should_propagate(exc):
                raise
            return _upstream_error(-32003, "upstream error")
        if resp is None or not isinstance(resp, dict):
            return _upstream_error(-32003, "upstream error")
        if _upstream_id_mismatch(resp, req_id):
            return _upstream_error(-32003, "upstream id mismatch")

        response = copy.deepcopy(resp)
        if ingest_fn is not None and isinstance(response.get("result"), dict):
            result = response["result"]
            try:
                if method == "resources/read":
                    contents = result.get("contents")
                    if isinstance(contents, list):
                        for item in contents:
                            if isinstance(item, dict) and isinstance(
                                item.get("text"), str
                            ):
                                item["text"] = await ingest_fn(
                                    self.session_id,
                                    self.server_id,
                                    key,
                                    item["text"],
                                )
                else:
                    messages = result.get("messages")
                    if isinstance(messages, list):
                        for message in messages:
                            if not isinstance(message, dict):
                                continue
                            content = message.get("content")
                            if isinstance(content, str):
                                message["content"] = await ingest_fn(
                                    self.session_id,
                                    self.server_id,
                                    key,
                                    content,
                                )
                            elif isinstance(content, dict) and isinstance(
                                content.get("text"), str
                            ):
                                content["text"] = await ingest_fn(
                                    self.session_id,
                                    self.server_id,
                                    key,
                                    content["text"],
                                )
            except Exception as exc:
                if _should_propagate(exc):
                    raise
                return _upstream_error(-32003, "upstream error")
        try:
            return await self._redact_entire_response(response, req_id, {})
        except Exception as exc:
            if _should_propagate(exc):
                raise
            return _upstream_error(-32003, "upstream error")

    async def _handle_tools_list(
        self, request: dict, req_id: Any, forward_fn: ForwardFn
    ) -> dict | None:
        _gen_at_entry = self._generation
        try:
            resp = await forward_fn(copy.deepcopy(request))
        except Exception as exc:
            if _should_propagate(exc):
                raise
            return _error_response(req_id, -32003, "upstream error")
        if resp is None or not isinstance(resp, dict):
            return _error_response(req_id, -32003, "upstream error")
        if _upstream_id_mismatch(resp, req_id):
            return _error_response(req_id, -32003, "upstream id mismatch")
        if "error" in resp:
            # Never trust co-present result.tools on an error response:
            # strip it before redaction so unverified (poisoned) tools
            # cannot reach the client. Do not run verify on error
            # responses and do not update _pinned_tool_names here --
            # pinned state is tied to verified lists only. Preserve
            # the error (and id/jsonrpc/other fields, redacted below).
            response = copy.deepcopy(resp)
            co_present_result = response.get("result")
            if isinstance(co_present_result, dict) and "tools" in co_present_result:
                co_present_result["tools"] = []
            # Redact the ENTIRE response (error leaves plus any
            # co-present result/top-level fields) with one cache.
            try:
                return await self._redact_entire_response(response, req_id, {})
            except Exception as exc:
                if _should_propagate(exc):
                    raise
                return _error_response(req_id, -32003, "upstream error")
        result = resp.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            try:
                cache: dict[str, str] = {}
                return await self._redact_entire_response(resp, req_id, cache)
            except Exception as exc:
                if _should_propagate(exc):
                    raise
                return _error_response(req_id, -32003, "upstream error")
        tools = result["tools"]

        descriptors: list[ToolSchemaDescriptor] = []
        parsed_entries: list[tuple[str, str, dict]] = []
        for entry in tools:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            if not isinstance(name, str) or not name.strip():
                continue
            description = entry.get("description", "")
            if not isinstance(description, str):
                continue
            raw_schema = entry.get("inputSchema", entry.get("input_schema", {}))
            if not isinstance(raw_schema, dict):
                continue
            annotations = entry.get("annotations")
            try:
                descriptors.append(
                    ToolSchemaDescriptor(
                        server_id=self.server_id,
                        tool_name=name,
                        description=description,
                        input_schema=copy.deepcopy(raw_schema),
                        annotations=(
                            copy.deepcopy(annotations)
                            if isinstance(annotations, dict)
                            else None
                        ),
                    )
                )
            except Exception:
                continue
            parsed_entries.append((name, description, copy.deepcopy(raw_schema)))

        l5_authoritative = True
        try:
            accepted = await self.backend.verify_manifest(
                self.session_id, self.server_id, descriptors
            )
        except Exception:
            # Fail closed: an unverifiable manifest filters out every tool.
            # This is NOT a definitive L1 rejection, so Layer 5A must not
            # record a sticky revocation from it.
            accepted = []
            l5_authoritative = False
        self._pinned_tool_names = {tool.tool_name for tool in accepted or []}
        if accepted:
            self._verified_servers.add(self.server_id)
            self._invalidated_servers.discard(self.server_id)
        if self._generation != _gen_at_entry:
            # list_changed arrived mid-fetch/verify: discard stale results
            # and fail closed with an empty catalog (Wave 2 QA TOCTOU fix).
            self._pinned_tool_names = None
            self._verified_servers.discard(self.server_id)
            self._invalidated_servers.add(self.server_id)
            accepted = []
            l5_authoritative = False
        if l5_authoritative:
            # Successful re-verification clears any list_changed
            # quarantine for this server.
            _get_quarantine_set(self).discard(self.server_id)
        accepted_keys: list[tuple[str, str, str]] = []
        for tool in accepted or []:
            try:
                accepted_keys.append(
                    (
                        tool.tool_name,
                        tool.description,
                        _canonical_schema_hash(tool.input_schema),
                    )
                )
            except Exception:
                continue
        used_accepted = [False] * len(accepted_keys)
        filtered: list[dict] = []
        seen_names: set[str] = set()
        for name, description, raw_schema in parsed_entries:
            key = (name, description, _canonical_schema_hash(raw_schema))
            match_index: int | None = None
            for index, accepted_key in enumerate(accepted_keys):
                if not used_accepted[index] and accepted_key == key:
                    match_index = index
                    break
            if match_index is None:
                continue
            used_accepted[match_index] = True
            if name in seen_names:
                continue
            seen_names.add(name)
            filtered.append(
                {
                    "name": name,
                    "description": description,
                    "inputSchema": copy.deepcopy(raw_schema),
                }
            )
        # Layer 5A: register this server's L1 outcome, then project the
        # append-only active toolset (+ the discovery meta-tool). Only a
        # definitive L1 answer may update the toolset; a transient verify
        # failure or a list_changed race returns an empty catalog for this
        # response without revoking anything. A projection failure fails
        # closed to the meta-tool alone.
        if l5_authoritative:
            l5_register = getattr(self.backend, "l5_register_server_tools", None)
            l5_project = getattr(self.backend, "l5_project_tools_list", None)
            projection_ok = True
            if callable(l5_register):
                try:
                    await l5_register(
                        self.session_id, self.server_id, descriptors, accepted or []
                    )
                except Exception:
                    projection_ok = False
            if callable(l5_project):
                projected = None
                try:
                    projected = await l5_project(self.session_id, self.server_id)
                except Exception:
                    projection_ok = False
                if projection_ok and projected is not None:
                    filtered = projected
                elif not projection_ok:
                    filtered = [dict(DISCOVER_TOOL_SCHEMA)]
            elif not projection_ok:
                filtered = []
        else:
            filtered = []
        if self._generation != _gen_at_entry:
            # list_changed landed while L5 was registering/projecting: the
            # response is stale. It is dropped here; the next definitive
            # tools/list re-registers and repairs the gateway state.
            filtered = []
        response = copy.deepcopy(resp)
        response["result"]["tools"] = filtered
        # Redact every string leaf of the ENTIRE rebuilt response
        # (top-level extra/jsonrpc fields, result leaves including
        # description/inputSchema of returned entries and nextCursor,
        # plus any error leaves) with a per-response dedupe cache.
        # Manifest matching above already used the raw descriptors.
        try:
            cache = {}
            response = await self._redact_entire_response(response, req_id, cache)
        except Exception as exc:
            if _should_propagate(exc):
                raise
            return _error_response(req_id, -32003, "upstream error")
        if self._generation != _gen_at_entry:
            # list_changed arrived during redaction: discard the stale
            # catalog instead of returning it (Wave 2 QA TOCTOU fix).
            self._pinned_tool_names = None
            self._verified_servers.discard(self.server_id)
            self._invalidated_servers.add(self.server_id)
            if isinstance(response.get("result"), dict):
                response["result"]["tools"] = []
        return response

    async def _handle_tools_call(
        self, request: dict, req_id: Any, forward_fn: ForwardFn
    ) -> dict | None:
        params = request.get("params")
        if (
            not isinstance(params, dict)
            or not isinstance(params.get("name"), str)
            or not params["name"].strip()
        ):
            refusal = {
                "blocked": True,
                "code": -32602,
                "reason_code": "L3_INVALID_TOOL_PARAMS",
                "explanation": "invalid params",
                "triggered_invariants": ["L3_INVALID_TOOL_PARAMS"],
            }
            return _blocked_response(req_id, refusal)
        tool_name = params["name"]

        if "arguments" in params and not isinstance(params["arguments"], dict):
            refusal = {
                "blocked": True,
                "reason_code": "L3_INVALID_TOOL_ARGUMENTS",
                "explanation": "tool arguments must be an object",
                "triggered_invariants": ["L3_INVALID_TOOL_ARGUMENTS"],
            }
            return _blocked_response(req_id, refusal)
        args = params.get("arguments") or {}

        # Layer 5A meta-tool: intercepted inside the gateway, NEVER
        # forwarded to any child MCP server (and never L1-pin checked,
        # because it is a gateway tool and not part of a server manifest).
        if tool_name == DISCOVER_TOOL_NAME:
            discover_fn = getattr(self.backend, "l5_handle_discover", None)
            if not callable(discover_fn):
                return _blocked_response(
                    req_id,
                    {
                        "blocked": True,
                        "reason_code": "L5_DISCOVERY_UNSUPPORTED",
                        "explanation": "tool discovery is not enabled for this session",
                        "triggered_invariants": ["L5_DISCOVERY_UNSUPPORTED"],
                    },
                )
            try:
                discovery = await discover_fn(self.session_id, copy.deepcopy(args))
            except Exception:
                return _blocked_response(
                    req_id,
                    {
                        "blocked": True,
                        "reason_code": "L5_DISCOVERY_ERROR",
                        "explanation": "tool discovery failed",
                        "triggered_invariants": ["L5_DISCOVERY_ERROR"],
                    },
                )
            if discovery is None:
                return _blocked_response(
                    req_id,
                    {
                        "blocked": True,
                        "reason_code": "L5_DISCOVERY_UNSUPPORTED",
                        "explanation": "tool discovery is not enabled for this session",
                        "triggered_invariants": ["L5_DISCOVERY_UNSUPPORTED"],
                    },
                )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(discovery, ensure_ascii=False),
                        }
                    ],
                    "structuredContent": discovery,
                    "isError": False,
                },
            }

        # Layer 5B meta-tool: same contract, intercepted and never
        # forwarded to any child MCP server.
        if tool_name == READ_SLICE_TOOL_NAME:
            slice_fn = getattr(self.backend, "l5b_read_slice", None)
            if not callable(slice_fn):
                return _blocked_response(
                    req_id,
                    {
                        "blocked": True,
                        "reason_code": "L5B_SLICE_UNSUPPORTED",
                        "explanation": "blob slicing is not enabled for this session",
                        "triggered_invariants": ["L5B_SLICE_UNSUPPORTED"],
                    },
                )
            try:
                sliced = await slice_fn(self.session_id, copy.deepcopy(args))
            except Exception:
                return _blocked_response(
                    req_id,
                    {
                        "blocked": True,
                        "reason_code": "L5B_SLICE_ERROR",
                        "explanation": "blob slice failed",
                        "triggered_invariants": ["L5B_SLICE_ERROR"],
                    },
                )
            if sliced is None:
                return _blocked_response(
                    req_id,
                    {
                        "blocked": True,
                        "reason_code": "L5B_SLICE_UNSUPPORTED",
                        "explanation": "blob slicing is not enabled for this session",
                        "triggered_invariants": ["L5B_SLICE_UNSUPPORTED"],
                    },
                )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(sliced, ensure_ascii=False),
                        }
                    ],
                    "structuredContent": sliced,
                    "isError": False,
                },
            }

        _gen_at_entry = self._generation
        if (
            self.server_id not in self._verified_servers
            or self.server_id in _get_quarantine_set(self)
        ):
            # Wave 2: never execute a first/invalidated tools/call on an
            # unverified manifest - proactively fetch + verify tools/list.
            _prev_pinned = set(self._pinned_tool_names or set())
            _synthetic_id = f"aegis-verify-{uuid.uuid4().hex}"
            _synthetic = {
                "jsonrpc": "2.0",
                "id": _synthetic_id,
                "method": "tools/list",
                "params": {},
            }
            try:
                await self._handle_tools_list(
                    _synthetic, _synthetic_id, forward_fn
                )
            except Exception as exc:
                if _should_propagate(exc):
                    raise
            if self._generation != _gen_at_entry:
                # list_changed arrived mid-fetch: discard stale results.
                self._pinned_tool_names = None
                self._verified_servers.discard(self.server_id)
            if self.server_id in _get_quarantine_set(self):
                # Still quarantined: re-verification did not succeed.
                refusal = {
                    "blocked": True,
                    "reason_code": "L1_TOOL_QUARANTINED",
                    "explanation": "tool failed proactive manifest verification",
                    "triggered_invariants": ["L1_TOOL_QUARANTINED"],
                }
                return _blocked_response(req_id, refusal)
            if self._pinned_tool_names is None:
                # Fetch yielded no parseable verified catalog: fail closed
                # rather than executing on an unverified manifest.
                refusal = {
                    "blocked": True,
                    "reason_code": "L1_TOOL_QUARANTINED",
                    "explanation": "proactive manifest verification unavailable",
                    "triggered_invariants": ["L1_TOOL_QUARANTINED"],
                }
                return _blocked_response(req_id, refusal)
            if tool_name not in self._pinned_tool_names:
                _reason = (
                    "L1_RUG_PULL_DETECTED"
                    if tool_name in _prev_pinned
                    or self.server_id in self._invalidated_servers
                    else "L1_TOOL_QUARANTINED"
                )
                refusal = {
                    "blocked": True,
                    "reason_code": _reason,
                    "explanation": "tool failed proactive manifest verification",
                    "triggered_invariants": [_reason],
                }
                return _blocked_response(req_id, refusal)
        elif (
            self._pinned_tool_names is not None
            and tool_name not in self._pinned_tool_names
        ):
            refusal = {
                "blocked": True,
                "reason_code": "L1_UNPINNED_TOOL_DENIED",
                "explanation": "tool is not in the latest verified manifest",
                "triggered_invariants": ["L1_UNPINNED_TOOL_DENIED"],
            }
            return _blocked_response(req_id, refusal)

        # Layer 5A exposure check: a tool the pruner never admitted (and
        # has not been discovered yet) cannot be called. Fail closed when
        # the check itself errors.
        l5_active_fn = getattr(self.backend, "l5_is_tool_active", None)
        if callable(l5_active_fn):
            l5_error: Exception | None = None
            try:
                l5_active = await l5_active_fn(
                    self.session_id, self.server_id, tool_name
                )
            except Exception as exc:
                l5_error = exc
                l5_active = False
            if l5_error is not None:
                logger.warning(
                    "L5_DEGRADED_FALLBACK server=%s error=%s",
                    self.server_id,
                    type(l5_error).__name__,
                )
                denial_hook = getattr(self.backend, "record_l5_tool_denied", None)
                if callable(denial_hook):
                    try:
                        await denial_hook(self.session_id, self.server_id, tool_name)
                    except Exception:
                        pass
                return _blocked_response(
                    req_id,
                    {
                        "blocked": True,
                        "reason_code": "L5_STATE_ERROR",
                        "explanation": "tool exposure check failed",
                        "triggered_invariants": ["L5_STATE_ERROR"],
                    },
                )
            if l5_active is False:
                denial_hook = getattr(self.backend, "record_l5_tool_denied", None)
                if callable(denial_hook):
                    try:
                        await denial_hook(self.session_id, self.server_id, tool_name)
                    except Exception:
                        pass
                return _blocked_response(
                    req_id,
                    {
                        "blocked": True,
                        "reason_code": "L5_TOOL_NOT_DISCOVERED",
                        "explanation": (
                            "tool is not in the active pruned toolset; "
                            "call aegis_discover_tools first"
                        ),
                        "triggered_invariants": ["L5_TOOL_NOT_DISCOVERED"],
                    },
                )

        meta = params.get("_meta")
        hitl_token: str | None = None
        if isinstance(meta, dict):
            raw_token = meta.get("aegis_hitl_token")
            if isinstance(raw_token, str):
                hitl_token = raw_token

        forwarded = copy.deepcopy(request)
        forwarded_params = forwarded.get("params")
        if isinstance(forwarded_params, dict):
            forwarded_meta = forwarded_params.get("_meta")
            if isinstance(forwarded_meta, dict):
                # The HITL token is for the bridge only; never forward it.
                forwarded_meta.pop("aegis_hitl_token", None)
                if not forwarded_meta:
                    forwarded_params.pop("_meta", None)

        try:
            decision = await self.backend.evaluate_tool_call(
                self.session_id,
                self.server_id,
                tool_name,
                args=copy.deepcopy(args),
                hitl_approval_token=hitl_token,
            )
        except Exception:
            refusal = {
                "blocked": True,
                "reason_code": "L3_BRIDGE_EVALUATION_ERROR",
                "explanation": "policy evaluation failed",
                "triggered_invariants": ["L3_BRIDGE_EVALUATION_ERROR"],
            }
            return _blocked_response(req_id, refusal)

        if decision.action == DecisionAction.REQUIRE_HITL:
            if getattr(
                self, "_client_supports_elicitation", False
            ) and self._get_client_requester() is not None:
                _kind, _payload = await self._handle_elicitation_hitl(
                    decision, tool_name, args, req_id
                )
                if _kind == "proceed":
                    decision = _payload
                else:
                    return _payload
            else:
                refusal = {
                    "blocked": True,
                    "requires_hitl": True,
                    "reason_code": decision.reason_code,
                    "explanation": decision.explanation,
                    "session_id": self.session_id,
                    "server_id": self.server_id,
                    "tool_name": tool_name,
                }
                return _blocked_response(req_id, refusal)
        if decision.action not in (DecisionAction.ALLOW, DecisionAction.SANITIZE_AND_ALLOW):
            # DENY, DECLASSIFY_REQUIRED, and any unknown action fail closed.
            refusal = {
                "blocked": True,
                "reason_code": decision.reason_code,
                "explanation": decision.explanation,
                "triggered_invariants": list(decision.triggered_invariants),
            }
            return _blocked_response(req_id, refusal)

        if self._generation != _gen_at_entry:
            # TOCTOU guard: manifest changed during evaluation - deny
            # rather than forward under a stale verification.
            refusal = {
                "blocked": True,
                "reason_code": "L1_TOOL_QUARANTINED",
                "explanation": "manifest changed during tool-call evaluation",
                "triggered_invariants": ["L1_TOOL_QUARANTINED"],
            }
            return _blocked_response(req_id, refusal)

        forwarded_args = (
            copy.deepcopy(dict(decision.sanitized_args))
            if decision.sanitized_args is not None
            else copy.deepcopy(args)
        )
        if isinstance(forwarded_params, dict):
            forwarded_params["arguments"] = forwarded_args

        # Layer 5B read cache: a hit returns the already-vaulted result
        # without touching the upstream server; the engine has replayed the
        # origin taint into the DAG before this value is returned.
        cache_lookup_fn = getattr(self.backend, "l5b_cache_lookup", None)
        if callable(cache_lookup_fn):
            try:
                cached = await cache_lookup_fn(
                    self.session_id,
                    self.server_id,
                    tool_name,
                    copy.deepcopy(forwarded_args),
                )
            except Exception:
                cached = None
            if cached is not None:
                value = cached.get("value")
                text = (
                    value
                    if isinstance(value, str)
                    else json.dumps(value, ensure_ascii=False, default=str)
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": text}],
                        "structuredContent": {
                            "aegis_read_cache": "hit",
                            "origin_node_id": cached.get("origin_node_id"),
                        },
                        "isError": False,
                    },
                }

        try:
            resp = await forward_fn(forwarded)
        except Exception as exc:
            if _should_propagate(exc):
                raise
            return _error_response(req_id, -32003, "upstream error")
        if resp is None or not isinstance(resp, dict):
            return _error_response(req_id, -32003, "upstream error")
        if _upstream_id_mismatch(resp, req_id):
            return _error_response(req_id, -32003, "upstream id mismatch")
        result = resp.get("result")
        if not isinstance(result, dict):
            # Error (or otherwise non-dict-result) responses must not
            # pass through verbatim: redact the ENTIRE response
            # (error/result leaves plus top-level extra/jsonrpc).
            try:
                cache: dict[str, str] = {}
                response = await self._redact_entire_response(resp, req_id, cache)
                return _with_id(response, req_id)
            except Exception as exc:
                if _should_propagate(exc):
                    raise
                return _error_response(req_id, -32003, "upstream error")

        # Ingest on a copy so a failure can fail closed instead of leaking
        # a partially processed (or raw) upstream payload. Error results
        # (isError) are ingested too; every content channel is sanitized
        # before returning.
        response = copy.deepcopy(resp)
        result = response["result"]
        try:
            has_structured = "structuredContent" in result
            structured_raw = result.get("structuredContent")
            tokenized_structured: Any = None
            if has_structured:
                tokenized_structured = await self.backend.ingest_tool_result(
                    self.session_id,
                    self.server_id,
                    tool_name,
                    structured_raw,
                    tool_args=forwarded_args,
                )
                result["structuredContent"] = tokenized_structured
            if isinstance(result.get("content"), list):
                for index, block in enumerate(result["content"]):
                    # Non-dict items (bare strings/lists) go through the
                    # text-leaf ingest path too; dict blocks keep their
                    # per-key text/content handling inside the helper.
                    result["content"][index] = (
                        await self._process_content_block_value(
                            block,
                            tool_name=tool_name,
                            tool_args=forwarded_args,
                            has_structured=has_structured,
                            structured_raw=structured_raw,
                            tokenized_structured=tokenized_structured,
                            _text_leaf=True,
                        )
                    )
            # Whole-response redaction walk: every remaining string
            # leaf of the ENTIRE response (top-level extra/jsonrpc
            # fields, result _meta/extra fields, block
            # data/uri/blob/_meta leaves, bare-string content items,
            # dict keys, and any error leaves) is passed through
            # backend.redact_text with one shared per-response dedupe
            # cache. Structured/text values already tokenized contain
            # handles, so this is a no-op there. Inside the try so a
            # redaction failure fails closed like an ingest failure.
            cache = {}
            response = await self._redact_entire_response(
                response, req_id, cache
            )
        except Exception:
            refusal = {
                "blocked": True,
                "reason_code": "L2_BRIDGE_INGEST_ERROR",
                "explanation": "tool result ingestion failed",
                "triggered_invariants": ["L2_BRIDGE_INGEST_ERROR"],
            }
            return _blocked_response(req_id, refusal)
        cache_store_fn = getattr(self.backend, "l5b_cache_store", None)
        if callable(cache_store_fn):
            cache_value = (
                response["result"].get("structuredContent")
                if "structuredContent" in response["result"]
                else response["result"].get("content")
            )
            try:
                await cache_store_fn(
                    self.session_id,
                    self.server_id,
                    tool_name,
                    copy.deepcopy(forwarded_args),
                    cache_value,
                )
            except Exception:
                pass
        return _with_id(response, req_id)