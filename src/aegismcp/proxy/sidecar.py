"""AegisMCP Phase 3 sidecar: IPC, HITL admin, OpenAI chat proxy, MCP proxy.

The sidecar is the enforcement boundary an agent host talks to:

- ``/v1/aegis/sessions/{sid}/...`` internal IPC endpoints (manifest
  verify, tool evaluate, tool ingest, state) guarded by the internal
  token, plus the admin-only HITL approval endpoint.
- ``POST /v1/chat/completions`` forwards to a fixed upstream LLM
  (never a request-supplied URL), registering only genuine user-role
  turns with the engine, and L4-inspects every assistant text and tool
  call before returning it to the caller.
- ``POST /mcp/{server_id}`` forwards JSON-RPC to a configured MCP
  handler/upstream through the Track A ``MCPBridge``.

Tokens are compared with ``hmac.compare_digest`` and never logged or
included in audit details.
"""

import copy
import hashlib
import hmac
import inspect
import json
import secrets
import uuid
from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Literal, Protocol
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from aegismcp import __version__
from aegismcp.core.models import (
    AuditEvent,
    DecisionAction,
    PolicyDecision,
    SecurityLabel,
)
from aegismcp.layers import AegisEngine
from aegismcp.layers.manifest_guard import ToolSchemaDescriptor
from aegismcp.proxy.audit_sink import RedactingAuditSink
from aegismcp.proxy.mcp_bridge import LocalEngineBackend, MCPBridge

__all__ = [
    "HTTPUpstreamLLMClient",
    "SidecarConfig",
    "UpstreamLLMClient",
    "create_sidecar_app",
]

_MAX_BODY_BYTES = 10 * 1024 * 1024
MAX_BODY_BYTES = _MAX_BODY_BYTES
_MAX_FINGERPRINTS_PER_SESSION = 1000
_MAX_BRIDGES = 128


class UpstreamLLMClient(Protocol):
    """Async chat-completions upstream used by the sidecar."""

    async def chat_completions(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Return the upstream chat-completion response object."""
        ...


class HTTPUpstreamLLMClient:
    """``httpx``-backed upstream client for a fixed LLM base URL."""

    def __init__(
        self,
        base_url: str,
        *,
        api_key: str | None = None,
        timeout: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        stripped = str(base_url).rstrip("/")
        if stripped.endswith("/chat/completions"):
            self.url = stripped
        else:
            self.url = stripped + "/chat/completions"
        self.base_url = base_url
        self.api_key = api_key
        self.timeout = timeout
        # Optional httpx transport (e.g. httpx.MockTransport in tests);
        # None keeps the default real-network client.
        self.transport = transport
        self._transport = transport
        self._client: httpx.AsyncClient | None = None

    def __repr__(self) -> str:
        key_repr = "[REDACTED]" if self.api_key else None
        return (
            f"HTTPUpstreamLLMClient(url={self.url!r}, "
            f"api_key={key_repr!r}, timeout={self.timeout!r})"
        )

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            if self._transport is not None:
                self._client = httpx.AsyncClient(
                    timeout=self.timeout, transport=self._transport
                )
            else:
                self._client = httpx.AsyncClient(timeout=self.timeout)
        return self._client

    async def chat_completions(self, payload: dict[str, Any]) -> dict[str, Any]:
        """POST ``payload`` to the fixed upstream and return its JSON."""
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        response = await self._get_client().post(
            self.url, json=payload, headers=headers
        )
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            raise ValueError("upstream response is not a JSON object")
        return data

    async def chat_completions_stream(
        self, payload: dict[str, Any]
    ) -> AsyncIterator[str]:
        """Stream SSE lines from the fixed upstream chat endpoint.

        Yields raw SSE lines (without trailing newlines) from
        ``httpx.AsyncClient.stream``; the sidecar parses, inspects
        and re-emits them.  This is the URL-based streaming path --
        injected fake clients may instead provide their own
        ``chat_completions_stream`` (or fall back to
        ``chat_completions``) and are handled by the sidecar.
        """
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        async with self._get_client().stream(
            "POST", self.url, json=payload, headers=headers
        ) as response:
            response.raise_for_status()
            async for line in response.aiter_lines():
                yield line

    async def aclose(self) -> None:
        """Close the lazily created underlying HTTP client, if any."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None


class SidecarConfig(BaseModel):
    """Sidecar bind/auth/upstream configuration (tokens never repr'd)."""

    model_config = ConfigDict(extra="forbid")

    host: str = "127.0.0.1"
    port: int = 8787
    internal_token: str = Field(default_factory=lambda: secrets.token_hex(32))
    admin_token: str = Field(default_factory=lambda: secrets.token_hex(32))
    upstream_llm_url: str | None = None
    # Anthropic Messages base URL.  When None, upstream_llm_url is
    # used as the fallback base for POST {base}/v1/messages (see the
    # /v1/messages route); configure explicitly for a distinct
    # Anthropic upstream.
    upstream_anthropic_url: str | None = None
    upstream_api_key: str | None = None
    egress_mode: Literal["sanitize", "block"] = "sanitize"
    mcp_http_upstreams: dict[str, str] = Field(default_factory=dict)
    allowed_origins: tuple[str, ...] = (
        "http://127.0.0.1",
        "http://localhost",
        "https://127.0.0.1",
        "https://localhost",
    )

    def __repr__(self) -> str:
        key_repr = "[REDACTED]" if self.upstream_api_key else None
        return (
            "SidecarConfig("
            f"host={self.host!r}, port={self.port!r}, "
            "internal_token='[REDACTED]', admin_token='[REDACTED]', "
            f"upstream_llm_url={self.upstream_llm_url!r}, "
            f"upstream_anthropic_url={self.upstream_anthropic_url!r}, "
            f"upstream_api_key={key_repr!r}, "
            f"egress_mode={self.egress_mode!r}, "
            f"mcp_http_upstreams={self.mcp_http_upstreams!r}, "
            f"allowed_origins={self.allowed_origins!r})"
        )


def _allowed_origin_hostnames(allowed: Any) -> set[str]:
    """Hostnames derived from configured allowed origins (ports ignored)."""
    hostnames: set[str] = set()
    for entry in allowed or ():
        if not isinstance(entry, str) or not entry:
            continue
        parsed = urlparse(entry if "://" in entry else "//" + entry)
        host = parsed.hostname
        if not host:
            host = parsed.path.split("/")[0].split(":")[0]
        if host:
            hostnames.add(host.lower())
    return hostnames


def _origin_allowed(origin: str, allowed: Any) -> bool:
    """True iff origin is http(s) from an exactly-configured hostname.

    Comparison is hostname equality after urlparse -- never a string
    prefix test -- so http://localhost.evil.com (different hostname)
    and the userinfo trick http://localhost@evil.com (hostname
    evil.com) both fail. The opaque-origin value "null" and any
    unparseable / hostless origin fail, as does any non-http(s)
    scheme. Ports are ignored (loopback dev servers run on
    arbitrary ports).
    """
    if not isinstance(origin, str) or not origin:
        return False
    parsed = urlparse(origin)
    if parsed.scheme.lower() not in {"http", "https"}:
        return False
    hostname = parsed.hostname
    if not hostname:
        return False
    return hostname.lower() in _allowed_origin_hostnames(allowed)


def _safe_header_value(value: Any) -> str | None:
    """Return value if safe for a response header, else None."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if any(not (32 <= ord(char) <= 126) for char in cleaned):
        return None
    return cleaned


def _telemetry_headers(payload: Any) -> dict[str, str]:
    """MCP 2026-07-28 telemetry headers for a JSON-RPC payload.

    Mcp-Method carries the payload method (when a string) and
    Mcp-Name carries params.name for tools/call payloads.
    Non-dict payloads (e.g. batches) get no headers.
    """
    headers: dict[str, str] = {}
    if not isinstance(payload, dict):
        return headers
    method = _safe_header_value(payload.get("method"))
    if method is None:
        return headers
    headers["Mcp-Method"] = method
    if method == "tools/call":
        params = payload.get("params")
        if isinstance(params, dict):
            name = _safe_header_value(params.get("name"))
            if name is not None:
                headers["Mcp-Name"] = name
    return headers


def _label_dict(label: SecurityLabel) -> dict[str, Any]:
    return {
        "confidentiality": label.confidentiality.name,
        "integrity": label.integrity.name,
        "compartments": sorted(label.compartments),
    }


def _contains_lone_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(char) <= 0xDFFF for char in text)


def _sanitize_lone_surrogates(text: str) -> str:
    """Replace each lone surrogate (U+D800-U+DFFF) with U+FFFD."""
    if not _contains_lone_surrogate(text):
        return text
    return "".join(
        "\ufffd" if 0xD800 <= ord(char) <= 0xDFFF else char for char in text
    )


def _contains_lone_surrogate_in_obj(value: Any) -> bool:
    """True if any string/key in a parsed-JSON-like object has a surrogate."""
    stack: list[Any] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if _contains_lone_surrogate(item):
                return True
        elif isinstance(item, dict):
            for key, item_value in item.items():
                if isinstance(key, str) and _contains_lone_surrogate(key):
                    return True
                stack.append(item_value)
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return False


def _sanitize_lone_surrogates_in_obj(value: Any) -> Any:
    """Surrogate-sanitize every string leaf and dict key in ``value``."""
    if isinstance(value, str):
        return _sanitize_lone_surrogates(value)
    if isinstance(value, dict):
        return {
            _sanitize_lone_surrogates(key) if isinstance(key, str) else key: (
                _sanitize_lone_surrogates_in_obj(item_value)
            )
            for key, item_value in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_lone_surrogates_in_obj(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_sanitize_lone_surrogates_in_obj(item) for item in value)
    return value


_KEY_LEAF_MARKER = "\x00key"


def _string_leaves(obj: Any, prefix: tuple[Any, ...] = ()) -> list[tuple[tuple[Any, ...], str]]:
    """All (path, string) leaves of a decoded SSE data object.

    Dict keys are leaves too (path ends with the key marker) so
    secrets carried in keys are assembled and inspected as well.
    """
    leaves: list[tuple[tuple[Any, ...], str]] = []
    if isinstance(obj, bool):
        return leaves
    if isinstance(obj, (int, float)):
        leaves.append((prefix, str(obj)))
    elif isinstance(obj, str):
        leaves.append((prefix, obj))
    elif isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(key, str):
                leaves.append((prefix + (key, _KEY_LEAF_MARKER), key))
            leaves.extend(_string_leaves(value, prefix + (key,)))
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            leaves.extend(_string_leaves(value, prefix + (index,)))
    return leaves


def _set_leaf(obj: Any, path: tuple[Any, ...], value: str) -> None:
    if path and path[-1] == _KEY_LEAF_MARKER:
        cur = obj
        for part in path[:-2]:
            cur = cur[part]
        old_key = path[-2]
        item = cur.pop(old_key)
        cur[value] = item
        return
    cur = obj
    for part in path[:-1]:
        cur = cur[part]
    cur[path[-1]] = value


def _apply_leaf_finals(
    obj: Any,
    finals: dict[tuple[Any, ...], str],
    emitted: set[tuple[Any, ...]],
) -> None:
    """Apply dirty leaf finals: value leaves first (deepest), keys last.

    Applying key renames after descendant value updates keeps every
    snapshot path valid at apply time (dual-dirty key+value safety).
    """
    ordered = sorted(
        finals,
        key=lambda p: (bool(p and p[-1] == _KEY_LEAF_MARKER), -len(p)),
    )
    for path in ordered:
        try:
            _set_leaf(obj, path, finals[path] if path not in emitted else "")
        except (KeyError, TypeError, IndexError):
            continue
        emitted.add(path)


def _sse_data_frame(obj: Any) -> str:
    """Serialise one ``data:`` SSE frame (surrogate-sanitised)."""
    cleaned = _sanitize_lone_surrogates_in_obj(obj)
    return "data: " + json.dumps(cleaned, ensure_ascii=False) + "\n\n"


def _stream_replacement_delta(emitted_clean: str, final_text: str) -> str:
    """Delta text to emit so the client-visible total equals final.

    When the inspected (cleaned) accumulated text still extends what
    was already emitted, emit only the new suffix; otherwise (e.g. a
    whole-response DENY redaction constant) emit the full cleaned
    text as the replacement delta.
    """
    if final_text.startswith(emitted_clean):
        return final_text[len(emitted_clean):]
    return final_text


def _find_stream_method(obj: Any, names: tuple[str, ...]) -> Any:
    """Return the first callable stream-ish method on ``obj``, or None."""
    if obj is None:
        return None
    for name in names:
        method = getattr(obj, name, None)
        if callable(method):
            # A URL-based HTTPUpstreamLLMClient is handled via its
            # chat_completions_stream above; its inherited/plain
            # ``stream`` (httpx-shaped) must not be mistaken for a
            # payload-streaming fake method.
            if name == "stream" and isinstance(obj, HTTPUpstreamLLMClient):
                continue
            return method
    return None


async def _iterate_stream_result(result: Any) -> AsyncIterator[Any]:
    """Yield items from an awaitable / async-iter / sync-iter / scalar."""
    if inspect.isawaitable(result):
        result = await result
    if hasattr(result, "__aiter__"):
        async for item in result:
            yield item
    elif isinstance(result, dict):
        yield result
    elif isinstance(result, (str, bytes, bytearray)):
        yield result
    elif isinstance(result, (list, tuple)):
        for item in result:
            yield item
    elif result is not None:
        # Generic sync iterable of frames/lines.
        try:
            iterator = iter(result)
        except TypeError:
            yield result
        else:
            for item in iterator:
                yield item


def _item_to_sse_lines(item: Any) -> list[str]:
    """Normalise one streamed item (dict/str/bytes) to SSE lines."""
    if isinstance(item, dict):
        return ["data: " + json.dumps(_sanitize_lone_surrogates_in_obj(item), ensure_ascii=False)]
    if isinstance(item, (bytes, bytearray)):
        raw_lines = bytes(item).decode("utf-8", "replace").splitlines()
    else:
        raw_lines = str(item).splitlines()
    # Bare JSON objects from a fake stream are treated as data frames
    # so they go through the same inspection path as real SSE lines.
    return [
        "data: " + line if line.strip().startswith("{") else line
        for line in raw_lines
    ]


def _openai_completion_to_chunk(obj: dict[str, Any]) -> dict[str, Any]:
    """Convert a chat-completion object (or pass a chunk) to a chunk.

    If any choice already carries a ``delta``, the object is treated
    as a streaming chunk and returned (deep-copied) unchanged.
    Otherwise choices[].message is rewritten to choices[].delta so a
    non-streaming fake/HTTP response can be re-emitted as SSE.
    """
    chunk = copy.deepcopy(obj)
    choices = chunk.get("choices")
    if not isinstance(choices, list):
        return chunk
    for choice in choices:
        if not isinstance(choice, dict):
            continue
        if "delta" in choice:
            return chunk
        message = choice.get("message")
        if isinstance(message, dict):
            delta: dict[str, Any] = {}
            if isinstance(message.get("role"), str):
                delta["role"] = message["role"]
            for key in ("content", "refusal", "reasoning_content"):
                if key in message:
                    delta[key] = message[key]
            choice["delta"] = delta
            choice.pop("message", None)
        elif "text" in choice:
            choice["delta"] = {"content": choice.get("text")}
    if isinstance(chunk.get("object"), str) and chunk["object"] == "chat.completion":
        chunk["object"] = "chat.completion.chunk"
    return chunk


def _anthropic_messages_url(base: str | None) -> str | None:
    """Join an Anthropic base URL to the /v1/messages endpoint."""
    if not base:
        return None
    stripped = str(base).rstrip("/")
    if stripped.endswith("/v1/messages"):
        return stripped
    if stripped.endswith("/v1"):
        return stripped + "/messages"
    return stripped + "/v1/messages"


def _anthropic_block_texts(content: Any) -> list[str]:
    texts: list[str] = []
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                text = block.get("text")
                if isinstance(text, str):
                    texts.append(text)
    return texts


def _anthropic_replace_text_blocks(content: Any, final_text: str) -> list[Any]:
    """Replace all text blocks with one block carrying final_text.

    Non-text blocks are preserved in place; the single replacement
    text block occupies the position of the first text block (or the
    front when there was none).  Other fields of that first block
    are preserved minimally.
    """
    result: list[Any] = []
    inserted = False
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                if not inserted:
                    replacement = copy.deepcopy(block)
                    replacement["type"] = "text"
                    replacement["text"] = final_text
                    result.append(replacement)
                    inserted = True
                continue
            result.append(copy.deepcopy(block))
    if not inserted:
        result.insert(0, {"type": "text", "text": final_text})
    return result


def _extract_anthropic_user_text(body: dict[str, Any]) -> str:
    """Latest user-message text (system prepended) for a turn ingress.

    ``system`` may be a string or a list of text blocks; user
    messages may carry a plain string or text content blocks.  Only
    the latest user message is registered, mirroring a single new
    turn; earlier messages were registered on their own requests.
    """
    parts: list[str] = []
    system = body.get("system")
    if isinstance(system, str) and system:
        parts.append(system)
    elif isinstance(system, list):
        system_texts = _anthropic_block_texts(system)
        # Allow bare string entries in a system list as well.
        for item in system:
            if isinstance(item, str) and item:
                system_texts.append(item)
        if system_texts:
            parts.append("\n".join(system_texts))
    messages = body.get("messages")
    latest_user_text = ""
    if isinstance(messages, list):
        for message in messages:
            if not isinstance(message, dict):
                continue
            if message.get("role") != "user":
                continue
            content = message.get("content")
            if isinstance(content, str):
                latest_user_text = content
            elif isinstance(content, list):
                texts = _anthropic_block_texts(content)
                for item in content:
                    if isinstance(item, str) and item:
                        texts.append(item)
                latest_user_text = "\n".join(texts)
    if latest_user_text:
        parts.append(latest_user_text)
    return "\n".join(parts)


def _coerce_status_and_dict(result: Any) -> tuple[int, dict[str, Any] | None]:
    """Normalise a fake-client result to (status, dict|None)."""
    if isinstance(result, tuple) and len(result) == 2:
        status, data = result
        if isinstance(status, int) and isinstance(data, dict):
            return status, data
    if isinstance(result, dict):
        return 200, result
    status_code = getattr(result, "status_code", None)
    json_method = getattr(result, "json", None)
    if callable(json_method):
        try:
            data = json_method()
        except Exception:
            return (status_code or 502), None
        if isinstance(data, dict):
            return (status_code or 200), data
    return 502, None


def create_sidecar_app(
    engine: AegisEngine,
    config: SidecarConfig,
    *,
    llm_client: UpstreamLLMClient | None = None,
    audit_sink: RedactingAuditSink | None = None,
    mcp_handlers: dict[str, Any] | None = None,
    anthropic_client: Any | None = None,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Build the FastAPI sidecar application bound to ``engine``.

    ``anthropic_client`` is an optional duck-typed injected client
    for ``POST /v1/messages`` (a ``messages``/stream method; see
    ``_find_anthropic_method`` in the route).  ``http_transport``
    is an optional httpx transport (e.g. ``httpx.MockTransport``)
    used for URL-based Anthropic upstream calls in tests; real
    deployments leave both None and use ``upstream_anthropic_url``
    (falling back to ``upstream_llm_url``).
    """
    app = FastAPI(title="AegisMCP Sidecar", version=__version__)

    resolved_llm_client: UpstreamLLMClient | None = llm_client
    if resolved_llm_client is None and config.upstream_llm_url:
        resolved_llm_client = HTTPUpstreamLLMClient(
            config.upstream_llm_url, api_key=config.upstream_api_key
        )

    handlers: dict[str, Any] = dict(mcp_handlers or {})
    # Per-session fingerprint alignment: multiset counts plus an
    # insertion-order deque for bounded eviction (cap 1000 distinct
    # fingerprints per session, evict oldest).  Residual: engine
    # sessions themselves are unbounded (engine-side); only this
    # sidecar fingerprint store is capped here.
    user_fingerprint_counts: dict[str, dict[str, int]] = {}
    user_fingerprint_order: dict[str, deque[str]] = {}
    bridges: dict[tuple[str, str], Any] = {}
    mcp_backend: Any = LocalEngineBackend(engine)

    app.state.engine = engine
    app.state.config = config
    app.state.audit_sink = audit_sink
    app.state.llm_client = resolved_llm_client
    app.state.anthropic_client = anthropic_client
    app.state.http_transport = http_transport
    app.state.mcp_handlers = handlers
    app.state.user_fingerprints = user_fingerprint_counts
    app.state._user_fingerprints = user_fingerprint_counts
    app.state.user_fingerprint_counts = user_fingerprint_counts
    app.state.user_fingerprint_order = user_fingerprint_order
    app.state.mcp_bridges = bridges
    app.state._bridges = bridges
    app.state.mcp_backend = mcp_backend

    async def _shutdown_sessions() -> None:
        """Final teardown: release every per-session layer on server stop."""
        engine.close_all_sessions()

    app.router.add_event_handler("shutdown", _shutdown_sessions)

    # -- Layer 5A: prune sidecar tool payloads ------------------------------
    def _system_text(payload: dict[str, Any], target: str) -> str:
        if target == "anthropic":
            system = payload.get("system")
            if isinstance(system, str):
                return system
            texts: list[str] = []
            if isinstance(system, list):
                for block in system:
                    if isinstance(block, str):
                        texts.append(block)
                    elif isinstance(block, dict) and block.get("type") == "text":
                        texts.append(str(block.get("text") or ""))
            return "\n".join(texts)
        texts: list[str] = []
        messages = payload.get("messages")
        if isinstance(messages, list):
            for message in messages:
                if not isinstance(message, dict):
                    continue
                if message.get("role") not in ("system", "developer"):
                    continue
                content = message.get("content")
                if isinstance(content, str):
                    texts.append(content)
                elif isinstance(content, list):
                    for block in content:
                        if isinstance(block, dict) and block.get("type") == "text":
                            texts.append(str(block.get("text") or ""))
        return "\n".join(texts)

    def _l5_apply_payload(payload: dict[str, Any], sid: str, target: str) -> None:
        """Prune ``payload["tools"]`` in place (no-op unless v2 pruning)."""
        if not engine.l5_enabled:
            return
        tools = payload.get("tools")
        if not isinstance(tools, list) or not tools:
            return
        from aegismcp.finops.tool_pruner import ToolDescriptor

        descriptors: list[ToolDescriptor] = []
        for item in tools:
            if not isinstance(item, dict):
                continue
            if target == "openai":
                function = item.get("function")
                function = function if isinstance(function, dict) else {}
                name = function.get("name")
                description = function.get("description") or ""
                schema = function.get("parameters") or {}
            else:
                name = item.get("name")
                description = item.get("description") or ""
                schema = item.get("input_schema") or item.get("inputSchema") or {}
            if not isinstance(name, str) or not name:
                continue
            descriptors.append(
                ToolDescriptor(
                    server="sidecar",
                    name=name,
                    description=str(description),
                    input_schema=schema if isinstance(schema, dict) else {},
                )
            )
        names = [descriptor.name for descriptor in descriptors]
        engine.l5_register_payload_tools(sid, descriptors)
        projected = engine.l5_project_payload_tools(
            sid, target=target, available_names=names
        )
        if projected is not None:
            payload["tools"] = projected
        engine.l5_assemble_prefix(
            sid,
            target=target,
            system_prompt=_system_text(payload, target),
            available_names=names,
        )

    app.state.l5_apply_payload = _l5_apply_payload

    # -- auth helpers -------------------------------------------------------
    def _has_internal(request: Request) -> bool:
        if not config.internal_token:
            return False
        presented = request.headers.get("X-Aegis-Internal-Token") or ""
        return hmac.compare_digest(
            presented.encode("utf-8", "surrogatepass"),
            config.internal_token.encode("utf-8"),
        )

    def _has_admin(request: Request) -> bool:
        if not config.admin_token:
            return False
        presented = request.headers.get("X-Aegis-Admin-Token") or ""
        return hmac.compare_digest(
            presented.encode("utf-8", "surrogatepass"),
            config.admin_token.encode("utf-8"),
        )

    def _require_internal(request: Request) -> None:
        if not _has_internal(request):
            raise HTTPException(status_code=401, detail="unauthorized")

    def _require_state(request: Request) -> None:
        if not (_has_internal(request) or _has_admin(request)):
            raise HTTPException(status_code=401, detail="unauthorized")

    async def _write_events(events: Any) -> None:
        if audit_sink is None:
            return
        for event in events or []:
            await audit_sink.write(event)

    @asynccontextmanager
    async def _outbound_http_client() -> AsyncIterator[httpx.AsyncClient]:
        """HTTP client for URL-based upstreams, honouring test transports.

        Preference: an explicitly injected ``http_transport``
        (create_sidecar_app arg or app.state), else the transport /
        already-created client of a URL-based HTTPUpstreamLLMClient,
        else a fresh real-network client (closed on exit).
        """
        transport = http_transport or getattr(app.state, "http_transport", None)
        existing: httpx.AsyncClient | None = None
        if transport is None and isinstance(
            resolved_llm_client, HTTPUpstreamLLMClient
        ):
            transport = getattr(resolved_llm_client, "_transport", None) or getattr(
                resolved_llm_client, "transport", None
            )
            if transport is None:
                existing = getattr(resolved_llm_client, "_client", None)
        if existing is not None and transport is None:
            yield existing
            return
        kwargs: dict[str, Any] = {"timeout": 30.0}
        if transport is not None:
            kwargs["transport"] = transport
        async with httpx.AsyncClient(**kwargs) as client:
            yield client

    async def _read_json_body(
        request: Request, *, allow_list: bool = False
    ) -> Any:
        """Read + size-cap + parse a JSON body (413 / 400).

        Objects are required unless allow_list is set (MCP proxy,
        which also accepts JSON-RPC batch arrays and applies its own
        batch policy). Returns dict or, with allow_list, list.
        """
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > _MAX_BODY_BYTES:
                    raise HTTPException(
                        status_code=413, detail="request body too large"
                    )
            except HTTPException:
                raise
            except (TypeError, ValueError):
                pass
        raw = await request.body()
        if len(raw) > _MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="request body too large")
        if not raw:
            raise HTTPException(status_code=400, detail="invalid JSON body")
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            raise HTTPException(
                status_code=400, detail="invalid JSON body"
            ) from None
        if not isinstance(body, dict):
            if not (allow_list and isinstance(body, list)):
                raise HTTPException(
                    status_code=400, detail="JSON object body required"
                )
        if _contains_lone_surrogate_in_obj(body):
            raise HTTPException(
                status_code=400,
                detail="request body contains lone surrogates",
            )
        return body

    async def _body_dict(request: Request) -> dict[str, Any]:
        return await _read_json_body(request)

    async def _body_dict_lenient(request: Request) -> dict[str, Any]:
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > _MAX_BODY_BYTES:
                    raise HTTPException(
                        status_code=413, detail="request body too large"
                    )
            except HTTPException:
                raise
            except (TypeError, ValueError):
                pass
        raw = await request.body()
        if len(raw) > _MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="request body too large")
        try:
            body = json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            return {}
        return body if isinstance(body, dict) else {}

    def _str_field(body: dict[str, Any], key: str) -> str:
        value = body.get(key)
        if not isinstance(value, str) or not value.strip():
            raise HTTPException(
                status_code=400, detail=f"{key} must be a non-empty string"
            )
        return value

    def _session_id(request: Request) -> str:
        return request.headers.get("X-Aegis-Session-Id") or "default"

    def _forbidden_origin(request: Request) -> JSONResponse | None:
        # Origin enforcement (MCP 2026-07-28 / DNS-rebinding defence):
        # requests without an Origin header are CLI clients and pass;
        # a present, non-empty Origin must be an allowed loopback
        # origin. Checked before auth, engine, and bridge calls so a
        # forbidden origin causes no tool-execution side effects.
        origin = request.headers.get("origin")
        if origin is None or origin == "":
            return None
        if _origin_allowed(origin, config.allowed_origins):
            return None
        return JSONResponse({"error": "forbidden_origin"}, status_code=403)

    # -- health / state ------------------------------------------------------
    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "policy_version": engine.policy.policy_version,
        }

    @app.get("/v1/aegis/sessions/{sid}/state", response_model=None)
    async def session_state(
        sid: str, request: Request
    ) -> dict[str, Any] | JSONResponse:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_state(request)
        session = engine.get_or_create_session(sid)
        return {
            "session_id": sid,
            "current_turn": session.current_turn,
            "context_label": _label_dict(session.context_label),
            "turn_count": len(session.turn_labels),
            "vault_entry_count": len(session.vault),
            "manifest_pins": {
                key: pin.combined_sha256 for key, pin in session.manifest_pins.items()
            },
            "trusted_resolutions_count": len(session.trusted_resolutions),
            "prompt_spans_count": len(session.prompt_spans),
        }

    # -- IPC: manifest / evaluate / ingest -----------------------------------
    @app.post("/v1/aegis/sessions/{sid}/manifest/verify", response_model=None)
    async def manifest_verify(
        sid: str, request: Request
    ) -> dict[str, Any] | JSONResponse:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_internal(request)
        body = await _read_json_body(request)
        server_id = _str_field(body, "server_id")
        descriptors: list[ToolSchemaDescriptor] = []
        raw_tools = body.get("tools") if "tools" in body else []
        if not isinstance(raw_tools, list):
            raise HTTPException(status_code=400, detail="tools must be a list")
        for item in raw_tools:
            if not isinstance(item, dict):
                raise HTTPException(
                    status_code=400, detail="tool entries must be objects"
                )
            tool_name = item.get("tool_name")
            if not isinstance(tool_name, str) or not tool_name.strip():
                raise HTTPException(
                    status_code=400,
                    detail="tool_name must be a non-empty string",
                )
            if "server_id" in item:
                item_server_id = item.get("server_id")
                if (
                    not isinstance(item_server_id, str)
                    or not item_server_id.strip()
                ):
                    raise HTTPException(
                        status_code=400,
                        detail="server_id must be a non-empty string",
                    )
            else:
                item_server_id = server_id
            if "input_schema" in item:
                schema = item.get("input_schema")
                if not isinstance(schema, dict):
                    raise HTTPException(
                        status_code=400, detail="input_schema must be an object"
                    )
            elif "inputSchema" in item:
                schema = item.get("inputSchema")
                if not isinstance(schema, dict):
                    raise HTTPException(
                        status_code=400, detail="inputSchema must be an object"
                    )
            else:
                schema = {}
            if "description" in item:
                description = item.get("description")
                if not isinstance(description, str):
                    raise HTTPException(
                        status_code=400, detail="description must be a string"
                    )
            else:
                description = ""
            annotations = item.get("annotations")
            descriptors.append(
                ToolSchemaDescriptor(
                    server_id=item_server_id,
                    tool_name=tool_name,
                    description=description,
                    input_schema=schema,
                    annotations=(
                        annotations if isinstance(annotations, dict) else None
                    ),
                )
            )
        accepted, events = engine.verify_manifest(
            session_id=sid, server_id=server_id, tools=descriptors
        )
        await _write_events(events)
        return {
            "session_id": sid,
            "tools": [desc.model_dump(mode="json") for desc in accepted],
        }

    @app.post("/v1/aegis/sessions/{sid}/tools/evaluate")
    async def tools_evaluate(sid: str, request: Request) -> JSONResponse:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_internal(request)
        body = await _read_json_body(request)
        server_id = _str_field(body, "server_id")
        tool_name = _str_field(body, "tool_name")
        args = body.get("args") or {}
        if not isinstance(args, dict):
            raise HTTPException(status_code=400, detail="args must be an object")
        before = len(engine.get_audit_events(sid))
        # Defense in depth for the sidecar-linked stdio topology: a tool
        # that Layer 5A never exposed cannot be executed even if the
        # bridge-side check is bypassed.
        active = engine.l5_is_tool_active(sid, server_id, tool_name)
        if active is False:
            engine.record_l5_tool_denied(sid, server_id, tool_name)
            decision = PolicyDecision(
                action=DecisionAction.DENY,
                reason_code="L5_TOOL_NOT_DISCOVERED",
                explanation="tool is not in the active pruned toolset",
                triggered_invariants=("L5_TOOL_NOT_DISCOVERED",),
                effective_label=engine.get_or_create_session(sid).context_label,
                sanitized_args=None,
            )
        else:
            decision = engine.evaluate_and_prepare_tool_call(
                session_id=sid,
                server_id=server_id,
                tool_name=tool_name,
                args=args,
                hitl_approval_token=(
                    body.get("hitl_token") or body.get("hitl_approval_token")
                ),
            )
        await _write_events(engine.get_audit_events(sid)[before:])
        return JSONResponse(content=decision.model_dump(mode="json"))

    @app.post("/v1/aegis/sessions/{sid}/tools/ingest", response_model=None)
    async def tools_ingest(
        sid: str, request: Request
    ) -> dict[str, Any] | JSONResponse:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_internal(request)
        body = await _read_json_body(request)
        tool_name = _str_field(body, "tool_name")
        if tool_name == "__passthrough__":
            # Track A PolicyBackend.redact_text contract: substitute
            # known vault raws with their handles in the supplied text.
            # No engine ingest call and no new vault entries.
            substituted: Any = body.get("raw_output")
            session = engine.get_or_create_session(sid)
            if isinstance(substituted, str):
                entries = sorted(
                    session.vault.values(),
                    key=lambda entry: len(entry.raw_value)
                    if isinstance(entry.raw_value, str)
                    else 0,
                    reverse=True,
                )
                for entry in entries:
                    raw_value = entry.raw_value
                    if isinstance(raw_value, str) and len(raw_value) >= 4:
                        substituted = substituted.replace(
                            raw_value, str(entry.handle)
                        )
            return {
                "output": substituted,
                "label": _label_dict(session.context_label),
                "session_id": sid,
            }
        server_id = _str_field(body, "server_id")
        tool_args = body.get("tool_args")
        tokenized, combined, events = engine.ingest_tool_result(
            session_id=sid,
            server_id=server_id,
            tool_name=tool_name,
            raw_output=body.get("raw_output"),
            lookup_query=body.get("lookup_query"),
            tool_args=tool_args if isinstance(tool_args, dict) else None,
        )
        await _write_events(events)
        return {"output": tokenized, "label": _label_dict(combined), "session_id": sid}

    # -- Layer 5A session endpoints (sidecar-linked stdio topology) ---------
    def _l5_descriptors(raw: Any, *, field_name: str) -> list[ToolSchemaDescriptor]:
        if not isinstance(raw, list):
            raise HTTPException(
                status_code=400, detail=f"{field_name} must be a list"
            )
        descriptors: list[ToolSchemaDescriptor] = []
        for item in raw:
            if not isinstance(item, dict):
                raise HTTPException(
                    status_code=400, detail=f"{field_name} entries must be objects"
                )
            name = item.get("tool_name") or item.get("name")
            if not isinstance(name, str) or not name.strip():
                raise HTTPException(
                    status_code=400,
                    detail=f"{field_name} entries need a non-empty tool name",
                )
            server = item.get("server_id") or item.get("server") or ""
            if not isinstance(server, str):
                raise HTTPException(
                    status_code=400, detail="server_id must be a string"
                )
            description = item.get("description", "")
            if not isinstance(description, str):
                raise HTTPException(
                    status_code=400, detail="description must be a string"
                )
            if "input_schema" in item:
                schema = item.get("input_schema")
                if not isinstance(schema, dict):
                    raise HTTPException(
                        status_code=400, detail="input_schema must be an object"
                    )
            elif "inputSchema" in item:
                schema = item.get("inputSchema")
                if not isinstance(schema, dict):
                    raise HTTPException(
                        status_code=400, detail="inputSchema must be an object"
                    )
            else:
                schema = {}
            annotations = item.get("annotations")
            descriptors.append(
                ToolSchemaDescriptor(
                    server_id=server,
                    tool_name=name,
                    description=description,
                    input_schema=schema,
                    annotations=(
                        annotations if isinstance(annotations, dict) else None
                    ),
                )
            )
        return descriptors

    @app.post("/v1/aegis/sessions/{sid}/l5/register")
    async def l5_register(sid: str, request: Request) -> dict[str, Any]:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_internal(request)
        body = await _read_json_body(request)
        server_id = _str_field(body, "server_id")
        # Validate both lists completely before mutating any session state.
        presented = _l5_descriptors(body.get("presented"), field_name="presented")
        accepted = _l5_descriptors(body.get("accepted"), field_name="accepted")
        engine.l5_register_server_tools(
            session_id=sid,
            server_id=server_id,
            presented=presented,
            accepted=accepted,
        )
        return {"registered": True, "session_id": sid}

    @app.post("/v1/aegis/sessions/{sid}/l5/project")
    async def l5_project(sid: str, request: Request) -> dict[str, Any]:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_internal(request)
        body = await _read_json_body(request)
        server_id = _str_field(body, "server_id")
        return {
            "tools": engine.l5_project_tools_list(sid, server_id),
            "session_id": sid,
        }

    @app.post("/v1/aegis/sessions/{sid}/l5/discover")
    async def l5_discover(sid: str, request: Request) -> dict[str, Any]:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_internal(request)
        body = await _read_json_body(request)
        arguments = body.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise HTTPException(status_code=400, detail="arguments must be an object")
        return {
            "result": engine.l5_handle_discover(sid, arguments),
            "session_id": sid,
        }

    @app.post("/v1/aegis/sessions/{sid}/l5/active")
    async def l5_active(sid: str, request: Request) -> dict[str, Any]:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_internal(request)
        body = await _read_json_body(request)
        server_id = _str_field(body, "server_id")
        tool_name = _str_field(body, "tool_name")
        return {
            "active": engine.l5_is_tool_active(sid, server_id, tool_name),
            "session_id": sid,
        }

    @app.post("/v1/aegis/sessions/{sid}/l5/denied")
    async def l5_denied(sid: str, request: Request) -> dict[str, Any]:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_internal(request)
        body = await _read_json_body(request)
        server_id = _str_field(body, "server_id")
        tool_name = _str_field(body, "tool_name")
        event = engine.record_l5_tool_denied(sid, server_id, tool_name)
        await _write_events([event])
        return {
            "recorded": True,
            "reason_code": event.reason_code,
            "session_id": sid,
        }

    @app.post("/v1/aegis/sessions/{sid}/l5/read_slice")
    async def l5_read_slice(sid: str, request: Request) -> dict[str, Any]:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_internal(request)
        body = await _read_json_body(request)
        arguments = body.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise HTTPException(status_code=400, detail="arguments must be an object")
        return {
            "result": engine.l5b_read_slice(sid, arguments),
            "session_id": sid,
        }

    @app.post("/v1/aegis/sessions/{sid}/l5/cache/lookup")
    async def l5_cache_lookup(sid: str, request: Request) -> dict[str, Any]:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_internal(request)
        body = await _read_json_body(request)
        server_id = _str_field(body, "server_id")
        tool_name = _str_field(body, "tool_name")
        args = body.get("args") or {}
        if not isinstance(args, dict):
            raise HTTPException(status_code=400, detail="args must be an object")
        return {
            "cached": engine.l5b_cache_lookup(sid, server_id, tool_name, args),
            "session_id": sid,
        }

    @app.post("/v1/aegis/sessions/{sid}/l5/cache/store")
    async def l5_cache_store(sid: str, request: Request) -> dict[str, Any]:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_internal(request)
        body = await _read_json_body(request)
        server_id = _str_field(body, "server_id")
        tool_name = _str_field(body, "tool_name")
        args = body.get("args") or {}
        if not isinstance(args, dict):
            raise HTTPException(status_code=400, detail="args must be an object")
        engine.l5b_cache_store(sid, server_id, tool_name, args, body.get("value"))
        return {"stored": True, "session_id": sid}

    # -- MCP resources / prompts surface (Wave 2) ----------------------------
    @app.post("/v1/aegis/sessions/{sid}/resources/evaluate", response_model=None)
    async def resources_evaluate(
        sid: str, request: Request
    ) -> dict[str, Any] | JSONResponse:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_internal(request)
        body = await _read_json_body(request)
        server_id = _str_field(body, "server_id")
        uri = _str_field(body, "uri")
        before = len(engine.get_audit_events(sid))
        decision = engine.evaluate_resource_read(
            session_id=sid, server_id=server_id, uri=uri
        )
        await _write_events(engine.get_audit_events(sid)[before:])
        return {
            "action": decision.action.value,
            "reason_code": decision.reason_code,
            "explanation": decision.explanation,
            "triggered_invariants": list(decision.triggered_invariants),
            "label": _label_dict(decision.effective_label),
            "session_id": sid,
        }

    @app.post("/v1/aegis/sessions/{sid}/resources/ingest", response_model=None)
    async def resources_ingest(
        sid: str, request: Request
    ) -> dict[str, Any] | JSONResponse:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_internal(request)
        body = await _read_json_body(request)
        server_id = _str_field(body, "server_id")
        uri = _str_field(body, "uri")
        tokenized, combined, events = engine.ingest_resource_output(
            session_id=sid,
            server_id=server_id,
            uri=uri,
            content=body.get("content"),
        )
        await _write_events(events)
        return {
            "output": tokenized,
            "label": _label_dict(combined),
            "session_id": sid,
        }

    @app.post("/v1/aegis/sessions/{sid}/prompts/evaluate", response_model=None)
    async def prompts_evaluate(
        sid: str, request: Request
    ) -> dict[str, Any] | JSONResponse:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_internal(request)
        body = await _read_json_body(request)
        server_id = _str_field(body, "server_id")
        prompt_name = _str_field(body, "prompt_name")
        before = len(engine.get_audit_events(sid))
        decision = engine.evaluate_prompt_get(
            session_id=sid, server_id=server_id, prompt_name=prompt_name
        )
        await _write_events(engine.get_audit_events(sid)[before:])
        return {
            "action": decision.action.value,
            "reason_code": decision.reason_code,
            "explanation": decision.explanation,
            "triggered_invariants": list(decision.triggered_invariants),
            "label": _label_dict(decision.effective_label),
            "session_id": sid,
        }

    @app.post("/v1/aegis/sessions/{sid}/prompts/ingest", response_model=None)
    async def prompts_ingest(
        sid: str, request: Request
    ) -> dict[str, Any] | JSONResponse:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_internal(request)
        body = await _read_json_body(request)
        server_id = _str_field(body, "server_id")
        prompt_name = _str_field(body, "prompt_name")
        tokenized, combined, events = engine.ingest_prompt_output(
            session_id=sid,
            server_id=server_id,
            prompt_name=prompt_name,
            content=body.get("content"),
        )
        await _write_events(events)
        return {
            "output": tokenized,
            "label": _label_dict(combined),
            "session_id": sid,
        }

    # -- HITL admin ------------------------------------------------------------
    @app.post("/v1/aegis/sessions/{sid}/hitl/approve", response_model=None)
    async def hitl_approve(
        sid: str, request: Request
    ) -> dict[str, Any] | JSONResponse:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        if _has_admin(request):
            pass
        elif _has_internal(request):
            raise HTTPException(status_code=403, detail="admin token required")
        else:
            raise HTTPException(status_code=401, detail="unauthorized")
        body = await _read_json_body(request)
        arguments = body.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise HTTPException(status_code=400, detail="arguments must be an object")
        server_id = _str_field(body, "server_id")
        tool_name = _str_field(body, "tool_name")
        _ttl = body.get("ttl_s")
        if _ttl is not None and (
            isinstance(_ttl, bool) or not isinstance(_ttl, (int, float))
        ):
            raise HTTPException(status_code=400, detail="ttl_s must be a positive finite number")
        try:
            lease, token = engine.issue_approval_lease(
                sid,
                server_id,
                tool_name,
                arguments,
                source="admin_hitl",
                ttl_s=float(_ttl) if _ttl is not None else None,
            )
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail="ttl_s must be a positive finite number",
            ) from None
        session = engine.get_or_create_session(sid)
        event = AuditEvent(
            event_id=str(uuid.uuid4()),
            session_id=sid,
            turn_id=session.current_turn,
            layer="SYSTEM",
            event_type="hitl_approved",
            server_id=server_id,
            tool_name=tool_name,
            decision=DecisionAction.ALLOW,
            reason_code="HITL_APPROVED",
            label=session.context_label,
            details={"server_id": server_id, "tool_name": tool_name},
            timestamp=datetime.now(timezone.utc),
        )
        await _write_events([event])
        return {
            "approval_token": token,
            "session_id": sid,
            "server_id": server_id,
            "tool_name": tool_name,
            "nonce": lease.nonce,
            "expires_at": lease.expires_at,
            "canonical_args_sha256": lease.canonical_args_sha256,
        }

    # -- chat completions proxy --------------------------------------------------
    def _extract_user_texts(payload: dict[str, Any]) -> list[str]:
        texts: list[str] = []
        messages = payload.get("messages")
        if not isinstance(messages, list):
            return texts
        for message in messages:
            if not isinstance(message, dict):
                continue
            if message.get("role") != "user":
                continue
            content = message.get("content")
            if isinstance(content, str):
                texts.append(content)
            elif isinstance(content, list):
                parts: list[str] = []
                for part in content:
                    if isinstance(part, str):
                        parts.append(part)
                    elif isinstance(part, dict):
                        for key in ("text", "content", "input_text"):
                            value = part.get(key)
                            if isinstance(value, str):
                                parts.append(value)
                                break
                if parts:
                    texts.append("\n".join(parts))
        return texts

    async def _inspect_stream_text(sid: str, text: str) -> tuple[Any, str]:
        """L4-inspect accumulated stream text; flush its audit event."""
        decision, final_text, event = engine.inspect_assistant_response(
            sid, _sanitize_lone_surrogates(text), mode=config.egress_mode
        )
        await _write_events([event])
        return decision, _sanitize_lone_surrogates(final_text)

    def _find_openai_stream_method(client: Any) -> Any:
        """Stream method on an injected client, if it provides one.

        Clean path covering both upstreams: a URL-based
        HTTPUpstreamLLMClient provides ``chat_completions_stream``
        (httpx ``AsyncClient.stream``); injected fakes may provide
        ``chat_completions_stream`` / ``stream_chat_completions`` /
        ``astream_chat_completions`` / ``stream``.  When none is
        present the caller falls back to consuming
        ``chat_completions`` and re-emitting its content as SSE.
        """
        return _find_stream_method(
            client,
            (
                "chat_completions_stream",
                "stream_chat_completions",
                "astream_chat_completions",
                "stream",
            ),
        )

    async def _rebuild_sse_entries(entries: Any, sid: str) -> list[str]:
        """Inspect assembled leaves + parent-joined dict keys.

        Returns frames to emit: verbatim when clean; rebuilt with
        per-path final text when dirty; frames carrying keys under a
        dirty parent are dropped entirely (split-key secrets cannot
        be reconstructed client-side from partial keys). Consecutive
        raw (non-data) lines are inspected as one joined group so a
        secret split across raw lines is still caught.
        """
        assembled: dict[tuple[Any, ...], str] = {}
        key_parents: dict[tuple[Any, ...], list[str]] = {}
        for _line, obj in entries:
            if obj is None:
                continue
            for path, leaf in _string_leaves(obj):
                assembled[path] = assembled.get(path, "") + leaf
                if path and path[-1] == _KEY_LEAF_MARKER:
                    key_parents.setdefault(path[:-2], []).append(leaf)
        finals: dict[tuple[Any, ...], str] = {}
        for path, text in assembled.items():
            if not text or (path and path[-1] == _KEY_LEAF_MARKER):
                continue
            _d, final_text = await _inspect_stream_text(sid, text)
            if final_text != text:
                finals[path] = final_text
        dirty_key_parents: set[tuple[Any, ...]] = set()
        for parent, keys in key_parents.items():
            joined = "".join(keys)
            if not joined:
                continue
            _d, final_text = await _inspect_stream_text(sid, joined)
            if final_text != joined:
                dirty_key_parents.add(parent)

        async def _flush_raw_group(group: list[str]) -> list[str]:
            if not group:
                return []
            joined_raw = "".join(group)
            _d, final_text = await _inspect_stream_text(sid, joined_raw)
            if final_text != joined_raw:
                return [
                    final_text if final_text.endswith("\n") else final_text + "\n"
                ]
            # Prefix-stripped assembly: a secret split across raw line
            # payloads (e.g. two event: lines) is invisible above.
            payloads: list[str] = []
            for _raw in group:
                stripped_line = _raw.strip()
                for _prefix in ("event:", "data:", "id:", "retry:"):
                    if stripped_line.startswith(_prefix):
                        stripped_line = stripped_line[len(_prefix):].strip()
                        break
                payloads.append(stripped_line)
            joined_payloads = "".join(payloads)
            if joined_payloads and joined_payloads != joined_raw:
                _d2, payload_final = await _inspect_stream_text(
                    sid, joined_payloads
                )
                if payload_final != joined_payloads:
                    return []  # drop dirty raw group entirely
            return list(group)

        dirty = bool(finals or dirty_key_parents)
        out: list[str] = []
        emitted: set[tuple[Any, ...]] = set()
        raw_group: list[str] = []
        for _line, obj in entries:
            if obj is None:
                raw_group.append(_line)
                continue
            if raw_group:
                out.extend(await _flush_raw_group(raw_group))
                raw_group = []
            if not dirty:
                out.append(_line)
                continue
            _drop = any(
                path[-1] == _KEY_LEAF_MARKER and path[:-2] in dirty_key_parents
                for path, _leaf in _string_leaves(obj)
            )
            if _drop:
                continue
            _apply_leaf_finals(obj, finals, emitted)
            out.append(_sse_data_frame(_sanitize_lone_surrogates_in_obj(obj)))
        if raw_group:
            out.extend(await _flush_raw_group(raw_group))
        return out

    def _sync_guard_inspect(sid: str):
        """Sync L4 callback for the incremental SSE guard."""

        def inspect(text: str) -> tuple[bool, str]:
            decision, final_text, _event = engine.inspect_assistant_response(
                sid, _sanitize_lone_surrogates(text), mode=config.egress_mode
            )
            blocked = decision.action != DecisionAction.ALLOW or final_text != text
            return blocked, (decision.reason_code or "") if blocked else ""

        return inspect

    async def _incremental_openai_frames(
        stream_method: Any, payload: dict[str, Any], sid: str
    ) -> AsyncIterator[str]:
        from aegismcp.proxy.sse_stream_guard import IncrementalSSEGuard

        guard = IncrementalSSEGuard(
            format="openai", inspect_text=_sync_guard_inspect(sid)
        )
        try:
            result = stream_method(copy.deepcopy(payload))
            async for item in _iterate_stream_result(result):
                if isinstance(item, dict):
                    item = _openai_completion_to_chunk(item)
                frame = "".join(line + "\n" for line in _item_to_sse_lines(item)) + "\n"
                event = guard.feed(frame)
                for out in event.frames:
                    yield out
                if event.blocked:
                    return
        except Exception as exc:  # noqa: BLE001 - surfaced as SSE error frame
            yield _sse_data_frame(
                {"error": "upstream_llm_error", "error_type": type(exc).__name__}
            )
            yield "data: [DONE]\n\n"
            return
        for out in guard.flush().frames:
            yield out

    async def _incremental_anthropic_frames(
        items: Any, sid: str
    ) -> AsyncIterator[str]:
        from aegismcp.proxy.sse_stream_guard import IncrementalSSEGuard

        guard = IncrementalSSEGuard(
            format="anthropic", inspect_text=_sync_guard_inspect(sid)
        )
        try:
            async for item in _iterate_stream_result(items):
                frame = "".join(line + "\n" for line in _item_to_sse_lines(item)) + "\n"
                event = guard.feed(frame)
                for out in event.frames:
                    yield out
                if event.blocked:
                    return
        except Exception as exc:  # noqa: BLE001 - surfaced as SSE error frame
            yield _sse_data_frame(
                {
                    "error": "upstream_anthropic_error",
                    "error_type": type(exc).__name__,
                }
            )
            return
        for out in guard.flush().frames:
            yield out

    async def _openai_sse_generator(
        stream_method: Any, payload: dict[str, Any], sid: str
    ) -> AsyncIterator[str]:
        if str(getattr(engine.policy, "policy_version", "")).startswith("2"):
            # v2: incremental, overlap-carry inspection (low TTFT).
            async for frame in _incremental_openai_frames(stream_method, payload, sid):
                yield frame
            return
        # V1 path unchanged: buffer-then-inspect via _rebuild_sse_entries.
        entries: list[tuple[str, dict[str, Any] | None]] = []
        try:
            result = stream_method(copy.deepcopy(payload))
            async for item in _iterate_stream_result(result):
                if isinstance(item, dict):
                    item = _openai_completion_to_chunk(item)
                for line in _item_to_sse_lines(item):
                    stripped = line.strip()
                    if stripped.startswith("data:"):
                        data_part = stripped[len("data:"):].strip()
                        if data_part == "[DONE]":
                            continue
                        try:
                            obj = json.loads(data_part)
                        except Exception:
                            continue  # drop opaque unparseable data line
                        if not isinstance(obj, dict):
                            continue  # drop opaque non-object data line
                        entries.append((line + "\n", obj))
                    elif stripped == "":
                        entries.append(("\n", None))
                    else:
                        entries.append((line + "\n", None))
        except Exception as exc:  # noqa: BLE001 - surfaced as SSE error frame
            yield _sse_data_frame(
                {"error": "upstream_llm_error", "error_type": type(exc).__name__}
            )
            yield "data: [DONE]\n\n"
            return
        for _line in await _rebuild_sse_entries(entries, sid):
            yield _line
        yield "data: [DONE]\n\n"

    async def _openai_fallback_sse_frames(
        client: Any, payload: dict[str, Any], sid: str
    ) -> list[str]:
        """Re-emit a non-streaming completion as inspected SSE frames."""
        upstream = await client.chat_completions(copy.deepcopy(payload))
        if not isinstance(upstream, dict):
            raise ValueError("upstream response is not a JSON object")
        chunk = _openai_completion_to_chunk(upstream)
        # Inspect EVERY leaf (all choices, content/refusal/
        # reasoning_content, numerics, keys) — not just choices[0].
        _chunk_finals: dict[tuple[Any, ...], str] = {}
        for _path, _leaf in _string_leaves(chunk):
            if not _leaf:
                continue
            _d, _final = await _inspect_stream_text(sid, _leaf)
            if _final != _leaf:
                _chunk_finals[_path] = _final
        if _chunk_finals:
            _apply_leaf_finals(chunk, _chunk_finals, set())
        frames = [_sse_data_frame(chunk), "data: [DONE]\n\n"]
        return frames

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> Response:
        # Gateway auth: single shared operator token model -- the
        # credentialed caller chooses the session via the
        # X-Aegis-Session-Id header; any holder of the internal token
        # may select any session id.
        _require_internal(request)
        sid = _session_id(request)
        client = app.state.llm_client
        if client is None:
            return JSONResponse(
                {"error": "upstream_llm_not_configured"}, status_code=503
            )
        payload = await _read_json_body(request)

        # User-turn ingress BEFORE the upstream call: only role=="user"
        # texts become engine turns, aligned by SHA-256 fingerprint so a
        # replayed transcript does not re-register old user turns.
        user_texts = _extract_user_texts(payload)
        fingerprints = [
            hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
            for text in user_texts
        ]
        counts = user_fingerprint_counts.setdefault(sid, {})
        order = user_fingerprint_order.setdefault(sid, deque())
        # Match against a working copy: matched occurrences decrement
        # the copy (remaining unconsumed prior occurrences), while the
        # stored counts keep prior occurrences plus pending new ones,
        # so any replay (reordered, trimmed, or repeated) matches.
        working = dict(counts)
        pending: list[str] = []
        new_pairs: list[tuple[str, str]] = []
        for fingerprint, text in zip(fingerprints, user_texts, strict=True):
            if working.get(fingerprint, 0) > 0:
                working[fingerprint] -= 1
            else:
                new_pairs.append((fingerprint, text))
                pending.append(fingerprint)
        turn_events: list[AuditEvent] = [
            engine.begin_user_turn(sid, text) for _fp, text in new_pairs
        ]
        await _write_events(turn_events)
        ingress = engine.get_last_ingress_verdict(sid)
        if ingress is not None and ingress.get("action") == "block":
            return JSONResponse(
                {
                    "error": "l0_ingress_blocked",
                    "reason_codes": ingress.get("reason_codes", []),
                    "verdict_hash": ingress.get("verdict_hash"),
                },
                status_code=403,
            )
        for fingerprint in pending:
            if fingerprint not in counts:
                counts[fingerprint] = 0
                order.append(fingerprint)
                while len(order) > _MAX_FINGERPRINTS_PER_SESSION:
                    oldest = order.popleft()
                    counts.pop(oldest, None)
            counts[fingerprint] = counts.get(fingerprint, 0) + 1

        _l5_apply_payload(payload, sid, "openai")

        if payload.get("stream") is True:
            stream_headers = {
                "Cache-Control": "no-cache",
                "X-Aegis-Session-Id": sid,
            }
            stream_method = _find_openai_stream_method(client)
            if stream_method is None:
                try:
                    frames = await _openai_fallback_sse_frames(client, payload, sid)
                except Exception as exc:  # noqa: BLE001 - mapped to 502
                    return JSONResponse(
                        {"error": "upstream_llm_error", "error_type": type(exc).__name__},
                        status_code=502,
                    )
                return StreamingResponse(
                    iter(frames),
                    media_type="text/event-stream",
                    headers=stream_headers,
                )
            return StreamingResponse(
                _openai_sse_generator(stream_method, payload, sid),
                media_type="text/event-stream",
                headers=stream_headers,
            )

        try:
            upstream = await client.chat_completions(copy.deepcopy(payload))
        except Exception as exc:  # noqa: BLE001 - mapped to a generic 502
            return JSONResponse(
                {"error": "upstream_llm_error", "error_type": type(exc).__name__},
                status_code=502,
            )
        if not isinstance(upstream, dict):
            return JSONResponse(
                {"error": "upstream_llm_error", "error_type": "ValueError"},
                status_code=502,
            )

        response = copy.deepcopy(upstream)
        actions: list[Any] = []

        async def _inspect(text: str) -> tuple[Any, str]:
            # Pre-sanitize lone surrogates so engine canonicalization
            # (percent/entity decoding, utf-8 encoding) cannot crash;
            # the caller sanitizes final_text again when placing it.
            decision, final_text, event = engine.inspect_assistant_response(
                sid, _sanitize_lone_surrogates(text), mode=config.egress_mode
            )
            await _write_events([event])
            actions.append(getattr(decision.action, "name", str(decision.action)))
            return decision, final_text

        async def _handle_arguments_node(arguments: Any) -> Any:
            # Tool-call arguments are inspected whole (never leaf-by-
            # leaf) so dict/list arguments keep their object shape on
            # ALLOW and are replaced by the inspected string otherwise.
            if arguments is None:
                return None
            if isinstance(arguments, str):
                _decision, final_text = await _inspect(arguments)
                return _sanitize_lone_surrogates(final_text)
            try:
                serialized = json.dumps(arguments, default=str)
            except (TypeError, ValueError):
                serialized = json.dumps(str(arguments))
            decision, final_text = await _inspect(serialized)
            if decision.action != DecisionAction.ALLOW:
                return _sanitize_lone_surrogates(final_text)
            return _sanitize_lone_surrogates_in_obj(arguments)

        async def _process(value: Any, key: Any = None) -> Any:
            # Generic recursive L4 walk over the ENTIRE upstream
            # response: every dict key and string leaf anywhere
            # (bare-string choices, choices-as-dict, top-level
            # error.message, legacy text, message/delta content,
            # refusal, tool_calls[].id, function.name, ...) is
            # inspected. DENY/SANITIZE leaves take the inspected
            # final text; ALLOW leaves are returned unchanged (the
            # final surrogate pass below still replaces lone
            # surrogates with U+FFFD). A key named "arguments" is
            # the tool-call node special case: it is inspected whole
            # via _handle_arguments_node and never recursed into.
            if key == "arguments":
                return await _handle_arguments_node(value)
            if isinstance(value, bool):
                return value
            if isinstance(value, (int, float)):
                decision, final_text = await _inspect(str(value))
                if decision.action == DecisionAction.ALLOW:
                    return value
                return _sanitize_lone_surrogates(final_text)
            if isinstance(value, str):
                decision, final_text = await _inspect(value)
                if decision.action == DecisionAction.ALLOW:
                    return value
                return _sanitize_lone_surrogates(final_text)
            if isinstance(value, dict):
                processed: dict[Any, Any] = {}
                for orig_key, item_value in value.items():
                    if isinstance(orig_key, str):
                        _key_decision, final_key = await _inspect(orig_key)
                        new_key = _sanitize_lone_surrogates(final_key)
                    else:
                        new_key = orig_key
                    if new_key in processed:
                        continue
                    processed[new_key] = await _process(item_value, orig_key)
                return processed
            if isinstance(value, list):
                return [await _process(item) for item in value]
            if isinstance(value, tuple):
                return tuple([await _process(item) for item in value])
            return value

        response = await _process(response)

        # Final surrogate-only pass over the whole response (fields
        # outside choices and dict keys included) so JSON encoding
        # can never crash on upstream-returned lone surrogates.
        response = _sanitize_lone_surrogates_in_obj(response)

        if "DENY" in actions:
            aggregate = "DENY"
        elif "SANITIZE_AND_ALLOW" in actions:
            aggregate = "SANITIZE_AND_ALLOW"
        else:
            aggregate = "ALLOW"
        return JSONResponse(
            response,
            headers={
                "X-Aegis-Session-Id": sid,
                "X-Aegis-Egress-Decision": aggregate,
            },
        )

    # -- Anthropic messages proxy --------------------------------------------------
    _ANTHROPIC_NONSTREAM_METHODS = (
        "messages",
        "anthropic_messages",
        "create_message",
        "messages_create",
        "create_messages",
        "post_messages",
    )
    _ANTHROPIC_STREAM_METHODS = (
        "messages_stream",
        "stream_messages",
        "anthropic_messages_stream",
        "stream_create_message",
        "create_message_stream",
        "stream",
    )

    def _anthropic_candidates() -> list[Any]:
        candidates: list[Any] = []
        injected = anthropic_client or getattr(app.state, "anthropic_client", None)
        if injected is not None:
            candidates.append(injected)
        if resolved_llm_client is not None and not isinstance(
            resolved_llm_client, HTTPUpstreamLLMClient
        ):
            candidates.append(resolved_llm_client)
        return candidates

    def _find_anthropic_method(stream: bool) -> tuple[Any, Any]:
        names = _ANTHROPIC_STREAM_METHODS if stream else _ANTHROPIC_NONSTREAM_METHODS
        for candidate in _anthropic_candidates():
            method = _find_stream_method(candidate, names)
            if method is not None:
                return candidate, method
        return None, None

    def _anthropic_outbound_headers(request: Request) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if config.upstream_api_key:
            headers["x-api-key"] = config.upstream_api_key
            headers["Authorization"] = f"Bearer {config.upstream_api_key}"
        for name in ("anthropic-version", "anthropic-beta"):
            value = _safe_header_value(request.headers.get(name))
            if value:
                headers[name] = value
        return headers

    async def _inspect_anthropic_message(
        data: dict[str, Any], sid: str
    ) -> dict[str, Any]:
        # Inspect every leaf of the whole message (text + thinking +
        # tool_use inputs), including numeric leaves via their text
        # form, mirroring the non-streaming OpenAI whole walk.
        processed = copy.deepcopy(data)
        targets: list[tuple[tuple[Any, ...], str]] = list(_string_leaves(processed))

        def _numeric_leaves(obj: Any, prefix: tuple[Any, ...] = ()) -> None:
            if isinstance(obj, bool):
                return
            if isinstance(obj, (int, float)):
                targets.append((prefix, str(obj)))
            elif isinstance(obj, dict):
                for k, v in obj.items():
                    _numeric_leaves(v, prefix + (k,))
            elif isinstance(obj, list):
                for i, v in enumerate(obj):
                    _numeric_leaves(v, prefix + (i,))

        seen_texts: dict[str, str] = {}
        dirty: dict[tuple[Any, ...], str] = {}
        for path, leaf in targets:
            if not leaf:
                continue
            final_text = seen_texts.get(leaf)
            if final_text is None:
                _decision, final_text = await _inspect_stream_text(sid, leaf)
                seen_texts[leaf] = final_text
            if final_text != leaf:
                dirty[path] = final_text
        if dirty:
            _apply_leaf_finals(processed, dirty, set())
        return processed

    async def _anthropic_sse_generator(items: Any, sid: str) -> AsyncIterator[str]:
        if str(getattr(engine.policy, "policy_version", "")).startswith("2"):
            async for frame in _incremental_anthropic_frames(items, sid):
                yield frame
            return
        # V1 path unchanged: buffer-then-inspect ALL string leaves.
        entries: list[tuple[str, dict[str, Any] | None]] = []
        assembled: dict[tuple[Any, ...], str] = {}
        try:
            async for item in _iterate_stream_result(items):
                for line in _item_to_sse_lines(item):
                    stripped = line.strip()
                    if stripped.startswith("data:"):
                        data_part = stripped[len("data:"):].strip()
                        if data_part in ("", "[DONE]"):
                            entries.append((line + "\n", None))
                            continue
                        try:
                            obj = json.loads(data_part)
                        except Exception:
                            continue  # drop opaque unparseable data line
                        if not isinstance(obj, dict):
                            continue  # drop opaque non-object data line
                        for path, leaf in _string_leaves(obj):
                            assembled[path] = assembled.get(path, "") + leaf
                        entries.append((line + "\n", obj))
                    elif stripped == "":
                        entries.append(("\n", None))
                    else:
                        entries.append((line + "\n", None))
        except Exception as exc:  # noqa: BLE001 - surfaced as SSE error frame
            yield _sse_data_frame(
                {
                    "error": "upstream_anthropic_error",
                    "error_type": type(exc).__name__,
                }
            )
            return
        for _line in await _rebuild_sse_entries(entries, sid):
            yield _line

    def _anthropic_frames_from_message(data: dict[str, Any]) -> list[str]:
        text = "".join(_anthropic_block_texts(data.get("content")))
        raw_model = data.get("model")
        model = raw_model if isinstance(raw_model, str) else "unknown"
        raw_id = data.get("id")
        msg_id = raw_id if isinstance(raw_id, str) else "msg_sidecar"

        def _event_with_data(event: str, payload: dict[str, Any]) -> list[str]:
            return [f"event: {event}\n", _sse_data_frame(payload)]

        frames: list[str] = []
        frames += _event_with_data(
            "message_start",
            {
                "type": "message_start",
                "message": {
                    "id": msg_id,
                    "type": "message",
                    "role": "assistant",
                    "content": [],
                    "model": model,
                    "stop_reason": None,
                    "usage": {},
                },
            },
        )
        frames += _event_with_data(
            "content_block_start",
            {
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "text", "text": ""},
            },
        )
        frames += _event_with_data(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": text},
            },
        )
        frames += _event_with_data(
            "content_block_stop",
            {"type": "content_block_stop", "index": 0},
        )
        frames += _event_with_data(
            "message_delta",
            {
                "type": "message_delta",
                "delta": {"stop_reason": "end_turn"},
                "usage": {},
            },
        )
        frames += _event_with_data("message_stop", {"type": "message_stop"})
        return frames

    @app.post("/v1/messages")
    async def anthropic_messages(request: Request) -> Response:
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            return forbidden
        _require_internal(request)
        sid = request.headers.get("X-Aegis-Session-Id") or "default-anthropic"
        body = await _read_json_body(request)
        extracted = _extract_anthropic_user_text(body)
        if extracted.strip():
            turn_event = engine.begin_user_turn(sid, extracted)
            await _write_events([turn_event])
            ingress = engine.get_last_ingress_verdict(sid)
            if ingress is not None and ingress.get("action") == "block":
                return JSONResponse(
                    {
                        "error": "l0_ingress_blocked",
                        "reason_codes": ingress.get("reason_codes", []),
                        "verdict_hash": ingress.get("verdict_hash"),
                    },
                    status_code=403,
                )
        _l5_apply_payload(body, sid, "anthropic")
        stream = body.get("stream") is True
        stream_headers = {
            "Cache-Control": "no-cache",
            "X-Aegis-Session-Id": sid,
        }

        if stream:
            _candidate, stream_method = _find_anthropic_method(stream=True)
            if stream_method is not None:
                try:
                    stream_result = stream_method(copy.deepcopy(body))
                except Exception as exc:  # noqa: BLE001 - mapped to 502
                    return JSONResponse(
                        {"error": "upstream_anthropic_error", "error_type": type(exc).__name__},
                        status_code=502,
                    )
                return StreamingResponse(
                    _anthropic_sse_generator(stream_result, sid),
                    media_type="text/event-stream",
                    headers=stream_headers,
                )
            _candidate, message_method = _find_anthropic_method(stream=False)
            if message_method is not None:
                try:
                    result = message_method(copy.deepcopy(body))
                    if inspect.isawaitable(result):
                        result = await result
                except Exception as exc:  # noqa: BLE001 - mapped to 502
                    return JSONResponse(
                        {"error": "upstream_anthropic_error", "error_type": type(exc).__name__},
                        status_code=502,
                    )
                status, data = _coerce_status_and_dict(result)
                if data is None:
                    return JSONResponse(
                        {"error": "upstream_anthropic_error", "error_type": "ValueError"},
                        status_code=502,
                    )
                processed = await _inspect_anthropic_message(data, sid)
                return StreamingResponse(
                    iter(_anthropic_frames_from_message(processed)),
                    media_type="text/event-stream",
                    headers=stream_headers,
                )
            url = _anthropic_messages_url(
                config.upstream_anthropic_url or config.upstream_llm_url
            )
            if url is None:
                return JSONResponse(
                    {"error": "upstream_anthropic_not_configured"}, status_code=503
                )

            async def _http_lines() -> AsyncIterator[str]:
                async with _outbound_http_client() as http_client:
                    async with http_client.stream(
                        "POST",
                        url,
                        json=copy.deepcopy(body),
                        headers=_anthropic_outbound_headers(request),
                    ) as upstream_response:
                        if upstream_response.status_code >= 400:
                            await upstream_response.aread()
                            yield _sse_data_frame(
                                {
                                    "error": "upstream_anthropic_error",
                                    "status": upstream_response.status_code,
                                }
                            )
                            return
                        async for http_line in upstream_response.aiter_lines():
                            yield http_line

            return StreamingResponse(
                _anthropic_sse_generator(_http_lines(), sid),
                media_type="text/event-stream",
                headers=stream_headers,
            )

        _candidate, message_method = _find_anthropic_method(stream=False)
        if message_method is not None:
            try:
                result = message_method(copy.deepcopy(body))
                if inspect.isawaitable(result):
                    result = await result
            except Exception as exc:  # noqa: BLE001 - mapped to 502
                return JSONResponse(
                    {"error": "upstream_anthropic_error", "error_type": type(exc).__name__},
                    status_code=502,
                )
            status, data = _coerce_status_and_dict(result)
            if data is None:
                return JSONResponse(
                    {"error": "upstream_anthropic_error", "error_type": "ValueError"},
                    status_code=502,
                )
            processed = await _inspect_anthropic_message(
                _sanitize_lone_surrogates_in_obj(copy.deepcopy(data)), sid
            )
            return JSONResponse(
                processed,
                status_code=status,
                headers={"X-Aegis-Session-Id": sid},
            )

        url = _anthropic_messages_url(
            config.upstream_anthropic_url or config.upstream_llm_url
        )
        if url is None:
            return JSONResponse(
                {"error": "upstream_anthropic_not_configured"}, status_code=503
            )
        try:
            async with _outbound_http_client() as http_client:
                upstream_response = await http_client.post(
                    url,
                    json=copy.deepcopy(body),
                    headers=_anthropic_outbound_headers(request),
                )
                upstream_status = upstream_response.status_code
                raw_content = upstream_response.content
                content_type = upstream_response.headers.get("content-type")
                try:
                    upstream_data = upstream_response.json()
                except Exception:
                    upstream_data = None
        except Exception as exc:  # noqa: BLE001 - mapped to 502
            return JSONResponse(
                {"error": "upstream_anthropic_error", "error_type": type(exc).__name__},
                status_code=502,
            )
        if not isinstance(upstream_data, dict):
            # Never passthrough uninspected: inspect raw text form.
            _raw_text = (
                raw_content.decode("utf-8", "surrogatepass")
                if isinstance(raw_content, (bytes, bytearray))
                else str(raw_content or "")
            )
            _d, _final_text = await _inspect_stream_text(sid, _raw_text)
            return Response(
                content=_final_text.encode("utf-8", "surrogatepass"),
                status_code=upstream_status,
                media_type=content_type,
            )
        processed = await _inspect_anthropic_message(
            _sanitize_lone_surrogates_in_obj(copy.deepcopy(upstream_data)), sid
        )
        return JSONResponse(
            processed,
            status_code=upstream_status,
            headers={"X-Aegis-Session-Id": sid},
        )

    # -- MCP proxy ---------------------------------------------------------------
    @app.post("/mcp/{server_id}", response_model=None)
    async def mcp_proxy(server_id: str, request: Request) -> JSONResponse | Response:
        # Origin first: a forbidden Origin is rejected before auth,
        # engine, or bridge work, so it causes no side effects.
        # Inbound Mcp-Method/Mcp-Name telemetry headers are accepted
        # and ignored (there is no strict header allowlist here).
        sid = _session_id(request)
        mcp_before = len(engine.get_audit_events(sid))

        async def _flush_mcp_audit(*, denied: bool = False) -> None:
            """Flush this request's engine audit slice to the sink.

            When the slice is empty (e.g. ping/tools-list handled
            without engine events) and a sink is configured,
            synthesise one mcp_ingress event so /mcp never produces
            zero audit lines.  No sink -> no-op (behaviour unchanged).
            Layer label: try "MCP_PROXY" and fall back to "SYSTEM"
            when the AuditEvent model's layer literal predates the
            MCP_PROXY extension.
            """
            if audit_sink is None:
                return
            events = engine.get_audit_events(sid)[mcp_before:]
            if events:
                await _write_events(events)
                return
            method_hint: Any = None
            try:
                current_body = body
            except Exception:
                current_body = None
            if isinstance(current_body, dict):
                raw_method = current_body.get("method")
                method_hint = raw_method if isinstance(raw_method, str) else None
            elif isinstance(current_body, list):
                method_hint = "batch"
            session = engine.get_or_create_session(sid)
            event_kwargs: dict[str, Any] = {
                "event_id": str(uuid.uuid4()),
                "session_id": sid,
                "turn_id": session.current_turn,
                "event_type": "mcp_ingress",
                "server_id": server_id,
                "tool_name": None,
                "decision": DecisionAction.DENY if denied else DecisionAction.ALLOW,
                "reason_code": "MCP_REQUEST_REJECTED" if denied else "MCP_REQUEST",
                "label": session.context_label,
                "details": {"server_id": server_id, "method": method_hint},
                "timestamp": datetime.now(timezone.utc),
            }
            try:
                event = AuditEvent(layer="MCP_PROXY", **event_kwargs)
            except Exception:
                event = AuditEvent(layer="SYSTEM", **event_kwargs)
            await _write_events([event])

        # Origin/auth rejections still produce an audit ingress line
        # when a sink is configured (never zero lines on /mcp).
        forbidden = _forbidden_origin(request)
        if forbidden is not None:
            await _flush_mcp_audit(denied=True)
            return forbidden
        try:
            _require_internal(request)
        except HTTPException:
            await _flush_mcp_audit(denied=True)
            raise

        try:
            body = await _read_json_body(request, allow_list=True)
        except HTTPException as exc:
            if exc.status_code == 413:
                await _flush_mcp_audit()
                raise
            body = None

        def _parse_error() -> JSONResponse:
            return JSONResponse(
                _sanitize_lone_surrogates_in_obj(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "parse error"},
                    }
                )
            )

        upstream_url = (config.mcp_http_upstreams or {}).get(server_id)
        handler = handlers.get(server_id)

        def _bridge_and_forward() -> tuple[Any, Any]:
            cache_key = (server_id, sid)
            bridge = bridges.get(cache_key)
            if bridge is None:
                bridge = MCPBridge(mcp_backend, session_id=sid, server_id=server_id)
                bridges[cache_key] = bridge
                while len(bridges) > _MAX_BRIDGES:
                    oldest_key = next(iter(bridges))
                    del bridges[oldest_key]

            async def _forward(message: dict[str, Any]) -> Any:
                if handler is not None:
                    return await handler(copy.deepcopy(message))
                async with httpx.AsyncClient(timeout=30.0) as http_client:
                    upstream_response = await http_client.post(
                        str(upstream_url),
                        json=message,
                        headers={"Content-Type": "application/json"},
                    )
                    if upstream_response.status_code >= 400:
                        raise RuntimeError(
                            f"upstream HTTP {upstream_response.status_code}"
                        )
                    return upstream_response.json()

            return bridge, _forward

        # Batch policy (MCP 2026-07-28 removed JSON-RPC batching):
        # existing behaviour is kept for every batch that contains a
        # request (an "id" key) or a non-object item, and for an empty
        # batch -- all are parse errors, as before. The only accepted
        # batch is one where EVERY item is a notification (a "method"
        # string and no "id" key): items are forwarded through the
        # bridge and the batch answers 202 with an empty body,
        # mirroring single notifications.
        if isinstance(body, list):
            if not body or not all(
                isinstance(item, dict)
                and isinstance(item.get("method"), str)
                and "id" not in item
                for item in body
            ):
                await _flush_mcp_audit()
                return _parse_error()
            if handler is None and not upstream_url:
                await _flush_mcp_audit()
                return Response(status_code=202)
            bridge, forward = _bridge_and_forward()
            try:
                for item in body:
                    await bridge.handle_request(copy.deepcopy(item), forward)
            except Exception:
                await _flush_mcp_audit()
                raise
            await _flush_mcp_audit()
            return Response(status_code=202)

        if not isinstance(body, dict):
            await _flush_mcp_audit()
            return _parse_error()

        telemetry = _telemetry_headers(body)
        if handler is None and not upstream_url:
            if "id" not in body:
                await _flush_mcp_audit()
                return Response(status_code=202, headers=telemetry)
            await _flush_mcp_audit()
            return JSONResponse(
                _sanitize_lone_surrogates_in_obj(
                    {
                        "jsonrpc": "2.0",
                        "id": body.get("id"),
                        "error": {
                            "code": -32601,
                            "message": "no upstream MCP server configured",
                        },
                    }
                ),
                headers=telemetry,
            )

        bridge, forward = _bridge_and_forward()
        try:
            result = await bridge.handle_request(copy.deepcopy(body), forward)
        except Exception:
            await _flush_mcp_audit()
            raise
        if result is None:
            # Notification (a "method" with no "id" key) per MCP
            # 2026-07-28: accepted with 202 and an empty body. The
            # bridge returns None only on its id-less path, so this
            # preserves the pre-existing 202 behaviour exactly.
            await _flush_mcp_audit()
            return Response(status_code=202, headers=telemetry)
        result = _sanitize_lone_surrogates_in_obj(result)
        await _flush_mcp_audit()
        return JSONResponse(result, headers=telemetry)

    return app