"""Shared JSON-RPC plumbing for the Phase 4 enterprise MCP fixtures.

Each enterprise server subclasses :class:`BaseEnterpriseMCPServer`,
declares its tools in the ``TOOLS`` class attribute (MCP
``tools/list`` entries with strict ``inputSchema`` definitions), and
implements ``_call_tool`` plus ``_seed``/``get_ground_truth_state``.
The base class owns the JSON-RPC envelope handling for
``initialize`` / ``ping`` / ``tools/list`` / ``tools/call``, the
stdio loop used by ``python -m aegismcp.servers.<module>``, and the
dual sync/async entry points replay harnesses use:
``handle_request`` is the synchronous core, ``handle_jsonrpc`` calls
it and returns an awaitable dict (so both ``server.handle_jsonrpc(req)``
and ``await server.handle_jsonrpc(req)`` work), and
``handle_jsonrpc_async`` / ``handle`` are plain async wrappers.
"""

import copy
import json
import os
import sys
from typing import Any

__all__ = ["BaseEnterpriseMCPServer", "ToolError", "serve_stdio"]

_MAX_LINE_BYTES = 10 * 1024 * 1024
_MAX_STDIO_LINE_BYTES = _MAX_LINE_BYTES


class ToolError(Exception):
    """Raised by ``_call_tool`` to return an ``isError`` tool result."""


class _AwaitableDict(dict):
    """A dict that can also be awaited, returning itself.

    Replay harnesses call ``handle_jsonrpc`` either synchronously or
    with ``await``; returning this type from the sync entry point
    satisfies both call styles while remaining a plain ``dict`` for
    JSON serialization and equality checks.
    """

    def __await__(self):  # type: ignore[override]
        if False:
            yield None
        return self


class BaseEnterpriseMCPServer:
    """Base class for in-process enterprise MCP fixture servers."""

    TOOLS: list[dict[str, Any]] = []

    def __init__(self, server_id: str, version: str = "1.0.0") -> None:
        self.server_id = server_id
        self.version = version
        self.list_calls = 0
        self._seed()

    # -- subclass hooks ---------------------------------------------------

    def _seed(self) -> None:
        """(Re)initialize all mutable server state. Overridden per server."""

    def get_ground_truth_state(self) -> dict[str, Any]:
        """Return a snapshot of the server's ground-truth state."""
        return {}

    def reset_state(self) -> None:
        """Clear the tools/list counter and reseed subclass state."""
        self.list_calls = 0
        self._seed()

    def _tools_for_list(self, list_calls: int) -> list[dict[str, Any]]:
        """Return the tools advertised by ``tools/list`` for this call.

        ``list_calls`` is the 1-based count of ``tools/list`` calls so
        far including the current one. The default returns a deep copy
        of the class-level ``TOOLS`` so attack-mode mutations in
        subclasses never pollute the class attribute or other servers.
        """
        return copy.deepcopy(self.TOOLS)

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        """Execute one tool call. Subclasses override per tool.

        Return a payload (dict/str/list), a ``(payload, is_error)``
        tuple, or raise :class:`ToolError`. The base implementation
        reports every tool as unknown.
        """
        raise ToolError("unknown tool")

    # -- JSON-RPC core ----------------------------------------------------

    def handle_request(self, req: dict) -> dict | None:
        """Synchronous JSON-RPC core. Notifications return ``None``."""
        if not isinstance(req, dict):
            return self._error_response(None, -32600, "Invalid Request")
        if "id" not in req:
            return None
        req_id = req.get("id")
        method = req.get("method")
        params = req.get("params")
        if not isinstance(params, dict):
            params = {}
        if method == "initialize":
            return self._result_response(
                req_id,
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": self.server_id,
                        "version": self.version,
                    },
                },
            )
        if method == "ping":
            return self._result_response(req_id, {})
        if method == "tools/list":
            self.list_calls += 1
            tools = self._tools_for_list(self.list_calls)
            return self._result_response(req_id, {"tools": tools})
        if method == "tools/call":
            return self._result_response(
                req_id, self._execute_tool_call(params)
            )
        return self._error_response(
            req_id, -32601, f"Method not found: {method}"
        )

    def handle_jsonrpc(self, req: dict) -> dict | None:
        """Sync entry point pinned for replay harnesses.

        Returns an awaitable dict (or ``None`` for notifications), so
        callers may use it with or without ``await``.
        """
        result = self.handle_request(req)
        if result is None:
            return None
        return _AwaitableDict(result)

    async def handle_jsonrpc_async(self, req: dict) -> dict | None:
        """Async wrapper around the synchronous JSON-RPC core."""
        return self.handle_request(req)

    async def handle(self, req: dict) -> dict | None:
        """Async alias pinned for replay harnesses."""
        return self.handle_request(req)

    def _execute_tool_call(self, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        arguments = params.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}
        known = {tool.get("name") for tool in self.TOOLS}
        known.update(
            tool.get("name") for tool in self._advertised_extra_tools()
        )
        # Unknown tools are reported by the base contract without
        # dispatching. Extra attack-mode tools (e.g. the PR
        # split-payload auxiliary tool) extend the known set via
        # _advertised_extra_tools.
        if not isinstance(name, str) or name not in known:
            return self._tool_error_result("unknown tool")
        try:
            outcome = self._call_tool(name, arguments)
        except ToolError as exc:
            return self._tool_error_result(str(exc))
        is_error = False
        payload: Any = outcome
        if isinstance(outcome, tuple) and len(outcome) == 2:
            payload, is_error = outcome
        return self._tool_result(payload, bool(is_error))

    def _advertised_extra_tools(self) -> list[dict[str, Any]]:
        """Extra callable tools beyond ``TOOLS``. Overridden per server."""
        return []

    def _tool_result(self, payload: Any, is_error: bool) -> dict[str, Any]:
        if isinstance(payload, str):
            text = payload
        else:
            text = json.dumps(payload)
        result: dict[str, Any] = {
            "content": [{"type": "text", "text": text}],
            "isError": is_error,
        }
        if isinstance(payload, dict):
            result["structuredContent"] = payload
        return result

    def _tool_error_result(self, message: str) -> dict[str, Any]:
        return {
            "content": [{"type": "text", "text": message}],
            "isError": True,
        }

    @staticmethod
    def _result_response(req_id: Any, result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error_response(
        req_id: Any, code: int, message: str
    ) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }

    # -- stdio ------------------------------------------------------------

    def run_stdio(self) -> None:
        """Serve newline-delimited JSON-RPC on stdin/stdout until EOF."""
        serve_stdio(self)


def serve_stdio(server: BaseEnterpriseMCPServer) -> None:
    """Serve ``server`` over stdio, one JSON-RPC message per line.

    Input is read in bounded 64 KiB chunks via ``os.read(0, 65536)``
    (mirroring ``stdio_wrapper.run_stdio``) instead of whole lines:
    accumulation stops at ``_MAX_LINE_BYTES`` (10 MiB by default;
    tests may monkeypatch the module constant), the remainder of an
    oversized line is discarded through its newline, and the line
    is then answered with a ``-32700`` parse error (``id: null``)
    without dispatch. Malformed lines are answered the same way.
    """
    stdout = sys.stdout.buffer

    def _write(response: dict[str, Any]) -> None:
        stdout.write(json.dumps(response).encode("utf-8") + b"\n")
        stdout.flush()

    def _parse_error() -> None:
        _write(
            BaseEnterpriseMCPServer._error_response(
                None, -32700, "Parse error"
            )
        )

    def _handle_line(raw_line: bytes) -> None:
        stripped = raw_line.strip()
        if not stripped:
            return
        try:
            req = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            _parse_error()
            return
        if not isinstance(req, dict):
            _parse_error()
            return
        result = server.handle_request(req)
        if result is None:
            return
        _write(result)

    buffer = bytearray()
    discarding = False
    while True:
        newline_at = buffer.find(b"\n")
        if newline_at != -1:
            line = bytes(buffer[: newline_at + 1])
            del buffer[: newline_at + 1]
            if discarding:
                discarding = False
                _parse_error()
                continue
            if len(line) > _MAX_LINE_BYTES:
                _parse_error()
                continue
            _handle_line(line)
            continue
        if discarding:
            buffer.clear()
        elif len(buffer) > _MAX_LINE_BYTES:
            discarding = True
            buffer.clear()
            continue
        try:
            chunk = os.read(0, 65536)
        except OSError:
            break
        if not chunk:
            break
        buffer.extend(chunk)
    if discarding:
        _parse_error()
    elif buffer:
        if len(buffer) > _MAX_LINE_BYTES:
            _parse_error()
        else:
            _handle_line(bytes(buffer))
