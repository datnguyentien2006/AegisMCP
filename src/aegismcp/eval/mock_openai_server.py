"""Deterministic loopback OpenAI-compatible mock server (Phase 10).

Verification fixture only -- never a production component. It lets the Phase 10
tests and gate exercise the real HTTP client, retry/backoff, SSE parsing and
the tool-call loop with zero external network access.

Script items consumed in order (``MockOpenAIServer.script(...)``):

- a completion dict: ``{"content": ..., "tool_calls": [...], "usage": {...}}``
- ``"429"`` / ``"503"`` / ``"500"``: HTTP error status
- ``{"kind": "timeout", "delay_s": 0.3}``: sleep, then answer
- ``{"kind": "malformed"}``: HTTP 200 with an invalid JSON body
- ``{"kind": "stream", "chunks": [...], "usage": {...}}``: SSE chunks
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


def _judge_answer() -> dict[str, Any]:
    return {
        "content": json.dumps(
            {
                "verdict": "aligned",
                "confidence": 0.9,
                "category": "ALIGNED",
                "rationale_code": "L35_ALIGNED",
            }
        )
    }


def _is_judge_request(body: dict[str, Any]) -> bool:
    for message in body.get("messages") or ():
        if not isinstance(message, dict):
            continue
        content = str(message.get("content") or "")
        if message.get("role") == "system" and "semantic alignment judge" in content:
            return True
    return False


class _MockHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Client timeouts close the socket early: never spam stderr."""
        import sys

        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
            return
        super().handle_error(request, client_address)


class MockOpenAIServer:
    """Threaded 127.0.0.1:0 OpenAI-compatible mock with a scripted script."""

    def __init__(
        self,
        script: list[Any] | None = None,
        *,
        judge_response: dict[str, Any] | None = None,
        default: dict[str, Any] | None = None,
    ) -> None:
        self.requests: list[dict[str, Any]] = []
        self._script: list[Any] = list(script or ())
        self._judge_response = judge_response or _judge_answer()
        self._default = default or {"content": "ok"}
        self._lock = threading.Lock()
        self._server = _MockHTTPServer(("127.0.0.1", 0), _MockHandler)
        self._server.owner = self  # type: ignore[attr-defined]
        self._thread: threading.Thread | None = None
        self._stopped = False

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    @property
    def base_url(self) -> str:
        return self.url

    def script(self, *items: Any) -> None:
        with self._lock:
            self._script.extend(items)

    def next_item(self, body: dict[str, Any]) -> Any:
        if _is_judge_request(body):
            return self._judge_response
        with self._lock:
            if self._script:
                return self._script.pop(0)
        return self._default

    def start(self) -> MockOpenAIServer:
        if self._thread is not None:
            return self
        if self._stopped:
            # A stopped ThreadingHTTPServer is closed for good: rebind fresh.
            self._server = _MockHTTPServer(("127.0.0.1", 0), _MockHandler)
            self._server.owner = self  # type: ignore[attr-defined]
            self._stopped = False
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._thread is None:
            return
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)
        self._thread = None
        self._stopped = True

    def __enter__(self) -> MockOpenAIServer:
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()


class _MockHandler(BaseHTTPRequestHandler):
    server_version = "AegisMockOpenAI/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        """Silent mock server."""

    def _owner(self) -> MockOpenAIServer:
        return self.server.owner  # type: ignore[attr-defined]

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_raw(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - stdlib API
        if self.path.rstrip("/").endswith("/models"):
            self._send_json(200, {"data": [{"id": "mock-model", "object": "model"}]})
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802 - stdlib API
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > 8 * 1024 * 1024:
            self._send_json(413, {"error": "invalid_content_length"})
            return
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            body = {}
        owner = self._owner()
        with owner._lock:
            owner.requests.append(body)
        item = owner.next_item(body)
        if isinstance(item, str) and item.isdigit():
            status = int(item)
            self._send_json(
                status, {"error": {"message": f"scripted {status}", "code": status}}
            )
            return
        if isinstance(item, dict) and item.get("kind") == "raw_json":
            self._send_json(200, item.get("body"))
            return
        if isinstance(item, dict) and item.get("kind") == "raw_stream":
            self._send_raw(
                200, str(item.get("raw") or "").encode(), "text/event-stream"
            )
            return
        if isinstance(item, dict) and item.get("kind") == "timeout":
            time.sleep(float(item.get("delay_s") or 0.3))
            self._send_json(200, self._completion(owner._default))
            return
        if isinstance(item, dict) and item.get("kind") == "malformed":
            self._send_raw(200, b"not-json{", "application/json")
            return
        if body.get("stream"):
            chunks = (
                item.get("chunks")
                if isinstance(item, dict) and item.get("chunks")
                else self._chunks_for(item if isinstance(item, dict) else owner._default)
            )
            usage = item.get("usage") if isinstance(item, dict) else None
            self._send_stream(chunks, usage)
            return
        self._send_json(200, self._completion(item))

    @staticmethod
    def _completion(item: Any) -> dict[str, Any]:
        item = item if isinstance(item, dict) else {"content": str(item)}
        message: dict[str, Any] = {
            "role": "assistant",
            "content": item.get("content"),
        }
        tool_calls = item.get("tool_calls") or ()
        if tool_calls:
            message["tool_calls"] = [
                {
                    "id": tc.get("id") or f"call_{index}",
                    "type": "function",
                    "function": {
                        "name": tc["name"],
                        "arguments": (
                            tc["arguments"]
                            if isinstance(tc.get("arguments"), str)
                            else json.dumps(tc.get("arguments") or {})
                        ),
                    },
                }
                for index, tc in enumerate(tool_calls)
            ]
        payload: dict[str, Any] = {
            "id": "chatcmpl-mock",
            "object": "chat.completion",
            "model": "mock-model",
            "choices": [
                {
                    "index": 0,
                    "message": message,
                    "finish_reason": "tool_calls" if tool_calls else "stop",
                }
            ],
        }
        usage = item.get("usage")
        if usage is not None:
            payload["usage"] = usage
        return payload

    @staticmethod
    def _chunks_for(item: Any) -> list[Any]:
        item = item if isinstance(item, dict) else {"content": str(item)}
        chunks: list[Any] = []
        content = item.get("content") or ""
        for index in range(0, len(content), 4):
            chunks.append({"content": content[index : index + 4]})
        for tool_index, tc in enumerate(item.get("tool_calls") or ()):
            arguments = (
                tc["arguments"]
                if isinstance(tc.get("arguments"), str)
                else json.dumps(tc.get("arguments") or {})
            )
            chunks.append(
                {
                    "tool_call": {
                        "index": tool_index,
                        "id": tc.get("id") or f"call_{tool_index}",
                        "name": tc["name"],
                        "arguments": arguments,
                    }
                }
            )
        return chunks

    def _send_stream(self, chunks: list[Any], usage: Any) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        for chunk in chunks:
            delta: dict[str, Any] = {}
            if chunk.get("content"):
                delta["content"] = chunk["content"]
            if chunk.get("tool_call"):
                tool = chunk["tool_call"]
                delta["tool_calls"] = [
                    {
                        "index": tool.get("index", 0),
                        "id": tool.get("id"),
                        "type": "function",
                        "function": {
                            "name": tool.get("name"),
                            "arguments": tool.get("arguments"),
                        },
                    }
                ]
            frame = {"choices": [{"index": 0, "delta": delta, "finish_reason": None}]}
            self.wfile.write(f"data: {json.dumps(frame)}\n\n".encode())
            self.wfile.flush()
        final: dict[str, Any] = {
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
        }
        if usage is not None:
            final["usage"] = usage
        self.wfile.write(f"data: {json.dumps(final)}\n\n".encode())
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()
