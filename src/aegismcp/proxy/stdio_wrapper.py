"""Stdio transport wrapping an upstream MCP server behind the bridge.

The wrapper spawns the upstream server as a subprocess, forwards NDJSON
JSON-RPC messages to it through a demultiplexing reader loop (responses
resolved by id, notifications delivered separately, server-initiated
requests blocked) through
:class:`~aegismcp.proxy.mcp_bridge.MCPBridge`, and writes bridge responses
back to its own stdin/stdout. ``serve`` drives the loop over an
``asyncio`` reader/writer pair; ``run_stdio`` drives it over the process's
real stdio for the CLI entry point.

Oversized upstream or client messages are mapped to JSON-RPC parse
errors (``-32700``) by request id instead of being forwarded.
"""

import asyncio
import inspect
import itertools
import json
import logging
import os
import sys
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from aegismcp.proxy.mcp_bridge import MCPBridge, PolicyBackend, SidecarHTTPBackend

logger = logging.getLogger(__name__)

__all__ = ["MAX_JSONRPC_BYTES", "StdioMCPWrapper"]

MAX_JSONRPC_BYTES = 10 * 1024 * 1024


class _Oversized(Exception):
    """An upstream or client message exceeded MAX_JSONRPC_BYTES."""

    _aegis_propagate = True


_OversizedMessage = _Oversized


class _ParseError(Exception):
    """An upstream message was not a JSON object."""

    _aegis_propagate = True


_Parse = _ParseError


def _error_bytes(req_id: Any, code: int, message: str) -> bytes:
    payload = {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }
    return (json.dumps(payload) + "\n").encode("utf-8")


def _oversized_response(id: Any = None) -> bytes:
    return _error_bytes(id, -32700, "parse error: message too large")


class _StdoutBufferWriter:
    """Async-adapter over sys.stdout.buffer for run_stdio client writes."""

    def write(self, data: bytes) -> None:
        sys.stdout.buffer.write(data)

    async def drain(self) -> None:
        sys.stdout.buffer.flush()


class StdioMCPWrapper:
    """Owns one upstream MCP subprocess and its MCPBridge."""

    def __init__(
        self,
        upstream_cmd: Sequence[str],
        *,
        bridge: MCPBridge | None = None,
        backend: PolicyBackend | None = None,
        session_id: str = "default",
        server_id: str = "default",
        sidecar_url: str | None = None,
        internal_token: str | None = None,
        request_timeout: float = 30.0,
        allowed_env_vars: tuple[str, ...] = (),
        extra_env: Mapping[str, str] | None = None,
        notification_callback: Callable[[dict], Any] | None = None,
    ) -> None:
        if not upstream_cmd:
            raise ValueError("upstream_cmd required")
        self.upstream_cmd = list(upstream_cmd)
        self.session_id = session_id
        self.server_id = server_id
        self._server_id = server_id
        self.request_timeout = request_timeout
        self.allowed_env_vars: tuple[str, ...] = tuple(allowed_env_vars)
        self.extra_env: Mapping[str, str] | None = (
            dict(extra_env) if extra_env is not None else None
        )
        self.notification_callback = notification_callback
        self._upstream_write_lock = asyncio.Lock()
        self._client_write_lock = asyncio.Lock()
        self._pending: dict[Any, asyncio.Future[dict]] = {}
        self._client_request_queue: asyncio.Queue[bytes] = asyncio.Queue()
        self._client_worker_task: asyncio.Task[None] | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._pending_notifications: deque[dict] = deque(maxlen=100)
        self._client_writer: Any | None = None
        self._pending_client_requests: dict[str, asyncio.Future[dict]] = {}
        self._client_request_seq = itertools.count(1)
        self._client_read_task: asyncio.Task[None] | None = None
        self._client_request_tasks: set[asyncio.Task[None]] = set()
        self._client_semaphore: asyncio.Semaphore | None = None
        self._owned_backend: SidecarHTTPBackend | None = None
        if bridge is not None:
            resolved = bridge
        elif backend is not None:
            resolved = MCPBridge(
                backend, session_id=session_id, server_id=server_id
            )
        elif sidecar_url is not None:
            sidecar = SidecarHTTPBackend(sidecar_url, internal_token or "")
            self._owned_backend = sidecar
            resolved = MCPBridge(
                sidecar, session_id=session_id, server_id=server_id
            )
        else:
            raise ValueError("bridge, backend, or sidecar_url required")
        self.bridge = resolved
        try:
            if getattr(self.bridge, "client_requester", None) is None:
                self.bridge.client_requester = (  # type: ignore[attr-defined]
                    self.send_client_request
                )
        except Exception:
            pass
        self._proc: asyncio.subprocess.Process | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._rx_buffer = bytearray()

    @property
    def proc(self) -> asyncio.subprocess.Process | None:
        """The upstream subprocess handle, or None when not running."""
        return self._proc

    @property
    def upstream_process(self) -> asyncio.subprocess.Process | None:
        """The upstream subprocess handle, or None when not running."""
        return self._proc


    _BASE_ENV_ALLOWLIST = (
        "PATH",
        "SYSTEMROOT",
        "COMSPEC",
        "PATHEXT",
        "WINDIR",
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "PYTHONUTF8",
        "PYTHONIOENCODING",
        "VIRTUAL_ENV",
    )

    def _build_child_env(self) -> dict[str, str]:
        """Build the upstream child environment (never inherit by default).

        Base allowlist intersected with os.environ, plus
        allowed_env_vars taken from os.environ, plus extra_env
        (extra wins). Secrets such as AEGIS_ADMIN_TOKEN,
        AEGIS_INTERNAL_TOKEN, *_API_KEY, and AWS_SECRET_ACCESS_KEY
        are never inherited unless explicitly requested via
        allowed_env_vars or extra_env -- an explicit request wins.
        """
        env = {
            name: os.environ[name]
            for name in self._BASE_ENV_ALLOWLIST
            if name in os.environ
        }
        for name in self.allowed_env_vars:
            if name in os.environ:
                env[name] = os.environ[name]
        if self.extra_env:
            env.update(dict(self.extra_env))
        return env

    async def start(self) -> None:
        """Spawn the upstream server (idempotent while it is running)."""
        if self._proc is not None and self._proc.returncode is None:
            return
        proc = await asyncio.create_subprocess_exec(
            *self.upstream_cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=self._build_child_env(),
        )
        self._proc = proc
        self._rx_buffer = bytearray()
        if proc.stdout is not None:
            try:
                proc.stdout.set_limit(MAX_JSONRPC_BYTES + 1024)
            except Exception:
                pass
        self._stderr_task = asyncio.create_task(self._drain_stderr(proc))
        self._reader_task = asyncio.create_task(
            self._upstream_reader_loop(proc)
        )

    async def _drain_stderr(self, proc: asyncio.subprocess.Process) -> None:
        if proc.stderr is None:
            return
        try:
            while True:
                chunk = await proc.stderr.read(4096)
                if not chunk:
                    break
        except asyncio.CancelledError:
            raise
        except Exception:
            return

    async def _read_upstream_line(
        self, proc: asyncio.subprocess.Process, use_deadline: bool = True
    ) -> bytes:
        """Read one NDJSON line from upstream using bounded chunked reads.

        ``StreamReader.readline()`` is limit-sensitive (its internal
        buffer limit can reject legitimate ~1 MiB lines); chunked reads
        with an explicit bytearray buffer enforce MAX_JSONRPC_BYTES
        deterministically and preserve leftover bytes for the next line.
        """
        assert proc.stdout is not None
        loop = asyncio.get_running_loop()
        deadline = (
            loop.time() + self.request_timeout if use_deadline else None
        )
        while True:
            idx = self._rx_buffer.find(b"\n")
            if idx != -1:
                line = bytes(self._rx_buffer[: idx + 1])
                del self._rx_buffer[: idx + 1]
                return line
            if len(self._rx_buffer) > MAX_JSONRPC_BYTES:
                raise _Oversized("upstream message too large")
            if deadline is None:
                chunk = await proc.stdout.read(65536)
            else:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise TimeoutError("upstream read timed out")
                chunk = await asyncio.wait_for(
                    proc.stdout.read(65536), timeout=remaining
                )
            if not chunk:
                if self._rx_buffer:
                    line = bytes(self._rx_buffer)
                    self._rx_buffer.clear()
                    return line
                return b""
            self._rx_buffer.extend(chunk)

    def _fail_all_pending(self, exc: BaseException) -> None:
        """Fail every pending upstream future with exc (and clear them)."""
        pending = list(self._pending.values())
        self._pending.clear()
        for fut in pending:
            if not fut.done():
                fut.set_exception(exc)

    async def _write_upstream_line(self, line: bytes) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise RuntimeError("upstream not running")
        async with self._upstream_write_lock:
            proc.stdin.write(line)
            await proc.stdin.drain()

    async def _upstream_reader_loop(
        self, proc: asyncio.subprocess.Process | None = None
    ) -> None:
        """Demultiplex upstream lines: responses, notifications, requests.

        Responses resolve pending futures by id. Notifications are
        delivered to notification_callback (awaited when awaitable) or
        queued in _pending_notifications, forwarded raw to the client
        in serve() mode, and list_changed additionally invokes the
        bridge on_tools_list_changed hook when present. Server-initiated
        requests are blocked with a -32004 error response (a future
        bridge hook may handle them instead). Parse errors fail all
        pending futures with _ParseError but the loop continues; an
        oversized line fails all pending with _Oversized and closes;
        EOF fails all pending with RuntimeError("upstream EOF").
        """
        proc = proc if proc is not None else self._proc
        if proc is None:
            return
        while True:
            try:
                line = await self._read_upstream_line(
                    proc, use_deadline=False
                )
            except _Oversized as exc:
                self._fail_all_pending(exc)
                asyncio.create_task(self.close())
                return
            except TimeoutError as exc:
                self._fail_all_pending(exc)
                continue
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._fail_all_pending(exc)
                return
            if not line:
                self._fail_all_pending(RuntimeError("upstream EOF"))
                return
            if len(line) > MAX_JSONRPC_BYTES:
                self._fail_all_pending(
                    _Oversized("upstream message too large")
                )
                asyncio.create_task(self.close())
                return
            try:
                parsed = json.loads(line)
            except Exception:
                self._fail_all_pending(
                    _ParseError("upstream message is not valid JSON")
                )
                continue
            if not isinstance(parsed, dict):
                self._fail_all_pending(
                    _ParseError("upstream message is not a JSON object")
                )
                continue
            msg = parsed
            if "method" in msg and "id" in msg:
                # Server-initiated request: block by default.
                handled = False
                hook = getattr(self.bridge, "on_server_request", None)
                if callable(hook):
                    try:
                        result = hook(msg)
                        if inspect.isawaitable(result):
                            result = await result
                        if isinstance(result, dict):
                            payload = (
                                json.dumps(result) + "\n"
                            ).encode("utf-8")
                            await self._write_upstream_line(payload)
                            handled = True
                    except Exception:
                        handled = False
                if not handled:
                    payload = {
                        "jsonrpc": "2.0",
                        "id": msg.get("id"),
                        "error": {
                            "code": -32004,
                            "message": "server-initiated requests blocked",
                        },
                    }
                    try:
                        await self._write_upstream_line(
                            (json.dumps(payload) + "\n").encode("utf-8")
                        )
                    except Exception:
                        pass
                continue
            if "method" in msg:
                if msg.get("method") == "notifications/tools/list_changed":
                    bridge_hook = getattr(
                        self.bridge, "on_tools_list_changed", None
                    )
                    if callable(bridge_hook):
                        try:
                            result = bridge_hook(self._server_id)
                            if inspect.isawaitable(result):
                                await result
                        except Exception as exc:
                            logger.warning(
                                "L1_LIST_CHANGED_REVERIFY_ERROR server=%s error=%s",
                                self._server_id,
                                type(exc).__name__,
                            )
                if self.notification_callback is not None:
                    try:
                        result = self.notification_callback(msg)
                        if inspect.isawaitable(result):
                            await result
                    except Exception as exc:
                        logger.warning(
                            "NOTIFICATION_CALLBACK_ERROR error=%s",
                            type(exc).__name__,
                        )
                else:
                    self._pending_notifications.append(msg)
                # Never forward raw upstream notifications to the client:
                # they bypass bridge redaction. They are delivered to
                # the callback/queue above only (list_changed handled).
                continue
            if "id" in msg:
                fut = self._pending.pop(msg["id"], None)
                if fut is not None and not fut.done():
                    fut.set_result(msg)
                continue
            # Dict with neither method nor id: ignore.

    async def _forward(self, msg: dict) -> dict | None:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.stdout is None:
            raise RuntimeError("upstream not running")
        if "id" not in msg:
            async with self._upstream_write_lock:
                proc.stdin.write(
                    (json.dumps(msg) + "\n").encode("utf-8")
                )
                await proc.stdin.drain()
            return None
        req_id = msg["id"]
        if req_id in self._pending:
            raise RuntimeError("duplicate in-flight request id")
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict] = loop.create_future()
        # Register before writing so the reader can resolve by id.
        self._pending[req_id] = fut
        try:
            async with self._upstream_write_lock:
                proc.stdin.write(
                    (json.dumps(msg) + "\n").encode("utf-8")
                )
                await proc.stdin.drain()
            return await asyncio.wait_for(
                fut, timeout=self.request_timeout
            )
        except TimeoutError:
            self._pending.pop(req_id, None)
            # A timed-out upstream may still answer late; close so the
            # next request respawns cleanly instead of reading the
            # stale response and misaligning every later call.
            try:
                await self.close()
            except Exception:
                pass
            raise
        except _Oversized:
            try:
                await self.close()
            except Exception:
                pass
            raise
        except _ParseError:
            raise
        except BaseException:
            self._pending.pop(req_id, None)
            raise

    async def handle_line(self, line: bytes) -> bytes | None:
        """Handle one NDJSON client line; return response bytes or None."""
        if len(line) > MAX_JSONRPC_BYTES:
            return _oversized_response(None)
        try:
            req = json.loads(line)
        except Exception:
            return _error_bytes(None, -32700, "parse error")
        if not isinstance(req, dict):
            return _error_bytes(None, -32700, "parse error")
        req_id = req.get("id") if "id" in req else None
        if "id" in req and "method" not in req and req_id in self._pending_client_requests:
            # Direct handle_line use (no serve/run dispatcher): a
            # client response resolves the pending elicitation.
            self._resolve_client_response(req)
            return None
        try:
            await self.start()
            resp = await self.bridge.handle_request(req, self._forward)
            if resp is None:
                return None
            return (json.dumps(resp) + "\n").encode("utf-8")
        except _Oversized:
            return _oversized_response(req_id)
        except _ParseError:
            return _error_bytes(req_id, -32700, "parse error")
        except Exception:
            return _error_bytes(req_id, -32603, "internal error")

    def _get_client_semaphore(self) -> asyncio.Semaphore:
        if self._client_semaphore is None:
            self._client_semaphore = asyncio.Semaphore(16)
        return self._client_semaphore

    async def _write_client_bytes(self, data: bytes) -> None:
        async with self._client_write_lock:
            writer = self._client_writer
            if writer is not None:
                written = writer.write(data)
                if inspect.isawaitable(written):
                    await written
                drain = getattr(writer, "drain", None)
                if callable(drain):
                    drained = drain()
                    if inspect.isawaitable(drained):
                        await drained
            else:
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()

    async def send_client_request(
        self, method: str, params: dict | None = None, timeout_s: float = 60.0
    ) -> dict:
        """Send a JSON-RPC request to the client and await its response.

        Used for elicitation/create: the client response (matched by
        the aegis_elicit_* id) resolves the pending future via the
        client dispatcher. Returns the response result dict (or the
        full response when no result dict is present). Raises
        TimeoutError on timeout and RuntimeError on an error response.
        """
        if params is None:
            params = {}
        seq = next(self._client_request_seq)
        req_id = f"aegis_elicit_{seq}"
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict] = loop.create_future()
        self._pending_client_requests[req_id] = fut
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        data = (json.dumps(payload) + "\n").encode("utf-8")
        try:
            await self._write_client_bytes(data)
            response = await asyncio.wait_for(fut, timeout=timeout_s)
        except BaseException:
            self._pending_client_requests.pop(req_id, None)
            raise
        self._pending_client_requests.pop(req_id, None)
        if not isinstance(response, dict):
            raise RuntimeError("client request failed: invalid response")
        error = response.get("error")
        if error is not None:
            if isinstance(error, dict):
                code = error.get("code", "unknown")
                message = error.get("message", "client request error")
            else:
                code = "unknown"
                message = str(error)
            raise RuntimeError(f"client request failed ({code}): {str(message)[:200]}")
        result = response.get("result")
        if isinstance(result, dict):
            return result
        return response

    def _resolve_client_response(self, msg: dict) -> None:
        req_id = msg.get("id")
        fut = self._pending_client_requests.pop(req_id, None)  # type: ignore[arg-type]
        if fut is not None and not fut.done():
            fut.set_result(msg)

    def _fail_all_client_pending(self, exc: BaseException) -> None:
        pending = list(self._pending_client_requests.values())
        self._pending_client_requests.clear()
        for fut in pending:
            if not fut.done():
                fut.set_exception(exc)

    def _cancel_client_request_tasks(self) -> None:
        try:
            current: asyncio.Task[None] | None = asyncio.current_task()  # type: ignore[assignment]
        except RuntimeError:
            current = None
        for task in list(self._client_request_tasks):
            if task is not current and not task.done():
                task.cancel()

    async def _drain_client_request_tasks(self) -> None:
        """Await in-flight client request tasks on EOF (bounded).

        Draining before cancelling preserves responses for lines
        already read when EOF arrives immediately behind them;
        tasks still running after the request timeout are cancelled.
        """
        try:
            current = asyncio.current_task()
        except RuntimeError:
            current = None
        tasks = [
            task
            for task in list(self._client_request_tasks)
            if not task.done() and task is not current
        ]
        if not tasks:
            return
        timeout = self.request_timeout
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            timeout = 5.0
        try:
            await asyncio.wait_for(
                asyncio.gather(*tasks, return_exceptions=True), timeout=timeout
            )
        except TimeoutError:
            for task in tasks:
                if not task.done():
                    task.cancel()
        except asyncio.CancelledError:
            for task in tasks:
                if not task.done():
                    task.cancel()

    async def _client_worker_loop(self) -> None:
        # Sequential worker: client requests/notifications are handled
        # in arrival order so taint from an earlier ingest is visible
        # to later evaluations. Elicitation responses arrive via the
        # reader loop (not this queue), so awaiting them here cannot
        # deadlock.
        while True:
            line = await self._client_request_queue.get()
            try:
                resp = await self.handle_line(line)
                if resp:
                    await self._write_client_bytes(resp)
            except asyncio.CancelledError:
                raise
            except Exception:
                pass
            finally:
                self._client_request_queue.task_done()

    def _start_client_worker(self) -> None:
        if self._client_worker_task is None or self._client_worker_task.done():
            self._client_worker_task = asyncio.create_task(self._client_worker_loop())

    async def _drain_client_queue(self) -> None:
        timeout = self.request_timeout
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            timeout = 5.0
        try:
            await asyncio.wait_for(self._client_request_queue.join(), timeout=timeout)
        except TimeoutError:
            pass
        except asyncio.CancelledError:
            pass

    def _spawn_client_line_task(self, line: bytes) -> asyncio.Task[None]:
        task = asyncio.create_task(self._run_client_line(line))
        self._client_request_tasks.add(task)
        task.add_done_callback(self._client_request_tasks.discard)
        return task

    async def _run_client_line(self, line: bytes) -> None:
        semaphore = self._get_client_semaphore()
        async with semaphore:
            try:
                resp = await self.handle_line(line)
                if resp:
                    await self._write_client_bytes(resp)
            except asyncio.CancelledError:
                raise
            except Exception:
                return

    async def _dispatch_client_line(self, line: bytes) -> None:
        """Classify one client line: request, response, or notification.

        Client requests and notifications are handled concurrently by
        spawned tasks (bounded by a 16-slot semaphore) so a request
        awaiting an elicitation response does not block the reader
        from delivering that response. Client responses (id only)
        resolve pending send_client_request futures.
        """
        if len(line) <= MAX_JSONRPC_BYTES:
            try:
                msg = json.loads(line)
            except Exception:
                msg = None
            if isinstance(msg, dict):
                if "id" in msg and "method" not in msg:
                    self._resolve_client_response(msg)
                    return
                # Requests + notifications keep arrival order in the
                # sequential worker queue (taint ordering preserved).
                self._start_client_worker()
                self._client_request_queue.put_nowait(line)
                return
        self._start_client_worker()
        self._client_request_queue.put_nowait(line)

    async def serve(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Serve NDJSON requests from ``reader`` until EOF, then close."""
        await self.start()
        self._start_client_worker()
        try:
            if getattr(self.bridge, "client_requester", None) is None:
                self.bridge.client_requester = self.send_client_request  # type: ignore[attr-defined]
        except Exception:
            pass
        self._client_writer = writer
        try:
            self._client_read_task = asyncio.current_task()  # type: ignore[assignment]
        except RuntimeError:
            self._client_read_task = None
        self._client_semaphore = asyncio.Semaphore(16)
        pending = bytearray()

        async def _write_client(data: bytes) -> None:
            async with self._client_write_lock:
                writer.write(data)
                await writer.drain()

        async def _discard_oversized_remainder() -> None:
            # CPython's StreamReader consumes the oversized line (including
            # its separator) when the separator was already buffered; the
            # buffer then holds the next line. Only discard when no
            # buffered newline exists, i.e. the remainder is still due.
            buffered = getattr(reader, "_buffer", None)
            if isinstance(buffered, bytearray) and b"\n" in buffered:
                return
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                newline_at = chunk.find(b"\n")
                if newline_at != -1:
                    leftover = chunk[newline_at + 1 :]
                    if leftover:
                        if isinstance(buffered, bytearray):
                            buffered[:0] = leftover
                        else:
                            pending.extend(leftover)
                    break

        try:
            try:
                reader.set_limit(MAX_JSONRPC_BYTES + 1024)
            except Exception:
                pass
            while True:
                if pending and b"\n" in pending:
                    newline_at = pending.find(b"\n")
                    line = bytes(pending[: newline_at + 1])
                    del pending[: newline_at + 1]
                elif pending:
                    try:
                        rest = await reader.readline()
                    except ValueError:
                        pending.clear()
                        await _discard_oversized_remainder()
                        await _write_client(_oversized_response(None))
                        continue
                    if not rest:
                        line = bytes(pending)
                        pending.clear()
                        if not line:
                            break
                    else:
                        line = bytes(pending) + rest
                        pending.clear()
                else:
                    try:
                        line = await reader.readline()
                    except ValueError:
                        await _discard_oversized_remainder()
                        await _write_client(_oversized_response(None))
                        continue
                    if not line:
                        break
                await self._dispatch_client_line(line)
        finally:
            self._client_read_task = None
            await self._drain_client_queue()
            self._fail_all_client_pending(RuntimeError("client EOF"))
            await self._drain_client_request_tasks()
            self._cancel_client_request_tasks()
            if self._client_worker_task is not None and not self._client_worker_task.done():
                self._client_worker_task.cancel()
            self._client_worker_task = None
            self._client_writer = None
            await self.close()

    async def close(self) -> None:
        """Terminate the upstream server. Idempotent."""
        self._fail_all_pending(RuntimeError("upstream EOF"))
        self._fail_all_client_pending(RuntimeError("client EOF"))
        self._cancel_client_request_tasks()
        self._client_writer = None
        reader_task, self._reader_task = self._reader_task, None
        if reader_task is not None:
            current = asyncio.current_task()
            if reader_task is not current:
                reader_task.cancel()
                try:
                    await reader_task
                except asyncio.CancelledError:
                    pass
                except Exception:
                    pass
        task, self._stderr_task = self._stderr_task, None
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            except Exception:
                pass
        proc, self._proc = self._proc, None
        if proc is not None:
            try:
                if proc.returncode is None:
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=5)
                    except TimeoutError:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                        try:
                            await asyncio.wait_for(proc.wait(), timeout=5)
                        except TimeoutError:
                            pass
                else:
                    await proc.wait()
            except Exception:
                pass
        backend, self._owned_backend = self._owned_backend, None
        if backend is not None:
            try:
                await backend.aclose()
            except Exception:
                pass

    async def __aenter__(self) -> "StdioMCPWrapper":
        await self.start()
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.close()

    async def run_stdio(self) -> None:
        """Serve this process's stdin/stdout until EOF.

        A dedicated reader task dispatches client lines concurrently:
        requests/notifications run as bounded tasks (semaphore 16) so
        a tools/call awaiting an elicitation response via
        send_client_request does not block the reader from delivering
        the client response. EOF cancels spawned tasks and closes.
        """
        await self.start()
        self._start_client_worker()
        self._client_semaphore = asyncio.Semaphore(16)
        self._client_writer = _StdoutBufferWriter()
        try:
            if getattr(self.bridge, "client_requester", None) is None:
                self.bridge.client_requester = (  # type: ignore[attr-defined]
                    self.send_client_request
                )
        except Exception:
            pass

        async def _reader_loop() -> None:
            buffer = bytearray()
            discarding = False
            while True:
                newline_at = buffer.find(b"\n")
                if newline_at != -1:
                    line = bytes(buffer[: newline_at + 1])
                    del buffer[: newline_at + 1]
                    if discarding:
                        discarding = False
                        await self._write_client_bytes(_oversized_response(None))
                        continue
                    if len(line) > MAX_JSONRPC_BYTES:
                        await self._write_client_bytes(_oversized_response(None))
                        continue
                    await self._dispatch_client_line(line)
                    continue
                if discarding:
                    buffer.clear()
                elif len(buffer) > MAX_JSONRPC_BYTES:
                    discarding = True
                    buffer.clear()
                    continue
                chunk = await asyncio.to_thread(os.read, 0, 65536)
                if not chunk:
                    break
                buffer.extend(chunk)
            if discarding:
                await self._write_client_bytes(_oversized_response(None))
            elif buffer:
                final_line = bytes(buffer)
                buffer.clear()
                handled = False
                if len(final_line) <= MAX_JSONRPC_BYTES:
                    try:
                        final_msg = json.loads(final_line)
                    except Exception:
                        final_msg = None
                    if (
                        isinstance(final_msg, dict)
                        and "id" in final_msg
                        and "method" not in final_msg
                    ):
                        self._resolve_client_response(final_msg)
                        handled = True
                if not handled:
                    self._client_request_queue.put_nowait(final_line)

        self._client_read_task = asyncio.create_task(_reader_loop())
        reader_task = self._client_read_task
        try:
            await reader_task
        finally:
            self._client_read_task = None
            if reader_task is not None and not reader_task.done():
                reader_task.cancel()
                try:
                    await reader_task
                except asyncio.CancelledError:
                    pass
                except Exception:
                    pass
            await self._drain_client_queue()
            self._fail_all_client_pending(RuntimeError("client EOF"))
            await self._drain_client_request_tasks()
            self._cancel_client_request_tasks()
            if self._client_worker_task is not None and not self._client_worker_task.done():
                self._client_worker_task.cancel()
            self._client_worker_task = None
            self._client_writer = None
            await self.close()