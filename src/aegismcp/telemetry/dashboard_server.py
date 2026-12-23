"""Loopback-hardened HTTP server for the telemetry dashboard (Phase 9).

Stdlib only (``http.server.ThreadingHTTPServer``). Every response carries the
security headers below; the bind address is refused unless it is loopback
(or ``allow_remote=True`` was explicitly requested).
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import re
import secrets
import sys
from collections.abc import Callable, Mapping, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

import aegismcp
from aegismcp.telemetry.dashboard import (
    MAX_EVENT_FEED,
    layer_group,
    render_dashboard_html,
)

__all__ = [
    "DashboardHTTPServer",
    "SECURITY_HEADERS",
    "create_dashboard_server",
    "is_loopback_host",
    "redact_token_from_log_line",
    "serve_dashboard",
]

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
}

_SESSION_COOKIE_NAME = "aegis_dashboard_session"
_UNAUTHORIZED_BODY = b"unauthorized\n"
_TOKEN_LOG_RE = re.compile(r"(?i)(token=)[^&\s\"']+")


def redact_token_from_log_line(line: str) -> str:
    """Replace any ``token=...`` query value in a log line with a placeholder."""
    return _TOKEN_LOG_RE.sub(r"\1[REDACTED]", str(line))


def _token_matches(candidate: str | None, expected: str | None) -> bool:
    if not candidate or not expected:
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))


SnapshotProvider = Callable[[], Mapping[str, Any]] | Mapping[str, Any]


def is_loopback_host(host: str) -> bool:
    """True for 127.0.0.0/8, ::1 and localhost."""
    text = str(host).strip().strip("[]").lower()
    if text == "localhost":
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def _resolve_snapshot(provider: SnapshotProvider) -> dict[str, Any]:
    if callable(provider):
        return dict(provider())
    return dict(provider)


def _filter_events(
    events: Sequence[Mapping[str, Any]],
    *,
    layer: str,
    action: str,
    limit: int,
) -> list[dict[str, Any]]:
    selected = [
        dict(event)
        for event in events
        if (
            not layer
            or str(event.get("layer")) == layer
            or layer_group(str(event.get("layer"))) == layer
        )
        and (not action or str(event.get("action")) == action)
    ]
    return selected[-limit:]


class DashboardRequestHandler(BaseHTTPRequestHandler):
    """Read-only GET handler for the HTML page and five JSON endpoints."""

    server_version = "AegisDashboard/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        """Write the request line with any query token value redacted."""
        try:
            line = format % args if args else format
        except Exception:
            line = format
        sys.stderr.write(redact_token_from_log_line(str(line)) + "\n")

    def _send(
        self, status: int, body: bytes, content_type: str, extra: Mapping[str, str] | None = None
    ) -> None:
        self.send_response(status)
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _send_html(self, status: int, text: str) -> None:
        self._send(status, text.encode("utf-8"), "text/html; charset=utf-8")

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Every error response still carries the dashboard security headers."""
        try:
            self._send_json(int(code), {"error": message or "error", "code": int(code)})
        except Exception:
            pass

    def _host_header_allowed(self) -> bool:
        """Reject DNS-rebinding Host headers on a loopback-bound dashboard."""
        if bool(getattr(self.server, "allow_remote", False)):
            return True
        raw = str(self.headers.get("Host") or "").strip().lower()
        if not raw:
            return True
        if raw.startswith("["):
            host = raw[1:].split("]", 1)[0]
        elif raw.count(":") == 1:
            host = raw.rsplit(":", 1)[0]
        else:
            host = raw
        allowed = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}
        allowed.add(str(self.server.server_address[0]).lower())
        return host in allowed

    def _bearer_token(self) -> str | None:
        header = str(self.headers.get("Authorization") or "")
        parts = header.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()
        return None

    def _cookie_token(self) -> str | None:
        raw = str(self.headers.get("Cookie") or "")
        for part in raw.split(";"):
            name, separator, value = part.partition("=")
            if separator and name.strip() == _SESSION_COOKIE_NAME:
                return value.strip()
        return None

    def _is_authenticated(self) -> bool:
        expected = getattr(self.server, "auth_token", None)
        if _token_matches(self._bearer_token(), expected):
            return True
        return _token_matches(self._cookie_token(), expected)

    def _send_unauthorized(self) -> None:
        self._send(401, _UNAUTHORIZED_BODY, "text/plain; charset=utf-8")

    def _authorize(self) -> bool:
        """True when the request may proceed; emits the 302 exchange or a 401."""
        if not bool(getattr(self.server, "auth_enabled", True)):
            return True
        if self._is_authenticated():
            return True
        parsed = urlparse(self.path)
        if parsed.path == "/":
            token_values = parse_qs(parsed.query).get("token")
            if token_values:
                expected = getattr(self.server, "auth_token", None)
                if _token_matches(token_values[0], expected):
                    self._send(
                        302,
                        b"",
                        "text/plain; charset=utf-8",
                        {
                            "Location": "/",
                            "Set-Cookie": (
                                f"{_SESSION_COOKIE_NAME}={expected}; HttpOnly; "
                                "SameSite=Strict; Path=/"
                            ),
                        },
                    )
                    return False
        self._send_unauthorized()
        return False

    def _method_not_allowed(self) -> None:
        self._send_json(405, {"error": "method_not_allowed", "method": self.command})

    do_POST = _method_not_allowed
    do_PUT = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_DELETE = _method_not_allowed

    def do_HEAD(self) -> None:
        self.send_response(405)
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        try:
            if not self._host_header_allowed():
                self._send_json(403, {"error": "host_not_allowed"})
                return
            if not self._authorize():
                return
            self._route()
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            try:
                self._send_json(500, {"error": "internal_error"})
            except Exception:
                pass

    def _route(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)
        snapshot = _resolve_snapshot(self.server.snapshot_provider)  # type: ignore[attr-defined]
        events = snapshot.get("events") or ()
        layer = str((query.get("layer") or [""])[0])
        action = str((query.get("action") or [""])[0])
        try:
            limit = int((query.get("limit") or [50])[0])
        except ValueError:
            limit = 50
        limit = max(1, min(MAX_EVENT_FEED, limit))

        if path == "/":
            filtered = dict(snapshot)
            filtered["events"] = _filter_events(
                events, layer=layer, action=action, limit=limit
            )
            filtered["event_count"] = len(filtered["events"])
            filtered["filter"] = {"layer": layer, "action": action, "limit": limit}
            self._send_html(200, render_dashboard_html(filtered))
            return
        if path == "/api/health":
            self._send_json(
                200,
                {"status": "ok", "version": aegismcp.__version__, "schema": snapshot.get("schema")},
            )
            return
        if path == "/api/summary":
            self._send_json(
                200,
                {
                    "finops": snapshot.get("finops") or {},
                    "counters": snapshot.get("counters") or {},
                    "event_count": snapshot.get("event_count", 0),
                },
            )
            return
        if path == "/api/finops":
            self._send_json(200, snapshot.get("finops") or {})
            return
        if path == "/api/layers":
            self._send_json(200, snapshot.get("layers") or {})
            return
        if path == "/api/events":
            self._send_json(
                200,
                {
                    "events": _filter_events(
                        events, layer=layer, action=action, limit=limit
                    ),
                    "filter": {"layer": layer, "action": action, "limit": limit},
                },
            )
            return
        self._send_json(404, {"error": "not_found", "path": parsed.path})


class DashboardHTTPServer(ThreadingHTTPServer):
    """Threading HTTP server carrying the snapshot provider."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        snapshot_provider: SnapshotProvider,
        *,
        allow_remote: bool = False,
        auth_enabled: bool = True,
        auth_token: str | None = None,
    ) -> None:
        host = str(address[0])
        probe_host = (
            host[1:-1] if host.startswith("[") and host.endswith("]") else host
        )
        if not allow_remote and not is_loopback_host(host):
            raise ValueError(
                f"refusing non-loopback bind {address[0]!r} without allow_remote"
            )
        if ":" in probe_host:
            raise ValueError(
                f"IPv6 bind {host!r} is not supported by the dashboard server; "
                "use 127.0.0.1 or localhost"
            )
        self.snapshot_provider = snapshot_provider
        self.allow_remote = bool(allow_remote)
        self.auth_enabled = bool(auth_enabled)
        if self.auth_enabled:
            self.auth_token = auth_token if auth_token else secrets.token_urlsafe(32)
        else:
            self.auth_token = auth_token or None
        super().__init__(address, DashboardRequestHandler)


def create_dashboard_server(
    snapshot_provider: SnapshotProvider,
    host: str = "127.0.0.1",
    port: int = 8765,
    allow_remote: bool = False,
    *,
    auth_enabled: bool = True,
    auth_token: str | None = None,
) -> DashboardHTTPServer:
    """Build (but do not start) the dashboard server."""
    return DashboardHTTPServer(
        (host, int(port)),
        snapshot_provider,
        allow_remote=allow_remote,
        auth_enabled=auth_enabled,
        auth_token=auth_token,
    )


def serve_dashboard(
    snapshot_provider: SnapshotProvider,
    host: str = "127.0.0.1",
    port: int = 8765,
    allow_remote: bool = False,
    *,
    auth_enabled: bool = True,
    auth_token: str | None = None,
) -> None:
    """Bind and serve until interrupted (blocking)."""
    server = create_dashboard_server(
        snapshot_provider,
        host=host,
        port=port,
        allow_remote=allow_remote,
        auth_enabled=auth_enabled,
        auth_token=auth_token,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()
