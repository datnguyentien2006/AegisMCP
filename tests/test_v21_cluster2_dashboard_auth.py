"""Phase RT-4B (Cluster 2): session bearer auth for the telemetry dashboard."""

import http.client
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from aegismcp.telemetry.dashboard_server import (
    DashboardRequestHandler,
    create_dashboard_server,
    redact_token_from_log_line,
)

TOKEN = "cluster2-dashboard-token-9f8e7d6c5b4a3210"
WRONG_TOKEN = "wrong-token-0000000000000000"
ROUTES = ["/", "/api/health", "/api/summary", "/api/finops", "/api/layers", "/api/events"]
_SNAPSHOT: dict[str, Any] = {
    "schema": "aegismcp.dashboard.snapshot.v1",
    "finops": {},
    "counters": {},
    "layers": {},
    "events": [],
    "event_count": 0,
}
_REPO_ROOT = Path(__file__).resolve().parents[1]
_SINKS = (
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "new Function",
    "onclick=",
    "onerror=",
    "javascript:",
    'setAttribute("on',
)


@contextmanager
def _running_server(**kwargs: Any):
    server = create_dashboard_server(_SNAPSHOT, host="127.0.0.1", port=0, **kwargs)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture()
def auth_server():
    with _running_server(auth_token=TOKEN) as server:
        yield server


def _request(
    server: Any,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    method: str = "GET",
) -> tuple[int, dict[str, str], bytes]:
    port = server.server_address[1]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, headers=headers or {})
        response = conn.getresponse()
        body = response.read()
        return response.status, dict(response.getheaders()), body
    finally:
        conn.close()


def _bearer(token: str = TOKEN, scheme: str = "Bearer") -> dict[str, str]:
    return {"Authorization": f"{scheme} {token}"}


@pytest.mark.parametrize("path", [*ROUTES, "/api/nope", "/unknown"])
def test_unauthenticated_routes_return_401_with_no_store(auth_server, path: str):
    status, headers, body = _request(auth_server, path)
    assert status == 401, path
    assert headers.get("Cache-Control") == "no-store"
    assert headers.get("X-Frame-Options") == "DENY"
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert "Content-Security-Policy" in headers
    assert headers.get("Content-Type", "").startswith("text/plain")
    assert body == b"unauthorized\n"
    assert TOKEN.encode() not in body


def test_wrong_bearer_token_returns_401(auth_server):
    status, headers, body = _request(
        auth_server, "/api/health", headers=_bearer(WRONG_TOKEN)
    )
    assert status == 401
    assert headers.get("Cache-Control") == "no-store"
    assert WRONG_TOKEN.encode() not in body
    assert TOKEN.encode() not in body


def test_wrong_cookie_token_returns_401(auth_server):
    status, _headers, body = _request(
        auth_server,
        "/api/health",
        headers={"Cookie": f"aegis_dashboard_session={WRONG_TOKEN}"},
    )
    assert status == 401
    assert WRONG_TOKEN.encode() not in body
    assert TOKEN.encode() not in body


@pytest.mark.parametrize("path", ROUTES)
def test_valid_bearer_token_returns_200(auth_server, path: str):
    status, _headers, body = _request(auth_server, path, headers=_bearer())
    assert status == 200, path
    assert TOKEN.encode() not in body


def test_valid_bearer_scheme_is_case_insensitive(auth_server):
    status, _headers, _body = _request(
        auth_server, "/api/health", headers=_bearer(scheme="bearer")
    )
    assert status == 200


def test_unknown_route_with_auth_returns_404(auth_server):
    status, _headers, body = _request(auth_server, "/api/nope", headers=_bearer())
    assert status == 404
    assert b"not_found" in body
    assert TOKEN.encode() not in body


def test_token_query_redirects_sets_cookie_then_cookie_authenticates(auth_server):
    status, headers, body = _request(auth_server, f"/?token={TOKEN}")
    assert status == 302
    assert headers.get("Location") == "/"
    set_cookie = headers.get("Set-Cookie", "")
    assert set_cookie.startswith(f"aegis_dashboard_session={TOKEN};")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Strict" in set_cookie
    assert "Path=/" in set_cookie
    assert headers.get("Cache-Control") == "no-store"
    assert body == b""
    assert TOKEN not in headers.get("Location", "")

    cookie_pair = set_cookie.split(";", 1)[0]
    status, _headers, body = _request(
        auth_server, "/", headers={"Cookie": cookie_pair}
    )
    assert status == 200
    assert TOKEN.encode() not in body
    status, _headers, _body = _request(
        auth_server, "/api/health", headers={"Cookie": cookie_pair}
    )
    assert status == 200


def test_invalid_token_query_returns_401_without_cookie(auth_server):
    status, headers, body = _request(auth_server, f"/?token={WRONG_TOKEN}")
    assert status == 401
    assert headers.get("Cache-Control") == "no-store"
    assert "Set-Cookie" not in headers
    assert WRONG_TOKEN.encode() not in body
    assert TOKEN.encode() not in body


def test_token_query_on_api_route_does_not_authenticate(auth_server):
    status, headers, body = _request(auth_server, f"/api/health?token={TOKEN}")
    assert status == 401
    assert "Set-Cookie" not in headers
    assert TOKEN.encode() not in body


def test_auth_disabled_returns_200_without_credentials():
    with _running_server(auth_enabled=False) as server:
        assert server.auth_enabled is False
        assert server.auth_token is None
        for path in ROUTES:
            status, _headers, _body = _request(server, path)
            assert status == 200, path


def test_generated_token_when_none_supplied():
    with _running_server() as server:
        assert server.auth_enabled is True
        assert server.auth_token
        assert server.auth_token != TOKEN
        status, _headers, _body = _request(
            server, "/api/health", headers=_bearer(str(server.auth_token))
        )
        assert status == 200


def test_supplied_token_is_readable_on_server(auth_server):
    assert auth_server.auth_enabled is True
    assert auth_server.auth_token == TOKEN


def test_foreign_host_without_auth_returns_403_not_401(auth_server):
    status, headers, body = _request(
        auth_server, "/api/health", headers={"Host": "evil.example.com"}
    )
    assert status == 403
    assert headers.get("X-Frame-Options") == "DENY"
    assert b"host_not_allowed" in body
    assert TOKEN.encode() not in body

    status, _headers, _body = _request(
        auth_server,
        "/api/health",
        headers={"Host": "evil.example.com", **_bearer()},
    )
    assert status == 403


def test_token_never_appears_in_bodies_or_html(auth_server):
    for path in ROUTES:
        _status, _headers, body = _request(auth_server, path, headers=_bearer())
        assert TOKEN.encode() not in body, path
        _status, _headers, body = _request(auth_server, path)
        assert TOKEN.encode() not in body, path


def test_non_get_method_still_returns_405_with_auth(auth_server):
    status, headers, _body = _request(
        auth_server, "/api/health", headers=_bearer(), method="POST"
    )
    assert status == 405
    assert headers.get("X-Frame-Options") == "DENY"


def test_redact_token_from_log_line_redacts():
    line = f'127.0.0.1 - - "GET /?token={TOKEN} HTTP/1.1" 302 -'
    redacted = redact_token_from_log_line(line)
    assert TOKEN not in redacted
    assert "token=[REDACTED]" in redacted

    line = f"GET /api/events?layer=L3&token={TOKEN}&limit=5 HTTP/1.1"
    redacted = redact_token_from_log_line(line)
    assert TOKEN not in redacted
    assert "token=[REDACTED]" in redacted
    assert "layer=L3" in redacted
    assert "limit=5" in redacted

    unchanged = "GET /api/health HTTP/1.1"
    assert redact_token_from_log_line(unchanged) == unchanged


def test_log_message_redacts_token(capsys: pytest.CaptureFixture[str]):
    handler = object.__new__(DashboardRequestHandler)
    handler.log_message('"%s" %s %s', f"GET /?token={TOKEN} HTTP/1.1", 302, "-")
    captured = capsys.readouterr()
    assert TOKEN not in captured.err
    assert "token=[REDACTED]" in captured.err


def test_no_unsafe_dom_sinks_in_dashboard_sources():
    offenders: list[str] = []
    for name in ("dashboard.py", "dashboard_server.py"):
        text = (
            _REPO_ROOT / "src" / "aegismcp" / "telemetry" / name
        ).read_text(encoding="utf-8")
        for sink in _SINKS:
            if sink in text:
                offenders.append(f"{name}: {sink}")
    assert offenders == []
