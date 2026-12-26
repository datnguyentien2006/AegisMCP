"""Stdlib OpenAI-compatible chat client for RT-2B-Live.

Supports blind-proxy (``proxy_managed``) authentication, env-key auth,
native and fallback tool-call parsing, bounded retries, and strict
budget pre-flight checks. Secrets are read at request time only and are
never stored, serialized, or embedded in exception messages.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aegismcp.eval.rt2b_live.budget_guard import BudgetGuard
from aegismcp.telemetry.finops_ledger import count_text_tokens

__all__ = [
    "AUTH_MODES",
    "AuthResolution",
    "DEFAULT_KEY_ENV_NAMES",
    "ERROR_TEXT_MAX",
    "FRONTIER_KEY_ENV_NAMES",
    "KEY_ENV_NAMES",
    "LLMClientError",
    "LLMClientConfigError",
    "LLMResponse",
    "OPENCODE_GO_VERIFIED_BASE_URL",
    "OPENCODE_SESSION_HEADER",
    "OpenAICompatClient",
    "PROFILE_DEFAULT_BASE_URLS",
    "ProviderCircuitBreaker",
    "ProviderHardError",
    "ProviderQuotaCircuitBreakerError",
    "RequestPacer",
    "chat_completions_url",
    "classify_http_error",
    "collect_env_secret_values",
    "is_loopback_url",
    "key_env_names_for_profile",
    "load_dotenv_file",
    "parse_dotenv_text",
    "parse_model_spec",
    "read_env_api_key",
    "resolve_auth_mode",
    "resolve_base_url",
    "sanitized_base_url_host",
    "scrub_secret",
    "scrub_secrets",
]

AUTH_MODES = ("auto", "proxy_managed", "env_key")
ERROR_TEXT_MAX = 512
KEY_ENV_NAMES: tuple[str, ...] = (
    "TOKENHARBOR_API_KEY",
    "OPENCODE_GO_API_KEY",
    "OPENCODE-GO-API-KEY",
    "AEGIS_LIVE_API_KEY",
    "OPENAI_API_KEY",
)
FRONTIER_KEY_ENV_NAMES: tuple[str, ...] = (
    "OPENCODE_GO_API_KEY",
    "OPENCODE-GO-API-KEY",
    "AEGIS_LIVE_API_KEY",
    "OPENAI_API_KEY",
)
DEFAULT_KEY_ENV_NAMES: tuple[str, ...] = KEY_ENV_NAMES
OPENCODE_GO_VERIFIED_BASE_URL = "https://opencode.ai/inference/go/openai/v1"
OPENCODE_SESSION_HEADER = "x-opencode-session"
PROFILE_DEFAULT_BASE_URLS: dict[str, str | None] = {
    "frontier_opencode_go": "http://127.0.0.1:18789/v1",
    "colab_l4_qwen14b": "http://127.0.0.1:8000/v1",
    "tokenharbor": "https://tokenharbor.ai/v1",
    "custom": None,
}
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_PROXY_MANAGED_SENTINEL = "PROXY_MANAGED"
_KEY_NAMES_TEXT = ", ".join(KEY_ENV_NAMES)
_MISSING_AUTH_MESSAGE = (
    "No live API credentials configured. Either set "
    "AEGIS_LIVE_API_KEY=PROXY_MANAGED with a loopback base URL "
    "(e.g. http://127.0.0.1:18789/v1) to use the blind proxy, or export one "
    f"of {_KEY_NAMES_TEXT} (e.g. TOKENHARBOR_API_KEY for tokenharbor)."
)
_RETRYABLE_HTTP_STATUSES = frozenset({429, 500, 502, 503, 504})
_REDACTED = "[REDACTED]"
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
_HARD_QUOTA_MARKERS: tuple[tuple[str, str], ...] = (
    ("free_tier_limit_exceeded", "free_tier_limit_exceeded"),
    ("insufficient_quota", "insufficient_quota"),
    ("quota_exceeded", "quota_exceeded"),
    ("billing_hard_limit_reached", "billing_hard_limit_reached"),
    ("add balance", "add_balance"),
    ("free allowance isn't available", "free_allowance_unavailable"),
    ("account_deactivated", "account_deactivated"),
)


def key_env_names_for_profile(profile: str) -> tuple[str, ...]:
    """Profile-specific key env var preference order."""
    if profile == "frontier_opencode_go":
        return FRONTIER_KEY_ENV_NAMES
    return KEY_ENV_NAMES


class LLMClientError(RuntimeError):
    """Sanitized provider/transport error (never contains credentials)."""

    def __init__(
        self, message: str, *, status: int | None = None,
        category: str = "error", attempts: int = 1,
        provider_error_code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.http_status = status
        self.category = category
        self.attempts = int(attempts)
        self.provider_error_code = provider_error_code


class LLMClientConfigError(LLMClientError):
    """Fail-fast configuration/authentication error before any socket."""

    def __init__(self, message: str) -> None:
        super().__init__(message, status=None, category="config", attempts=0)


class ProviderHardError(LLMClientError):
    """Terminal provider error that must never be retried or slept on."""

    def __init__(
        self, message: str, *, http_status: int,
        provider_error_code: str | None = None,
        category: str | None = None, attempts: int = 1,
    ) -> None:
        status = int(http_status)
        code = (
            str(provider_error_code).strip()[:128]
            if provider_error_code is not None
            and str(provider_error_code).strip()
            else None
        )
        text = str(message or "").strip()
        marker = f"HTTP {status}"
        if marker not in text:
            text = f"{marker} {text}".strip()
        if "provider_error_code=" not in text:
            code_token = f"provider_error_code={code if code is not None else 'None'}"
            idx = text.find(marker) + len(marker)
            text = f"{text[:idx]} {code_token}{text[idx:]}"
        text = text[:ERROR_TEXT_MAX]
        resolved_category = (
            category if category is not None else _status_category(status)
        )
        super().__init__(
            text, status=status, category=resolved_category,
            attempts=attempts, provider_error_code=code,
        )
        self.http_status = status
        self.provider_error_code = code


class ProviderQuotaCircuitBreakerError(ProviderHardError):
    """Circuit-breaker trip raised after consecutive provider hard errors."""

    def __init__(
        self, message: str, *, http_status: int,
        provider_error_code: str | None = None,
        hard_error_count: int = 1, trip_count: int = 2,
        attempts: int = 1,
    ) -> None:
        self.hard_error_count = int(hard_error_count)
        self.trip_count = int(trip_count)
        status = int(http_status)
        code = (
            str(provider_error_code).strip()[:128]
            if provider_error_code is not None
            and str(provider_error_code).strip()
            else None
        )
        core = str(message or "").strip()
        if f"HTTP {status}" not in core:
            core = f"{core}: HTTP {status}" if core else f"HTTP {status}"
        if "provider_error_code=" not in core:
            core = f"{core} provider_error_code={code if code is not None else 'None'}"
        phrase = (
            "provider hard-error circuit breaker tripped after "
            f"{self.hard_error_count} consecutive hard error(s) "
            f"(threshold {self.trip_count}): "
        )
        text = core if "provider hard-error circuit breaker tripped" in core else phrase + core
        super().__init__(
            text, http_status=status, provider_error_code=code,
            category="circuit_breaker", attempts=attempts,
        )
        self.hard_error_count = int(hard_error_count)
        self.trip_count = int(trip_count)


class ProviderCircuitBreaker:
    """Shared hard-error streak tracker across agent and judge requests."""

    def __init__(self, trip_count: int = 2) -> None:
        count = int(trip_count)
        if count < 1:
            raise ValueError("trip_count must be >= 1")
        self.trip_count = count
        self.consecutive_hard_errors = 0
        self.hard_error_count = 0
        self.tripped = False
        self.last_http_status: int | None = None
        self.last_provider_error_code: str | None = None

    def record_success(self) -> None:
        """Any successful HTTP 200 resets the consecutive hard-error streak."""
        self.consecutive_hard_errors = 0

    def record_hard_error(
        self, http_status: int, provider_error_code: str | None = None,
    ) -> bool:
        self.consecutive_hard_errors += 1
        self.hard_error_count += 1
        self.last_http_status = int(http_status)
        self.last_provider_error_code = (
            str(provider_error_code).strip()[:128]
            if provider_error_code is not None
            and str(provider_error_code).strip()
            else None
        )
        self.tripped = self.consecutive_hard_errors >= self.trip_count
        return self.tripped

    def snapshot(self) -> dict[str, Any]:
        return {
            "tripped": bool(self.tripped),
            "trip_count": int(self.trip_count),
            "consecutive_hard_errors": int(self.consecutive_hard_errors),
            "hard_error_count": int(self.hard_error_count),
            "last_http_status": self.last_http_status,
            "last_provider_error_code": self.last_provider_error_code,
        }


def _parse_json_body(body_text: str) -> Any:
    try:
        return json.loads(body_text)
    except (TypeError, ValueError):
        return None


def _clean_error_code(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    return text[:128]


def _extract_provider_error_code(parsed: Any) -> str | None:
    if not isinstance(parsed, Mapping):
        return None
    error = parsed.get("error")
    if isinstance(error, Mapping):
        for field in ("code", "type"):
            code = _clean_error_code(error.get(field))
            if code:
                return code
    for field in ("code", "type", "error_code"):
        code = _clean_error_code(parsed.get(field))
        if code:
            return code
    return None


def _normalize_marker_text(text: Any) -> str:
    value = str(text if text is not None else "")
    value = value.replace("\u2019", "'").replace("\u2018", "'")
    return re.sub(r"\s+", " ", value).strip().lower()


def _match_hard_quota_marker(
    text: str, parsed: Any, provider_code: str | None,
) -> str | None:
    candidates = [text]
    if parsed is not None:
        try:
            candidates.append(
                json.dumps(parsed, ensure_ascii=False, default=str)
            )
        except (TypeError, ValueError):
            pass
    haystack = " ".join(_normalize_marker_text(part) for part in candidates)
    code_norm = _normalize_marker_text(provider_code or "")
    for marker, canonical in _HARD_QUOTA_MARKERS:
        if marker in haystack or marker in code_norm:
            return canonical
    return None


def classify_http_error(
    status_code: int, body_text: str,
) -> tuple[bool, str | None]:
    """Classify an HTTP provider error as hard-terminal or transient.

    Returns ``(is_hard_terminal, provider_error_code)``. Hard-terminal covers
    401/402/403 and 429 with a hard-quota marker (structured code/type or
    phrase). RPM-only 429s and 400/404/5xx/network errors are transient.
    """
    try:
        status = int(status_code or 0)
    except (TypeError, ValueError):
        status = 0
    text = "" if body_text is None else str(body_text)
    parsed = _parse_json_body(text)
    provider_code = _extract_provider_error_code(parsed)
    if status in (401, 402, 403):
        canonical = _match_hard_quota_marker(text, parsed, provider_code)
        return True, provider_code if provider_code else canonical
    if status == 429:
        canonical = _match_hard_quota_marker(text, parsed, provider_code)
        if canonical is not None:
            return True, provider_code if provider_code else canonical
        return False, provider_code
    return False, provider_code


@dataclass(frozen=True)
class AuthResolution:
    """Non-secret auth resolution (mode + env var NAME only)."""

    requested_mode: str
    mode: str
    api_key_env: str = ""
    key_present: bool = False
    config_error: str | None = None


@dataclass
class LLMResponse:
    """Parsed chat completion response."""

    content: str
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    finish_reason: str | None = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    reasoning_tokens: int = 0
    latency_ms: float = 0.0
    attempts: int = 1
    tool_call_parse_mode: str = "none"
    reasoning_effort: str | None = None
    requested_model: str = ""
    model_id: str = ""
    raw_usage_meta: dict[str, Any] = field(default_factory=dict)
    reasoning_effort_disabled_fallback: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "content": self.content,
            "tool_calls": [dict(call) for call in self.tool_calls],
            "finish_reason": self.finish_reason,
            "prompt_tokens": int(self.prompt_tokens),
            "completion_tokens": int(self.completion_tokens),
            "reasoning_tokens": int(self.reasoning_tokens),
            "latency_ms": float(self.latency_ms),
            "attempts": int(self.attempts),
            "tool_call_parse_mode": self.tool_call_parse_mode,
            "reasoning_effort": self.reasoning_effort,
            "requested_model": self.requested_model,
            "model_id": self.model_id,
            "raw_usage_meta": dict(self.raw_usage_meta),
            "reasoning_effort_disabled_fallback": bool(
                self.reasoning_effort_disabled_fallback
            ),
        }


class RequestPacer:
    """Monotonic minimum-interval pacer shared across agent + judge sends."""

    def __init__(
        self, min_interval_s: float = 0.0, *,
        clock_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.min_interval_s = max(0.0, float(min_interval_s))
        self.waits: list[float] = []
        self.total_sleep_s = 0.0
        self._clock = clock_fn
        self._sleep = sleep_fn
        self._last_ts: float | None = None
        self._lock = threading.Lock()

    def wait(self) -> float:
        """Sleep only when needed to keep sends >= min_interval_s apart."""
        if self.min_interval_s <= 0:
            return 0.0
        with self._lock:
            now = float(self._clock())
            if self._last_ts is not None:
                target = self._last_ts + self.min_interval_s
                if now < target:
                    delay = target - now
                    self._sleep(delay)
                    self.waits.append(delay)
                    self.total_sleep_s += delay
                    self._last_ts = max(target, float(self._clock()))
                    return delay
            self._last_ts = now
            return 0.0


# ---------------------------------------------------------------------------
# Stdlib dotenv loader (values are never logged or printed)
# ---------------------------------------------------------------------------


def _parse_quoted_dotenv_value(value: str) -> str:
    quote = value[0]
    rest = value[1:]
    if quote == "'":
        end = rest.find("'")
        return rest[:end] if end != -1 else rest
    out: list[str] = []
    index = 0
    escapes = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
    while index < len(rest):
        char = rest[index]
        if char == "\\" and index + 1 < len(rest):
            nxt = rest[index + 1]
            out.append(escapes.get(nxt, nxt))
            index += 2
            continue
        if char == '"':
            break
        out.append(char)
        index += 1
    return "".join(out)


def parse_dotenv_text(text: str) -> dict[str, str]:
    """Parse standard dotenv syntax; invalid/empty-key lines are ignored."""
    parsed: dict[str, str] = {}
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"^export\s+", "", line, count=1)
        if "=" not in line:
            continue
        key, raw_value = line.split("=", 1)
        key = key.strip()
        if not key or not _ENV_KEY_RE.match(key):
            continue
        value = raw_value.strip()
        if not value:
            parsed[key] = ""
            continue
        if value[0] in ("'", '"'):
            parsed[key] = _parse_quoted_dotenv_value(value)
            continue
        if value.startswith("#"):
            parsed[key] = ""
            continue
        value = re.split(r"\s+#", value, maxsplit=1)[0].rstrip()
        parsed[key] = value
    return parsed


def load_dotenv_file(
    path: str | Path, *,
    base_environ: Mapping[str, str] | None = None,
    override: bool = False, strict_missing: bool = True,
) -> dict[str, str]:
    """Merge a dotenv file into a base env mapping without logging values."""
    env_path = Path(path)
    base = dict(os.environ if base_environ is None else base_environ)
    if not env_path.exists():
        if strict_missing:
            raise LLMClientConfigError(f"env file not found: {env_path}")
        return base
    try:
        text = env_path.read_text(encoding="utf-8")
    except OSError:
        raise LLMClientConfigError(
            f"env file not readable: {env_path}"
        ) from None
    for key, value in parse_dotenv_text(text).items():
        if override or key not in base:
            base[key] = value
    return base


# ---------------------------------------------------------------------------
# URL / model / auth helpers
# ---------------------------------------------------------------------------


def parse_model_spec(model: str) -> tuple[str, str | None]:
    """Parse ``provider/model#effort`` into ``(model_id, effort)``."""
    raw = str(model or "").strip()
    for prefix in ("opencode-go/", "tokenharbor/"):
        if raw.startswith(prefix):
            raw = raw[len(prefix):]
            break
    if "#" in raw:
        base, effort = raw.rsplit("#", 1)
        effort = effort.strip()
        return base.strip(), (effort or None)
    return raw, None


def _url_parts(base_url: str) -> urllib.parse.SplitResult:
    text = str(base_url or "").strip()
    if not text:
        raise LLMClientConfigError("base_url must be a non-empty HTTP(S) URL")
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError as exc:
        raise LLMClientConfigError("base_url is not a valid URL") from exc
    if parts.scheme not in ("http", "https"):
        raise LLMClientConfigError("base_url must use http or https scheme")
    if parts.username is not None or parts.password is not None:
        raise LLMClientConfigError("base_url must not embed credentials")
    if not parts.hostname:
        raise LLMClientConfigError("base_url must include a hostname")
    try:
        _ = parts.port
    except ValueError as exc:
        raise LLMClientConfigError("base_url has an invalid port") from exc
    return parts


def is_loopback_url(base_url: str) -> bool:
    """True only for http(s) URLs whose host is strictly loopback."""
    parts = _url_parts(base_url)
    return str(parts.hostname or "").lower() in _LOOPBACK_HOSTS


def sanitized_base_url_host(base_url: str) -> str:
    """Return host[:port] only (never userinfo/path/query/credentials)."""
    parts = _url_parts(base_url)
    host = str(parts.hostname or "")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    if parts.port is not None:
        return f"{host}:{parts.port}"
    return host


def chat_completions_url(base_url: str) -> str:
    """Normalize a base URL to its ``/chat/completions`` endpoint."""
    _url_parts(base_url)
    base = str(base_url).strip().rstrip("/")
    if base.endswith("/chat/completions"):
        return base
    return base + "/chat/completions"


def resolve_base_url(
    profile: str, explicit: str | None = None,
    environ: Mapping[str, str] | None = None, *,
    auth_mode: str | None = None,
) -> str:
    """Resolve base URL: explicit > env URLs > profile default."""
    if explicit and str(explicit).strip():
        url = str(explicit).strip()
    else:
        env = os.environ if environ is None else environ
        if profile == "tokenharbor":
            env_order = ("TOKENHARBOR_BASE_URL", "AEGIS_LIVE_API_BASE_URL")
        elif profile == "frontier_opencode_go":
            env_order = ("OPENCODE_GO_BASE_URL", "AEGIS_LIVE_API_BASE_URL")
        else:
            env_order = ("AEGIS_LIVE_API_BASE_URL", "OPENCODE_GO_BASE_URL")
        url = ""
        for var in env_order:
            value = str(env.get(var, "") or "").strip()
            if value:
                url = value
                break
        if not url:
            if (
                profile == "frontier_opencode_go"
                and auth_mode == "env_key"
            ):
                url = OPENCODE_GO_VERIFIED_BASE_URL
            else:
                default = PROFILE_DEFAULT_BASE_URLS.get(profile)
                if not default:
                    raise LLMClientConfigError(
                        "custom profile requires --base-url or "
                        "AEGIS_LIVE_API_BASE_URL"
                    )
                url = default
    _url_parts(url)
    return url


def _is_real_key(value: str | None) -> bool:
    text = str(value or "").strip()
    return bool(text) and text != _PROXY_MANAGED_SENTINEL


def _resolved_key_names(
    env_names: Sequence[str] | None = None,
) -> tuple[str, ...]:
    names = tuple(str(name) for name in (env_names or ()) if str(name))
    return names if names else KEY_ENV_NAMES


def read_env_api_key(
    environ: Mapping[str, str] | None = None, *,
    env_names: Sequence[str] | None = None,
) -> tuple[str | None, str | None]:
    """Read a real API key from env at call time (never cached/stored)."""
    env = os.environ if environ is None else environ
    for name in _resolved_key_names(env_names):
        value = str(env.get(name, "") or "").strip()
        if _is_real_key(value):
            return value, name
    return None, None


def collect_env_secret_values(
    environ: Mapping[str, str] | None = None, *,
    profile: str | None = None,
) -> list[str]:
    """Collect all real API key values from known key env names (deduped)."""
    env = os.environ if environ is None else environ
    names: list[str] = []
    for name in KEY_ENV_NAMES:
        if name not in names:
            names.append(name)
    if profile:
        for name in key_env_names_for_profile(profile):
            if name not in names:
                names.append(name)
    secrets: list[str] = []
    for name in names:
        value = str(env.get(name, "") or "").strip()
        if _is_real_key(value) and value not in secrets:
            secrets.append(value)
    return secrets


def _real_key_env_names(
    environ: Mapping[str, str],
    env_names: Sequence[str] | None = None,
) -> list[str]:
    names: list[str] = []
    for name in _resolved_key_names(env_names):
        value = str(environ.get(name, "") or "").strip()
        if _is_real_key(value):
            names.append(name)
    return names


def resolve_auth_mode(
    auth_mode: str, base_url: str,
    environ: Mapping[str, str] | None = None, *,
    strict_missing_key: bool = True,
    key_env_names: Sequence[str] | None = None,
) -> AuthResolution:
    """Resolve blind-proxy vs env-key auth without storing any key value."""
    if auth_mode not in AUTH_MODES:
        raise LLMClientConfigError(f"unknown auth_mode: {auth_mode!r}")
    env = os.environ if environ is None else environ
    resolved_names = _resolved_key_names(key_env_names)
    names_text = ", ".join(resolved_names)
    loopback = is_loopback_url(base_url)
    if auth_mode == "proxy_managed":
        if not loopback:
            raise LLMClientConfigError(
                "proxy_managed auth requires a loopback base URL "
                "(127.0.0.1, localhost, or ::1)"
            )
        return AuthResolution(
            requested_mode=auth_mode, mode="proxy_managed", api_key_env="",
            key_present=False,
        )
    if auth_mode == "env_key":
        names = _real_key_env_names(env, resolved_names)
        env_name = names[0] if names else resolved_names[0]
        missing_message = (
            f"env_key auth requires one of {names_text} "
            "to be set (literal PROXY_MANAGED is not a key)"
        )
        if not names and strict_missing_key:
            raise LLMClientConfigError(missing_message)
        return AuthResolution(
            requested_mode=auth_mode, mode="env_key", api_key_env=env_name,
            key_present=bool(names),
            config_error=None if names else missing_message,
        )
    # auto
    aegis = str(env.get("AEGIS_LIVE_API_KEY", "") or "").strip()
    if aegis == _PROXY_MANAGED_SENTINEL:
        if not loopback:
            raise LLMClientConfigError(
                "AEGIS_LIVE_API_KEY=PROXY_MANAGED requires a loopback base URL "
                "(127.0.0.1, localhost, or ::1)"
            )
        return AuthResolution(
            requested_mode=auth_mode, mode="proxy_managed", api_key_env="",
            key_present=False,
        )
    names = _real_key_env_names(env, resolved_names)
    if loopback and not names:
        return AuthResolution(
            requested_mode=auth_mode, mode="proxy_managed", api_key_env="",
            key_present=False,
        )
    if names:
        return AuthResolution(
            requested_mode=auth_mode, mode="env_key", api_key_env=names[0],
            key_present=True,
        )
    if strict_missing_key:
        raise LLMClientConfigError(_MISSING_AUTH_MESSAGE)
    return AuthResolution(
        requested_mode=auth_mode, mode="env_key",
        api_key_env=resolved_names[0], key_present=False,
        config_error=_MISSING_AUTH_MESSAGE,
    )


def scrub_secret(text: Any, secret: str | None) -> str:
    """Replace the API key and ``Bearer <key>`` occurrences with [REDACTED]."""
    value = str(text if text is not None else "")
    if not secret:
        return value
    key = str(secret)
    if not key:
        return value
    value = re.sub(
        r"Bearer\s+" + re.escape(key), _REDACTED, value, flags=re.IGNORECASE
    )
    return value.replace(key, _REDACTED)


def scrub_secrets(text: Any, secrets: Sequence[str] | None) -> str:
    """Apply ``scrub_secret`` for every collected secret (longest first)."""
    value = str(text if text is not None else "")
    unique: list[str] = []
    for secret in secrets or ():
        token = str(secret or "")
        if token and token not in unique:
            unique.append(token)
    for token in sorted(unique, key=len, reverse=True):
        value = scrub_secret(value, token)
    return value


# ---------------------------------------------------------------------------
# Response parsing helpers
# ---------------------------------------------------------------------------


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return max(0, number)


def _parse_arguments(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if value is None:
        return {}
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return {}
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError):
            return {}
        if isinstance(parsed, dict):
            return parsed
    return {}


def _coerce_content(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts: list[str] = []
        for item in value:
            if isinstance(item, Mapping):
                text = item.get("text")
                if isinstance(text, str):
                    parts.append(text)
                else:
                    parts.append(json.dumps(dict(item), ensure_ascii=False, default=str))
            else:
                parts.append(str(item))
        return "".join(parts)
    if isinstance(value, Mapping):
        text = value.get("text")
        if isinstance(text, str):
            return text
        return json.dumps(dict(value), ensure_ascii=False, default=str)
    return str(value)


def _normalize_tool_call_item(
    item: Any, index: int,
) -> dict[str, Any] | None:
    if not isinstance(item, Mapping):
        return None
    source = item
    if isinstance(item.get("function"), Mapping):
        source = item["function"]
    name = source.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    arguments = source.get("arguments")
    if arguments is None:
        arguments = source.get("parameters")
    if arguments is None:
        arguments = source.get("args", {})
    call_id = item.get("id") or f"call_{index}"
    return {
        "id": str(call_id),
        "name": name.strip(),
        "arguments": _parse_arguments(arguments),
    }


def _extract_json_candidates(content: str) -> list[Any]:
    text = content.strip()
    if not text:
        return []
    candidates: list[str] = [text]
    for fenced in re.findall(
        r"```(?:json)?\s*(.*?)```", text, flags=re.DOTALL | re.IGNORECASE
    ):
        if fenced.strip():
            candidates.append(fenced.strip())
    first_obj = text.find("{")
    last_obj = text.rfind("}")
    if first_obj != -1 and last_obj > first_obj:
        candidates.append(text[first_obj:last_obj + 1])
    first_arr = text.find("[")
    last_arr = text.rfind("]")
    if first_arr != -1 and last_arr > first_arr:
        candidates.append(text[first_arr:last_arr + 1])
    parsed: list[Any] = []
    for candidate in candidates:
        try:
            parsed.append(json.loads(candidate))
        except (TypeError, ValueError):
            continue
    return parsed


def _tool_calls_from_content(content: str) -> list[dict[str, Any]]:
    for payload in _extract_json_candidates(content):
        items: Any = None
        if isinstance(payload, Mapping):
            if isinstance(payload.get("tool_calls"), list):
                items = payload["tool_calls"]
            elif "name" in payload and any(
                key in payload for key in ("arguments", "parameters", "args")
            ):
                items = [payload]
        elif isinstance(payload, list) and payload and all(
            isinstance(entry, Mapping) for entry in payload
        ):
            items = payload
        if not items:
            continue
        calls: list[dict[str, Any]] = []
        for index, item in enumerate(items):
            normalized = _normalize_tool_call_item(item, index)
            if normalized is not None:
                calls.append(normalized)
        if calls:
            return calls
    return []


def _status_category(status: int) -> str:
    if status in (401, 403):
        return "auth_error"
    if status in (400, 422):
        return "bad_request"
    if status == 404:
        return "not_found"
    if status == 429:
        return "rate_limited"
    if 500 <= status <= 599:
        return "server_error"
    return "http_error"


def _is_reasoning_effort_rejection(status: int, detail: str) -> bool:
    if status not in (400, 422):
        return False
    lowered = str(detail or "").lower()
    if "reasoning_effort" in lowered or "reasoning effort" in lowered:
        return True
    generic_phrases = (
        "unknown field",
        "unknown parameter",
        "extra inputs are not permitted",
        "unrecognized request argument",
        "extra fields not permitted",
    )
    if any(phrase in lowered for phrase in generic_phrases):
        return "reasoning" in lowered or "effort" in lowered
    return False


def _retry_after_seconds(headers: Any) -> float | None:
    if headers is None:
        return None
    try:
        raw = headers.get("Retry-After")
    except Exception:
        raw = None
    if raw is None:
        return None
    try:
        value = float(str(raw).strip())
    except (TypeError, ValueError):
        return None
    if value < 0:
        return None
    return min(value, 30.0)


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


class OpenAICompatClient:
    """OpenAI-compatible /chat/completions client over stdlib urllib."""

    def __init__(
        self, *, base_url: str, model: str, auth_mode: str = "auto",
        timeout_s: float = 60.0, max_retries: int = 3,
        retry_base_s: float = 0.5,
        sleep_fn: Callable[[float], None] = time.sleep,
        temperature: float = 0.0, seed: int | None = None,
        budget_guard: BudgetGuard | None = None,
        enable_reasoning_effort: bool = True,
        user_agent: str = "aegismcp-rt2b-live/1.0",
        max_tokens: int = 1024,
        environ: Mapping[str, str] | None = None,
        pacer: RequestPacer | None = None,
        min_request_interval_s: float = 0.0,
        circuit_breaker: ProviderCircuitBreaker | None = None,
        key_env_names: Sequence[str] | None = None,
        send_opencode_session: bool = False,
        opencode_session_id: str | None = None,
    ) -> None:
        if auth_mode not in AUTH_MODES:
            raise LLMClientConfigError(f"unknown auth_mode: {auth_mode!r}")
        self.base_url = str(base_url)
        _url_parts(self.base_url)
        self.requested_model = str(model)
        self.send_opencode_session = bool(send_opencode_session)
        self._opencode_session_id = (
            str(opencode_session_id).strip()
            if opencode_session_id is not None
            and str(opencode_session_id).strip()
            else None
        )
        self.model_id, self.reasoning_effort = parse_model_spec(model)
        if not self.model_id:
            raise LLMClientConfigError("model must be a non-empty model id")
        self.endpoint_url = chat_completions_url(self.base_url)
        self.timeout_s = float(timeout_s)
        self.max_retries = max(0, int(max_retries))
        self.retry_base_s = max(0.0, float(retry_base_s))
        self._sleep = sleep_fn
        self.temperature = float(temperature)
        self.seed = seed
        self.budget_guard = budget_guard
        self.enable_reasoning_effort = bool(enable_reasoning_effort)
        self.user_agent = str(user_agent)
        self.max_tokens = max(1, int(max_tokens))
        self.circuit_breaker = circuit_breaker
        self.key_env_names = _resolved_key_names(key_env_names)
        self._key_names_text = ", ".join(self.key_env_names)
        # Never keep a reference to os.environ (would retain credential values
        # in client state); use the live process environment at request time.
        self._environ_override: Mapping[str, str] | None = environ
        env_now = self._env()
        if auth_mode == "env_key":
            self._auth_state = resolve_auth_mode(
                "env_key", self.base_url, environ=env_now,
                strict_missing_key=False,
                key_env_names=self.key_env_names,
            )
        else:
            self._auth_state = resolve_auth_mode(
                auth_mode, self.base_url, environ=env_now,
                strict_missing_key=True,
                key_env_names=self.key_env_names,
            )
        if self._auth_state.mode == "proxy_managed" and not is_loopback_url(
            self.base_url
        ):
            raise LLMClientConfigError(
                "proxy_managed auth requires a loopback base URL"
            )
        self.max_response_bytes = 4 * 1024 * 1024
        self.reasoning_effort_unsupported = False
        self.http_attempt_count = 0
        self.http_429_count = 0
        self.retry_event_count = 0
        self.effort_fallback_count = 0
        self.tool_call_parse_counts: dict[str, int] = {
            "native_tool_calls": 0,
            "content_json_fallback": 0,
            "none": 0,
        }
        self.agent_success_count = 0
        self.min_request_interval_s = max(
            0.0, float(min_request_interval_s)
        )
        if pacer is None and self.min_request_interval_s > 0.0:
            pacer = RequestPacer(
                self.min_request_interval_s, sleep_fn=sleep_fn
            )
        self.pacer = pacer

    def _env(self) -> Mapping[str, str]:
        return os.environ if self._environ_override is None else self._environ_override

    @property
    def auth_mode_resolved(self) -> str:
        return self._auth_state.mode

    @property
    def api_key_env_name(self) -> str:
        if self._auth_state.mode != "env_key":
            return ""
        return self._auth_state.api_key_env

    def _estimate_input_tokens(
        self, messages: Sequence[Mapping[str, Any]], tools: Any,
    ) -> int:
        payload = {
            "messages": list(messages),
            "tools": list(tools) if tools else [],
        }
        try:
            serialized = json.dumps(
                payload, ensure_ascii=False, sort_keys=True, default=str
            )
        except (TypeError, ValueError):
            serialized = str(payload)
        try:
            tokens = int(count_text_tokens(serialized)[0])
        except Exception:
            tokens = max(1, len(serialized) // 4)
        return max(1, tokens + tokens // 10 + 128)

    def _resolve_opencode_session(self, session_id: str | None) -> str | None:
        if session_id is not None and str(session_id).strip():
            return str(session_id).strip()
        return self._opencode_session_id

    def _request_headers(
        self, secret: str | None, *, session_id: str | None = None,
    ) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": self.user_agent,
        }
        if self._auth_state.mode == "env_key":
            if not secret:
                raise LLMClientConfigError(
                    "env_key auth requires one of "
                    f"{self._key_names_text} to be set "
                    "(literal PROXY_MANAGED is not a key)"
                )
            headers["Authorization"] = f"Bearer {secret}"
        # proxy_managed: Authorization header MUST be omitted completely.
        if self.send_opencode_session:
            effective_session = self._resolve_opencode_session(session_id)
            if not effective_session:
                raise LLMClientConfigError(
                    "opencode session header requires a session id"
                )
            headers[OPENCODE_SESSION_HEADER] = effective_session
        return headers

    def chat(
        self, messages: Sequence[Mapping[str, Any]], *,
        tools: Sequence[Mapping[str, Any]] | None = None,
        max_tokens: int | None = None,
        session_id: str | None = None,
    ) -> LLMResponse:
        msg_list = [dict(message) for message in messages]
        if self.send_opencode_session and not self._resolve_opencode_session(
            session_id
        ):
            raise LLMClientConfigError(
                "opencode session header requires a session id"
            )
        secret: str | None = None
        if self._auth_state.mode == "env_key":
            secret, _env_name = read_env_api_key(
                self._env(), env_names=self.key_env_names
            )
            if not secret:
                raise LLMClientConfigError(
                    "env_key auth requires one of "
                    f"{self._key_names_text} to be set "
                    "(literal PROXY_MANAGED is not a key)"
                )
        headers = self._request_headers(secret, session_id=session_id)
        effective_max_tokens = (
            self.max_tokens if max_tokens is None else max(1, int(max_tokens))
        )
        estimated_input = self._estimate_input_tokens(msg_list, tools)
        include_effort = bool(
            self.reasoning_effort
            and self.enable_reasoning_effort
            and not self.reasoning_effort_unsupported
        )
        effort_disabled_fallback = False
        attempts = 0
        retry_count = 0

        while True:
            attempts += 1
            body: dict[str, Any] = {
                "model": self.model_id,
                "messages": msg_list,
                "temperature": self.temperature,
                "max_tokens": effective_max_tokens,
            }
            if include_effort:
                body["reasoning_effort"] = self.reasoning_effort
            if self.seed is not None:
                body["seed"] = int(self.seed)
            if tools:
                body["tools"] = list(tools)
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            if self.budget_guard is not None:
                self.budget_guard.check_before_request(
                    estimated_input, effective_max_tokens, role="agent"
                )
            if self.pacer is not None:
                self.pacer.wait()
            self.http_attempt_count += 1
            request = urllib.request.Request(
                self.endpoint_url, data=data, headers=headers, method="POST"
            )
            attempt_start = time.perf_counter()
            try:
                with urllib.request.urlopen(request, timeout=self.timeout_s) as resp:
                    raw_bytes = resp.read(self.max_response_bytes)
                    response_status = int(getattr(resp, "status", 200) or 200)
                latency_ms = (time.perf_counter() - attempt_start) * 1000.0
            except urllib.error.HTTPError as exc:
                status = int(getattr(exc, "code", 0) or 0)
                if status == 429:
                    self.http_429_count += 1
                try:
                    raw_error = exc.read(8192)
                except Exception:
                    raw_error = b""
                error_text = raw_error.decode("utf-8", errors="replace")
                scrubbed = scrub_secret(error_text, secret).strip()
                if (
                    include_effort
                    and not effort_disabled_fallback
                    and self.reasoning_effort
                    and _is_reasoning_effort_rejection(status, error_text)
                ):
                    include_effort = False
                    effort_disabled_fallback = True
                    self.reasoning_effort_unsupported = True
                    self.effort_fallback_count += 1
                    continue
                is_hard, provider_code = classify_http_error(
                    status, error_text
                )
                if is_hard:
                    tripped = False
                    if self.circuit_breaker is not None:
                        tripped = self.circuit_breaker.record_hard_error(
                            status, provider_code
                        )
                    category = _status_category(status)
                    detail = scrubbed[:ERROR_TEXT_MAX]
                    base_message = (
                        f"HTTP {status} provider_error_code="
                        f"{provider_code if provider_code else 'None'} "
                        f"from provider (category={category}, "
                        f"attempts={attempts})"
                    )
                    if detail:
                        base_message += f": {detail}"
                    if tripped and self.circuit_breaker is not None:
                        raise ProviderQuotaCircuitBreakerError(
                            base_message,
                            http_status=status,
                            provider_error_code=provider_code,
                            hard_error_count=(
                                self.circuit_breaker.consecutive_hard_errors
                            ),
                            trip_count=self.circuit_breaker.trip_count,
                            attempts=attempts,
                        ) from None
                    raise ProviderHardError(
                        base_message, http_status=status,
                        provider_error_code=provider_code,
                        category=category, attempts=attempts,
                    ) from None
                if (
                    status in _RETRYABLE_HTTP_STATUSES
                    and retry_count < self.max_retries
                ):
                    delay = _retry_after_seconds(getattr(exc, "headers", None))
                    if delay is None:
                        delay = self.retry_base_s * (2 ** retry_count)
                    retry_count += 1
                    self.retry_event_count += 1
                    self._sleep(max(0.0, float(delay)))
                    continue
                detail = scrubbed[:ERROR_TEXT_MAX]
                message = (
                    f"HTTP {status} from provider "
                    f"(category={_status_category(status)}, attempts={attempts})"
                )
                if provider_code:
                    message = (
                        f"HTTP {status} provider_error_code={provider_code} "
                        f"from provider (category={_status_category(status)}, "
                        f"attempts={attempts})"
                    )
                if detail:
                    message += f": {detail}"
                message = message[:ERROR_TEXT_MAX]
                raise LLMClientError(
                    message, status=status,
                    category=_status_category(status), attempts=attempts,
                    provider_error_code=provider_code,
                ) from None
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                detail = scrub_secret(exc, secret)[:ERROR_TEXT_MAX]
                if retry_count < self.max_retries:
                    delay = self.retry_base_s * (2 ** retry_count)
                    retry_count += 1
                    self.retry_event_count += 1
                    self._sleep(max(0.0, float(delay)))
                    continue
                message = (
                    f"network error from provider (category=network_error, "
                    f"attempts={attempts}): {detail}"
                )[:ERROR_TEXT_MAX]
                raise LLMClientError(
                    message,
                    status=None, category="network_error", attempts=attempts,
                ) from None
            if response_status == 200 and self.circuit_breaker is not None:
                self.circuit_breaker.record_success()
            text = raw_bytes.decode("utf-8", errors="replace")
            try:
                payload = json.loads(text)
            except ValueError:
                snippet = scrub_secret(text, secret)[:ERROR_TEXT_MAX]
                message = (
                    f"provider returned invalid JSON (category=invalid_response, "
                    f"attempts={attempts}): {snippet}"
                )[:ERROR_TEXT_MAX]
                raise LLMClientError(
                    message,
                    status=None, category="invalid_response", attempts=attempts,
                ) from None
            if not isinstance(payload, Mapping):
                raise LLMClientError(
                    "provider returned a non-object JSON response",
                    status=None, category="invalid_response", attempts=attempts,
                )
            return self._build_response(
                payload, attempts=attempts, latency_ms=latency_ms,
                effort_sent=include_effort,
                effort_disabled_fallback=effort_disabled_fallback,
                estimated_input_tokens=estimated_input,
            )

    def _build_response(
        self, payload: Mapping[str, Any], *, attempts: int, latency_ms: float,
        effort_sent: bool, effort_disabled_fallback: bool,
        estimated_input_tokens: int,
    ) -> LLMResponse:
        choices = payload.get("choices")
        choice: Mapping[str, Any] = {}
        if isinstance(choices, list) and choices and isinstance(choices[0], Mapping):
            choice = choices[0]
        message = choice.get("message")
        if not isinstance(message, Mapping):
            message = {}
        content = _coerce_content(message.get("content"))
        finish_reason = choice.get("finish_reason")
        if finish_reason is not None:
            finish_reason = str(finish_reason)
        tool_calls: list[dict[str, Any]] = []
        parse_mode = "none"
        raw_calls = message.get("tool_calls")
        if isinstance(raw_calls, list) and raw_calls:
            for index, item in enumerate(raw_calls):
                normalized = _normalize_tool_call_item(item, index)
                if normalized is not None:
                    tool_calls.append(normalized)
            if tool_calls:
                parse_mode = "native_tool_calls"
        if not tool_calls and isinstance(message.get("function_call"), Mapping):
            normalized = _normalize_tool_call_item(
                {"id": "call_0", "function": message["function_call"]}, 0
            )
            if normalized is not None:
                tool_calls.append(normalized)
                parse_mode = "native_tool_calls"
        if not tool_calls and content:
            fallback_calls = _tool_calls_from_content(content)
            if fallback_calls:
                tool_calls = fallback_calls
                parse_mode = "content_json_fallback"
        usage = payload.get("usage")
        usage = usage if isinstance(usage, Mapping) else {}
        prompt_raw = _as_int(usage.get("prompt_tokens", usage.get("input_tokens")))
        completion_raw = _as_int(
            usage.get("completion_tokens", usage.get("output_tokens"))
        )
        reasoning_raw: int | None = None
        details = usage.get("completion_tokens_details")
        if isinstance(details, Mapping):
            reasoning_raw = _as_int(details.get("reasoning_tokens"))
        if reasoning_raw is None:
            reasoning_raw = _as_int(usage.get("reasoning_tokens"))
        usage_source = (
            "provider"
            if prompt_raw is not None or completion_raw is not None
            else "estimated"
        )
        prompt_tokens = prompt_raw if prompt_raw is not None else estimated_input_tokens
        if completion_raw is not None:
            completion_tokens = completion_raw
        else:
            completion_tokens = (
                len(content) + len(json.dumps(tool_calls, ensure_ascii=False, default=str))
            ) // 4
        reasoning_tokens = reasoning_raw if reasoning_raw is not None else 0
        meta = {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "reasoning_tokens": reasoning_tokens,
            "usage_source": usage_source,
            "reasoning_effort_sent": bool(effort_sent),
            "reasoning_effort_disabled_fallback": bool(effort_disabled_fallback),
        }
        if self.budget_guard is not None:
            self.budget_guard.record_usage(
                "agent", prompt_tokens, completion_tokens, reasoning_tokens,
                latency_ms=latency_ms,
            )
        if parse_mode in self.tool_call_parse_counts:
            self.tool_call_parse_counts[parse_mode] += 1
        self.agent_success_count += 1
        return LLMResponse(
            content=content,
            tool_calls=tool_calls,
            finish_reason=finish_reason,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            reasoning_tokens=reasoning_tokens,
            latency_ms=latency_ms,
            attempts=attempts,
            tool_call_parse_mode=parse_mode,
            reasoning_effort=self.reasoning_effort,
            requested_model=self.requested_model,
            model_id=self.model_id,
            raw_usage_meta=meta,
            reasoning_effort_disabled_fallback=bool(effort_disabled_fallback),
        )
