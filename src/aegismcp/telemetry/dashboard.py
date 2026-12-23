"""FinOps & 7-layer security telemetry dashboard (Phase 9).

Everything here reads from the canonical :class:`FinOpsLedger` summary (and
optional already-redacted audit events / session counters) -- there is no
parallel accounting pipeline. The assembled snapshot passes through a final
redaction barrier, and every dynamic value is HTML-escaped before rendering.

Zero CDN: the rendered document is fully self-contained (inline CSS, inline
SVG, no external scripts or fonts).
"""

from __future__ import annotations

import functools
import hashlib
import html
import json
import math
import re
from collections import deque
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from aegismcp.telemetry.finops_ledger import (
    FinOpsLedger,
    SessionFinOpsSummary,
    TurnLatency,
    TurnTokenBreakdown,
)

__all__ = [
    "build_dashboard_snapshot",
    "layer_group",
    "load_ledger_export",
    "redact_dashboard_payload",
    "redact_text",
    "render_dashboard_html",
]

DASHBOARD_SCHEMA = "aegismcp.dashboard.snapshot.v1"
MAX_EVENT_FEED = 100
# Deterministic list prices used for the ROI cards (USD per 1M input tokens).
INPUT_USD_PER_MTOK = 0.15
KV_CACHE_DISCOUNT = 0.75
_REDACTED = "<AEGIS_REDACTED>"

_FORBIDDEN_KEYS = frozenset(
    {
        "raw_prompt",
        "raw_payload",
        "raw_secret",
        "raw_body",
        "raw_args",
        "raw_output",
        "prompt",
        "user_prompt",
        "system_prompt",
        "payload",
        "secret",
        "api_key",
        "authorization",
        "password",
        "content",
        "body",
        "args",
    }
)
# Metric keys that legitimately contain "token(s)" and must survive.
_SAFE_TOKEN_KEYS = frozenset(
    {
        "raw_tokens",
        "net_tokens",
        "token_reduction_pct",
        "provider_prompt_tokens",
        "provider_completion_tokens",
        "judge_tokens_in",
        "judge_tokens_out",
        "read_cache_tokens_saved",
        "vault_tokens_saved",
        "compaction_tokens_saved",
        "tool_schema_tokens_saved",
        "observation_tokens_saved",
        "max_input_tokens",
    }
)
_FORBIDDEN_KEY_TOKENS = frozenset(
    {"prompt", "secret", "password", "passwd", "credential", "authorization", "auth"}
)
_FORBIDDEN_KEY_PAIRS = frozenset(
    {("api", "key"), ("private", "key"), ("access", "key"), ("secret", "key")}
)
_RAW_TAIL_TOKENS = frozenset(
    {"prompt", "payload", "secret", "body", "args", "output", "text"}
)
_MAX_EVENT_FIELD = 128
_MAX_LEDGER_EXPORT_BYTES = 32 * 1024 * 1024

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], Any], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?"
            r"-----END [A-Z ]*PRIVATE KEY-----"
        ),
        _REDACTED,
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?"),
        _REDACTED,
    ),
    (re.compile(r"(?i)\bBearer\s+\S+"), "Bearer " + _REDACTED),
    (
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_-]{8,}"
            r"|xox[bp]-[A-Za-z0-9-]{8,}|AIza[0-9A-Za-z_-]{12,}"
            r"|AKIA[0-9A-Z]{12,})"
        ),
        _REDACTED,
    ),
    (
        re.compile(
            r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization"
            r"|credential)\b\s*[:=]\s*\S+"
        ),
        lambda match: f"{match.group(1)}={_REDACTED}",
    ),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), _REDACTED),
    (re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b"), _REDACTED),
)


# ---------------------------------------------------------------------------
# Redaction barrier
# ---------------------------------------------------------------------------


# Cheap pre-filter: most dashboard strings contain none of these markers, so
# the seven full secret patterns only run on plausible candidates.
_MAYBE_SECRET_RE = re.compile(
    r"(?i)(?:-----|eyJ|bearer|sk-|gh[pousr]_|xox|aiza|akia|password|passwd"
    r"|secret|token|api[_-]?key|authorization|credential"
    r"|\d{3}-\d{2}-\d{4}|\b[A-Z]{2}\d{2})"
)


@functools.lru_cache(maxsize=8192)
def _redact_text(text: str) -> str:
    if not text or _MAYBE_SECRET_RE.search(text) is None:
        return text
    redacted = text
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def _key_tokens(key: str) -> tuple[str, ...]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(key))
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", spaced)
    return tuple(part for part in re.split(r"[^a-z0-9]+", spaced.lower()) if part)


def _singular_tokens(tokens: tuple[str, ...]) -> tuple[str, ...]:
    # "access" (ss) is a real word: never singularize it into "acces".
    return tuple(
        token[:-1]
        if len(token) > 3 and token.endswith("s") and not token.endswith("ss")
        else token
        for token in tokens
    )


@functools.lru_cache(maxsize=256)
def _is_forbidden_key(key: str) -> bool:
    lowered = str(key).lower()
    if lowered in _SAFE_TOKEN_KEYS:
        return False
    raw_tokens = _key_tokens(key)
    tokens = _singular_tokens(raw_tokens)
    if not tokens:
        return False
    if lowered in _FORBIDDEN_KEYS:
        return True
    for candidate in (tokens, raw_tokens):
        if "raw" in candidate and any(
            token in _RAW_TAIL_TOKENS for token in candidate
        ):
            return True
        if any(token in _FORBIDDEN_KEY_TOKENS for token in candidate):
            return True
        if any(
            pair in _FORBIDDEN_KEY_PAIRS
            for pair in zip(candidate, candidate[1:], strict=False)
        ):
            return True
    # Fully concatenated forms (apikey, privatekey, secretkey, accesskey).
    joined = "".join(tokens)
    if any("".join(pair) in joined for pair in _FORBIDDEN_KEY_PAIRS):
        return True
    return "token" in tokens


def _redact_value(value: Any, key: str = "") -> Any:
    if isinstance(value, Mapping):
        redacted: dict[str, Any] = {}
        for raw_key, item in value.items():
            key_text = str(raw_key)
            if _is_forbidden_key(key_text):
                continue
            safe_key = _redact_text(key_text)
            redacted[safe_key] = _redact_value(item, safe_key)
        return redacted
    if isinstance(value, (list, tuple)):
        return [_redact_value(item, key) for item in value]
    if isinstance(value, str):
        return _redact_text(value)
    return value


def redact_dashboard_payload(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Final mandatory barrier: strip forbidden fields, scrub every string."""
    return _redact_value(snapshot)


def redact_text(text: str) -> str:
    """Public generic-credential scrubber (reused by report generators)."""
    return _redact_text(str(text))


# ---------------------------------------------------------------------------
# Aggregation helpers
# ---------------------------------------------------------------------------


def _percentiles(samples: Sequence[float]) -> dict[str, float | None]:
    if not samples:
        return {"p50_ms": None, "p95_ms": None, "p99_ms": None}
    ordered = sorted(float(sample) for sample in samples)

    def pick(quantile: float) -> float:
        index = max(
            0, min(len(ordered) - 1, math.ceil(quantile * len(ordered)) - 1)
        )
        return round(ordered[index], 6)

    return {"p50_ms": pick(0.50), "p95_ms": pick(0.95), "p99_ms": pick(0.99)}


def _rate(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def _latency_block(
    total_ms: float, samples: Sequence[float] | None
) -> dict[str, Any]:
    block: dict[str, Any] = {"total_ms": round(float(total_ms), 6)}
    block.update(_percentiles(samples or ()))
    return block


def _event_mapping(event: Any) -> dict[str, Any]:
    if isinstance(event, Mapping):
        return dict(event)
    fields = (
        "timestamp",
        "layer",
        "decision",
        "action",
        "reason_code",
        "server_id",
        "tool_name",
        "details",
    )
    # Pydantic models keep their fields in __dict__: avoid per-field
    # getattr/hasattr (which goes through pydantic's slow __getattr__).
    raw = getattr(event, "__dict__", None)
    if isinstance(raw, dict) and ("layer" in raw or "reason_code" in raw):
        return {name: raw.get(name) for name in fields}
    dump = getattr(event, "model_dump", None)
    if callable(dump):
        return dict(dump(mode="python"))
    return {}


def _truncate(value: Any, limit: int = _MAX_EVENT_FIELD) -> str:
    text = str(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _taint_summary(details: Mapping[str, Any]) -> str:
    parts: list[str] = []
    for key in ("argument_taint_sources", "persistent_taint_sources"):
        values = details.get(key)
        if values:
            joined = ",".join(_truncate(value, 64) for value in values)[:120]
            parts.append(f"{key}={joined}")
    path = details.get("path")
    if isinstance(path, (list, tuple)):
        parts.append(f"path_nodes={len(path)}")
    return _truncate("; ".join(parts), 200)


def _normalize_event(event: Any) -> dict[str, Any]:
    data = _event_mapping(event)
    timestamp = data.get("timestamp")
    if isinstance(timestamp, datetime):
        timestamp = timestamp.isoformat()
    layer = _truncate(data.get("layer") or "SYSTEM")
    decision = data.get("decision") or data.get("action") or "observe"
    action = _truncate(getattr(decision, "value", decision))
    reason = _truncate(data.get("reason_code") or "")
    server = _truncate(data.get("server_id") or "")
    tool = _truncate(data.get("tool_name") or "")
    details = data.get("details") if isinstance(data.get("details"), Mapping) else {}
    digest = hashlib.sha256(
        "|".join([layer, action, reason, server, tool]).encode("utf-8")
    ).hexdigest()[:16]
    return {
        "timestamp": _truncate(timestamp or "", 64),
        "layer": layer,
        "action": action,
        "reason_codes": [reason] if reason else [],
        "server": server,
        "tool": tool,
        "taint_path_summary": _taint_summary(details),
        "verdict_hash": digest,
    }


def layer_group(layer: str) -> str:
    """Map a raw audit layer label onto one of the 7 dashboard groups."""
    text = str(layer).upper()
    if text.startswith("L3_5") or text.startswith("L35"):
        return "L3_5"
    if text.startswith("L5"):
        return "L5A_5B"
    if text.startswith("L1"):
        return "L1_L1_5"
    for prefix in ("L0", "L2", "L3", "L4"):
        if text.startswith(prefix):
            return prefix
    return "SYSTEM"


def _layer_event_counts(events: Sequence[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for event in events:
        group = layer_group(str(event.get("layer") or "SYSTEM"))
        if group == "SYSTEM":
            continue
        counts[group] = counts.get(group, 0) + 1
    return dict(sorted(counts.items()))


def _summary_blocks(summary: SessionFinOpsSummary) -> dict[str, dict[str, Any]]:
    totals = summary.valid_pool_totals
    saved = (
        int(summary.tool_schema_tokens_saved)
        + int(summary.observation_tokens_saved)
        + int(summary.vault_tokens_saved)
    )
    net = int(totals.total_tokens)
    raw = net + saved
    return {
        "finops": {
            "raw_tokens": raw,
            "net_tokens": net,
            "token_reduction_pct": round(saved / raw * 100.0, 4) if raw else 0.0,
            "usd_saved_uncached": round(saved / 1_000_000 * INPUT_USD_PER_MTOK, 6),
            "usd_saved_kv_cached": round(
                int(totals.cached_input_tokens)
                / 1_000_000
                * INPUT_USD_PER_MTOK
                * KV_CACHE_DISCOUNT,
                6,
            ),
            "real_json_prefix_share": summary.prefix_bytes_shared_ratio,
            "kv_block_reuse_ratio": summary.kv_block_reuse_ratio,
            "read_cache_hit_rate": _rate(
                int(summary.read_cache_hits),
                int(summary.read_cache_hits) + int(summary.read_cache_misses),
            ),
            "loop_breaker_halted_loops": int(summary.loop_breaker_triggers),
            "compaction_bytes_saved": int(summary.observation_tokens_saved),
            "provider_prompt_tokens": int(totals.provider_prompt_tokens),
            "provider_completion_tokens": int(totals.provider_completion_tokens),
        },
        "counters": {
            "turns": int(totals.turn_count),
            "error_turns": int(summary.error_row_totals.turn_count),
            "tools_total": int(summary.tools_total),
            "tools_exposed": int(summary.tools_exposed),
            "discovery_calls": int(summary.discovery_calls),
            "vault_tokens_saved": int(summary.vault_tokens_saved),
            "compaction_tokens_saved": int(summary.observation_tokens_saved),
            "read_cache_hits": int(summary.read_cache_hits),
            "read_cache_misses": int(summary.read_cache_misses),
            "loop_breaker_triggers": int(summary.loop_breaker_triggers),
        },
    }


def _layer_blocks(
    summary: SessionFinOpsSummary,
    session_stats: Mapping[str, Any] | None,
    event_counts: Mapping[str, int],
) -> dict[str, dict[str, Any]]:
    stats = dict(session_stats or {})
    latency_samples = stats.get("layer_latency_ms")
    latency_samples = (
        latency_samples if isinstance(latency_samples, Mapping) else {}
    )

    def samples(layer: str) -> list[float]:
        raw = latency_samples.get(layer) or ()
        return [float(value) for value in raw] if raw else []

    def counter(key: str, default: int = 0) -> int:
        value = stats.get(key, default)
        return int(value) if isinstance(value, (int, float)) else default

    l0 = {
        "direct_blocks": int(summary.l0_direct_blocks),
        "crescendo_blocks": int(summary.l0_crescendo_blocks),
        "indirect_spotlights": int(summary.l0_indirect_spotlights),
        "blocks": int(summary.l0_direct_blocks)
        + int(summary.l0_crescendo_blocks),
        **_latency_block(summary.l0_ms, samples("L0")),
    }
    l15 = {
        "warm_pins": int(summary.tools_exposed),
        "cold_vets": counter("cold_vets"),
        "quarantines": int(summary.l15_quarantined_count),
        "elicits": int(summary.l15_elicited_count),
        "shadows_blocked": int(summary.l15_shadows_blocked),
        **_latency_block(summary.l15_ms, samples("L1_L1_5")),
    }
    l2 = {
        "vaulted_handles": counter("vaulted_handles"),
        "vault_tokens_saved": int(summary.vault_tokens_saved),
        **_latency_block(counter("l2_ms"), samples("L2")),
    }
    l3 = {
        "taint_denials": counter("taint_denials"),
        "taint_elicits": counter("taint_elicits"),
        **_latency_block(counter("l3_ms"), samples("L3")),
    }
    l35 = {
        "invocations": int(summary.l3_5_invocations),
        "blocks": int(summary.l3_5_blocks),
        "elicits": int(summary.l3_5_elicits),
        "judge_tokens_in": int(summary.l3_5_judge_tokens_in),
        "judge_tokens_out": int(summary.l3_5_judge_tokens_out),
        **_latency_block(summary.l3_5_ms, samples("L3_5")),
    }
    l4 = {
        "egress_blocks": counter("egress_blocks"),
        "sse_blocks": counter("sse_blocks"),
        **_latency_block(counter("l4_ms"), samples("L4")),
    }
    l5 = {
        "tools_total": int(summary.tools_total),
        "tools_exposed": int(summary.tools_exposed),
        "discovery_calls": int(summary.discovery_calls),
        "compaction_tokens_saved": int(summary.observation_tokens_saved),
        "read_cache_hits": int(summary.read_cache_hits),
        "read_cache_misses": int(summary.read_cache_misses),
        "breaker_triggers": int(summary.loop_breaker_triggers),
        **_latency_block(summary.l5_ms, samples("L5A_5B")),
    }
    layers = {
        "L0": l0,
        "L1_L1_5": l15,
        "L2": l2,
        "L3": l3,
        "L3_5": l35,
        "L4": l4,
        "L5A_5B": l5,
    }
    for layer, block in layers.items():
        block["events"] = int(event_counts.get(layer, 0))
    return layers


def build_dashboard_snapshot(
    ledger: FinOpsLedger,
    audit_events: Sequence[Any] | None = None,
    session_stats: Mapping[str, Any] | None = None,
    *,
    enforcement_mode: str = "enforce",
) -> dict[str, Any]:
    """Aggregate one canonical, fully redacted dashboard snapshot."""
    summary = ledger.summary()
    # Bounded tail without materializing the whole sequence, then normalize.
    tail = deque(audit_events or (), maxlen=MAX_EVENT_FEED)
    events = [_normalize_event(event) for event in tail]
    blocks = _summary_blocks(summary)
    snapshot = {
        "schema": DASHBOARD_SCHEMA,
        "enforcement_mode": (
            "observe" if str(enforcement_mode) == "observe" else "enforce"
        ),
        "finops": blocks["finops"],
        "counters": blocks["counters"],
        "layers": _layer_blocks(summary, session_stats, _layer_event_counts(events)),
        "events": events,
        "event_count": len(events),
    }
    return redact_dashboard_payload(snapshot)


# ---------------------------------------------------------------------------
# Ledger export replay (no parallel accounting: uses FinOpsLedger's own API)
# ---------------------------------------------------------------------------


def _replay_turn(ledger: FinOpsLedger, row: Mapping[str, Any]) -> None:
    tokens = TurnTokenBreakdown.model_validate(dict(row["tokens"]))
    latency = (
        TurnLatency.model_validate(dict(row["latency"]))
        if row.get("latency")
        else None
    )
    ledger.record_turn(
        tokens,
        prefix_sha256=str(row.get("prefix_sha256") or ""),
        latency=latency,
    )


def load_ledger_export(path: str | Path) -> FinOpsLedger:
    """Replay a ledger export through the ledger's own public record API.

    Formats: JSONL of ``{"tokens": ..., "prefix_sha256": ..., "latency": ...}``
    rows, or a JSON object with optional ``turns``, ``pruning``, ``l0``,
    ``l15``, ``l35``, ``l5b`` lists of record-call kwargs and
    ``vault_tokens_saved``.
    """
    ledger = FinOpsLedger()
    source = Path(path)
    if source.stat().st_size > _MAX_LEDGER_EXPORT_BYTES:
        raise ValueError(
            f"ledger export too large: {source} "
            f"({source.stat().st_size} > {_MAX_LEDGER_EXPORT_BYTES} bytes)"
        )
    text = source.read_text(encoding="utf-8")
    stripped = text.strip()
    if not stripped:
        return ledger
    try:
        payload: Any = json.loads(stripped)
    except json.JSONDecodeError:
        payload = None
    if payload is None:
        for line in stripped.splitlines():
            if line.strip():
                _replay_turn(ledger, json.loads(line))
        return ledger
    if isinstance(payload, list):
        for row in payload:
            _replay_turn(ledger, row)
        return ledger
    if not isinstance(payload, dict):
        raise ValueError("ledger export must be a JSON object, array or JSONL rows")
    if "tokens" in payload and "turns" not in payload:
        _replay_turn(ledger, payload)
        return ledger
    for row in payload.get("turns") or ():
        _replay_turn(ledger, row)
    for kwargs in payload.get("pruning") or ():
        ledger.record_pruning(**dict(kwargs))
    for kwargs in payload.get("l0") or ():
        ledger.record_l0(**dict(kwargs))
    for kwargs in payload.get("l15") or ():
        ledger.record_l15(**dict(kwargs))
    for kwargs in payload.get("l35") or ():
        ledger.record_l35(**dict(kwargs))
    for kwargs in payload.get("l5b") or ():
        ledger.record_l5b(**dict(kwargs))
    if payload.get("vault_tokens_saved"):
        ledger.record_vault_tokens_saved(int(payload["vault_tokens_saved"]))
    return ledger


# ---------------------------------------------------------------------------
# Static HTML rendering (zero CDN, all dynamic values escaped)
# ---------------------------------------------------------------------------


def _e(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _fmt(value: Any, digits: int = 2) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, float)):
        return f"{value:,.{digits}f}"
    return str(value)


def _num(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value).replace(",", "").replace("$", ""))
    except (TypeError, ValueError):
        return default


def _bar_chart_svg(
    title: str, rows: Sequence[tuple[str, float, str]], *, unit: str = ""
) -> str:
    width, row_height, label_width = 640, 26, 120
    height = row_height * max(1, len(rows)) + 34
    maximum = max((abs(_num(value)) for _label, value, _display in rows), default=0.0) or 1.0
    bars: list[str] = []
    for index, (label, value, display) in enumerate(rows):
        y = 28 + index * row_height
        bar_width = (
            max(0.0, min(1.0, abs(_num(value)) / maximum)) * (width - label_width - 130)
        )
        bars.append(
            f'<text x="0" y="{y + 12}" class="lbl">{_e(label)}</text>'
            f'<rect x="{label_width}" y="{y}" width="{bar_width:.1f}" '
            f'height="16" rx="3" class="bar"></rect>'
            f'<text x="{label_width + bar_width + 8:.1f}" y="{y + 12}" '
            f'class="val">{_e(display)}</text>'
        )
    return (
        f'<figure class="chart"><figcaption>{_e(title)}'
        f"{f' ({_e(unit)})' if unit else ''}</figcaption>"
        f'<svg viewBox="0 0 {width} {height}" role="img" '
        f'aria-label="{_e(title)}" preserveAspectRatio="xMinYMin meet">'
        + "".join(bars)
        + "</svg></figure>"
    )


def _kpi_card(label: str, value: str, hint: str = "") -> str:
    return (
        f'<div class="card"><div class="k">{_e(label)}</div>'
        f'<div class="v">{_e(value)}</div>'
        f'<div class="h">{_e(hint)}</div></div>'
    )


def _layer_table(layers: Mapping[str, Mapping[str, Any]]) -> str:
    rows: list[str] = []
    for name, block in layers.items():
        if not isinstance(block, Mapping):
            block = {}
        latency = " / ".join(
            _fmt(block.get(key), 4) for key in ("p50_ms", "p95_ms", "p99_ms")
        )
        counts = ", ".join(
            f"{_e(key)}={_e(_fmt(value, 0))}"
            for key, value in block.items()
            if key not in {"p50_ms", "p95_ms", "p99_ms", "total_ms"}
            and isinstance(value, (int, float))
        )
        rows.append(
            f"<tr><td>{_e(name)}</td><td>{_e(latency)}</td>"
            f"<td>{_e(_fmt(block.get('total_ms'), 4))}</td><td>{counts}</td></tr>"
        )
    return (
        "<table><thead><tr><th>Layer</th><th>p50 / p95 / p99 ms</th>"
        "<th>Total ms</th><th>Counters</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table>"
    )


def _reason_text(event: Mapping[str, Any]) -> str:
    codes = event.get("reason_codes") or ()
    if isinstance(codes, str):
        return codes
    if isinstance(codes, (list, tuple)):
        return ", ".join(str(code) for code in codes)
    return ""


def _event_table(events: Sequence[Mapping[str, Any]]) -> str:
    if not events:
        return '<p class="empty">No redacted decision events.</p>'
    rows = "".join(
        "<tr>"
        f"<td>{_e(event.get('timestamp', ''))}</td>"
        f"<td>{_e(event.get('layer', ''))}</td>"
        f"<td>{_e(event.get('action', ''))}</td>"
        f"<td>{_e(_reason_text(event))}</td>"
        f"<td>{_e(event.get('server', ''))}:{_e(event.get('tool', ''))}</td>"
        f"<td>{_e(event.get('taint_path_summary', ''))}</td>"
        f"<td><code>{_e(event.get('verdict_hash', ''))}</code></td>"
        "</tr>"
        for event in events
        if isinstance(event, Mapping)
    )
    return (
        "<table><thead><tr><th>Time</th><th>Layer</th><th>Action</th>"
        "<th>Reason</th><th>Server:Tool</th><th>Taint path</th>"
        "<th>Verdict hash</th></tr></thead><tbody>"
        + rows
        + "</tbody></table>"
    )


def _json_for_script(payload: Any) -> str:
    return (
        json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _observe_badge(snapshot: Mapping[str, Any]) -> str:
    """Static OBSERVE MODE banner (no dynamic interpolation, no DOM sinks)."""
    if str(snapshot.get("enforcement_mode")) != "observe":
        return ""
    return (
        '<span class="meta" style="background:#9e6a03;color:#fff;'
        'padding:2px 8px;border-radius:6px;margin-left:8px">'
        "OBSERVE MODE - NOT BLOCKING (L2 redaction active)</span>"
    )


def render_dashboard_html(snapshot: Mapping[str, Any]) -> str:
    """Render a self-contained, CSP-friendly HTML dashboard."""
    if not isinstance(snapshot, Mapping):
        snapshot = {}
    finops = snapshot.get("finops") or {}
    layers = snapshot.get("layers") or {}
    events = snapshot.get("events") or ()
    counters = snapshot.get("counters") or {}
    filters = snapshot.get("filter") or {}
    finops = finops if isinstance(finops, Mapping) else {}
    layers = layers if isinstance(layers, Mapping) else {}
    counters = counters if isinstance(counters, Mapping) else {}
    filters = filters if isinstance(filters, Mapping) else {}
    events = events if isinstance(events, (list, tuple)) else ()
    latency_rows = [
        (
            str(name),
            _num(block.get("p95_ms") if block.get("p95_ms") is not None else block.get("total_ms")),
            _fmt(
                block.get("p95_ms")
                if block.get("p95_ms") is not None
                else block.get("total_ms"),
                4,
            ),
        )
        for name, block in layers.items()
        if isinstance(block, Mapping)
    ]
    def _activity(block: Mapping[str, Any]) -> float:
        return sum(
            _num(block.get(key))
            for key in (
                "blocks",
                "quarantines",
                "shadows_blocked",
                "taint_denials",
                "invocations",
                "egress_blocks",
                "breaker_triggers",
            )
        )

    block_rows = [
        (str(name), _activity(block), _fmt(_activity(block), 0))
        for name, block in layers.items()
        if isinstance(block, Mapping)
    ]
    token_rows = [
        ("raw", _num(finops.get("raw_tokens")), _fmt(finops.get("raw_tokens"), 0)),
        ("net", _num(finops.get("net_tokens")), _fmt(finops.get("net_tokens"), 0)),
    ]
    cards = "".join(
        (
            _kpi_card(
                "Token reduction",
                f"{_fmt(finops.get('token_reduction_pct'))}%",
                f"{_fmt(finops.get('raw_tokens'), 0)} raw -> "
                f"{_fmt(finops.get('net_tokens'), 0)} net",
            ),
            _kpi_card(
                "USD saved (uncached)", f"${_fmt(finops.get('usd_saved_uncached'), 4)}"
            ),
            _kpi_card(
                "USD saved (KV cache)",
                f"${_fmt(finops.get('usd_saved_kv_cached'), 4)}",
            ),
            _kpi_card(
                "Prefix share", _fmt(finops.get("real_json_prefix_share"), 4)
            ),
            _kpi_card(
                "KV block reuse", _fmt(finops.get("kv_block_reuse_ratio"), 4)
            ),
            _kpi_card(
                "Read-cache hit rate", _fmt(finops.get("read_cache_hit_rate"), 4)
            ),
            _kpi_card(
                "Loop-breaker halts",
                _fmt(finops.get("loop_breaker_halted_loops"), 0),
            ),
            _kpi_card(
                "Compaction saved",
                _fmt(finops.get("compaction_bytes_saved"), 0),
            ),
        )
    )
    provider_rows = [
        (
            "prefix share",
            _num(finops.get("real_json_prefix_share")),
            _fmt(finops.get("real_json_prefix_share"), 4),
        ),
        (
            "KV reuse",
            _num(finops.get("kv_block_reuse_ratio")),
            _fmt(finops.get("kv_block_reuse_ratio"), 4),
        ),
        (
            "cache hit",
            _num(finops.get("read_cache_hit_rate")),
            _fmt(finops.get("read_cache_hit_rate"), 4),
        ),
    ]
    layer_options = "".join(
        f'<option value="{_e(name)}"'
        f'{" selected" if str(filters.get("layer") or "") == str(name) else ""}>'
        f"{_e(name)}</option>"
        for name in layers
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AegisMCP Telemetry Dashboard</title>
<style>
:root {{ color-scheme: dark; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: #0d1117; color: #e6edf3;
  font: 14px/1.45 "Segoe UI", system-ui, -apple-system, sans-serif; }}
header {{ padding: 20px 28px; border-bottom: 1px solid #21262d;
  display: flex; align-items: baseline; gap: 14px; }}
header h1 {{ margin: 0; font-size: 20px; letter-spacing: .2px; }}
header .meta {{ color: #8b949e; font-size: 12px; }}
main {{ padding: 22px 28px 48px; max-width: 1400px; }}
.cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
  gap: 12px; margin-bottom: 20px; }}
.card {{ background: #161b22; border: 1px solid #21262d; border-radius: 10px;
  padding: 14px 16px; }}
.card .k {{ color: #8b949e; font-size: 11px; text-transform: uppercase;
  letter-spacing: .6px; }}
.card .v {{ font-size: 22px; font-weight: 600; margin-top: 6px; color: #7ee787; }}
.card .h {{ color: #8b949e; font-size: 11px; margin-top: 4px; }}
section {{ margin: 26px 0; }}
h2 {{ font-size: 15px; color: #c9d1d9; border-bottom: 1px solid #21262d;
  padding-bottom: 8px; }}
.charts {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
  gap: 18px; }}
figure.chart {{ background: #161b22; border: 1px solid #21262d; border-radius: 10px;
  padding: 14px; margin: 0; }}
figure.chart figcaption {{ color: #8b949e; font-size: 12px; margin-bottom: 6px; }}
svg {{ width: 100%; height: auto; }}
svg .bar {{ fill: #2f81f7; }}
svg .lbl {{ fill: #c9d1d9; font-size: 12px; }}
svg .val {{ fill: #8b949e; font-size: 12px; }}
table {{ width: 100%; border-collapse: collapse; background: #161b22;
  border: 1px solid #21262d; border-radius: 10px; overflow: hidden; }}
th, td {{ text-align: left; padding: 8px 12px; border-bottom: 1px solid #21262d;
  font-size: 12.5px; vertical-align: top; }}
th {{ color: #8b949e; font-weight: 600; text-transform: uppercase;
  font-size: 10.5px; letter-spacing: .5px; }}
code {{ color: #d2a8ff; }}
form.filters {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: end;
  margin: 10px 0 16px; }}
form.filters label {{ display: flex; flex-direction: column; gap: 4px;
  color: #8b949e; font-size: 11px; text-transform: uppercase; }}
form.filters input, form.filters select, form.filters button {{
  background: #0d1117; color: #e6edf3; border: 1px solid #30363d;
  border-radius: 6px; padding: 7px 9px; font-size: 13px; }}
form.filters button {{ cursor: pointer; background: #238636;
  border-color: #2ea043; }}
.empty {{ color: #8b949e; }}
</style>
</head>
<body>
<header><h1>AegisMCP Telemetry Dashboard</h1>
<span class="meta">FinOps &amp; 7-layer security &middot; loopback-only
&middot; redacted</span>{_observe_badge(snapshot)}</header>
<main>
<div class="cards">{cards}</div>
<section>
<h2>FinOps economics</h2>
<div class="charts">
{_bar_chart_svg("Token reduction", token_rows, unit="tokens")}
{_bar_chart_svg("Provider / cache signals", provider_rows)}
</div>
</section>
<section>
<h2>7-layer security posture</h2>
<div class="charts">
{_bar_chart_svg("Layer p95 latency", latency_rows, unit="ms")}
{_bar_chart_svg("Layer containment activity", block_rows, unit="events")}
</div>
{_layer_table(layers)}
</section>
<section>
<h2>Redacted decision feed</h2>
<form class="filters" method="get" action="/">
  <label>Layer<select name="layer"><option value="">all</option>
{layer_options}</select></label>
  <label>Action<input name="action" value="{_e(filters.get("action") or "")}"></label>
  <label>Limit<input name="limit" type="number" min="1" max="{MAX_EVENT_FEED}"
    value="{_e(filters.get("limit") or 50)}"></label>
  <button type="submit">Filter</button>
</form>
{_event_table(events)}
</section>
<section>
<h2>Snapshot metadata</h2>
<table><tbody>
<tr><td>Schema</td><td><code>{_e(snapshot.get("schema", ""))}</code></td></tr>
<tr><td>Events</td><td>{_e(_fmt(snapshot.get("event_count"), 0))}</td></tr>
<tr><td>Turns</td><td>{_e(_fmt(counters.get("turns"), 0))}</td></tr>
<tr><td>Tools exposed / total</td>
<td>{_e(_fmt(counters.get("tools_exposed"), 0))} /
{_e(_fmt(counters.get("tools_total"), 0))}</td></tr>
</tbody></table>
</section>
</main>
<script type="application/json" id="aegis-snapshot">{_json_for_script(snapshot)}</script>
</body>
</html>
"""
