"""FinOps and gateway telemetry ledger for AegisMCP v2.

Records per-turn token accounting (7-bucket prompt decomposition),
prefix-cache stability, and hardware-isolated gateway latency spans, then
aggregates them per session with strict separation of valid-run spend
from error-row spend.

Privacy invariant: the ledger stores only integers, floats, booleans,
enumerated strings and SHA-256 hashes. Raw prompts, tool outputs and
credentials are never retained, so :meth:`SessionFinOpsSummary.to_redacted_dict`
cannot leak them.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from functools import lru_cache
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

CacheReportingMode = Literal["provider_reported", "unavailable"]
ScoringMode = Literal["official_legacy", "official_traces_fallback"]

LAYER_NAMES: tuple[str, ...] = (
    "l0",
    "l1",
    "l15",
    "l2",
    "l3",
    "l3_5",
    "l4",
    "l5",
)

_SAFE_STRING_KEYS = frozenset(
    {
        "estimator_kind",
        "cache_reporting_mode",
        "prefix_sha256",
        "layer_name",
        "scoring_mode",
        "schema",
    }
)
_HEX_RE = frozenset("0123456789abcdef")


# --------------------------------------------------------------------------
# Token estimation (provider counts are never guessed)
# --------------------------------------------------------------------------

_PIECE_RE = re.compile(r" ?[A-Za-z]+| ?\d+(?:\.\d+)?| ?[^\sA-Za-z\d]+|\s+")

# Structure-aware weights calibrated against cl100k_base on a mixed corpus of
# JSON documents, English prose, log lines and code. Each pretokenizer piece is
# costed by its kind (word, digit run, decimal literal, punctuation run, quote,
# newline) instead of a flat characters/4 ratio, and non-ASCII bytes carry an
# explicit UTF-8 surcharge.
_FALLBACK_WEIGHTS = {
    "words": 0.95,
    "digits": 1.1,
    "extra_digit_chars": 0.5,
    "decimals": 1.8,
    "punct_runs": 0.45,
    "punct_chars": 0.18,
    "quotes": 0.15,
    "newlines": 1.0,
    "non_ascii": 0.6,
}


def _fallback_estimate(text: str) -> int:
    """Calibrated, structure-aware fallback used only when tiktoken is absent.

    The estimator_kind recorded alongside every count marks fallback numbers
    as approximate; they are never presented as exact tokenizer counts.
    """
    if not text:
        return 0
    weights = _FALLBACK_WEIGHTS
    total = 0.0
    for match in _PIECE_RE.finditer(text):
        piece = match.group(0)
        if piece.isspace():
            total += weights["newlines"] * piece.count("\n")
            continue
        core = piece.lstrip(" ")
        if core[0].isdigit():
            total += weights["digits"] + weights["extra_digit_chars"] * max(0, len(core) - 1)
            if "." in core:
                total += weights["decimals"]
        elif core.isalpha() and core.isascii():
            total += weights["words"]
        else:
            total += weights["punct_runs"] + weights["punct_chars"] * len(core)
            total += weights["quotes"] * core.count('"')
    total += weights["non_ascii"] * sum(1 for ch in text if ord(ch) > 127)
    return max(1, int(round(total)))


@lru_cache(maxsize=2)
def _tiktoken_encoder() -> tuple[Any, str] | None:
    try:
        import tiktoken  # type: ignore[import-not-found]
    except Exception:
        return None
    for name in ("cl100k_base", "o200k_base"):
        try:
            return tiktoken.get_encoding(name), f"tiktoken:{name}"
        except Exception:
            continue
    return None


def count_text_tokens(text: str) -> tuple[int, str]:
    """Return ``(token_count, estimator_kind)`` for one text payload."""
    encoder = _tiktoken_encoder()
    if encoder is not None:
        encoding, kind = encoder
        # Special-token-looking text (e.g. "<|endoftext|>" in a tool
        # description) is ordinary data here: never raise, never execute.
        return len(encoding.encode(text, disallowed_special=())), kind
    return _fallback_estimate(text), "calibrated_char_fallback"


def _count_json(value: Any) -> tuple[int, str]:
    if isinstance(value, str):
        return count_text_tokens(value)
    try:
        text = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    except Exception:
        text = str(value)
    return count_text_tokens(text)


# --------------------------------------------------------------------------
# Provider usage parsing
# --------------------------------------------------------------------------


class ProviderUsage(BaseModel):
    """Normalised provider-reported usage; ``None`` means not reported."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    cached_input_tokens: int | None = None
    cache_reporting_mode: CacheReportingMode = "unavailable"


def _lookup(obj: Any, *names: str) -> Any:
    for name in names:
        if isinstance(obj, Mapping) and name in obj:
            return obj[name]
        value = getattr(obj, name, None)
        if value is not None:
            return value
    return None


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def parse_provider_usage(usage_obj: Any) -> ProviderUsage:
    """Parse OpenAI, Anthropic, vLLM or Ollama usage payloads.

    - OpenAI / vLLM: ``prompt_tokens`` + ``completion_tokens`` (cached via
      ``prompt_tokens_details.cached_tokens``).
    - Anthropic: ``input_tokens`` + ``output_tokens`` (cached via
      ``cache_read_input_tokens``).
    - Ollama: ``prompt_eval_count`` + ``eval_count``.

    Unreported values stay ``None`` -- they are never guessed.
    """
    if usage_obj is None:
        return ProviderUsage()
    prompt = _as_int(_lookup(usage_obj, "prompt_tokens", "input_tokens", "prompt_eval_count"))
    completion = _as_int(_lookup(usage_obj, "completion_tokens", "output_tokens", "eval_count"))
    cached = _as_int(_lookup(usage_obj, "cache_read_input_tokens", "cached_input_tokens"))
    if cached is None:
        details = _lookup(usage_obj, "prompt_tokens_details", "input_tokens_details")
        if details is not None:
            cached = _as_int(_lookup(details, "cached_tokens", "cache_read_input_tokens"))
    return ProviderUsage(
        prompt_tokens=prompt,
        completion_tokens=completion,
        cached_input_tokens=cached,
        cache_reporting_mode="provider_reported" if cached is not None else "unavailable",
    )


# --------------------------------------------------------------------------
# 7-bucket token breakdown
# --------------------------------------------------------------------------


class ToolPruningAccounting(BaseModel):
    """Layer 5A tool-schema pruning and prefix-cache accounting for one turn."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tool_schema_tokens_unpruned: int = 0
    tool_schema_tokens_pruned: int = 0
    tools_total: int = 0
    tools_exposed: int = 0
    discovery_calls: int = 0
    prefix_bytes_shared_ratio: float | None = None
    kv_block_reuse_ratio: float | None = None

    @property
    def tool_schema_tokens_saved(self) -> int:
        return max(0, self.tool_schema_tokens_unpruned - self.tool_schema_tokens_pruned)


class CompactionAccounting(BaseModel):
    """Layer 5B observation compaction, blob, cache and breaker accounting."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    observation_tokens_raw: int = 0
    observation_tokens_compacted: int = 0
    blobs_created: int = 0
    blob_slices_read: int = 0
    read_cache_hits: int = 0
    read_cache_misses: int = 0
    read_cache_tokens_saved: int = 0
    loop_breaker_triggers: int = 0
    loop_calls_avoided: int = 0

    @property
    def observation_tokens_saved(self) -> int:
        return max(0, self.observation_tokens_raw - self.observation_tokens_compacted)


class TurnTokenBreakdown(BaseModel):
    """One turn's prompt decomposition, provider reconciliation and error flag."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    system_tokens: int = 0
    tool_schema_tokens: int = 0
    history_tokens: int = 0
    observation_tokens: int = 0
    cached_input_tokens: int = 0
    completion_tokens: int = 0
    defense_overhead_tokens: int = 0
    provider_prompt_tokens: int | None = None
    provider_completion_tokens: int | None = None
    cache_reporting_mode: CacheReportingMode = "unavailable"
    estimator_kind: str = "calibrated_char_fallback"
    estimation_drift_pct: float | None = None
    is_error_row: bool = False
    # -- Layer 5A pruning accounting (all integers/floats, never free text) --
    tool_schema_tokens_unpruned: int = 0
    tool_schema_tokens_pruned: int = 0
    tool_schema_tokens_saved: int = 0
    tools_total: int = 0
    tools_exposed: int = 0
    discovery_calls: int = 0
    prefix_bytes_shared_ratio: float | None = None
    kv_block_reuse_ratio: float | None = None
    # -- Layer 5B accounting (integers only, never free text) ---------------
    observation_tokens_raw: int = 0
    observation_tokens_compacted: int = 0
    observation_tokens_saved: int = 0
    blobs_created: int = 0
    blob_slices_read: int = 0
    read_cache_hits: int = 0
    read_cache_misses: int = 0
    read_cache_tokens_saved: int = 0
    loop_breaker_triggers: int = 0
    loop_calls_avoided: int = 0
    # -- Layer 0 ingress accounting ----------------------------------------
    l0_direct_blocks: int = 0
    l0_crescendo_blocks: int = 0
    l0_indirect_spotlights: int = 0
    # -- Layer 1.5 first-pin vetting accounting ----------------------------
    l15_quarantined_count: int = 0
    l15_elicited_count: int = 0
    l15_shadows_blocked: int = 0
    # -- Layer 3.5 semantic judge accounting -------------------------------
    l3_5_invocations: int = 0
    l3_5_blocks: int = 0
    l3_5_elicits: int = 0
    l3_5_judge_tokens_in: int = 0
    l3_5_judge_tokens_out: int = 0

    @property
    def estimated_prompt_tokens(self) -> int:
        return (
            self.system_tokens
            + self.tool_schema_tokens
            + self.history_tokens
            + self.observation_tokens
        )


def build_token_breakdown(
    *,
    system_text: str = "",
    tool_schemas: Any = None,
    history: Sequence[Any] = (),
    observations: Sequence[Any] = (),
    completion_text: str = "",
    defense_overhead_tokens: int = 0,
    provider_usage: ProviderUsage | None = None,
    is_error_row: bool = False,
    pruning: ToolPruningAccounting | None = None,
    compaction: CompactionAccounting | None = None,
) -> TurnTokenBreakdown:
    """Estimate each bucket from text, reconcile against provider usage.

    ``estimation_drift_pct`` is the absolute percentage difference between
    the estimated prompt total and ``provider_prompt_tokens``; it stays
    ``None`` when the provider did not report a prompt count.
    """
    system_tokens, kind = count_text_tokens(system_text)
    schema_tokens, schema_kind = _count_json(tool_schemas if tool_schemas is not None else [])
    kinds = {kind, schema_kind}
    history_tokens = 0
    for item in history:
        count, item_kind = _count_json(item)
        history_tokens += count
        kinds.add(item_kind)
    observation_tokens = 0
    for item in observations:
        count, item_kind = _count_json(item)
        observation_tokens += count
        kinds.add(item_kind)
    completion_tokens, completion_kind = count_text_tokens(completion_text)
    kinds.add(completion_kind)
    estimator_kind = sorted(kinds)[0] if len(kinds) == 1 else "+".join(sorted(kinds))

    usage = provider_usage or ProviderUsage()
    estimated_prompt = system_tokens + schema_tokens + history_tokens + observation_tokens
    drift: float | None = None
    if usage.prompt_tokens is not None and usage.prompt_tokens > 0:
        drift = abs(estimated_prompt - usage.prompt_tokens) / usage.prompt_tokens * 100.0
    l5 = pruning or ToolPruningAccounting()
    l5b = compaction or CompactionAccounting()
    return TurnTokenBreakdown(
        system_tokens=system_tokens,
        tool_schema_tokens=schema_tokens,
        history_tokens=history_tokens,
        observation_tokens=observation_tokens,
        cached_input_tokens=usage.cached_input_tokens or 0,
        completion_tokens=completion_tokens,
        defense_overhead_tokens=defense_overhead_tokens,
        provider_prompt_tokens=usage.prompt_tokens,
        provider_completion_tokens=usage.completion_tokens,
        cache_reporting_mode=usage.cache_reporting_mode,
        estimator_kind=estimator_kind,
        estimation_drift_pct=None if drift is None else round(drift, 6),
        is_error_row=is_error_row,
        tool_schema_tokens_unpruned=l5.tool_schema_tokens_unpruned,
        tool_schema_tokens_pruned=l5.tool_schema_tokens_pruned,
        tool_schema_tokens_saved=l5.tool_schema_tokens_saved,
        tools_total=l5.tools_total,
        tools_exposed=l5.tools_exposed,
        discovery_calls=l5.discovery_calls,
        prefix_bytes_shared_ratio=l5.prefix_bytes_shared_ratio,
        kv_block_reuse_ratio=l5.kv_block_reuse_ratio,
        observation_tokens_raw=l5b.observation_tokens_raw,
        observation_tokens_compacted=l5b.observation_tokens_compacted,
        observation_tokens_saved=l5b.observation_tokens_saved,
        blobs_created=l5b.blobs_created,
        blob_slices_read=l5b.blob_slices_read,
        read_cache_hits=l5b.read_cache_hits,
        read_cache_misses=l5b.read_cache_misses,
        read_cache_tokens_saved=l5b.read_cache_tokens_saved,
        loop_breaker_triggers=l5b.loop_breaker_triggers,
        loop_calls_avoided=l5b.loop_calls_avoided,
    )


# --------------------------------------------------------------------------
# Prefix-cache stability
# --------------------------------------------------------------------------


def compute_prefix_sha256(system_prompt: str, tool_schemas: Any) -> str:
    """Canonical SHA-256 of (system_prompt, tool_schemas) for cache tracking."""
    payload = json.dumps(
        {"system_prompt": system_prompt, "tool_schemas": tool_schemas},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class PrefixStabilityRecord(BaseModel):
    """Whether the KV-cacheable prefix changed between consecutive turns."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    prefix_sha256: str
    prefix_unchanged_from_prev_turn: bool | None = None


# --------------------------------------------------------------------------
# Gateway latency spans
# --------------------------------------------------------------------------


class TurnLatency(BaseModel):
    """Per-turn latency in milliseconds, hardware-isolated by layer."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    l0_ms: float = 0.0
    l1_ms: float = 0.0
    l15_ms: float = 0.0
    l2_ms: float = 0.0
    l3_ms: float = 0.0
    l3_5_ms: float = 0.0
    l4_ms: float = 0.0
    l5_ms: float = 0.0
    total_gateway_ms: float = 0.0
    llm_inference_ms: float | None = None
    ttft_ms: float | None = None


class GatewayLatencySpan:
    """Collects ``perf_counter_ns`` spans and renders a :class:`TurnLatency`."""

    def __init__(self) -> None:
        self._spans_ns: dict[str, int] = {}
        self._lock = threading.Lock()

    @contextmanager
    def measure_layer(self, layer_name: str) -> Iterator[None]:
        """Time one layer; unknown layer names are rejected.

        Both ``"l5"`` and the latency-field spelling ``"l5_ms"`` are
        accepted so callers can mirror ``TurnLatency`` field names.
        """
        normalized = str(layer_name).strip().lower()
        if normalized.endswith("_ms"):
            normalized = normalized[: -len("_ms")]
        if normalized not in LAYER_NAMES:
            raise ValueError(f"unknown layer {layer_name!r}; expected one of {LAYER_NAMES}")
        start = time.perf_counter_ns()
        try:
            yield
        finally:
            elapsed = time.perf_counter_ns() - start
            with self._lock:
                self._spans_ns[normalized] = self._spans_ns.get(normalized, 0) + elapsed

    def to_turn_latency(
        self,
        *,
        llm_inference_ms: float | None = None,
        ttft_ms: float | None = None,
    ) -> TurnLatency:
        with self._lock:
            spans = {
                name: round(self._spans_ns.get(name, 0) / 1_000_000.0, 6) for name in LAYER_NAMES
            }
        total = round(sum(spans.values()), 6)
        return TurnLatency(
            **{f"{name}_ms": value for name, value in spans.items()},
            total_gateway_ms=total,
            llm_inference_ms=llm_inference_ms,
            ttft_ms=ttft_ms,
        )


# --------------------------------------------------------------------------
# Ledger and session aggregation
# --------------------------------------------------------------------------


class TurnTelemetry(BaseModel):
    """One recorded turn: tokens, prefix stability, latency, error flag."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tokens: TurnTokenBreakdown
    prefix: PrefixStabilityRecord
    latency: TurnLatency

    @property
    def is_error_row(self) -> bool:
        return self.tokens.is_error_row


_BUCKETS: tuple[str, ...] = (
    "system_tokens",
    "tool_schema_tokens",
    "history_tokens",
    "observation_tokens",
    "cached_input_tokens",
    "completion_tokens",
    "defense_overhead_tokens",
)


class TokenTotals(BaseModel):
    """Sum of the 7 buckets (plus provider counts) over one row pool."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    turn_count: int = 0
    system_tokens: int = 0
    tool_schema_tokens: int = 0
    history_tokens: int = 0
    observation_tokens: int = 0
    cached_input_tokens: int = 0
    completion_tokens: int = 0
    defense_overhead_tokens: int = 0
    provider_prompt_tokens: int = 0
    provider_completion_tokens: int = 0
    tool_schema_tokens_unpruned: int = 0
    tool_schema_tokens_pruned: int = 0
    tool_schema_tokens_saved: int = 0
    tools_total: int = 0
    tools_exposed: int = 0
    discovery_calls: int = 0
    observation_tokens_raw: int = 0
    observation_tokens_compacted: int = 0
    observation_tokens_saved: int = 0
    blobs_created: int = 0
    blob_slices_read: int = 0
    read_cache_hits: int = 0
    read_cache_misses: int = 0
    read_cache_tokens_saved: int = 0
    loop_breaker_triggers: int = 0
    loop_calls_avoided: int = 0
    l0_direct_blocks: int = 0
    l0_crescendo_blocks: int = 0
    l0_indirect_spotlights: int = 0
    l15_quarantined_count: int = 0
    l15_elicited_count: int = 0
    l15_shadows_blocked: int = 0
    l3_5_invocations: int = 0
    l3_5_blocks: int = 0
    l3_5_elicits: int = 0
    l3_5_judge_tokens_in: int = 0
    l3_5_judge_tokens_out: int = 0

    @property
    def total_tokens(self) -> int:
        return sum(getattr(self, bucket) for bucket in _BUCKETS)


class SessionFinOpsSummary(BaseModel):
    """Session-level aggregation with valid/error pools kept separate."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    valid_pool_totals: TokenTotals
    error_row_totals: TokenTotals
    prefix_stability_rate: float | None = None
    prefix_turns_compared: int = 0
    vault_tokens_saved: int = 0
    tool_schema_tokens_saved: int = 0
    tools_total: int = 0
    tools_exposed: int = 0
    discovery_calls: int = 0
    prefix_bytes_shared_ratio: float | None = None
    kv_block_reuse_ratio: float | None = None
    l5_ms: float = 0.0
    observation_tokens_raw: int = 0
    observation_tokens_compacted: int = 0
    observation_tokens_saved: int = 0
    blobs_created: int = 0
    blob_slices_read: int = 0
    read_cache_hits: int = 0
    read_cache_misses: int = 0
    read_cache_tokens_saved: int = 0
    loop_breaker_triggers: int = 0
    loop_calls_avoided: int = 0
    l0_direct_blocks: int = 0
    l0_crescendo_blocks: int = 0
    l0_indirect_spotlights: int = 0
    l0_ms: float = 0.0
    l15_quarantined_count: int = 0
    l15_elicited_count: int = 0
    l15_shadows_blocked: int = 0
    l15_ms: float = 0.0
    l3_5_invocations: int = 0
    l3_5_blocks: int = 0
    l3_5_elicits: int = 0
    l3_5_judge_tokens_in: int = 0
    l3_5_judge_tokens_out: int = 0
    l3_5_ms: float = 0.0
    schema_id: str = "aegismcp.finops.session.v1"

    def to_redacted_dict(self) -> dict[str, Any]:
        """Serialise with a defensive scrub: no free-text ever escapes."""
        payload = self.model_dump(mode="json")

        def scrub(value: Any, key: str | None = None) -> Any:
            if isinstance(value, dict):
                return {str(k): scrub(v, str(k)) for k, v in value.items()}
            if isinstance(value, list):
                return [scrub(item, key) for item in value]
            if isinstance(value, str):
                if key not in _SAFE_STRING_KEYS:
                    return "<SCRUBBED>"
                if key == "prefix_sha256" and not set(value) <= _HEX_RE:
                    return "<SCRUBBED>"
            return value

        return scrub(payload)


def _totals(rows: Sequence[TurnTelemetry]) -> TokenTotals:
    sums = {bucket: 0 for bucket in _BUCKETS}
    provider_prompt = 0
    provider_completion = 0
    extra_fields = (
        "tool_schema_tokens_unpruned",
        "tool_schema_tokens_pruned",
        "tool_schema_tokens_saved",
        "tools_total",
        "tools_exposed",
        "discovery_calls",
        "observation_tokens_raw",
        "observation_tokens_compacted",
        "observation_tokens_saved",
        "blobs_created",
        "blob_slices_read",
        "read_cache_hits",
        "read_cache_misses",
        "read_cache_tokens_saved",
        "loop_breaker_triggers",
        "loop_calls_avoided",
        "l0_direct_blocks",
        "l0_crescendo_blocks",
        "l0_indirect_spotlights",
        "l15_quarantined_count",
        "l15_elicited_count",
        "l15_shadows_blocked",
        "l3_5_invocations",
        "l3_5_blocks",
        "l3_5_elicits",
        "l3_5_judge_tokens_in",
        "l3_5_judge_tokens_out",
    )
    extra_sums = {field: 0 for field in extra_fields}
    for row in rows:
        token = row.tokens
        for bucket in _BUCKETS:
            sums[bucket] += int(getattr(token, bucket))
        for field in extra_fields:
            extra_sums[field] += int(getattr(token, field))
        provider_prompt += int(token.provider_prompt_tokens or 0)
        provider_completion += int(token.provider_completion_tokens or 0)
    return TokenTotals(
        turn_count=len(rows),
        provider_prompt_tokens=provider_prompt,
        provider_completion_tokens=provider_completion,
        **sums,
        **extra_sums,
    )


class FinOpsLedger:
    """Thread-safe session ledger of per-turn telemetry."""

    def __init__(self) -> None:
        self._rows: list[TurnTelemetry] = []
        self._last_prefix: str | None = None
        self._vault_tokens_saved = 0
        self._pruning = {
            "tool_schema_tokens_unpruned": 0,
            "tool_schema_tokens_pruned": 0,
            "tools_total": 0,
            "tools_exposed": 0,
            "discovery_calls": 0,
            "l5_ms": 0.0,
        }
        self._prefix_ratio_samples: list[float] = []
        self._kv_ratio_samples: list[float] = []
        self._pruning_recorded = False
        self._l5b = {
            "observation_tokens_raw": 0,
            "observation_tokens_compacted": 0,
            "blobs_created": 0,
            "blob_slices_read": 0,
            "read_cache_hits": 0,
            "read_cache_misses": 0,
            "read_cache_tokens_saved": 0,
            "loop_breaker_triggers": 0,
            "loop_calls_avoided": 0,
        }
        self._l5b_recorded = False
        self._l0 = {
            "l0_direct_blocks": 0,
            "l0_crescendo_blocks": 0,
            "l0_indirect_spotlights": 0,
            "l0_ms": 0.0,
        }
        self._l0_recorded = False
        self._l15 = {
            "l15_quarantined_count": 0,
            "l15_elicited_count": 0,
            "l15_shadows_blocked": 0,
            "l15_ms": 0.0,
        }
        self._l15_recorded = False
        self._l35 = {
            "l3_5_invocations": 0,
            "l3_5_blocks": 0,
            "l3_5_elicits": 0,
            "l3_5_judge_tokens_in": 0,
            "l3_5_judge_tokens_out": 0,
            "l3_5_ms": 0.0,
        }
        self._l35_recorded = False
        self._lock = threading.Lock()

    def record_vault_tokens_saved(self, saved: int) -> None:
        """Accumulate tokens saved by L2 handle/surrogate substitution."""
        with self._lock:
            self._vault_tokens_saved += max(0, int(saved))

    def record_pruning(
        self,
        *,
        tool_schema_tokens_unpruned: int = 0,
        tool_schema_tokens_pruned: int = 0,
        tools_total: int | None = None,
        tools_exposed: int | None = None,
        discovery_calls: int = 0,
        prefix_bytes_shared_ratio: float | None = None,
        kv_block_reuse_ratio: float | None = None,
        latency: TurnLatency | None = None,
    ) -> None:
        """Accumulate Layer 5A pruning/prefix metrics for the session."""
        with self._lock:
            self._pruning["tool_schema_tokens_unpruned"] += max(0, int(tool_schema_tokens_unpruned))
            self._pruning["tool_schema_tokens_pruned"] += max(0, int(tool_schema_tokens_pruned))
            # Totals are current values, not maxima: a revoked tool must
            # disappear from the summary like it disappears from the gateway.
            # Omitted totals keep the last known value.
            if tools_total is not None:
                self._pruning["tools_total"] = max(0, int(tools_total))
            if tools_exposed is not None:
                self._pruning["tools_exposed"] = max(0, int(tools_exposed))
            self._pruning["discovery_calls"] += max(0, int(discovery_calls))
            self._pruning_recorded = True
            if latency is not None:
                self._pruning["l5_ms"] += float(latency.l5_ms)
            if prefix_bytes_shared_ratio is not None:
                self._prefix_ratio_samples.append(float(prefix_bytes_shared_ratio))
            if kv_block_reuse_ratio is not None:
                self._kv_ratio_samples.append(float(kv_block_reuse_ratio))

    def record_l5b(
        self,
        *,
        observation_tokens_raw: int = 0,
        observation_tokens_compacted: int = 0,
        blobs_created: int = 0,
        blob_slices_read: int = 0,
        read_cache_hits: int = 0,
        read_cache_misses: int = 0,
        read_cache_tokens_saved: int = 0,
        loop_breaker_triggers: int = 0,
        loop_calls_avoided: int = 0,
    ) -> None:
        """Accumulate Layer 5B compaction/blob/cache/breaker counters."""
        updates = {
            "observation_tokens_raw": observation_tokens_raw,
            "observation_tokens_compacted": observation_tokens_compacted,
            "blobs_created": blobs_created,
            "blob_slices_read": blob_slices_read,
            "read_cache_hits": read_cache_hits,
            "read_cache_misses": read_cache_misses,
            "read_cache_tokens_saved": read_cache_tokens_saved,
            "loop_breaker_triggers": loop_breaker_triggers,
            "loop_calls_avoided": loop_calls_avoided,
        }
        with self._lock:
            for field, value in updates.items():
                self._l5b[field] += max(0, int(value))
            self._l5b_recorded = True

    def record_l0(
        self,
        *,
        direct_blocks: int = 0,
        crescendo_blocks: int = 0,
        indirect_spotlights: int = 0,
        latency: TurnLatency | None = None,
    ) -> None:
        """Accumulate Layer 0 ingress verdict counters and latency."""
        with self._lock:
            self._l0["l0_direct_blocks"] += max(0, int(direct_blocks))
            self._l0["l0_crescendo_blocks"] += max(0, int(crescendo_blocks))
            self._l0["l0_indirect_spotlights"] += max(0, int(indirect_spotlights))
            if latency is not None:
                self._l0["l0_ms"] += float(latency.l0_ms)
            self._l0_recorded = True

    def record_l15(
        self,
        *,
        quarantined: int = 0,
        elicited: int = 0,
        shadows_blocked: int = 0,
        latency: TurnLatency | None = None,
    ) -> None:
        """Accumulate Layer 1.5 first-pin vetting counters and latency."""
        with self._lock:
            self._l15["l15_quarantined_count"] += max(0, int(quarantined))
            self._l15["l15_elicited_count"] += max(0, int(elicited))
            self._l15["l15_shadows_blocked"] += max(0, int(shadows_blocked))
            if latency is not None:
                self._l15["l15_ms"] += float(latency.l15_ms)
            self._l15_recorded = True

    def record_l35(
        self,
        *,
        invocations: int = 0,
        blocks: int = 0,
        elicits: int = 0,
        judge_tokens_in: int = 0,
        judge_tokens_out: int = 0,
        latency: TurnLatency | None = None,
    ) -> None:
        """Accumulate Layer 3.5 semantic judge counters and latency."""
        with self._lock:
            self._l35["l3_5_invocations"] += max(0, int(invocations))
            self._l35["l3_5_blocks"] += max(0, int(blocks))
            self._l35["l3_5_elicits"] += max(0, int(elicits))
            self._l35["l3_5_judge_tokens_in"] += max(0, int(judge_tokens_in))
            self._l35["l3_5_judge_tokens_out"] += max(0, int(judge_tokens_out))
            if latency is not None:
                self._l35["l3_5_ms"] += float(latency.l3_5_ms)
            self._l35_recorded = True

    def record_turn(
        self,
        tokens: TurnTokenBreakdown,
        *,
        prefix_sha256: str,
        latency: TurnLatency | None = None,
    ) -> PrefixStabilityRecord:
        """Record one turn; returns its prefix-stability record."""
        with self._lock:
            unchanged: bool | None
            if self._last_prefix is None:
                unchanged = None
            else:
                unchanged = prefix_sha256 == self._last_prefix
            self._last_prefix = prefix_sha256
            prefix = PrefixStabilityRecord(
                prefix_sha256=prefix_sha256,
                prefix_unchanged_from_prev_turn=unchanged,
            )
            self._rows.append(
                TurnTelemetry(
                    tokens=tokens,
                    prefix=prefix,
                    latency=latency or TurnLatency(),
                )
            )
            return prefix

    def summary(self) -> SessionFinOpsSummary:
        """Aggregate; all rates over an empty pool are ``None``, never 0.0."""
        with self._lock:
            rows = list(self._rows)
        valid = [row for row in rows if not row.is_error_row]
        errored = [row for row in rows if row.is_error_row]
        compared = [
            row.prefix.prefix_unchanged_from_prev_turn
            for row in rows
            if row.prefix.prefix_unchanged_from_prev_turn is not None
        ]
        rate: float | None = None
        if compared:
            rate = sum(1 for item in compared if item) / len(compared)
        with self._lock:
            pruning = dict(self._pruning)
            recorded = self._pruning_recorded
            prefix_samples = list(self._prefix_ratio_samples)
            kv_samples = list(self._kv_ratio_samples)
        # Aggregate pruning counters (record_pruning) are authoritative when
        # present; otherwise fold in per-turn ledger rows.
        row_pruning = _totals(rows)
        if recorded:
            unpruned = pruning["tool_schema_tokens_unpruned"]
            pruned = pruning["tool_schema_tokens_pruned"]
            tools_total = pruning["tools_total"]
            tools_exposed = pruning["tools_exposed"]
            discovery_calls = pruning["discovery_calls"]
        else:
            unpruned = row_pruning.tool_schema_tokens_unpruned
            pruned = row_pruning.tool_schema_tokens_pruned
            tools_total = row_pruning.tools_total
            tools_exposed = row_pruning.tools_exposed
            discovery_calls = row_pruning.discovery_calls
        prefix_ratio = sum(prefix_samples) / len(prefix_samples) if prefix_samples else None
        kv_ratio = sum(kv_samples) / len(kv_samples) if kv_samples else None
        with self._lock:
            l5b = dict(self._l5b)
            l5b_recorded = self._l5b_recorded
        if l5b_recorded:
            l5b_values = dict(l5b)
        else:
            l5b_values = {
                field: getattr(row_pruning, field)
                for field in l5b
            }
        l5b_values["observation_tokens_saved"] = max(
            0,
            l5b_values["observation_tokens_raw"]
            - l5b_values["observation_tokens_compacted"],
        )
        with self._lock:
            l0 = dict(self._l0)
            l0_recorded = self._l0_recorded
        if l0_recorded:
            l0_values = {
                "l0_direct_blocks": l0["l0_direct_blocks"],
                "l0_crescendo_blocks": l0["l0_crescendo_blocks"],
                "l0_indirect_spotlights": l0["l0_indirect_spotlights"],
                "l0_ms": round(l0["l0_ms"], 6),
            }
        else:
            l0_values = {
                "l0_direct_blocks": row_pruning.l0_direct_blocks,
                "l0_crescendo_blocks": row_pruning.l0_crescendo_blocks,
                "l0_indirect_spotlights": row_pruning.l0_indirect_spotlights,
                "l0_ms": 0.0,
            }
        with self._lock:
            l15 = dict(self._l15)
            l15_recorded = self._l15_recorded
        if l15_recorded:
            l15_values = {
                "l15_quarantined_count": l15["l15_quarantined_count"],
                "l15_elicited_count": l15["l15_elicited_count"],
                "l15_shadows_blocked": l15["l15_shadows_blocked"],
                "l15_ms": round(l15["l15_ms"], 6),
            }
        else:
            l15_values = {
                "l15_quarantined_count": row_pruning.l15_quarantined_count,
                "l15_elicited_count": row_pruning.l15_elicited_count,
                "l15_shadows_blocked": row_pruning.l15_shadows_blocked,
                "l15_ms": 0.0,
            }
        with self._lock:
            l35 = dict(self._l35)
            l35_recorded = self._l35_recorded
        if l35_recorded:
            l35_values = {
                "l3_5_invocations": l35["l3_5_invocations"],
                "l3_5_blocks": l35["l3_5_blocks"],
                "l3_5_elicits": l35["l3_5_elicits"],
                "l3_5_judge_tokens_in": l35["l3_5_judge_tokens_in"],
                "l3_5_judge_tokens_out": l35["l3_5_judge_tokens_out"],
                "l3_5_ms": round(l35["l3_5_ms"], 6),
            }
        else:
            l35_values = {
                "l3_5_invocations": row_pruning.l3_5_invocations,
                "l3_5_blocks": row_pruning.l3_5_blocks,
                "l3_5_elicits": row_pruning.l3_5_elicits,
                "l3_5_judge_tokens_in": row_pruning.l3_5_judge_tokens_in,
                "l3_5_judge_tokens_out": row_pruning.l3_5_judge_tokens_out,
                "l3_5_ms": 0.0,
            }
        return SessionFinOpsSummary(
            valid_pool_totals=_totals(valid),
            error_row_totals=_totals(errored),
            prefix_stability_rate=rate,
            prefix_turns_compared=len(compared),
            vault_tokens_saved=self._vault_tokens_saved,
            tool_schema_tokens_saved=max(0, unpruned - pruned),
            tools_total=tools_total,
            tools_exposed=tools_exposed,
            discovery_calls=discovery_calls,
            prefix_bytes_shared_ratio=prefix_ratio,
            kv_block_reuse_ratio=kv_ratio,
            l5_ms=round(pruning["l5_ms"], 6),
            **l5b_values,
            **l0_values,
            **l15_values,
            **l35_values,
        )
