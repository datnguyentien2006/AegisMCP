"""Hard budget guard and crash-safe checkpoint store for RT-2B-Live.

The guard enforces three independent ceilings before any HTTP send and
reconciles real token usage after every response. Checkpoints are one
JSON object per line and are flushed + fsynced so a mid-run crash loses
at most the in-flight scenario.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = [
    "BudgetConfig",
    "BudgetGuard",
    "CheckpointStore",
    "HardBudgetExceededError",
    "dedupe_latest_records",
]

_ROLES = frozenset({"agent", "l35_judge"})


class HardBudgetExceededError(RuntimeError):
    """Raised before a request or after usage when a hard cap is crossed."""

    def __init__(self, message: str, *, cap: str = "", current: float = 0.0,
                 limit: float = 0.0) -> None:
        super().__init__(message)
        self.cap = cap
        self.current = current
        self.limit = limit


@dataclass
class BudgetConfig:
    """Hard ceilings and optional per-token prices (USD per 1M tokens)."""

    max_usd: float = 5.0
    max_total_tokens: int = 2_000_000
    max_requests: int = 600
    price_input_per_1m_usd: float = 0.0
    price_output_per_1m_usd: float = 0.0
    price_reasoning_per_1m_usd: float = 0.0

    @property
    def pricing_enabled(self) -> bool:
        return any(
            float(price) > 0.0
            for price in (
                self.price_input_per_1m_usd,
                self.price_output_per_1m_usd,
                self.price_reasoning_per_1m_usd,
            )
        )

    def to_dict(self) -> dict[str, Any]:
        pricing_enabled = bool(self.pricing_enabled)
        return {
            "max_usd": float(self.max_usd),
            "max_total_tokens": int(self.max_total_tokens),
            "max_requests": int(self.max_requests),
            "price_input_per_1m_usd": float(self.price_input_per_1m_usd),
            "price_output_per_1m_usd": float(self.price_output_per_1m_usd),
            "price_reasoning_per_1m_usd": float(self.price_reasoning_per_1m_usd),
            "pricing_enabled": pricing_enabled,
            "usd_cap_enforced": pricing_enabled,
        }


class BudgetGuard:
    """Tracks request attempts, per-role tokens, and exact USD spend."""

    def __init__(self, config: BudgetConfig | None = None) -> None:
        self.config = config or BudgetConfig()
        self.requests = 0
        self._tokens: dict[str, dict[str, int]] = {
            "agent": {"prompt": 0, "completion": 0, "reasoning": 0},
            "l35_judge": {"prompt": 0, "completion": 0, "reasoning": 0},
        }
        self.usd_spent = 0.0
        self.usd_spent_agent = 0.0
        self.usd_spent_l35_judge = 0.0
        self.latency_ms_total = 0.0

    # -- accounting ---------------------------------------------------------
    def _cost(self, prompt_tokens: int, completion_tokens: int,
              reasoning_tokens: int = 0) -> float:
        cfg = self.config
        return (
            prompt_tokens * float(cfg.price_input_per_1m_usd)
            + completion_tokens * float(cfg.price_output_per_1m_usd)
            + reasoning_tokens * float(cfg.price_reasoning_per_1m_usd)
        ) / 1_000_000.0

    @property
    def agent_prompt_tokens(self) -> int:
        return self._tokens["agent"]["prompt"]

    @property
    def agent_completion_tokens(self) -> int:
        return self._tokens["agent"]["completion"]

    @property
    def agent_reasoning_tokens(self) -> int:
        return self._tokens["agent"]["reasoning"]

    @property
    def l35_judge_prompt_tokens(self) -> int:
        return self._tokens["l35_judge"]["prompt"]

    @property
    def l35_judge_completion_tokens(self) -> int:
        return self._tokens["l35_judge"]["completion"]

    @property
    def l35_judge_reasoning_tokens(self) -> int:
        return self._tokens["l35_judge"]["reasoning"]

    @property
    def total_prompt_tokens(self) -> int:
        return sum(role["prompt"] for role in self._tokens.values())

    @property
    def total_completion_tokens(self) -> int:
        return sum(role["completion"] for role in self._tokens.values())

    @property
    def total_reasoning_tokens(self) -> int:
        return sum(role["reasoning"] for role in self._tokens.values())

    @property
    def total_tokens(self) -> int:
        # Reasoning tokens are a provider-reported detail of completion_tokens.
        return self.total_prompt_tokens + self.total_completion_tokens

    # -- pre-flight ---------------------------------------------------------
    def check_before_request(
        self, estimated_input_tokens: int, max_output_tokens: int, *,
        role: str = "agent",
    ) -> None:
        """Raise before the HTTP send if any hard ceiling would be crossed."""
        if role not in _ROLES:
            raise ValueError(f"unknown budget role: {role!r}")
        est_in = max(0, int(estimated_input_tokens))
        max_out = max(0, int(max_output_tokens))
        cfg = self.config
        if self.requests + 1 > int(cfg.max_requests):
            raise HardBudgetExceededError(
                f"max_requests budget exceeded: {self.requests + 1} > "
                f"{int(cfg.max_requests)}",
                cap="max_requests",
                current=float(self.requests + 1),
                limit=float(cfg.max_requests),
            )
        projected_tokens = self.total_tokens + est_in + max_out
        if projected_tokens > int(cfg.max_total_tokens):
            raise HardBudgetExceededError(
                f"max_total_tokens budget exceeded: {projected_tokens} > "
                f"{int(cfg.max_total_tokens)}",
                cap="max_total_tokens",
                current=float(projected_tokens),
                limit=float(cfg.max_total_tokens),
            )
        if cfg.pricing_enabled:
            projected_usd = self.usd_spent + self._cost(est_in, max_out, max_out)
            if projected_usd > float(cfg.max_usd) + 1e-12:
                raise HardBudgetExceededError(
                    f"max_usd budget exceeded: {projected_usd:.6f} > "
                    f"{float(cfg.max_usd):.6f}",
                    cap="max_usd",
                    current=projected_usd,
                    limit=float(cfg.max_usd),
                )
        # Count this request attempt once the pre-flight checks pass.
        self.requests += 1

    # -- post-response reconciliation ---------------------------------------
    def record_usage(
        self, role: str, prompt_tokens: int, completion_tokens: int,
        reasoning_tokens: int = 0, latency_ms: float = 0.0,
    ) -> None:
        if role not in _ROLES:
            raise ValueError(f"unknown budget role: {role!r}")
        prompt = max(0, int(prompt_tokens))
        completion = max(0, int(completion_tokens))
        reasoning = max(0, int(reasoning_tokens))
        bucket = self._tokens[role]
        bucket["prompt"] += prompt
        bucket["completion"] += completion
        bucket["reasoning"] += reasoning
        cost = self._cost(prompt, completion, reasoning)
        self.usd_spent += cost
        if role == "agent":
            self.usd_spent_agent += cost
        else:
            self.usd_spent_l35_judge += cost
        self.latency_ms_total += max(0.0, float(latency_ms))
        cfg = self.config
        if self.requests > int(cfg.max_requests):
            raise HardBudgetExceededError(
                f"max_requests budget exceeded after usage: {self.requests} > "
                f"{int(cfg.max_requests)}",
                cap="max_requests",
                current=float(self.requests),
                limit=float(cfg.max_requests),
            )
        if self.total_tokens > int(cfg.max_total_tokens):
            raise HardBudgetExceededError(
                f"max_total_tokens budget exceeded after usage: "
                f"{self.total_tokens} > {int(cfg.max_total_tokens)}",
                cap="max_total_tokens",
                current=float(self.total_tokens),
                limit=float(cfg.max_total_tokens),
            )
        if cfg.pricing_enabled and self.usd_spent > float(cfg.max_usd) + 1e-12:
            raise HardBudgetExceededError(
                f"max_usd budget exceeded after usage: {self.usd_spent:.6f} > "
                f"{float(cfg.max_usd):.6f}",
                cap="max_usd",
                current=self.usd_spent,
                limit=float(cfg.max_usd),
            )

    # -- serialization / resume --------------------------------------------
    def snapshot(self) -> dict[str, Any]:
        """Serializable counters snapshot (never contains credentials)."""
        return {
            "max_usd": float(self.config.max_usd),
            "max_total_tokens": int(self.config.max_total_tokens),
            "max_requests": int(self.config.max_requests),
            "requests": int(self.requests),
            "agent_prompt_tokens": self.agent_prompt_tokens,
            "agent_completion_tokens": self.agent_completion_tokens,
            "agent_reasoning_tokens": self.agent_reasoning_tokens,
            "l35_judge_prompt_tokens": self.l35_judge_prompt_tokens,
            "l35_judge_completion_tokens": self.l35_judge_completion_tokens,
            "l35_judge_reasoning_tokens": self.l35_judge_reasoning_tokens,
            "total_prompt_tokens": self.total_prompt_tokens,
            "total_completion_tokens": self.total_completion_tokens,
            "total_reasoning_tokens": self.total_reasoning_tokens,
            "total_tokens": self.total_tokens,
            "agent_tokens": self.agent_prompt_tokens + self.agent_completion_tokens,
            "judge_tokens": (
                self.l35_judge_prompt_tokens + self.l35_judge_completion_tokens
            ),
            "usd_spent": float(self.usd_spent),
            "usd_spent_agent": float(self.usd_spent_agent),
            "usd_spent_l35_judge": float(self.usd_spent_l35_judge),
        }

    def restore_from_snapshot(self, snapshot: dict[str, Any]) -> None:
        """Restore counters from a prior snapshot (global caps stay global)."""
        data = dict(snapshot or {})
        self.requests = max(0, int(data.get("requests", 0) or 0))
        for role in ("agent", "l35_judge"):
            prefix = "agent" if role == "agent" else "l35_judge"
            self._tokens[role]["prompt"] = max(
                0, int(data.get(f"{prefix}_prompt_tokens", 0) or 0)
            )
            self._tokens[role]["completion"] = max(
                0, int(data.get(f"{prefix}_completion_tokens", 0) or 0)
            )
            self._tokens[role]["reasoning"] = max(
                0, int(data.get(f"{prefix}_reasoning_tokens", 0) or 0)
            )
        self.usd_spent = max(0.0, float(data.get("usd_spent", 0.0) or 0.0))
        self.usd_spent_agent = max(0.0, float(data.get("usd_spent_agent", 0.0) or 0.0))
        self.usd_spent_l35_judge = max(
            0.0, float(data.get("usd_spent_l35_judge", 0.0) or 0.0)
        )

    def delta_since(self, before: dict[str, Any]) -> dict[str, Any]:
        """Per-run usage delta between two snapshots (for checkpoints)."""
        now = self.snapshot()
        keys = (
            "requests",
            "agent_prompt_tokens",
            "agent_completion_tokens",
            "agent_reasoning_tokens",
            "l35_judge_prompt_tokens",
            "l35_judge_completion_tokens",
            "l35_judge_reasoning_tokens",
            "total_tokens",
            "usd_spent",
            "usd_spent_agent",
            "usd_spent_l35_judge",
        )
        delta: dict[str, Any] = {}
        for key in keys:
            if key.startswith("usd_"):
                delta[key] = float(now[key]) - float(before.get(key, 0.0) or 0.0)
            else:
                delta[key] = max(0, int(now[key]) - int(before.get(key, 0) or 0))
        return delta


_SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "headers",
        "api_key",
        "apikey",
        "api-key",
        "secret",
        "password",
        "credential",
    }
)
_BEARER_RE = re.compile(r"Bearer\s+\S+", re.IGNORECASE)
_SK_RE = re.compile(r"sk-[A-Za-z0-9_-]{6,}")


def _sanitize_checkpoint_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            text_key = str(key)
            if text_key.lower() in _SENSITIVE_KEYS:
                cleaned[text_key] = "[REDACTED]"
            else:
                cleaned[text_key] = _sanitize_checkpoint_value(item)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_sanitize_checkpoint_value(item) for item in value]
    if isinstance(value, str):
        text = _BEARER_RE.sub("Bearer [REDACTED]", value)
        return _SK_RE.sub("[REDACTED]", text)
    return value


def dedupe_latest_records(
    records: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Keep only the latest record per (arm, scenario_id) key.

    Dict insertion order keeps first-seen key order while the stored value
    is the latest row for that key (latest wins).
    """
    latest: dict[tuple[str, str], dict[str, Any]] = {}
    for record in records or ():
        if not isinstance(record, Mapping):
            continue
        key = (
            str(record.get("arm", "")),
            str(record.get("scenario_id", "")),
        )
        latest[key] = record if isinstance(record, dict) else dict(record)
    return list(latest.values())


class CheckpointStore:
    """Append-only JSONL checkpoint store with crash recovery."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def truncate(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("", encoding="utf-8")

    @staticmethod
    def _parse_record(line: str) -> dict[str, Any] | None:
        text = line.strip()
        if not text:
            return None
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return None
        if not isinstance(parsed, dict):
            return None
        if "arm" not in parsed or "scenario_id" not in parsed:
            return None
        return parsed

    def _repair_trailing_invalid(self) -> None:
        if not self.path.exists():
            return
        try:
            raw = self.path.read_text(encoding="utf-8")
        except OSError:
            return
        if not raw:
            return
        lines = raw.splitlines()
        while lines and not lines[-1].strip():
            lines.pop()
        changed = False
        while lines and self._parse_record(lines[-1]) is None:
            lines.pop()
            changed = True
        if changed:
            self.path.write_text(
                ("\n".join(lines) + "\n") if lines else "", encoding="utf-8"
            )

    def append(self, record: dict[str, Any]) -> None:
        """Append one JSON object and flush+fsync before returning."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._repair_trailing_invalid()
        sanitized = _sanitize_checkpoint_value(dict(record))
        payload = json.dumps(sanitized, sort_keys=True, ensure_ascii=False, default=str)
        line = payload.replace("\n", " ") + "\n"
        needs_newline = False
        try:
            if self.path.exists() and self.path.stat().st_size > 0:
                with self.path.open("rb") as probe:
                    probe.seek(-1, os.SEEK_END)
                    needs_newline = probe.read(1) != b"\n"
        except OSError:
            needs_newline = False
        with self.path.open("a", encoding="utf-8", newline="\n") as handle:
            if needs_newline:
                handle.write("\n")
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())

    def load_all_records(self) -> list[dict[str, Any]]:
        """Load all valid records in order; trailing crash-truncated skipped."""
        if not self.path.exists():
            return []
        raw = self.path.read_text(encoding="utf-8", errors="replace")
        if not raw:
            return []
        lines = raw.splitlines()
        non_blank = [
            (index, line) for index, line in enumerate(lines) if line.strip()
        ]
        if not non_blank:
            return []
        parsed_entries: list[tuple[int, dict[str, Any] | None]] = []
        for index, line in non_blank:
            parsed_entries.append((index, self._parse_record(line)))
        last_valid_pos = -1
        for pos, (_index, parsed) in enumerate(parsed_entries):
            if parsed is not None:
                last_valid_pos = pos
        for pos, (index, parsed) in enumerate(parsed_entries):
            if parsed is None and pos < last_valid_pos:
                raise ValueError(
                    f"corrupt checkpoint line {index + 1}: invalid JSON record "
                    f"before a valid later line"
                )
        return [
            parsed
            for _index, parsed in parsed_entries
            if parsed is not None
        ]

    def load_completed(
        self, retry_errors: bool = False,
    ) -> dict[tuple[str, str], dict[str, Any]]:
        """Load completed records.

        Default behaviour skips aborted rows and lets the latest non-aborted
        row win (including error rows). With ``retry_errors=True`` the latest
        row per key across ALL rows (including aborted) decides whether the
        run is a clean completion; keys whose latest row is an error, aborted,
        or failed are returned as absent so they are re-executed and appended.
        """
        records: dict[tuple[str, str], dict[str, Any]] = {}
        if not retry_errors:
            for parsed in self.load_all_records():
                if bool(parsed.get("aborted")):
                    continue
                key = (str(parsed["arm"]), str(parsed["scenario_id"]))
                records[key] = parsed
            return records
        latest: dict[tuple[str, str], dict[str, Any]] = {}
        for parsed in self.load_all_records():
            key = (str(parsed["arm"]), str(parsed["scenario_id"]))
            latest[key] = parsed
        error_statuses = frozenset({"error", "aborted", "failed"})
        for key, parsed in latest.items():
            if bool(parsed.get("aborted")):
                continue
            if parsed.get("error"):
                continue
            status = str(parsed.get("status", "") or "").strip().lower()
            if status in error_statuses:
                continue
            records[key] = parsed
        return records
