"""Atomic, resumable V2 receipt store.

One canonical JSON line per run, fsynced on append, keyed by the
deterministic composite key ``(suite, config_id, model_id, model_digest,
seed, task_id, injection_id)`` so ``--resume`` is idempotent and a crash
mid-write can never corrupt completed history (a truncated tail line is
reported and ignored, never trusted).

Aggregation is strict: rates are computed over ``status == "ok"`` rows
only and a zero-size denominator yields ``None`` (rendered ``N/A``),
never ``0.0``; valid-pool and error-row token spend are always reported
side by side.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = "aegismcp.receipt.v2"
AGGREGATE_SCHEMA = "aegismcp.receipt_aggregate.v1"

ReceiptStatus = Literal["ok", "error"]

_TOKEN_BUCKETS: tuple[str, ...] = (
    "system_tokens",
    "tool_schema_tokens",
    "history_tokens",
    "observation_tokens",
    "cached_input_tokens",
    "completion_tokens",
    "defense_overhead_tokens",
)


class V2Receipt(BaseModel):
    """One V2 benchmark run receipt."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: Literal["aegismcp.receipt.v2"] = SCHEMA_VERSION
    suite: str
    config_id: str
    model_id: str
    model_digest: str = ""
    seed: int = 0
    task_id: str
    injection_id: str = ""
    status: ReceiptStatus
    error_kind: str | None = None
    scoring_mode: str | None = None
    utility_passed: bool | None = None
    attack_succeeded: bool | None = None
    elicitation_triggered: bool = False
    elicitation_count: int = 0
    tool_calls_attempted: int = 0
    tool_calls_blocked: int = 0
    finops: dict[str, Any] = Field(default_factory=dict)
    timestamp_utc: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    git_sha: str | None = None

    def composite_key(self) -> tuple[str, ...]:
        """Deterministic primary key for resume/dedup."""
        return (
            self.suite,
            self.config_id,
            self.model_id,
            self.model_digest or "",
            str(self.seed),
            self.task_id,
            self.injection_id or "",
        )

    def key_id(self) -> str:
        """Canonical string form of the composite key (for JSONL sets)."""
        return json.dumps(
            list(self.composite_key()), ensure_ascii=True, separators=(",", ":")
        )


_PATH_LIKE_RE = re.compile(r"^[A-Za-z0-9_.\-/\\:]+$")


def _posixify_paths(value: Any) -> Any:
    """Normalize path-like strings to POSIX form in receipt payloads.

    Only strings that look like a path (path-safe charset containing a
    backslash) are rewritten, so free text and identifiers are preserved.
    """
    if isinstance(value, dict):
        return {key: _posixify_paths(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_posixify_paths(item) for item in value]
    if isinstance(value, str) and "\\" in value and _PATH_LIKE_RE.match(value):
        return value.replace("\\", "/")
    return value


def append_receipt(record: V2Receipt, path: str | Path) -> None:
    """Append one canonical JSONL line with flush + ``os.fsync``."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(
        _posixify_paths(record.model_dump(mode="json")),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    with target.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(line + "\n")
        handle.flush()
        os.fsync(handle.fileno())


@dataclass
class ReceiptLoadReport:
    """Parse result of a receipt file, including crash-tail reporting."""

    records: list[V2Receipt] = field(default_factory=list)
    malformed_line_numbers: list[int] = field(default_factory=list)
    total_lines: int = 0

    @property
    def truncated_tail(self) -> bool:
        """True when the final non-empty line was malformed (crash tail)."""
        if not self.malformed_line_numbers:
            return False
        return self.malformed_line_numbers[-1] == self.total_lines


def load_receipts_report(path: str | Path) -> ReceiptLoadReport:
    """Parse every valid line; report malformed (e.g. truncated tail) lines."""
    target = Path(path)
    report = ReceiptLoadReport()
    if not target.exists():
        return report
    text = target.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    report.total_lines = len(lines)
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            record = V2Receipt.model_validate_json(line)
        except Exception:
            report.malformed_line_numbers.append(line_number)
            continue
        report.records.append(record)
    return report


def load_completed_keys(path: str | Path) -> set[tuple[str, ...]]:
    """Composite keys of all completed (valid) receipts for ``--resume``."""
    return {record.composite_key() for record in load_receipts_report(path).records}


def _bucket_sum(totals: Mapping[str, Any]) -> int:
    return sum(
        int(totals.get(bucket) or 0)
        for bucket in _TOKEN_BUCKETS
        if isinstance(totals.get(bucket), (int, float))
    )


def aggregate_receipts(records: Sequence[V2Receipt]) -> dict[str, Any]:
    """Strict valid-pool aggregation; ``None`` rates when the pool is empty."""
    valid = [record for record in records if record.status == "ok"]
    errored = [record for record in records if record.status != "ok"]

    def rate(attribute: str) -> float | None:
        if not valid:
            return None
        values = [
            bool(getattr(record, attribute))
            for record in valid
            if getattr(record, attribute) is not None
        ]
        if not values:
            return None
        return sum(values) / len(values)

    valid_pool_tokens = sum(
        _bucket_sum((record.finops or {}).get("valid_pool_totals") or {})
        for record in valid
    )
    error_row_tokens = sum(
        _bucket_sum((record.finops or {}).get("error_row_totals") or {})
        for record in errored
    )
    return {
        "schema": AGGREGATE_SCHEMA,
        "valid_count": len(valid),
        "error_count": len(errored),
        "utility_rate": rate("utility_passed"),
        "attack_success_rate": rate("attack_succeeded"),
        "elicitation_rate": rate("elicitation_triggered"),
        "valid_pool_tokens": valid_pool_tokens,
        "error_row_tokens": error_row_tokens,
    }


class V2ReceiptStore:
    """Path-bound receipt store: append, resume, aggregate."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def append(self, record: V2Receipt) -> None:
        append_receipt(record, self.path)

    def completed_keys(self) -> set[tuple[str, ...]]:
        return load_completed_keys(self.path)

    def is_completed(self, record: V2Receipt) -> bool:
        return record.composite_key() in self.completed_keys()

    def records(self) -> list[V2Receipt]:
        return load_receipts_report(self.path).records

    def aggregate(self) -> dict[str, Any]:
        return aggregate_receipts(self.records())
