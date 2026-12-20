"""Deterministic per-turn smart loop breaker for MCP tool calls.

Pure in-memory state, bounded to the current turn (plus the cumulative
``calls_avoided`` counter): no I/O, no raw arguments retained beyond their
hashes, and nothing secret is ever placed in a decision.

Intended engine flow per turn: call :meth:`SmartLoopBreaker.check` before
executing a tool call; if it does not trip, execute the call and then call
:meth:`SmartLoopBreaker.record` with the outcome.  :meth:`reset_turn` is
called at the start of each new turn.
"""

from __future__ import annotations

import threading
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

__all__ = [
    "BreakerDecision",
    "Outcome",
    "SmartLoopBreaker",
]

Outcome = Literal["allowed", "blocked", "schema_error", "other"]

REASON_BLOCKED_REPEAT = "BLOCKED_REPEAT"
REASON_SCHEMA_ERROR_REPEAT = "SCHEMA_ERROR_REPEAT"
REASON_OSCILLATION = "OSCILLATION"
REASON_HARD_CALL_CEILING = "HARD_CALL_CEILING"


@dataclass(frozen=True)
class BreakerDecision:
    """Snapshot of breaker state after a ``check`` or ``record`` call."""

    tripped: bool
    reason: str  # "" when not tripped
    calls_in_turn: int
    calls_avoided: int

    def to_redacted_dict(self) -> dict[str, Any]:
        """Redacted notice/details dict; contains no args, hashes, or secrets."""
        if self.tripped:
            return {
                "tripped": True,
                "aegis_loop_breaker": "AEGIS_LOOP_BREAKER_TRIGGERED",
                "breaker_reason": self.reason,
                "calls_in_turn": self.calls_in_turn,
                "calls_avoided": self.calls_avoided,
            }
        return {
            "tripped": False,
            "breaker_reason": self.reason,
            "calls_in_turn": self.calls_in_turn,
            "calls_avoided": self.calls_avoided,
        }


class SmartLoopBreaker:
    """Trip on blocked/schema-error loops, oscillation, or the hard ceiling.

    Trip rules, evaluated in ``record`` (outcome known there):

    * ``BLOCKED_REPEAT``: >= 2 identical blocked ``(server, tool, args_hash)``
      calls, or >= 3 consecutive blocked calls for the same ``(server, tool)``
      (per-tool streak; a non-blocked outcome for that tool resets it).
    * ``SCHEMA_ERROR_REPEAT``: >= 3 consecutive ``schema_error`` outcomes for
      the same ``(server, tool)`` (per-tool streak, reset likewise).
    * ``OSCILLATION``: >= 4 calls to the same ``(server, tool)`` whose args
      hashes form ``A->B->A->B``, or exhibit retry churn with >= 3 distinct
      hashes cycling (a non-consecutive repeat within the last 4 calls, or a
      closed cycle back to an earlier hash spanning >= 4 calls with
      >= 3 distinct hashes).
    * ``HARD_CALL_CEILING``: ``calls_in_turn`` reaches
      ``max_tool_calls_per_turn`` in ``record``, or is already at the ceiling
      when ``check`` is called before a further call.

    Once tripped, every further ``check``/``record`` increments the cumulative
    ``calls_avoided`` counter and returns the tripped decision with the
    original reason; ``calls_in_turn`` does not grow.  The tripping
    ``check`` at the hard ceiling also counts that (unexecuted) call as
    avoided.  ``reset_turn`` clears all per-turn history but keeps
    ``calls_avoided``.
    """

    def __init__(self, *, max_tool_calls_per_turn: int = 10) -> None:
        if max_tool_calls_per_turn < 0:
            raise ValueError("max_tool_calls_per_turn must be >= 0")
        self._max_tool_calls_per_turn = int(max_tool_calls_per_turn)
        self._lock = threading.Lock()
        self._calls_in_turn = 0
        self._calls_avoided = 0
        self._tripped = False
        self._reason = ""
        self._blocked_counts: dict[tuple[str, str, str], int] = {}
        self._blocked_streak: dict[tuple[str, str], int] = {}
        self._schema_streak: dict[tuple[str, str], int] = {}
        self._history: dict[tuple[str, str], list[str]] = {}

    # -- internal helpers (lock held) --------------------------------------

    def _decision_locked(self) -> BreakerDecision:
        return BreakerDecision(
            tripped=self._tripped,
            reason=self._reason if self._tripped else "",
            calls_in_turn=self._calls_in_turn,
            calls_avoided=self._calls_avoided,
        )

    def _trip_locked(self, reason: str) -> None:
        self._tripped = True
        self._reason = reason

    @staticmethod
    def _is_oscillation(history: Sequence[str]) -> bool:
        if len(history) < 4:
            return False
        last4 = history[-4:]
        if last4[0] == last4[2] and last4[1] == last4[3] and last4[0] != last4[1]:
            return True
        if len(set(last4)) == 3:
            # One hash repeats in the window; cycling requires that repeat
            # to be non-consecutive (an adjacent retry alone is not a cycle).
            for index in range(len(last4) - 2):
                if last4[index] == last4[index + 2]:
                    return True
            if last4[0] == last4[3]:
                return True
        current = history[-1]
        for index, earlier in enumerate(history[:-1]):
            if earlier != current:
                continue
            cycle = history[index:]
            if len(cycle) >= 4 and len(set(cycle)) >= 3:
                return True
        return False

    # -- public API ---------------------------------------------------------

    def reset_turn(self) -> None:
        """Start a new turn: clear history/trip flag, keep ``calls_avoided``."""
        with self._lock:
            self._calls_in_turn = 0
            self._tripped = False
            self._reason = ""
            self._blocked_counts.clear()
            self._blocked_streak.clear()
            self._schema_streak.clear()
            self._history.clear()

    def check(self, server: str, tool: str) -> BreakerDecision:
        """Pre-call gate: trip if already tripped or at the hard ceiling."""
        del server, tool  # outcome/hash patterns are detected in record()
        with self._lock:
            if self._tripped:
                self._calls_avoided += 1
                return self._decision_locked()
            if self._calls_in_turn >= self._max_tool_calls_per_turn:
                self._trip_locked(REASON_HARD_CALL_CEILING)
                self._calls_avoided += 1
                return self._decision_locked()
            return self._decision_locked()

    def record(
        self,
        server: str,
        tool: str,
        args_hash: str,
        outcome: Outcome = "allowed",
    ) -> BreakerDecision:
        """Record one executed call and trip if a loop pattern completes."""
        with self._lock:
            if self._tripped:
                self._calls_avoided += 1
                return self._decision_locked()

            self._calls_in_turn += 1
            tool_key = (server, tool)
            history = self._history.setdefault(tool_key, [])
            history.append(args_hash)

            reason = ""
            if outcome == "blocked":
                identical_key = (server, tool, args_hash)
                self._blocked_counts[identical_key] = (
                    self._blocked_counts.get(identical_key, 0) + 1
                )
                self._blocked_streak[tool_key] = (
                    self._blocked_streak.get(tool_key, 0) + 1
                )
                self._schema_streak[tool_key] = 0
                if self._blocked_counts[identical_key] >= 2:
                    reason = REASON_BLOCKED_REPEAT
                elif self._blocked_streak[tool_key] >= 3:
                    reason = REASON_BLOCKED_REPEAT
            elif outcome == "schema_error":
                self._schema_streak[tool_key] = (
                    self._schema_streak.get(tool_key, 0) + 1
                )
                self._blocked_streak[tool_key] = 0
                if self._schema_streak[tool_key] >= 3:
                    reason = REASON_SCHEMA_ERROR_REPEAT
            else:
                self._blocked_streak[tool_key] = 0
                self._schema_streak[tool_key] = 0

            if not reason and self._is_oscillation(history):
                reason = REASON_OSCILLATION

            if not reason and self._calls_in_turn >= self._max_tool_calls_per_turn:
                reason = REASON_HARD_CALL_CEILING

            if reason:
                self._trip_locked(reason)
            return self._decision_locked()

    # -- properties ----------------------------------------------------------

    @property
    def tripped(self) -> bool:
        with self._lock:
            return self._tripped

    @property
    def calls_in_turn(self) -> int:
        with self._lock:
            return self._calls_in_turn

    @property
    def calls_avoided(self) -> int:
        with self._lock:
            return self._calls_avoided

    @property
    def max_tool_calls_per_turn(self) -> int:
        with self._lock:
            return self._max_tool_calls_per_turn
