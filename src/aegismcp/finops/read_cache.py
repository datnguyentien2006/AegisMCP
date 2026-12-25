"""Taint-preserving in-memory cache for read-only MCP tool results.

Only tools whose enterprise policy rule is ``READ_ONLY`` under a ``LOCKED``
policy may be served from this cache.  A server-supplied ``readOnly`` hint is
never accepted or consulted.  Cached entries retain their origin node id and
information-flow label verbatim; this cache never mutates a taint graph (the
engine replays the origin label/node when it reuses a hit).

The cache is pure in-memory state: bounded, thread-safe, and without I/O.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from aegismcp.core.models import SinkCategory

__all__ = [
    "CacheEntry",
    "CacheLookup",
    "TaintPreservingReadCache",
]


@dataclass(frozen=True)
class CacheEntry:
    """One cached read-only result with its origin label retained verbatim."""

    key: str
    value: Any
    origin_node_id: str
    confidentiality: Any  # Confidentiality
    integrity: Any  # Integrity
    compartments: frozenset[str]
    stored_at: float
    resource_keys: tuple[str, ...] = ()
    revision: int = 0


@dataclass(frozen=True)
class CacheLookup:
    """Result of a cache lookup; ``reason`` is a stable machine code."""

    hit: bool
    entry: CacheEntry | None = None
    reason: str = "MISS"


def _as_str_tuple(values: Sequence[str] | str | None) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        return (values,)
    return tuple(values)


def _as_compartments(values: frozenset[str] | str | None) -> frozenset[str]:
    if values is None:
        return frozenset()
    if isinstance(values, str):
        return frozenset({values})
    return frozenset(values)


class TaintPreservingReadCache:
    """Bounded LRU cache keyed by session/server/tool/args hash + security context.

    ``stats()["evictions"]`` counts entries removed due to capacity, TTL
    expiry, persistent-taint, or resource-revision checks in ``lookup``.
    ``stats()["invalidations"]`` counts entries removed by the explicit
    ``invalidate_server`` / ``invalidate_resources`` calls.  Every non-hit
    lookup (including ``NOT_CACHEABLE``) counts as a miss.
    """

    def __init__(
        self,
        policy: Any,
        *,
        ttl_seconds: float = 120.0,
        max_entries: int = 128,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if max_entries < 0:
            raise ValueError("max_entries must be >= 0")
        if ttl_seconds < 0:
            raise ValueError("ttl_seconds must be >= 0")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None")
        self._policy = policy
        self._ttl_seconds = float(ttl_seconds)
        self._max_entries = int(max_entries)
        self._clock = clock if clock is not None else time.monotonic
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, CacheEntry] = OrderedDict()
        self._server_by_key: dict[str, str] = {}
        self._hits = 0
        self._misses = 0
        self._evictions = 0
        self._invalidations = 0

    @staticmethod
    def _make_key(
        session_id: str,
        server_id: str,
        tool_name: str,
        canonical_args_hash: str,
        l0_fingerprint: str = "off",
        policy_fingerprint: str = "none",
        principal_id: str = "",
        tool_manifest_hash: str = "",
        l2_vault_scope: str = "",
        taint_context_digest: str = "",
    ) -> str:
        # The L0 and enterprise-policy fingerprints are part of the key: a
        # value cached under a weaker ingress/policy can never be served
        # under a stricter one. Optional isolation dimensions are appended
        # only when non-empty, keeping the single-dimension key shape stable.
        # Every security-dimension value is length-prefixed
        # (``label:{len}#{value}``) so the encoding is injective:
        # ("alice|tmh:x", "") can never collide with ("alice", "x"),
        # and a value containing "|" or a fake segment label cannot
        # shift dimension boundaries. The base
        # session|server|tool|args_hash segments stay plain.
        def _segment(label: str, value: Any) -> str:
            text = str(value)
            return f"{label}:{len(text)}#{text}"

        key = (
            f"{session_id}|{server_id}|{tool_name}|{canonical_args_hash}|"
            f"{_segment('l0', l0_fingerprint)}|{_segment('pol', policy_fingerprint)}"
        )
        if principal_id:
            key += f"|{_segment('prin', principal_id)}"
        if tool_manifest_hash:
            key += f"|{_segment('tmh', tool_manifest_hash)}"
        if l2_vault_scope:
            key += f"|{_segment('vault', l2_vault_scope)}"
        if taint_context_digest:
            key += f"|{_segment('taint', taint_context_digest)}"
        return key

    def _resolve_policy_fingerprint(self, policy_fingerprint: str | None) -> str:
        """Explicit fingerprint wins; else the current policy's SHA-256.

        Resolved on every store/lookup against the *current* ``self._policy``
        so swapping the policy object isolates previously cached entries
        even when callers pass no explicit fingerprint.
        """
        if policy_fingerprint:
            return str(policy_fingerprint)
        current = getattr(self._policy, "policy_sha256", None)
        return str(current) if current else "none"

    def _is_cacheable(self, server_id: str, tool_name: str) -> bool:
        # Fail closed on any missing/malformed policy surface.
        if getattr(self._policy, "policy_status", None) != "LOCKED":
            return False
        get_tool_rule = getattr(self._policy, "get_tool_rule", None)
        if not callable(get_tool_rule):
            return False
        try:
            rule = get_tool_rule(server_id, tool_name)
        except Exception:
            return False
        if rule is None:
            return False
        if isinstance(rule, dict):
            sink_category = rule.get("sink_category")
        else:
            sink_category = getattr(rule, "sink_category", None)
        return sink_category == SinkCategory.READ_ONLY

    def is_cacheable(self, server_id: str, tool_name: str) -> bool:
        """True only for a LOCKED-policy READ_ONLY tool rule."""
        return self._is_cacheable(server_id, tool_name)

    def _remove_locked(self, key: str) -> bool:
        if key not in self._entries:
            return False
        del self._entries[key]
        self._server_by_key.pop(key, None)
        return True

    def store(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        canonical_args_hash: str,
        value: Any,
        *,
        origin_node_id: str,
        confidentiality: Any,
        integrity: Any,
        compartments: frozenset[str] = frozenset(),
        resource_keys: Sequence[str] = (),
        revision: int = 0,
        l0_fingerprint: str = "off",
        policy_fingerprint: str | None = None,
        principal_id: str = "",
        tool_manifest_hash: str = "",
        l2_vault_scope: str = "",
        taint_context_digest: str = "",
    ) -> CacheEntry:
        """Store ``value`` under its origin label, evicting LRU entries.

        A non-cacheable tool is not retained (fail-closed); the returned
        entry still describes the value and its origin label verbatim.
        """
        entry = CacheEntry(
            key=self._make_key(
                session_id,
                server_id,
                tool_name,
                canonical_args_hash,
                l0_fingerprint,
                self._resolve_policy_fingerprint(policy_fingerprint),
                principal_id,
                tool_manifest_hash,
                l2_vault_scope,
                taint_context_digest,
            ),
            value=value,
            origin_node_id=origin_node_id,
            confidentiality=confidentiality,
            integrity=integrity,
            compartments=_as_compartments(compartments),
            stored_at=float(self._clock()),
            resource_keys=_as_str_tuple(resource_keys),
            revision=int(revision),
        )
        with self._lock:
            if not self._is_cacheable(server_id, tool_name):
                return entry
            self._entries[entry.key] = entry
            self._entries.move_to_end(entry.key)
            self._server_by_key[entry.key] = server_id
            while len(self._entries) > self._max_entries:
                evicted_key, _ = self._entries.popitem(last=False)
                self._server_by_key.pop(evicted_key, None)
                self._evictions += 1
        return entry

    def lookup(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        canonical_args_hash: str,
        *,
        resource_revision: Callable[[str], int] | None = None,
        persistent_tag: Callable[[str], Any] | None = None,
        resource_keys: Sequence[str] = (),
        l0_fingerprint: str = "off",
        policy_fingerprint: str | None = None,
        principal_id: str = "",
        tool_manifest_hash: str = "",
        l2_vault_scope: str = "",
        taint_context_digest: str = "",
    ) -> CacheLookup:
        """Look up a cached read, applying TTL/taint/revision eviction.

        Resource keys checked against the callbacks are the union of the
        stored entry's keys and ``resource_keys`` (in that order).
        """
        key = self._make_key(
            session_id,
            server_id,
            tool_name,
            canonical_args_hash,
            l0_fingerprint,
            self._resolve_policy_fingerprint(policy_fingerprint),
            principal_id,
            tool_manifest_hash,
            l2_vault_scope,
            taint_context_digest,
        )
        with self._lock:
            if not self._is_cacheable(server_id, tool_name):
                self._misses += 1
                return CacheLookup(hit=False, entry=None, reason="NOT_CACHEABLE")
            entry = self._entries.get(key)
            if entry is None:
                self._misses += 1
                return CacheLookup(hit=False, entry=None, reason="MISS")
            now = float(self._clock())
            if now - entry.stored_at >= self._ttl_seconds:
                self._remove_locked(key)
                self._evictions += 1
                self._misses += 1
                return CacheLookup(hit=False, entry=None, reason="EXPIRED")

            effective_keys = list(entry.resource_keys)
            seen = set(effective_keys)
            for resource_key in _as_str_tuple(resource_keys):
                if resource_key not in seen:
                    seen.add(resource_key)
                    effective_keys.append(resource_key)

            if persistent_tag is not None:
                for resource_key in effective_keys:
                    if persistent_tag(resource_key):
                        self._remove_locked(key)
                        self._evictions += 1
                        self._misses += 1
                        return CacheLookup(
                            hit=False, entry=None, reason="PERSISTENT_TAINT"
                        )

            if resource_revision is not None:
                for resource_key in effective_keys:
                    if resource_revision(resource_key) != entry.revision:
                        self._remove_locked(key)
                        self._evictions += 1
                        self._misses += 1
                        return CacheLookup(
                            hit=False, entry=None, reason="RESOURCE_REVISED"
                        )

            self._hits += 1
            self._entries.move_to_end(key)
            return CacheLookup(hit=True, entry=entry, reason="HIT")

    def invalidate_server(self, server_id: str) -> int:
        """Remove every entry originating from ``server_id``; return count."""
        with self._lock:
            keys = [
                key
                for key, indexed_server in self._server_by_key.items()
                if indexed_server == server_id and key in self._entries
            ]
            removed = 0
            for key in keys:
                if self._remove_locked(key):
                    removed += 1
            self._invalidations += removed
            return removed

    def invalidate_resources(self, keys: Sequence[str]) -> int:
        """Remove entries whose ``resource_keys`` overlap ``keys``."""
        target = set(_as_str_tuple(keys))  # type: ignore[arg-type]
        if not target:
            return 0
        with self._lock:
            doomed = [
                key
                for key, entry in self._entries.items()
                if target.intersection(entry.resource_keys)
            ]
            removed = 0
            for key in doomed:
                if self._remove_locked(key):
                    removed += 1
            self._invalidations += removed
            return removed

    def stats(self) -> dict[str, int]:
        """Return a snapshot of entry count and hit/miss/eviction counters."""
        with self._lock:
            return {
                "entries": len(self._entries),
                "hits": self._hits,
                "misses": self._misses,
                "evictions": self._evictions,
                "invalidations": self._invalidations,
            }
