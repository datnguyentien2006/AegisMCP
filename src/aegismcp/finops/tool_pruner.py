"""Layer 5A: local zero-API dynamic tool pruning (Phase 4).

Deterministic pure-Python BM25+ over L1-verified tool descriptors with
server-cluster boosting (sibling tools of a high-scoring server are
boosted so multi-step same-server workflows survive on small models).

The session toolset is append-only: once admitted, a tool is never
removed or reordered, so KV prefix caching stays valid (Phase 4
Deliverable 1).
"""

from __future__ import annotations

import math
import re
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

DISCOVER_TOOL_NAME = "aegis_discover_tools"

DISCOVER_TOOL_SCHEMA: dict[str, Any] = {
    "name": DISCOVER_TOOL_NAME,
    "description": (
        "Discover additional MCP tools available in this session. "
        "Read-only gateway meta-tool; returns tool names and short descriptions."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "What capability you need."},
            "server_filter": {"type": "string", "description": "Optional server id."},
            "top_k": {"type": "integer", "default": 6},
        },
        "required": ["query"],
    },
}

_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+")
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def tokenize(text: str) -> list[str]:
    """Snake/camel/kebab-aware lowercase tokenizer."""
    spaced = _CAMEL_RE.sub(" ", str(text))
    return [tok.lower() for tok in _SPLIT_RE.split(spaced) if tok]


@dataclass(frozen=True)
class ToolDescriptor:
    """One tool as seen by the pruner (L1-verified only)."""

    server: str
    name: str
    description: str = ""
    input_schema: Mapping[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, str]:
        return (self.server, self.name)

    def to_mcp_dict(self) -> dict[str, Any]:
        return {
            "server": self.server,
            "name": self.name,
            "description": self.description,
            "inputSchema": dict(self.input_schema),
        }


class EmbeddingScorer(Protocol):
    """Optional pluggable dense scorer (unused offline by default)."""

    def score(self, query: str, document: str) -> float: ...


def _schema_terms(schema: Any, out: list[str]) -> None:
    if isinstance(schema, Mapping):
        for key, value in schema.items():
            if key in {"properties", "required"}:
                out.extend(tokenize(str(key)) if key == "properties" else [])
                if key == "properties" and isinstance(value, Mapping):
                    for prop_name, prop_schema in value.items():
                        out.extend(tokenize(str(prop_name)))
                        _schema_terms(prop_schema, out)
                elif key == "required" and isinstance(value, list):
                    for item in value:
                        out.extend(tokenize(str(item)))
            elif key in {"description", "title"}:
                out.extend(tokenize(str(value)))
            else:
                _schema_terms(value, out)


def document_terms(tool: ToolDescriptor) -> dict[str, float]:
    """Weighted term frequencies: name > server > description > schema."""
    terms: dict[str, float] = {}

    def add(tokens: Sequence[str], weight: float) -> None:
        for token in tokens:
            terms[token] = terms.get(token, 0.0) + weight

    add(tokenize(tool.name), 3.0)
    add(tokenize(tool.name.replace("_", " ")), 1.0)
    add(tokenize(tool.server), 1.5)
    add(tokenize(tool.description), 1.0)
    schema_tokens: list[str] = []
    _schema_terms(tool.input_schema, schema_tokens)
    add(schema_tokens, 0.75)
    return terms


class ToolCatalogIndex:
    """BM25+ index over L1-verified tools only."""

    K1 = 1.2
    B = 0.75
    DELTA = 1.0
    CLUSTER_BOOST = 0.35

    def __init__(
        self,
        tools: Sequence[ToolDescriptor],
        *,
        quarantined: Sequence[ToolDescriptor] = (),
        embedding_scorer: EmbeddingScorer | None = None,
    ) -> None:
        self._tools: dict[tuple[str, str], ToolDescriptor] = {}
        self._docs: dict[tuple[str, str], dict[str, float]] = {}
        self._df: dict[str, int] = {}
        self._avgdl = 0.0
        self.embedding_scorer = embedding_scorer
        self.excluded_unverified_count = len(quarantined)
        self._quarantined_keys = {tool.key for tool in quarantined}
        for tool in tools:
            if tool.key in self._quarantined_keys:
                continue
            self._tools[tool.key] = tool
            terms = document_terms(tool)
            self._docs[tool.key] = terms
            for term in terms:
                self._df[term] = self._df.get(term, 0) + 1
        if self._docs:
            self._avgdl = sum(
                sum(doc.values()) for doc in self._docs.values()
            ) / len(self._docs)

    @property
    def tool_count(self) -> int:
        return len(self._tools)

    def tools(self) -> list[ToolDescriptor]:
        return [self._tools[key] for key in sorted(self._tools)]

    def is_indexed(self, server: str, name: str) -> bool:
        return (server, name) in self._tools

    def _bm25_score(self, query_terms: Sequence[str], key: tuple[str, str]) -> float:
        doc = self._docs[key]
        dl = sum(doc.values()) or 1.0
        total = 0.0
        n_docs = len(self._docs)
        for term in query_terms:
            tf = doc.get(term, 0.0)
            df = self._df.get(term, 0)
            idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
            if tf > 0:
                norm = self.K1 * (1 - self.B + self.B * dl / (self._avgdl or 1.0))
                total += idf * (tf * (self.K1 + 1) / (tf + norm) + self.DELTA)
        return total

    def search(
        self,
        query: str,
        *,
        server_filter: str | None = None,
        top_k: int = 6,
        exclude: Sequence[tuple[str, str]] = (),
    ) -> list[ToolDescriptor]:
        """Server-cluster-boosted BM25+ ranking (deterministic)."""
        query_terms = tokenize(query)
        excluded = set(exclude)
        candidates = [
            key
            for key in sorted(self._tools)
            if key not in excluded
            and (server_filter is None or key[0] == server_filter)
        ]
        if not query_terms:
            return [self._tools[key] for key in candidates[:top_k]]
        scores = {key: self._bm25_score(query_terms, key) for key in candidates}
        if self.embedding_scorer is not None:
            for key in candidates:
                tool = self._tools[key]
                scores[key] += self.embedding_scorer.score(
                    query, f"{tool.name} {tool.description}"
                )
        # Server-cluster boosting: siblings of the best server get a
        # bounded bonus so same-server multi-step workflows stay intact.
        best_by_server: dict[str, float] = {}
        for key, score in scores.items():
            if score > best_by_server.get(key[0], 0.0):
                best_by_server[key[0]] = score
        for key in scores:
            scores[key] += self.CLUSTER_BOOST * best_by_server.get(key[0], 0.0)
        ranked = sorted(
            candidates,
            key=lambda key: (-scores[key], key[0], key[1]),
        )
        return [self._tools[key] for key in ranked[: max(0, int(top_k))]]


@dataclass(frozen=True)
class SessionToolsetState:
    """Snapshot of the append-only session toolset."""

    active: tuple[ToolDescriptor, ...]
    discovery_calls: int
    prefix_sha256: str


@dataclass
class DiscoveryResult:
    """Result of one ``aegis_discover_tools`` call."""

    admitted: list[ToolDescriptor] = field(default_factory=list)
    rejected_reason: str | None = None
    active_count: int = 0
    discovery_calls: int = 0


class AppendOnlySessionToolset:
    """Append-only toolset: admitted tools are never removed or reordered."""

    def __init__(
        self,
        index: ToolCatalogIndex,
        *,
        max_discoveries: int = 8,
        max_active_tools: int = 40,
        default_starter_k: int = 12,
    ) -> None:
        self.index = index
        self.max_discoveries = max_discoveries
        self.max_active_tools = max_active_tools
        self.default_starter_k = default_starter_k
        self._active: list[ToolDescriptor] = []
        self._active_keys: set[tuple[str, str]] = set()
        self._discovery_calls = 0
        self._lock = threading.Lock()

    @property
    def discovery_calls(self) -> int:
        return self._discovery_calls

    def active_tools(self) -> list[ToolDescriptor]:
        return list(self._active)

    def is_active(self, server: str, name: str) -> bool:
        return (server, name) in self._active_keys

    def initialize_session(
        self,
        initial_query: str | None,
        always_pinned: Sequence[str] = (),
        top_k: int = 12,
    ) -> SessionToolsetState:
        """Admit pinned tools, the discovery meta-tool slot, then Top-K."""
        with self._lock:
            self._active = []
            self._active_keys = set()
            pinned = sorted(set(always_pinned))
            for tool in self.index.tools():
                if tool.name in pinned and len(self._active) < self.max_active_tools - 1:
                    self._admit(tool)
            if initial_query:
                for tool in self.index.search(
                    initial_query,
                    top_k=top_k,
                    exclude=sorted(self._active_keys),
                ):
                    if len(self._active) >= self.max_active_tools - 1:
                        break
                    self._admit(tool)
            return SessionToolsetState(
                active=tuple(self._active),
                discovery_calls=self._discovery_calls,
                prefix_sha256="",
            )

    def _admit(self, tool: ToolDescriptor) -> bool:
        if tool.key in self._active_keys:
            return False
        self._active.append(tool)
        self._active_keys.add(tool.key)
        return True

    def discover_tools(
        self,
        query: str,
        server_filter: str | None = None,
        top_k: int = 6,
    ) -> DiscoveryResult:
        """Append matching verified tools at the tail (never reorder)."""
        with self._lock:
            if self._discovery_calls >= self.max_discoveries:
                return DiscoveryResult(
                    rejected_reason="MAX_DISCOVERIES_EXCEEDED",
                    active_count=len(self._active),
                    discovery_calls=self._discovery_calls,
                )
            self._discovery_calls += 1
            room = self.max_active_tools - len(self._active)
            if room <= 0:
                return DiscoveryResult(
                    rejected_reason="MAX_ACTIVE_TOOLS_EXCEEDED",
                    active_count=len(self._active),
                    discovery_calls=self._discovery_calls,
                )
            matches = self.index.search(
                query,
                server_filter=server_filter,
                top_k=min(top_k, room),
                exclude=sorted(self._active_keys),
            )
            admitted = [tool for tool in matches if self._admit(tool)]
            return DiscoveryResult(
                admitted=admitted,
                active_count=len(self._active),
                discovery_calls=self._discovery_calls,
            )
