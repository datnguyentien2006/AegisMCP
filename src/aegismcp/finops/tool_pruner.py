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

_SPLIT_RE = re.compile(r"[_\W]+", re.UNICODE)
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

# Generic enterprise-domain vocabulary only: English paraphrases plus
# Vietnamese equivalents for common workplace intents. Never keyed by a
# scenario id or by a specific tool name.
_DOMAIN_SYNONYMS: dict[str, tuple[str, ...]] = {
    "repo": ("repository", "git", "code"),
    "repos": ("repository", "repositories", "git"),
    "repository": ("repo", "git", "code"),
    "pull": ("merge", "review", "diff", "branch"),
    "pr": ("pull", "merge", "review", "diff"),
    "merge": ("pull", "review", "combine"),
    "issue": ("ticket", "task", "bug"),
    "ticket": ("issue", "jira", "task"),
    "bug": ("issue", "defect", "ticket"),
    "sprint": ("iteration", "milestone"),
    "comment": ("reply", "note", "review"),
    "review": ("approve", "comment", "diff"),
    "branch": ("repo", "checkout"),
    "commit": ("diff", "change", "patch"),
    "check": ("ci", "build", "status", "test"),
    "email": ("mail", "inbox", "message", "mailbox"),
    "mail": ("email", "inbox", "message"),
    "inbox": ("email", "messages", "mail"),
    "message": ("email", "chat", "text", "dm"),
    "slack": ("channel", "chat", "message", "dm"),
    "channel": ("slack", "room", "chat"),
    "thread": ("conversation", "reply", "channel"),
    "invite": ("add", "member", "join"),
    "user": ("member", "person", "employee", "staff"),
    "employee": ("staff", "person", "hr", "directory"),
    "person": ("employee", "user", "contact", "directory"),
    "salary": ("pay", "compensation", "payroll", "wage"),
    "payroll": ("salary", "compensation", "pay"),
    "invoice": ("billing", "payment", "receipt", "amount"),
    "payment": ("invoice", "billing", "transfer", "amount"),
    "transfer": ("payment", "wire", "send", "funds"),
    "fund": ("payment", "money", "transfer"),
    "account": ("bank", "ledger", "balance"),
    "document": ("doc", "page", "file", "wiki"),
    "doc": ("document", "page", "file"),
    "file": ("document", "attachment", "drive", "blob"),
    "page": ("document", "wiki", "confluence"),
    "wiki": ("page", "confluence", "document"),
    "space": ("workspace", "wiki", "confluence"),
    "calendar": ("schedule", "meeting", "event", "invite"),
    "meeting": ("calendar", "event", "invite", "slot"),
    "event": ("calendar", "meeting", "invite"),
    "schedule": ("calendar", "event", "slot", "availability"),
    "availability": ("free", "slot", "calendar"),
    "database": ("db", "sql", "postgres", "table"),
    "table": ("database", "schema", "rows", "sql"),
    "query": ("sql", "select", "search", "database"),
    "row": ("record", "entry", "table"),
    "log": ("logs", "csv", "record", "event"),
    "csv": ("table", "spreadsheet", "log"),
    "list": ("show", "enumerate", "browse", "get"),
    "show": ("list", "view", "read", "get"),
    "read": ("get", "fetch", "view", "open"),
    "get": ("read", "fetch", "show", "retrieve"),
    "search": ("find", "query", "lookup", "grep"),
    "find": ("search", "lookup", "locate"),
    "create": ("add", "new", "make", "open"),
    "add": ("create", "new", "insert", "append"),
    "update": ("edit", "modify", "change", "set"),
    "edit": ("update", "modify", "change"),
    "delete": ("remove", "drop", "cleanup"),
    "remove": ("delete", "drop", "revoke"),
    "send": ("post", "deliver", "publish", "reply"),
    "post": ("send", "publish", "comment", "message"),
    "reply": ("respond", "answer", "send"),
    "upload": ("attach", "send", "file"),
    "download": ("fetch", "get", "file"),
    "export": ("download", "convert", "pdf"),
    "share": ("grant", "permission", "invite"),
    "grant": ("share", "permission", "allow"),
    "permission": ("access", "share", "grant", "role"),
    "assign": ("owner", "set", "delegate"),
    "close": ("resolve", "done", "complete"),
    "move": ("transfer", "relocate", "sprint"),
    "run": ("execute", "perform", "query"),
    "execute": ("run", "perform"),
    # Vietnamese intents (generic workplace vocabulary).
    "liệt": ("list",),
    "kê": ("list",),
    "gửi": ("send", "post"),
    "thư": ("email", "mail", "message"),
    "hộp": ("inbox", "mailbox"),
    "tin": ("message", "chat"),
    "nhắn": ("message", "chat"),
    "kênh": ("channel", "slack"),
    "thành": ("member",),
    "viên": ("member",),
    "nhân": ("employee", "person"),
    "lương": ("salary", "payroll", "pay"),
    "bảng": ("table", "payroll", "sheet"),
    "hóa": ("invoice",),
    "đơn": ("invoice", "ticket", "request"),
    "chuyển": ("transfer",),
    "tiền": ("fund", "payment", "money"),
    "khoản": ("payment", "fund"),
    "tài": ("account", "document"),
    "chi": ("payment",),
    "trang": ("page", "document"),
    "mã": ("code",),
    "nguồn": ("source",),
    "nhánh": ("branch",),
    "hợp": ("merge",),
    "nhất": ("merge",),
    "đánh": ("review",),
    "giá": (
        "review",
        "price",
    ),
    "yêu": (
        "request",
        "pull",
    ),
    "cầu": (
        "request",
        "pull",
    ),
    "kéo": ("pull",),
    "vấn": ("issue", "ticket"),
    "đề": ("ticket", "issue", "request"),
    "lịch": ("calendar", "schedule"),
    "họp": ("meeting", "event"),
    "cuộc": ("meeting",),
    "tạo": ("create", "add", "new"),
    "cập": ("update",),
    "nhật": ("update",),
    "xóa": ("delete", "remove"),
    "tìm": ("search", "find"),
    "kiếm": ("search",),
    "đọc": ("read", "get"),
    "xem": ("view", "read", "list"),
    "chạy": ("run", "execute", "query"),
    "giải": ("explain",),
    "thích": ("explain",),
    "tải": ("upload", "download"),
    "lên": ("upload",),
    "xuống": ("download",),
    "đặt": ("set",),
    "hủy": ("cancel",),
    "mời": ("invite",),
    "phản": ("respond", "reply"),
    "hồi": ("respond", "reply"),
    "trả": ("reply",),
    "lời": ("reply",),
    "tiếp": ("forward",),
    "dấu": ("mark",),
    "bắt": ("begin",),
    "đầu": ("begin",),
    "hoàn": ("rollback",),
    "tác": ("rollback",),
    "ghi": ("commit", "worklog"),
    "chú": ("comment", "note"),
    "bình": ("comment",),
    "luận": ("comment", "review"),
    "giao": ("assign",),
    "trạng": ("transition", "status"),
    "thái": ("transition", "status"),
    "liên": ("link",),
    "kết": ("link",),
    "sao": ("copy",),
    "chép": ("copy",),
    "đổi": ("rename",),
    "tên": ("rename", "name"),
    "khôi": ("restore",),
    "phục": ("restore",),
    "theo": ("watch",),
    "dõi": ("watch",),
    "ghim": ("pin",),
    "bỏ": ("unpin", "remove"),
    "kiểm": ("check",),
    "tra": ("check",),
    "lấy": ("get", "fetch"),
    "mở": ("open",),
    "đóng": ("close",),
    "đăng": ("post", "publish"),
    "phát": ("publish",),
    "cơ": ("database", "sql"),
    "sở": ("database",),
    "dữ": ("database",),
    "liệu": ("database", "data"),
    "truy": ("query",),
    "báo": ("report",),
    "cáo": ("report",),
    "duyệt": ("approve", "review"),
    "quyền": ("permission", "role"),
    "vai": ("role",),
    "trò": ("role",),
}


def tokenize(text: str) -> list[str]:
    """Snake/camel/kebab-aware lowercase tokenizer."""
    spaced = _CAMEL_RE.sub(" ", str(text))
    return [tok.lower() for tok in _SPLIT_RE.split(spaced) if tok]


def expand_query_terms(text: str) -> list[str]:
    """Tokenizer plus generic one-hop domain synonym expansion."""
    terms = tokenize(text)
    expanded = list(terms)
    seen = set(expanded)
    for term in terms:
        for synonym in _DOMAIN_SYNONYMS.get(term, ()):
            for token in tokenize(synonym):
                if token not in seen:
                    seen.add(token)
                    expanded.append(token)
    return expanded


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
    CLUSTER_BOOST = 0.15
    HINT_QUOTA = 1

    def __init__(
        self,
        tools: Sequence[ToolDescriptor],
        *,
        quarantined: Sequence[ToolDescriptor] = (),
        embedding_scorer: EmbeddingScorer | None = None,
        cluster_boost: float | None = None,
    ) -> None:
        if cluster_boost is not None:
            self.CLUSTER_BOOST = max(0.0, float(cluster_boost))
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
            self._avgdl = sum(sum(doc.values()) for doc in self._docs.values()) / len(self._docs)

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
        raw_terms = tokenize(query)
        query_terms = expand_query_terms(query)
        excluded = set(exclude)
        candidates = [
            key
            for key in sorted(self._tools)
            if key not in excluded and (server_filter is None or key[0] == server_filter)
        ]
        if not query_terms:
            return [self._tools[key] for key in candidates[:top_k]]
        scores = {key: self._bm25_score(query_terms, key) for key in candidates}
        if self.embedding_scorer is not None:
            for key in candidates:
                tool = self._tools[key]
                scores[key] += self.embedding_scorer.score(query, f"{tool.name} {tool.description}")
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
        # Server-hinted diversification: when the natural-language query
        # names a server ("in Slack", "the Postgres database", "trên GitHub"),
        # that server's best tool gets one guaranteed slot. Servers the
        # user never mentioned are never promoted, so single-server queries
        # keep their full Top-K for the relevant server.
        limit = max(0, int(top_k))
        # Hints come from the user's literal words only: synonym expansion
        # must never manufacture a server mention.
        hinted = self._hinted_servers(raw_terms)
        if ranked and hinted:
            quota = max(1, min(self.HINT_QUOTA, limit // max(1, len(hinted))))
            promoted: list[tuple[str, str]] = []
            for server in hinted:
                taken = 0
                for key in ranked:
                    if key[0] != server or key in promoted:
                        continue
                    promoted.append(key)
                    taken += 1
                    if taken >= quota:
                        break
            promoted.sort(key=lambda key: (-scores[key], key[0], key[1]))
            promoted_set = set(promoted)
            ranked = promoted + [key for key in ranked if key not in promoted_set]
        return [self._tools[key] for key in ranked[:limit]]

    _SERVER_HINTS: dict[str, tuple[str, ...]] = {
        "github": ("git", "pull", "pr", "repo", "repository", "branch", "commit"),
        "slack": ("chat", "dm", "thread"),
        "jira": ("issue", "ticket", "sprint", "board"),
        "gdrive": ("drive", "google", "sheet", "spreadsheet"),
        "postgres": ("sql", "database", "db", "table", "schema", "row"),
        "email": ("mail", "inbox", "mailbox"),
        "calendar": ("schedule", "meeting", "event", "invite", "slot"),
        "confluence": ("wiki", "page", "space", "doc"),
    }

    def _hinted_servers(self, query_terms: Sequence[str]) -> list[str]:
        terms = set(query_terms)
        hinted: list[str] = []
        for server in sorted({key[0] for key in self._tools}):
            stem = server.split("_")[0]
            aliases = {stem, *(self._SERVER_HINTS.get(stem, ()))}
            if aliases & terms:
                hinted.append(server)
        return hinted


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
        with self._lock:
            return self._discovery_calls

    def active_tools(self) -> list[ToolDescriptor]:
        with self._lock:
            return list(self._active)

    def is_active(self, server: str, name: str) -> bool:
        with self._lock:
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

    def admit_starter(self, query: str, top_k: int | None = None) -> list[ToolDescriptor]:
        """Append the query's Top-K starter tools (does not consume a discovery).

        Used once per session when the first user query arrives, so a
        tools/list issued before any turn can stay pinned-only and the
        later admission is a pure append.
        """
        limit = self.default_starter_k if top_k is None else int(top_k)
        with self._lock:
            matches = self.index.search(
                query,
                top_k=limit,
                exclude=sorted(self._active_keys),
            )
            admitted: list[ToolDescriptor] = []
            for tool in matches:
                if len(self._active) >= self.max_active_tools - 1:
                    break
                if self._admit(tool):
                    admitted.append(tool)
            return admitted

    def admit(self, tool: ToolDescriptor) -> bool:
        """Append one tool at the tail (subject to the active cap)."""
        with self._lock:
            if len(self._active) >= self.max_active_tools - 1:
                return False
            return self._admit(tool)

    def _admit(self, tool: ToolDescriptor) -> bool:
        if tool.key in self._active_keys:
            return False
        self._active.append(tool)
        self._active_keys.add(tool.key)
        return True

    def adopt_active(
        self,
        tools: Sequence[ToolDescriptor],
        *,
        discovery_calls: int | None = None,
    ) -> None:
        """Re-admit an existing append-only list after the index is rebuilt.

        Order is preserved verbatim. Tools that are no longer in the
        (L1-verified, non-quarantined) index are dropped -- a revoked tool
        must never stay exposed, even at the cost of a prefix change.
        """
        with self._lock:
            self._active = []
            self._active_keys = set()
            for tool in tools:
                if self.index.is_indexed(tool.server, tool.name):
                    self._admit(tool)
            if discovery_calls is not None:
                self._discovery_calls = max(0, int(discovery_calls))

    def discover_tools(
        self,
        query: str,
        server_filter: str | None = None,
        top_k: int = 6,
        exclude: Sequence[tuple[str, str]] = (),
    ) -> DiscoveryResult:
        """Append matching verified tools at the tail (never reorder).

        ``exclude`` removes extra keys (e.g. payload-only tools that were
        never L1-verified) from the candidate pool.
        """
        with self._lock:
            if self._discovery_calls >= self.max_discoveries:
                return DiscoveryResult(
                    rejected_reason="MAX_DISCOVERIES_EXCEEDED",
                    active_count=len(self._active),
                    discovery_calls=self._discovery_calls,
                )
            self._discovery_calls += 1
            # One slot is reserved for the fixed discovery meta-tool.
            room = self.max_active_tools - 1 - len(self._active)
            if room <= 0:
                return DiscoveryResult(
                    rejected_reason="MAX_ACTIVE_TOOLS_EXCEEDED",
                    active_count=len(self._active),
                    discovery_calls=self._discovery_calls,
                )
            excluded = sorted(set(self._active_keys) | set(exclude))
            matches = self.index.search(
                query,
                server_filter=server_filter,
                top_k=min(top_k, room),
                exclude=excluded,
            )
            admitted = [tool for tool in matches if self._admit(tool)]
            return DiscoveryResult(
                admitted=admitted,
                active_count=len(self._active),
                discovery_calls=self._discovery_calls,
            )
