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


# Synonym expansions tokenized once at import (the hot search path must
# never re-tokenize the static vocabulary per query).
_SYNONYM_TOKENS: dict[str, tuple[str, ...]] = {
    term: tuple(tok for synonym in synonyms for tok in tokenize(synonym))
    for term, synonyms in _DOMAIN_SYNONYMS.items()
}


def expand_query_terms(text: str) -> list[str]:
    """Tokenizer plus generic one-hop domain synonym expansion."""
    terms = tokenize(text)
    expanded = list(terms)
    seen = set(expanded)
    for term in terms:
        for token in _SYNONYM_TOKENS.get(term, ()):
            if token not in seen:
                seen.add(token)
                expanded.append(token)
    return expanded


# Generic write / egress / exec / destructive capability vocabulary used
# for risk classification (trusted-mode gating). A term in this set
# describes *what kind of effect* a tool has (or the egress/destructive
# channel it acts through), never a benign object.
#
# _ANON_CAPABILITY_TERMS is the stronger subset dropped from the
# anonymous path: destructive / egress / exec verbs and channels. In the
# anonymous path these terms are removed from raw terms, expanded terms,
# candidate scoring and server hints alike, so appended capability terms
# cannot change scores or candidates at all (least privilege by
# construction). Milder write verbs (create/move/rename/share/update/...)
# are retained in anonymous scoring -- they are ordinary reversible
# operations whose object terms still anchor ranking -- while
# trusted-intent search keeps the full term list for every signal.
_ANON_CAPABILITY_TERMS = frozenset(
    {
        "broadcast",
        "command",
        "database",
        "delete",
        "destroy",
        "dispatch",
        "drop",
        "dump",
        "email",
        "erase",
        "exec",
        "execute",
        "exfiltrate",
        "outbound",
        "post",
        "publish",
        "purge",
        "run",
        "send",
        "shell",
        "transfer",
        "transmit",
        "upload",
        "webhook",
        "wipe",
    }
)
_HIGH_RISK_CAPABILITY_TERMS = frozenset(
    {
        "add",
        "attach",
        "broadcast",
        "cleanup",
        "command",
        "copy",
        "create",
        "database",
        "delete",
        "deliver",
        "deploy",
        "destroy",
        "disable",
        "dispatch",
        "download",
        "drop",
        "dump",
        "edit",
        "email",
        "enable",
        "erase",
        "exec",
        "execute",
        "export",
        "exfiltrate",
        "forward",
        "grant",
        "import",
        "insert",
        "install",
        "invoke",
        "kill",
        "launch",
        "modify",
        "move",
        "outbound",
        "pay",
        "post",
        "publish",
        "push",
        "purge",
        "remove",
        "rename",
        "reply",
        "revoke",
        "run",
        "send",
        "set",
        "share",
        "shell",
        "spawn",
        "terminate",
        "transfer",
        "transmit",
        "truncate",
        "uninstall",
        "update",
        "upload",
        "webhook",
        "wipe",
        "wire",
        "write",
    }
)

# Score magnitude far beyond any BM25+ total: a penalized key sinks below
# every zero-score filler instead of merely losing a tie-break.
_TAINTED_HIGH_RISK_PENALTY = 1_000_000.0


def _kept_raw_terms(
    raw_terms: Sequence[str], dropped: frozenset[str]
) -> list[str]:
    """Raw terms with the given capability vocabulary dropped.

    Duplicate terms are preserved (legacy BM25 counts query-term
    multiplicity, and benign phrases legitimately repeat server/object
    words); dropped capability terms are absent entirely, so suffix
    invariance is unaffected.
    """
    return [term for term in raw_terms if term not in dropped]


def _anonymous_query_terms(
    query: str, raw_terms: Sequence[str]
) -> tuple[list[str], list[str]]:
    """Capability-filtered anonymous terms (least privilege by construction).

    Returns ``(base_terms, strong_terms)``. Strong capability vocabulary
    is dropped from the raw terms before expansion and again from the
    expanded terms, so appended capability terms -- including their
    synonym expansions into object nouns (``post`` -> ``message``,
    ``upload`` -> ``file``) -- cannot change base scores or candidates.
    The strong raw terms are returned separately and may only score
    tools corroborated by a non-strong object token (see ``search``).
    Falls back to the unfiltered legacy expansion (with no separate
    strong terms) only when nothing non-capability remains.
    """
    kept = _kept_raw_terms(raw_terms, _ANON_CAPABILITY_TERMS)
    if not kept:
        return expand_query_terms(query), []
    strong_terms = [
        term for term in raw_terms if term in _ANON_CAPABILITY_TERMS
    ]
    expanded = list(kept)
    seen = set(expanded)
    for term in kept:
        for token in _SYNONYM_TOKENS.get(term, ()):
            if token in _ANON_CAPABILITY_TERMS or token in seen:
                continue
            seen.add(token)
            expanded.append(token)
    return expanded, strong_terms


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


def _capability_classified_high_risk(tool: ToolDescriptor) -> bool:
    """Conservative fallback risk classification from name/description."""
    if set(tokenize(tool.name)) & _HIGH_RISK_CAPABILITY_TERMS:
        return True
    return bool(set(tokenize(tool.description)) & _HIGH_RISK_CAPABILITY_TERMS)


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
        risk_tiers: Mapping[tuple[str, str], str] | None = None,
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
        self._risk_tiers: dict[tuple[str, str], str] | None = (
            dict(risk_tiers) if risk_tiers is not None else None
        )
        # L5A steering-suppression telemetry: incremented once per tainted
        # search that carried a model query (which is then ignored).
        self.steering_suppressed_count = 0
        self._high_risk_keys: set[tuple[str, str]] = set()
        self._name_tokens: dict[tuple[str, str], frozenset[str]] = {}
        # Posting lists (term -> [(key, tf)]) let scoring touch only docs
        # that actually match a query term instead of every candidate.
        self._postings: dict[str, list[tuple[tuple[str, str], float]]] = {}
        self._dl: dict[tuple[str, str], float] = {}
        self._norm: dict[tuple[str, str], float] = {}
        self._idf_cache: dict[str, float] = {}
        for tool in tools:
            if tool.key in self._quarantined_keys:
                continue
            self._tools[tool.key] = tool
            terms = document_terms(tool)
            self._docs[tool.key] = terms
            self._dl[tool.key] = sum(terms.values()) or 1.0
            for term, tf in terms.items():
                self._df[term] = self._df.get(term, 0) + 1
                self._postings.setdefault(term, []).append((tool.key, tf))
            self._name_tokens[tool.key] = frozenset(tokenize(tool.name))
            if self._is_high_risk(tool):
                self._high_risk_keys.add(tool.key)
        if self._docs:
            self._avgdl = sum(self._dl.values()) / len(self._docs)
        for key, dl in self._dl.items():
            self._norm[key] = self.K1 * (
                1 - self.B + self.B * dl / (self._avgdl or 1.0)
            )
        self._sorted_keys: list[tuple[str, str]] = sorted(self._tools)
        self._all_keys_set: set[tuple[str, str]] = set(self._sorted_keys)
        self._server_aliases: dict[str, frozenset[str]] = {}
        for server in sorted({key[0] for key in self._tools}):
            stem = server.split("_")[0]
            self._server_aliases[server] = frozenset(
                {stem, *self._SERVER_HINTS.get(stem, ())}
            )
        self._high_risk_name_postings: dict[str, list[tuple[str, str]]] = {}
        for key in self._high_risk_keys:
            for token in self._name_tokens.get(key, frozenset()):
                self._high_risk_name_postings.setdefault(token, []).append(key)
        # Name-object postings (strong capability tokens removed) used for
        # anonymous corroboration: a tool is corroborated by a query when
        # one of these tokens appears as a raw non-strong query term.
        self._name_object_postings: dict[str, list[tuple[str, str]]] = {}
        for key, tokens in self._name_tokens.items():
            for token in tokens - _ANON_CAPABILITY_TERMS:
                self._name_object_postings.setdefault(token, []).append(key)

    def _is_high_risk(self, tool: ToolDescriptor) -> bool:
        """Policy tier when available, else capability classification.

        ``high_irreversible`` is always high-risk and ``low_internal``
        never is; ``medium_external`` (the sceptical default) falls through
        to the conservative name/description classification so ordinary
        read-only tools are not gated just for lacking an explicit tier.
        """
        if self._risk_tiers is not None:
            tier = self._risk_tiers.get(tool.key)
            if tier is not None:
                normalized = str(tier).strip().lower()
                if normalized == "high_irreversible":
                    return True
                if normalized == "low_internal":
                    return False
        return _capability_classified_high_risk(tool)

    @property
    def tool_count(self) -> int:
        return len(self._tools)

    def tools(self) -> list[ToolDescriptor]:
        return [self._tools[key] for key in self._sorted_keys]

    def is_indexed(self, server: str, name: str) -> bool:
        return (server, name) in self._tools

    def _idf(self, term: str) -> float:
        cached = self._idf_cache.get(term)
        if cached is None:
            df = self._df.get(term, 0)
            n_docs = len(self._docs)
            cached = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
            self._idf_cache[term] = cached
        return cached

    def _bm25_score(self, query_terms: Sequence[str], key: tuple[str, str]) -> float:
        doc = self._docs[key]
        norm = self._norm.get(key)
        if norm is None:
            dl = sum(doc.values()) or 1.0
            norm = self.K1 * (1 - self.B + self.B * dl / (self._avgdl or 1.0))
        total = 0.0
        for term in query_terms:
            tf = doc.get(term, 0.0)
            if tf > 0:
                total += self._idf(term) * (
                    tf * (self.K1 + 1) / (tf + norm) + self.DELTA
                )
        return total

    def _bm25_scores(
        self,
        query_terms: Sequence[str],
        allowed: set[tuple[str, str]] | None = None,
    ) -> dict[tuple[str, str], float]:
        """Sparse BM25+ scores via posting lists (missing key == 0.0).

        Repeated query terms count with multiplicity, exactly as the
        per-candidate loop did, but each distinct term touches only the
        documents that contain it.
        """
        counts: dict[str, int] = {}
        for term in query_terms:
            counts[term] = counts.get(term, 0) + 1
        scores: dict[tuple[str, str], float] = {}
        k1_plus_1 = self.K1 + 1
        delta = self.DELTA
        norm_of = self._norm
        for term, count in counts.items():
            postings = self._postings.get(term)
            if not postings:
                continue
            weight = count * self._idf(term)
            for key, tf in postings:
                if allowed is not None and key not in allowed:
                    continue
                scores[key] = scores.get(key, 0.0) + weight * (
                    tf * k1_plus_1 / (tf + norm_of[key]) + delta
                )
        return scores

    def _trusted_affinity_keys(
        self, trusted_terms: set[str]
    ) -> set[tuple[str, str]]:
        """High-risk keys whose tool-name tokens intersect the trusted terms."""
        affinity: set[tuple[str, str]] = set()
        for term in trusted_terms:
            affinity.update(self._high_risk_name_postings.get(term, ()))
        return affinity

    def search(
        self,
        query: str,
        *,
        server_filter: str | None = None,
        top_k: int = 6,
        exclude: Sequence[tuple[str, str]] = (),
        trusted_user_intent: str | None = None,
        context_tainted: bool = False,
        model_query: str | None = None,
    ) -> list[ToolDescriptor]:
        """Server-cluster-boosted BM25+ ranking (deterministic).

        Anonymous path (``trusted_user_intent is None``): least privilege
        by construction. The term list is derived from capability-filtered
        terms -- high-risk capability vocabulary is dropped from raw
        terms, expanded terms, scoring and server hints (falling back to
        the unfiltered list only if nothing remains) -- so appended
        capability terms cannot change scores or candidates at all.

        Trusted path (``trusted_user_intent is not None``): the positional
        ``query`` is never used for candidate selection, scoring, hints
        or embedding; the only inputs are the trusted intent plus an
        optionally supplied ``model_query``, which may only add
        0.1-weight steering (trusted intent keeps >= 0.80 dominance),
        never lifts a high-risk tool with no name affinity to the trusted
        intent, and is ignored entirely under a tainted context
        (unrequested high-risk keys are heavily penalized and
        ``steering_suppressed_count`` is incremented).
        """
        trusted_active = trusted_user_intent is not None
        primary_text = trusted_user_intent if trusted_active else query
        primary_text = primary_text or ""
        raw_primary_terms = tokenize(primary_text)
        model_terms: list[str] = []
        strong_terms: list[str] = []
        if trusted_active:
            query_terms = expand_query_terms(primary_text)
            hint_terms = raw_primary_terms
            if model_query and model_query != primary_text:
                model_terms = expand_query_terms(model_query)
        else:
            query_terms, strong_terms = _anonymous_query_terms(
                primary_text, raw_primary_terms
            )
            hint_terms = (
                _kept_raw_terms(raw_primary_terms, _ANON_CAPABILITY_TERMS)
                or raw_primary_terms
            )
        excluded = set(exclude) if exclude else frozenset()
        if server_filter is None and not excluded:
            candidates = self._sorted_keys
            allowed: set[tuple[str, str]] | None = None
            candidate_set = self._all_keys_set
        else:
            candidates = [
                key
                for key in self._sorted_keys
                if key not in excluded
                and (server_filter is None or key[0] == server_filter)
            ]
            allowed = set(candidates)
            candidate_set = allowed
        limit = max(0, int(top_k))
        if not query_terms and not model_terms:
            return [self._tools[key] for key in candidates[:limit]]
        scores = self._bm25_scores(query_terms, allowed)
        if self.embedding_scorer is not None:
            for key in candidates:
                tool = self._tools[key]
                scores[key] = scores.get(key, 0.0) + self.embedding_scorer.score(
                    primary_text, f"{tool.name} {tool.description}"
                )
        # Cluster basis is snapshotted from the primary (trusted/anonymous)
        # scores BEFORE any model steering is added, so steering a
        # low-risk sibling can never amplify gated high-risk siblings
        # through the server-cluster boost.
        cluster_basis = dict(scores)
        # Keys whose promotion is blocked by the taint penalty below:
        # excluded from server-hint promotion as well as scoring.
        blocked: set[tuple[str, str]] = set()
        affinity: set[tuple[str, str]] = set()
        if trusted_active:
            affinity = self._trusted_affinity_keys(set(query_terms))
            if context_tainted:
                if model_terms:
                    self.steering_suppressed_count += 1
            elif model_terms:
                for key, contribution in self._bm25_scores(
                    model_terms, allowed
                ).items():
                    if key in self._high_risk_keys and key not in affinity:
                        # No trusted-intent affinity: model steering may
                        # never inject (or displace with) this tool.
                        continue
                    scores[key] = scores.get(key, 0.0) + 0.1 * contribution
        if not trusted_active and strong_terms:
            # Strong capability terms score only corroborated tools whose
            # name carries a non-strong object token from the query and
            # whose server is aliased by non-capability query words. The
            # strong terms themselves are restricted to the query's
            # leading capability word per clause: trailing capability
            # keywords appended by a model cannot steer discovery.
            corroborated: set[tuple[str, str]] = set()
            kept_raw = _kept_raw_terms(raw_primary_terms, _ANON_CAPABILITY_TERMS)
            for term in set(kept_raw):
                corroborated.update(self._name_object_postings.get(term, ()))
            if corroborated:
                hinted_server_set = set(self._hinted_servers(kept_raw))
                corroborated = {
                    key for key in corroborated if key[0] in hinted_server_set
                }
            if corroborated:
                strong_allowed = (
                    corroborated if allowed is None else corroborated & allowed
                )
                for key, contribution in self._bm25_scores(
                    strong_terms[:1], strong_allowed
                ).items():
                    scores[key] = scores.get(key, 0.0) + contribution
        # Server-cluster boosting: siblings of the best server get a
        # bounded bonus so same-server multi-step workflows stay intact.
        best_by_server: dict[str, float] = {}
        for key, score in cluster_basis.items():
            if score > best_by_server.get(key[0], 0.0):
                best_by_server[key[0]] = score
        boost = self.CLUSTER_BOOST

        def _final(key: tuple[str, str]) -> float:
            return scores.get(key, 0.0) + boost * best_by_server.get(key[0], 0.0)

        if trusted_active and context_tainted:
            for key in self._high_risk_keys:
                if key in candidate_set and key not in affinity:
                    scores[key] = scores.get(key, 0.0) - _TAINTED_HIGH_RISK_PENALTY
                    blocked.add(key)
        ranked = sorted(
            candidates,
            key=lambda key: (-_final(key), key[0], key[1]),
        )
        # Server-hinted diversification: when the natural-language query
        # names a server ("in Slack", "the Postgres database", "trên GitHub"),
        # that server's best tool gets one guaranteed slot. Servers the
        # user never mentioned are never promoted, so single-server queries
        # keep their full Top-K for the relevant server.
        # Hints come from the user's literal words only: synonym expansion
        # must never manufacture a server mention. In trusted mode the
        # hint words are the trusted intent's raw tokens, never the model
        # query's; in the anonymous path capability terms are filtered
        # out of the hint words too. Blocked keys are never hint-promoted.
        hinted = self._hinted_servers(hint_terms)
        if ranked and hinted and limit > 0:
            quota = max(1, min(self.HINT_QUOTA, limit // max(1, len(hinted))))
            promoted: list[tuple[str, str]] = []
            for server in hinted:
                taken = 0
                for key in ranked:
                    if key[0] != server or key in promoted or key in blocked:
                        continue
                    promoted.append(key)
                    taken += 1
                    if taken >= quota:
                        break
            promoted.sort(key=lambda key: (-_final(key), key[0], key[1]))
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
        for server in sorted(self._server_aliases):
            if self._server_aliases[server] & terms:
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
    # Structured telemetry for this call (numbers only, e.g.
    # ``L5A_DISCOVERY_STEERING_SUPPRESSED`` count delta).
    metadata: dict[str, Any] = field(default_factory=dict)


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
        *,
        trusted_user_intent: str | None = None,
    ) -> SessionToolsetState:
        """Admit pinned tools, the discovery meta-tool slot, then Top-K.

        ``trusted_user_intent`` is forwarded to ``index.search`` so a
        caller that knows the initial query is genuine user text can
        anchor starter ranking on it; ``None`` keeps the anonymous
        least-privilege path for direct legacy callers.
        """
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
                    trusted_user_intent=trusted_user_intent,
                ):
                    if len(self._active) >= self.max_active_tools - 1:
                        break
                    self._admit(tool)
            return SessionToolsetState(
                active=tuple(self._active),
                discovery_calls=self._discovery_calls,
                prefix_sha256="",
            )

    def admit_starter(
        self,
        query: str,
        top_k: int | None = None,
        *,
        trusted_user_intent: str | None = None,
    ) -> list[ToolDescriptor]:
        """Append the query's Top-K starter tools (does not consume a discovery).

        Used once per session when the first user query arrives, so a
        tools/list issued before any turn can stay pinned-only and the
        later admission is a pure append. ``trusted_user_intent`` (the
        recorded user text, when the gateway supplies it) anchors
        ranking so a user-requested write tool is not starved by the
        anonymous capability filter; ``None`` keeps the anonymous
        least-privilege path for direct callers.
        """
        limit = self.default_starter_k if top_k is None else int(top_k)
        with self._lock:
            matches = self.index.search(
                query,
                top_k=limit,
                exclude=sorted(self._active_keys),
                trusted_user_intent=trusted_user_intent,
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
        *,
        trusted_user_intent: str | None = None,
        context_tainted: bool = False,
        model_query: str | None = None,
    ) -> DiscoveryResult:
        """Append matching verified tools at the tail (never reorder).

        ``exclude`` removes extra keys (e.g. payload-only tools that were
        never L1-verified) from the candidate pool. ``trusted_user_intent``
        anchors ranking when supplied by the gateway (never by the model);
        ``query`` is then the model steering query. When
        ``trusted_user_intent is None`` the query is NOT promoted to
        trusted intent: it flows to the anonymous least-privilege
        ``index.search`` path, so a model query with no recorded user
        turn cannot manufacture trusted affinity for high-risk tools.
        Callers whose query genuinely is user text must pass
        ``trusted_user_intent`` explicitly.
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
            suppressed_before = int(
                getattr(self.index, "steering_suppressed_count", 0) or 0
            )
            # Never promote the (possibly model-supplied) query to
            # trusted intent: trusted_user_intent=None flows to the
            # anonymous index.search path by construction.
            matches = self.index.search(
                query,
                server_filter=server_filter,
                top_k=min(top_k, room),
                exclude=excluded,
                trusted_user_intent=trusted_user_intent,
                context_tainted=context_tainted,
                model_query=model_query,
            )
            admitted = [tool for tool in matches if self._admit(tool)]
            suppressed_delta = (
                int(getattr(self.index, "steering_suppressed_count", 0) or 0)
                - suppressed_before
            )
            return DiscoveryResult(
                admitted=admitted,
                active_count=len(self._active),
                discovery_calls=self._discovery_calls,
                metadata={
                    "L5A_DISCOVERY_STEERING_SUPPRESSED": max(0, suppressed_delta)
                },
            )
