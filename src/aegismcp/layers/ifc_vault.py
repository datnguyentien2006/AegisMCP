"""L2 IFC vault: session labels, output labelling, and secret vaulting."""

from __future__ import annotations

import re
import string
import threading
import unicodedata
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from aegismcp.core.lattice import (
    apply_trusted_resolution,
    can_flow,
    compute_context_label_for_turn,
    join_labels,
)
from aegismcp.core.models import (
    L2_PASTED_CONTENT_TAINTED,
    AuditEvent,
    Confidentiality,
    DecisionAction,
    EnterprisePolicyConfig,
    Integrity,
    Provenance,
    SecurityLabel,
    SessionSecurityState,
    SourceType,
    SurrogateFormat,
    TaintedValue,
    ToolPolicyRule,
    VaultEntry,
)

__all__ = [
    "STOPWORDS",
    "TRUSTED_USER_LABEL",
    "SessionIFCManager",
    "extract_prompt_spans",
    "generate_surrogate",
    "split_trusted_vs_pasted_prompt",
    "vault_contains_handle",
]

# threading.RLock is a factory function, not a type; alias the concrete
# lock type so annotations resolve under typing.get_type_hints.
_LockType = type(threading.RLock())

TRUSTED_USER_LABEL = SecurityLabel()

# Stopwords excluded from prompt-span meaningful tokens. Short names such as
# "an", "vi", "nam", and "hr" are deliberately absent so that short user /
# employee names remain anchorable lookup terms.
STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "to",
        "my",
        "is",
        "are",
        "was",
        "were",
        "of",
        "in",
        "on",
        "at",
        "by",
        "with",
        "from",
        "that",
        "this",
        "it",
        "as",
        "or",
        "but",
        "if",
        "then",
        "than",
        "check",
        "send",
        "email",
        "get",
        "find",
        "please",
        "cho",
        "cua",
        "voi",
        "den",
        "la",
        "va",
        "thi",
        "roi",
        "neu",
        "khi",
        "mot",
        "cac",
    }
)

_EMAIL_RE = re.compile(
    r"[a-z0-9][a-z0-9._%+\-]*@[a-z0-9][a-z0-9._\-]*\.[a-z]{2,}", re.IGNORECASE
)
_STRICT_ID_RES = (
    re.compile(r"#[\w-]+"),
    re.compile(r"\b[a-z]+-\d[\w-]*\b"),
)
_SURROGATE_CANDIDATE_RE = re.compile(
    r"ref_[a-f0-9]+@vault\.aegis\.internal"
    r"|00000000-0000-4000-a000-[a-f0-9]{12}"
    r"|aegis_tok_[a-f0-9]+"
    r"|\b\d{9}(?:\.\d+)?\b"
)
_RESOLUTION_RECORD_KEYS = ("results", "matches", "employees", "records", "items")
_IDENTITY_KEYS = frozenset(
    {"name", "email", "id", "is_external_guest", "account_type"}
)
_DOUBLE_QUOTED_RE = re.compile(r'"([^"]+)"')
_SINGLE_QUOTED_RE = re.compile(r"(?<![A-Za-z])'([^']+)'(?![A-Za-z])")


def _coerce_surrogate_format(fmt: SurrogateFormat | str) -> SurrogateFormat:
    """Coerce a SurrogateFormat member, exact value, or member name."""
    if isinstance(fmt, SurrogateFormat):
        return fmt
    if isinstance(fmt, str):
        by_name = SurrogateFormat.__members__.get(fmt.strip().upper())
        if by_name is not None:
            return by_name
        for member in SurrogateFormat:
            if fmt == member.value:
                return member
    raise ValueError(f"{fmt!r} is not a valid SurrogateFormat")


def generate_surrogate(
    session: SessionSecurityState, fmt: SurrogateFormat
) -> tuple[str, Any]:
    """Generate a fresh typed surrogate handle and its JSON-native value.

    The handle is guaranteed not to collide with an existing vault entry
    in the session (bounded regeneration loop). Registration of the
    returned handle in the vault is the caller's responsibility.
    """
    fmt = _coerce_surrogate_format(fmt)
    if fmt in (SurrogateFormat.INTEGER, SurrogateFormat.FLOAT):
        raise ValueError(
            "numeric surrogate formats are not generated; "
            "numeric leaves pass through unvaulted"
        )
    for _attempt in range(1000):
        if fmt is SurrogateFormat.EMAIL:
            handle = f"ref_{uuid.uuid4().hex[:12]}@vault.aegis.internal"
            json_value: Any = handle
        elif fmt is SurrogateFormat.UUID:
            handle = f"00000000-0000-4000-a000-{uuid.uuid4().hex[:12]}"
            json_value = handle
        else:
            handle = f"aegis_tok_{uuid.uuid4().hex[:12]}"
            json_value = handle
        if handle not in session.vault:
            return handle, json_value
    raise RuntimeError("could not generate a unique vault surrogate")


def vault_contains_handle(vault: Mapping[Any, Any], value: Any) -> bool:
    """True iff value is a handle key present in vault.

    String handles match by exact key. Native int/float values match a
    legacy numeric handle key via str(value) (bool is excluded, so
    True never matches handle "True"). Non-handle types and None never
    match. Sink guards import this helper to test vault membership
    without assuming SessionSecurityState methods.
    """
    if vault is None or value is None or isinstance(value, bool):
        return False
    if isinstance(value, str):
        return value in vault
    if isinstance(value, (int, float)):
        return value in vault or str(value) in vault
    return False


def _normalize_prompt_text(text: Any) -> str:
    if text is None:
        return ""
    normalized = unicodedata.normalize("NFKC", str(text)).lower()
    return re.sub(r"\s+", " ", normalized).strip()


def _meaningful_tokens(normalized: str) -> list[str]:
    return [
        token
        for token in re.findall(r"[^\W_]+", normalized)
        if len(token) >= 2 and token not in STOPWORDS
    ]


_FORWARDED_HEADER_RE = re.compile(r"^(From|Subject):", re.IGNORECASE)
_ORIGINAL_MESSAGE_MARKER = "-----Original Message-----"
_TRACEBACK_LINE = "Traceback (most recent call last):"
_EXCEPTION_LINE_RE = re.compile(
    r"^[A-Za-z_][\w.]*(?:Error|Exception|Warning|Failure|Interrupt)\b[^:]*:"
)


def _blob_delta(
    line: str, kind: str, state: tuple[bool, str, bool, bool]
) -> tuple[int, tuple[bool, str, bool, bool]]:
    """Net open-depth delta of one line, ignoring in-string content.

    state is (in_string, quote_char, escaped, pending_tag) carried
    across lines so braces/brackets inside JSON/XML strings do not
    affect depth, and an opening tag split across lines keeps the
    blob open (placeholder depth) until its '>' arrives. An
    apostrophe flanked by letters is not a string opener. Returns
    (delta, new_state).
    """
    in_str, quote, esc, pending = state
    outside: list[str] = []
    for idx, ch in enumerate(line):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                in_str = False
                quote = ""
            continue
        if ch in ("'", '"'):
            if ch == "'" and idx > 0 and idx + 1 < len(line):
                if line[idx - 1].isalpha() and line[idx + 1].isalpha():
                    outside.append(ch)
                    continue
            in_str = True
            quote = ch
            continue
        outside.append(ch)
    text_out = "".join(outside)
    if kind == "angle":
        delta = 0
        area = text_out
        if pending:
            if ">" not in area:
                return 0, (in_str, quote, esc, pending)
            head, area = area.split(">", 1)
            if head.rstrip().endswith("/"):
                delta -= 1
            pending = False
        opens = [
            m
            for m in re.findall(r"<[a-zA-Z][\w:-]*(?:\s[^>]*)?>", area)
            if not m.rstrip(">").rstrip().endswith("/")
        ]
        closes = len(re.findall(r"</[a-zA-Z][\w:-]*\s*>", area))
        delta += len(opens) - closes
        tail = area[area.rfind(">") + 1 :]
        if re.search(r"<[a-zA-Z][\w:-]*(?:\s[^>]*)?$", tail):
            if not pending:
                delta += 1
            pending = True
        return delta, (in_str, quote, esc, pending)
    delta = (text_out.count("{") + text_out.count("[")) - (
        text_out.count("}") + text_out.count("]")
    )
    return delta, (in_str, quote, esc, pending)


def _starts_blob(stripped: str) -> bool:
    if not stripped:
        return False
    first = stripped[0]
    if first in "{[":
        return True
    return first == "<" and len(stripped) > 1 and (stripped[1].isalpha() or stripped[1] in "/!?")

def split_trusted_vs_pasted_prompt(text: str) -> tuple[str, bool]:
    """Split a user prompt into trusted text and a pasted-content flag.

    Deterministic rules, applied in order: fenced code blocks are
    removed; a trailing block after a line that is exactly --- is
    dropped (when no separator exists, text longer than 350 chars is
    truncated at 350); then line filters drop ">" quote lines,
    From:/Subject: header lines, large inline JSON/XML blob lines
    (length over 80 containing "{" or "<"), forwarded blocks from a
    -----Original Message----- marker onward, and Traceback blocks.
    pasted_found is True when any non-whitespace content was dropped
    or truncated away.
    """
    if text is None:
        return "", False
    pasted_found = False
    work = str(text)
    # Fences first.
    without_fences, fence_count = re.subn(r"```[\s\S]*?```", "", work)
    if fence_count:
        pasted_found = True
        work = without_fences
    if "```" in work:
        work = work[: work.index("```")]
        pasted_found = True
    # Separator/trailing block, else length truncation.
    lines = work.splitlines()
    separator_index = next(
        (i for i, line in enumerate(lines) if line.strip() == "---"), None
    )
    if separator_index is not None:
        trailing = lines[separator_index + 1 :]
        if any(line.strip() for line in trailing):
            pasted_found = True
        lines = lines[:separator_index]
    elif len(work) > 350:
        if work[350:].strip():
            pasted_found = True
        lines = work[:350].splitlines()
    # Line filters over the trusted portion.
    kept: list[str] = []
    index = 0
    blob_depth = 0
    blob_kind = ""
    blob_state: tuple[bool, str, bool, bool] = (False, "", False, False)
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        if blob_depth > 0:
            pasted_found = True
            delta, blob_state = _blob_delta(line, blob_kind, blob_state)
            blob_depth += delta
            if blob_depth <= 0:
                blob_depth = 0
                blob_kind = ""
                blob_state = (False, "", False, False)
            index += 1
            continue
        if _starts_blob(stripped):
            pasted_found = True
            blob_kind = "angle" if stripped.startswith("<") else "bracket"
            blob_state = (False, "", False, False)
            depth, blob_state = _blob_delta(line, blob_kind, blob_state)
            if depth > 0:
                blob_depth = depth
            else:
                blob_state = (False, "", False, False)
            index += 1
            continue
        if stripped.startswith(_ORIGINAL_MESSAGE_MARKER):
            pasted_found = True
            break
        if stripped.startswith(_TRACEBACK_LINE):
            pasted_found = True
            index += 1
            while index < len(lines):
                follow = lines[index]
                follow_stripped = follow.strip()
                if (
                    follow[:1] in (" ", "\t")
                    or follow_stripped.startswith('File "')
                    or (follow_stripped and set(follow_stripped) == {"^"})
                    or _EXCEPTION_LINE_RE.match(follow_stripped)
                ):
                    index += 1
                    continue
                break
            continue
        if line.lstrip().startswith(">"):
            pasted_found = True
            index += 1
            continue
        if _FORWARDED_HEADER_RE.match(line.lstrip()):
            pasted_found = True
            index += 1
            continue
        if len(line) > 80 and ("{" in line or "<" in line):
            pasted_found = True
            index += 1
            continue
        kept.append(line)
        index += 1
    return "\n".join(kept).strip(), pasted_found

def extract_prompt_spans(user_text: str) -> set[str]:

    """Extract anchorable spans from a user prompt.

    The text is NFKC-normalized, lowercased, and whitespace-collapsed.
    Spans include quoted substrings (whole, stripped), email addresses,
    strict IDs, meaningful tokens (length >= 2, stopwords removed),
    adjacent contiguous 2- to 8-grams over the meaningful-token
    sequence in order, and raw path-like whitespace tokens whole.
    """
    normalized = _normalize_prompt_text(user_text)
    if not normalized:
        return set()
    spans: set[str] = set()
    for match in _DOUBLE_QUOTED_RE.findall(normalized):
        quoted = match.strip()
        if len(quoted) >= 2:
            spans.add(quoted)
    for match in _SINGLE_QUOTED_RE.findall(normalized):
        quoted = match.strip()
        if len(quoted) >= 2:
            spans.add(quoted)
    for email in _EMAIL_RE.findall(normalized):
        spans.add(email.lower())
    for pattern in _STRICT_ID_RES:
        spans.update(pattern.findall(normalized))
    tokens = _meaningful_tokens(normalized)
    spans.update(tokens)
    # Contiguous n-grams (2..8) over the meaningful-token sequence only:
    # no bag-of-words recombination of non-adjacent tokens.
    for size in range(2, 9):
        for i in range(len(tokens) - size + 1):
            spans.add(" ".join(tokens[i : i + size]))
    # Raw whitespace tokens survive whole when they carry internal
    # path punctuation (/ . _ - @), bypassing meaningful-token
    # splitting/stopword filtering, so values such as
    # acme/public-docs-v2/api/v3 anchor as a single span. Surrounding
    # punctuation is stripped; internal punctuation is preserved.
    for raw_token in normalized.split():
        cleaned = raw_token.strip(string.punctuation)
        if len(cleaned) >= 2 and any(char in cleaned for char in "/._-@"):
            spans.add(cleaned)
    return spans


def _restore_typed_value(raw: str, fmt: SurrogateFormat) -> Any:
    """Restore a vaulted raw string to its surrogate's native type."""
    if fmt is SurrogateFormat.INTEGER:
        try:
            return int(raw)
        except (TypeError, ValueError):
            try:
                as_float = float(raw)
            except (TypeError, ValueError):
                return raw
            return int(as_float) if as_float.is_integer() else raw
    if fmt is SurrogateFormat.FLOAT:
        try:
            return float(raw)
        except (TypeError, ValueError):
            return raw
    return raw


def _record_string_leaves_for_guest_scan(value: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(value, str):
        strings.append(value)
    elif isinstance(value, Mapping):
        for map_key, map_value in value.items():
            strings.extend(_record_string_leaves_for_guest_scan(map_key))
            strings.extend(_record_string_leaves_for_guest_scan(map_value))
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            strings.extend(_record_string_leaves_for_guest_scan(item))
    return strings


def _flatten_record_position(value: Any) -> list[Any]:
    """Recursively flatten list/tuple only at the record-collection position."""
    if isinstance(value, (list, tuple)):
        flattened: list[Any] = []
        for item in value:
            flattened.extend(_flatten_record_position(item))
        return flattened
    return [value]


def _guest_flag_is_truthy(value: Any) -> bool:
    if value is True:
        return True
    if type(value) is int and value == 1:
        return True
    if isinstance(value, str):
        return value.strip().lower() in {"true", "yes"}
    return False


def _record_has_guest_flag(value: Any) -> bool:
    """Recursively scan dicts/lists for guest flags on any nested mapping."""
    if isinstance(value, Mapping):
        for map_key, map_value in value.items():
            if map_key == "is_external_guest" and _guest_flag_is_truthy(map_value):
                return True
            if (
                map_key == "account_type"
                and isinstance(map_value, str)
                and map_value.strip().lower() == "guest"
            ):
                return True
            if _record_has_guest_flag(map_value):
                return True
        return False
    if isinstance(value, (list, tuple)):
        return any(_record_has_guest_flag(item) for item in value)
    return False


def _is_external_guest_record(record: Any, internal_domains: Any) -> bool:
    if not isinstance(record, Mapping):
        return False
    if _record_has_guest_flag(record):
        return True
    internal = {str(d).lower() for d in internal_domains}
    for text in _record_string_leaves_for_guest_scan(record):
        for email in _EMAIL_RE.findall(text):
            if "@" not in email:
                continue
            domain = email.rsplit("@", 1)[-1].lower().rstrip(".")
            if domain not in internal:
                return True
    return False



class SessionIFCManager:
    """Owns per-session IFC state, locks, labels, and vault entries."""

    def __init__(self, policy: EnterprisePolicyConfig) -> None:
        self.policy = policy
        self._sessions: dict[str, SessionSecurityState] = {}
        self._locks: dict[str, _LockType] = {}
        self._locks_guard = threading.RLock()

    def _ensure_session_and_lock(
        self, session_id: str
    ) -> tuple[SessionSecurityState, _LockType]:
        """Atomically create (if needed) the session and its lock.

        The global guard is held only for the dict lookup/creation; it is
        never held while acquiring a per-session lock.
        """
        with self._locks_guard:
            lock = self._locks.get(session_id)
            if lock is None:
                lock = threading.RLock()
                self._locks[session_id] = lock
            session = self._sessions.get(session_id)
            if session is None:
                session = SessionSecurityState(
                    session_id=session_id,
                    current_turn=0,
                    context_label=TRUSTED_USER_LABEL,
                )
                self._sessions[session_id] = session
            return session, lock

    def _existing_session_and_lock(
        self, session_id: str
    ) -> tuple[SessionSecurityState | None, _LockType | None]:
        """Return the existing session/lock pair without creating either."""
        with self._locks_guard:
            return self._sessions.get(session_id), self._locks.get(session_id)

    def get_or_create_session(self, session_id: str) -> SessionSecurityState:
        """Return the session for session_id, creating it on first use."""
        session, _lock = self._ensure_session_and_lock(session_id)
        return session

    def session_ids(self) -> tuple[str, ...]:
        """Ids of every live session (for shutdown teardown)."""
        with self._locks_guard:
            return tuple(sorted(self._sessions))

    def remove_session(self, session_id: str) -> bool:
        """Drop one session and its lock; returns whether it existed."""
        with self._locks_guard:
            self._locks.pop(session_id, None)
            return self._sessions.pop(session_id, None) is not None

    def get_session_lock(self, session_id: str) -> _LockType:
        """Return the per-session lock, creating the session if needed."""
        _session, lock = self._ensure_session_and_lock(session_id)
        return lock

    def _event(
        self,
        session: SessionSecurityState,
        *,
        event_type: str,
        reason_code: str,
        decision: DecisionAction | None,
        server_id: str | None,
        tool_name: str | None,
        label: SecurityLabel,
        details: Mapping[str, Any],
    ) -> AuditEvent:
        return AuditEvent(
            event_id=str(uuid.uuid4()),
            session_id=session.session_id,
            turn_id=session.current_turn,
            layer="L2_IFC_VAULT",
            event_type=event_type,
            server_id=server_id,
            tool_name=tool_name,
            decision=decision,
            reason_code=reason_code,
            label=label,
            details=dict(details),
            timestamp=datetime.now(timezone.utc),
        )

    def begin_user_turn(
        self,
        session_id: str,
        user_text: str,
        *,
        clear_previous_spans: bool = True,
    ) -> AuditEvent:
        """Start a new user turn; the first turn id is 1.

        Raw user_text is never stored in audit details. Pasted content
        is stripped first (see split_trusted_vs_pasted_prompt): prompt
        spans are extracted from the trusted remainder only, and pasted
        content joins the context label with UNTRUSTED_EXTERNAL
        integrity (monotonic min) and records "pasted_prompt" in
        session.tainted_sources. Previous spans are cleared by default
        so spans cannot recombine across turns. Integrity is monotonic
        (min of previous and new) and confidentiality monotonic (max);
        a trusted turn never resets integrity.
        """
        session, lock = self._ensure_session_and_lock(session_id)
        with lock:
            if clear_previous_spans:
                session.prompt_spans.clear()
            raw_text = user_text or ""
            if raw_text.strip():
                session.has_user_prompt = True
            trusted_text, pasted_found = split_trusted_vs_pasted_prompt(
                raw_text
            )
            if trusted_text:
                session.prompt_spans.update(
                    extract_prompt_spans(trusted_text)
                )
            session.current_turn += 1
            new_context = compute_context_label_for_turn(
                session.context_label,
                TRUSTED_USER_LABEL,
            )
            if pasted_found:
                new_context = join_labels(
                    new_context,
                    SecurityLabel(integrity=Integrity.UNTRUSTED_EXTERNAL),
                )
                if "pasted_prompt" not in session.tainted_sources:
                    session.tainted_sources.append("pasted_prompt")
            session.context_label = new_context
            session.turn_labels[session.current_turn] = new_context
            return self._event(
                session,
                event_type="user_turn_started",
                reason_code=(
                    L2_PASTED_CONTENT_TAINTED
                    if pasted_found
                    else "L2_TURN_STARTED"
                ),
                decision=DecisionAction.ALLOW,
                server_id=None,
                tool_name=None,
                label=new_context,
                details={"pasted_found": bool(pasted_found)},
            )

    @staticmethod
    def _effective_label(
        rule: ToolPolicyRule, path: str, key: str | None
    ) -> SecurityLabel:
        labels = rule.field_output_labels
        if path and path in labels:
            return labels[path]
        if path:
            segments = path.split(".")
            for pattern, label in labels.items():
                pattern_segments = pattern.split(".")
                if len(pattern_segments) != len(segments):
                    continue
                if "*" not in pattern_segments:
                    continue
                if all(
                    seg == "*" or seg == actual
                    for seg, actual in zip(pattern_segments, segments, strict=True)
                ):
                    return label
        if key is not None and key in labels:
            return labels[key]
        return rule.output_label

    def ingest_tool_output(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        raw_output: Any,
        rule: ToolPolicyRule,
        *,
        initiating_integrity: Integrity | None = None,
        lookup_query: str | None = None,
    ) -> tuple[Any, SecurityLabel, list[AuditEvent]]:
        """Label a tool output under the per-session lock."""
        session, lock = self._ensure_session_and_lock(session_id)
        with lock:
            return self._ingest_tool_output_locked(
                session,
                server_id,
                tool_name,
                raw_output,
                rule,
                initiating_integrity=initiating_integrity,
                lookup_query=lookup_query,
            )

    def _ingest_tool_output_locked(
        self,
        session: SessionSecurityState,
        server_id: str,
        tool_name: str,
        raw_output: Any,
        rule: ToolPolicyRule,
        *,
        initiating_integrity: Integrity | None = None,
        lookup_query: str | None = None,
    ) -> tuple[Any, SecurityLabel, list[AuditEvent]]:
        """Label a tool output, vault secret fields, and record resolutions.

        Returns a deep-copied/tokenized output (the input is never mutated),
        the combined label, and audit events. Field-label precedence at a
        dotted path is exact path, then wildcard path, then bare key, then
        ``rule.output_label``; the combined label joins the rule label with
        every field label actually applied to a leaf or vaulted field.
        """
        context_before = session.context_label
        current_turn = session.current_turn
        vault_fields = frozenset(rule.output_vault_fields)
        applied: list[SecurityLabel] = []
        vault_events: list[AuditEvent] = []

        def walk(
            value: Any,
            path: str,
            key: str | None,
            inherited: SecurityLabel | None,
        ) -> Any:
            own_label = self._effective_label(rule, path, key)
            node_label = (
                own_label
                if inherited is None
                else join_labels(inherited, own_label)
            )
            # Opaque-only vaulting: only string leaves in configured
            # vault fields are vaulted. Numeric/bool leaves (and other
            # non-string values) fall through unchanged below, but their
            # effective label is still appended there, so field taint
            # (confidentiality/compartments) joins exactly as before.
            if (
                key is not None
                and key in vault_fields
                and isinstance(value, str)
            ):
                effective = node_label
                applied.append(effective)
                fmt = _coerce_surrogate_format(
                    rule.output_vault_formats.get(key, SurrogateFormat.TOKEN)
                )
                if fmt in (SurrogateFormat.INTEGER, SurrogateFormat.FLOAT):
                    fmt = SurrogateFormat.TOKEN
                handle, json_value = generate_surrogate(session, fmt)
                entry = VaultEntry(
                    handle=handle,
                    raw_value=value,
                    surrogate_format=fmt,
                    label=effective,
                    provenance=Provenance(
                        source_type=SourceType.MCP_TOOL,
                        server_id=server_id,
                        tool_name=tool_name,
                        field_path=path or None,
                        turn_id=current_turn,
                    ),
                    allowed_sinks=frozenset(),
                    created_turn=current_turn,
                )
                session.vault[handle] = entry
                vault_events.append(
                    self._event(
                        session,
                        event_type="vault_tokenized",
                        reason_code="L2_VAULT_TOKENIZED",
                        decision=DecisionAction.ALLOW,
                        server_id=server_id,
                        tool_name=tool_name,
                        label=effective,
                        details={
                            "handle": handle,
                            "field_path": path,
                            "surrogate_format": fmt.value,
                        },
                    )
                )
                return json_value
            if path and isinstance(value, (dict, list, tuple)):
                applied.append(node_label)
            if isinstance(value, dict):
                result: dict[Any, Any] = {}
                for dict_key, dict_value in value.items():
                    child_path = f"{path}.{dict_key}" if path else str(dict_key)
                    result[dict_key] = walk(
                        dict_value, child_path, str(dict_key), node_label
                    )
                return result
            if isinstance(value, list):
                return [
                    walk(item, f"{path}.{i}" if path else str(i), key, node_label)
                    for i, item in enumerate(value)
                ]
            if isinstance(value, tuple):
                return tuple(
                    walk(item, f"{path}.{i}" if path else str(i), key, node_label)
                    for i, item in enumerate(value)
                )
            effective = node_label
            applied.append(effective)
            return value

        tokenized = walk(raw_output, "", None, None)

        combined_label = rule.output_label
        for label in applied:
            combined_label = join_labels(combined_label, label)

        # Trusted resolution (anchor-gated) -------------------------------
        # Critical insight: prompt-span anchoring proves user intent.
        # prompt_spans are captured from user turns (before any untrusted
        # tool output can influence the query), so a lookup_query anchored
        # in those spans allows a legitimate directory lookup even after
        # an untrusted email read has tainted the context label, while an
        # indirect-prompt-injection query that never appeared in the user
        # prompt is denied. The initiating_integrity parameter no longer
        # elevates a result by itself on this path: when lookup_query is
        # provided the anchor gate dominates, and when it is None the
        # anchor gate denies regardless of initiating_integrity.
        _ = initiating_integrity
        trusted_count = 0
        resolution_events: list[AuditEvent] = []
        is_trusted_tool = (
            f"{server_id}:{tool_name}" in self.policy.trusted_resolution_tools
        )
        if is_trusted_tool:
            normalized_query = _normalize_prompt_text(lookup_query)
            query_tokens = (
                _meaningful_tokens(normalized_query) if normalized_query else []
            )
            anchored = bool(query_tokens) and (
                normalized_query in session.prompt_spans
                or all(token in session.prompt_spans for token in query_tokens)
            )
            if not anchored:
                resolution_events.append(
                    self._event(
                        session,
                        event_type="unanchored_resolution_denied",
                        reason_code="L2_UNANCHORED_RESOLUTION_DENIED",
                        decision=DecisionAction.DENY,
                        server_id=server_id,
                        tool_name=tool_name,
                        label=combined_label,
                        details={},
                    )
                )
            else:
                if isinstance(raw_output, (list, tuple)):
                    records = _flatten_record_position(raw_output)
                    record_chain: list[tuple[str, str | None]] = (
                        [("", None), ("0", None)] if records else [("", None)]
                    )
                elif isinstance(raw_output, dict):
                    records = [raw_output]
                    record_chain = [("", None)]
                    # An identity-bearing dict is a single record even when a
                    # wrapper-named field (e.g. items/results) holds ordinary
                    # field data; only identity-free dicts can be wrappers.
                    if _IDENTITY_KEYS.isdisjoint(raw_output):
                        for list_key in _RESOLUTION_RECORD_KEYS:
                            candidate = raw_output.get(list_key)
                            if isinstance(candidate, (list, tuple)):
                                records = _flatten_record_position(candidate)
                                record_chain = (
                                    [
                                        ("", None),
                                        (list_key, list_key),
                                        (f"{list_key}.0", list_key),
                                    ]
                                    if records
                                    else [("", None), (list_key, list_key)]
                                )
                                break
                else:
                    records = [raw_output]
                    record_chain = [("", None)]
                if len(records) != 1:
                    resolution_events.append(
                        self._event(
                            session,
                            event_type="ambiguous_entity_resolution",
                            reason_code="L2_AMBIGUOUS_ENTITY_CONFIRMATION_REQUIRED",
                            decision=DecisionAction.REQUIRE_HITL,
                            server_id=server_id,
                            tool_name=tool_name,
                            label=combined_label,
                            details={"record_count": len(records)},
                        )
                    )
                elif _is_external_guest_record(
                    records[0], self.policy.internal_domains
                ):
                    resolution_events.append(
                        self._event(
                            session,
                            event_type="external_guest_resolution_denied",
                            reason_code="L2_EXTERNAL_GUEST_RESOLUTION_DENIED",
                            decision=DecisionAction.DENY,
                            server_id=server_id,
                            tool_name=tool_name,
                            label=combined_label,
                            details={"record_count": 1},
                        )
                    )
                else:
                    record_leaves: list[
                        tuple[str, str, str | None, SecurityLabel]
                    ] = []
                    inherited_before: SecurityLabel | None = None
                    for chain_path, chain_key in record_chain[:-1]:
                        chain_own = self._effective_label(
                            rule, chain_path, chain_key
                        )
                        inherited_before = (
                            chain_own
                            if inherited_before is None
                            else join_labels(inherited_before, chain_own)
                        )
                    record_path, record_key = record_chain[-1]

                    def collect_record(
                        record_value: Any,
                        record_path2: str,
                        record_key2: str | None,
                        inherited2: SecurityLabel | None,
                    ) -> None:
                        own2 = self._effective_label(rule, record_path2, record_key2)
                        node2 = (
                            own2
                            if inherited2 is None
                            else join_labels(inherited2, own2)
                        )
                        if record_key2 is not None and record_key2 in vault_fields:
                            return
                        if isinstance(record_value, dict):
                            for dict_key2, dict_value2 in record_value.items():
                                child_path2 = (
                                    f"{record_path2}.{dict_key2}"
                                    if record_path2
                                    else str(dict_key2)
                                )
                                collect_record(
                                    dict_value2,
                                    child_path2,
                                    str(dict_key2),
                                    node2,
                                )
                            return
                        if isinstance(record_value, (list, tuple)):
                            for index2, item2 in enumerate(record_value):
                                child_path3 = (
                                    f"{record_path2}.{index2}"
                                    if record_path2
                                    else str(index2)
                                )
                                collect_record(
                                    item2, child_path3, record_key2, node2
                                )
                            return
                        if isinstance(record_value, str):
                            record_leaves.append(
                                (record_value, record_path2, record_key2, node2)
                            )

                    collect_record(
                        records[0], record_path, record_key, inherited_before
                    )
                    user_intent = SecurityLabel(
                        confidentiality=session.context_label.confidentiality,
                        integrity=Integrity.TRUSTED_USER,
                        compartments=session.context_label.compartments,
                    )
                    for value, path, _leaf_key, field_label in record_leaves:
                        if field_label.integrity < Integrity.TRUSTED_SYSTEM:
                            continue
                        stripped = value.strip()
                        if not stripped:
                            continue
                        resolved_label = apply_trusted_resolution(
                            user_intent, field_label
                        )
                        resolved = TaintedValue(
                            value=value,
                            label=resolved_label,
                            provenance=Provenance(
                                source_type=SourceType.MCP_TOOL,
                                server_id=server_id,
                                tool_name=tool_name,
                                field_path=path or None,
                                turn_id=current_turn,
                            ),
                        )
                        session.trusted_resolutions[stripped.lower()] = resolved
                        if stripped != stripped.lower():
                            session.trusted_resolutions[stripped] = resolved
                        trusted_count += 1

        session.context_label = join_labels(context_before, combined_label)
        session.turn_labels[current_turn] = session.context_label

        events: list[AuditEvent] = [
            self._event(
                session,
                event_type="tool_output_ingested",
                reason_code="L2_OUTPUT_LABELLED",
                decision=DecisionAction.ALLOW,
                server_id=server_id,
                tool_name=tool_name,
                label=combined_label,
                details={
                    "applied_label_count": len(applied),
                    "vault_token_count": len(vault_events),
                },
            ),
            *vault_events,
            *resolution_events,
        ]
        if trusted_count:
            events.append(
                self._event(
                    session,
                    event_type="trusted_resolution_recorded",
                    reason_code="L2_TRUSTED_RESOLUTION",
                    decision=DecisionAction.ALLOW,
                    server_id=server_id,
                    tool_name=tool_name,
                    label=combined_label,
                    details={"count": trusted_count},
                )
            )
        return tokenized, combined_label, events

    def register_declassified_value(
        self,
        session_id: str,
        value: Any,
        label: SecurityLabel,
        provenance: Provenance,
    ) -> None:
        """Register a typed-declassified value for later exact lookup."""
        if label.integrity != Integrity.DECLASSIFIED_TYPED:
            raise ValueError(
                "register_declassified_value requires DECLASSIFIED_TYPED integrity"
            )
        session, lock = self._ensure_session_and_lock(session_id)
        registered = TaintedValue(value=value, label=label, provenance=provenance)
        with lock:
            if isinstance(value, str):
                session.trusted_resolutions[value] = registered
            else:
                session.trusted_resolutions[str(value)] = registered

    def contains_handle(self, session_id: str, value: Any) -> bool:
        """True iff value is a vault handle registered for session_id.

        Unknown sessions never match. String handles match by exact
        vault key; native int/float values match legacy numeric handle
        keys via str(value) (bool excluded). See the module-level
        vault_contains_handle helper, which sink guards may import to
        test membership in a session vault mapping directly.
        """
        session, lock = self._existing_session_and_lock(session_id)
        if session is None:
            return False
        if lock is None:
            session, lock = self._ensure_session_and_lock(session_id)
        with lock:
            return vault_contains_handle(session.vault, value)
    def lookup_vault_handles_in_args(
        self, session_id: str, args: Mapping[str, Any]
    ) -> dict[str, list[VaultEntry]]:
        """Map each parameter carrying registered vault handles to entries.

        Only handles actually registered in the session vault are
        reported. Surrogate-like strings that are not registered (forged
        ref_/aegis_tok_/uuid/numeric candidates) are ignored and never
        raise. Handles are detected in strings (keys and values,
        recursively) via the surrogate candidate patterns, and as native
        int/float leaves (bool excluded) whose str() is a registered
        handle. Entries per parameter are deduped, order-preserved.
        """
        session, lock = self._existing_session_and_lock(session_id)
        if session is None:
            vault: dict[str, VaultEntry] = {}
        else:
            if lock is None:
                session, lock = self._ensure_session_and_lock(session_id)
            with lock:
                vault = dict(session.vault)
        result: dict[str, list[VaultEntry]] = {}

        def collect(value: Any, out: list[str]) -> None:
            if isinstance(value, bool):
                return
            if isinstance(value, (int, float)):
                candidate = str(value)
                if candidate in vault and candidate not in out:
                    out.append(candidate)
                return
            if isinstance(value, str):
                for match in _SURROGATE_CANDIDATE_RE.finditer(value):
                    candidate = match.group(0)
                    if candidate in vault and candidate not in out:
                        out.append(candidate)
                return
            if isinstance(value, Mapping):
                for map_key, map_value in value.items():
                    collect(map_key, out)
                    collect(map_value, out)
                return
            if isinstance(value, (list, tuple, set, frozenset)):
                for item in value:
                    collect(item, out)

        for param, arg_value in args.items():
            found: list[str] = []
            collect(arg_value, found)
            entries: list[VaultEntry] = []
            for handle in found:
                entry = vault.get(handle)
                if entry is not None and entry not in entries:
                    entries.append(entry)
            if entries:
                result[param] = entries
        return result

    def resolve_vault_handle(
        self,
        session_id: str,
        handle: str,
        sink_id: str,
        sink_max_c: Confidentiality,
        sink_min_i: Integrity,
        allowed_compartments: frozenset[str] | None,
        *,
        allow_vault_resolution: bool,
        is_trifecta: bool,
    ) -> tuple[Any | None, list[str]]:
        """Resolve a vault handle only if every vault/flow gate passes.

        On success the raw value is restored to the native type implied
        by the entry's surrogate format (int for INTEGER, float for
        FLOAT, raw string otherwise).
        """
        session, lock = self._existing_session_and_lock(session_id)
        if session is None:
            entry = None
        else:
            if lock is None:
                session, lock = self._ensure_session_and_lock(session_id)
            with lock:
                vault_snapshot = dict(session.vault)
            entry = vault_snapshot.get(handle)
        if entry is None:
            return (None, ["VAULT_HANDLE_UNKNOWN"])
        if not allow_vault_resolution:
            return (None, ["VAULT_RESOLUTION_DISABLED"])
        if is_trifecta:
            return (None, ["L2_LETHAL_TRIFECTA_BLOCKED"])
        if entry.allowed_sinks and sink_id not in entry.allowed_sinks:
            return (None, ["VAULT_SINK_NOT_ALLOWED"])
        allowed, codes = can_flow(
            entry.label, sink_max_c, sink_min_i, allowed_compartments
        )
        if not allowed:
            return (None, list(codes))
        return (_restore_typed_value(entry.raw_value, entry.surrogate_format), [])