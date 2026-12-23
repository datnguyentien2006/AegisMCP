"""Response compaction for already-vaulted MCP tool payloads.

Compaction is lossy only where the Phase 5 contract allows it: redundant
JSON keys, null/empty containers, hidden markup and repeated log lines.
Vault handles recognised by L2 (``<AEGIS_...>``) are never dropped or
rewritten, and hidden HTML text is suppressed outright -- only a redacted
signal (count and kind labels) is recorded, never the hidden text itself.
All functions are deterministic and keep no global mutable state.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any

from aegismcp.telemetry.finops_ledger import count_text_tokens

__all__ = [
    "CompactionResult",
    "compact_html",
    "compact_json_value",
    "compact_payload",
    "detect_profile",
]

_VAULT_RE = re.compile(r"<AEGIS_[A-Z0-9_]+>")
_VAULT_TAG_RE = re.compile(r"aegis_[a-z0-9_]+")
_TAG_RE = re.compile(r"</?[a-zA-Z][a-zA-Z0-9-]*(?:\s[^>]*)?/?>")

_GITHUB_DROP_KEYS = frozenset(
    {
        "avatar_url",
        "followers_url",
        "subscriptions_url",
        "organizations_url",
        "repos_url",
        "events_url",
        "received_events_url",
        "gists_url",
        "starred_url",
        "gravatar_id",
        "node_id",
    }
)
# Content-bearing GitHub fields whose internal whitespace is significant
# (diffs/patches); kept verbatim rather than whitespace-collapsed.
_GITHUB_PRESERVE_KEYS = frozenset({"body", "diff_hunk", "patch"})

_JIRA_DROP_KEYS = frozenset({"self", "avatarUrls", "expand", "iconUrl", "_expandable"})

_SLACK_DROP_KEYS = frozenset({"client_msg_id", "team", "source_team", "user_team", "ts_raw"})

_PROFILES = frozenset({"github", "jira", "slack", "generic"})


@dataclass(frozen=True)
class CompactionResult:
    """Result of compacting one tool payload, with token accounting."""

    compacted: str
    raw_tokens: int
    compacted_tokens: int
    estimator_kind: str
    profile: str
    hidden_markup_stripped: int = 0
    hidden_kinds: tuple[str, ...] = ()

    @property
    def tokens_saved(self) -> int:
        return max(0, self.raw_tokens - self.compacted_tokens)


def detect_profile(server: str, tool: str) -> str:
    """Return the compaction profile for a ``(server, tool)`` pair."""
    combined = f"{server} {tool}".lower()
    if "github" in combined:
        return "github"
    if "jira" in combined or "atlassian" in combined:
        return "jira"
    if "slack" in combined:
        return "slack"
    return "generic"


def _normalize_profile(profile: str) -> str:
    normalized = str(profile).strip().lower()
    return normalized if normalized in _PROFILES else "generic"


def _contains_vault(value: Any) -> bool:
    """True when a vault handle appears in ``value`` or anywhere below it."""
    if isinstance(value, str):
        return _VAULT_RE.search(value) is not None
    if isinstance(value, dict):
        return any(
            (isinstance(key, str) and _VAULT_RE.search(key) is not None)
            or _contains_vault(item)
            for key, item in value.items()
        )
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(_contains_vault(item) for item in value)
    return _VAULT_RE.search(str(value)) is not None


def _should_drop_key(
    key: str,
    value: Any,
    profile: str,
    *,
    parent_key: str | None,
    has_plain_text: bool,
) -> bool:
    # A vault handle anywhere below the value pins the whole subtree:
    # profile stripping must never drop it, however redundant the key is.
    if _contains_vault(value):
        return False
    if profile == "jira" and parent_key == "_links":
        # Within _links only the base URL is dropped; every other entry
        # (including a "self" link) is kept.
        return key == "base"
    if profile == "github":
        return key in _GITHUB_DROP_KEYS
    if profile == "jira":
        return key in _JIRA_DROP_KEYS
    if profile == "slack":
        if key in _SLACK_DROP_KEYS:
            return True
        return key == "blocks" and has_plain_text
    return False


def _is_empty_container(value: Any) -> bool:
    return isinstance(value, (dict, list)) and len(value) == 0


def _compact_value(value: Any, profile: str, key_context: str | None) -> Any:
    if isinstance(value, dict):
        has_plain_text = profile == "slack" and isinstance(value.get("text"), str)
        compacted: dict[Any, Any] = {}
        for key, item in value.items():
            key_name = key if isinstance(key, str) else None
            if key_name is not None and _should_drop_key(
                key_name,
                item,
                profile,
                parent_key=key_context,
                has_plain_text=has_plain_text,
            ):
                continue
            child = _compact_value(item, profile, key_name)
            if child is None or _is_empty_container(child):
                continue
            compacted[key] = child
        return compacted
    if isinstance(value, (list, tuple)):
        compacted_items: list[Any] = []
        for item in value:
            child = _compact_value(item, profile, key_context)
            if child is None or _is_empty_container(child):
                continue
            compacted_items.append(child)
        return compacted_items
    if isinstance(value, str):
        if _VAULT_RE.search(value):
            return value
        if profile == "github" and key_context in _GITHUB_PRESERVE_KEYS:
            return value
        return " ".join(value.split())
    return value


def compact_json_value(value: Any, *, profile: str = "generic") -> Any:
    """Recursively compact a JSON-parsed value for ``profile``.

    Drops ``None`` and empty containers, applies the profile key
    stripping, and collapses whitespace inside strings. Subtrees that
    contain a vault handle are preserved verbatim.
    """
    return _compact_value(value, _normalize_profile(profile), None)


def _compact_plain_text(text: str) -> str:
    """Collapse whitespace and fold consecutive repeated lines."""
    normalized: list[str] = []
    for raw_line in text.splitlines():
        if _VAULT_RE.search(raw_line):
            normalized.append(raw_line.strip())
        else:
            normalized.append(" ".join(raw_line.split()))
    output: list[str] = []
    index = 0
    while index < len(normalized):
        line = normalized[index]
        if not line:
            if output and output[-1]:
                output.append("")
            index += 1
            continue
        run = 1
        while index + run < len(normalized) and normalized[index + run] == line:
            run += 1
        output.append(line)
        if run >= 2:
            output.append(f"... [repeated {run} times] ...")
        index += run
    return "\n".join(output).strip()


# ---------------------------------------------------------------------------
# HTML compaction
# ---------------------------------------------------------------------------

_SUPPRESS_TAGS = frozenset({"style", "script", "head", "noscript"})
_VOID_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "source",
        "track",
        "wbr",
    }
)
_BLOCK_TAGS = frozenset(
    {
        "address",
        "article",
        "blockquote",
        "dd",
        "div",
        "dl",
        "dt",
        "fieldset",
        "figure",
        "figcaption",
        "footer",
        "form",
        "header",
        "main",
        "nav",
        "p",
        "pre",
        "section",
        "table",
    }
)
_HEADING_TAGS = frozenset({"h1", "h2", "h3", "h4", "h5", "h6"})
_ZERO_SIZE_RE = re.compile(r"0+(?:\.0+)?(?:px|em|rem|%|pt|vh|vw)?")


def _style_declarations(style: str) -> dict[str, str]:
    declarations: dict[str, str] = {}
    for part in style.split(";"):
        if ":" not in part:
            continue
        name, _, raw_value = part.partition(":")
        value = raw_value.strip().lower()
        if value.endswith("!important"):
            value = value[: -len("!important")].strip()
        declarations[name.strip().lower()] = value
    return declarations


def _style_hides_element(declarations: dict[str, str]) -> bool:
    if declarations.get("display") == "none":
        return True
    if declarations.get("visibility") == "hidden":
        return True
    opacity = declarations.get("opacity")
    if opacity is not None:
        try:
            if float(opacity.rstrip("%")) == 0.0:
                return True
        except ValueError:
            pass
    font_size = declarations.get("font-size")
    if font_size is not None and _ZERO_SIZE_RE.fullmatch(font_size):
        return True
    return False


def _is_hidden_element(attrs: dict[str, Any]) -> bool:
    if "hidden" in attrs:
        return True
    aria_hidden = attrs.get("aria-hidden")
    if isinstance(aria_hidden, str) and aria_hidden.strip().lower() == "true":
        return True
    style = attrs.get("style")
    if isinstance(style, str) and style:
        return _style_hides_element(_style_declarations(style))
    return False


def _dimension_is_one(raw: Any) -> bool:
    if not isinstance(raw, str):
        return False
    text = raw.strip().lower()
    if text.endswith("px"):
        text = text[:-2].strip()
    try:
        return float(text) == 1.0
    except ValueError:
        return False


def _is_tracking_pixel(attrs: dict[str, Any]) -> bool:
    if _dimension_is_one(attrs.get("width")) and _dimension_is_one(attrs.get("height")):
        return True
    style = attrs.get("style")
    if isinstance(style, str) and style:
        declarations = _style_declarations(style)
        return _dimension_is_one(declarations.get("width")) and _dimension_is_one(
            declarations.get("height")
        )
    return False


class _HtmlCompactor(HTMLParser):
    """Streaming HTML -> compact markdown converter (stdlib only)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.hidden_count = 0
        self.hidden_kinds: set[str] = set()
        self._suppress_stack: list[str] = []
        self._link_stack: list[str | None] = []
        self._cell_count = 0

    @property
    def _suppressed(self) -> bool:
        return bool(self._suppress_stack)

    def _record_hidden(self, kind: str) -> None:
        self.hidden_count += 1
        self.hidden_kinds.add(kind)

    def _pop_suppress(self, tag: str) -> None:
        while self._suppress_stack:
            popped = self._suppress_stack.pop()
            if popped == tag:
                break

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_starttag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        attrs: dict[str, Any] = {str(name).lower(): value for name, value in attrs_list}
        if _VAULT_TAG_RE.fullmatch(tag):
            # A vault handle in prose parses as an unknown tag; restore it
            # verbatim instead of silently swallowing it.
            if not self._suppressed:
                self.parts.append(f"<{tag.upper()}>")
            return
        if self._suppressed:
            # Track nesting (void tags have no content) so the end of the
            # suppressed region is found correctly even with nested or
            # same-name elements inside it.
            if tag not in _VOID_TAGS:
                self._suppress_stack.append(tag)
            return
        if tag in _SUPPRESS_TAGS:
            self._record_hidden(tag)
            self._suppress_stack.append(tag)
            return
        if tag == "meta":
            self._record_hidden("meta")
            return
        if _is_hidden_element(attrs):
            self._record_hidden("hidden_element")
            if tag not in _VOID_TAGS:
                self._suppress_stack.append(tag)
            return
        if tag == "img":
            self._handle_image(attrs)
            return
        if tag == "br":
            self.parts.append("\n")
            return
        if tag == "hr":
            self.parts.append("\n\n")
            return
        if tag in _VOID_TAGS:
            return
        if tag in _HEADING_TAGS:
            self.parts.append("\n" + "#" * int(tag[1]) + " ")
        elif tag == "a":
            href = attrs.get("href")
            if isinstance(href, str) and href.strip():
                self._link_stack.append(href.strip())
                self.parts.append("[")
            else:
                self._link_stack.append(None)
        elif tag == "li":
            self.parts.append("\n- ")
        elif tag == "tr":
            # Row breaks come from the </tr> handler; resetting here keeps
            # consecutive rows on single-newline boundaries.
            self._cell_count = 0
        elif tag in _BLOCK_TAGS or tag in ("ul", "ol"):
            self.parts.append("\n")
        elif tag in ("td", "th"):
            if self._cell_count > 0:
                self.parts.append(" | ")
            self._cell_count += 1

    def _handle_image(self, attrs: dict[str, Any]) -> None:
        if _is_tracking_pixel(attrs):
            self._record_hidden("tracking_pixel")
            return
        alt = attrs.get("alt")
        alt_text = " ".join(alt.split()) if isinstance(alt, str) else ""
        src = attrs.get("src")
        src_text = src.strip() if isinstance(src, str) else ""
        self.parts.append(f"![{alt_text}]({src_text})")

    def handle_endtag(self, tag: str) -> None:
        if _VAULT_TAG_RE.fullmatch(tag):
            if not self._suppressed:
                self.parts.append(f"</{tag.upper()}>")
            return
        if self._suppressed:
            if tag in self._suppress_stack:
                self._pop_suppress(tag)
            return
        if tag in _SUPPRESS_TAGS:
            return
        if tag == "a":
            if self._link_stack:
                href = self._link_stack.pop()
                if href is not None:
                    self.parts.append(f"]({href})")
            return
        if tag in _HEADING_TAGS or tag in _BLOCK_TAGS or tag in ("ul", "ol", "tr"):
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._suppressed:
            self.parts.append(data)

    def handle_comment(self, data: str) -> None:
        if not self._suppressed:
            # Record the signal only; the comment text itself is dropped.
            self._record_hidden("comment")

    def handle_decl(self, decl: str) -> None:
        """Ignore declarations such as DOCTYPE entirely."""

    def unknown_decl(self, data: str) -> None:
        """Ignore unknown declarations entirely."""


def _collapse_html_whitespace(raw: str) -> str:
    text = re.sub(r"[ \t\r\f\v]+", " ", raw)
    text = re.sub(r" *\n *", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def compact_html(html: str) -> tuple[str, int, tuple[str, ...]]:
    """Convert HTML to compact markdown text.

    Returns ``(markdown, hidden_count, hidden_kinds)`` where
    ``hidden_kinds`` is a sorted tuple of redacted kind labels; hidden
    markup text itself never appears in any output.
    """
    parser = _HtmlCompactor()
    parser.feed(html)
    parser.close()
    markdown = _collapse_html_whitespace("".join(parser.parts))
    return markdown, parser.hidden_count, tuple(sorted(parser.hidden_kinds))


def _looks_like_html(text: str) -> bool:
    lowered = text.lower()
    if "<!doctype" in lowered or "<html" in lowered:
        return True
    tags = _TAG_RE.findall(text)
    if len(tags) >= 2:
        return True
    return "<!--" in text and len(tags) >= 1


def _dumps_compact(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


def compact_payload(payload: Any, *, server: str, tool: str) -> CompactionResult:
    """Compact one tool payload and account for its token cost."""
    profile = detect_profile(server, tool)
    hidden_count = 0
    hidden_kinds: tuple[str, ...] = ()

    if isinstance(payload, str):
        raw_text = payload
        if _looks_like_html(payload):
            compacted, hidden_count, hidden_kinds = compact_html(payload)
        else:
            try:
                parsed = json.loads(payload)
            except ValueError:
                compacted = _compact_plain_text(payload)
            else:
                compacted = _dumps_compact(compact_json_value(parsed, profile=profile))
    else:
        raw_text = _dumps_compact(payload)
        compacted = _dumps_compact(compact_json_value(payload, profile=profile))

    raw_tokens, estimator_kind = count_text_tokens(raw_text)
    compacted_tokens, _ = count_text_tokens(compacted)
    return CompactionResult(
        compacted=compacted,
        raw_tokens=raw_tokens,
        compacted_tokens=compacted_tokens,
        estimator_kind=estimator_kind,
        profile=profile,
        hidden_markup_stripped=hidden_count,
        hidden_kinds=hidden_kinds,
    )
