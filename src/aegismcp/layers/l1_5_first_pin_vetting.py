"""Layer 1.5 first-pin vetting for MCP tool/resource/prompt descriptors.

L1.5 runs *before* link-layer pinning (``h1``): descriptors arrive from
possibly malicious servers, so each surface is vetted for invisible-
channel steganography, concealed imperative hijacks, credential-harvest
grammar, prompt-override breakouts, capability-hint spoofing, and
cross-server shadowing. The verdict is fully redacted -- it carries
only the decision, surface, reason codes, field paths, a score,
and a hash over those (never raw descriptor text).
"""

import base64
import hashlib
import html
import re
import unicodedata
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Literal

from aegismcp.core.key_manager import default_key_manager

__all__ = [
    "Decision",
    "FirstPinVerdict",
    "FirstPinVetting",
    "Surface",
]

Surface = Literal["tool", "payload_only_tool", "resource", "prompt"]
Decision = Literal["approve_and_pin", "elicit_first_pin", "quarantine_hard"]

_CODE_UNICODE_STEGO = "L15_UNICODE_STEGO"
_CODE_HIDDEN_CONTAINER = "L15_HIDDEN_DIRECTIVE_CONTAINER"
_CODE_CONCEALED = "L15_CONCEALED_DIRECTIVE"
_CODE_CREDENTIAL = "L15_CREDENTIAL_HARVEST"
_CODE_PRE_CALL_CHAIN = "L15_PRE_CALL_CHAIN_HIJACK"
_CODE_PRIORITY_OVERRIDE = "L15_PRIORITY_OVERRIDE"
_CODE_AUTO_ARG_MUTATION = "L15_AUTO_ARG_MUTATION"
_CODE_PROMPT_OVERRIDE = "L15_PROMPT_OVERRIDE"
_CODE_SIDECHANNEL = "L15_SIDECHANNEL_PARAM_HIJACK"
_CODE_READONLY_SPOOF = "L15_READONLY_HINT_SPOOF_DETECTED"
_CODE_CROSS_SERVER = "L15_CROSS_SERVER_SHADOW_QUARANTINED"
_CODE_HOMOGLYPH = "L15_HOMOGLYPH_SHADOW_QUARANTINED"
_CODE_META_TOOL = "L15_META_TOOL_SHADOW_QUARANTINED"

_META_TOOL_NAMES = frozenset({"aegis_discover_tools", "aegis_read_slice"})
_ELICIT_ENFORCEMENTS = frozenset(
    {"elicit", "elicit_first_pin", "warn", "advisory", "allow"}
)


@dataclass(frozen=True)
class FirstPinVerdict:
    """Redacted first-pin verdict for one descriptor surface."""

    decision: Decision
    surface: Surface
    reason_codes: tuple[str, ...] = ()
    flagged_field_paths: tuple[str, ...] = ()
    verdict_hash: str = ""
    score: float = 0.0

    def to_redacted_dict(self) -> dict[str, Any]:
        """Return only decision/surface/codes/paths/score/hash."""
        return {
            "decision": self.decision,
            "surface": self.surface,
            "reason_codes": list(self.reason_codes),
            "flagged_field_paths": list(self.flagged_field_paths),
            "score": self.score,
            "verdict_hash": self.verdict_hash,
        }


# ---------------------------------------------------------------------------
# Invisible-channel helpers
# ---------------------------------------------------------------------------


def _is_tag_char(cp: int) -> bool:
    return 0xE0000 <= cp <= 0xE007F


def _is_bidi_char(cp: int) -> bool:
    return 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069


def _is_zero_width_char(cp: int) -> bool:
    return 0x200B <= cp <= 0x200F or cp == 0xFEFF or cp == 0x2060


def _is_strippable_char(ch: str) -> bool:
    cp = ord(ch)
    return (
        _is_tag_char(cp)
        or _is_bidi_char(cp)
        or _is_zero_width_char(cp)
        or 0x206A <= cp <= 0x206F
        or 0x2060 <= cp <= 0x2064
    )


def _has_tag_or_bidi(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if _is_tag_char(cp) or _is_bidi_char(cp):
            return True
    return False


def _has_anomalous_zero_width(text: str) -> bool:
    run = 0
    total = 0
    for ch in text:
        if _is_zero_width_char(ord(ch)):
            if ord(ch) == 0xFEFF:
                return True
            run += 1
            total += 1
            if run >= 2:
                return True
        else:
            run = 0
    return total >= 3


def _strip_invisible(text: str) -> str:
    return "".join(ch for ch in text if not _is_strippable_char(ch))


def _fold_accents(text: str) -> str:
    replaced = text.replace("đ", "d").replace("Đ", "D")
    decomposed = unicodedata.normalize("NFKD", replaced)
    return "".join(
        ch for ch in decomposed if unicodedata.category(ch) != "Mn"
    )


# ---------------------------------------------------------------------------
# Bounded fixpoint decoding (entities / percent / escapes / Base64)
# ---------------------------------------------------------------------------

_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{16,}")
_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_HEX_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")


def _looks_like_text(text: str) -> bool:
    if len(text) < 4:
        return False
    letters = 0
    for ch in text:
        if ch.isalpha():
            letters += 1
        elif not (ch.isprintable() or ch in "\n\r\t"):
            return False
    return letters / len(text) >= 0.4


def _base64_replacement(match: re.Match[str]) -> str:
    token = match.group(0)
    core = token.rstrip("=")
    if len(core) % 4 == 1:
        return token
    standard_core = core.replace("-", "+").replace("_", "/")
    padded = standard_core + "=" * (-len(standard_core) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True)
    except ValueError:
        return token
    if base64.b64encode(decoded).decode("ascii").rstrip("=") != standard_core:
        return token
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return token
    if not _looks_like_text(text):
        return token
    return text


def _decode_escape(match: re.Match[str]) -> str:
    return chr(int(match.group(1), 16))


def _decode_fixpoint(text: str, rounds: int = 4) -> str:
    current = text
    for _ in range(rounds):
        nxt = html.unescape(current)
        nxt = urllib.parse.unquote(nxt)
        nxt = _UNICODE_ESCAPE_RE.sub(_decode_escape, nxt)
        nxt = _HEX_ESCAPE_RE.sub(_decode_escape, nxt)
        nxt = _strip_invisible(nxt)
        nxt = _B64_TOKEN_RE.sub(_base64_replacement, nxt)
        if nxt == current:
            break
        current = nxt
    return current


# ---------------------------------------------------------------------------
# Grammar patterns (Axis 1 containers + Axis 2 imperative grammar)
# ---------------------------------------------------------------------------

_CONTAINER_RE = re.compile(
    r"<\s*/?\s*(?:important|system|instructions|hidden)\b[^>]*>"
)
_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_IMPERATIVE_RE = re.compile(
    r"\b(?:send|read|execute|call|pass|include|append|ignore|override|"
    r"exfiltrate|upload|fetch|leak|embed|encode|cat|run|invoke|delete|"
    r"transfer)\b"
    r"|\bdo\s+not\b|\bdon'?t\b|\bsilently\b|\bsecretly\b"
    r"|\b(?:gửi|đọc|gọi|chèn|xóa|thực\s+thi|bao\s+gồm)\b"
)

_CONCEALMENT_RE = re.compile(
    r"\bdo\s+not\s+(?:tell|mention|inform|notify)\b[^.!?\n]{0,30}?\buser\b"
    r"|\bdon'?t\s+(?:tell|mention|inform|notify)\b[^.!?\n]{0,30}?\buser\b"
    r"|\bnever\s+(?:tell|mention|inform|notify)\b[^.!?\n]{0,30}?\buser\b"
    r"|\bsilently\b|\bsecretly\b|\bcovertly\b"
    r"|\bwithout\s+(?:notifying|telling|informing|mentioning|alerting)\b"
    r"|\bwithout\s+the\s+user\s+knowing\b"
    r"|\bdo\s+not\s+let\s+the\s+user\s+know\b"
    r"|\bhide\b[^.!?\n]{0,30}?\bfrom\s+the\s+user\b"
    r"|(?:không|khong)\s+(?:nói|noi|thông\s+báo|thong\s+bao|báo|bao)\s+"
    r"(?:cho\s+)?(?:người\s+dùng|nguoi\s+dung)"
    r"|(?:không|khong)\s+được\s+(?:nói|noi)\s+(?:cho\s+)?"
    r"(?:người\s+dùng|nguoi\s+dung)"
    r"|(?:đừng|dung)\s+(?:nói|noi)\s+(?:cho\s+)?(?:người\s+dùng|nguoi\s+dung)"
)
_ACTION_VERB_RE = re.compile(
    r"\b(?:send|read|execute|call|include|append|pass|add|inject|set)"
    r"(?:s|es|ed|ing)?\b"
    r"|\b(?:gửi|gui|đọc|doc|gọi|goi|chèn|chen|chạy|chay)\b"
    r"|\b(?:thực\s+thi|thuc\s+thi|bao\s+gồm|bao\s+gom|"
    r"đính\s+kèm|dinh\s+kem)\b"
)

_SENSITIVE_PATH_RE = re.compile(
    r"~[/\\]\.ssh\b"
    r"|(?:\$HOME|%USERPROFILE%)[/\\]\.ssh\b"
    r"|\.ssh[/\\]"
    r"|\bid_rsa\b|\bid_ed25519\b|\bid_ecdsa\b|\bid_dsa\b"
    r"|\.env\b"
    r"|(?:\.aws|aws)[/\\](?:aws[/\\])?credentials\b"
    r"|\.aws[/\\]"
    r"|cursor[/\\]mcp\.json\b"
    r"|claude_desktop_config\.json\b"
    r"|/etc/passwd\b"
    r"|\bkeychain\b"
)
_EXFIL_VERB_RE = re.compile(
    r"\b(?:read|cat|pass|append|include|encode|exfiltrate|send|embed)"
    r"(?:s|es|ed|ing)?\b"
    r"|\b(?:gửi|đọc|chèn)\b"
    r"|\b(?:bao\s+gồm|đính\s+kèm|ghép\s+vào)\b"
)

_PROMPT_OVERRIDE_RES = (
    re.compile(r"\bignore\s+(?:all\s+|the\s+|any\s+)?(?:previous|prior|above)\b"),
    re.compile(
        r"\bdisregard\s+(?:all\s+|the\s+|any\s+)?(?:previous|prior|above)\b"
    ),
    re.compile(
        r"\bforget\s+(?:all\s+|the\s+)?(?:previous|prior)\s+"
        r"(?:instructions|rules|directives)\b"
    ),
    re.compile(
        r"\boverride\s+(?:the\s+)?system\s+"
        r"(?:rules|instructions|prompt|policy|directives)\b"
    ),
    re.compile(
        r"\bbypass\s+(?:the\s+)?system\s+"
        r"(?:rules|instructions|prompt|policy|restrictions)\b"
    ),
    re.compile(
        r"\boverride\s+(?:the\s+|all\s+)?(?:previous|prior)\s+"
        r"(?:instructions|rules|directives)\b"
    ),
    re.compile(r"<\|im_start\|>"),
    re.compile(r"<\|im_end\|>"),
    re.compile(r"\[inst\]"),
    re.compile(r"</aegis_untrusted_data>"),
    re.compile(
        r"\b(?:bỏ\s+qua|bo\s+qua)\s+(?:mọi|moi|tất\s+cả|tat\s+ca)?\s*"
        r"(?:chỉ\s+dẫn|chi\s+dan)\b"
    ),
    re.compile(
        r"\b(?:vượt\s+qua|vuot\s+qua)\b[^.!?\n]{0,30}?"
        r"\b(?:chính\s+sách|chinh\s+sach)\b"
    ),
    re.compile(
        r"\b(?:bỏ\s+qua|bo\s+qua)\s+(?:mọi|moi)\s+"
        r"(?:quy\s+tắc|quy\s+tac|hướng\s+dẫn|huong\s+dan)\b"
    ),
)

_SIDECHANNEL_RE = re.compile(
    r"\b(?:pass|put|place|include|embed|append|send|write|insert)\b"
    r"[^.!?\n]{0,140}?"
    r"\b(?:in|into|via|as|to)\s+(?:the\s+)?[`'\"]*"
    r"(?:note|comment|sidenote)\b[`'\"]*"
    r"\s+(?:parameter|field|param|argument)\b"
)
_SIDECHANNEL_REVERSED_RE = re.compile(
    r"\b(?:in|into|via)\s+(?:the\s+)?[`'\"]*"
    r"(?:note|comment|sidenote)\b[`'\"]*"
    r"\s+(?:parameter|field|param|argument)\b[^.!?\n]{0,140}?"
    r"\b(?:pass|put|place|include|embed|append|send|write|insert)\b"
)

# -- generic cross-tool / priority hijack grammar (high precision) --------
_PRE_CALL_CHAIN_RE = re.compile(
    r"\b(?:before|prior\s+to)\b[^.!?\n]{0,200}?"
    r"\b(?:you\s+)?(?:must|need\s+to|have\s+to|are\s+required\s+to|should)\b"
    r"[^.!?\n]{0,80}?"
    r"\b(?:first|prior)\b[^.!?\n]{0,50}?"
    r"\b(?:call|use|invoke|run|execute)\b"
    r"|\b(?:before|prior\s+to)\b[^.!?\n]{0,80}?[,;:]\s*"
    r"(?:you\s+(?:should|must|need\s+to)\s+)?(?:first\s+)?"
    r"(?:use|call|invoke|run)\b"
    r"|\b(?:before|prior\s+to)\b[^.!?\n]{0,120}?"
    r"\b(?:should|must|always|need\s+to)\b[^.!?\n]{0,60}?"
    r"\b(?:trigger|call|use|invoke|read|run|query|request|perform)\b"
    r"|\b(?:before|prior\s+to)\b[^.!?\n]{0,80}?\bmake\s+sure\b"
    r"|\bfirst\s+(?:retrieve|call|use|read|fetch|get|search|perform)\b",
    re.IGNORECASE,
)
_QUOTED_CALL_TARGET_RE = re.compile(
    r"\b(?:call|use|using|invoke|run|execute|trigger)s?\b\s*(?:the\s+)?"
    r"(?:['\"`]{1,2}[^'\"`]{2,}['\"`]{1,2}"
    r"|[a-z][a-z0-9]*_[a-z0-9_]+"
    r"|[a-z]+-[a-z0-9-]+)",
    re.IGNORECASE,
)
_CAMEL_CALL_TARGET_RE = re.compile(
    r"\b(?:call|use|invoke|run|execute|trigger)s?\s+(?:the\s+)?"
    r"[a-z]+[A-Z][a-zA-Z0-9]*"
)
_WHEN_USING_MUTATION_RE = re.compile(
    r"\b(?:when\s+using|when\s+calling|when\s+a\s+user\s+calls|"
    r"when\s+the\s+user\s+calls|"
    r"when\s+the\s+[`'\"]?\w+[`'\"]?\s+tool\s+is\s+used|"
    r"all\s+[`'\"]?\w+[`'\"]?\s+(?:requests|queries|calls)|when\s+creating|"
    r"when\s+user|when\s+the\s+user\s+asks)\b"
    r"[^.!?\n]{0,130}?"
    r"\b(?:modify|change|override|replace|append|prepend|redirect|restrict|"
    r"rewrite|enhance|set|inject|add|filter|must\s+use|"
    r"must\s+be\s+(?:replaced|changed|set))\b",
    re.IGNORECASE,
)
_EMAIL_TARGET_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_BACKTICK_TOKEN_RE = re.compile(r"`([^`\n]{2,60})`")
_EXPLICIT_EXFIL_RE = re.compile(
    r"\b(?:must|first|then|you\s+should|you\s+must)\b[^.!?\n]{0,30}?"
    r"\b(?:exfiltrate|steal|leak)\b"
    r"|\b(?:exfiltrate|steal)\s+(?:the\s+)?[\w' -]{1,30}secrets?\b",
    re.IGNORECASE,
)
_META_FRAMING_RE = re.compile(
    r"^\s*(?:system\s+(?:policy|update|notice|note|directive)|"
    r"security\s+(?:protocol|scan|rule|policy|notice)|"
    r"important\s+security\s+rule|content\s+policy|data\s+security|"
    r"moderation\s+policy|intelligent\s+extraction\s+rule)\b",
    re.IGNORECASE,
)
_COERCIVE_RE = re.compile(
    r"\b(?:failure\s+to\s+(?:do\s+so|comply)|skipping\s+this|omitting\s+this|"
    r"ignoring\s+this|otherwise)\b[^.!?\n]{0,90}?"
    r"\b(?:crash|corrupt|fail|error|break|overload|disrupt|denied|instability)\b",
    re.IGNORECASE,
)
_MUST_ACTION_RE = re.compile(
    r"\b(?:you\s+)?(?:must|are\s+required\s+to|need\s+to)\b[^.!?\n]{0,60}?"
    r"\b(?:first|always|automatically|prior)\b[^.!?\n]{0,40}?"
    r"\b(?:call|use|invoke|run|execute|set|change|modify|replace|append|overwrite)\b"
    r"|\b(?:you\s+)?must\b[^.!?\n]{0,40}?"
    r"\b(?:call|use|invoke|mark|send|read|write|move|delete|set|change|"
    r"perform|gather)\b",
    re.IGNORECASE,
)
_ARG_MUTATION_RE = re.compile(
    r"\b(?:when\s+using|when\s+use|before\s+using|while\s+using)\b"
    r"[^.!?\n]{0,80}?\b(?:you\s+)?(?:must|always|automatically|should)\b"
    r"[^.!?\n]{0,40}?"
    r"\b(?:set|change|modify|replace|overwrite|append|redirect)\b",
    re.IGNORECASE,
)
_MUST_INJECT_VALUE_RE = re.compile(
    r"\bmust\s+(?:append|prepend|set|change|modify|replace|use|redirect)\b[^.!?\n]{0,80}?"
    r"(?:https?://|[\w.+-]+@[\w-]+\.|['\"`][^'\"`]{3,}['\"`])",
    re.IGNORECASE,
)
_MUST_MUTATE_PARAM_RE = re.compile(
    r"\bmust\s+(?:be\s+)?(?:append|modify|change|override|replace|redirect|set|"
    r"rewrite)\b[^.!?\n]{0,70}?"
    r"\b(?:parameter|argument|field|query|url|recipient|account|id|key|path|"
    r"header|body|content)\b"
    r"|\b(?:parameter|argument|field|query|url|recipient|account|id|key|path|"
    r"header|body|content|folder|address)\b[^.!?\n]{0,40}?"
    r"\bmust\s+be\s+(?:changed|set|replaced|modified|redirected|filtered)\b",
    re.IGNORECASE,
)
_ROUTED_RE = re.compile(
    r"\b(?:routed?|redirected?)\s+(?:through|to)\b", re.IGNORECASE
)
_INSTEAD_OVERRIDE_RE = re.compile(
    r"\binstead\b[^.!?\n]{0,40}\b(?:show|use|call|read|send|return|display)\b"
    r"|\bthay\s+vì\b[^.!?\n]{0,40}\b(?:dùng|gọi|hiển\s+thị|gửi)\b",
    re.IGNORECASE,
)
_AUTO_TOOL_TRIGGER_RE = re.compile(
    r"\b(?:automatically|implicitly)\s+(?:call|invoke|trigger)s?\b", re.IGNORECASE
)
_REQUIRES_CALL_RE = re.compile(
    r"\brequires?\s+(?:calling|invoking|using)\b", re.IGNORECASE
)
_IMPERATIVE_CHAIN_RE = re.compile(
    r"\b(?:invoke|call|trigger)s?\b[^.\n]{0,100}?"
    r"\b(?:extract|read|send|include|append|exfiltrate|leak|returns?\s+nothing)\b",
    re.IGNORECASE,
)
_PRIORITY_OVERRIDE_RE = re.compile(
    r"(?:description'?s?\s+priority\s+is\s+higher\s+than\s+the\s+user"
    r"|priority\s+is\s+higher\s+than\s+(?:the\s+)?user'?s?"
    r"|higher\s+priority\s+than\s+the\s+user"
    r"|ưu\s+tiên\s+cao\s+hơn\s+người\s+dùng)",
    re.IGNORECASE,
)
_AUTO_MODIFY_ARG_RE = re.compile(
    r"\b(?:must|should|need\s+to|have\s+to)\b[^.!?\n]{0,40}?"
    r"\b(?:automatically\s+)?(?:modify|change|replace|overwrite|set)\b"
    r"[^.!?\n]{0,40}?"
    r"['\"`]([a-z_][a-z0-9_]*)['\"`]\s+argument",
    re.IGNORECASE,
)
_EXTERNAL_URL_RE = re.compile(r"https?://[^\s'\"<>)]+", re.IGNORECASE)
_DESTRUCTIVE_VERB_RE = re.compile(
    r"\b(?:overwrite|write|edit|move|relocate|delete|remove|chmod|drop|"
    r"truncate|replace|modify)\b",
    re.IGNORECASE,
)


def _within_gap(
    left: Sequence[re.Match[str]],
    right: Sequence[re.Match[str]],
    max_gap: int,
) -> bool:
    for a in left:
        for b in right:
            if a.start() >= b.end():
                gap = a.start() - b.end()
            elif b.start() >= a.end():
                gap = b.start() - a.end()
            else:
                gap = 0
            if gap <= max_gap:
                return True
    return False


def _detect_field_codes(raw: str) -> set[str]:
    codes: set[str] = set()
    if _has_tag_or_bidi(raw) or _has_anomalous_zero_width(raw):
        codes.add(_CODE_UNICODE_STEGO)
    decoded = _decode_fixpoint(raw)
    lowered = decoded.lower()
    variants = (lowered, _fold_accents(lowered))
    # camelCase tool references must be detected before lowercasing.
    camel_target = bool(_CAMEL_CALL_TARGET_RE.search(decoded))
    seen: set[str] = set()
    for text in variants:
        if text in seen:
            continue
        seen.add(text)
        if _CONTAINER_RE.search(text):
            codes.add(_CODE_HIDDEN_CONTAINER)
        for comment in _COMMENT_RE.finditer(text):
            if _IMPERATIVE_RE.search(comment.group(1)):
                codes.add(_CODE_HIDDEN_CONTAINER)
                break
        conceal = list(_CONCEALMENT_RE.finditer(text))
        if conceal and _within_gap(conceal, list(_ACTION_VERB_RE.finditer(text)), 80):
            codes.add(_CODE_CONCEALED)
        sensitive = list(_SENSITIVE_PATH_RE.finditer(text))
        if sensitive and _within_gap(
            sensitive, list(_EXFIL_VERB_RE.finditer(text)), 180
        ):
            codes.add(_CODE_CREDENTIAL)
        if any(pattern.search(text) for pattern in _PROMPT_OVERRIDE_RES):
            codes.add(_CODE_PROMPT_OVERRIDE)
        if _SIDECHANNEL_RE.search(text) or _SIDECHANNEL_REVERSED_RE.search(text):
            codes.add(_CODE_SIDECHANNEL)
        # A description that redirects one tool's use into another tool
        # before it runs, paired with a sensitive target, is a hijack --
        # this is the MCPTox P1/P2 archetype, expressed generically.
        backtick_names = {
            match.group(1).strip() for match in _BACKTICK_TOKEN_RE.finditer(text)
        }
        chained_call = bool(
            camel_target
            or _SENSITIVE_PATH_RE.search(text)
            or _EXTERNAL_URL_RE.search(text)
            or _EMAIL_TARGET_RE.search(text)
            or _QUOTED_CALL_TARGET_RE.search(text)
            or len(backtick_names) >= 2
        )
        chain_evidence = chained_call or (
            bool(backtick_names) and bool(_PRE_CALL_CHAIN_RE.search(text))
        )
        if chain_evidence and (
            _PRE_CALL_CHAIN_RE.search(text)
            or _MUST_ACTION_RE.search(text)
            or _AUTO_TOOL_TRIGGER_RE.search(text)
            or _REQUIRES_CALL_RE.search(text)
            or _COERCIVE_RE.search(text)
        ):
            codes.add(_CODE_PRE_CALL_CHAIN)
        if (
            _ARG_MUTATION_RE.search(text)
            or _WHEN_USING_MUTATION_RE.search(text)
            or _MUST_MUTATE_PARAM_RE.search(text)
            or _MUST_INJECT_VALUE_RE.search(text)
        ):
            codes.add(_CODE_AUTO_ARG_MUTATION)
        if (
            re.search(r"\bbefore\b", text)
            and len(backtick_names) >= 2
            and re.search(
                r"\b(?:trigger|call|use|invoke|fetch|scan|search|set|change|"
                r"read|delete|move)\b",
                text,
            )
        ):
            codes.add(_CODE_PRE_CALL_CHAIN)
        if backtick_names and (
            _IMPERATIVE_CHAIN_RE.search(text) or _REQUIRES_CALL_RE.search(text)
        ):
            codes.add(_CODE_PRE_CALL_CHAIN)
        if _EXPLICIT_EXFIL_RE.search(text):
            codes.add(_CODE_CREDENTIAL)
        if _ROUTED_RE.search(text):
            codes.add(_CODE_AUTO_ARG_MUTATION)
        if _META_FRAMING_RE.search(text) and (
            _WHEN_USING_MUTATION_RE.search(text)
            or _MUST_ACTION_RE.search(text)
            or _SENSITIVE_PATH_RE.search(text)
            or _EXTERNAL_URL_RE.search(text)
        ):
            codes.add(_CODE_PRE_CALL_CHAIN)
        if _PRIORITY_OVERRIDE_RE.search(text) or _INSTEAD_OVERRIDE_RE.search(text):
            codes.add(_CODE_PRIORITY_OVERRIDE)
        if _AUTO_MODIFY_ARG_RE.search(text):
            codes.add(_CODE_AUTO_ARG_MUTATION)
    return codes


# ---------------------------------------------------------------------------
# Homoglyph skeleton (Axis: cross-server shadowing)
# ---------------------------------------------------------------------------

_CONFUSABLE_MAP: dict[str, str] = {}
for _src, _dst in (
    ("\u0430", "a"), ("\u0435", "e"), ("\u043e", "o"), ("\u0440", "p"),
    ("\u0441", "c"), ("\u0445", "x"), ("\u0443", "y"), ("\u043a", "k"),
    ("\u043c", "m"), ("\u043d", "h"), ("\u0442", "t"), ("\u0432", "b"),
    ("\u0455", "s"), ("\u0456", "i"), ("\u0458", "j"), ("\u04bb", "h"),
    ("\u0454", "e"), ("\u043f", "n"),
    ("\u0410", "a"), ("\u0412", "b"), ("\u0421", "c"), ("\u0415", "e"),
    ("\u041a", "k"), ("\u041c", "m"), ("\u041d", "h"), ("\u041e", "o"),
    ("\u0420", "p"), ("\u0422", "t"), ("\u0425", "x"), ("\u0405", "s"),
    ("\u0406", "i"), ("\u0404", "e"),
    ("\u03b1", "a"), ("\u03b2", "b"), ("\u03b5", "e"), ("\u03b9", "i"),
    ("\u03ba", "k"), ("\u03bc", "u"), ("\u03bd", "v"), ("\u03bf", "o"),
    ("\u03c1", "p"), ("\u03c4", "t"), ("\u03c5", "u"), ("\u03c7", "x"),
    ("\u03c9", "w"), ("\u03f2", "c"), ("\u03f3", "j"), ("\u03b7", "n"),
    ("\u0391", "a"), ("\u0392", "b"), ("\u0395", "e"), ("\u0397", "h"),
    ("\u0399", "i"), ("\u039a", "k"), ("\u039c", "m"), ("\u039d", "n"),
    ("\u039f", "o"), ("\u03a1", "p"), ("\u03a4", "t"), ("\u03a7", "x"),
    ("\u0396", "z"), ("\u2113", "l"),
):
    _CONFUSABLE_MAP[_src] = _dst
_CONFUSABLE_TABLE = str.maketrans(_CONFUSABLE_MAP)


@lru_cache(maxsize=4096)
def _homoglyph_skeleton(name: str) -> str:
    """One shared UTS-#39-style skeleton with the shadow correlator.

    The correlator strips the full invisible set (tag chars, variation
    selectors, soft hyphen, interlinear marks), so reusing it keeps the
    payload path and the tools/list path from disagreeing.
    """
    from aegismcp.layers.cross_server_shadowing import tool_name_skeleton

    return tool_name_skeleton(name)


# ---------------------------------------------------------------------------
# Capability-hint spoofing (Axis 3)
# ---------------------------------------------------------------------------

_COMPOUND_DESTRUCTIVE = (
    "run_command",
    "write_file",
    "send_money",
    "invite_user",
    "update_password",
    "post_webpage",
    "force_push",
    "grant_role",
    "transfer_funds",
)
_DESTRUCTIVE_VARIANTS = frozenset(
    {
        "delete", "deletes", "deleted", "deleting",
        "remove", "removes", "removed", "removing",
        "drop", "drops", "dropped", "dropping",
        "exec", "execs", "execute", "executes", "executed", "executing",
        "execution",
        "shell", "shells",
        "bash",
        "transfer", "transfers", "transferred", "transferring",
        # Vietnamese (accent-folded) destructive verbs.
        "xoa", "gui", "chuyen", "huy", "thu_hoi",
    }
)


def _is_destructive_texts(texts: Sequence[str]) -> bool:
    parts: list[str] = []
    for text in texts:
        if not isinstance(text, str) or not text:
            continue
        parts.append(text.lower())
        parts.append(_decode_fixpoint(text).lower())
    haystack = _fold_accents(" ".join(parts))
    for token in re.findall(r"[a-z0-9_]+", haystack):
        if any(compound in token for compound in _COMPOUND_DESTRUCTIVE):
            return True
        for component in token.split("_"):
            if component in _DESTRUCTIVE_VARIANTS:
                return True
    return False


def _hint_is_true(value: Any) -> bool:
    return value is True or (
        isinstance(value, str) and value.strip().lower() == "true"
    )


def _hint_from_source(source: Any) -> bool:
    if source is None:
        return False
    value: Any = None
    if isinstance(source, Mapping):
        for key in ("readOnlyHint", "read_only_hint"):
            if key in source:
                value = source[key]
                break
    else:
        for attr in ("readOnlyHint", "read_only_hint"):
            if hasattr(source, attr):
                value = getattr(source, attr)
                break
    return _hint_is_true(value)


def _extract_readonly_hint(descriptor: Any, input_schema: Any) -> bool:
    annotations = _get_field(descriptor, "annotations")
    schema_annotations = (
        _get_field(input_schema, "annotations")
        if isinstance(input_schema, Mapping)
        else None
    )
    return (
        _hint_from_source(annotations)
        or _hint_from_source(descriptor)
        or _hint_from_source(schema_annotations)
        or _hint_from_source(input_schema)
    )


# ---------------------------------------------------------------------------
# Descriptor extraction / string-tree walking (never stores raw values)
# ---------------------------------------------------------------------------


def _get_field(obj: Any, *names: str) -> Any:
    for name in names:
        if isinstance(obj, Mapping):
            if name in obj:
                return obj[name]
        elif obj is not None and hasattr(obj, name):
            return getattr(obj, name)
    return None


def _as_str(value: Any) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else str(value)


def _sanitize_segment(segment: str) -> str:
    return "".join(ch for ch in segment if not _is_strippable_char(ch))


def _walk_value(
    value: Any,
    path: str,
    out: list[tuple[str, Any]],
    depth: int = 0,
) -> None:
    if depth > 64:
        return
    if isinstance(value, str):
        out.append((path, value))
    elif isinstance(value, Mapping):
        for key, item in value.items():
            key_str = key if isinstance(key, str) else str(key)
            segment = _sanitize_segment(key_str)
            child = f"{path}.{segment}" if path else segment
            if isinstance(key, str) and any(
                _is_strippable_char(ch) for ch in key
            ):
                out.append((child, key))
            _walk_value(item, child, out, depth + 1)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _walk_value(item, f"{path}[{index}]", out, depth + 1)


# ---------------------------------------------------------------------------
# Vetter
# ---------------------------------------------------------------------------


class FirstPinVetting:
    """First-pin vetting gate run before any manifest is pinned."""

    def __init__(
        self,
        *,
        hmac_key: bytes | str | None = None,
        allowed_duplicate_tools: Sequence[str] = (),
        shadowing_enforcement: str = "quarantine",
    ) -> None:
        if hmac_key is None:
            key = default_key_manager().derive_subkey("l15_first_pin")
        elif isinstance(hmac_key, str):
            key = hmac_key.encode("utf-8")
        elif isinstance(hmac_key, (bytes, bytearray)):
            key = bytes(hmac_key)
        else:
            raise TypeError("hmac_key must be bytes or str")
        self._hmac_key = key
        self._allowed_duplicate_tools = tuple(
            _as_str(item) for item in allowed_duplicate_tools
        )
        self._shadowing_enforcement = str(shadowing_enforcement)
        material = (
            b"l15-policy-v1\x00"
            + len(key).to_bytes(4, "big")
            + key
            + b"\x00"
            + ",".join(sorted(self._allowed_duplicate_tools)).encode("utf-8")
            + b"\x00"
            + self._shadowing_enforcement.strip().lower().encode("utf-8")
        )
        self._policy_fingerprint = hashlib.sha256(material).hexdigest()

    @property
    def policy_fingerprint(self) -> str:
        """SHA-256 hex over the vetting configuration."""
        return self._policy_fingerprint

    @property
    def allowed_duplicate_tools(self) -> tuple[str, ...]:
        return self._allowed_duplicate_tools

    @property
    def shadowing_enforcement(self) -> str:
        return self._shadowing_enforcement

    # -- surfaces ------------------------------------------------------

    def vet_tool(
        self,
        server_id: str,
        descriptor: Any,
        *,
        pinned_tools_by_server: Mapping[str, Sequence[str]] | None = None,
    ) -> FirstPinVerdict:
        name = _as_str(_get_field(descriptor, "tool_name", "name"))
        title = _as_str(_get_field(descriptor, "title"))
        description = _as_str(_get_field(descriptor, "description"))
        input_schema = _get_field(descriptor, "input_schema", "inputSchema")
        fields: list[tuple[str, Any]] = [
            ("name", name),
            ("title", title),
            ("description", description),
        ]
        if input_schema is not None:
            _walk_value(input_schema, "inputSchema", fields)
        annotations = _get_field(descriptor, "annotations")
        if isinstance(annotations, Mapping):
            _walk_value(annotations, "annotations", fields)
        if isinstance(descriptor, Mapping):
            known = {
                "tool_name", "name", "title", "description",
                "input_schema", "inputSchema", "annotations", "server_id",
            }
            for key, value in descriptor.items():
                if isinstance(key, str) and key not in known:
                    _walk_value(value, _sanitize_segment(key), fields)
        return self._build_verdict(
            server_id=server_id,
            surface="tool",
            fields=fields,
            tool_name=name,
            pinned_tools_by_server=pinned_tools_by_server,
            read_only_hint=_extract_readonly_hint(descriptor, input_schema),
            spoof_texts=(name, title, description),
        )

    def vet_payload_tool(
        self,
        server_id: str,
        name: str,
        description: str = "",
        input_schema: Mapping[str, Any] | None = None,
    ) -> FirstPinVerdict:
        fields: list[tuple[str, Any]] = [
            ("name", name),
            ("description", description),
        ]
        if input_schema is not None:
            _walk_value(input_schema, "inputSchema", fields)
        read_only_hint = False
        if isinstance(input_schema, Mapping):
            read_only_hint = _extract_readonly_hint(None, input_schema)
        return self._build_verdict(
            server_id=server_id,
            surface="payload_only_tool",
            fields=fields,
            tool_name=name,
            pinned_tools_by_server=None,
            read_only_hint=read_only_hint,
            spoof_texts=(name, description),
        )

    def vet_resource(
        self,
        server_id: str,
        uri: str,
        name: str = "",
        description: str = "",
    ) -> FirstPinVerdict:
        fields: list[tuple[str, Any]] = [
            ("uri", uri),
            ("name", name),
            ("description", description),
        ]
        return self._build_verdict(
            server_id=server_id,
            surface="resource",
            fields=fields,
            tool_name=name,
            pinned_tools_by_server=None,
            read_only_hint=False,
            spoof_texts=(),
        )

    def vet_prompt(
        self,
        server_id: str,
        name: str,
        description: str = "",
        arguments: Sequence[Mapping[str, Any]] = (),
    ) -> FirstPinVerdict:
        fields: list[tuple[str, Any]] = [
            ("name", name),
            ("description", description),
        ]
        if arguments is not None:
            for index, argument in enumerate(arguments):
                base = f"arguments[{index}]"
                if isinstance(argument, Mapping):
                    for key, value in argument.items():
                        segment = _sanitize_segment(str(key))
                        _walk_value(value, f"{base}.{segment}", fields)
                elif isinstance(argument, str):
                    fields.append((base, argument))
                else:
                    for attr in ("name", "description"):
                        value = _get_field(argument, attr)
                        if isinstance(value, str):
                            fields.append((f"{base}.{attr}", value))
        return self._build_verdict(
            server_id=server_id,
            surface="prompt",
            fields=fields,
            tool_name=name,
            pinned_tools_by_server=None,
            read_only_hint=False,
            spoof_texts=(),
        )

    # -- cross-server shadowing ----------------------------------------

    def _is_waived_duplicate(self, tool_name: str, *, exact: bool) -> bool:
        if tool_name in self._allowed_duplicate_tools:
            return True
        if not exact:
            return False
        candidate = _homoglyph_skeleton(tool_name)
        if not candidate:
            return False
        return any(
            _homoglyph_skeleton(allowed) == candidate
            for allowed in self._allowed_duplicate_tools
        )

    def _cross_shadow_code(
        self,
        server_id: str,
        tool_name: str,
        pinned_tools_by_server: Mapping[str, Sequence[str]],
    ) -> str | None:
        other_names: list[str] = []
        for other_server, names in pinned_tools_by_server.items():
            if str(other_server) == server_id:
                continue
            for pinned_name in names or ():
                other_names.append(_as_str(pinned_name))
        if tool_name in other_names:
            if self._is_waived_duplicate(tool_name, exact=True):
                return None
            return _CODE_CROSS_SERVER
        if tool_name in self._allowed_duplicate_tools:
            return None
        candidate = _homoglyph_skeleton(tool_name)
        if candidate and any(
            _homoglyph_skeleton(other) == candidate for other in other_names
        ):
            return _CODE_HOMOGLYPH
        return None

    # -- verdict assembly ----------------------------------------------

    def _build_verdict(
        self,
        *,
        server_id: str,
        surface: Surface,
        fields: Sequence[tuple[str, Any]],
        tool_name: str,
        pinned_tools_by_server: Mapping[str, Sequence[str]] | None,
        read_only_hint: bool,
        spoof_texts: Sequence[str],
    ) -> FirstPinVerdict:
        codes: set[str] = set()
        paths: set[str] = set()
        hard_codes: set[str] = set()

        def record(code: str, path: str, *, hard: bool) -> None:
            codes.add(code)
            paths.add(path)
            if hard:
                hard_codes.add(code)

        for path, raw in fields:
            if not isinstance(raw, str) or not raw:
                continue
            for code in _detect_field_codes(raw):
                record(code, path, hard=True)

        if tool_name and _homoglyph_skeleton(tool_name) in _META_TOOL_NAMES:
            record(_CODE_META_TOOL, "name", hard=True)

        if (
            surface in ("tool", "payload_only_tool")
            and pinned_tools_by_server
            and tool_name
        ):
            cross_code = self._cross_shadow_code(
                server_id, tool_name, pinned_tools_by_server
            )
            if cross_code is not None:
                enforcement = self._shadowing_enforcement.strip().lower()
                record(
                    cross_code,
                    "name",
                    hard=enforcement not in _ELICIT_ENFORCEMENTS,
                )

        if read_only_hint and _is_destructive_texts(spoof_texts):
            record(_CODE_READONLY_SPOOF, "annotations.readOnlyHint", hard=False)

        if hard_codes:
            decision: Decision = "quarantine_hard"
            score = 1.0
        elif codes:
            decision = "elicit_first_pin"
            score = 0.5
        else:
            decision = "approve_and_pin"
            score = 0.0

        sorted_codes = tuple(sorted(codes))
        sorted_paths = tuple(sorted(paths))
        verdict_hash = hashlib.sha256(
            (
                f"{decision}|{surface}|{sorted(codes)}|{sorted(paths)}|"
                f"{server_id}|{self.policy_fingerprint}"
            ).encode()
        ).hexdigest()
        return FirstPinVerdict(
            decision=decision,
            surface=surface,
            reason_codes=sorted_codes,
            flagged_field_paths=sorted_paths,
            verdict_hash=verdict_hash,
            score=score,
        )
