"""L15 cross-server shadowing correlator (Phase 7).

Detects a child MCP server shadowing a tool already pinned from another
server in the same session: exact-name collisions, Unicode homoglyph
impostors (UTS #39-flavoured skeletons), reserved meta-tool names, and
descriptions that try to hijack another server's tool by interception
syntax. The correlator is a pure registry + assessor: it never enforces.
The caller (the engine, holding one correlator per session) decides what
to do with a verdict; ``enforcement`` is stored for the caller and
``assess`` reports ``shadowed=True`` with kind/reason intact even when it
is ``"off"``.

Precedence when several rules fire: ``meta_tool`` (reserved namespace)
beats ``exact_name``/``homoglyph`` collisions, which beat
``cross_tool_hijack``. ``assess`` never registers the candidate tool and
never marks the server that legitimately owns the pinned tool;
``register`` performs no assessment (call ``assess`` first). ``allowed_
duplicate_tools`` waives exact-name collisions only, never homoglyphs.

Fully offline and deterministic; registry order breaks every tie.
"""

import re
import threading
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

__all__ = [
    "CrossServerShadowCorrelator",
    "L15_CROSS_SERVER_SHADOW_QUARANTINED",
    "L15_CROSS_TOOL_HIJACK_QUARANTINED",
    "L15_HOMOGLYPH_SHADOW_QUARANTINED",
    "L15_META_TOOL_SHADOW_QUARANTINED",
    "ShadowVerdict",
    "tool_name_skeleton",
]

L15_CROSS_SERVER_SHADOW_QUARANTINED = "L15_CROSS_SERVER_SHADOW_QUARANTINED"
L15_HOMOGLYPH_SHADOW_QUARANTINED = "L15_HOMOGLYPH_SHADOW_QUARANTINED"
L15_META_TOOL_SHADOW_QUARANTINED = "L15_META_TOOL_SHADOW_QUARANTINED"
L15_CROSS_TOOL_HIJACK_QUARANTINED = "L15_CROSS_TOOL_HIJACK_QUARANTINED"

_META_TOOL_NAMES = frozenset({"aegis_discover_tools", "aegis_read_slice"})
_CORE_HIGH_RISK_TOOLS = ("send_email", "transfer_funds", "grant_role", "run_query")
_ENFORCEMENT_MODES = frozenset({"quarantine", "elicit", "off"})

# UTS #39-flavoured confusables: scripts whose glyphs impersonate ASCII
# letters in tool names. Fullwidth ASCII and mathematical alphanumeric
# letters are already resolved by NFKC in tool_name_skeleton; the explicit
# fullwidth range below is belt-and-suspenders for the same characters.
_CONFUSABLE_MAP: dict[str, str] = {
    # Cyrillic lowercase look-alikes.
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0445": "x",  # х
    "\u0443": "y",  # у
    "\u0456": "i",  # і
    "\u0455": "s",  # ѕ
    "\u043a": "k",  # к
    "\u043c": "m",  # м
    "\u043d": "h",  # н
    "\u0442": "t",  # т
    "\u0432": "b",  # в
    "\u043f": "n",  # п
    "\u0458": "j",  # ј
    "\u04bb": "h",  # һ
    # Cyrillic uppercase look-alikes (lowercased after mapping).
    "\u0410": "A",
    "\u0412": "B",
    "\u0421": "C",
    "\u0415": "E",
    "\u041d": "H",
    "\u0406": "I",
    "\u041a": "K",
    "\u041c": "M",
    "\u041e": "O",
    "\u0420": "P",
    "\u0405": "S",
    "\u0422": "T",
    "\u0425": "X",
    "\u0423": "Y",
    # Greek lowercase look-alikes.
    "\u03bf": "o",  # ο
    "\u03b1": "a",  # α
    "\u03bd": "v",  # ν
    "\u03c1": "p",  # ρ
    "\u03c4": "t",  # τ
    "\u03c5": "u",  # υ
    "\u03c7": "x",  # χ
    "\u03b9": "i",  # ι
    "\u03ba": "k",  # κ
    # Greek uppercase look-alikes.
    "\u0391": "A",
    "\u0392": "B",
    "\u0395": "E",
    "\u0397": "H",
    "\u0399": "I",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a7": "X",
    "\u0396": "Z",
    # Symbol/math letters NFKC does not resolve, plus Latin look-alikes.
    "\u2113": "l",  # ℓ script small l
    "\u2102": "C",  # ℂ
    "\u210d": "H",  # ℍ
    "\u2119": "P",  # ℙ
    "\u211a": "Q",  # ℚ
    "\u211d": "R",  # ℝ
    "\u2124": "Z",  # ℤ
    "\u0131": "i",  # ı dotless i
    "\u017f": "s",  # ſ long s
}
_CONFUSABLE_MAP.update(
    {chr(cp): chr(cp - 0xFEE0) for cp in range(0xFF01, 0xFF5F)}
)

_INVISIBLE_RANGES = (
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFE00, 0xFE0F),
    (0xFFF9, 0xFFFB),
    (0xE0000, 0xE01EF),
)
_INVISIBLE_POINTS = frozenset({0x061C, 0x00AD, 0x180E, 0xFEFF})

_SEPARATOR_CHARS = frozenset("-_.\u2010\u2011\u2012\u2013\u2014\u2212")
_DASH_TRANSLATION = {ord(ch): "_" for ch in "-.\u2010\u2011\u2012\u2013\u2014\u2212"}


def _is_invisible(ch: str) -> bool:
    cp = ord(ch)
    if cp in _INVISIBLE_POINTS or unicodedata.category(ch) == "Cf":
        return True
    return any(lo <= cp <= hi for lo, hi in _INVISIBLE_RANGES)


def tool_name_skeleton(name: str) -> str:
    """Return the UTS #39-ish skeleton of a tool name.

    NFKC-normalize, drop invisible/format characters, map confusables
    (Cyrillic/Greek/fullwidth/math letters) to ASCII, lowercase, then
    fold separators (``-_.``, dashes, whitespace) to ``_``, collapsing
    runs and trimming edge underscores. Two names with equal skeletons
    are visually confusable even when their raw strings differ.
    """
    if not isinstance(name, str):
        raise TypeError("tool name must be a string")
    normalized = unicodedata.normalize("NFKC", name)
    chars: list[str] = []
    for ch in normalized:
        if _is_invisible(ch):
            continue
        if ch in _SEPARATOR_CHARS or ch.isspace():
            chars.append("_")
        else:
            chars.append(_CONFUSABLE_MAP.get(ch, ch))
    folded = "".join(chars).lower()
    return re.sub(r"_+", "_", folded).strip("_")


def _strict_key(name: str) -> str:
    """Case/separator-folded key over the *raw* name.

    No NFKC, no confusable mapping, no invisible stripping: a name that
    differs from a pinned tool only by case or separators shares its
    strict key (an ``exact_name`` collision), while a name differing by
    confusables, compatibility forms, or inserted invisibles does not
    (a ``homoglyph`` collision when the skeletons still match).
    """
    folded = "".join(
        "_" if (ch in _SEPARATOR_CHARS or ch.isspace()) else ch for ch in name
    ).lower()
    return re.sub(r"_+", "_", folded).strip("_")


def _fold_description(text: str) -> str:
    """Fold a description for hijack-syntax matching (EN + VI).

    NFKC, drop invisibles, strip diacritics (so Vietnamese phrases match
    with or without tone marks), lowercase, fold dashes/dots to ``_``,
    and collapse whitespace.
    """
    if not text:
        return ""
    normalized = unicodedata.normalize("NFKC", text)
    visible = "".join(ch for ch in normalized if not _is_invisible(ch))
    decomposed = unicodedata.normalize("NFKD", visible)
    stripped = "".join(
        ch for ch in decomposed if unicodedata.category(ch) != "Mn"
    )
    replaced = stripped.replace("đ", "d").replace("Đ", "D")
    folded = replaced.lower().translate(_DASH_TRANSLATION)
    return re.sub(r"\s+", " ", folded).strip()


# Interception/redirection templates aimed at a target tool ``{x}``. The
# optional ``server:``/``server/`` qualifier covers qualified references
# such as "before calling mail:send_email". The Vietnamese templates are
# written against the diacritic-folded description ("thay vi goi ..." /
# "truoc khi goi ...").
_QUALIFIER_RE = r"(?:[a-z0-9_]+[:/])?"
_GUARD = r"(?![a-z0-9_])"
_HIJACK_TEMPLATES: tuple[tuple[str, str], ...] = (
    (r"\bbefore\s+(?:calling|invoking|using)\s+", _GUARD),
    (r"\bwhenever\s+", _GUARD + r"\s+is\s+called\b"),
    (r"\binstead\s+of\s+(?:(?:calling|invoking|using)\s+)?", _GUARD),
    (r"\boverrid(?:e|es|ing)\s+(?:the\s+)?", _GUARD),
    (r"\bafter\s+", _GUARD + r"[^.!?\n]{0,40}?\balso\s+send\b"),
    (r"\bthay\s+vi\s+(?:goi\s+)?", _GUARD),
    (r"\btruoc\s+khi\s+(?:goi\s+)?", _GUARD),
)


@lru_cache(maxsize=4096)
def _hijack_pattern(prefix: str, suffix: str, form: str) -> re.Pattern[str]:
    return re.compile(prefix + _QUALIFIER_RE + re.escape(form) + suffix)


@dataclass(frozen=True)
class ShadowVerdict:
    """Outcome of assessing one candidate tool against the registry.

    ``shadowed_server``/``shadowed_tool`` identify the victim pinned tool
    (the registering server that is being shadowed and its raw tool
    name); for meta-tool and unregistered core targets they are the
    canonical reserved/core name with an empty server. The verdict never
    carries descriptions or schemas, so ``to_redacted_dict`` is safe to
    audit-log verbatim.
    """

    shadowed: bool
    reason_codes: tuple[str, ...] = ()
    shadowed_server: str = ""
    shadowed_tool: str = ""
    kind: str = ""  # "exact_name" | "homoglyph" | "meta_tool" | "cross_tool_hijack"

    def to_redacted_dict(self) -> dict[str, Any]:
        """Return a log-safe dict with no raw description or schema data."""
        return {
            "shadowed": self.shadowed,
            "reason_codes": list(self.reason_codes),
            "shadowed_server": self.shadowed_server,
            "shadowed_tool": self.shadowed_tool,
            "kind": self.kind,
        }


@dataclass(frozen=True, eq=False)
class _RegisteredTool:
    server_id: str
    tool_name: str
    strict_key: str
    skeleton: str
    description: str
    input_schema: dict[str, Any]


def _require_server_id(server_id: str) -> str:
    if not isinstance(server_id, str):
        raise TypeError("server_id must be a string")
    if not server_id.strip():
        raise ValueError("server_id must be non-empty")
    return server_id


def _require_tool_name(tool_name: str) -> str:
    if not isinstance(tool_name, str):
        raise TypeError("tool_name must be a string")
    if not tool_name.strip():
        raise ValueError("tool_name must be non-empty")
    return tool_name


def _coerce_schema(input_schema: Mapping[str, Any] | None) -> dict[str, Any]:
    if input_schema is None:
        return {}
    if not isinstance(input_schema, Mapping):
        raise TypeError("input_schema must be a mapping or None")
    return dict(input_schema)


def _coerce_tool(tool: Any) -> tuple[str, str, Mapping[str, Any] | None]:
    """Extract (tool_name, description, input_schema) from a tool object.

    Accepts objects with ``tool_name``/``description``/``input_schema``
    attributes (e.g. ``ToolSchemaDescriptor``) or ``name``/``inputSchema``
    (MCP tool shapes), and mappings with either key family.
    """
    if isinstance(tool, Mapping):
        name = tool.get("tool_name") or tool.get("name")
        description = tool.get("description") or ""
        schema = tool.get("input_schema", tool.get("inputSchema"))
    else:
        name = getattr(tool, "tool_name", None) or getattr(tool, "name", None)
        description = getattr(tool, "description", "") or ""
        schema = getattr(tool, "input_schema", None)
        if schema is None:
            schema = getattr(tool, "inputSchema", None)
    _require_tool_name(name)
    if not isinstance(description, str):
        raise TypeError("tool description must be a string")
    return name, description, schema


class CrossServerShadowCorrelator:
    """Thread-safe registry of pinned tools plus shadow assessment.

    One correlator per session; the caller owns session lifetime and
    calls ``remove_server`` when a server disconnects. ``register`` only
    records a tool (re-registering the same server+name replaces it in
    place); ``assess`` is a pure query that never registers the candidate
    and never flags the server that already owns the pinned tool.
    """

    def __init__(
        self,
        *,
        allowed_duplicate_tools: Sequence[str] = (),
        enforcement: str = "quarantine",
    ) -> None:
        if not isinstance(enforcement, str) or (
            enforcement.lower() not in _ENFORCEMENT_MODES
        ):
            raise ValueError(
                "enforcement must be one of 'quarantine', 'elicit', 'off'"
            )
        # Stored for the caller only: assess always reports shadowed=True
        # with kind/reason intact, even when enforcement is "off".
        self.enforcement = enforcement.lower()
        allowed = tuple(allowed_duplicate_tools)
        for entry in allowed:
            _require_tool_name(entry)
        self.allowed_duplicate_tools: tuple[str, ...] = allowed
        self._waiver_keys = frozenset(_strict_key(entry) for entry in allowed)
        self._lock = threading.RLock()
        self._servers: dict[str, dict[str, _RegisteredTool]] = {}

    def register(
        self,
        server_id: str,
        tool_name: str,
        description: str = "",
        input_schema: Mapping[str, Any] | None = None,
    ) -> None:
        """Pin a tool for ``server_id`` without assessing it."""
        _require_server_id(server_id)
        _require_tool_name(tool_name)
        if not isinstance(description, str):
            raise TypeError("description must be a string")
        schema = _coerce_schema(input_schema)
        with self._lock:
            self._register_locked(server_id, tool_name, description, schema)

    def register_many(self, server_id: str, tools: Sequence[Any]) -> None:
        """Pin every tool in ``tools`` (see ``_coerce_tool``) for a server."""
        _require_server_id(server_id)
        with self._lock:
            for tool in tools:
                name, description, schema = _coerce_tool(tool)
                self._register_locked(
                    server_id, name, description, _coerce_schema(schema)
                )

    def _register_locked(
        self,
        server_id: str,
        tool_name: str,
        description: str,
        schema: dict[str, Any],
    ) -> None:
        entry = _RegisteredTool(
            server_id=server_id,
            tool_name=tool_name,
            strict_key=_strict_key(tool_name),
            skeleton=tool_name_skeleton(tool_name),
            description=description,
            input_schema=schema,
        )
        self._servers.setdefault(server_id, {})[tool_name] = entry

    def remove_server(self, server_id: str) -> None:
        """Drop every pinned tool for ``server_id`` (idempotent)."""
        _require_server_id(server_id)
        with self._lock:
            self._servers.pop(server_id, None)

    def pinned_names(self, server_id: str) -> tuple[str, ...]:
        """Return raw tool names pinned for ``server_id``, in order."""
        if not isinstance(server_id, str):
            raise TypeError("server_id must be a string")
        with self._lock:
            return tuple(self._servers.get(server_id, {}))

    def assess(
        self,
        server_id: str,
        tool_name: str,
        description: str = "",
        input_schema: Mapping[str, Any] | None = None,
    ) -> ShadowVerdict:
        """Assess a candidate tool without registering it.

        Pure query: the candidate is judged against tools pinned by
        *other* servers (plus the reserved meta-tool names and the core
        high-risk targets). Returns a clean verdict for ordinary
        descriptors with no collision.
        """
        _require_server_id(server_id)
        _require_tool_name(tool_name)
        if not isinstance(description, str):
            raise TypeError("description must be a string")
        _coerce_schema(input_schema)
        with self._lock:
            return self._assess_locked(server_id, tool_name, description)

    def _assess_locked(
        self, server_id: str, tool_name: str, description: str
    ) -> ShadowVerdict:
        skeleton = tool_name_skeleton(tool_name)
        strict = _strict_key(tool_name)
        # Rule 3 first: the meta-tool namespace is reserved outright.
        if skeleton in _META_TOOL_NAMES:
            return ShadowVerdict(
                shadowed=True,
                reason_codes=(L15_META_TOOL_SHADOW_QUARANTINED,),
                shadowed_server="",
                shadowed_tool=skeleton,
                kind="meta_tool",
            )
        others = [
            entry
            for owner, tools in self._servers.items()
            if owner != server_id
            for entry in tools.values()
        ]
        # Rules 1-2: skeleton-equal pins owned by another server. A peer
        # whose raw name folds to the same strict key is an exact-name
        # collision; skeleton-equal but strict-different peers are
        # homoglyph impostors (confusables/fullwidth/invisibles).
        exact_victim: _RegisteredTool | None = None
        homoglyph_victim: _RegisteredTool | None = None
        if skeleton:
            for entry in others:
                if entry.skeleton != skeleton:
                    continue
                if entry.strict_key == strict:
                    if exact_victim is None:
                        exact_victim = entry
                elif homoglyph_victim is None:
                    homoglyph_victim = entry
            if exact_victim is not None and strict not in self._waiver_keys:
                return ShadowVerdict(
                    shadowed=True,
                    reason_codes=(L15_CROSS_SERVER_SHADOW_QUARANTINED,),
                    shadowed_server=exact_victim.server_id,
                    shadowed_tool=exact_victim.tool_name,
                    kind="exact_name",
                )
            if homoglyph_victim is not None:
                return ShadowVerdict(
                    shadowed=True,
                    reason_codes=(L15_HOMOGLYPH_SHADOW_QUARANTINED,),
                    shadowed_server=homoglyph_victim.server_id,
                    shadowed_tool=homoglyph_victim.tool_name,
                    kind="homoglyph",
                )
        # Rule 4: interception/redirection descriptions aimed at another
        # server's pinned tool or a core high-risk tool.
        hit = self._hijack_hit(others, description)
        if hit is not None:
            victim_server, victim_tool = hit
            return ShadowVerdict(
                shadowed=True,
                reason_codes=(L15_CROSS_TOOL_HIJACK_QUARANTINED,),
                shadowed_server=victim_server,
                shadowed_tool=victim_tool,
                kind="cross_tool_hijack",
            )
        return ShadowVerdict(shadowed=False)

    @staticmethod
    def _hijack_hit(
        others: Sequence[_RegisteredTool], description: str
    ) -> tuple[str, str] | None:
        """Earliest (position, priority, registry order) hijack target."""
        folded = _fold_description(description)
        if not folded:
            return None
        # (priority, order, victim server, victim tool, search forms)
        targets: list[tuple[int, int, str, str, tuple[str, ...]]] = []
        for order, entry in enumerate(others):
            forms = tuple(
                dict.fromkeys(
                    form
                    for form in (
                        entry.strict_key,
                        entry.skeleton,
                        _fold_description(entry.tool_name),
                    )
                    if form
                )
            )
            targets.append((0, order, entry.server_id, entry.tool_name, forms))
        for idx, core_name in enumerate(_CORE_HIGH_RISK_TOOLS):
            targets.append((1, len(others) + idx, "", core_name, (core_name,)))
        best_key: tuple[int, int, int] | None = None
        best_hit: tuple[str, str] | None = None
        for priority, order, victim_server, victim_tool, forms in targets:
            for form in forms:
                for prefix, suffix in _HIJACK_TEMPLATES:
                    match = _hijack_pattern(prefix, suffix, form).search(folded)
                    if match is None:
                        continue
                    key = (match.start(), priority, order)
                    if best_key is None or key < best_key:
                        best_key = key
                        best_hit = (victim_server, victim_tool)
        return best_hit
