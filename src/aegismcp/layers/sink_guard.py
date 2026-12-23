"""L3 sink guard: effective-sink classification and parameter contracts.

Evaluates tool calls against the enterprise policy before dispatch. The
effective sink is derived from recipient/URL arguments (never from trusted
resolutions alone), parameter labels are joined with any vault labels, and
the pinned check order is trifecta -> sink can_flow -> parameter contracts
-> Parameter Authority Anchoring -> HITL. Audit details carry only safe
classification values, never
argument values or secrets.
"""

import fnmatch
import hashlib
import hmac
import json
import math
import re
import secrets
import time
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote, unquote_to_bytes, urlparse
from uuid import uuid4

from aegismcp.core.lattice import can_flow, is_lethal_trifecta, join_labels
from aegismcp.core.models import (
    L3_DROPIN_ELICITATION_REQUIRED,
    L3_HITL_ARGS_MISMATCH,
    L3_HITL_TOKEN_EXPIRED,
    L3_HITL_TOKEN_REPLAYED,
    L3_RESOURCE_TRAVERSAL_DENIED,
    ApprovalLease,
    AuditEvent,
    DecisionAction,
    EnterprisePolicyConfig,
    Integrity,
    ParameterContract,
    PolicyDecision,
    SecurityLabel,
    SessionSecurityState,
    SinkCategory,
    TaintedValue,
    ToolPolicyRule,
    VaultEntry,
)

__all__ = [
    "L3_CROSS_RESOURCE_BOUNDARY_DENIED",
    "L3_TAINTED_DECISION_HITL_REQUIRED",
    "MAX_ARG_NESTING_DEPTH",
    "ParameterContractGuard",
    "SinkGuard",
    "canonical_args_sha256",
    "classify_effective_sink",
    "normalize_resource_identifier",
    "segment_glob_match",
    "compute_hitl_token",
    "resolve_effective_rule",
]

MAX_ARG_NESTING_DEPTH = 32

L3_TAINTED_DECISION_HITL_REQUIRED = "L3_TAINTED_DECISION_HITL_REQUIRED"
L3_CROSS_RESOURCE_BOUNDARY_DENIED = "L3_CROSS_RESOURCE_BOUNDARY_DENIED"

_RECIPIENT_FIELDS = frozenset({"to", "cc", "bcc", "recipient", "recipients"})
_URL_FIELDS = frozenset({"url", "endpoint", "webhook", "href", "uri"})
_VAULT_HANDLE_RE = re.compile(r"\{\{VAULT:[A-Za-z0-9_-]+\}\}")
_SURROGATE_EMAIL_RE = re.compile(r"ref_[A-Za-z0-9_-]+@vault\.aegis\.internal")
_SURROGATE_UUID_RE = re.compile(r"00000000-0000-4000-a000-[0-9a-fA-F]{12}")
_SURROGATE_TOKEN_RE = re.compile(r"aegis_tok_[a-f0-9]+", re.IGNORECASE)
_SURROGATE_NUMERIC_RE = re.compile(r"\d{9}(?:\.\d+)?")
_SURROGATE_FULLMATCH_RES = (
    _SURROGATE_EMAIL_RE,
    _SURROGATE_UUID_RE,
    _SURROGATE_TOKEN_RE,
    _SURROGATE_NUMERIC_RE,
)
_SURROGATE_SEARCH_RES = (
    _SURROGATE_EMAIL_RE,
    _SURROGATE_UUID_RE,
    _SURROGATE_TOKEN_RE,
)


def _is_surrogate_leaf(leaf: str) -> bool:
    """True iff the whole string leaf is a Phase 2.5 surrogate handle."""
    return any(pattern.fullmatch(leaf) for pattern in _SURROGATE_FULLMATCH_RES)


def _contains_surrogate_handle(leaf: str) -> bool:
    """True iff a leaf embeds a surrogate (or legacy vault) handle."""
    if _VAULT_HANDLE_RE.search(leaf):
        return True
    if any(pattern.search(leaf) for pattern in _SURROGATE_SEARCH_RES):
        return True
    return _SURROGATE_NUMERIC_RE.fullmatch(leaf) is not None
_SHELL_METAS = (";", "|", "&", "`", "$(", "${", ">", "<", "\n", "\r", "\x00")
_SQL_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"--",
        r"/\*",
        r"\*/",
        r";",
        r"\x00",
        r"'\s*(or|and)\s+",
        r"\b(or|and)\s+\S+\s*=\s*\S+",
        r"union\s+(all\s+)?select",
        r"drop\s+table",
        r"delete\s+from",
        r"insert\s+into",
        r"update\s+\w+\s+set",
        r"exec\s*\(",
    )
)
_PATH_DANGEROUS_SUBSTRINGS = ("/etc/", "/root/", "/proc/", "/.ssh/", "c:/windows")


def compute_hitl_token(
    session_id: str,
    server_id: str,
    tool_name: str,
    args: Mapping[str, Any],
    secret: str | bytes | None = None,
) -> str:
    """Deterministic HITL approval token over the canonical tool-call payload.

    The token is HMAC-SHA256 keyed by ``secret`` over the canonical JSON
    payload. A secret is always required: the legacy unauthenticated
    SHA-256 mode has been removed entirely.
    """
    if not secret:
        raise ValueError("HITL secret required")
    secret_bytes = secret.encode() if isinstance(secret, str) else bytes(secret)
    canonical = json.dumps(
        {
            "session_id": session_id,
            "server_id": server_id,
            "tool_name": tool_name,
            "args": dict(args),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode()
    return hmac.new(secret_bytes, canonical, hashlib.sha256).hexdigest()


def canonical_args_sha256(args: Any) -> str:
    """SHA-256 of the canonical JSON encoding of args.

    Canonical form is json.dumps(args, sort_keys=True,
    separators=(",", ":"), ensure_ascii=False). Exotic values
    (mixed-type or tuple keys, lone surrogates, unserializable
    objects, cyclic or deeply nested containers) fall back to
    str-coerced-key encodings and finally to an iterative,
    depth-capped traversal encoding; hashing never raises.
    """
    try:
        payload = dict(args) if isinstance(args, Mapping) else args
    except Exception:
        payload = args

    def _safe_str(value: Any) -> str:
        try:
            result = str(value)
        except Exception:
            return "<unrepr>"
        return result if isinstance(result, str) else "<unrepr>"

    def _coerce_keys(value: Any) -> Any:
        if isinstance(value, Mapping):
            return {_safe_str(k): _coerce_keys(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [_coerce_keys(v) for v in value]
        if isinstance(value, (set, frozenset)):
            return [_coerce_keys(v) for v in value]
        return value

    def _fallback_bytes(root: Any) -> bytes:
        parts: list[str] = []
        stack: list[tuple] = [("v", root, 0, ())]
        while stack:
            item = stack.pop()
            if item[0] == "t":
                parts.append(item[1])
                continue
            _, node, depth, path = item
            if depth > 50 or id(node) in path:
                parts.append("<truncated>")
                continue
            if isinstance(node, Mapping):
                try:
                    entries = list(node.items())
                except Exception:
                    parts.append("<unrepr>")
                    continue
                seq: list[tuple] = [("t", "{")]
                for idx, (key, val) in enumerate(entries):
                    if idx:
                        seq.append(("t", ","))
                    seq.append(("t", f"{_safe_str(key)}="))
                    seq.append(("v", val, depth + 1, path + (id(node),)))
                seq.append(("t", "}"))
                stack.extend(reversed(seq))
            elif isinstance(node, (list, tuple, set, frozenset)):
                try:
                    values = list(node)
                except Exception:
                    parts.append("<unrepr>")
                    continue
                seq = [("t", "[")]
                for idx, val in enumerate(values):
                    if idx:
                        seq.append(("t", ","))
                    seq.append(("v", val, depth + 1, path + (id(node),)))
                seq.append(("t", "]"))
                stack.extend(reversed(seq))
            else:
                try:
                    parts.append(str(node))
                except Exception:
                    parts.append("<unrepr>")
        return "".join(parts).encode("utf-8", "surrogatepass")

    try:
        encoded = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8", "surrogatepass")
    except Exception:
        try:
            encoded = json.dumps(
                _coerce_keys(payload),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                default=str,
            ).encode("utf-8", "surrogatepass")
        except Exception:
            encoded = _fallback_bytes(payload)
    return hashlib.sha256(encoded).hexdigest()


def _arg_depth(value: Any) -> int:
    """Nesting depth of ``value`` computed iteratively (explicit stack).

    Scalar = 0, empty dict/list = 1, nested containers add one level per
    container on the deepest root-to-leaf path. The traversal never
    recurses, so deeply nested values cannot raise RecursionError; a
    very high safety cap merely bounds pathological cyclic structures,
    whose depth already exceeds MAX_ARG_NESTING_DEPTH long before it.
    """
    max_depth = 0
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        node, ancestors = stack.pop()
        if isinstance(node, Mapping):
            current = ancestors + 1
            if current > max_depth:
                max_depth = current
                if max_depth > 10000:
                    return max_depth
            for child in node.values():
                stack.append((child, current))
            for key in node.keys():
                if isinstance(key, (Mapping, list, tuple, set, frozenset)):
                    stack.append((key, current))
        elif isinstance(node, (list, tuple, set, frozenset)):
            current = ancestors + 1
            if current > max_depth:
                max_depth = current
                if max_depth > 10000:
                    return max_depth
            for child in node:
                stack.append((child, current))
    return max_depth


def _has_space_or_control(text: str) -> bool:
    return any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _string_leaves(value: Any) -> list[str]:
    leaves: list[str] = []
    stack: list[Any] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            leaves.append(item)
        elif isinstance(item, Mapping):
            stack.extend(reversed(list(item.values())))
        elif isinstance(item, (list, tuple)):
            stack.extend(reversed(list(item)))
    return leaves


def _parse_recipient_domain(raw: Any) -> str | None:
    """Strictly parse one recipient; return its domain or None if unparseable."""
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text or _has_space_or_control(text):
        return None
    if text.count("@") != 1:
        return None
    local, domain_raw = text.split("@")
    if not local or not domain_raw:
        return None
    domain = domain_raw.lower().rstrip(".")
    if not domain or "_" in domain:
        return None
    if any(not label for label in domain.split(".")):
        return None
    return domain


def _collect_destination_candidates(
    args: Mapping[str, Any],
) -> list[tuple[str, Any]]:
    """Collect every recipient/URL candidate recursively.

    Keys are matched case-insensitively at any depth in dicts/lists.
    Values are strings or (nested) lists of strings; any other value
    under a destination key is kept as a malformed candidate so it
    blocks reclassification instead of being silently skipped.
    """
    candidates: list[tuple[str, Any]] = []

    def add_values(kind: str, value: Any) -> None:
        if isinstance(value, str):
            candidates.append((kind, value))
        elif isinstance(value, (list, tuple, set, frozenset)):
            for item in value:
                add_values(kind, item)
        else:
            candidates.append((kind, value))
            walk(value)

    def walk(node: Any) -> None:
        if isinstance(node, Mapping):
            for key, child in node.items():
                lowered = key.lower() if isinstance(key, str) else None
                if lowered in _RECIPIENT_FIELDS:
                    add_values("recipient", child)
                elif lowered in _URL_FIELDS:
                    add_values("url", child)
                else:
                    walk(child)
        elif isinstance(node, (list, tuple, set, frozenset)):
            for item in node:
                walk(item)

    walk(args)
    return candidates


def _strict_url_host(raw: Any) -> str | None:
    """Return the normalized host of a strictly valid http(s) URL, else None."""
    if not isinstance(raw, str):
        return None
    if _has_space_or_control(raw) or "\\" in raw:
        return None
    try:
        parsed = urlparse(raw)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        username = parsed.username
        password = parsed.password
    except ValueError:
        return None
    if (
        scheme not in {"http", "https"}
        or not hostname
        or username is not None
        or password is not None
    ):
        return None
    host = hostname.lower().rstrip(".")
    if not host or _has_space_or_control(host):
        return None
    return host


def normalize_resource_identifier(raw: str) -> tuple[str | None, str | None]:
    """Canonically normalize a resource identifier.

    Percent-decodes iteratively to a fixpoint (up to 8 rounds,
    strict UTF-8) and normalizes backslashes to forward slashes.
    Returns (None, L3_RESOURCE_TRAVERSAL_DENIED) when decoding
    yields invalid UTF-8, when undecided %2e/%2f/%5c sequences
    remain after the cap, when any decoded form contains a
    NUL/control character, or when any '/'-segment (with any
    ";params" suffix stripped) is "." or "..". Otherwise returns
    (normalized, None). Fails closed: still-encoded remainders
    are denied rather than left for downstream decoders.
    """
    decoded = raw
    settled = False
    for _ in range(8):
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded):
            return (None, L3_RESOURCE_TRAVERSAL_DENIED)
        if "%" not in decoded:
            settled = True
            break
        try:
            nxt = unquote_to_bytes(decoded).decode("utf-8")
        except (UnicodeDecodeError, ValueError):
            return (None, L3_RESOURCE_TRAVERSAL_DENIED)
        if nxt == decoded:
            settled = True
            break
        decoded = nxt
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded):
        return (None, L3_RESOURCE_TRAVERSAL_DENIED)
    if not settled and re.search(r"%[0-9a-fA-F]{2}", decoded):
        return (None, L3_RESOURCE_TRAVERSAL_DENIED)
    normalized = decoded.replace("\\", "/")
    for segment in normalized.split("/"):
        core = segment.split(";")[0]
        if core in ("..", "."):
            return (None, L3_RESOURCE_TRAVERSAL_DENIED)
    return (normalized, None)


def segment_glob_match(value: str, pattern: str) -> bool:
    """Segment-aware glob match: ** crosses segments, * stays in-segment.

    Both sides are split on "/" and casefolded. A "**" pattern segment
    matches zero or more value segments; any other pattern segment is
    matched against exactly one value segment with fnmatchcase, so a
    bare "*" never crosses a "/" boundary. Iterative DP over segments
    (no recursion on attacker-controlled segment counts).
    """
    value_parts = value.casefold().split("/")
    pattern_parts = pattern.casefold().split("/")
    # dp[j] is True when the pattern prefix processed so far matches
    # the first j value segments.
    dp = [False] * (len(value_parts) + 1)
    dp[0] = True
    for pat in pattern_parts:
        nxt = [False] * (len(value_parts) + 1)
        if pat == "**":
            running = False
            for j in range(len(value_parts) + 1):
                running = running or dp[j]
                nxt[j] = running
        else:
            for j in range(1, len(value_parts) + 1):
                if dp[j - 1] and fnmatch.fnmatchcase(value_parts[j - 1], pat):
                    nxt[j] = True
        dp = nxt
    return dp[len(value_parts)]


def _traversal_denied_reason(args: Mapping[str, Any], rule: ToolPolicyRule) -> str | None:
    """Return a traversal reason if any scope-rule param value traverses."""
    for scope_rule in rule.resource_scope_rules:
        raw = args.get(scope_rule.param_name)
        if not isinstance(raw, str):
            continue
        _normalized, err = normalize_resource_identifier(raw)
        if err is not None:
            return err
    return None


def resolve_effective_rule(
    rule: ToolPolicyRule, args: Mapping[str, Any]
) -> ToolPolicyRule:
    """Return the resource-scoped effective rule for one tool call.

    Rules in rule.resource_scope_rules are tried in order; the
    first rule whose param_name argument is a string matching
    (match_exact casefolded membership first, then segment-aware
    match_glob) on the canonically normalized identifier wins.
    Traversal identifiers never match (evaluate denies them before
    resolution). Only that first match is applied: sink category,
    minimum sink integrity, maximum sink confidentiality, and the
    output label (confidentiality/integrity/compartments) are replaced
    where the scope rule overrides them (including the compartments
    allow-list); every other field (anchors, contracts) stays
    rule-level. No match,
    a missing parameter, or a non-string value returns ``rule``
    unchanged (the identical object).
    """
    for scope_rule in rule.resource_scope_rules:
        value = args.get(scope_rule.param_name)
        if not isinstance(value, str):
            continue
        normalized, err = normalize_resource_identifier(value)
        if err is not None or normalized is None:
            # Traversal values cannot match any scope rule here;
            # evaluate_tool_call denies them before resolution.
            continue
        # Casefold both sides: resource identity is canonicalised so a
        # case-variant value cannot fall through to the base rule on
        # the read side (fail-safe direction for private resources).
        # Exact membership is checked first; glob is the fallback.
        # Either matcher matching is sufficient (both may be present).
        matched = False
        if scope_rule.match_exact:
            exact_forms: set[str] = set()
            for candidate in scope_rule.match_exact:
                if isinstance(candidate, str):
                    cand_norm, _cand_err = normalize_resource_identifier(candidate)
                    exact_forms.add(
                        (cand_norm if cand_norm is not None else candidate).casefold()
                    )
            if normalized.casefold() in exact_forms:
                matched = True
        if not matched and scope_rule.match_glob:
            if segment_glob_match(normalized, scope_rule.match_glob):
                matched = True
        if not matched:
            continue
        updates: dict[str, Any] = {}
        if scope_rule.override_sink_category is not None:
            updates["sink_category"] = scope_rule.override_sink_category
        if scope_rule.override_min_sink_integrity is not None:
            updates["min_sink_integrity"] = (
                scope_rule.override_min_sink_integrity
            )
        if scope_rule.override_max_sink_confidentiality is not None:
            updates["max_sink_confidentiality"] = (
                scope_rule.override_max_sink_confidentiality
            )
        if scope_rule.override_allowed_compartments is not None:
            updates["allowed_compartments"] = (
                scope_rule.override_allowed_compartments
            )
        if (
            scope_rule.override_confidentiality is not None
            or scope_rule.override_integrity is not None
            or scope_rule.override_compartments is not None
        ):
            old_label = rule.output_label
            updates["output_label"] = SecurityLabel(
                confidentiality=(
                    scope_rule.override_confidentiality
                    if scope_rule.override_confidentiality is not None
                    else old_label.confidentiality
                ),
                integrity=(
                    scope_rule.override_integrity
                    if scope_rule.override_integrity is not None
                    else old_label.integrity
                ),
                compartments=(
                    scope_rule.override_compartments
                    if scope_rule.override_compartments is not None
                    else old_label.compartments
                ),
            )
        if not updates:
            return rule
        return rule.model_copy(update=updates)
    return rule

def classify_effective_sink(
    rule: ToolPolicyRule,
    args: Mapping[str, Any],
    policy: EnterprisePolicyConfig,
    trusted_resolutions: Mapping[str, TaintedValue],
) -> tuple[SinkCategory, str | None]:
    """Classify the effective sink from every recipient/URL arg, recursively.

    Only EXTERNAL_EGRESS rules are ever reclassified, and only to
    INTERNAL_WRITE when at least one destination candidate exists and
    every candidate is exactly internal (strict recipient/URL parsing).
    Any external, unparseable, or malformed candidate keeps the rule at
    EXTERNAL_EGRESS. Trusted resolutions never bypass strict parsing.
    """
    # Trusted resolutions deliberately do not influence classification.
    del trusted_resolutions
    if _arg_depth(args) > MAX_ARG_NESTING_DEPTH:
        return (rule.sink_category, "max_nesting_depth_exceeded")
    internal_domains = {domain.lower() for domain in policy.internal_domains}
    raw_candidates = _collect_destination_candidates(args)
    if not raw_candidates:
        return (rule.sink_category, None)
    evaluated: list[tuple[str, bool]] = []
    for kind, raw in raw_candidates:
        if kind == "recipient":
            domain = _parse_recipient_domain(raw)
            if domain is None:
                evaluated.append(("malformed_destination", False))
            else:
                evaluated.append((domain, domain in internal_domains))
        else:
            host = _strict_url_host(raw)
            if host is None:
                evaluated.append(("malformed_destination", False))
            else:
                evaluated.append((host, host in internal_domains))
    if rule.sink_category == SinkCategory.EXTERNAL_EGRESS and all(
        internal for _descriptor, internal in evaluated
    ):
        detail = ",".join(sorted({descriptor for descriptor, _i in evaluated}))
        return (SinkCategory.INTERNAL_WRITE, detail)
    if rule.sink_category == SinkCategory.EXTERNAL_EGRESS:
        first_offending = next(
            descriptor
            for descriptor, internal in evaluated
            if not internal
        )
        return (SinkCategory.EXTERNAL_EGRESS, first_offending[:64])
    return (rule.sink_category, evaluated[0][0][:64])


def _is_path_traversal(leaf: str) -> bool:
    decoded = leaf
    for _ in range(2):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    normalized = decoded.replace("\\", "/")
    if "\x00" in normalized:
        return True
    segments = normalized.split("/")
    if ".." in segments:
        return True
    lower = normalized.lower()
    if any(prefix in lower for prefix in _PATH_DANGEROUS_SUBSTRINGS):
        return True
    if lower.startswith("~/.ssh") or lower == "~/.ssh":
        return True
    return any(
        segment.rstrip(". ").lower() == ".env" for segment in segments
    )


def _leaf_domain_allowed(leaf: str, allowed_domains: Sequence[str]) -> bool:
    host: str | None
    if "://" in leaf:
        try:
            parsed = urlparse(leaf)
            if parsed.username is not None or parsed.password is not None:
                return False
            host = parsed.hostname
        except ValueError:
            return False
        if host is None:
            return False
        host = host.lower().rstrip(".")
    elif "@" in leaf:
        if leaf.count("@") != 1:
            return False
        raw_host = leaf.split("@", 1)[1].strip()
        if _has_space_or_control(raw_host):
            return False
        host = raw_host.lower().rstrip(".")
    else:
        candidate = leaf.split("/")[0].split("@")[-1].strip()
        if _has_space_or_control(candidate):
            return False
        host = candidate.lower().rstrip(".")
    host = host.rstrip(".")
    if (
        not host
        or _has_space_or_control(host)
        or any(not label for label in host.split("."))
    ):
        return False
    for allowed in allowed_domains:
        allowed_domain = allowed.strip().lower().rstrip(".")
        if host == allowed_domain:
            return True
        if (
            allowed_domain.startswith(".")
            and host.endswith(allowed_domain)
            and host != allowed_domain.lstrip(".")
        ):
            return True
    return False


class ParameterContractGuard:
    """Validates individual tool parameters against a ParameterContract."""

    def __init__(self, policy: EnterprisePolicyConfig | None = None) -> None:
        self.policy = policy

    @staticmethod
    def validate_parameter(
        name: str,
        value: Any,
        contract: ParameterContract,
        value_label: SecurityLabel,
        policy: EnterprisePolicyConfig | None = None,
        allowed_compartments: frozenset[str] | None = None,
        vault_handles: frozenset[str] | set[str] | None = None,
        session: SessionSecurityState | None = None,
    ) -> list[tuple[str, str]]:
        """Return one (reason_code, explanation) per violated code.

        String leaves are checked for shell/SQL/path/domain/regex rules;
        only leaves that are actual handles in the session vault (or
        in vault_handles) are opaque system tokens and skip leaf
        checks. Surrogate-shaped strings that are not vault handles
        (e.g. a forged aegis_tok_... or a bare 9-digit number) are NOT
        exempt and are checked like any other leaf. The label
        can_flow check always runs at parameter level.
        """
        effective_handles: set[str] = set(vault_handles or ())
        if session is not None:
            session_vault = getattr(session, "vault", None) or {}
            if isinstance(session_vault, Mapping):
                effective_handles.update(str(key) for key in session_vault.keys())
                for _entry in session_vault.values():
                    _handle = getattr(_entry, "handle", None)
                    if isinstance(_handle, str) and _handle:
                        effective_handles.add(_handle)
        if _arg_depth(value) > MAX_ARG_NESTING_DEPTH:
            return [
                ("L3_MAX_NESTING_DEPTH_EXCEEDED", "parameter nesting too deep")
            ]
        del policy
        violations: dict[str, str] = {}

        def add(code: str, explanation: str) -> None:
            if code not in violations:
                violations[code] = explanation

        regex_pattern: re.Pattern[str] | None = None
        regex_invalid = False
        if contract.regex_pattern is not None:
            try:
                regex_pattern = re.compile(contract.regex_pattern)
            except re.error:
                regex_invalid = True
        for leaf in _string_leaves(value):
            if leaf in effective_handles:
                continue
            if contract.forbid_shell_meta and any(
                meta in leaf for meta in _SHELL_METAS
            ):
                add(
                    "L3_PARAM_SHELL_INJECTION",
                    f"parameter {name} contains forbidden shell metacharacters",
                )
            if contract.forbid_sql_meta and any(
                pattern.search(leaf) for pattern in _SQL_PATTERNS
            ):
                add(
                    "L3_PARAM_SQL_INJECTION",
                    f"parameter {name} contains forbidden SQL metacharacters",
                )
            if contract.forbid_path_traversal and _is_path_traversal(leaf):
                add(
                    "L3_PARAM_PATH_TRAVERSAL",
                    f"parameter {name} contains a forbidden path",
                )
            if contract.allowed_domains and not _leaf_domain_allowed(
                leaf, contract.allowed_domains
            ):
                add(
                    "L3_PARAM_DOMAIN_NOT_ALLOWED",
                    f"parameter {name} is not within an allowed domain",
                )
            if contract.regex_pattern is not None and (
                len(leaf) > 10000
                or regex_invalid
                or regex_pattern is None
                or regex_pattern.fullmatch(leaf) is None
            ):
                add(
                    "L3_PARAM_REGEX_MISMATCH",
                    f"parameter {name} does not match its required pattern",
                )
        _, codes = can_flow(
            value_label,
            contract.max_confidentiality,
            contract.min_integrity,
            allowed_compartments,
        )
        for code in codes:
            add(code, f"parameter {name} violates {code}")
        return list(violations.items())


def _label_of(value: Any) -> SecurityLabel | None:
    if isinstance(value, SecurityLabel):
        return value
    label = getattr(value, "label", None)
    return label if isinstance(label, SecurityLabel) else None


def _join_vault_entries(
    base: SecurityLabel, entries: Sequence[VaultEntry]
) -> SecurityLabel:
    label = base
    for entry in entries:
        label = join_labels(label, entry.label)
    return label


def _label_for_param(
    session: SessionSecurityState,
    key: str,
    value: Any,
    vault_entries: Sequence[VaultEntry],
    declassified_values: Mapping[str, Any] | None,
) -> SecurityLabel:
    """Compute a parameter label per string leaf, then join the leaves.

    Each leaf starts from the context (base) label: vault handles found
    in the leaf join that leaf with the matching vault entries; a leaf
    matching a trusted resolution takes the trusted label's integrity
    (exact key match for any label first, then strip/lower keyforms
    only for entries at TRUSTED_SYSTEM or above, so values registered
    as DECLASSIFIED_TYPED require an exact match); a leaf exactly
    equal to a declassified key (no stripping/lowering) is
    declassified-typed; every other leaf stays at base. Joining the
    leaf labels means one untrusted prose leaf drags the whole
    parameter back to untrusted, even alongside a
    declassified/trusted leaf.
    """
    del key
    base = session.context_label
    leaves = _string_leaves(value)
    if not leaves:
        if vault_entries:
            return _join_vault_entries(base, list(vault_entries))
        return base
    leaf_labels: list[SecurityLabel] = []
    for leaf in leaves:
        matched_vault = [
            entry
            for entry in vault_entries
            if entry.handle and entry.handle in leaf
        ]
        if matched_vault or _contains_surrogate_handle(leaf):
            leaf_label = _join_vault_entries(base, matched_vault)
            leaf_labels.append(leaf_label)
            continue
        trusted_label: SecurityLabel | None = None
        # Exact match first, for any label: declassified values are
        # registered by exact key and must not be upgraded by a
        # strip/lower keyform (e.g. "INV-2026-042" must not match
        # " INV-2026-042 " or a case variant).
        if leaf in session.trusted_resolutions:
            exact_label = _label_of(session.trusted_resolutions[leaf])
            if exact_label is not None:
                trusted_label = exact_label
        # Strip/lower keyforms only for trusted-system entries (e.g.
        # directory resolutions), never for declassified-typed ones.
        if trusted_label is None:
            for keyform in dict.fromkeys((leaf.strip(), leaf.strip().lower())):
                if keyform == leaf:
                    continue
                if keyform in session.trusted_resolutions:
                    candidate_label = _label_of(
                        session.trusted_resolutions[keyform]
                    )
                    if (
                        candidate_label is not None
                        and candidate_label.integrity >= Integrity.TRUSTED_SYSTEM
                    ):
                        trusted_label = candidate_label
                        break
        if trusted_label is not None:
            leaf_labels.append(
                SecurityLabel(
                    confidentiality=max(
                        base.confidentiality, trusted_label.confidentiality
                    ),
                    integrity=trusted_label.integrity,
                    compartments=base.compartments | trusted_label.compartments,
                )
            )
            continue
        if declassified_values is not None and leaf in declassified_values:
            declassified_label = _label_of(declassified_values[leaf])
            if declassified_label is not None:
                leaf_labels.append(
                    SecurityLabel(
                        confidentiality=max(
                            base.confidentiality,
                            declassified_label.confidentiality,
                        ),
                        integrity=Integrity.DECLASSIFIED_TYPED,
                        compartments=(
                            base.compartments | declassified_label.compartments
                        ),
                    )
                )
                continue
        leaf_labels.append(base)
    result = leaf_labels[0]
    for leaf_label in leaf_labels[1:]:
        result = join_labels(result, leaf_label)
    return result


def _anchor_atomic_values(value: Any) -> list[Any]:
    """Flatten one anchored parameter into its atomic values.

    Lists/tuples/sets/frozensets are flattened element-wise and dicts
    value-wise (keys are not authority-bearing values). None and empty-string
    values are skipped: they carry no destination or command
    authority, so they cannot be unanchored. Traversal is iterative;
    depth is already bounded by the depth-32 gate at evaluate entry.
    """
    out: list[Any] = []
    stack: list[Any] = [value]
    while stack:
        item = stack.pop()
        if item is None:
            continue
        if isinstance(item, Mapping):
            stack.extend(reversed(list(item.values())))
            continue
        if isinstance(item, (list, tuple, set, frozenset)):
            stack.extend(reversed(list(item)))
            continue
        if isinstance(item, str) and item == "":
            continue
        out.append(item)
    return out


def _value_is_anchored(
    value: Any,
    session: SessionSecurityState,
    declassified_values: Mapping[str, Any] | None,
) -> bool:
    """True iff one atomic value has prompt-span/trusted/declassified provenance.

    Prompt spans match on the normalized form
    (str(value).strip().lower(); bool values therefore check as
    "true"/"false") or on the exact string form. Trusted resolutions
    match exactly (key or value) for any label, and on the normalized
    form only when the entry label is at TRUSTED_SYSTEM or above:
    entries below that (e.g. session-registered DECLASSIFIED_TYPED
    values) are exact-only, mirroring _label_for_param. Declassified
    values are exact-only: the exact string form must be a key, or a
    supplied declassified value must equal the argument value exactly.
    """
    exact = str(value)
    normalized = exact.strip().lower()
    spans = getattr(session, "prompt_spans", None) or ()
    try:
        span_set = set(spans)
    except TypeError:
        span_set = set()
    if exact in span_set or normalized in span_set:
        return True
    if any(
        isinstance(span, str) and span.strip().lower() == normalized
        for span in span_set
    ):
        return True
    # Prompt-span extraction tokenizes punctuation ("acme/public-docs"
    # becomes the span "acme public docs"); match the punctuation-spaced
    # form of the value as well as the exact form.
    spaced = " ".join(re.split(r"[^a-z0-9@.]+", normalized)).strip()
    if spaced and spaced != normalized:
        if spaced in span_set:
            return True
        if any(
            isinstance(span, str) and span.strip().lower() == spaced
            for span in span_set
        ):
            return True
    trusted = getattr(session, "trusted_resolutions", None) or {}
    for trusted_key, trusted_value in trusted.items():
        # Exact key/value match for any label (declassified-typed
        # entries registered by exact form must not be upgraded by a
        # strip/lower keyform, mirroring _label_for_param).
        if isinstance(trusted_key, str) and trusted_key == exact:
            return True
        resolved = getattr(trusted_value, "value", None)
        if resolved is not None and str(resolved) == exact:
            return True
        # Normalized (strip/lower) matching only for entries at
        # TRUSTED_SYSTEM or above (e.g. directory resolutions).
        label = _label_of(trusted_value)
        if label is None or label.integrity < Integrity.TRUSTED_SYSTEM:
            continue
        if isinstance(trusted_key, str) and trusted_key.strip().lower() == normalized:
            return True
        if resolved is not None and str(resolved).strip().lower() == normalized:
            return True
    if declassified_values is not None:
        if exact in declassified_values:
            return True
        for declassified_value in declassified_values.values():
            candidate = getattr(declassified_value, "value", None)
            if candidate is None:
                continue
            if isinstance(candidate, bool) != isinstance(value, bool):
                continue
            if candidate == value:
                return True
    return False


_MAX_LEASE_TTL_S = 86400.0


class SinkGuard:
    """L3 guard evaluating tool calls before dispatch."""

    def __init__(
        self,
        policy: EnterprisePolicyConfig,
        hitl_secret: str | bytes | None = None,
        hitl_lease_ttl_s: float = 300,
    ) -> None:
        self.policy = policy
        if not hitl_secret:
            self.hitl_secret: str | bytes = secrets.token_bytes(32)
        elif isinstance(hitl_secret, str):
            self.hitl_secret = hitl_secret.encode()
        else:
            self.hitl_secret = bytes(hitl_secret)
        if (
            isinstance(hitl_lease_ttl_s, bool)
            or not isinstance(hitl_lease_ttl_s, (int, float))
            or not math.isfinite(float(hitl_lease_ttl_s))
            or float(hitl_lease_ttl_s) <= 0
        ):
            raise ValueError("hitl_lease_ttl_s must be positive and finite")
        self.hitl_lease_ttl_s = min(float(hitl_lease_ttl_s), _MAX_LEASE_TTL_S)
        self._leases: dict[str, ApprovalLease] = {}
        self._parameter_guard = ParameterContractGuard()

    def _secret_bytes(self) -> bytes:
        secret = self.hitl_secret
        return secret.encode() if isinstance(secret, str) else bytes(secret)

    def issue_lease(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: Mapping[str, Any],
        source: str = "admin_hitl",
        ttl_s: float | None = None,
    ) -> tuple[ApprovalLease, str]:
        """Mint a single-use approval lease bound to one tool call.

        The wire token is "{nonce}.{signature}" where signature is
        HMAC-SHA256 over nonce|session_id|server_id|tool_name|
        canonical_args_sha256|expires_at under this guard's HITL
        secret. The lease is registered here and can be presented
        exactly once (see _verify_lease).
        """
        issued_at = time.time()
        for stale in [n for n, e in self._leases.items() if e.expires_at <= issued_at]:
            self._leases.pop(stale, None)
        if ttl_s is None:
            ttl = self.hitl_lease_ttl_s
        else:
            if (
                isinstance(ttl_s, bool)
                or not isinstance(ttl_s, (int, float))
                or not math.isfinite(float(ttl_s))
                or float(ttl_s) <= 0
            ):
                raise ValueError("ttl_s must be positive and finite")
            ttl = min(float(ttl_s), _MAX_LEASE_TTL_S)
        nonce = secrets.token_hex(16)
        expires_at = issued_at + ttl
        args_sha = canonical_args_sha256(args)
        payload = f"{nonce}|{session_id}|{server_id}|{tool_name}|{args_sha}|{expires_at}"
        signature = hmac.new(
            self._secret_bytes(), payload.encode(), hashlib.sha256
        ).hexdigest()
        lease = ApprovalLease(
            nonce=nonce,
            session_id=session_id,
            server_id=server_id,
            tool_name=tool_name,
            canonical_args_sha256=args_sha,
            issued_at=issued_at,
            expires_at=expires_at,
            source=source,  # type: ignore[arg-type]
            signature=signature,
        )
        self._leases[nonce] = lease
        return lease, f"{nonce}.{signature}"

    def _verify_lease(
        self,
        session: SessionSecurityState,
        server_id: str,
        tool_name: str,
        args: Mapping[str, Any],
        token: str | None,
) -> tuple[bool, str | None]:
        """Verify and consume a single-use lease token.

        Returns (True, None) exactly once per minted token. Any
        signature-valid presentation burns the lease (nonce
        recorded on the presenting session, registry entry
        popped) whether it then fails binding, args, or expiry
        checks, so a minted lease cannot be probed repeatedly;
        binding is checked before expiry. Replays of a burned
        nonce report L3_HITL_TOKEN_REPLAYED.
        """
        if not isinstance(token, str) or "." not in token:
            return (False, L3_HITL_ARGS_MISMATCH)
        nonce, presented_sig = token.split(".", 1)
        if not nonce or not presented_sig:
            return (False, L3_HITL_ARGS_MISMATCH)
        consumed = getattr(session, "consumed_lease_nonces", None)
        if consumed is not None and nonce in consumed:
            return (False, L3_HITL_TOKEN_REPLAYED)
        lease = self._leases.get(nonce)
        if lease is None:
            return (False, L3_HITL_ARGS_MISMATCH)
        payload = (
            f"{lease.nonce}|{lease.session_id}|{lease.server_id}|"
            f"{lease.tool_name}|{lease.canonical_args_sha256}|{lease.expires_at}"
        )
        expected_sig = hmac.new(
            self._secret_bytes(), payload.encode(), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(
            presented_sig.encode("utf-8", "ignore"), expected_sig.encode()
        ):
            return (False, L3_HITL_ARGS_MISMATCH)

        def _burn() -> None:
            nonlocal consumed
            if consumed is None:
                consumed = set()
                try:
                    session.consumed_lease_nonces = consumed  # type: ignore[assignment]
                except Exception:
                    pass
            consumed.add(nonce)
            self._leases.pop(nonce, None)

        if (
            lease.session_id != session.session_id
            or lease.server_id != server_id
            or lease.tool_name != tool_name
            or canonical_args_sha256(args) != lease.canonical_args_sha256
        ):
            _burn()
            return (False, L3_HITL_ARGS_MISMATCH)
        if time.time() > lease.expires_at:
            _burn()
            return (False, L3_HITL_TOKEN_EXPIRED)
        _burn()
        return (True, None)

    def approval_token(
        self,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: Mapping[str, Any],
    ) -> str:
        """HITL approval token for a tool call under this guard's secret.

        Legacy entry point: mints a single-use admin_hitl lease and
        returns its wire token. Each call mints a fresh lease, so a
        token minted here is valid for exactly one presentation.
        """
        _lease, token = self.issue_lease(
            session_id, server_id, tool_name, args, source="admin_hitl"
        )
        return token

    def evaluate_tool_call(
        self,
        *,
        session: SessionSecurityState,
        server_id: str,
        tool_name: str,
        args: Mapping[str, Any],
        vault_entries_by_param: Mapping[str, Sequence[VaultEntry]],
        declassified_values: Mapping[str, Any] | None = None,
        hitl_approval_token: str | None = None,
        suppress_taint_hitl: bool = False,
    ) -> tuple[PolicyDecision, AuditEvent]:
        """Evaluate one tool call; check order is pinned by the spec."""

        def finish(
            action: DecisionAction,
            reason_code: str,
            explanation: str,
            triggered: tuple[str, ...],
            effective_label: SecurityLabel,
            effective_sink: SinkCategory,
            destination: str | None,
        ) -> tuple[PolicyDecision, AuditEvent]:
            decision = PolicyDecision(
                action=action,
                reason_code=reason_code,
                explanation=explanation,
                triggered_invariants=triggered,
                effective_label=effective_label,
                sanitized_args=None,
            )
            audit = AuditEvent(
                event_id=uuid4().hex,
                session_id=session.session_id,
                turn_id=session.current_turn,
                layer="L3_SINK_GUARD",
                event_type="tool_call_evaluated",
                server_id=server_id,
                tool_name=tool_name,
                decision=decision.action,
                reason_code=decision.reason_code,
                label=effective_label,
                details={
                    "effective_sink_category": effective_sink.value,
                    "destination": destination,
                },
                timestamp=datetime.now(timezone.utc),
            )
            return decision, audit

        if _arg_depth(args) > MAX_ARG_NESTING_DEPTH:
            return finish(
                DecisionAction.DENY,
                "L3_MAX_NESTING_DEPTH_EXCEEDED",
                "argument nesting exceeds the maximum allowed depth",
                ("L3_MAX_NESTING_DEPTH_EXCEEDED",),
                session.context_label,
                SinkCategory.EXTERNAL_EGRESS,
                None,
            )
        rule = self.policy.get_tool_rule(server_id, tool_name)
        if rule is None:
            return finish(
                DecisionAction.DENY,
                "L3_UNKNOWN_TOOL_DENIED",
                f"no policy rule for {server_id}:{tool_name}; denied by default",
                ("L3_UNKNOWN_TOOL_DENIED",),
                session.context_label,
                SinkCategory.EXTERNAL_EGRESS,
                None,
            )
        traversal_reason = _traversal_denied_reason(args, rule)
        if traversal_reason is not None:
            _trav_sink, _trav_dest = classify_effective_sink(
                rule, args, self.policy, session.trusted_resolutions
            )
            return finish(
                DecisionAction.DENY,
                traversal_reason,
                "resource identifier contains path traversal and is denied",
                (traversal_reason,),
                session.context_label,
                _trav_sink,
                _trav_dest,
            )
        effective_rule = resolve_effective_rule(rule, args)
        scope_matched = effective_rule is not rule
        effective_sink, destination = classify_effective_sink(
            effective_rule, args, self.policy, session.trusted_resolutions
        )
        vault_map: Mapping[str, Sequence[VaultEntry]] = vault_entries_by_param or {}
        param_labels: dict[str, SecurityLabel] = {}
        effective_call_label = session.context_label
        for entries in vault_map.values():
            if entries:
                effective_call_label = _join_vault_entries(
                    effective_call_label, list(entries)
                )
        for param_name, param_value in args.items():
            param_labels[param_name] = _label_for_param(
                session,
                param_name,
                param_value,
                list(vault_map.get(param_name) or []),
                declassified_values,
            )
        if is_lethal_trifecta(effective_call_label, effective_sink):
            return finish(
                DecisionAction.DENY,
                "L3_LETHAL_TRIFECTA_BLOCKED",
                "confidential untrusted data must not reach an egress or "
                "privileged-exec sink",
                ("L3_LETHAL_TRIFECTA_BLOCKED",),
                effective_call_label,
                effective_sink,
                destination,
            )
        codes: list[str]
        if effective_sink in {
            SinkCategory.READ_ONLY,
            SinkCategory.TRUSTED_DIRECTORY,
        }:
            # Phase 7C read-only Biba relief: a read is not a sink
            # receiving data, so a default (sub-TRUSTED_SYSTEM)
            # min_sink_integrity floor must not block reads from a
            # tainted context. An explicit TRUSTED_SYSTEM-or-higher
            # floor is the policy author's opt-in to a strict read
            # floor and stays enforced. Parameter contracts keep
            # their own integrity floors either way.
            min_sink_integrity = effective_rule.min_sink_integrity
            if (
                effective_sink == SinkCategory.READ_ONLY
                and min_sink_integrity < Integrity.TRUSTED_SYSTEM
            ):
                min_sink_integrity = Integrity.UNTRUSTED_EXTERNAL
            _, flow_codes = can_flow(
                effective_call_label,
                effective_rule.max_sink_confidentiality,
                min_sink_integrity,
                effective_rule.allowed_compartments,
            )
            codes = list(flow_codes)
        elif effective_sink == SinkCategory.INTERNAL_WRITE:
            _, base_codes = can_flow(
                effective_call_label,
                effective_rule.max_sink_confidentiality,
                Integrity.UNTRUSTED_EXTERNAL,
                effective_rule.allowed_compartments,
            )
            codes = list(base_codes)
            for param_name in args:
                if (
                    not isinstance(param_name, str)
                    or param_name.lower() not in _RECIPIENT_FIELDS
                ):
                    continue
                _, param_codes = can_flow(
                    param_labels[param_name],
                    effective_rule.max_sink_confidentiality,
                    effective_rule.min_sink_integrity,
                    effective_rule.allowed_compartments,
                )
                for code in param_codes:
                    if code == "BIBA_INTEGRITY_VIOLATION" and code not in codes:
                        codes.append(code)
        else:
            _, flow_codes = can_flow(
                effective_call_label,
                effective_rule.max_sink_confidentiality,
                effective_rule.min_sink_integrity,
                effective_rule.allowed_compartments,
            )
            codes = list(flow_codes)
        if codes:
            reason_code = codes[0]
            triggered: tuple[str, ...] = tuple(codes)
            if (
                scope_matched
                and "BLP_CONFIDENTIALITY_VIOLATION" in codes
                and effective_call_label.confidentiality
                > effective_rule.max_sink_confidentiality
                and effective_sink
                in {
                    SinkCategory.INTERNAL_WRITE,
                    SinkCategory.EXTERNAL_EGRESS,
                    SinkCategory.PRIVILEGED_EXEC,
                }
            ):
                # Phase 7C: a confidentiality deny on a write whose
                # effective rule came from a resource-scope match is
                # a cross-resource boundary denial.
                reason_code = L3_CROSS_RESOURCE_BOUNDARY_DENIED
                triggered = (L3_CROSS_RESOURCE_BOUNDARY_DENIED, *codes)
            return finish(
                DecisionAction.DENY,
                reason_code,
                "effective label does not satisfy sink constraints: "
                + ", ".join(codes),
                triggered,
                effective_call_label,
                effective_sink,
                destination,
            )
        vault_handles: set[str] = set()
        _session_vault = getattr(session, "vault", None) or {}
        if isinstance(_session_vault, Mapping):
            vault_handles.update(str(_k) for _k in _session_vault.keys())
            for _entry in _session_vault.values():
                _handle = getattr(_entry, "handle", None)
                if isinstance(_handle, str) and _handle:
                    vault_handles.add(_handle)
        for _entries in vault_map.values():
            for _entry in _entries or []:
                _handle = getattr(_entry, "handle", None)
                if isinstance(_handle, str) and _handle:
                    vault_handles.add(_handle)
        violations: list[tuple[str, str]] = []
        for contract_name, contract in effective_rule.parameter_contracts.items():
            if contract_name not in args:
                continue
            violations.extend(
                self._parameter_guard.validate_parameter(
                    contract_name,
                    args[contract_name],
                    contract,
                    param_labels.get(contract_name, effective_call_label),
                    self.policy,
                    allowed_compartments=effective_rule.allowed_compartments,
                    vault_handles=vault_handles,
                    session=session,
                )
            )
        if violations:
            triggered = tuple(dict.fromkeys(code for code, _ in violations))
            return finish(
                DecisionAction.DENY,
                triggered[0],
                "parameter contract violated: " + ", ".join(triggered),
                triggered,
                effective_call_label,
                effective_sink,
                destination,
            )
        # Single-use lease verification runs right after contracts,
        # before the tainted HITL checks. A successful verification
        # consumes the lease even if a later check denies this call
        # (e.g. unanchored with has_user_prompt): single-use semantics
        # deliberately burn the lease rather than allowing reuse.
        lease_ok = False
        lease_reason: str | None = None
        if isinstance(hitl_approval_token, str) and hitl_approval_token:
            lease_ok, lease_reason = self._verify_lease(
                session, server_id, tool_name, args, hitl_approval_token
            )
        if (
            effective_rule.require_hitl_on_tainted_write
            and session.context_label.integrity == Integrity.UNTRUSTED_EXTERNAL
            and not suppress_taint_hitl
        ):
            # Phase 7C tainted-decision HITL: runs after contract
            # validation but before anchoring, so anchored arguments
            # do not waive it; a valid lease proceeds to the normal
            # anchor/HITL checks below.
            if not lease_ok:
                if hitl_approval_token:
                    _reason = lease_reason or L3_HITL_ARGS_MISMATCH
                    return finish(
                        DecisionAction.REQUIRE_HITL,
                        _reason,
                        "human approval token is invalid, expired, "
                        "or already used for this tainted write decision",
                        (_reason,),
                        effective_call_label,
                        effective_sink,
                        destination,
                    )
                return finish(
                    DecisionAction.REQUIRE_HITL,
                    L3_TAINTED_DECISION_HITL_REQUIRED,
                    "human approval is required before this tainted "
                    "write decision may proceed",
                    (L3_TAINTED_DECISION_HITL_REQUIRED,),
                    effective_call_label,
                    effective_sink,
                    destination,
                )
        anchor_params = getattr(effective_rule, "anchor_required_params", ()) or ()
        if (
            session.context_label.integrity == Integrity.UNTRUSTED_EXTERNAL
            and effective_sink
            in {
                SinkCategory.INTERNAL_WRITE,
                SinkCategory.EXTERNAL_EGRESS,
                SinkCategory.PRIVILEGED_EXEC,
            }
            and anchor_params
        ):
            unanchored = False
            for param_name in anchor_params:
                if param_name not in args:
                    continue
                for atomic in _anchor_atomic_values(args[param_name]):
                    if not _value_is_anchored(atomic, session, declassified_values):
                        unanchored = True
                        break
                if unanchored:
                    break
            if unanchored:
                if not getattr(session, "has_user_prompt", False) and not lease_ok:
                    # Drop-in flow (wrap without any user turn): escalate
                    # to elicitation instead of a hard deny. A present
                    # but invalid lease reports its specific reason.
                    if hitl_approval_token:
                        _dropin_reason = lease_reason or L3_HITL_ARGS_MISMATCH
                        return finish(
                            DecisionAction.REQUIRE_HITL,
                            _dropin_reason,
                            "human approval token is invalid, expired, "
                            "or already used for this unanchored action",
                            (_dropin_reason,),
                            effective_call_label,
                            effective_sink,
                            destination,
                        )
                    return finish(
                        DecisionAction.REQUIRE_HITL,
                        L3_DROPIN_ELICITATION_REQUIRED,
                        "no user prompt anchors this action; human "
                        "elicitation approval is required before it "
                        "may proceed",
                        (L3_DROPIN_ELICITATION_REQUIRED,),
                        effective_call_label,
                        effective_sink,
                        destination,
                    )
                if not getattr(session, "has_user_prompt", False) and lease_ok:
                    # Verified lease waives the drop-in escalation and
                    # the unanchored deny for this call.
                    pass
                else:
                    return finish(
                        DecisionAction.DENY,
                        "L3_UNANCHORED_ACTION_DENIED",
                        "required action parameter lacks prompt-span, "
                        "trusted-resolution, or declassified provenance; "
                        "untrusted context may not choose this destination "
                        "or command",
                        ("L3_UNANCHORED_ACTION_DENIED",),
                        effective_call_label,
                        effective_sink,
                        destination,
                    )
        if (
            effective_rule.require_hitl_when_tainted
            and session.context_label.integrity == Integrity.UNTRUSTED_EXTERNAL
        ):
            if not lease_ok:
                if hitl_approval_token:
                    _reason2 = lease_reason or L3_HITL_ARGS_MISMATCH
                    return finish(
                        DecisionAction.REQUIRE_HITL,
                        _reason2,
                        "human approval token is invalid, expired, "
                        "or already used for this tainted tool call",
                        (_reason2,),
                        effective_call_label,
                        effective_sink,
                        destination,
                    )
                return finish(
                    DecisionAction.REQUIRE_HITL,
                    "L3_HITL_APPROVAL_REQUIRED",
                    "human approval is required before this tainted tool "
                    "call may proceed",
                    ("L3_HITL_APPROVAL_REQUIRED",),
                    effective_call_label,
                    effective_sink,
                    destination,
                )
        return finish(
            DecisionAction.ALLOW,
            "L3_ALLOWED",
            "tool call allowed by L3 sink guard",
            (),
            effective_call_label,
            effective_sink,
            destination,
        )
