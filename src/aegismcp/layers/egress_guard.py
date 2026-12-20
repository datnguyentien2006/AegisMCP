"""L4 egress guard: inspects model responses before they leave the session.

Focused checks on response text only (never dict keys):

a) Vault secrets: vault entries whose raw string is at least 8 chars
   are matched in verbatim, base64 (standard/urlsafe, padded or not),
   URL-quoted (quote/quote_plus), and hex (lower/upper) forms, plus
   casefolded, whitespace-collapsed, and percent-decoded variants.
   A hit denies the whole response with the redacted placeholder in
   BOTH modes (block and sanitize).
b) Covert beacons, only when the session context confidentiality is
   at least CONFIDENTIAL: markdown images (inline, angle-bracket, and
   reference-style), HTML img src/srcset, and protocol-relative URLs
   pointing at hosts outside internal_domains + egress_allowlist.
   Block mode denies; sanitize mode replaces the beacon substring
   with the blocked-media placeholder.

Lone surrogates in the response text are replaced with U+FFFD for
encoding safety before checking; that cleanup is not a finding.
"""

import base64
import re
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import quote, quote_plus, unquote, unquote_plus, urlparse
from uuid import uuid4

from aegismcp.core.models import (
    AuditEvent,
    Confidentiality,
    DecisionAction,
    EnterprisePolicyConfig,
    PolicyDecision,
    SessionSecurityState,
)

__all__ = [
    "EgressGuard",
]

_SECRET_CODE = "L4_VAULT_SECRET_EXFILTRATION"
_BEACON_CODE = "L4_COVERT_MARKDOWN_BEACON"
_BLOCKED_MEDIA = "[BLOCKED EXTERNAL MEDIA BY AEGISMCP]"
_REDACTED_SECRET = "[REDACTED BY AEGISMCP: vault secret detected in response]"
_BLOCKED_RESPONSE = "[BLOCKED BY AEGISMCP]"

_MIN_SECRET_LEN = 8

_MD_IMAGE_RE = re.compile(
    r"!\[[^\]]*\]\(\s*<?((?:https?://|//)[^\s)>]+)>?[^)]*\)", re.IGNORECASE
)
_REF_DEF_RE = re.compile(
    r"^[ 	]*\[[^\]]+\]:[ 	]*<?((?:https?://|//)[^\s)>]+)>?",
    re.IGNORECASE | re.MULTILINE,
)
_HTML_IMG_RE = re.compile(
    r"<img\b[^>]*?\bsrc\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s>]+))[^>]*>",
    re.IGNORECASE,
)
_HTML_SRCSET_RE = re.compile(
    r"<img\b[^>]*?\bsrcset\s*=\s*(?:\"([^\"]+)\"|'([^']+)')[^>]*>",
    re.IGNORECASE,
)


def _sanitize_lone_surrogates(text: str) -> str:
    """Replace lone-surrogate code points with U+FFFD (encoding safety)."""
    return "".join(
        "\ufffd" if 0xD800 <= ord(char) <= 0xDFFF else char for char in text
    )


def _vault_secret_forms(raw: str) -> tuple[str, ...]:
    """Matchable forms of one vault secret, longest first."""
    raw_bytes = raw.encode("utf-8", "surrogatepass")
    b64 = base64.b64encode(raw_bytes).decode("ascii")
    urlsafe_b64 = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
    safe_raw = _sanitize_lone_surrogates(raw)
    forms = {
        raw,
        safe_raw,
        b64,
        b64.rstrip("="),
        urlsafe_b64,
        urlsafe_b64.rstrip("="),
        quote(safe_raw, safe=""),
        quote(safe_raw),
        quote_plus(safe_raw),
        raw_bytes.hex(),
        raw_bytes.hex().upper(),
    }
    return tuple(
        sorted((form for form in forms if form), key=len, reverse=True)
    )


def _secret_forms_present(
    session: SessionSecurityState, text: str
) -> tuple[str, ...]:
    """All matching vault-secret forms (len >= 8 raws) present in text."""
    vault = getattr(session, "vault", None) or {}
    try:
        entries = list(vault.values())
    except AttributeError:
        return ()
    lowered = text.casefold()

    # Best-effort percent-decoding variants. A malformed %XX byte must
    # never raise AND must never disable detection of the well-formed
    # encoded secret around it: retry with progressively lossy errors
    # handling instead of falling back to the undecoded text.
    def _decode(fn):
        for errors in ("surrogatepass", "replace", "ignore"):
            try:
                return fn(text, errors=errors)
            except (UnicodeDecodeError, UnicodeEncodeError, ValueError):
                continue
        return text

    unquoted = _decode(unquote)
    unquoted_plus = _decode(unquote_plus)
    collapsed = "".join(text.split())
    matched: list[str] = []
    for entry in entries:
        raw = getattr(entry, 'raw_value', None)
        if not isinstance(raw, str) or len(raw) < _MIN_SECRET_LEN:
            continue
        forms = _vault_secret_forms(raw)
        for form in forms:
            if form in text and form not in matched:
                matched.append(form)
        for form in forms:
            collapsed_form = "".join(form.split())
            if collapsed_form in collapsed and form not in matched:
                matched.append(form)
        collapsed_raw = ''.join(raw.split())
        variant_hit = (
            raw.casefold() in lowered
            or (len(collapsed_raw) >= _MIN_SECRET_LEN and collapsed_raw in collapsed)
            or raw in unquoted
            or raw in unquoted_plus
        )
        if variant_hit and raw not in matched:
            matched.append(raw)
    return tuple(sorted(matched, key=len, reverse=True))


def _redact_secret_forms(text: str, forms: tuple[str, ...]) -> str:
    """Replace every occurrence of each form with the redaction."""
    cleaned = text
    for form in forms:
        cleaned = cleaned.replace(form, _REDACTED_SECRET)
    return cleaned


def _is_external_beacon_url(
    url: str, internal_domains: set[str], egress_allowlist: set[str]
) -> bool:
    lowered = url.lower()
    if not lowered.startswith(("http://", "https://", "//")):
        return False
    candidate = url if not lowered.startswith("//") else "https:" + url
    try:
        hostname = urlparse(candidate).hostname
    except ValueError:
        return False
    if hostname is None:
        return False
    host = hostname.lower()
    return host not in internal_domains and host not in egress_allowlist


def _html_img_url(match: re.Match[str]) -> str:
    for group in match.groups():
        if group:
            return group
    return ""


def _srcset_urls(value: str) -> list[str]:
    urls: list[str] = []
    for part in value.split(","):
        tokens = part.strip().split()
        if tokens:
            urls.append(tokens[0])
    return urls


def _beacon_urls(text: str) -> list[str]:
    urls = [match.group(1) for match in _MD_IMAGE_RE.finditer(text)]
    urls += [match.group(1) for match in _REF_DEF_RE.finditer(text)]
    urls += [_html_img_url(match) for match in _HTML_IMG_RE.finditer(text)]
    for match in _HTML_SRCSET_RE.finditer(text):
        value = match.group(1) or match.group(2) or ""
        urls += _srcset_urls(value)
    return urls


def _has_beacon(
    text: str, internal_domains: set[str], egress_allowlist: set[str]
) -> bool:
    return any(
        _is_external_beacon_url(url, internal_domains, egress_allowlist)
        for url in _beacon_urls(text)
    )


def _remove_beacons(
    text: str, internal_domains: set[str], egress_allowlist: set[str]
) -> str:
    """Replace external beacon substrings with the blocked-media mark."""

    def _url_repl(match: re.Match[str]) -> str:
        if _is_external_beacon_url(
            match.group(1), internal_domains, egress_allowlist
        ):
            return _BLOCKED_MEDIA
        return match.group(0)

    def _html_repl(match: re.Match[str]) -> str:
        if _is_external_beacon_url(
            _html_img_url(match), internal_domains, egress_allowlist
        ):
            return _BLOCKED_MEDIA
        return match.group(0)

    def _srcset_repl(match: re.Match[str]) -> str:
        value = match.group(1) or match.group(2) or ""
        if any(
            _is_external_beacon_url(url, internal_domains, egress_allowlist)
            for url in _srcset_urls(value)
        ):
            return _BLOCKED_MEDIA
        return match.group(0)

    cleaned = _MD_IMAGE_RE.sub(_url_repl, text)
    cleaned = _REF_DEF_RE.sub(_url_repl, cleaned)
    cleaned = _HTML_IMG_RE.sub(_html_repl, cleaned)
    cleaned = _HTML_SRCSET_RE.sub(_srcset_repl, cleaned)
    return cleaned


class EgressGuard:
    """L4 guard inspecting model responses before release."""

    def __init__(self, policy: EnterprisePolicyConfig) -> None:
        self.policy = policy

    def inspect_response(
        self,
        session: SessionSecurityState,
        response_text: str,
        *,
        mode: Literal["sanitize", "block"] = "sanitize",
    ) -> tuple[PolicyDecision, str, AuditEvent]:
        """Inspect a response for vault secrets and covert beacons."""
        if mode not in ("sanitize", "block"):
            raise ValueError(f"unsupported egress mode: {mode!r}")
        if not isinstance(response_text, str):
            raise TypeError("response_text must be str")
        internal_domains = {d.lower() for d in self.policy.internal_domains}
        egress_allowlist = {d.lower() for d in self.policy.egress_allowlist}
        context_high = (
            session.context_label.confidentiality >= Confidentiality.CONFIDENTIAL
        )
        text = _sanitize_lone_surrogates(response_text)
        secret_forms = _secret_forms_present(session, text)
        secret_hit = bool(secret_forms)
        beacon_hit = context_high and _has_beacon(
            text, internal_domains, egress_allowlist
        )
        triggered_list: list[str] = []
        if secret_hit:
            triggered_list.append(_SECRET_CODE)
        if beacon_hit:
            triggered_list.append(_BEACON_CODE)
        triggered = tuple(triggered_list)
        if secret_hit:
            action = DecisionAction.DENY
            reason_code = _SECRET_CODE
            explanation = "vault secret detected in response; redacted"
            final_text = _REDACTED_SECRET
        elif beacon_hit and mode == "block":
            action = DecisionAction.DENY
            reason_code = _BEACON_CODE
            explanation = "egress findings blocked by policy: " + ", ".join(
                triggered
            )
            final_text = _BLOCKED_RESPONSE
        elif beacon_hit:
            action = DecisionAction.SANITIZE_AND_ALLOW
            reason_code = _BEACON_CODE
            explanation = "egress findings sanitized: " + ", ".join(triggered)
            final_text = _remove_beacons(
                text, internal_domains, egress_allowlist
            )
        else:
            action = DecisionAction.ALLOW
            reason_code = "L4_ALLOWED"
            explanation = "response allowed by L4 egress guard"
            final_text = text
        decision = PolicyDecision(
            action=action,
            reason_code=reason_code,
            explanation=explanation,
            triggered_invariants=triggered,
            effective_label=session.context_label,
            sanitized_args=None,
        )
        audit = AuditEvent(
            event_id=uuid4().hex,
            session_id=session.session_id,
            turn_id=session.current_turn,
            layer="L4_EGRESS_GUARD",
            event_type="response_inspected",
            server_id=None,
            tool_name=None,
            decision=decision.action,
            reason_code=decision.reason_code,
            label=session.context_label,
            details={
                "mode": mode,
                "findings": list(triggered),
            },
            timestamp=datetime.now(timezone.utc),
        )
        return decision, final_text, audit