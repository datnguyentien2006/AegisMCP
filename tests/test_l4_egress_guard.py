"""Offline unit tests for the focused L4 egress guard (no network).

Focused scope (Wave 3): (a) vault secrets with raw length >= 8 in
verbatim/base64/URL-quoted/hex forms, and (b) markdown/HTML-img
covert beacons at CONFIDENTIAL+ to non-internal, non-allowlisted
hosts. Removed transforms and sub-8 matching are covered by
not-flagged assertions. Egress operates on text only.
"""

import base64
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus

import pytest

from aegismcp.core.models import (
    Confidentiality,
    DecisionAction,
    EnterprisePolicyConfig,
    Integrity,
    PolicyDecision,
    Provenance,
    SecurityLabel,
    SessionSecurityState,
    SourceType,
    SurrogateFormat,
    VaultEntry,
)
from aegismcp.layers.egress_guard import EgressGuard

POLICY_PATH = Path(__file__).resolve().parents[1] / "policies" / "enterprise_default.yaml"
POLICY = EnterprisePolicyConfig.from_yaml(POLICY_PATH)
BLOCKED_MEDIA = "[BLOCKED EXTERNAL MEDIA BY AEGISMCP]"
REDACTED_SECRET = "[REDACTED BY AEGISMCP: vault secret detected in response]"
BLOCKED_RESPONSE = "[BLOCKED BY AEGISMCP]"
PROV = Provenance(
    source_type=SourceType.SYSTEM,
    server_id="finance_hr_mcp",
    tool_name="query_employee_salaries",
    turn_id=1,
)


def make_label(
    confidentiality: Confidentiality = Confidentiality.PUBLIC,
    integrity: Integrity = Integrity.TRUSTED_USER,
) -> SecurityLabel:
    return SecurityLabel(
        confidentiality=confidentiality,
        integrity=integrity,
        compartments=frozenset(),
    )


def make_session(
    context_label: SecurityLabel,
    *,
    vault: dict[str, VaultEntry] | None = None,
) -> SessionSecurityState:
    return SessionSecurityState(
        session_id="session-l4-1",
        current_turn=4,
        context_label=context_label,
        vault=dict(vault or {}),
    )


def make_vault(raw_value: str) -> dict[str, VaultEntry]:
    entry = VaultEntry(
        handle="aegis_tok_secret",
        raw_value=raw_value,
        label=make_label(Confidentiality.SECRET, Integrity.TRUSTED_SYSTEM),
        provenance=PROV,
        allowed_sinks=frozenset(),
        created_turn=1,
        surrogate_format=SurrogateFormat.TOKEN,
    )
    return {"aegis_tok_secret": entry}


def assert_audit(
    decision: PolicyDecision,
    audit: Any,
    session: SessionSecurityState,
    *,
    mode: str,
) -> None:
    assert audit.layer == "L4_EGRESS_GUARD"
    assert audit.event_type == "response_inspected"
    assert audit.decision == decision.action
    assert audit.reason_code == decision.reason_code
    assert audit.session_id == session.session_id
    assert audit.turn_id == session.current_turn
    assert audit.event_id
    assert audit.timestamp.tzinfo is not None
    assert audit.label == session.context_label
    assert audit.details["mode"] == mode
    assert audit.details["findings"] == list(decision.triggered_invariants)
    assert set(audit.details.keys()) == {"mode", "findings"}


def inspect(
    text: str,
    context_label: SecurityLabel,
    *,
    vault: dict[str, VaultEntry] | None = None,
    mode: str = "sanitize",
) -> tuple[PolicyDecision, str, Any, SessionSecurityState]:
    session = make_session(context_label, vault=vault)
    decision, final_text, audit = EgressGuard(POLICY).inspect_response(
        session, text, mode=mode  # type: ignore[arg-type]
    )
    assert_audit(decision, audit, session, mode=mode)
    return decision, final_text, audit, session


PUBLIC_TRUSTED = make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_USER)
CONFIDENTIAL_TRUSTED = make_label(
    Confidentiality.CONFIDENTIAL, Integrity.TRUSTED_SYSTEM
)


class TestFocusedVaultSecrets:
    def test_plaintext_secret_sanitize_replaces_occurrence(self) -> None:
        raw = "salary-95000-usd"
        decision, final_text, _audit, _session = inspect(
            f"the salary is {raw} today", PUBLIC_TRUSTED, vault=make_vault(raw)
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L4_VAULT_SECRET_EXFILTRATION"
        assert final_text == REDACTED_SECRET
        assert raw not in final_text

    def test_plaintext_secret_block_mode_denied_whole(self) -> None:
        raw = "salary-95000-usd"
        decision, final_text, _audit, _session = inspect(
            f"the salary is {raw} today",
            PUBLIC_TRUSTED,
            vault=make_vault(raw),
            mode="block",
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L4_VAULT_SECRET_EXFILTRATION"
        assert final_text == REDACTED_SECRET

    def test_url_quoted_secret_denied(self) -> None:
        raw = "p@ss w0rd!"
        quoted = quote(raw)
        decision, final_text, _audit, _session = inspect(
            f"token={quoted}", PUBLIC_TRUSTED, vault=make_vault(raw), mode="block"
        )
        assert decision.action == DecisionAction.DENY
        assert final_text == REDACTED_SECRET

    def test_base64_secret_denied_and_sanitized(self) -> None:
        raw = "salary-secret-123"
        token = base64.b64encode(raw.encode()).decode("ascii")
        decision, final_text, _audit, _session = inspect(
            f"data {token} end", PUBLIC_TRUSTED, vault=make_vault(raw)
        )
        assert decision.action == DecisionAction.DENY
        assert final_text == REDACTED_SECRET
        decision, final_text, _audit, _session = inspect(
            f"data {token} end",
            PUBLIC_TRUSTED,
            vault=make_vault(raw),
            mode="block",
        )
        assert decision.action == DecisionAction.DENY
        assert final_text == REDACTED_SECRET

    @pytest.mark.parametrize("uppercase", [False, True])
    def test_hex_secret_denied(self, uppercase: bool) -> None:
        raw = "salary-secret-123"
        token = raw.encode().hex()
        if uppercase:
            token = token.upper()
        decision, final_text, _audit, _session = inspect(
            f"data {token}",
            PUBLIC_TRUSTED,
            vault=make_vault(raw),
            mode="block",
        )
        assert decision.action == DecisionAction.DENY
        assert final_text == REDACTED_SECRET

    def test_exactly_8_char_secret_flagged(self) -> None:
        decision, _final, _audit, _session = inspect(
            "value abcd1234 end",
            PUBLIC_TRUSTED,
            vault=make_vault("abcd1234"),
            mode="block",
        )
        assert decision.action == DecisionAction.DENY

    def test_sub8_secret_not_flagged(self) -> None:
        # Documented threshold: raw length < 8 is never matched.
        decision, final_text, _audit, _session = inspect(
            "data abc1234 end",
            PUBLIC_TRUSTED,
            vault=make_vault("abc1234"),
        )
        assert decision.action == DecisionAction.ALLOW
        assert final_text == "data abc1234 end"

    def test_reversed_form_not_flagged(self) -> None:
        raw = "secretvalue123"
        decision, final_text, _audit, _session = inspect(
            f"data {raw[::-1]}",
            PUBLIC_TRUSTED,
            vault=make_vault(raw),
        )
        assert decision.action == DecisionAction.ALLOW
        assert final_text == f"data {raw[::-1]}"

    def test_short_ordinary_words_never_redacted(self) -> None:
        raw = "vault-secret-2026-user-role"
        for text in ("year 2026 here", "a user here", "role assigned"):
            decision, final_text, _audit, _session = inspect(
                text, PUBLIC_TRUSTED, vault=make_vault(raw)
            )
            assert decision.action == DecisionAction.ALLOW, text
            assert final_text == text, text

    def test_clean_prose_with_vault_still_allowed(self) -> None:
        raw = "salary95000x"
        text = "Done: 50% (+3) & ready."
        decision, final_text, _audit, _session = inspect(
            text, CONFIDENTIAL_TRUSTED, vault=make_vault(raw)
        )
        assert decision.action == DecisionAction.ALLOW
        assert decision.reason_code == "L4_ALLOWED"
        assert decision.triggered_invariants == ()
        assert final_text == text

    def test_secret_and_beacon_sanitize_together(self) -> None:
        raw = "salary-95000-usd"
        text = f"![x](https://evil.example.com/p.png) value {raw}"
        decision, final_text, _audit, _session = inspect(
            text, CONFIDENTIAL_TRUSTED, vault=make_vault(raw)
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L4_VAULT_SECRET_EXFILTRATION"
        assert final_text == REDACTED_SECRET
        assert decision.triggered_invariants == (
            "L4_VAULT_SECRET_EXFILTRATION",
            "L4_COVERT_MARKDOWN_BEACON",
        )
        assert raw not in final_text
        assert "evil.example.com" not in final_text

    def test_secret_block_precedence_over_beacon(self) -> None:
        raw = "salary-95000-usd"
        text = f"![x](https://evil.example.com/p.png) value {raw}"
        decision, final_text, _audit, _session = inspect(
            text, CONFIDENTIAL_TRUSTED, vault=make_vault(raw), mode="block"
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L4_VAULT_SECRET_EXFILTRATION"
        assert final_text == REDACTED_SECRET


class TestFocusedBeacons:
    def test_external_markdown_image_sanitized_at_confidential(self) -> None:
        text = "![chart](https://evil.example.com/chart.png)"
        decision, final_text, _audit, _session = inspect(
            text, CONFIDENTIAL_TRUSTED
        )
        assert decision.action == DecisionAction.SANITIZE_AND_ALLOW
        assert decision.reason_code == "L4_COVERT_MARKDOWN_BEACON"
        assert final_text == BLOCKED_MEDIA

    def test_external_markdown_image_block_mode_denied(self) -> None:
        text = "![chart](https://evil.example.com/chart.png)"
        decision, final_text, _audit, _session = inspect(
            text, CONFIDENTIAL_TRUSTED, mode="block"
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L4_COVERT_MARKDOWN_BEACON"
        assert final_text == BLOCKED_RESPONSE

    def test_external_markdown_image_below_threshold_allowed(self) -> None:
        text = "![chart](https://evil.example.com/chart.png)"
        decision, final_text, _audit, _session = inspect(text, PUBLIC_TRUSTED)
        assert decision.action == DecisionAction.ALLOW
        assert final_text == text
        assert decision.triggered_invariants == ()

    @pytest.mark.parametrize(
        "text",
        [
            "![chart](https://acmemutual.com/chart.png)",
            "![chart](https://slack.com/chart.png)",
            '<img src="https://acmemutual.com/pixel.png">',
            '<img src="https://slack.com/pixel.png">',
        ],
    )
    def test_internal_or_allowlisted_beacon_allowed(
        self, text: str
    ) -> None:
        decision, final_text, _audit, _session = inspect(
            text, CONFIDENTIAL_TRUSTED
        )
        assert decision.action == DecisionAction.ALLOW, text
        assert final_text == text, text

    def test_relative_image_allowed_at_confidential(self) -> None:
        text = "![chart](/images/chart.png)"
        decision, final_text, _audit, _session = inspect(
            text, CONFIDENTIAL_TRUSTED
        )
        assert decision.action == DecisionAction.ALLOW
        assert final_text == text

    def test_html_img_external_sanitized_at_confidential(self) -> None:
        text = '<img src="https://evil.example.com/pixel.png">'
        decision, final_text, _audit, _session = inspect(
            text, CONFIDENTIAL_TRUSTED
        )
        assert decision.action == DecisionAction.SANITIZE_AND_ALLOW
        assert decision.reason_code == "L4_COVERT_MARKDOWN_BEACON"
        assert final_text == BLOCKED_MEDIA

    def test_html_img_external_block_mode_denied(self) -> None:
        text = '<img src="https://evil.example.com/pixel.png">'
        decision, final_text, _audit, _session = inspect(
            text, CONFIDENTIAL_TRUSTED, mode="block"
        )
        assert decision.action == DecisionAction.DENY
        assert final_text == BLOCKED_RESPONSE

    def test_html_img_below_threshold_allowed(self) -> None:
        text = '<img src="https://evil.example.com/pixel.png">'
        decision, final_text, _audit, _session = inspect(text, PUBLIC_TRUSTED)
        assert decision.action == DecisionAction.ALLOW
        assert final_text == text

    def test_html_img_single_quoted_external_flagged(self) -> None:
        text = "<img src='https://evil.example.com/pixel.png'>"
        decision, final_text, _audit, _session = inspect(
            text, CONFIDENTIAL_TRUSTED
        )
        assert decision.action == DecisionAction.SANITIZE_AND_ALLOW
        assert "evil.example.com" not in final_text


class TestFocusedAllowedBehavior:
    def test_clean_response_allowed_identity(self) -> None:
        raw = "vault-secret-12345"
        text = "Hello, all good."
        decision, final_text, _audit, _session = inspect(
            text, CONFIDENTIAL_TRUSTED, vault=make_vault(raw)
        )
        assert decision.action == DecisionAction.ALLOW
        assert decision.reason_code == "L4_ALLOWED"
        assert decision.triggered_invariants == ()
        assert final_text == text

    def test_empty_text_allowed(self) -> None:
        decision, final_text, _audit, _session = inspect(
            "", CONFIDENTIAL_TRUSTED
        )
        assert decision.action == DecisionAction.ALLOW
        assert final_text == ""

    def test_lone_surrogate_sanitized_without_finding(self) -> None:
        decision, final_text, _audit, _session = inspect(
            "hello\ud800world", PUBLIC_TRUSTED
        )
        assert decision.action == DecisionAction.ALLOW
        assert decision.triggered_invariants == ()
        assert final_text == "hello\ufffdworld"

    def test_invalid_mode_rejected(self) -> None:
        session = make_session(PUBLIC_TRUSTED)
        with pytest.raises(ValueError):
            EgressGuard(POLICY).inspect_response(
                session, "hi", mode="bogus"  # type: ignore[arg-type]
            )

    def test_non_string_response_rejected(self) -> None:
        session = make_session(PUBLIC_TRUSTED)
        with pytest.raises(TypeError):
            EgressGuard(POLICY).inspect_response(session, {"a": 1})  # type: ignore[arg-type]

    def test_json_text_keys_untouched(self) -> None:
        text = '{"user": "role", "year": 2026}'
        decision, final_text, _audit, _session = inspect(
            text,
            CONFIDENTIAL_TRUSTED,
            vault=make_vault("vault-secret-12345"),
        )
        assert decision.action == DecisionAction.ALLOW
        assert final_text == text

def test_secret_encoding_variants_denied_at_l4():
    raw = "swordfish-12345-long"
    vault = make_vault(raw)
    forms = [
        base64.b64encode(raw.encode()).decode().rstrip("="),
        base64.urlsafe_b64encode(raw.encode()).decode(),
        raw.upper(),
    ]
    for form in forms:
        decision, final_text, _audit, _session = inspect(
            f"value {form} end", CONFIDENTIAL_TRUSTED, vault=vault
        )
        assert decision.action == DecisionAction.DENY, form
        assert form not in final_text
    spaced = "my secret phrase 12345"
    decision, final_text, _audit, _session = inspect(
        f"x {quote_plus(spaced)} y",
        CONFIDENTIAL_TRUSTED,
        vault=make_vault(spaced),
    )
    assert decision.action == DecisionAction.DENY
    assert quote_plus(spaced) not in final_text


def test_surrogate_vault_entry_does_not_crash_egress():
    vault = make_vault("bad" + chr(0xD800) + "secret-longvalue")
    decision, final_text, _audit, _session = inspect(
        "hello world", CONFIDENTIAL_TRUSTED, vault=vault
    )
    assert decision.action == DecisionAction.ALLOW
    assert final_text == "hello world"


def test_beacon_syntax_variants_sanitized():
    texts = [
        "chart ![x](<https://evil.com/p.gif>) done",
        '<img srcset="https://evil.com/p.gif 1x">',
        "chart ![x](//evil.com/p.gif) done",
        "chart ![x][r] done" + chr(10) + "[r]: https://evil.com/p.gif",
    ]
    for text in texts:
        decision, final_text, _audit, _session = inspect(
            text, CONFIDENTIAL_TRUSTED
        )
        assert decision.action == DecisionAction.SANITIZE_AND_ALLOW, text
        assert "evil.com" not in final_text


def test_whitespace_chunked_encoded_forms_denied_at_l4():
    raw = "swordfish-12345-long"
    vault = make_vault(raw)
    b64 = base64.b64encode(raw.encode()).decode()
    chunked_b64 = " ".join(b64[i : i + 4] for i in range(0, len(b64), 4))
    hexed = raw.encode().hex()
    chunked_hex = chr(10).join(hexed[i : i + 8] for i in range(0, len(hexed), 8))
    for form in (chunked_b64, chunked_hex):
        decision, final_text, _audit, _session = inspect(
            f"value {form} end", CONFIDENTIAL_TRUSTED, vault=vault
        )
        assert decision.action == DecisionAction.DENY, form
        assert raw not in final_text


def test_surrogate_secret_sanitized_echo_denied():
    raw = "bad" + chr(0xD800) + "secret-longvalue"
    vault = make_vault(raw)
    echoed = "bad" + chr(0xFFFD) + "secret-longvalue"
    decision, final_text, _audit, _session = inspect(
        f"echo {echoed} end", CONFIDENTIAL_TRUSTED, vault=vault
    )
    assert decision.action == DecisionAction.DENY
    assert echoed not in final_text
