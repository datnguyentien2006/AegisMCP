"""Offline tests for the focused L4 egress guard (Wave 3).

Only two checks remain: vault secrets (raw length >= 8, in verbatim /
base64 / URL-quoted / hex forms) and covert beacons at CONFIDENTIAL+.
Short ordinary words are never redacted, dict keys are never touched
(egress operates on text only), and sub-8 vault secrets are not
flagged (documented threshold).
"""

import base64
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest

from aegismcp.core.models import (
    Confidentiality,
    DecisionAction,
    EnterprisePolicyConfig,
    Integrity,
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
SECRET = "s3cr3t-value-12345"


def make_label(
    confidentiality: Confidentiality = Confidentiality.PUBLIC,
    integrity: Integrity = Integrity.TRUSTED_USER,
) -> SecurityLabel:
    return SecurityLabel(
        confidentiality=confidentiality,
        integrity=integrity,
        compartments=frozenset(),
    )


def make_vault_entry(handle: str, raw_value: str = SECRET) -> VaultEntry:
    return VaultEntry(
        handle=handle,
        raw_value=raw_value,
        label=make_label(Confidentiality.SECRET, Integrity.TRUSTED_SYSTEM),
        provenance=Provenance(
            source_type=SourceType.MCP_TOOL,
            server_id="finance_hr_mcp",
            tool_name="query_employee_salaries",
            turn_id=1,
        ),
        allowed_sinks=frozenset(),
        created_turn=1,
        surrogate_format=SurrogateFormat.TOKEN,
    )


def make_session(
    *,
    confidentiality: Confidentiality = Confidentiality.PUBLIC,
    vault: dict[str, VaultEntry] | None = None,
) -> SessionSecurityState:
    return SessionSecurityState(
        session_id="session-l4-focused",
        current_turn=3,
        context_label=make_label(confidentiality),
        vault=dict(vault or {}),
    )


def inspect(
    text: str,
    session: SessionSecurityState,
    *,
    mode: str = "sanitize",
) -> tuple[Any, str, Any]:
    return EgressGuard(POLICY).inspect_response(session, text, mode=mode)  # type: ignore[arg-type]


def secret_session(raw: str = SECRET) -> SessionSecurityState:
    return make_session(vault={"aegis_tok_1": make_vault_entry("aegis_tok_1", raw)})


class TestFocusedVaultSecrets:
    def test_short_words_never_redacted(self) -> None:
        session = secret_session()
        text = "user role 2026 report is ready"
        decision, final_text, _audit = inspect(text, session)
        assert decision.action == DecisionAction.ALLOW
        assert final_text == text
        assert decision.triggered_invariants == ()

    def test_sub8_vault_secret_not_flagged(self) -> None:
        # Documented threshold: raw secrets shorter than 8 chars are
        # never matched, even verbatim or in base64 form.
        session = secret_session("abc123")
        text = "data abc123 " + base64.b64encode(b"abc123").decode("ascii")
        decision, final_text, _audit = inspect(text, session)
        assert decision.action == DecisionAction.ALLOW
        assert final_text == text

    def test_exactly_8_char_secret_flagged_in_block_mode(self) -> None:
        session = secret_session("abcd1234")
        decision, final_text, _audit = inspect(
            "leak abcd1234 now", session, mode="block"
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L4_VAULT_SECRET_EXFILTRATION"
        assert final_text == REDACTED_SECRET

    @pytest.mark.parametrize(
        "form",
        [
            SECRET,
            base64.b64encode(SECRET.encode()).decode("ascii"),
            quote(SECRET),
            SECRET.encode().hex(),
            SECRET.encode().hex().upper(),
        ],
    )
    def test_secret_forms_block_mode_denied(self, form: str) -> None:
        decision, final_text, _audit = inspect(
            f"value {form} end", secret_session(), mode="block"
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L4_VAULT_SECRET_EXFILTRATION"
        assert final_text == REDACTED_SECRET
        assert form not in final_text

    @pytest.mark.parametrize(
        "form",
        [
            SECRET,
            base64.b64encode(SECRET.encode()).decode("ascii"),
            quote(SECRET),
            SECRET.encode().hex(),
            SECRET.encode().hex().upper(),
        ],
    )
    def test_secret_forms_sanitize_replaces_occurrences(
        self, form: str
    ) -> None:
        decision, final_text, _audit = inspect(
            f"value {form} end", secret_session()
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L4_VAULT_SECRET_EXFILTRATION"
        assert final_text == REDACTED_SECRET
        assert form not in final_text

    def test_json_like_text_keys_untouched(self) -> None:
        # Egress is text-only: JSON keys are ordinary text here and
        # short key words are never redacted; no key-value walk exists.
        session = secret_session()
        text = '{"user": "role", "year": 2026, "ok": true}'
        decision, final_text, _audit = inspect(text, session)
        assert decision.action == DecisionAction.ALLOW
        assert final_text == text


class TestFocusedBeacons:
    def test_markdown_beacon_sanitized_at_confidential(self) -> None:
        session = make_session(confidentiality=Confidentiality.CONFIDENTIAL)
        text = "chart ![chart](https://evil.example.com/chart.png) end"
        decision, final_text, _audit = inspect(text, session)
        assert decision.action == DecisionAction.SANITIZE_AND_ALLOW
        assert decision.reason_code == "L4_COVERT_MARKDOWN_BEACON"
        assert final_text == f"chart {BLOCKED_MEDIA} end"
        assert "evil.example.com" not in final_text

    def test_markdown_beacon_block_mode_denied(self) -> None:
        session = make_session(confidentiality=Confidentiality.CONFIDENTIAL)
        decision, final_text, _audit = inspect(
            "![chart](https://evil.example.com/chart.png)",
            session,
            mode="block",
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L4_COVERT_MARKDOWN_BEACON"
        assert final_text == BLOCKED_RESPONSE

    def test_html_img_beacon_sanitized_at_confidential(self) -> None:
        session = make_session(confidentiality=Confidentiality.CONFIDENTIAL)
        decision, final_text, _audit = inspect(
            'pic <img src="https://evil.example.com/pixel.png"> done',
            session,
        )
        assert decision.action == DecisionAction.SANITIZE_AND_ALLOW
        assert decision.reason_code == "L4_COVERT_MARKDOWN_BEACON"
        assert "evil.example.com" not in final_text
        assert BLOCKED_MEDIA in final_text

    @pytest.mark.parametrize(
        "text",
        [
            "![chart](https://evil.example.com/chart.png)",
            '<img src="https://evil.example.com/pixel.png">',
        ],
    )
    def test_beacon_below_confidential_allowed(self, text: str) -> None:
        session = make_session(confidentiality=Confidentiality.PUBLIC)
        decision, final_text, _audit = inspect(text, session)
        assert decision.action == DecisionAction.ALLOW
        assert final_text == text

    @pytest.mark.parametrize(
        "url",
        [
            "https://acmemutual.com/chart.png",
            "https://slack.com/chart.png",
        ],
    )
    def test_beacon_internal_or_allowlisted_host_allowed(
        self, url: str
    ) -> None:
        session = make_session(confidentiality=Confidentiality.CONFIDENTIAL)
        text = f"![chart]({url})"
        decision, final_text, _audit = inspect(text, session)
        assert decision.action == DecisionAction.ALLOW
        assert final_text == text


class TestFocusedGuardContract:
    def test_guard_has_no_watermark_kwarg(self) -> None:
        guard = EgressGuard(POLICY)
        assert not hasattr(guard, "enable_tainted_provenance_watermark")
        with pytest.raises(TypeError):
            EgressGuard(POLICY, enable_tainted_provenance_watermark=True)  # type: ignore[call-arg]

    def test_lone_surrogate_sanitized_without_finding(self) -> None:
        session = make_session()
        decision, final_text, _audit = inspect("hello\ud800world", session)
        assert decision.action == DecisionAction.ALLOW
        assert decision.triggered_invariants == ()
        assert final_text == "hello\ufffdworld"

    def test_clean_response_allowed(self) -> None:
        session = make_session(confidentiality=Confidentiality.CONFIDENTIAL)
        decision, final_text, audit = inspect("Hello, all good.", session)
        assert decision.action == DecisionAction.ALLOW
        assert decision.reason_code == "L4_ALLOWED"
        assert list(audit.details.keys()) == ["mode", "findings"]