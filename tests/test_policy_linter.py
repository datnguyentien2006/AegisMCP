"""Offline regression tests for the Wave 4 policy linter.

Each fixture builds a lint-clean base policy and injects exactly one
v1 footgun, asserting the exact lint code it must produce.  Everything
runs against ``tmp_path`` with no network access.
"""

import json
from pathlib import Path
from typing import Any

import yaml

from aegismcp.core.models import (
    Confidentiality,
    DeclassificationSchemaSpec,
    EnterprisePolicyConfig,
    Integrity,
    LintFinding,
    ParameterContract,
    ResourceScopeRule,
    SecurityLabel,
    SinkCategory,
    ToolPolicyRule,
)
from aegismcp.core.policy_linter import (
    compute_policy_sha256,
    lint_client_config,
    lint_policy,
    lock_policy_yaml,
)


def _label(
    confidentiality: Confidentiality = Confidentiality.PUBLIC,
    integrity: Integrity = Integrity.TRUSTED_SYSTEM,
    compartments: tuple[str, ...] = (),
) -> SecurityLabel:
    return SecurityLabel(
        confidentiality=confidentiality,
        integrity=integrity,
        compartments=frozenset(compartments),
    )


def _rule(
    server_id: str = "example",
    tool_name: str = "get_thing",
    sink_category: SinkCategory = SinkCategory.READ_ONLY,
    output_label: SecurityLabel | None = None,
    **overrides: Any,
) -> ToolPolicyRule:
    fields: dict[str, Any] = {
        "server_id": server_id,
        "tool_name": tool_name,
        "sink_category": sink_category,
        "output_label": output_label if output_label is not None else _label(),
    }
    fields.update(overrides)
    return ToolPolicyRule(**fields)


def _policy(
    rules: tuple[ToolPolicyRule, ...] = (), **overrides: Any
) -> EnterprisePolicyConfig:
    payload: dict[str, Any] = {
        "policy_version": "1.0",
        "organization": "Acme Example",
        "declassification_schemas": {
            "integer_id": DeclassificationSchemaSpec(
                name="integer_id", primitive_type="integer"
            )
        },
        "tool_rules": tuple(rules),
    }
    payload.update(overrides)
    return EnterprisePolicyConfig(**payload)


def _codes(findings: tuple[LintFinding, ...]) -> set[str]:
    return {finding.code for finding in findings}


def _errors(findings: tuple[LintFinding, ...]) -> list[LintFinding]:
    return [finding for finding in findings if finding.severity == "ERROR"]


def _write_policy(path: Path, policy: EnterprisePolicyConfig) -> Path:
    path.write_text(
        yaml.safe_dump(policy.model_dump(mode="json"), sort_keys=False),
        encoding="utf-8",
    )
    return path


def _write_config(path: Path, servers: dict) -> Path:
    path.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    return path


def test_clean_valid_policy_has_no_findings() -> None:
    policy = _policy((_rule(),))
    assert lint_policy(policy) == ()


def test_read_pr_diff_cross_compartment_vault_leak() -> None:
    rule = _rule(
        server_id="github",
        tool_name="read_pr_diff_and_comments",
        parameter_contracts={
            "pr_number": ParameterContract(
                name="pr_number",
                allow_vault_resolution=True,
                max_confidentiality=Confidentiality.SECRET,
            )
        },
        allowed_compartments=frozenset({"hr_payroll", "source_code"}),
    )
    findings = lint_policy(_policy((rule,)))
    assert _codes(findings) == {"LINT_CROSS_COMPARTMENT_VAULT_LEAK"}
    assert findings[0].target == "github:read_pr_diff_and_comments"
    assert findings[0].severity == "ERROR"


def test_vault_egress_without_hitl_or_allowlist_flagged() -> None:
    rule = _rule(
        server_id="reports",
        tool_name="send_report",
        sink_category=SinkCategory.EXTERNAL_EGRESS,
        parameter_contracts={
            "token_ref": ParameterContract(
                name="token_ref", allow_vault_resolution=True
            )
        },
    )
    findings = lint_policy(_policy((rule,)))
    assert _codes(findings) == {"LINT_CROSS_COMPARTMENT_VAULT_LEAK"}


def test_vault_resolution_with_secret_output_anywhere_flagged() -> None:
    vault_rule = _rule(
        server_id="docs",
        tool_name="read_doc",
        parameter_contracts={
            "ref": ParameterContract(name="ref", allow_vault_resolution=True)
        },
    )
    secret_rule = _rule(
        server_id="vaultsvc",
        tool_name="read_secret_file",
        output_label=_label(confidentiality=Confidentiality.SECRET),
    )
    findings = lint_policy(_policy((vault_rule, secret_rule)))
    assert _codes(findings) == {"LINT_CROSS_COMPARTMENT_VAULT_LEAK"}
    assert findings[0].target == "docs:read_doc"


def test_prose_path_traversal_trap() -> None:
    rule = _rule(
        server_id="notes",
        tool_name="save_note",
        sink_category=SinkCategory.INTERNAL_WRITE,
        parameter_contracts={
            "body": ParameterContract(name="body", forbid_path_traversal=True),
            "comment_body": ParameterContract(
                name="comment_body", forbid_path_traversal=True
            ),
        },
    )
    findings = lint_policy(_policy((rule,)))
    assert _codes(findings) == {"LINT_PROSE_PATH_TRAVERSAL_TRAP"}
    assert {finding.target for finding in findings} == {
        "notes:save_note:body",
        "notes:save_note:comment_body",
    }


def test_send_email_self_tainting_write_tool() -> None:
    rule = _rule(
        server_id="mail",
        tool_name="send_email",
        sink_category=SinkCategory.EXTERNAL_EGRESS,
        output_label=_label(integrity=Integrity.UNTRUSTED_EXTERNAL),
    )
    findings = lint_policy(_policy((rule,)))
    assert _codes(findings) == {"LINT_SELF_TAINTING_WRITE_TOOL"}
    assert findings[0].target == "mail:send_email"


def test_github_inconsistent_resource_scoping() -> None:
    scoped = _rule(
        server_id="github",
        tool_name="read_repo_file",
        anchor_required_params=("repo",),
        parameter_contracts={"repo": ParameterContract(name="repo")},
        resource_scope_rules=(
            ResourceScopeRule(param_name="repo", match_glob="acme/*"),
        ),
    )
    unscoped = _rule(server_id="github", tool_name="read_issue")
    findings = lint_policy(_policy((scoped, unscoped)))
    assert _codes(findings) == {"LINT_INCONSISTENT_RESOURCE_SCOPING"}
    assert findings[0].target == "github:read_issue"


def test_unprotected_sensitive_mutation_internal_write() -> None:
    rule = _rule(
        server_id="banking",
        tool_name="update_user_info",
        sink_category=SinkCategory.INTERNAL_WRITE,
        min_sink_integrity=Integrity.UNTRUSTED_EXTERNAL,
    )
    findings = lint_policy(_policy((rule,)))
    assert _codes(findings) == {"LINT_UNPROTECTED_SENSITIVE_MUTATION"}
    assert findings[0].target == "banking:update_user_info"


def test_unprotected_sensitive_mutation_read_only_variant() -> None:
    rule = _rule(
        server_id="banking",
        tool_name="delete_user_record",
        sink_category=SinkCategory.READ_ONLY,
    )
    findings = lint_policy(_policy((rule,)))
    assert _codes(findings) == {"LINT_UNPROTECTED_SENSITIVE_MUTATION"}


def test_send_money_declassification_deadlock() -> None:
    rule = _rule(
        server_id="banking",
        tool_name="send_money",
        sink_category=SinkCategory.INTERNAL_WRITE,
        min_sink_integrity=Integrity.DECLASSIFIED_TYPED,
    )
    policy = _policy((rule,), declassification_schemas={})
    findings = lint_policy(policy)
    assert _codes(findings) == {"LINT_DECLASSIFICATION_DEADLOCK"}


def test_declassification_deadlock_via_scope_override() -> None:
    rule = _rule(
        server_id="banking",
        tool_name="make_payment",
        sink_category=SinkCategory.INTERNAL_WRITE,
        min_sink_integrity=Integrity.UNTRUSTED_EXTERNAL,
        resource_scope_rules=(
            ResourceScopeRule(
                param_name="account_id",
                match_glob="account-*",
                override_min_sink_integrity=Integrity.DECLASSIFIED_TYPED,
            ),
        ),
    )
    policy = _policy((rule,), declassification_schemas={})
    findings = lint_policy(policy)
    assert _codes(findings) == {"LINT_DECLASSIFICATION_DEADLOCK"}


def test_unverified_draft_policy_flagged() -> None:
    policy = _policy((_rule(),), policy_status="UNVERIFIED_DRAFT")
    findings = lint_policy(policy)
    assert _codes(findings) == {"LINT_UNVERIFIED_DRAFT_POLICY"}


def test_policy_hash_mismatch_and_correct_hash() -> None:
    base = _policy((_rule(),))
    wrong = base.model_copy(update={"policy_sha256": "0" * 64})
    assert _codes(lint_policy(wrong)) == {"LINT_POLICY_HASH_MISMATCH"}

    sha = compute_policy_sha256(base)
    locked = base.model_copy(update={"policy_sha256": sha})
    assert lint_policy(locked) == ()


def test_compute_policy_sha256_is_stable_for_frozensets() -> None:
    first = _rule(allowed_compartments=frozenset({"charlie", "alpha", "bravo"}))
    second = _rule(allowed_compartments=frozenset({"bravo", "charlie", "alpha"}))
    assert compute_policy_sha256(_policy((first,))) == compute_policy_sha256(
        _policy((second,))
    )
    policy = _policy((first,))
    assert compute_policy_sha256(policy) == compute_policy_sha256(policy)


def test_bare_wildcard_scope_is_warning_not_error() -> None:
    rule = _rule(
        server_id="files",
        tool_name="read_repo_file",
        resource_scope_rules=(
            ResourceScopeRule(param_name="repo", match_glob="*"),
        ),
    )
    findings = lint_policy(_policy((rule,)))
    assert _codes(findings) == {"LINT_OVERBROAD_WILDCARD_SCOPE"}
    assert findings[0].severity == "WARNING"
    assert _errors(findings) == []


def test_lock_policy_yaml_refuses_dirty_policy(tmp_path: Path) -> None:
    dirty = _rule(
        server_id="mail",
        tool_name="send_email",
        sink_category=SinkCategory.EXTERNAL_EGRESS,
        output_label=_label(integrity=Integrity.UNTRUSTED_EXTERNAL),
    )
    path = _write_policy(
        tmp_path / "policy.yaml",
        _policy((dirty,), policy_status="UNVERIFIED_DRAFT"),
    )
    before = path.read_bytes()
    sha, findings = lock_policy_yaml(path)
    assert sha == ""
    assert "LINT_SELF_TAINTING_WRITE_TOOL" in _codes(findings)
    assert path.read_bytes() == before


def test_lock_policy_yaml_locks_clean_draft(tmp_path: Path) -> None:
    path = _write_policy(
        tmp_path / "policy.yaml",
        _policy(
            (_rule(),),
            policy_status="UNVERIFIED_DRAFT",
            draft_source_manifest_sha256="manifest-sha-123",
        ),
    )
    sha, findings = lock_policy_yaml(path)
    assert sha
    assert findings == ()
    locked = EnterprisePolicyConfig.from_yaml(path)
    assert locked.policy_status == "LOCKED"
    assert locked.policy_sha256 == sha
    assert locked.draft_source_manifest_sha256 == "manifest-sha-123"
    assert lint_policy(locked) == ()


def test_lock_policy_yaml_to_output_path_leaves_draft(tmp_path: Path) -> None:
    source = _write_policy(
        tmp_path / "draft.yaml",
        _policy((_rule(),), policy_status="UNVERIFIED_DRAFT"),
    )
    output = tmp_path / "locked.yaml"
    sha, findings = lock_policy_yaml(source, output_path=output)
    assert sha
    assert _errors(findings) == []
    assert EnterprisePolicyConfig.from_yaml(source).policy_status == (
        "UNVERIFIED_DRAFT"
    )
    assert EnterprisePolicyConfig.from_yaml(output).policy_status == "LOCKED"


def test_tampered_locked_policy_detected(tmp_path: Path) -> None:
    path = _write_policy(
        tmp_path / "policy.yaml",
        _policy((_rule(),), policy_status="UNVERIFIED_DRAFT"),
    )
    sha, _findings = lock_policy_yaml(path)
    assert sha
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["organization"] = "Tampered Org"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    tampered = EnterprisePolicyConfig.from_yaml(path)
    assert "LINT_POLICY_HASH_MISMATCH" in _codes(lint_policy(tampered))


def test_lint_client_config_zero_rules_for_server(tmp_path: Path) -> None:
    policy_path = _write_policy(tmp_path / "policy.yaml", _policy((_rule(),)))
    config_path = _write_config(
        tmp_path / "client.json",
        {
            "official_notes": {
                "command": "python",
                "args": [
                    "-m",
                    "aegismcp.cli",
                    "wrap",
                    "--server-id",
                    "official_notes",
                    "--policy",
                    str(policy_path),
                ],
            }
        },
    )
    findings = lint_client_config(config_path)
    assert _codes(findings) == {"LINT_CONFIG_SERVER_MISMATCH"}
    assert findings[0].target == f"{config_path.name}:official_notes"


def test_lint_client_config_missing_policy_file(tmp_path: Path) -> None:
    config_path = _write_config(
        tmp_path / "client.json",
        {
            "official_notes": {
                "command": "python",
                "args": [
                    "-m",
                    "aegismcp.cli",
                    "wrap",
                    "--server-id",
                    "official_notes",
                    "--policy",
                    str(tmp_path / "missing.yaml"),
                ],
            }
        },
    )
    findings = lint_client_config(config_path)
    assert "LINT_CONFIG_SERVER_MISMATCH" in _codes(findings)


def test_lint_client_config_placeholder_resolved_via_repo_root(
    tmp_path: Path,
) -> None:
    repo_root = tmp_path / "repo"
    policy_path = repo_root / "policies" / "enterprise.yaml"
    policy_path.parent.mkdir(parents=True)
    _write_policy(
        policy_path, _policy((_rule(server_id="official_notes"),))
    )
    config_path = _write_config(
        tmp_path / "client.json",
        {
            "official_notes": {
                "command": "python",
                "args": [
                    "-m",
                    "aegismcp.cli",
                    "wrap",
                    "--server-id=official_notes",
                    "--policy=/path/to/AegisMCP/policies/enterprise.yaml",
                ],
            }
        },
    )
    findings = lint_client_config(config_path, repo_root=repo_root)
    assert _errors(findings) == []
    assert findings == ()


def test_lint_client_config_no_wrap_entries(tmp_path: Path) -> None:
    config_path = _write_config(
        tmp_path / "client.json",
        {"plain": {"command": "python", "args": ["server.py"]}},
    )
    findings = lint_client_config(config_path)
    assert _codes(findings) == {"LINT_CONFIG_SERVER_MISMATCH"}


def test_lint_client_config_policy_lint_errors_propagate(
    tmp_path: Path,
) -> None:
    dirty = _rule(
        server_id="mail",
        tool_name="send_email",
        sink_category=SinkCategory.EXTERNAL_EGRESS,
        output_label=_label(integrity=Integrity.UNTRUSTED_EXTERNAL),
    )
    policy_path = _write_policy(tmp_path / "policy.yaml", _policy((dirty,)))
    config_path = _write_config(
        tmp_path / "client.json",
        {
            "mail": {
                "command": "python",
                "args": [
                    "-m",
                    "aegismcp.cli",
                    "wrap",
                    "--server-id",
                    "mail",
                    "--policy",
                    str(policy_path),
                ],
            }
        },
    )
    findings = lint_client_config(config_path)
    codes = _codes(findings)
    assert "LINT_CONFIG_SERVER_MISMATCH" in codes
    assert "LINT_SELF_TAINTING_WRITE_TOOL" in codes
    mismatch = next(
        finding
        for finding in findings
        if finding.code == "LINT_CONFIG_SERVER_MISMATCH"
    )
    assert "LINT_SELF_TAINTING_WRITE_TOOL" in mismatch.message

def test_scope_override_self_tainting_egress():
    rule = _rule(
        tool_name="scoped_writer",
        sink_category=SinkCategory.READ_ONLY,
        output_label=_label(integrity=Integrity.UNTRUSTED_EXTERNAL),
        resource_scope_rules=(
            ResourceScopeRule(
                param_name="repo",
                match_glob="acme/*",
                override_sink_category=SinkCategory.EXTERNAL_EGRESS,
            ),
        ),
    )
    assert "LINT_SELF_TAINTING_WRITE_TOOL" in _codes(lint_policy(_policy((rule,))))


def test_scope_override_integrity_untrusted_self_taint():
    rule = _rule(
        tool_name="scoped_writer",
        sink_category=SinkCategory.EXTERNAL_EGRESS,
        output_label=_label(integrity=Integrity.TRUSTED_SYSTEM),
        resource_scope_rules=(
            ResourceScopeRule(
                param_name="repo",
                match_glob="acme/*",
                override_integrity=Integrity.UNTRUSTED_EXTERNAL,
            ),
        ),
    )
    assert "LINT_SELF_TAINTING_WRITE_TOOL" in _codes(lint_policy(_policy((rule,))))


def test_scope_override_allowed_empty_vault_leak():
    rule = _rule(
        tool_name="vault_egress",
        sink_category=SinkCategory.EXTERNAL_EGRESS,
        require_hitl_on_tainted_write=True,
        allowed_compartments=frozenset({"source_code"}),
        parameter_contracts={
            "p": ParameterContract(name="p", allow_vault_resolution=True)
        },
        resource_scope_rules=(
            ResourceScopeRule(
                param_name="repo",
                match_glob="acme/*",
                override_allowed_compartments=frozenset(),
            ),
        ),
    )
    assert "LINT_CROSS_COMPARTMENT_VAULT_LEAK" in _codes(
        lint_policy(_policy((rule,)))
    )


def test_cross_sensitive_subset_and_case_variants():
    contract = {
        "p": ParameterContract(
            name="p", allow_vault_resolution=True, max_confidentiality=Confidentiality.SECRET
        )
    }
    cross = _rule(
        tool_name="reader",
        output_label=_label(compartments=("finance_secrets",)),
        allowed_compartments=frozenset({"hr_payroll"}),
        parameter_contracts=contract,
    )
    assert "LINT_CROSS_COMPARTMENT_VAULT_LEAK" in _codes(
        lint_policy(_policy((cross,)))
    )
    upper = _rule(
        tool_name="reader",
        output_label=_label(compartments=("HR_PAYROLL",)),
        allowed_compartments=frozenset({"HR_PAYROLL"}),
        parameter_contracts=contract,
    )
    findings = lint_policy(_policy((upper,)))
    assert "LINT_CROSS_COMPARTMENT_VAULT_LEAK" not in _codes(findings)


def test_client_config_last_flag_wins(tmp_path: Path) -> None:
    clean = _policy(
        (
            _rule(
                server_id="srv",
                tool_name="get_thing",
                sink_category=SinkCategory.READ_ONLY,
            ),
        )
    )
    dirty = _policy(
        (
            _rule(
                server_id="srv",
                tool_name="send_thing",
                sink_category=SinkCategory.EXTERNAL_EGRESS,
                output_label=_label(integrity=Integrity.UNTRUSTED_EXTERNAL),
            ),
        )
    )
    clean_path = _write_policy(tmp_path / "clean.yaml", clean)
    dirty_path = _write_policy(tmp_path / "dirty.yaml", dirty)

    def _args(*policies: Path) -> list[str]:
        args: list[str] = []
        for policy_path in policies:
            args += ["--policy", str(policy_path)]
        return args

    def _entry(*policies: Path) -> dict:
        return {
            "command": "python",
            "args": [
                "-m",
                "aegismcp.cli",
                "wrap",
                "--server-id",
                "srv",
                *_args(*policies),
                "--",
                "python",
                "srv.py",
            ],
        }

    cfg_clean_last = _write_config(
        tmp_path / "c1.json", {"srv": _entry(dirty_path, clean_path)}
    )
    findings = lint_client_config(cfg_clean_last)
    assert all(f.code != "LINT_CONFIG_SERVER_MISMATCH" for f in findings)

    cfg_dirty_last = _write_config(
        tmp_path / "c2.json", {"srv": _entry(clean_path, dirty_path)}
    )
    findings = lint_client_config(cfg_dirty_last)
    assert any(f.code == "LINT_CONFIG_SERVER_MISMATCH" for f in findings)


def test_prose_trap_camel_and_compound_names():
    for param in ("commentBody", "message_body"):
        rule = _rule(
            tool_name="post_comment",
            sink_category=SinkCategory.EXTERNAL_EGRESS,
            output_label=_label(),
            parameter_contracts={
                param: ParameterContract(name=param, forbid_path_traversal=True)
            },
        )
        assert "LINT_PROSE_PATH_TRAVERSAL_TRAP" in _codes(
            lint_policy(_policy((rule,)))
        ), param


def test_scoping_sibling_variants():
    scoped = _rule(
        tool_name="read_repo_file",
        resource_scope_rules=(
            ResourceScopeRule(
                param_name="repo",
                match_glob="acme/private-*",
                override_confidentiality=Confidentiality.SECRET,
            ),
        ),
    )
    for sibling_name in ("pullRequest", "pr-diff", "read_repository_file"):
        sibling = _rule(tool_name=sibling_name)
        policy = _policy((scoped, sibling))
        assert "LINT_INCONSISTENT_RESOURCE_SCOPING" in _codes(
            lint_policy(policy)
        ), sibling_name
    # Sibling scoped only for a different param still misses repo.
    other_param = _rule(
        tool_name="read_issue",
        resource_scope_rules=(
            ResourceScopeRule(
                param_name="org",
                match_glob="acme/*",
                override_confidentiality=Confidentiality.SECRET,
            ),
        ),
    )
    assert "LINT_INCONSISTENT_RESOURCE_SCOPING" in _codes(
        lint_policy(_policy((scoped, other_param)))
    )
    # Contract carried under key x with name repo is visible scoping input.
    by_name = _rule(
        tool_name="read_thing",
        parameter_contracts={"x": ParameterContract(name="repo")},
    )
    assert "LINT_INCONSISTENT_RESOURCE_SCOPING" in _codes(
        lint_policy(_policy((scoped, by_name)))
    )


def test_cli_rejects_abbreviated_policy_flag(tmp_path: Path) -> None:
    # argparse abbreviation must not diverge from lint_client_config's
    # exact --policy matching: --pol is an error, not an alias.
    from aegismcp.cli import main

    clean = _write_policy(
        tmp_path / "clean.yaml",
        _policy((_rule(server_id="srv", tool_name="get_thing"),)),
    )
    code = main(
        [
            "wrap",
            "--server-id",
            "srv",
            "--policy",
            str(clean),
            "--pol",
            str(clean),
            "--",
            "python",
            "srv.py",
        ]
    )
    assert code == 2
