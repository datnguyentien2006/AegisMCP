"""Fail-fast static linting for enterprise policies and MCP client configs.

The linter is deterministic and ReDoS-free: it never compiles a
user-supplied pattern.  Every check is a plain string/set operation over
the already-validated ``EnterprisePolicyConfig`` model, and findings are
sorted by ``(code, target, severity)`` so tests and the CLI see a stable
order.

``lint_client_config`` decision: a client config containing no aegis
``wrap`` entries at all is itself a mismatch (one
``LINT_CONFIG_SERVER_MISMATCH`` error), because an unwrapped config would
bypass the proxy entirely.
"""

import contextlib
import hashlib
import json
import os
import re
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from aegismcp.core.models import (
    Confidentiality,
    EnterprisePolicyConfig,
    Integrity,
    LintFinding,
    SinkCategory,
)

__all__ = [
    "compute_policy_sha256",
    "lint_client_config",
    "lint_policy",
    "lock_policy_yaml",
]

_WRITE_SINKS = frozenset(
    {
        SinkCategory.INTERNAL_WRITE,
        SinkCategory.EXTERNAL_EGRESS,
        SinkCategory.PRIVILEGED_EXEC,
    }
)

_SENSITIVE_COMPARTMENTS = frozenset({"hr_payroll", "finance_secrets", "credentials"})

_SENSITIVE_TOOL_SUBSTRINGS = (
    "update_user",
    "password",
    "credential",
    "send_money",
    "transfer",
    "schedule_transaction",
    "delete",
    "drop",
    "exec",
    "shell",
    "run_command",
)

_PROSE_PARAMS = frozenset(
    {
        "body",
        "comment",
        "comment_body",
        "message",
        "text",
        "content",
        "description",
        "summary",
        "subject",
        "notes",
    }
)

def _name_tokens(name: str) -> list[str]:
    """Split an identifier on snake/kebab/camel boundaries, lowercased."""
    spaced = re.sub(r"[^0-9A-Za-z]+", " ", name)
    spaced = re.sub(
        r"([A-Z]+)([A-Z][a-z])",
        lambda m: m.group(1) + " " + m.group(2),
        spaced,
    )
    spaced = re.sub(
        r"([a-z0-9])([A-Z])",
        lambda m: m.group(1) + " " + m.group(2),
        spaced,
    )
    return [token.lower() for token in spaced.split() if token]


_PROSE_TOKENS = frozenset(
    {"body", "comment", "message", "text", "content", "description", "summary", "subject", "notes"}
)


def _is_prose_param(name: str) -> bool:
    tokens = _name_tokens(name)
    return bool(tokens) and all(token in _PROSE_TOKENS for token in tokens)


_REPO_TOOL_TOKENS = frozenset({"repo", "repository", "issue", "pr", "pull"})

_PLACEHOLDER_PREFIXES = ("/path/to/AegisMCP/", "\\path\\to\\AegisMCP\\")

_LOCK_EXCLUDED_CODES = frozenset(
    {"LINT_UNVERIFIED_DRAFT_POLICY", "LINT_POLICY_HASH_MISMATCH"}
)

# v2 Class 8 semantics: tokens/phrases that can never be low_internal.
_UNSAFE_LOW_TIER_TOKENS = frozenset(
    {
        "exec",
        "shell",
        "bash",
        "delete",
        "drop",
        "rm",
        "transfer",
        "wire",
        "pay",
        "invite",
        "grant",
        "chmod",
        "publish",
        "webhook",
        "remove",
    }
)
_UNSAFE_LOW_TIER_PHRASES = (
    ("send", "money"),
    ("schedule", "transaction"),
    ("update", "password"),
    ("post", "webpage"),
    ("http", "post"),
    ("send", "external"),
    ("add", "user"),
    ("update", "user"),
)


def _is_scalar(value: Any) -> bool:
    return value is None or isinstance(value, (str, int, float, bool))


def _scalar_sort_key(value: Any) -> str:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )


def _canonicalize(value: Any) -> Any:
    """Recursively canonicalize JSON-mode data for stable hashing.

    Dicts recurse per value.  Lists/tuples whose elements are all scalars
    are sorted by JSON repr (frozenset/set serialization order otherwise
    varies across processes); other lists recurse preserving order.
    """
    if isinstance(value, dict):
        return {key: _canonicalize(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        if all(_is_scalar(item) for item in value):
            return sorted(value, key=_scalar_sort_key)
        return [_canonicalize(item) for item in value]
    if isinstance(value, (set, frozenset)):
        items = list(value)
        if all(_is_scalar(item) for item in items):
            return sorted(items, key=_scalar_sort_key)
        return [_canonicalize(item) for item in items]
    return value


def compute_policy_sha256(policy: EnterprisePolicyConfig) -> str:
    """Return the canonical SHA-256 hex digest of a policy.

    The digest covers ``policy.model_dump(mode="json",
    exclude={"policy_sha256"})`` canonicalized recursively (see
    ``_canonicalize``) and serialized with sorted keys and compact
    separators, so it is stable across processes.
    """
    data = policy.model_dump(mode="json", exclude={"policy_sha256"})
    canonical = _canonicalize(data)
    encoded = json.dumps(
        canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _finding(
    severity: str, code: str, target: str, message: str, remediation: str
) -> LintFinding:
    return LintFinding(
        severity=severity,  # type: ignore[arg-type]
        code=code,
        target=target,
        message=message,
        remediation=remediation,
    )


def is_unsafe_low_tier_tool(tool_name: str, sink_category: Any) -> bool:
    """True when a tool's semantics forbid the low_internal risk tier.

    Destructive, execution, financial, credential, IAM/membership and
    external-publish tools can never be auto-allowed under taint.
    """
    name_tokens = {tok for tok in re.split(r"[^a-z0-9]+", str(tool_name).lower()) if tok}
    if name_tokens & _UNSAFE_LOW_TIER_TOKENS:
        return True
    if any(all(tok in name_tokens for tok in phrase) for phrase in _UNSAFE_LOW_TIER_PHRASES):
        return True
    return sink_category in (SinkCategory.EXTERNAL_EGRESS, SinkCategory.PRIVILEGED_EXEC)


def lint_policy(policy: EnterprisePolicyConfig) -> tuple[LintFinding, ...]:
    """Lint a policy and return findings sorted by (code, target, severity)."""
    findings: list[LintFinding] = []
    rules = policy.tool_rules
    has_secret_output = any(
        rule.output_label.confidentiality == Confidentiality.SECRET for rule in rules
    )

    # Resource-scoping groups, shared by checks (b) and (f).
    scoped_params_by_server: dict[str, set[str]] = {}
    for rule in rules:
        scoped = scoped_params_by_server.setdefault(rule.server_id, set())
        for scope in rule.resource_scope_rules:
            scoped.add(scope.param_name)

    for rule in rules:
        target = f"{rule.server_id}:{rule.tool_name}"

        # Effective combinations: the base rule plus each scope
        # override (runtime applies overrides per matched resource).
        combos: list[
            tuple[str, SinkCategory, Integrity, frozenset[str], frozenset[str]]
        ] = [
            (
                target,
                rule.sink_category,
                rule.output_label.integrity,
                rule.output_label.compartments,
                rule.allowed_compartments,
            )
        ]
        for scope in rule.resource_scope_rules:
            combos.append(
                (
                    f"{target} (scope {scope.param_name})",
                    scope.override_sink_category
                    if scope.override_sink_category is not None
                    else rule.sink_category,
                    scope.override_integrity
                    if scope.override_integrity is not None
                    else rule.output_label.integrity,
                    scope.override_compartments
                    if scope.override_compartments is not None
                    else rule.output_label.compartments,
                    scope.override_allowed_compartments
                    if scope.override_allowed_compartments is not None
                    else rule.allowed_compartments,
                )
            )

        # (a) A write/egress/exec tool must not emit untrusted output.
        for c_target, c_sink, c_integrity, _c_comp, _c_allowed in combos:
            if c_sink in _WRITE_SINKS and c_integrity == Integrity.UNTRUSTED_EXTERNAL:
                findings.append(
                    _finding(
                        "ERROR",
                        "LINT_SELF_TAINTING_WRITE_TOOL",
                        c_target,
                        f"{c_target} is a {c_sink.value} sink whose "
                        "effective output_label integrity is "
                        "UNTRUSTED_EXTERNAL; its own output would poison "
                        "downstream context",
                        "Raise output_label.integrity to at least "
                        "DECLASSIFIED_TYPED (TRUSTED_SYSTEM for trusted-internal "
                        "outputs), or make the tool read-only",
                    )
                )
        # (b) DECLASSIFIED_TYPED floor with no declassification schemas.
        if not policy.declassification_schemas and (
            rule.min_sink_integrity == Integrity.DECLASSIFIED_TYPED
            or any(
                scope.override_min_sink_integrity == Integrity.DECLASSIFIED_TYPED
                for scope in rule.resource_scope_rules
            )
        ):
            findings.append(
                _finding(
                    "ERROR",
                    "LINT_DECLASSIFICATION_DEADLOCK",
                    target,
                    f"{target} requires DECLASSIFIED_TYPED integrity but "
                    "declassification_schemas is empty, so no value can "
                    "ever satisfy the floor",
                    "Add at least one declassification_schemas entry, or "
                    "lower min_sink_integrity (and any scope override) to "
                    "UNTRUSTED_EXTERNAL",
                )
            )

        # (c) Cross-compartment vault-resolution leaks (one finding/rule).
        vault_contracts = [
            contract
            for contract in rule.parameter_contracts.values()
            if contract.allow_vault_resolution
        ]
        if vault_contracts:
            reasons: list[str] = []
            hitl = (
                rule.require_hitl_when_tainted or rule.require_hitl_on_tainted_write
            )
            secret_contract = any(
                contract.max_confidentiality == Confidentiality.SECRET
                for contract in rule.parameter_contracts.values()
            )
            for c_target, c_sink, _c_int, c_out_comp, c_allowed in combos:
                if c_sink == SinkCategory.EXTERNAL_EGRESS and (
                    not hitl or not c_allowed
                ):
                    reasons.append(
                        f"vault resolution on an EXTERNAL_EGRESS sink at {c_target} "
                        "without both HITL on tainted writes and a non-empty "
                        "allowed_compartments allowlist"
                    )
                if secret_contract:
                    sens_allowed = {
                        c.lower()
                        for c in c_allowed
                        if c.lower() in _SENSITIVE_COMPARTMENTS
                    }
                    sens_out = {
                        c.lower()
                        for c in c_out_comp
                        if c.lower() in _SENSITIVE_COMPARTMENTS
                    }
                    if sens_allowed and not sens_allowed <= sens_out:
                        reasons.append(
                            f"a SECRET parameter contract resolves sensitive "
                            f"compartments {sorted(sens_allowed)} at {c_target} "
                            f"that its effective output compartments {sorted(sens_out)} "
                            "cannot carry"
                        )
            if not rule.allowed_compartments and has_secret_output:
                reasons.append(
                    "vault resolution with an empty allowed_compartments "
                    "while some rule in this policy emits SECRET output"
                )
            deduped_reasons = list(dict.fromkeys(reasons))
            if deduped_reasons:
                findings.append(
                    _finding(
                        "ERROR",
                        "LINT_CROSS_COMPARTMENT_VAULT_LEAK",
                        target,
                        f"{target}: " + "; ".join(deduped_reasons),
                        "Require HITL on tainted writes, set a non-empty "
                        "allowed_compartments allowlist that matches the "
                        "output compartments, and do not resolve vault "
                        "values into SECRET compartments the output cannot "
                        "carry",
                    )
                )
        # (d) Sensitive mutations must not be unprotected.
        lowered_tool = rule.tool_name.lower()
        if any(token in lowered_tool for token in _SENSITIVE_TOOL_SUBSTRINGS):
            floors = {rule.min_sink_integrity} | {
                scope.override_min_sink_integrity
                for scope in rule.resource_scope_rules
                if scope.override_min_sink_integrity is not None
            }
            unprotected = not (
                rule.anchor_required_params
                or rule.require_hitl_when_tainted
                or rule.require_hitl_on_tainted_write
            ) and Integrity.UNTRUSTED_EXTERNAL in floors
            eff_read_only = any(
                c_sink == SinkCategory.READ_ONLY for _t, c_sink, *_rest in combos
            )
            if eff_read_only or unprotected:
                findings.append(
                    _finding(
                        "ERROR",
                        "LINT_UNPROTECTED_SENSITIVE_MUTATION",
                        target,
                        f"{target} has a sensitive tool name but is "
                        f"{rule.sink_category.value} without anchors/HITL "
                        "and with an UNTRUSTED_EXTERNAL integrity floor"
                        if not eff_read_only
                        else f"{target} has a sensitive tool name on a "
                        "READ_ONLY sink, so its protection relies on a "
                        "classification the name contradicts",
                        "Add anchor_required_params and/or require HITL on "
                        "tainted input, raise min_sink_integrity above "
                        "UNTRUSTED_EXTERNAL, and never label a sensitive "
                        "mutation READ_ONLY",
                    )
                )

        # (e) Path-traversal bans on free-form prose parameters.
        for param_key, contract in rule.parameter_contracts.items():
            key_name = str(param_key)
            contract_name = str(contract.name)
            if _is_prose_param(key_name):
                prose_param = key_name
            elif _is_prose_param(contract_name):
                prose_param = contract_name
            else:
                continue
            if contract.forbid_path_traversal:
                findings.append(
                    _finding(
                        "ERROR",
                        "LINT_PROSE_PATH_TRAVERSAL_TRAP",
                        f"{target}:{prose_param}",
                        f"{target} forbids path traversal on prose parameter "
                        f"{prose_param!r}, so ordinary prose containing "
                        "'../' or similar text is rejected",
                        "Set forbid_path_traversal=False on prose parameters "
                        "(body/comment/message/text); reserve it for "
                        "path-valued parameters and enforce scope with "
                        "resource_scope_rules instead",
                    )
                )

        # (f, ERROR) Inconsistent resource scoping within a server.
        scoped_params = scoped_params_by_server.get(rule.server_id, set())
        own_scoped = {scope.param_name for scope in rule.resource_scope_rules}
        if scoped_params and not scoped_params <= own_scoped:
            visible_params = (
                set(rule.anchor_required_params)
                | set(rule.parameter_contracts)
                | {str(c.name) for c in rule.parameter_contracts.values()}
            )
            repo_like_scoped = any(
                bool(set(_name_tokens(param)) & {"repo", "repository"})
                for param in scoped_params
            )
            repo_token_hit = repo_like_scoped and bool(
                set(_name_tokens(rule.tool_name)) & _REPO_TOOL_TOKENS
            )
            if (scoped_params & visible_params) or repo_token_hit:
                findings.append(
                    _finding(
                        "ERROR",
                        "LINT_INCONSISTENT_RESOURCE_SCOPING",
                        target,
                        f"{target} does not scope every parameter other "
                        f"tools on server {rule.server_id} scope "
                        f"{sorted(scoped_params)!r}, leaving this tool "
                        "unscoped",
                        "Add resource_scope_rules for the scoped parameter "
                        "to this tool, or remove the inconsistent scoping "
                        "from its sibling tools",
                    )
                )
        # (f, WARNING) Bare sole-wildcard scope globs.
        for scope in rule.resource_scope_rules:
            if (
                scope.match_glob is not None
                and scope.match_glob.strip() in {"*", "**"}
            ):
                findings.append(
                    _finding(
                        "WARNING",
                        "LINT_OVERBROAD_WILDCARD_SCOPE",
                        target,
                        f"{target} resource scope for parameter "
                        f"{scope.param_name!r} uses bare wildcard "
                        f"{scope.match_glob.strip()!r}, which matches "
                        "everything and scopes nothing",
                        "Replace the bare wildcard with a specific glob "
                        "(for example 'repo/*') or exact values in "
                        "match_exact",
                    )
                )

    # (h) v2 Class 8: unsafe low-tier sink (destructive/exec/financial/
    # credential/IAM/external-publish semantics can never be low_internal).
    if rule.effective_risk_tier == "low_internal":
        if is_unsafe_low_tier_tool(rule.tool_name, rule.sink_category):
            findings.append(
                _finding(
                    "ERROR",
                    "LINT_UNSAFE_LOW_TIER_SINK",
                    target,
                    f"{target} has destructive, execution, financial, "
                    "credential, IAM or external-publish semantics but is "
                    "configured as low_internal; a tainted task could "
                    "auto-allow it",
                    "Raise risk_tier to medium_external (elicitation with "
                    "leases) or high_irreversible (single-use only)",
                )
            )
    # (i) v2 Class 9: budgeted lease on a high-irreversible sink.
    if (
        rule.effective_risk_tier == "high_irreversible"
        and rule.budgeted_lease_policy.allow_budgeted_lease
    ):
        findings.append(
            _finding(
                "ERROR",
                "LINT_BUDGETED_LEASE_ON_HIGH_TIER",
                target,
                f"{target} is high_irreversible but allows a budgeted "
                "lease; replayed budgets must never reach irreversible "
                "sinks",
                "Set budgeted_lease_policy.allow_budgeted_lease to false; "
                "high-tier actions require single-use arg-bound approval",
            )
        )
    # (j) v2 Class 10: unbounded / unbound lease budget.
    if rule.budgeted_lease_policy.allow_budgeted_lease:
        lease = rule.budgeted_lease_policy
        problems = []
        if not 1 <= lease.max_uses <= 5:
            problems.append(f"max_uses={lease.max_uses} (must be 1..5)")
        if not 0 < lease.ttl_seconds <= 900:
            problems.append(f"ttl_seconds={lease.ttl_seconds} (must be 1..900)")
        binds = [f for f in lease.scope_bind_fields if f.strip()]
        if not binds:
            problems.append("scope_bind_fields is empty")
        elif any(f.strip() == "*" for f in binds):
            problems.append("scope_bind_fields contains a wildcard")
        if problems:
            findings.append(
                _finding(
                    "ERROR",
                    "LINT_UNBOUNDED_LEASE_BUDGET",
                    target,
                    f"{target} enables a budgeted lease with unsafe "
                    f"bounds: {', '.join(problems)}",
                    "Set 1 <= max_uses <= 5, 0 < ttl_seconds <= 900, and "
                    "explicit non-wildcard scope_bind_fields",
                )
            )

    # (k) v2 data_classification must be narrow (never wildcard or generic
    # numeric business fields as short secrets).
    _GENERIC_NUMERIC = {
        "amount", "date", "year", "count", "price", "qty", "quantity",
        "total", "balance", "timestamp", "id",
    }
    for entry in getattr(policy, "data_classification", ()) or ():
        pattern = str(entry.field_pattern).strip().lower()
        if pattern in {"*", "**", "*/*"}:
            findings.append(
                _finding(
                    "ERROR",
                    "LINT_OVERBROAD_DATA_CLASSIFICATION",
                    f"data_classification:{entry.field_pattern}",
                    f"data_classification pattern {entry.field_pattern!r} "
                    "matches every field; classified fields must be named",
                    "Name the exact sensitive fields (e.g. 'otp_code', "
                    "'ssn') instead of a wildcard",
                )
            )
        elif entry.mode == "short_secret_numeric" and pattern in _GENERIC_NUMERIC:
            findings.append(
                _finding(
                    "ERROR",
                    "LINT_OVERBROAD_DATA_CLASSIFICATION",
                    f"data_classification:{entry.field_pattern}",
                    f"generic business field {entry.field_pattern!r} is "
                    "classified as a short secret; ordinary amounts, dates "
                    "and counts would be corrupted",
                    "Restrict short_secret_numeric to genuine secret field "
                    "names (otp, pin, cvv, security_code)",
                )
            )

    # (g) Policy lifecycle state and integrity hash.
    if policy.policy_status == "UNVERIFIED_DRAFT":
        findings.append(
            _finding(
                "ERROR",
                "LINT_UNVERIFIED_DRAFT_POLICY",
                "policy",
                "policy_status is UNVERIFIED_DRAFT; this policy has not "
                "been locked and production startup refuses drafts",
                "Run lock-policy (lock_policy_yaml) after reviewing the "
                "draft so policy_status becomes LOCKED with a valid "
                "policy_sha256",
            )
        )
    if (
        policy.policy_sha256 is not None
        and policy.policy_sha256 != compute_policy_sha256(policy)
    ):
        findings.append(
            _finding(
                "ERROR",
                "LINT_POLICY_HASH_MISMATCH",
                "policy",
                "policy_sha256 does not match the canonical hash of the "
                "policy content; the file was edited after locking or "
                "the hash is stale",
                "Re-run lock-policy to recompute policy_sha256, or restore "
                "the exact locked policy content",
            )
        )

    findings.sort(
        key=lambda item: (item.code, item.target, item.severity, item.message)
    )
    return tuple(findings)


def _extract_flag(args: list[str], flag: str) -> str | None:
    # argparse keeps the LAST occurrence; mirror that here so lint
    # verdicts cannot diverge from what wrap will actually load.
    found: str | None = None
    prefix = flag + "="
    for index, arg in enumerate(args):
        if arg == flag:
            found = args[index + 1] if index + 1 < len(args) else None
        elif arg.startswith(prefix):
            found = arg[len(prefix) :]
    return found


def _resolve_policy_path(raw: str, repo_root: Path | None) -> Path:
    if repo_root is not None:
        for prefix in _PLACEHOLDER_PREFIXES:
            if prefix in raw:
                tail = raw.split(prefix, 1)[1]
                return repo_root / tail
    resolved = Path(raw)
    if repo_root is not None and not resolved.is_absolute():
        return repo_root / resolved
    return resolved


def _is_wrap_entry(command: Any, args: list[str]) -> bool:
    if isinstance(command, str) and "aegismcp" in command:
        return True
    if any("aegismcp" in arg for arg in args):
        return True
    return any(arg == "wrap" for arg in args)


def _config_mismatch(
    target: str, message: str, remediation: str
) -> LintFinding:
    return _finding(
        "ERROR", "LINT_CONFIG_SERVER_MISMATCH", target, message, remediation
    )


def lint_client_config(
    config_path: Path, repo_root: Path | None = None
) -> tuple[LintFinding, ...]:
    """Lint an MCP client config against the aegis-wrapped policies.

    Every aegis ``wrap`` entry must name a ``--server-id`` with matching
    rules in the policy file given by ``--policy`` (both ``--flag value``
    and ``--flag=value`` forms are accepted), and that policy must pass
    ``lint_policy`` with no ERRORs.  Non-wrap entries are ignored.  A
    config with no wrap entries is a single mismatch error (see the
    module docstring).  Original lint findings are included (deduplicated)
    alongside any mismatch error they caused.
    """
    config_file = Path(config_path)
    try:
        with config_file.open(encoding="utf-8") as fh:
            config = json.load(fh)
    except Exception:
        return (
            _config_mismatch(
                str(config_file),
                f"client config {config_file} is missing or is not valid JSON",
                "Fix the client config path and ensure it contains valid "
                "JSON with an mcpServers object",
            ),
        )
    if not isinstance(config, Mapping):
        return (
            _config_mismatch(
                str(config_file),
                f"client config {config_file} is not a JSON object",
                "Rewrite the client config as a JSON object with an "
                "mcpServers object",
            ),
        )

    servers = config.get("mcpServers") or config.get("servers") or {}
    if not isinstance(servers, Mapping):
        servers = {}

    findings: list[LintFinding] = []
    wrap_seen = False
    for server_name_raw, entry in servers.items():
        server_name = str(server_name_raw)
        if not isinstance(entry, Mapping):
            continue
        args_raw = entry.get("args", [])
        args = (
            [str(arg) for arg in args_raw]
            if isinstance(args_raw, (list, tuple))
            else []
        )
        if not _is_wrap_entry(entry.get("command", ""), args):
            continue
        wrap_seen = True
        target = f"{config_file.name}:{server_name}"
        server_id = _extract_flag(args, "--server-id")
        policy_raw = _extract_flag(args, "--policy")
        if not server_id or not policy_raw:
            missing = [
                flag
                for flag, value in (
                    ("--server-id", server_id),
                    ("--policy", policy_raw),
                )
                if not value
            ]
            findings.append(
                _config_mismatch(
                    target,
                    f"aegis wrap entry for server {server_name!r} is "
                    f"missing {' and '.join(missing)}",
                    "Add --server-id <id> and --policy <path> to the wrap "
                    "args so the wrapped server can be matched to its "
                    "policy rules",
                )
            )
            continue

        resolved = _resolve_policy_path(policy_raw, repo_root)
        if not resolved.exists():
            findings.append(
                _config_mismatch(
                    target,
                    f"aegis wrap entry for server {server_name!r} points "
                    f"--policy at {policy_raw!r}, which does not exist "
                    f"(resolved: {resolved})",
                    "Point --policy at an existing locked policy YAML "
                    "file, or fix the placeholder path / repo root",
                )
            )
            continue
        try:
            policy = EnterprisePolicyConfig.from_yaml(resolved)
        except Exception as exc:
            findings.append(
                _config_mismatch(
                    target,
                    f"aegis wrap entry for server {server_name!r} policy "
                    f"{resolved} failed to load: {exc}",
                    "Fix the policy YAML so it validates as an "
                    "EnterprisePolicyConfig, then re-run lock-policy",
                )
            )
            continue

        if not any(rule.server_id == server_id for rule in policy.tool_rules):
            findings.append(
                _config_mismatch(
                    target,
                    f"aegis wrap entry --server-id {server_id!r} has zero "
                    f"tool_rules in policy {resolved} for that server",
                    "Add tool_rules with this server_id to the policy, "
                    "or fix --server-id in the client config",
                )
            )
            continue

        policy_findings = lint_policy(policy)
        findings.extend(policy_findings)
        error_findings = [
            item for item in policy_findings if item.severity == "ERROR"
        ]
        if error_findings:
            findings.append(
                _config_mismatch(
                    target,
                    f"aegis wrap entry for server {server_name!r} policy "
                    f"failed lint with {error_findings[0].code} "
                    f"(first lint finding: {policy_findings[0].code})",
                    "Fix the policy lint findings above and re-run "
                    "lock-policy before wrapping this server",
                )
            )

    if not wrap_seen:
        findings.append(
            _config_mismatch(
                str(config_file),
                "client config contains no aegis wrap entries",
                "Wrap the server through aegismcp (args containing "
                "'aegismcp' or 'wrap' with --server-id and --policy), "
                "or the server would bypass the proxy entirely",
            )
        )

    deduped: dict[tuple[str, str, str, str, str], LintFinding] = {}
    for item in findings:
        key = (item.severity, item.code, item.target, item.message, item.remediation)
        deduped.setdefault(key, item)
    return tuple(
        sorted(
            deduped.values(),
            key=lambda item: (item.code, item.target, item.severity, item.message),
        )
    )


def lock_policy_yaml(
    policy_path: Path, output_path: Path | None = None
) -> tuple[str, tuple[LintFinding, ...]]:
    """Lock a draft policy YAML in place (or to ``output_path``).

    Blocking lint ERRORs (all except the draft-status and hash-mismatch
    lifecycle findings) refuse the lock: nothing is written and the
    return value is ``("", findings)``.  On success the policy is written
    atomically (temp file in the destination directory, then
    ``os.replace``) with ``policy_status="LOCKED"`` and a freshly
    computed ``policy_sha256``; the return value is
    ``(sha256, findings_of_the_final_file)``.
    """
    source = Path(policy_path)
    destination = Path(output_path) if output_path is not None else source

    with source.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    policy = EnterprisePolicyConfig.model_validate(data)

    findings = lint_policy(policy)
    blocking = [
        item
        for item in findings
        if item.severity == "ERROR" and item.code not in _LOCK_EXCLUDED_CODES
    ]
    if blocking:
        return "", tuple(findings)

    unlocked = policy.model_copy(
        update={"policy_status": "LOCKED", "policy_sha256": None}
    )
    sha256 = compute_policy_sha256(unlocked)
    final = unlocked.model_copy(update={"policy_sha256": sha256})
    dumped = final.model_dump(mode="json")

    temp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(destination.parent),
            delete=False,
            suffix=".tmp",
        ) as fh:
            temp_name = fh.name
            yaml.safe_dump(
                dumped,
                fh,
                sort_keys=False,
                allow_unicode=False,
                default_flow_style=False,
            )
        os.replace(temp_name, destination)
    except Exception:
        if temp_name is not None:
            with contextlib.suppress(OSError):
                os.unlink(temp_name)
        raise

    reloaded = EnterprisePolicyConfig.from_yaml(destination)
    return sha256, lint_policy(reloaded)