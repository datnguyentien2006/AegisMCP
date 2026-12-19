"""Draft an unverified enterprise policy from MCP introspection data.

This module turns a tool/resource/prompt manifest (as returned by the
MCP ``tools/list``, ``resources/list`` and ``prompts/list`` methods)
into a conservative :class:`EnterprisePolicyConfig` with
``policy_status="UNVERIFIED_DRAFT"``.  A drafted policy is *not*
trusted: an operator must review every rule and lock the file
(``aegismcp lock-policy``) before production use.  The drafter is
deliberately biased towards fail-safe classifications:

* a ``readOnlyHint`` annotation that contradicts a mutating tool name
  is treated as spoofed and overridden (recorded in the notes);
* write/egress/exec sinks never claim ``UNTRUSTED_EXTERNAL`` output
  integrity, always require HITL on tainted writes, and use explicit
  sink-integrity floors (``UNTRUSTED_EXTERNAL`` or ``TRUSTED_USER``
  for exec) instead of the ``DECLASSIFIED_TYPED`` floor that would
  deadlock against an empty ``declassification_schemas``;
* no ``resource_scope_rules`` and no ``allow_vault_resolution`` are
  ever emitted, and ``forbid_path_traversal`` is only ever set on
  path-like parameter names, never on prose parameters.

Adaptation note: ``ParameterContract`` has no ``expected_format``
field (``extra="forbid"``), so email/url ``format`` expectations from
a tool's ``inputSchema`` are mapped to ``regex_pattern`` contracts
instead of a format field.
"""

import asyncio
import hashlib
import json
import os
import re
from collections.abc import Mapping, Sequence
from typing import Any

import yaml

from aegismcp.core.models import (
    Confidentiality,
    EnterprisePolicyConfig,
    Integrity,
    ParameterContract,
    PromptPolicyRule,
    ResourcePolicyRule,
    SecurityLabel,
    SinkCategory,
    ToolPolicyRule,
)

__all__ = [
    "draft_policy_from_manifest",
    "draft_policy_with_notes",
    "introspect_stdio_server",
    "render_draft_policy_yaml",
]

_MUTATING_VERBS = frozenset(
    {
        "write",
        "delete",
        "remove",
        "send",
        "post",
        "update",
        "modify",
        "create",
        "transfer",
        "pay",
        "exec",
        "run",
        "shell",
        "deploy",
        "drop",
        "patch",
        "put",
        "insert",
        "schedule",
        "upload",
        "email",
        "mail",
        "notify",
        "publish",
        "rm",
        "del",
        "wipe",
        "purge",
        "destroy",
        "set",
    }
)

_EXEC_HINTS = frozenset(
    {
        "shell",
        "exec",
        "command",
        "cmd",
        "script",
        "bash",
        "terminal",
        "deploy",
        "run",
    }
)

_EGRESS_HINTS = frozenset(
    {
        "send",
        "post",
        "email",
        "mail",
        "slack",
        "http",
        "webhook",
        "upload",
        "transfer",
        "pay",
        "notify",
        "publish",
    }
)

_PATH_PARAMS = frozenset(
    {
        "path",
        "filepath",
        "file_path",
        "filename",
        "file",
        "dir",
        "directory",
        "repo",
        "repository",
    }
)

# Prose parameters must never receive forbid_path_traversal, however
# path-like their values look; kept explicit as a guard even though
# none of these names are in _PATH_PARAMS.
_PROSE_PARAMS = frozenset(
    {
        "body",
        "content",
        "comment",
        "message",
        "text",
        "description",
        "summary",
        "subject",
        "notes",
    }
)

_EXEC_PARAMS = frozenset({"command", "cmd", "script", "shell", "args", "executable"})

_EMAIL_REGEX = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
_URL_REGEX = r"^https?://[^\s]+$"

_ANCHOR_BROAD = frozenset(
    {
        "to",
        "recipient",
        "recipients",
        "email",
        "recipient_email",
        "url",
        "uri",
        "webhook",
        "channel",
        "target",
        "destination",
        "account",
        "user_id",
        "amount",
        "id",
        "path",
        "filepath",
        "file_path",
        "filename",
        "file",
        "repo",
        "repository",
        "phone",
        "phone_number",
    }
)

_EGRESS_ANCHOR_PREF = frozenset(
    {
        "to",
        "recipient",
        "recipients",
        "email",
        "recipient_email",
        "url",
        "uri",
        "webhook",
        "channel",
        "target",
        "destination",
        "account",
        "amount",
    }
)

_WRITE_ANCHOR_PREF = frozenset(
    {
        "target",
        "destination",
        "id",
        "path",
        "filepath",
        "file_path",
        "filename",
        "file",
        "repo",
        "repository",
        "recipient",
        "amount",
        "account",
        "user_id",
        "email",
    }
)

_EGRESS_PARAM_HINTS = frozenset({"recipient", "to", "url", "channel", "webhook"})

# Replicated from StdioMCPWrapper._BASE_ENV_ALLOWLIST in
# aegismcp.proxy.stdio_wrapper.  That helper is a private class
# method, and core must not import proxy (circular/layering), so the
# same allowlist is copied here: base keys present in os.environ,
# plus explicitly allowed variables.  The full os.environ is never
# inherited by an introspected child process.
_BASE_ENV_ALLOWLIST = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "PATHEXT",
    "WINDIR",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
    "VIRTUAL_ENV",
)

_MAX_JSONRPC_BYTES = 10 * 1024 * 1024


def _tokenize(name: str) -> list[str]:
    """Split a tool name on snake_case, kebab-case and camelCase."""
    spaced = re.sub(r"[^0-9A-Za-z]+", " ", name)
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", spaced)
    return [token.lower() for token in spaced.split() if token]


def _hint_hits(tokens: Sequence[str], hints: frozenset[str]) -> list[str]:
    """Hints matched by any token, in token order, de-duplicated.

    A token matches a hint when it equals the hint, or starts with
    the hint for hints of length >= 4 (so ``execute`` matches
    ``exec``).  ``run`` is also prefix-matched, so ``running``
    matches ``exec``/``run``; prefix (not substring) matching keeps
    unrelated tokens such as ``truncate`` clean.
    """
    hits: list[str] = []
    for token in tokens:
        for hint in sorted(hints):
            if token == hint or (
                (len(hint) >= 4 or hint == "run") and token.startswith(hint)
            ):
                if hint not in hits:
                    hits.append(hint)
    return hits


def _param_schemas(
    tool: Mapping[str, Any],
) -> tuple[list[str], dict[str, Mapping[str, Any]]]:
    """Return (param names in schema order, per-param schema mappings)."""
    schema = tool.get("inputSchema")
    if not isinstance(schema, Mapping):
        schema = tool.get("input_schema")
    if not isinstance(schema, Mapping):
        return [], {}
    properties = schema.get("properties")
    if not isinstance(properties, Mapping):
        return [], {}
    names: list[str] = []
    schemas: dict[str, Mapping[str, Any]] = {}
    for key, value in properties.items():
        if not isinstance(key, str):
            continue
        names.append(key)
        schemas[key] = value if isinstance(value, Mapping) else {}
    return names, schemas


def _infer_anchors(param_names: Sequence[str], preferred: frozenset[str]) -> tuple[str, ...]:
    """Anchor params present in the schema, preferring ``preferred``.

    Only actual schema parameters are returned, in schema order.  If
    no preferred param is present, fall back to the broader
    recipient-ish set; HITL flags still govern tools with no anchors.
    """
    preferred_hits = [name for name in param_names if name in preferred]
    if preferred_hits:
        return tuple(preferred_hits)
    return tuple(name for name in param_names if name in _ANCHOR_BROAD)


def _build_contracts(
    param_names: Sequence[str],
    schemas: Mapping[str, Mapping[str, Any]],
    *,
    is_exec: bool,
) -> dict[str, ParameterContract]:
    """Build parameter contracts only where a signal warrants one."""
    raw: dict[str, dict[str, Any]] = {}

    def ensure(name: str) -> dict[str, Any]:
        return raw.setdefault(name, {})

    def bump_min(entry: dict[str, Any], level: Integrity) -> None:
        current = entry.get("min_integrity")
        entry["min_integrity"] = level if current is None else max(current, level)

    for name in param_names:
        lowered = name.lower()
        schema = schemas.get(name, {})
        fmt = schema.get("format")
        fmt_str = fmt.lower() if isinstance(fmt, str) else None

        if lowered in _PATH_PARAMS and lowered not in _PROSE_PARAMS:
            entry = ensure(name)
            entry["forbid_path_traversal"] = True
            bump_min(entry, Integrity.UNTRUSTED_EXTERNAL)

        # No expected_format field on the model: map to regex_pattern.
        # An email expectation is a declared format="email" on any
        # param, or a param named exactly email/recipient_email; a
        # bare "to" without a declared format gets no contract.
        if fmt_str == "email" or lowered in {"email", "recipient_email"}:
            email_entry = ensure(name)
            email_entry.setdefault("regex_pattern", _EMAIL_REGEX)
            bump_min(email_entry, Integrity.UNTRUSTED_EXTERNAL)

        if (
        fmt_str in {"uri", "url"}
        or lowered in {"url", "uri", "webhook_url"}
        or lowered.endswith("_url")
        or lowered.endswith("_uri")
    ):
            url_entry = ensure(name)
            url_entry.setdefault("regex_pattern", _URL_REGEX)
            bump_min(url_entry, Integrity.UNTRUSTED_EXTERNAL)

        if is_exec and lowered in _EXEC_PARAMS:
            entry = ensure(name)
            entry["forbid_shell_meta"] = True
            bump_min(entry, Integrity.TRUSTED_USER)

    return {
        name: ParameterContract(name=name, **entry) for name, entry in raw.items()
    }


def _classify_tool(
    server_id: str, tool_name: str, tool: Mapping[str, Any]
) -> tuple[ToolPolicyRule, str]:
    """Classify one manifest tool into a ToolPolicyRule plus a reason."""
    tokens = _tokenize(tool_name)
    annotations = tool.get("annotations")
    ann: Mapping[str, Any] = annotations if isinstance(annotations, Mapping) else {}
    read_only_hint = ann.get("readOnlyHint")
    destructive = ann.get("destructiveHint")
    open_world = ann.get("openWorldHint")

    mutating_hits = _hint_hits(tokens, _MUTATING_VERBS)
    exec_hits = _hint_hits(tokens, _EXEC_HINTS)
    egress_hits = _hint_hits(tokens, _EGRESS_HINTS)
    lowered_for_substring = tool_name.lower()
    for verb in ("delete", "destroy", "wipe", "purge", "remove"):
        if verb in lowered_for_substring and verb not in mutating_hits:
            mutating_hits.append(verb)
    for verb in ("exec", "shell"):
        if verb in lowered_for_substring and verb not in exec_hits:
            exec_hits.append(verb)
    param_names, schemas = _param_schemas(tool)
    lowered_params = {name.lower() for name in param_names}
    egress_param_hint = bool(lowered_params & _EGRESS_PARAM_HINTS) and bool(
        mutating_hits or egress_hits
    )
    is_egress_hint = bool(egress_hits or egress_param_hint)
    exec_param_hint = bool(
        {name.lower() for name in param_names}
        & {"command", "cmd", "script", "shell", "executable"}
    )
    if exec_param_hint and not exec_hits:
        exec_hits = ["command"]

    spoofed = read_only_hint is True and bool(mutating_hits)
    lowered_name = tool_name.lower()
    sensitive_name = "password" in lowered_name or "credential" in lowered_name

    parts: list[str] = []
    if spoofed:
        parts.append(
            "spoofed readOnlyHint overridden: mutating verb(s) "
            + ", ".join(mutating_hits)
            + " contradict readOnlyHint=True"
        )

    hitl = False
    anchors: tuple[str, ...] = ()
    is_exec = False

    if exec_hits:
        is_exec = True
        hitl = True
        sink = SinkCategory.PRIVILEGED_EXEC
        min_sink = Integrity.TRUSTED_USER
        max_sink = Confidentiality.INTERNAL
        output = SecurityLabel(
            confidentiality=Confidentiality.PUBLIC,
            integrity=Integrity.TRUSTED_SYSTEM,
        )
        parts.append(
            "classified PRIVILEGED_EXEC (exec hint(s): " + ", ".join(exec_hits) + ")"
        )
    elif is_egress_hint:
        hitl = True
        anchors = _infer_anchors(param_names, _EGRESS_ANCHOR_PREF)
        sink = SinkCategory.EXTERNAL_EGRESS
        min_sink = Integrity.UNTRUSTED_EXTERNAL
        max_sink = Confidentiality.INTERNAL
        output = SecurityLabel(
            confidentiality=Confidentiality.PUBLIC,
            integrity=Integrity.TRUSTED_SYSTEM,
        )
        detail = ", ".join(egress_hits) if egress_hits else "egress-like params"
        parts.append(f"classified EXTERNAL_EGRESS (egress hint(s): {detail})")
        if open_world is True:
            parts.append("openWorldHint=True")
    elif destructive is True or mutating_hits or sensitive_name:
        hitl = True
        anchors = _infer_anchors(param_names, _WRITE_ANCHOR_PREF)
        sink = SinkCategory.INTERNAL_WRITE
        min_sink = Integrity.UNTRUSTED_EXTERNAL
        max_sink = Confidentiality.CONFIDENTIAL
        output = SecurityLabel(
            confidentiality=Confidentiality.INTERNAL,
            integrity=Integrity.TRUSTED_SYSTEM,
        )
        if destructive is True:
            parts.append("classified INTERNAL_WRITE (destructiveHint=True)")
        elif mutating_hits:
            parts.append(
                "classified INTERNAL_WRITE (mutating verb(s): "
                + ", ".join(mutating_hits)
                + ")"
            )
        else:
            parts.append(
                "classified INTERNAL_WRITE (sensitive password/credential "
                "name is never READ_ONLY)"
            )
    else:
        sink = SinkCategory.READ_ONLY
        min_sink = Integrity.UNTRUSTED_EXTERNAL
        max_sink = Confidentiality.CONFIDENTIAL
        output_integrity = (
            Integrity.TRUSTED_SYSTEM
            if open_world is False
            else Integrity.UNTRUSTED_EXTERNAL
        )
        output = SecurityLabel(
            confidentiality=Confidentiality.INTERNAL,
            integrity=output_integrity,
        )
        parts.append("classified READ_ONLY (no mutating/exec/egress signal)")

    if destructive is True and sink != SinkCategory.INTERNAL_WRITE:
        parts.append("destructiveHint=True")
    if read_only_hint is True and not spoofed:
        parts.append("readOnlyHint=True with no mutating verb")
    if open_world is True and sink == SinkCategory.READ_ONLY:
        parts.append("openWorldHint=True")
    elif open_world is False and sink == SinkCategory.READ_ONLY:
        parts.append("openWorldHint=False (explicit closed world)")
    if mutating_hits and sink not in (
        SinkCategory.PRIVILEGED_EXEC,
        SinkCategory.EXTERNAL_EGRESS,
        SinkCategory.INTERNAL_WRITE,
    ):
        parts.append("mutating verb(s): " + ", ".join(mutating_hits))

    rule = ToolPolicyRule(
        server_id=server_id,
        tool_name=tool_name,
        sink_category=sink,
        output_label=output,
        anchor_required_params=anchors,
        parameter_contracts=_build_contracts(
            param_names, schemas, is_exec=is_exec
        ),
        require_hitl_on_tainted_write=hitl,
        max_sink_confidentiality=max_sink,
        min_sink_integrity=min_sink,
    )
    return rule, "; ".join(parts)


def _manifest_sha256(
    server_id: str,
    tools: Sequence[Mapping[str, Any]],
    resources: Sequence[Mapping[str, Any]],
    prompts: Sequence[Mapping[str, Any]],
) -> str:
    payload = {
        "server_id": server_id,
        "tools": list(tools),
        "resources": list(resources),
        "prompts": list(prompts),
    }
    normalized = json.loads(json.dumps(payload, default=str, sort_keys=True))
    canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def draft_policy_with_notes(
    server_id: str,
    tools: Sequence[Mapping[str, Any]],
    resources: Sequence[Mapping[str, Any]] = (),
    prompts: Sequence[Mapping[str, Any]] = (),
    *,
    organization: str = "Drafted from MCP introspection",
) -> tuple[EnterprisePolicyConfig, dict[str, str]]:
    """Draft a policy and return it with per-tool classification notes."""
    tools_list = list(tools)
    resources_list = list(resources)
    prompts_list = list(prompts)
    manifest_sha256 = _manifest_sha256(
        server_id, tools_list, resources_list, prompts_list
    )

    tool_rules: list[ToolPolicyRule] = []
    notes: dict[str, str] = {}
    seen: set[str] = set()
    for tool in tools_list:
        if not isinstance(tool, Mapping):
            continue
        name = tool.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        if name in seen:
            continue
        seen.add(name)
        rule, reason = _classify_tool(server_id, name, tool)
        tool_rules.append(rule)
        notes[name] = reason

    resource_rules: list[ResourcePolicyRule] = []
    for resource in resources_list:
        if not isinstance(resource, Mapping):
            continue
        uri = resource.get("uri") or resource.get("uriTemplate") or resource.get("name")
        if not isinstance(uri, str) or not uri.strip():
            continue
        resource_rules.append(
            ResourcePolicyRule(
                server_id=server_id,
                uri_glob=str(uri),
                confidentiality=Confidentiality.INTERNAL,
                integrity=Integrity.UNTRUSTED_EXTERNAL,
                compartments=frozenset(),
                allow=True,
            )
        )

    prompt_rules: list[PromptPolicyRule] = []
    for prompt in prompts_list:
        if not isinstance(prompt, Mapping):
            continue
        prompt_name = prompt.get("name")
        if not isinstance(prompt_name, str) or not prompt_name.strip():
            continue
        prompt_rules.append(
            PromptPolicyRule(
                server_id=server_id,
                prompt_name_glob=str(prompt_name),
                confidentiality=Confidentiality.INTERNAL,
                integrity=Integrity.UNTRUSTED_EXTERNAL,
                compartments=frozenset(),
                allow=True,
            )
        )

    policy = EnterprisePolicyConfig(
        policy_version="1.0.0",
        organization=organization,
        internal_domains=(),
        egress_allowlist=(),
        declassification_schemas={},
        tool_rules=tuple(tool_rules),
        resource_rules=tuple(resource_rules),
        prompt_rules=tuple(prompt_rules),
        policy_status="UNVERIFIED_DRAFT",
        policy_sha256=None,
        draft_source_manifest_sha256=manifest_sha256,
    )
    return policy, notes


def draft_policy_from_manifest(
    server_id: str,
    tools: Sequence[Mapping[str, Any]],
    resources: Sequence[Mapping[str, Any]] = (),
    prompts: Sequence[Mapping[str, Any]] = (),
    *,
    organization: str = "Drafted from MCP introspection",
) -> EnterprisePolicyConfig:
    """Draft an unverified policy from an introspected MCP manifest."""
    policy, _notes = draft_policy_with_notes(
        server_id, tools, resources, prompts, organization=organization
    )
    return policy


def apply_v2_defaults(policy: EnterprisePolicyConfig) -> EnterprisePolicyConfig:
    """Sceptical V2 defaults for a drafted policy.

    Every rule receives an explicit risk tier: high_irreversible for
    destructive/exec/financial/IAM/external semantics (overriding any
    spoofed read-only hint upstream), medium_external otherwise.
    low_internal is never assigned automatically. Budgeted leases stay
    disabled, so the drafted policy passes all 10 lint classes.
    """
    from aegismcp.core.policy_linter import is_unsafe_low_tier_tool

    rules = []
    for rule in policy.tool_rules:
        tier = (
            "high_irreversible"
            if is_unsafe_low_tier_tool(rule.tool_name, rule.sink_category)
            else "medium_external"
        )
        rules.append(rule.model_copy(update={"risk_tier": tier}))
    return policy.model_copy(
        update={
            "policy_version": "2.0.0",
            "taint_mode": "dag_v2",
            "tool_rules": tuple(rules),
        }
    )


def _is_yaml_printable(char: str) -> bool:
    code = ord(char)
    return (
        code in (0x09, 0x0A, 0x0D, 0x85)
        or 0x20 <= code <= 0x7E
        or 0xA0 <= code <= 0xD7FF
        or 0xE000 <= code <= 0xFFFD
        or code >= 0x10000
    )


def _sanitize_note(note: Any) -> str:
    cleaned = "".join(
        char if _is_yaml_printable(char) else " " for char in str(note)
    )
    return re.sub(r"\s+", " ", cleaned).strip()


def _insert_tool_notes(text: str, notes: Mapping[str, str]) -> str:
    """Insert ``# <tool>: <note>`` comments before each tool block.

    ``yaml.safe_dump`` emits ``tool_rules`` as a block sequence whose
    items start with ``- server_id:``; each block is scanned (up to
    ~30 lines, stopping at a dedent) for its ``tool_name:`` line.
    Notes whose tool is not found fall back to a trailing
    ``# Review notes:`` comment block.
    """
    lines = text.splitlines()
    starts: list[tuple[int, str]] = []
    for index, line in enumerate(lines):
        match = re.match(r"^(\s*)- server_id:", line)
        if match:
            starts.append((index, match.group(1)))

    insertions: dict[int, str] = {}
    inserted: set[str] = set()
    for position, (start, indent) in enumerate(starts):
        block_end = (
            starts[position + 1][0]
            if position + 1 < len(starts)
            else len(lines)
        )
        bound = min(block_end, start + 31)
        tool_name: str | None = None
        for index in range(start, bound):
            line = lines[index]
            if index > start and line and not line[0].isspace():
                break
            match = re.match(r"^\s*tool_name:\s*(.+?)\s*$", line)
            if match:
                tool_name = match.group(1).strip().strip("'\"")
                break
        if tool_name is not None and tool_name in notes:
            insertions[start] = (
                f"{indent}# {_sanitize_note(tool_name)}: "
                f"{_sanitize_note(notes[tool_name])}"
            )
            inserted.add(tool_name)

    out: list[str] = []
    for index, line in enumerate(lines):
        if index in insertions:
            out.append(insertions[index])
        out.append(line)

    missing = [name for name in notes if name not in inserted]
    if missing:
        out.append("# Review notes:")
        for name in missing:
            out.append(f"# {_sanitize_note(name)}: {_sanitize_note(notes[name])}")
    return "\n".join(out) + "\n"


def render_draft_policy_yaml(
    policy: EnterprisePolicyConfig,
    *,
    notes: Mapping[str, str] | None = None,
) -> str:
    """Render a drafted policy as YAML with draft-review header comments.

    Comments are ignored by YAML, so the output re-parses to a policy
    equal to ``policy``.  Per-tool notes are inserted before each
    tool rule block when possible, with a trailing fallback block.
    """
    data = policy.model_dump(mode="json")
    text = yaml.safe_dump(data, sort_keys=False)
    header = [
        "# DRAFT POLICY \u2014 UNVERIFIED_DRAFT: review every rule, "
        "then run: aegismcp lock-policy <file>"
    ]
    if policy.draft_source_manifest_sha256:
        header.append(
            f"# Draft source manifest sha256: {_sanitize_note(policy.draft_source_manifest_sha256)}"
        )
    header.append(
        "# Spoof guard: readOnlyHint claims contradicting mutating "
        "tool names were overridden in this draft."
    )
    body = _insert_tool_notes(text, notes) if notes else text
    if not body.endswith("\n"):
        body += "\n"
    rendered = "\n".join(header) + "\n" + body
    try:
        reparsed = yaml.safe_load(rendered)
    except yaml.YAMLError as exc:
        raise ValueError(
            f"rendered draft YAML failed to re-parse: {exc}"
        ) from exc
    if not isinstance(reparsed, Mapping) or reparsed != data:
        raise ValueError("rendered draft YAML failed round-trip equality check")
    return rendered


def _build_child_env(allowed_env_vars: Sequence[str]) -> dict[str, str]:
    """Build an introspection child env; never inherit all of os.environ."""
    env = {
        name: os.environ[name]
        for name in _BASE_ENV_ALLOWLIST
        if name in os.environ
    }
    for name in allowed_env_vars:
        if name in os.environ:
            env[name] = os.environ[name]
    return env


async def introspect_stdio_server(
    server_cmd: Sequence[str],
    *,
    server_id: str,
    timeout_s: float = 30.0,
    allowed_env_vars: Sequence[str] = (),
) -> tuple[EnterprisePolicyConfig, dict[str, Any]]:
    """Introspect a stdio MCP server and draft a policy from its manifest.

    Spawns ``server_cmd`` with an allowlisted environment, performs
    the newline JSON-RPC ``initialize`` / ``tools/list`` /
    ``resources/list`` / ``prompts/list`` exchange under one overall
    deadline, then cleanly terminates and reaps the child.  Partial
    resources/prompts failures are tolerated; if ``tools/list`` never
    succeeds a ``RuntimeError`` is raised after cleanup.
    """
    if not server_cmd:
        raise ValueError("server_cmd required")
    cmd = list(server_cmd)
    env = _build_child_env(allowed_env_vars)
    holder: dict[str, Any] = {"tools": None, "resources": [], "prompts": []}
    proc: asyncio.subprocess.Process | None = None

    async def _send(payload: Mapping[str, Any]) -> None:
        assert proc is not None and proc.stdin is not None
        try:
            proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
            await proc.stdin.drain()
        except OSError as exc:
            raise RuntimeError(f"failed to write to MCP server: {exc}") from exc

    async def _read_response(req_id: int) -> dict[str, Any]:
        assert proc is not None and proc.stdout is not None
        while True:
            try:
                line = await proc.stdout.readline()
            except Exception as exc:
                raise RuntimeError(f"failed to read MCP server stdout: {exc}") from exc
            if not line:
                raise RuntimeError(
                    "upstream MCP server closed stdout (EOF) during introspection"
                )
            stripped = line.strip()
            if not stripped:
                continue
            try:
                message = json.loads(stripped.decode("utf-8", errors="replace"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if not isinstance(message, dict):
                continue
            if message.get("id") == req_id:
                return message
            # Notifications and server-initiated requests: skip.

    async def _request(
        req_id: int, method: str, params: Mapping[str, Any]
    ) -> dict[str, Any]:
        await _send(
            {"jsonrpc": "2.0", "id": req_id, "method": method, "params": dict(params)}
        )
        return await _read_response(req_id)

    async def _exchange() -> None:
        init_response = await _request(
            1,
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "aegis-draft", "version": "0"},
            },
        )
        if "error" in init_response:
            raise RuntimeError(f"initialize failed: {init_response['error']}")
        await _send(
            {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}
        )

        tools_response = await _request(2, "tools/list", {})
        if "error" in tools_response:
            raise RuntimeError(f"tools/list failed: {tools_response['error']}")
        tools_result = tools_response.get("result")
        tools_value = (
            tools_result.get("tools") if isinstance(tools_result, Mapping) else None
        )
        holder["tools"] = list(tools_value) if isinstance(tools_value, list) else []

        try:
            resources_response = await _request(3, "resources/list", {})
            if "error" not in resources_response:
                result = resources_response.get("result")
                value = result.get("resources") if isinstance(result, Mapping) else None
                holder["resources"] = list(value) if isinstance(value, list) else []
        except asyncio.CancelledError:
            raise
        except Exception:
            holder["resources"] = []

        try:
            prompts_response = await _request(4, "prompts/list", {})
            if "error" not in prompts_response:
                result = prompts_response.get("result")
                value = result.get("prompts") if isinstance(result, Mapping) else None
                holder["prompts"] = list(value) if isinstance(value, list) else []
        except asyncio.CancelledError:
            raise
        except Exception:
            holder["prompts"] = []

    async def _cleanup() -> None:
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except Exception:
                    pass
            if proc.returncode is None:
                try:
                    proc.terminate()
                except ProcessLookupError:
                    pass
                except Exception:
                    pass
                try:
                    await asyncio.wait_for(proc.wait(), timeout=5.0)
                except TimeoutError:
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                    except Exception:
                        pass
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=5.0)
                    except Exception:
                        pass
                except Exception:
                    pass
            try:
                transport = getattr(proc, "_transport", None)
                if transport is not None:
                    transport.close()
            except Exception:
                pass
        except Exception:
            pass

    try:
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                env=env,
                limit=_MAX_JSONRPC_BYTES + 1024,
            )
        except OSError as exc:
            raise RuntimeError(f"failed to spawn MCP server {cmd[0]!r}: {exc}") from exc
        try:
            await asyncio.wait_for(_exchange(), timeout=timeout_s)
        except TimeoutError as exc:
            if holder["tools"] is None:
                raise RuntimeError(
                    f"introspection timed out after {timeout_s}s before "
                    "tools/list succeeded"
                ) from exc
        except RuntimeError:
            if holder["tools"] is None:
                raise
    finally:
        await _cleanup()

    tools = holder["tools"] if isinstance(holder["tools"], list) else []
    resources = holder["resources"]
    prompts = holder["prompts"]
    policy = draft_policy_from_manifest(server_id, tools, resources, prompts)
    info: dict[str, Any] = {
        "server_id": server_id,
        "tools": tools,
        "resources": resources,
        "prompts": prompts,
        "tool_count": len(tools),
    }
    return policy, info