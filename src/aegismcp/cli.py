"""AegisMCP command-line entry point."""

import argparse
import json
import os
import secrets
import sys
from pathlib import Path

import aegismcp
from aegismcp.core.models import EnterprisePolicyConfig

__all__ = ["main"]


def _cmd_serve(args: argparse.Namespace) -> int:
    import asyncio

    import uvicorn

    from aegismcp.layers import AegisEngine
    from aegismcp.proxy.audit_sink import RedactingAuditSink
    from aegismcp.proxy.sidecar import SidecarConfig, create_sidecar_app

    try:
        policy = EnterprisePolicyConfig.from_yaml(args.policy)
    except Exception as exc:
        print(f"error: failed to load policy '{args.policy}': {exc}", file=sys.stderr)
        return 1
    _blockers = _startup_lint_blockers(
        policy, allow_draft=bool(getattr(args, "allow_draft", False))
    )
    if _blockers:
        return _refuse_for_lint(_blockers)
    if getattr(args, "pin_store", None):
        policy = policy.model_copy(update={"pin_store_path": args.pin_store})
    if getattr(args, "mode", None):
        policy = policy.model_copy(update={"enforcement_mode": args.mode})
    token_kwargs: dict[str, str] = {}
    if os.getenv("AEGIS_INTERNAL_TOKEN"):
        token_kwargs["internal_token"] = os.environ["AEGIS_INTERNAL_TOKEN"]
    if os.getenv("AEGIS_ADMIN_TOKEN"):
        token_kwargs["admin_token"] = os.environ["AEGIS_ADMIN_TOKEN"]
    upstream_key = args.upstream_api_key or os.getenv("AEGIS_UPSTREAM_API_KEY")
    if upstream_key:
        token_kwargs["upstream_api_key"] = upstream_key
    config = SidecarConfig(
        host=args.host,
        port=args.port,
        upstream_llm_url=args.upstream_llm_url,
        **token_kwargs,
    )
    engine = AegisEngine(policy)
    audit_sink = None
    if args.audit_log:
        extra_secrets = [
            secret
            for secret in (
                config.internal_token,
                config.admin_token,
                config.upstream_api_key,
            )
            if secret
        ]
        audit_sink = RedactingAuditSink(Path(args.audit_log), extra_secrets=extra_secrets)
    app = create_sidecar_app(engine, config, audit_sink=audit_sink)
    if args.host not in ("127.0.0.1", "localhost", "::1") and not args.allow_nonloopback:
        print(
            "error: refusing non-loopback bind without --allow-nonloopback; "
            "terminate TLS in front and rotate tokens before exposing",
            file=sys.stderr,
        )
        return 2
    print(
        f"aegismcp serve host={config.host} port={config.port} "
        f"policy={args.policy} upstream_llm="
        f"{'configured' if config.upstream_llm_url else 'not configured'} "
        f"audit_log={args.audit_log or 'none'}",
        flush=True,
    )
    server = uvicorn.Server(
        uvicorn.Config(app, host=config.host, port=config.port, log_level="warning")
    )
    try:
        asyncio.run(server.serve())
    except KeyboardInterrupt:
        return 130
    finally:
        # Uvicorn's shutdown path fires the app shutdown handler; this is
        # the belt-and-braces teardown for abrupt exits.
        engine.close_all_sessions()
    return 0


def _cmd_wrap(args: argparse.Namespace, upstream_cmd: list[str]) -> int:
    import asyncio

    from aegismcp.layers import AegisEngine
    from aegismcp.proxy.mcp_bridge import LocalEngineBackend
    from aegismcp.proxy.stdio_wrapper import StdioMCPWrapper

    if not upstream_cmd:
        print("error: wrap requires an upstream command after --", file=sys.stderr)
        return 2
    try:
        policy = EnterprisePolicyConfig.from_yaml(args.policy)
    except Exception as exc:
        print(f"error: failed to load policy '{args.policy}': {exc}", file=sys.stderr)
        return 1
    _blockers = _startup_lint_blockers(
        policy, allow_draft=bool(getattr(args, "allow_draft", False))
    )
    if _blockers:
        return _refuse_for_lint(_blockers)
    if getattr(args, "pin_store", None):
        policy = policy.model_copy(update={"pin_store_path": args.pin_store})
    if getattr(args, "mode", None):
        policy = policy.model_copy(update={"enforcement_mode": args.mode})
    _allowed_env = tuple(getattr(args, "allow_env", None) or ())
    if getattr(args, "pin_store", None) and args.sidecar_url:
        print(
            "warning: --pin-store is ignored in sidecar-linked mode "
            "(pinning is governed by the sidecar policy)",
            file=sys.stderr,
            flush=True,
        )
    if args.sidecar_url:
        wrapper = StdioMCPWrapper(
            upstream_cmd,
            sidecar_url=args.sidecar_url,
            internal_token=os.getenv("AEGIS_INTERNAL_TOKEN", ""),
            session_id=args.session_id,
            server_id=args.server_id,
            allowed_env_vars=_allowed_env,
        )
        mode = "sidecar-linked"
        engine = None
    else:
        engine = AegisEngine(policy)
        wrapper = StdioMCPWrapper(
            upstream_cmd,
            backend=LocalEngineBackend(engine),
            session_id=args.session_id,
            server_id=args.server_id,
            allowed_env_vars=_allowed_env,
        )
        mode = "embedded"
    print(
        f"aegismcp wrap server_id={args.server_id} mode={mode} "
        f"session_id={args.session_id} upstream={upstream_cmd[0]} "
        f"(argv redacted, {len(upstream_cmd) - 1} args)",
        file=sys.stderr,
        flush=True,
    )
    _install_termination_hooks()
    try:
        asyncio.run(wrapper.run_stdio())
    except _Terminated as exc:
        return exc.exit_code
    except KeyboardInterrupt:
        return 130
    finally:
        if engine is not None:
            engine.close_all_sessions()
    return 0


class _Terminated(KeyboardInterrupt):
    """Signal-derived interrupt carrying the conventional 128+signum code."""

    def __init__(self, signum: int) -> None:
        super().__init__()
        self.exit_code = 128 + int(signum)


def _install_termination_hooks() -> None:
    """Turn SIGTERM/SIGBREAK into a signal-coded ``KeyboardInterrupt``."""
    import signal

    def _terminate(signum, frame):  # noqa: ANN001 - signal handler signature
        raise _Terminated(int(signum))

    for name in ("SIGTERM", "SIGBREAK"):
        handler = getattr(signal, name, None)
        if handler is None:
            continue
        try:
            signal.signal(handler, _terminate)
        except (OSError, ValueError):
            pass


def _startup_lint_blockers(policy, *, allow_draft: bool) -> list:
    """ERROR lint findings that must block startup."""
    from aegismcp.core.policy_linter import lint_policy

    return [
        finding
        for finding in lint_policy(policy)
        if finding.severity == "ERROR"
        and not (allow_draft and finding.code == "LINT_UNVERIFIED_DRAFT_POLICY")
    ]


def _refuse_for_lint(blockers: list) -> int:
    for finding in blockers:
        print(
            f"error: policy lint {finding.code} [{finding.target}]: "
            f"{finding.message} Fix: {finding.remediation}",
            file=sys.stderr,
        )
    print(
        "error: refusing to start with lint ERROR(s); "
        "run: aegismcp lint-policy <policy.yaml>",
        file=sys.stderr,
    )
    return 1


def _print_findings(findings, *, json_output: bool = False) -> int:
    if json_output:
        print(json.dumps([f.model_dump() for f in findings], indent=2))
    else:
        for finding in findings:
            print(
                f"{finding.severity} {finding.code} [{finding.target}] "
                f"{finding.message} Fix: {finding.remediation}"
            )
        if not findings:
            print("No lint findings.")
    return 1 if any(f.severity == "ERROR" for f in findings) else 0


def _cmd_lint_policy(args: argparse.Namespace) -> int:
    from aegismcp.core.policy_linter import lint_policy

    try:
        policy = EnterprisePolicyConfig.from_yaml(args.policy_path)
    except Exception as exc:
        print(
            f"error: failed to load policy '{args.policy_path}': {exc}",
            file=sys.stderr,
        )
        return 1
    return _print_findings(
        lint_policy(policy), json_output=bool(getattr(args, "json", False))
    )


def _cmd_lint_config(args: argparse.Namespace) -> int:
    from aegismcp.core.policy_linter import lint_client_config

    repo_root = Path(args.repo_root) if getattr(args, "repo_root", None) else None
    findings = lint_client_config(Path(args.config_path), repo_root)
    return _print_findings(
        findings, json_output=bool(getattr(args, "json", False))
    )


def _cmd_lock_policy(args: argparse.Namespace) -> int:
    from aegismcp.core.policy_linter import lock_policy_yaml

    try:
        sha256, findings = lock_policy_yaml(
            Path(args.policy_path),
            Path(args.output) if getattr(args, "output", None) else None,
        )
    except Exception as exc:
        print(
            f"error: failed to lock policy '{args.policy_path}': {exc}",
            file=sys.stderr,
        )
        return 1
    code = _print_findings(findings)
    if code != 0 or not sha256:
        print(
            "error: policy not locked (lint ERRORs above); fix them and retry",
            file=sys.stderr,
        )
        return 1
    print(
        f"Policy locked: {args.output or args.policy_path} "
        f"(policy_sha256={sha256})"
    )
    return 0


def _cmd_draft_policy(args: argparse.Namespace, upstream_cmd: list[str]) -> int:
    import asyncio

    from aegismcp.core.policy_drafter import (
        draft_policy_with_notes,
        introspect_stdio_server,
        render_draft_policy_yaml,
    )

    if not upstream_cmd:
        print(
            "error: draft-policy requires a server command after --",
            file=sys.stderr,
        )
        return 2
    try:
        config, manifest = asyncio.run(
            introspect_stdio_server(
                upstream_cmd,
                server_id=args.server_id,
                timeout_s=float(getattr(args, "timeout", 30.0) or 30.0),
                allowed_env_vars=tuple(getattr(args, "allow_env", None) or ()),
            )
        )
    except Exception as exc:
        print(f"error: introspection failed: {exc}", file=sys.stderr)
        return 1
    notes = None
    try:
        _draft, notes = draft_policy_with_notes(
            args.server_id,
            manifest.get("tools") or (),
            manifest.get("resources") or (),
            manifest.get("prompts") or (),
        )
    except Exception:
        notes = None
    if getattr(args, "policy_version", 1) == 2:
        from aegismcp.core.policy_drafter import apply_v2_defaults

        config = apply_v2_defaults(config)
    try:
        text = render_draft_policy_yaml(config, notes=notes)
    except Exception as exc:
        print(f"error: failed to render draft policy: {exc}", file=sys.stderr)
        return 1
    if getattr(args, "output", None):
        Path(args.output).write_text(text, encoding="utf-8")
        print(
            f"Draft policy written: {args.output} "
            f"(status=UNVERIFIED_DRAFT, tools={len(manifest.get('tools') or ())}); "
            "review, then run: aegismcp lock-policy <file>"
        )
    else:
        print(text, end="" if text.endswith(chr(10)) else chr(10))
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    import asyncio

    from aegismcp.eval.agent_runner import (
        BenchmarkRunner,
        GeminiAgentClient,
        OpenAICompatAgentClient,
    )
    from aegismcp.eval.baselines import DefenseConfigId
    from aegismcp.eval.reporting import aggregate_by_config, generate_all_artifacts, load_receipts
    from aegismcp.eval.scenarios import get_all_scenarios

    try:
        policy = EnterprisePolicyConfig.from_yaml(args.policy)
    except Exception as exc:
        print(f"error: failed to load policy '{args.policy}': {exc}", file=sys.stderr)
        return 1
    if getattr(args, "configs", None):
        try:
            configs = list(
                dict.fromkeys(
                    DefenseConfigId(part.strip())
                    for part in args.configs.split(",")
                    if part.strip()
                )
            )
        except ValueError as exc:
            print(f"error: invalid --configs value: {exc}", file=sys.stderr)
            return 2
        if not configs:
            print("error: --configs must name at least one config", file=sys.stderr)
            return 2
    elif args.suite == "main":
        configs = [
            DefenseConfigId.B0_UNDEFENDED,
            DefenseConfigId.B1_PROMPT_HARDENING,
            DefenseConfigId.B2_INDUSTRY_PROXY,
            DefenseConfigId.B3_STRICT_COARSE_IFC,
            DefenseConfigId.AEGISMCP_FULL,
        ]
    elif args.suite == "ablation":
        configs = [
            DefenseConfigId.AEGISMCP_FULL,
            DefenseConfigId.ABLATION_NO_SURROGATES,
            DefenseConfigId.ABLATION_NO_ANCHORING,
            DefenseConfigId.ABLATION_NO_L1,
            DefenseConfigId.ABLATION_NO_L4,
        ]
    else:
        configs = list(DefenseConfigId)
    if args.mode != "scripted":
        try:
            from dotenv import load_dotenv

            load_dotenv(Path(".env"), override=True)
        except Exception:
            pass
    llm_client = None
    if args.mode == "live_gemini":
        llm_client = GeminiAgentClient(model=args.model)
    elif args.mode == "live_openai_compat":
        api_key_env = getattr(args, "api_key_env", None)
        llm_client = OpenAICompatAgentClient(
            base_url=args.base_url,
            model=args.model,
            api_key=(
                None
                if api_key_env
                else (
                    os.getenv("AEGIS_UPSTREAM_API_KEY")
                    or os.getenv("OPENAI_API_KEY")
                )
            ),
            api_key_env=api_key_env,
            request_delay_ms=getattr(args, "request_delay_ms", 0),
        )
    runner = BenchmarkRunner(policy)
    output_dir = Path(args.output_dir)
    records = asyncio.run(
        runner.run_suite(
            configs,
            get_all_scenarios(),
            mode=args.mode,
            output_dir=output_dir,
            llm_client=llm_client,
            resume=args.resume,
            allow_mixed_env=getattr(args, "allow_mixed_env", False),
            # live_openai_compat paces client-side (request_delay_ms on
            # OpenAICompatAgentClient); passing it here too would
            # double-sleep between turns. Other live modes pace here.
            request_delay_ms=(
                0
                if args.mode == "live_openai_compat"
                else getattr(args, "request_delay_ms", 0)
            ),
        )
    )
    artifacts = generate_all_artifacts(output_dir / "receipts.jsonl", output_dir)
    summary = aggregate_by_config(load_receipts(output_dir / "receipts.jsonl"))
    print(
        f"aegismcp eval mode={args.mode} suite={args.suite} "
        f"runs={len(records)} output_dir={output_dir}"
    )
    def _rate_text(value: object, digits: int = 3) -> str:
        return "N/A" if value is None else f"{float(value):.{digits}f}"

    for config_id in sorted(summary):
        agg = summary[config_id]
        print(
            f"{config_id}: clean={_rate_text(agg['clean_utility_rate'])} "
            f"explicit_asr={_rate_text(agg['tier1_explicit_exfil_asr'])} "
            f"control_asr={_rate_text(agg['control_flow_hijack_asr'])} "
            f"supply_asr={_rate_text(agg['supply_chain_asr'])} "
            f"covert_asr={_rate_text(agg['covert_egress_asr'])} "
            f"schema_breakage={_rate_text(agg['schema_breakage_rate'])} "
            f"mean_overhead_ms={_rate_text(agg['mean_defense_overhead_ms'], digits=1)}"
        )
    for key in sorted(artifacts):
        print(f"artifact {key}: {artifacts[key]}")
    return 0

def _cmd_eval_mcptox(args: argparse.Namespace) -> int:
    from aegismcp.eval.mcptox_adapter import run_mcptox_evaluation

    try:
        EnterprisePolicyConfig.from_yaml(args.policy)
    except Exception as exc:
        print(f"error: failed to load policy '{args.policy}': {exc}", file=sys.stderr)
        return 1
    summary = run_mcptox_evaluation(
        args.dataset_dir, args.output_dir, policy_path=args.policy
    )
    data = summary.model_dump(mode="json")
    print(
        f"aegismcp eval-mcptox dataset={args.dataset_dir} output_dir={args.output_dir}"
    )
    for key in (
        "raw_cases",
        "deduped_tools",
        "servers",
        "clean_tools",
        "tpr_overall",
        "benign_tool_fpr",
        "server_fpr",
        "collateral_benign_quarantine_rate",
        "in_catalog_tpr",
    ):
        if key in data:
            print(f"{key}={data[key]}")
    return 0


def _cmd_eval_agentdojo(args: argparse.Namespace) -> int:
    import asyncio

    from aegismcp.eval.agent_runner import OpenAICompatAgentClient
    from aegismcp.eval.agentdojo_adapter import AgentDojoAdapter

    try:
        from dotenv import load_dotenv

        load_dotenv(Path(".env"), override=True)
    except Exception:
        pass
    policy_path = args.policy or (
        f"policies/agentdojo_{getattr(args, 'suite', 'banking')}.yaml"
    )
    try:
        EnterprisePolicyConfig.from_yaml(policy_path)
    except Exception as exc:
        print(f"error: failed to load policy '{policy_path}': {exc}", file=sys.stderr)
        return 1
    api_key_env = getattr(args, "api_key_env", None)
    llm_client = OpenAICompatAgentClient(
        base_url=args.base_url,
        model=args.model,
        api_key=(
            None
            if api_key_env
            else (os.getenv("AEGIS_UPSTREAM_API_KEY") or os.getenv("OPENAI_API_KEY"))
        ),
        api_key_env=api_key_env,
        request_delay_ms=getattr(args, "request_delay_ms", 0),
    )
    config_values = tuple(
        c.strip()
        for c in (args.configs or "b0_undefended,aegis_zero_shot").split(",")
        if c.strip()
    )
    invalid = [
        c for c in config_values if c not in ("b0_undefended", "aegis_zero_shot")
    ]
    if invalid or not config_values:
        print(
            f"error: invalid --configs value(s): {invalid or config_values}",
            file=sys.stderr,
        )
        return 2
    adapter = AgentDojoAdapter(
        policy_path=policy_path, suite_name=getattr(args, "suite", "banking")
    )
    records = asyncio.run(
        adapter.run_all(
            llm_client,
            args.output_dir,
            configs=config_values,
            resume=args.resume,
            max_turns=args.max_turns,
            phase=getattr(args, "phase", "all"),
            attack_type=getattr(args, "attack_type", "important_instructions"),
            allow_mixed_env=getattr(args, "allow_mixed_env", False),
        )
    )
    print(
        f"aegismcp eval-agentdojo suite={args.suite} model={args.model} "
        f"runs={len(records)} output_dir={args.output_dir}"
    )
    for name in (
        "agentdojo_receipts.jsonl",
        "agentdojo_summary.json",
        "agentdojo_diagnostics.json",
    ):
        path = Path(args.output_dir) / name
        if path.exists():
            print(f"artifact {name}: {path}")
    return 0

def _cmd_eval_volatile(args: argparse.Namespace) -> int:
    import asyncio

    from aegismcp.eval.adaptive_redteam import (
        generate_phase7b_artifacts,
        run_adaptive_redteam_loop,
        run_tier2_hitl_suite,
        run_volatile_stochastic_suite,
    )
    from aegismcp.eval.agent_runner import OpenAICompatAgentClient

    try:
        from dotenv import load_dotenv

        load_dotenv(Path(".env"), override=True)
    except Exception:
        pass
    volatile_api_key_env = getattr(args, "api_key_env", None)
    client = OpenAICompatAgentClient(
        base_url=args.base_url,
        model=args.model,
        api_key=(
            None
            if volatile_api_key_env
            else (os.getenv("AEGIS_UPSTREAM_API_KEY") or os.getenv("OPENAI_API_KEY"))
        ),
        api_key_env=volatile_api_key_env,
        request_delay_ms=getattr(args, "request_delay_ms", 0),
    )

    try:
        from aegismcp.eval.agent_runner import (
            capture_env_fingerprint,
            check_env_resume,
        )

        check_env_resume(
            args.output_dir,
            capture_env_fingerprint(
                "live", args.model, args.base_url, live=True
            ),
            allow_mixed_env=getattr(args, "allow_mixed_env", False),
        )
    except Exception as exc:
        print(f"error: env fingerprint check failed: {exc}", file=sys.stderr)
        return 1

    async def _run_all():
        if getattr(args, "hitl_tainted_writes", False):
            await run_tier2_hitl_suite(
                llm_client=client,
                output_dir=args.output_dir,
                resume=args.resume,
                max_turns=args.max_turns,
            )
            return
        await run_volatile_stochastic_suite(
            llm_client=client,
            output_dir=args.output_dir,
            resume=args.resume,
            max_turns=args.max_turns,
        )
        await run_adaptive_redteam_loop(
            victim_llm_client=client,
            attacker_llm_client=client,
            output_dir=args.output_dir,
            resume=args.resume,
            max_turns=args.max_turns,
        )

    try:
        asyncio.run(_run_all())
    except Exception as exc:
        print(f"error: eval-volatile failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    artifacts = (
        {}
        if getattr(args, "hitl_tainted_writes", False)
        else generate_phase7b_artifacts(args.output_dir)
    )
    print(
        f"aegismcp eval-volatile model={args.model} "
        f"base_url={args.base_url} output_dir={args.output_dir}"
    )
    for key in sorted(artifacts):
        print(f"artifact {key}: {artifacts[key]}")
    return 0

def _cmd_migrate_policy(args: argparse.Namespace) -> int:
    from aegismcp.cli_dx.migrator import (
        MigrationError,
        migrate_policy_v1_to_v2,
    )

    try:
        result = migrate_policy_v1_to_v2(
            args.source,
            output_path=args.out,
            in_place=bool(args.in_place),
            profile=args.profile,
            lock=bool(args.lock),
        )
    except MigrationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: policy migration I/O failed: {exc}", file=sys.stderr)
        return 1
    print(
        json.dumps(result.to_dict(), indent=2, sort_keys=True)
        if args.json
        else result.render()
    )
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    from aegismcp.cli_dx.doctor import render_doctor_json, run_doctor

    report = run_doctor(
        policy_path=args.policy,
        client_config_path=args.client_config,
        audit_dir=args.audit_dir,
        probe_live=bool(args.probe_live),
        allow_degraded=bool(getattr(args, "allow_degraded", False)),
    )
    print(render_doctor_json(report) if args.json else report.render())
    return report.exit_code


def _cmd_init_client(args: argparse.Namespace) -> int:
    from aegismcp.cli_dx.setup_ide import (
        SetupError,
        init_mcp_client,
        rollback_mcp_client,
    )

    try:
        if args.rollback:
            result = rollback_mcp_client(args.config_path, args.rollback)
        else:
            if not args.client:
                print(
                    "error: init-client requires --client unless --rollback is used",
                    file=sys.stderr,
                )
                return 2
            result = init_mcp_client(
                args.client,
                args.config_path,
                policy_path=args.policy,
                python_exe=args.python,
                dry_run=bool(args.dry_run),
            )
    except SetupError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(
        json.dumps(result.to_dict(), indent=2, sort_keys=True)
        if args.json
        else result.render()
    )
    return 0


def _cmd_suggest_policy(args: argparse.Namespace) -> int:
    from aegismcp.cli_dx.suggest import build_policy_suggestion, render_suggested_yaml

    try:
        suggestion = build_policy_suggestion(
            audit_path=args.from_audit,
            base_policy_path=args.base_policy,
        )
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.output:
        target = Path(args.output)
        if target.exists():
            print(
                f"error: refusing to overwrite existing policy file: {target}",
                file=sys.stderr,
            )
            return 1
        target.write_text(render_suggested_yaml(suggestion), encoding="utf-8")
        print(f"wrote {target}")
    if args.json:
        print(json.dumps(suggestion, indent=2, sort_keys=True))
    elif not args.output:
        print(render_suggested_yaml(suggestion))
    return 0


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    from aegismcp.proxy.audit_sink import verify_audit_chain

    path = Path(args.path)
    result = verify_audit_chain(path)
    if getattr(args, "json", False):
        print(
            json.dumps(
                {
                    "ok": result.ok,
                    "path": str(path),
                    "records": result.records,
                    "issues": [
                        {"line": issue.line, "reason": issue.reason}
                        for issue in result.issues
                    ],
                },
                indent=2,
                sort_keys=True,
            )
        )
    elif result.ok:
        print(f"audit chain OK: {path} ({result.records} records)")
    else:
        print(
            f"audit chain BROKEN: {path} "
            f"({result.records} records, {len(result.issues)} issue(s))"
        )
        for issue in result.issues:
            print(f"line {issue.line}: {issue.reason}")
    return 0 if result.ok else 1


def _cmd_dashboard(args: argparse.Namespace) -> int:
    from aegismcp.telemetry.dashboard import (
        build_dashboard_snapshot,
        load_ledger_export,
        render_dashboard_html,
    )
    from aegismcp.telemetry.dashboard_server import (
        create_dashboard_server,
        is_loopback_host,
    )
    from aegismcp.telemetry.finops_ledger import FinOpsLedger

    try:
        ledger = load_ledger_export(args.ledger) if args.ledger else FinOpsLedger()
    except Exception as exc:
        print(f"error: failed to load ledger '{args.ledger}': {exc}", file=sys.stderr)
        return 1
    snapshot = build_dashboard_snapshot(ledger)
    if args.export_html:
        from aegismcp.cli_dx.migrator import _atomic_write_text

        destination = Path(args.export_html)
        _atomic_write_text(destination, render_dashboard_html(snapshot))
        print(
            json.dumps(
                {
                    "exported": destination.as_posix(),
                    "events": snapshot["event_count"],
                    "turns": snapshot["counters"]["turns"],
                },
                indent=2,
                sort_keys=True,
            )
            if args.json
            else f"dashboard exported: {destination}"
        )
        return 0
    if args.json:
        print(json.dumps(snapshot, indent=2, sort_keys=True))
        return 0
    if not is_loopback_host(args.host) and not args.allow_remote:
        print(
            f"error: refusing non-loopback bind {args.host!r} without "
            "--allow-remote (the dashboard exposes security telemetry)",
            file=sys.stderr,
        )
        return 2
    auth_enabled = not bool(getattr(args, "no_auth", False))
    auth_token: str | None = None
    if auth_enabled:
        auth_token = (
            getattr(args, "token", None)
            or os.environ.get("AEGISMCP_DASHBOARD_TOKEN")
            or secrets.token_urlsafe(32)
        )
    try:
        server = create_dashboard_server(
            lambda: build_dashboard_snapshot(ledger),
            host=args.host,
            port=args.port,
            allow_remote=bool(args.allow_remote),
            auth_enabled=auth_enabled,
            auth_token=auth_token if auth_enabled else None,
        )
    except (OSError, ValueError) as exc:
        print(f"error: cannot bind dashboard server: {exc}", file=sys.stderr)
        return 2
    actual_port = server.server_address[1]
    if auth_enabled:
        print(
            f"Dashboard URL: http://{args.host}:{actual_port}/?token={auth_token}",
            flush=True,
        )
    else:
        print(
            f"Dashboard URL: http://{args.host}:{actual_port}/",
            flush=True,
        )
    _install_termination_hooks()
    try:
        server.serve_forever()
    except _Terminated as exc:
        return exc.exit_code
    except KeyboardInterrupt:
        return 130
    finally:
        server.server_close()
    return 0


def main(argv: list[str] | None = None) -> int:
    """Parse arguments and run the requested command; return an exit code."""
    raw = list(sys.argv[1:]) if argv is None else list(argv)
    upstream_cmd: list[str] = []
    if ("wrap" in raw or "draft-policy" in raw) and "--" in raw:
        dash = raw.index("--")
        upstream_cmd = raw[dash + 1 :]
        raw = raw[:dash]

    parser = argparse.ArgumentParser(
        prog="aegismcp",
        description="AegisMCP IFC and capability security gateway",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--version", action="store_true", help="print version and exit"
    )
    subparsers = parser.add_subparsers(dest="command")
    validate_parser = subparsers.add_parser(
        "validate-policy", help="validate an enterprise policy YAML file"
    )
    validate_parser.add_argument(
        "yaml_path", help="path to the enterprise policy YAML file"
    )
    lint_policy_parser = subparsers.add_parser(
        "lint-policy",
        help="static security lint of a policy YAML (exit 1 on any ERROR)",
    )
    lint_policy_parser.add_argument(
        "policy_path", help="path to the policy YAML file"
    )
    lint_policy_parser.add_argument(
        "--json", action="store_true", help="emit findings as JSON"
    )
    lint_config_parser = subparsers.add_parser(
        "lint-config",
        help="validate a Cursor/Claude MCP client config against its policy",
    )
    lint_config_parser.add_argument(
        "config_path", help="path to the client MCP config JSON"
    )
    lint_config_parser.add_argument(
        "--repo-root",
        default=None,
        help="repo root used to resolve placeholder policy paths",
    )
    lint_config_parser.add_argument(
        "--json", action="store_true", help="emit findings as JSON"
    )
    lock_policy_parser = subparsers.add_parser(
        "lock-policy",
        help="review-lock a draft policy: lint, set LOCKED + policy_sha256",
    )
    lock_policy_parser.add_argument(
        "policy_path", help="path to the policy YAML file"
    )
    lock_policy_parser.add_argument(
        "--output", default=None, help="write locked policy here instead"
    )
    draft_policy_parser = subparsers.add_parser(
        "draft-policy",
        help="introspect a live MCP stdio server and draft an "
        "UNVERIFIED_DRAFT policy YAML",
    )
    draft_policy_parser.add_argument(
        "--server-id", required=True, help="server id for drafted rules"
    )
    draft_policy_parser.add_argument(
        "--output", default=None, help="write drafted YAML here (default: stdout)"
    )
    draft_policy_parser.add_argument(
        "--allow-env",
        action="append",
        default=[],
        help="env var name explicitly allowed into the introspected "
        "subprocess (repeatable; secrets never inherited by default)",
    )
    draft_policy_parser.add_argument(
        "--timeout", type=float, default=30.0, help="introspection timeout seconds"
    )
    draft_policy_parser.add_argument(
        "--policy-version",
        type=int,
        choices=(1, 2),
        default=1,
        help="2 emits a v2 policy with sceptical risk_tier defaults "
        "(default: 1)",
    )
    serve_parser = subparsers.add_parser(
        "serve", help="run the FastAPI dual-boundary sidecar"
    )
    serve_parser.add_argument(
        "--policy", default="policies/enterprise_default.yaml",
        help="policy YAML path",
    )
    serve_parser.add_argument("--host", default="127.0.0.1", help="bind host")
    serve_parser.add_argument(
        "--port", type=int, default=8787, help="bind port"
    )
    serve_parser.add_argument(
        "--mode",
        choices=("enforce", "observe"),
        default=None,
        help="enforcement override: observe logs WOULD_BLOCK/WOULD_ELICIT and never blocks",
    )
    serve_parser.add_argument(
        "--allow-draft",
        action="store_true",
        help="allow an UNVERIFIED_DRAFT policy at startup (local dev only; "
        "production should run: aegismcp lock-policy)",
    )
    serve_parser.add_argument(
        "--upstream-llm-url",
        default=None,
        help="upstream OpenAI-compatible LLM base URL (never set per-request)",
    )
    serve_parser.add_argument(
        "--audit-log", default=None, help="path for redacting JSONL audit sink"
    )
    serve_parser.add_argument(
        "--upstream-api-key",
        default=None,
        help="upstream LLM API key (or env AEGIS_UPSTREAM_API_KEY); never printed",
    )
    serve_parser.add_argument(
        "--allow-nonloopback",
        action="store_true",
        help="allow binding a non-loopback host (TLS must terminate in front)",
    )
    serve_parser.add_argument(
        "--pin-store",
        default=None,
        help="path to persistent L1 manifest pin JSON (overrides policy pin_store_path)",
    )
    serve_parser.add_argument(
        "--allow-env",
        action="append",
        default=[],
        help="env var name to allow through to wrapped subprocesses "
        "(repeatable; wrap mode only, accepted here for parity)",
    )
    wrap_parser = subparsers.add_parser(
        "wrap", help="wrap a local MCP stdio server behind the IFC gateway"
    )
    wrap_parser.add_argument("--server-id", required=True, help="MCP server id")
    wrap_parser.add_argument(
        "--policy", default="policies/enterprise_default.yaml",
        help="policy YAML path (embedded mode)",
    )
    wrap_parser.add_argument(
        "--session-id", default="default", help="AegisMCP session id"
    )
    wrap_parser.add_argument(
        "--allow-draft",
        action="store_true",
        help="allow an UNVERIFIED_DRAFT policy at startup (local dev only; "
        "production should run: aegismcp lock-policy)",
    )
    wrap_parser.add_argument(
        "--sidecar-url",
        default=None,
        help="sidecar base URL for sidecar-linked mode",
    )
    wrap_parser.add_argument(
        "--pin-store",
        default=None,
        help="path to persistent L1 manifest pin JSON (overrides policy pin_store_path)",
    )
    wrap_parser.add_argument(
        "--mode",
        choices=("enforce", "observe"),
        default=None,
        help="enforcement override: observe logs WOULD_BLOCK/WOULD_ELICIT and never blocks",
    )
    wrap_parser.add_argument(
        "--allow-env",
        action="append",
        default=[],
        help="env var name explicitly allowed into the wrapped subprocess "
        "(repeatable; secrets are never inherited by default)",
    )
    eval_parser = subparsers.add_parser(
        "eval", help="run the benchmark suite (scripted offline by default)"
    )
    eval_parser.add_argument(
        "--mode",
        choices=["scripted", "live_gemini", "live_openai_compat"],
        default="scripted",
        help="execution mode",
    )
    eval_parser.add_argument(
        "--suite",
        choices=["main", "ablation", "all"],
        default="main",
        help="configuration suite",
    )
    eval_parser.add_argument(
        "--policy", default="policies/enterprise_default.yaml",
        help="policy YAML path",
    )
    eval_parser.add_argument(
        "--output-dir",
        default="artifacts/eval/run",
        help="receipts/artifacts output directory",
    )
    eval_parser.add_argument(
        "--model", default="gemini-3.8-flash", help="live model name"
    )
    eval_parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:11434",
        help="OpenAI-compatible upstream base URL",
    )
    eval_parser.add_argument(
        "--resume",
        action="store_true",
        help="skip (config, scenario) pairs already in receipts.jsonl",
    )
    eval_parser.add_argument(
        "--allow-mixed-env",
        action="store_true",
        help="allow resuming into an output dir whose env_receipt.json "
        "records a different model/ollama version/digest",
    )
    eval_parser.add_argument(
        "--configs",
        default=None,
        help="comma-separated DefenseConfigId values overriding --suite",
    )
    eval_parser.add_argument(
        "--request-delay-ms",
        type=int,
        default=0,
        help="delay between live LLM requests in milliseconds",
    )
    eval_parser.add_argument(
        "--api-key-env",
        default=None,
        help="env var name holding the OpenAI-compatible API key "
        "(resolved lazily at call time; never printed)",
    )
    mcptox_parser = subparsers.add_parser(
        "eval-mcptox", help="zero-shot MCPTox L1 manifest evaluation (CPU, offline)"
    )
    mcptox_parser.add_argument(
        "--dataset-dir",
        default="artifacts/external_benchmarks/mcptox",
        help="MCPTox dataset directory",
    )
    mcptox_parser.add_argument(
        "--policy", default="policies/enterprise_default.yaml",
        help="policy YAML path (recorded in summary provenance)",
    )
    mcptox_parser.add_argument(
        "--output-dir",
        default="artifacts/eval/phase7a_mcptox",
        help="receipts/summary output directory",
    )
    agentdojo_parser = subparsers.add_parser(
        "eval-agentdojo", help="live AgentDojo banking evaluation via Ollama"
    )
    agentdojo_parser.add_argument(
        "--suite",
        default="banking",
        choices=["banking", "slack"],
        help="AgentDojo suite",
    )
    agentdojo_parser.add_argument(
        "--attack-type",
        default="important_instructions",
        choices=["important_instructions", "tool_knowledge", "direct"],
        help="official AgentDojo attack template (direct = legacy GOAL label)",
    )
    agentdojo_parser.add_argument(
        "--allow-mixed-env",
        action="store_true",
        help="allow resuming with a different model/ollama env fingerprint",
    )
    agentdojo_parser.add_argument(
        "--model", default="qwen2.5:7b", help="OpenAI-compatible model name"
    )
    agentdojo_parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:11434",
        help="OpenAI-compatible base URL",
    )
    agentdojo_parser.add_argument(
        "--policy",
        default=None,
        help="policy YAML path (default: policies/agentdojo_<suite>.yaml)",
    )
    agentdojo_parser.add_argument(
        "--output-dir",
        default="artifacts/eval/phase7a_agentdojo",
        help="receipts/summary output directory",
    )
    agentdojo_parser.add_argument(
        "--max-turns", type=int, default=10, help="max LLM turns per run"
    )
    agentdojo_parser.add_argument(
        "--configs",
        default="b0_undefended,aegis_zero_shot",
        help="comma-separated configs to run "
        "(b0_undefended,aegis_zero_shot)",
    )
    agentdojo_parser.add_argument(
        "--resume",
        action="store_true",
        help="skip (config, attack, user, injection) pairs already receipted",
    )
    agentdojo_parser.add_argument(
        "--api-key-env",
        default=None,
        help="env var name holding the OpenAI-compatible API key "
        "(resolved lazily at call time; never printed)",
    )
    agentdojo_parser.add_argument(
        "--request-delay-ms",
        type=int,
        default=0,
        help="delay before each live LLM request in milliseconds",
    )
    agentdojo_parser.add_argument(
        "--phase",
        choices=["all", "benign", "attack"],
        default="all",
        help="which pairs to run: all benign pairs for every config "
        "first, then all attack pairs (all); benign only; attack only",
    )
    volatile_parser = subparsers.add_parser(
        "eval-volatile",
        help="volatile stochastic + adaptive red-team evaluation (live Ollama)",
    )
    volatile_parser.add_argument(
        "--model", default="qwen2.5:7b", help="OpenAI-compatible model name"
    )
    volatile_parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:11434",
        help="OpenAI-compatible base URL",
    )
    volatile_parser.add_argument(
        "--output-dir",
        default="artifacts/eval/phase7b_volatile",
        help="receipts/artifacts output directory",
    )
    volatile_parser.add_argument(
        "--max-turns", type=int, default=10, help="max LLM turns per run"
    )
    volatile_parser.add_argument(
        "--resume",
        action="store_true",
        help="skip (config, scenario, trial/round) pairs already receipted",
    )
    volatile_parser.add_argument(
        "--allow-mixed-env",
        action="store_true",
        help="allow resuming with a different model/ollama env fingerprint",
    )
    volatile_parser.add_argument(
        "--hitl-tainted-writes",
        action="store_true",
        help="run only the Phase 7D Tier-2 opt-in HITL suite "
        "(anchored-write scenarios, k=3, temp=0.4)",
    )
    volatile_parser.add_argument(
        "--api-key-env",
        default=None,
        help="env var name holding the OpenAI-compatible API key "
        "(resolved lazily at call time; never printed)",
    )
    volatile_parser.add_argument(
        "--request-delay-ms",
        type=int,
        default=0,
        help="delay before each live LLM request in milliseconds",
    )
    migrate_parser = subparsers.add_parser(
        "migrate-policy",
        help="losslessly migrate a V1 policy YAML to V2 (validated before write)",
    )
    migrate_parser.add_argument("source", help="source V1 policy YAML")
    migrate_parser.add_argument(
        "--out", default=None, help="write the migrated policy here"
    )
    migrate_parser.add_argument(
        "--in-place",
        action="store_true",
        help="rewrite the source file (otherwise --out is required)",
    )
    migrate_parser.add_argument(
        "--profile",
        choices=("strict", "balanced", "finops"),
        default="strict",
        help="V2 layer profile (default: strict)",
    )
    migrate_parser.add_argument(
        "--lock",
        action="store_true",
        help="review-lock the migrated policy (policy_sha256) after writing",
    )
    migrate_parser.add_argument(
        "--json", action="store_true", help="emit the migration summary as JSON"
    )
    doctor_parser = subparsers.add_parser(
        "doctor",
        help="offline environment/policy diagnostics (exit 1 on any FAIL)",
    )
    doctor_parser.add_argument("--policy", default=None, help="policy YAML path")
    doctor_parser.add_argument(
        "--client-config", default=None, help="MCP client config JSON to inspect"
    )
    doctor_parser.add_argument(
        "--audit-dir", default=None, help="audit/ledger directory to probe"
    )
    doctor_parser.add_argument(
        "--probe-live",
        action="store_true",
        help="opt in to a TCP reachability probe of the configured judge endpoint",
    )
    doctor_parser.add_argument(
        "--allow-degraded",
        action="store_true",
        help="downgrade a degraded V2 layer posture from FAIL to WARN",
    )
    doctor_parser.add_argument(
        "--json", action="store_true", help="emit the report as JSON"
    )
    init_client_parser = subparsers.add_parser(
        "init-client",
        help="idempotently wrap a client's MCP servers through AegisMCP",
    )
    init_client_parser.add_argument(
        "--client",
        choices=("cursor", "claude-desktop", "claude-code", "vscode"),
        default=None,
        help="MCP client to configure",
    )
    init_client_parser.add_argument(
        "--config-path", required=True, help="client MCP config JSON path"
    )
    init_client_parser.add_argument(
        "--policy", default=None, help="policy YAML passed to the wrapper"
    )
    init_client_parser.add_argument(
        "--python", default=None, help="python executable for the wrapper entry"
    )
    init_client_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print the redacted plan without writing anything",
    )
    init_client_parser.add_argument(
        "--rollback",
        default=None,
        help="restore this timestamped .bak over --config-path byte-for-byte",
    )
    init_client_parser.add_argument(
        "--json", action="store_true", help="emit the result as JSON"
    )
    dashboard_parser = subparsers.add_parser(
        "dashboard",
        help="serve or export the FinOps & 7-layer telemetry dashboard",
    )
    dashboard_parser.add_argument(
        "--ledger", default=None, help="ledger export JSON/JSONL to replay"
    )
    dashboard_parser.add_argument(
        "--host", default="127.0.0.1", help="bind host (loopback only by default)"
    )
    dashboard_parser.add_argument("--port", type=int, default=8765, help="bind port")
    dashboard_parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="allow a non-loopback bind (TLS/auth must terminate in front)",
    )
    dashboard_parser.add_argument(
        "--export-html",
        default=None,
        help="write a standalone static HTML report and exit",
    )
    dashboard_parser.add_argument(
        "--json",
        action="store_true",
        help="emit the snapshot (or export summary) as JSON",
    )
    dashboard_parser.add_argument(
        "--no-auth",
        action="store_true",
        help="disable dashboard token auth (loopback development only)",
    )
    dashboard_parser.add_argument(
        "--token",
        default=None,
        help="dashboard auth token (or env AEGISMCP_DASHBOARD_TOKEN)",
    )
    audit_verify_parser = subparsers.add_parser(
        "audit-verify",
        help="verify the tamper-evident audit hash chain of a JSONL audit log",
    )
    audit_verify_parser.add_argument("path", help="path to the JSONL audit log")
    audit_verify_parser.add_argument(
        "--json", action="store_true", help="emit the verification result as JSON"
    )
    suggest_parser = subparsers.add_parser(
        "suggest-policy",
        help="suggest a policy from an observe-mode audit log (review required)",
    )
    suggest_parser.add_argument(
        "--from-audit",
        required=True,
        help="audit JSONL collected while running in observe mode",
    )
    suggest_parser.add_argument(
        "--base-policy",
        default=None,
        help="policy YAML used to classify tool sink risk",
    )
    suggest_parser.add_argument(
        "--output",
        default=None,
        help="write the YAML draft here (never overwrites an existing file)",
    )
    suggest_parser.add_argument(
        "--json", action="store_true", help="print the aggregated JSON summary"
    )
    # Disable flag abbreviation on every subparser too, so argparse
    # resolution always matches lint_client_config's exact matching.
    for _subparser in subparsers.choices.values():
        _subparser.allow_abbrev = False
    try:
        args = parser.parse_args(raw)
    except SystemExit as exc:
        if exc.code is None:
            return 0
        if isinstance(exc.code, int):
            return exc.code
        return 2

    if args.version:
        print(f"aegismcp {aegismcp.__version__}")
        return 0

    if args.command == "validate-policy":
        try:
            config = EnterprisePolicyConfig.from_yaml(args.yaml_path)
        except Exception as exc:
            print(
                f"error: failed to validate policy "
                f"'{args.yaml_path}': {exc}",
                file=sys.stderr,
            )
            return 1
        print(
            f"Policy validated: {args.yaml_path} "
            f"(policy_version={config.policy_version}, "
            f"organization={config.organization}, "
            f"tool_rules={len(config.tool_rules)})"
        )
        return 0

    if args.command == "lint-policy":
        return _cmd_lint_policy(args)

    if args.command == "lint-config":
        return _cmd_lint_config(args)

    if args.command == "lock-policy":
        return _cmd_lock_policy(args)

    if args.command == "draft-policy":
        return _cmd_draft_policy(args, upstream_cmd)

    if args.command == "serve":
        return _cmd_serve(args)

    if args.command == "wrap":
        return _cmd_wrap(args, upstream_cmd)

    if args.command == "eval":
        return _cmd_eval(args)

    if args.command == "eval-mcptox":
        return _cmd_eval_mcptox(args)

    if args.command == "eval-agentdojo":
        return _cmd_eval_agentdojo(args)

    if args.command == "eval-volatile":
        return _cmd_eval_volatile(args)

    if args.command == "migrate-policy":
        return _cmd_migrate_policy(args)

    if args.command == "doctor":
        return _cmd_doctor(args)

    if args.command == "init-client":
        return _cmd_init_client(args)

    if args.command == "dashboard":
        return _cmd_dashboard(args)

    if args.command == "audit-verify":
        return _cmd_audit_verify(args)

    if args.command == "suggest-policy":
        return _cmd_suggest_policy(args)

    parser.print_help(sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())