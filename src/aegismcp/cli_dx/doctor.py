"""Environment and policy health diagnostics (Phase 9).

Eight fast, deterministic checks that never touch the network (``--probe-live``
is the only opt-in) and never mutate the user's home directory. The resolved
mode table is read from ``EnterprisePolicyConfig.effective_*_mode`` so the
doctor can never drift from the engine's own semantics.
"""

from __future__ import annotations

import importlib
import json
import os
import platform
import socket
import sys
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from aegismcp.core.models import (
    AuditEvent,
    EnterprisePolicyConfig,
)
from aegismcp.core.policy_linter import compute_policy_sha256, lint_policy

DoctorStatus = Literal["PASS", "WARN", "FAIL", "INFO"]

_EFFECTIVE_PROPERTIES = (
    "effective_taint_mode",
    "effective_vault_mode",
    "effective_egress_mode",
    "effective_ingress_mode",
    "effective_vetting_mode",
    "effective_judge_mode",
    "effective_finops_mode",
)


@dataclass(frozen=True)
class DoctorCheck:
    name: str
    status: DoctorStatus
    detail: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "data": dict(self.data),
        }


@dataclass(frozen=True)
class DoctorReport:
    checks: tuple[DoctorCheck, ...]

    @property
    def failed(self) -> tuple[DoctorCheck, ...]:
        return tuple(check for check in self.checks if check.status == "FAIL")

    @property
    def warned(self) -> tuple[DoctorCheck, ...]:
        return tuple(check for check in self.checks if check.status == "WARN")

    @property
    def exit_code(self) -> int:
        return 1 if self.failed else 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "aegismcp.dx.doctor.v1",
            "ok": not self.failed,
            "exit_code": self.exit_code,
            "checks": [check.to_dict() for check in self.checks],
        }

    def render(self) -> str:
        width = max(len(check.name) for check in self.checks)
        lines = [
            f"{check.name.ljust(width)}  {check.status:<4}  {check.detail}"
            for check in self.checks
        ]
        lines.append(
            f"doctor: {'FAIL' if self.failed else 'OK'} "
            f"({len(self.checks)} checks, {len(self.warned)} warnings)"
        )
        return "\n".join(lines)


def _check_python_and_dependencies() -> DoctorCheck:
    deps: dict[str, str] = {}
    missing_required: list[str] = []
    for name, required in (
        ("pydantic", True),
        ("yaml", True),
        ("tiktoken", False),
    ):
        try:
            module = importlib.import_module(name)
            deps[name] = str(getattr(module, "__version__", "installed"))
        except Exception:
            deps[name] = "missing"
            if required:
                missing_required.append(name)
    version_ok = sys.version_info >= (3, 11)
    if not version_ok or missing_required:
        status: DoctorStatus = "FAIL"
        detail = (
            f"python={platform.python_version()} "
            f"missing={','.join(missing_required) or 'none'}"
        )
    elif deps["tiktoken"] == "missing":
        status = "WARN"
        detail = "tiktoken missing; token counts fall back to the estimator"
    else:
        status = "PASS"
        detail = f"python={platform.python_version()} dependencies ok"
    return DoctorCheck(
        "python_dependencies", status, detail, {"deps": deps, "python": sys.version}
    )


def _check_accelerator() -> DoctorCheck:
    try:
        module = importlib.import_module("onnxruntime")
        version = str(getattr(module, "__version__", "installed"))
        return DoctorCheck(
            "accelerator",
            "PASS",
            f"onnxruntime {version} available (optional L0 ONNX accelerator)",
            {"onnxruntime": version},
        )
    except Exception:
        return DoctorCheck(
            "accelerator",
            "WARN",
            "onnxruntime not installed; optional only -- heuristic L0 firewall "
            "remains active (no network probe performed)",
            {"onnxruntime": None},
        )


def _check_policy_modes_and_lint(
    policy: EnterprisePolicyConfig | None, policy_path: Path | None
) -> DoctorCheck:
    if policy is None:
        return DoctorCheck(
            "policy_modes_lint", "WARN", "no --policy supplied; skipped"
        )
    modes = {prop: str(getattr(policy, prop)) for prop in _EFFECTIVE_PROPERTIES}
    findings = lint_policy(policy)
    errors = [item for item in findings if item.severity == "ERROR"]
    warnings = [item for item in findings if item.severity == "WARN"]
    status: DoctorStatus = "FAIL" if errors else ("WARN" if warnings else "PASS")
    detail = (
        f"policy_version={policy.policy_version} "
        f"lint_errors={len(errors)} lint_warnings={len(warnings)}"
    )
    return DoctorCheck(
        "policy_modes_lint",
        status,
        detail,
        {
            "policy_path": policy_path.as_posix() if policy_path else None,
            "policy_version": policy.policy_version,
            "effective_modes": modes,
            "lint_errors": [item.code for item in errors],
            "lint_warnings": [item.code for item in warnings],
        },
    )


def _check_policy_integrity(
    policy: EnterprisePolicyConfig | None, policy_path: Path | None
) -> DoctorCheck:
    if policy is None:
        return DoctorCheck("policy_integrity", "WARN", "no --policy supplied; skipped")
    actual = compute_policy_sha256(policy)
    expected = policy.policy_sha256
    if expected is None:
        return DoctorCheck(
            "policy_integrity",
            "WARN",
            "policy is not locked (policy_sha256 is null); run: aegismcp lock-policy <file>",
            {"computed_sha256": actual, "declared_sha256": None},
        )
    if expected != actual:
        return DoctorCheck(
            "policy_integrity",
            "FAIL",
            "policy_sha256 does not match canonical content (edited after locking)",
            {"computed_sha256": actual, "declared_sha256": expected},
        )
    return DoctorCheck(
        "policy_integrity",
        "PASS",
        f"locked policy hash verified ({expected[:12]}...)",
        {"computed_sha256": actual, "declared_sha256": expected},
    )


def _check_security_posture(policy: EnterprisePolicyConfig | None) -> DoctorCheck:
    if policy is None:
        return DoctorCheck("security_posture", "WARN", "no --policy supplied; skipped")
    if not str(policy.policy_version).startswith("2"):
        return DoctorCheck(
            "security_posture",
            "PASS",
            "V1 policy: V2 layers are intentionally off (byte-identical path)",
            {"policy_version": policy.policy_version},
        )
    disabled = [
        prop
        for prop in (
            "effective_ingress_mode",
            "effective_vetting_mode",
            "effective_judge_mode",
            "effective_finops_mode",
        )
        if str(getattr(policy, prop)) == "off"
    ]
    if str(policy.effective_taint_mode) != "dag_v2":
        disabled.append("effective_taint_mode")
    if str(policy.effective_vault_mode) != "v2_hybrid":
        disabled.append("effective_vault_mode")
    if str(policy.effective_egress_mode) != "v2_stateful":
        disabled.append("effective_egress_mode")
    if disabled:
        return DoctorCheck(
            "security_posture",
            "WARN",
            "V2 policy leaves critical layers disabled: " + ", ".join(disabled),
            {"disabled": disabled},
        )
    return DoctorCheck(
        "security_posture",
        "PASS",
        "all V2 layers enabled (L0/L1.5/L2/L3.5/L4/L5)",
        {"disabled": []},
    )


def _check_client_config(client_config: Path | None) -> DoctorCheck:
    if client_config is None:
        return DoctorCheck(
            "client_config", "WARN", "no --client-config supplied; skipped"
        )
    try:
        payload = json.loads(client_config.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        return DoctorCheck(
            "client_config",
            "FAIL",
            f"client config is not valid JSON: {client_config}: {exc}",
            {"path": client_config.as_posix()},
        )
    if not isinstance(payload, Mapping):
        return DoctorCheck(
            "client_config",
            "FAIL",
            "client config is not a JSON object",
            {"path": client_config.as_posix()},
        )
    servers = payload.get("mcpServers") or payload.get("servers") or {}
    servers = servers if isinstance(servers, Mapping) else {}
    from aegismcp.cli_dx.setup_ide import is_wrapped_entry

    wrapped = 0
    unwrapped = 0
    for _name, entry in servers.items():
        if not isinstance(entry, Mapping):
            continue
        if is_wrapped_entry(dict(entry)):
            wrapped += 1
        else:
            unwrapped += 1
    status: DoctorStatus = "PASS" if wrapped and not unwrapped else "WARN"
    return DoctorCheck(
        "client_config",
        status,
        f"valid JSON: {wrapped} aegis-wrapped, {unwrapped} unwrapped server(s)",
        {
            "path": client_config.as_posix(),
            "wrapped": wrapped,
            "unwrapped": unwrapped,
        },
    )


def _run_coroutine(coro: Any) -> Any:
    """Run a coroutine even when an event loop is already running."""
    import asyncio
    import concurrent.futures

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result(timeout=30)


def _check_audit_sink(audit_dir: Path | None) -> DoctorCheck:
    from datetime import datetime, timezone

    from aegismcp.proxy.audit_sink import RedactingAuditSink

    probe_dir = Path(audit_dir) if audit_dir is not None else Path(tempfile.mkdtemp())
    temporary = audit_dir is None
    probe_file: Path | None = None
    try:
        probe_dir.mkdir(parents=True, exist_ok=True)
        # Exclusive unique probe name: never touch (or later delete) a file
        # that doctor did not create, and concurrent runs cannot collide.
        handle_fd, probe_name = tempfile.mkstemp(
            prefix=".doctor_probe_", suffix=".jsonl", dir=str(probe_dir)
        )
        os.close(handle_fd)
        probe_file = Path(probe_name)
        secret = "abc-def-PROBE-1234567890"
        sink = RedactingAuditSink(probe_file)
        event = AuditEvent(
            event_id="doctor-probe",
            session_id="doctor",
            turn_id=0,
            layer="SYSTEM",
            event_type="doctor_probe",
            server_id="doctor",
            tool_name="probe",
            decision="allow",
            reason_code="DOCTOR_PROBE",
            details={"message": f"credential Bearer {secret} must be redacted"},
            timestamp=datetime.now(timezone.utc),
        )
        _run_coroutine(sink.write(event))
        written = probe_file.read_text(encoding="utf-8")
        if secret in written or "[REDACTED]" not in written:
            return DoctorCheck(
                "audit_sink",
                "FAIL",
                "RedactingAuditSink self-check failed: probe secret was not redacted",
                {"path": probe_dir.as_posix()},
            )
        return DoctorCheck(
            "audit_sink",
            "PASS",
            f"audit directory writable; RedactingAuditSink redacted the probe ({probe_dir})",
            {"path": probe_dir.as_posix()},
        )
    except Exception as exc:
        return DoctorCheck(
            "audit_sink",
            "FAIL",
            f"audit sink self-check failed: {type(exc).__name__}: {exc}",
            {"path": probe_dir.as_posix()},
        )
    finally:
        if probe_file is not None:
            probe_file.unlink(missing_ok=True)
        if temporary:
            import shutil

            shutil.rmtree(probe_dir, ignore_errors=True)


def _check_engine_smoke(policy: EnterprisePolicyConfig | None) -> DoctorCheck:
    if policy is None:
        return DoctorCheck("engine_smoke", "WARN", "no --policy supplied; skipped")
    try:
        from aegismcp.layers.engine import AegisEngine

        engine = AegisEngine(policy)
        session_id = "doctor-smoke"
        engine.begin_user_turn(session_id, "doctor smoke check")
        engine.close_session(session_id)
        return DoctorCheck(
            "engine_smoke",
            "PASS",
            "in-process engine construction, user turn and close_session succeeded "
            "(0 network calls)",
        )
    except Exception as exc:
        return DoctorCheck(
            "engine_smoke",
            "FAIL",
            f"engine smoke check failed: {type(exc).__name__}: {exc}",
        )


def _check_live_probe(policy: EnterprisePolicyConfig | None) -> DoctorCheck:
    """Opt-in TCP reachability probe of the configured judge endpoint."""
    if policy is None:
        return DoctorCheck(
            "live_probe", "WARN", "--probe-live: no policy supplied; nothing to probe"
        )
    endpoint = str(policy.semantic_judge.llm_endpoint_url or "").strip()
    if not endpoint:
        return DoctorCheck(
            "live_probe",
            "WARN",
            "--probe-live: no semantic judge endpoint configured in the policy",
        )
    from urllib.parse import urlparse

    try:
        parsed = urlparse(endpoint)
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        return DoctorCheck(
            "live_probe",
            "WARN",
            f"--probe-live: invalid endpoint {endpoint!r}: {exc}",
        )
    if not host:
        return DoctorCheck(
            "live_probe", "WARN", f"--probe-live: cannot parse endpoint {endpoint!r}"
        )
    try:
        with socket.create_connection((host, int(port)), timeout=2.0):
            pass
    except OSError as exc:
        return DoctorCheck(
            "live_probe", "WARN", f"endpoint {host}:{port} unreachable: {exc}"
        )
    return DoctorCheck(
        "live_probe", "PASS", f"endpoint {host}:{port} reachable"
    )


def _check_v2_posture(
    policy: EnterprisePolicyConfig | None,
    resolved_policy: Path | None,
    *,
    allow_degraded: bool = False,
) -> DoctorCheck:
    """Effective 9-layer posture: FAIL when a V2 policy is degraded."""
    if policy is None:
        return DoctorCheck("v2_posture", "WARN", "no --policy supplied; skipped")
    enforcement = policy.effective_enforcement_mode
    layers = {
        "L0": policy.effective_ingress_mode,
        "L1": "on",
        "L1.5": policy.effective_vetting_mode,
        "L2": policy.effective_vault_mode,
        "L3": policy.effective_taint_mode,
        "L3.5": policy.effective_judge_mode,
        "L4": policy.effective_egress_mode,
        "L5A": policy.effective_finops_mode,
        "L5B": policy.effective_finops_mode,
    }
    data = {
        "enforcement_mode": enforcement,
        "layers": dict(layers),
        "allow_degraded": bool(allow_degraded),
        "policy_path": resolved_policy.as_posix() if resolved_policy else None,
        "policy_version": str(policy.policy_version),
    }
    if not str(policy.policy_version).startswith("2"):
        return DoctorCheck(
            "v2_posture",
            "PASS",
            f"V1 policy (v{policy.policy_version}): legacy L1-L4 stack",
            data,
        )
    degraded = [
        name
        for name, mode in layers.items()
        if str(mode) == "off" or (name == "L3" and str(mode) != "dag_v2")
    ]
    matrix = ", ".join(f"{name}={mode}" for name, mode in layers.items())
    if not degraded:
        return DoctorCheck(
            "v2_posture",
            "PASS",
            f"secure-by-default V2 stack ({enforcement}): {matrix}",
            data,
        )
    message = (
        f"V2 policy is degraded ({enforcement}): "
        + ", ".join(f"{name}={layers[name]}" for name in degraded)
    )
    if allow_degraded:
        return DoctorCheck(
            "v2_posture", "WARN", message + " [--allow-degraded]", data
        )
    return DoctorCheck("v2_posture", "FAIL", message, data)


def run_doctor(
    *,
    policy_path: str | Path | None = None,
    client_config_path: str | Path | None = None,
    audit_dir: str | Path | None = None,
    probe_live: bool = False,
    allow_degraded: bool = False,
) -> DoctorReport:
    """Run the eight deterministic doctor checks and return a report."""
    policy: EnterprisePolicyConfig | None = None
    resolved_policy: Path | None = None
    policy_error: str | None = None
    if policy_path is not None:
        resolved_policy = Path(policy_path)
        try:
            policy = EnterprisePolicyConfig.from_yaml(resolved_policy)
        except Exception as exc:
            policy_error = f"{type(exc).__name__}: {exc}"
    if policy_error is not None:
        policy_check = DoctorCheck(
            "policy_modes_lint",
            "FAIL",
            f"failed to load policy {resolved_policy}: {policy_error}",
            {"policy_path": resolved_policy.as_posix() if resolved_policy else None},
        )
    else:
        policy_check = _check_policy_modes_and_lint(policy, resolved_policy)
    checks = (
        _check_python_and_dependencies(),
        _check_accelerator(),
        policy_check,
        _check_policy_integrity(policy, resolved_policy),
        _check_v2_posture(policy, resolved_policy, allow_degraded=allow_degraded),
        _check_security_posture(policy),
        _check_client_config(
            Path(client_config_path) if client_config_path is not None else None
        ),
        _check_audit_sink(Path(audit_dir) if audit_dir is not None else None),
        _check_engine_smoke(policy),
    )
    if probe_live:
        # Explicit opt-in only: no default path ever performs network I/O.
        checks = checks + (_check_live_probe(policy),)
    return DoctorReport(checks=checks)


def render_doctor_json(report: DoctorReport) -> str:
    return json.dumps(report.to_dict(), indent=2, sort_keys=True)


def iter_findings(report: DoctorReport) -> Iterable[DoctorCheck]:
    return (check for check in report.checks if check.status in ("WARN", "FAIL"))
