"""Idempotent, atomic MCP client setup and rollback (Phase 9).

Every stdio server entry in a client config is wrapped once through the
AegisMCP stdio bridge. Re-running is a no-op (never double-wraps), writes are
atomic with a timestamped backup, and ``--rollback`` restores the backup
byte-for-byte. Environment values are preserved but never printed.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

SetupClient = Literal["cursor", "claude-desktop", "claude-code", "vscode"]

_CLIENT_SERVERS_KEY: dict[str, str] = {
    "cursor": "mcpServers",
    "claude-desktop": "mcpServers",
    "claude-code": "mcpServers",
    "vscode": "servers",
}


class SetupError(Exception):
    """Raised when a client config cannot be read, wrapped or restored."""


@dataclass(frozen=True)
class SetupResult:
    client: str
    config_path: Path
    dry_run: bool
    changed: bool
    wrapped: int = 0
    already_wrapped: int = 0
    skipped_non_stdio: int = 0
    backup_path: Path | None = None
    servers_key: str = "mcpServers"
    plan: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    rolled_back: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "aegismcp.dx.client_setup.v1",
            "client": self.client,
            "config_path": self.config_path.as_posix(),
            "servers_key": self.servers_key,
            "dry_run": self.dry_run,
            "changed": self.changed,
            "wrapped": self.wrapped,
            "already_wrapped": self.already_wrapped,
            "skipped_non_stdio": self.skipped_non_stdio,
            "backup_path": self.backup_path.as_posix() if self.backup_path else None,
            "rolled_back": self.rolled_back,
            "plan": [dict(item) for item in self.plan],
        }

    def render(self) -> str:
        lines = [
            f"init-client client={self.client} path={self.config_path} "
            f"dry_run={self.dry_run}",
            f"  wrapped={self.wrapped} already_wrapped={self.already_wrapped} "
            f"skipped_non_stdio={self.skipped_non_stdio}",
            f"  backup={self.backup_path or 'none'}",
        ]
        for item in self.plan:
            env_keys = ",".join(item.get("env_keys") or ()) or "-"
            lines.append(
                f"  [{item['status']}] {item['server']} "
                f"command={item.get('command', '')} env_keys={env_keys}"
            )
        return "\n".join(lines)


def _find_key(entry: dict[str, Any], name: str) -> Any:
    """Case-insensitive JSON key lookup (client configs vary)."""
    wanted = str(name).lower()
    for key in entry:
        if str(key).lower() == wanted:
            return key
    return None


def _entry_args(entry: dict[str, Any]) -> list[str] | None:
    args_key = _find_key(entry, "args")
    raw = entry.get(args_key) if args_key is not None else None
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        return None
    return [str(arg) for arg in raw]


def is_wrapped_entry(entry: dict[str, Any]) -> bool:
    """Structural check: only a real ``aegismcp ... wrap`` prefix counts."""
    args = _entry_args(entry)
    if args is None:
        return False
    lowered = [arg.lower() for arg in args]
    if lowered[:3] == ["-m", "aegismcp.cli", "wrap"]:
        return True
    if lowered[:3] == ["-m", "aegismcp", "wrap"]:
        return True
    return lowered[:2] == ["aegismcp", "wrap"]


def _is_stdio_entry(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    command_key = _find_key(entry, "command")
    if command_key is None:
        return False
    command = entry.get(command_key)
    if not isinstance(command, str) or not command:
        return False
    if any(_find_key(entry, key) is not None for key in ("url", "httpUrl", "serverUrl")):
        return False
    type_key = _find_key(entry, "type")
    if type_key is not None:
        entry_type = str(entry.get(type_key) or "").strip().lower()
        if entry_type not in ("stdio", ""):
            return False
    return True


def _wrap_entry(
    name: str, entry: dict[str, Any], *, python_exe: str, policy_path: str
) -> dict[str, Any]:
    command_key = _find_key(entry, "command")
    args_key = _find_key(entry, "args")
    env_key = _find_key(entry, "env")
    command = str(entry[command_key])
    args = _entry_args(entry)
    if args is None:
        raise SetupError(
            f"server {name!r} has a non-list 'args' value; refusing to drop it"
        )
    env = entry.get(env_key) if env_key is not None else None
    if env is not None and not isinstance(env, dict):
        raise SetupError(
            f"server {name!r} has a non-object 'env' value; refusing to drop it"
        )
    wrapped: dict[str, Any] = {
        "command": python_exe,
        "args": [
            "-m",
            "aegismcp.cli",
            "wrap",
            "--server-id",
            name,
            "--policy",
            policy_path,
            "--",
            command,
            *args,
        ],
    }
    if isinstance(env, dict) and env:
        wrapped["env"] = dict(env)
    skip = {key for key in (command_key, args_key, env_key) if key is not None}
    for key, value in entry.items():
        if key not in skip:
            wrapped[key] = value
    return wrapped


def _atomic_write_text(destination: Path, text: str, *, bom: bool = False) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    encoding = "utf-8-sig" if bom else "utf-8"
    temp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding=encoding,
            dir=str(destination.parent),
            delete=False,
            suffix=".tmp",
        ) as handle:
            temp_name = handle.name
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, destination)
    except Exception:
        if temp_name is not None:
            Path(temp_name).unlink(missing_ok=True)
        raise


def _load_config(path: Path, *, servers_key: str) -> tuple[dict[str, Any], bool]:
    if not path.exists():
        return {servers_key: {}}, False
    raw = path.read_bytes()
    had_bom = raw.startswith(b"\xef\xbb\xbf")
    try:
        payload = json.loads(raw.decode("utf-8-sig"))
    except Exception as exc:
        raise SetupError(f"client config is not valid JSON: {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise SetupError(f"client config must be a JSON object: {path}")
    servers = payload.get(servers_key)
    if servers is None:
        payload[servers_key] = {}
    elif not isinstance(servers, dict):
        raise SetupError(
            f"client config {path} has a non-object {servers_key!r} value"
        )
    return payload, had_bom


def init_mcp_client(
    client: SetupClient,
    config_path: str | Path,
    *,
    policy_path: str | Path | None = None,
    python_exe: str | None = None,
    dry_run: bool = False,
) -> SetupResult:
    """Wrap every stdio server in ``config_path`` exactly once."""
    if client not in _CLIENT_SERVERS_KEY:
        raise SetupError(f"unknown client: {client!r}")
    servers_key = _CLIENT_SERVERS_KEY[client]
    path = Path(config_path)
    policy = Path(policy_path or "policies/enterprise_default_v2.yaml").resolve()
    if not policy.exists():
        raise SetupError(f"policy file not found: {policy}")
    python_path = str(python_exe or sys.executable)
    payload, had_bom = _load_config(path, servers_key=servers_key)
    servers = payload[servers_key]

    plan: list[dict[str, Any]] = []
    wrapped = already = skipped = 0
    for name in sorted(servers):
        entry = servers[name]
        if isinstance(entry, dict) and is_wrapped_entry(entry):
            already += 1
            plan.append({"server": name, "status": "already_wrapped"})
            continue
        if not _is_stdio_entry(entry):
            skipped += 1
            plan.append({"server": name, "status": "skipped_non_stdio"})
            continue
        env_key = _find_key(entry, "env")
        env = entry.get(env_key) if env_key is not None else None
        env_keys = sorted(env.keys()) if isinstance(env, dict) else []
        servers[name] = _wrap_entry(
            name, entry, python_exe=python_path, policy_path=policy.as_posix()
        )
        wrapped += 1
        command_key = _find_key(entry, "command")
        plan.append(
            {
                "server": name,
                "status": "wrapped",
                "command": str(entry.get(command_key) or ""),
                "env_keys": env_keys,
            }
        )

    changed = wrapped > 0
    created = not path.exists()
    backup: Path | None = None
    if (changed or created) and not dry_run:
        if path.exists():
            backup = _write_exclusive_backup(path)
        text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        _atomic_write_text(path, text, bom=had_bom)
    return SetupResult(
        client=client,
        config_path=path,
        dry_run=dry_run,
        changed=changed,
        wrapped=wrapped,
        already_wrapped=already,
        skipped_non_stdio=skipped,
        backup_path=backup,
        servers_key=servers_key,
        plan=tuple(plan),
    )


def _write_exclusive_backup(path: Path) -> Path:
    """Never overwrite an existing backup; fsync the fresh copy."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    original = path.read_bytes()
    counter = 0
    while True:
        suffix = "" if counter == 0 else f"-{counter}"
        candidate = path.with_name(f"{path.name}.{stamp}{suffix}.bak")
        try:
            with candidate.open("xb") as handle:
                handle.write(original)
                handle.flush()
                os.fsync(handle.fileno())
            return candidate
        except FileExistsError:
            counter += 1


def rollback_mcp_client(
    config_path: str | Path, backup_path: str | Path
) -> SetupResult:
    """Restore ``backup_path`` over ``config_path`` byte-for-byte."""
    path = Path(config_path)
    backup = Path(backup_path)
    if not backup.exists():
        raise SetupError(f"backup not found: {backup}")
    if backup.suffix != ".bak":
        raise SetupError(
            f"refusing rollback from {backup}: expected a timestamped .bak backup"
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    original = backup.read_bytes()
    temp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(path.parent),
            delete=False,
            suffix=".tmp",
        ) as handle:
            temp_name = handle.name
            handle.write(original)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    except Exception:
        if temp_name is not None:
            Path(temp_name).unlink(missing_ok=True)
        raise
    return SetupResult(
        client="",
        config_path=path,
        dry_run=False,
        changed=True,
        backup_path=backup,
        rolled_back=True,
    )
