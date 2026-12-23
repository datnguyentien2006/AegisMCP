"""Lossless V1 -> V2 policy migration (Phase 9).

The migrator never re-implements mode semantics: it writes explicit typed V2
settings into :class:`EnterprisePolicyConfig` and then reads the canonical
``effective_*_mode`` properties back for reporting. Every pre-existing field
(servers, tool rules, anchors, domains, budgets, schemas, data classification)
is carried over unchanged.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

from aegismcp.core.models import EnterprisePolicyConfig
from aegismcp.core.policy_linter import lint_policy, lock_policy_yaml

MigrationProfile = Literal["strict", "balanced", "finops"]
V2_POLICY_VERSION = "2.0.0"

_MODE_FIELDS = (
    "taint_mode",
    "vault_mode",
    "egress_mode",
    "ingress_mode",
    "vetting_mode",
    "judge_mode",
    "finops_mode",
)
_EFFECTIVE_PROPERTIES = (
    ("taint", "effective_taint_mode"),
    ("vault", "effective_vault_mode"),
    ("egress", "effective_egress_mode"),
    ("ingress", "effective_ingress_mode"),
    ("vetting", "effective_vetting_mode"),
    ("judge", "effective_judge_mode"),
    ("finops", "effective_finops_mode"),
)


class MigrationError(Exception):
    """Raised when the source policy cannot be loaded or migrated."""


@dataclass(frozen=True)
class MigrationResult:
    source: Path
    destination: Path
    profile: str
    before_version: str
    after_version: str
    tool_rules: int
    changed_fields: tuple[str, ...]
    effective_modes: dict[str, str] = field(default_factory=dict)
    locked: bool = False
    policy_sha256: str | None = None
    lint_errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "aegismcp.dx.policy_migration.v1",
            "source": self.source.as_posix(),
            "destination": self.destination.as_posix(),
            "profile": self.profile,
            "before_version": self.before_version,
            "after_version": self.after_version,
            "tool_rules": self.tool_rules,
            "changed_fields": list(self.changed_fields),
            "effective_modes": dict(self.effective_modes),
            "locked": self.locked,
            "policy_sha256": self.policy_sha256,
            "lint_errors": list(self.lint_errors),
        }

    def render(self) -> str:
        lines = [
            f"policy migration: {self.source} -> {self.destination}",
            f"  profile: {self.profile}",
            f"  policy_version: {self.before_version} -> {self.after_version}",
            f"  tool_rules preserved: {self.tool_rules}",
            "  effective modes: "
            + " ".join(f"{key}={value}" for key, value in self.effective_modes.items()),
            "  changed fields: " + (", ".join(self.changed_fields) or "(none)"),
            f"  locked: {self.locked}"
            + (f" (policy_sha256={self.policy_sha256})" if self.policy_sha256 else ""),
        ]
        return "\n".join(lines)


def _profile_updates(
    profile: MigrationProfile, before: EnterprisePolicyConfig
) -> dict[str, Any]:
    """Typed V2 layer settings for one profile (modes are set explicitly).

    Only the FinOps knobs named by the profile are overridden: every other
    value already present in the source policy is preserved field by field.
    """
    base: dict[str, Any] = {
        "policy_version": V2_POLICY_VERSION,
        # Any content change invalidates a previous lock; --lock recomputes it.
        "policy_sha256": None,
        "taint_mode": "dag_v2",
        "vault_mode": "v2_hybrid",
        "egress_mode": "v2_stateful",
        "ingress_mode": "v2_firewall",
        "vetting_mode": "v2_first_pin",
        "judge_mode": "v2_deterministic",
        "finops_mode": "v2_full",
    }
    if profile == "strict":
        finops_overrides: dict[str, Any] = {
            "max_active_tools": 40,
            "starter_top_k": 12,
            "discovery_top_k": 6,
            "blob_threshold_tokens": 2400,
            "read_cache_ttl_seconds": 120.0,
        }
    elif profile == "balanced":
        finops_overrides = {
            "max_active_tools": 36,
            "starter_top_k": 10,
            "discovery_top_k": 6,
            "blob_threshold_tokens": 1800,
            "read_cache_ttl_seconds": 180.0,
        }
    elif profile == "finops":
        finops_overrides = {
            "max_active_tools": 24,
            "starter_top_k": 8,
            "discovery_top_k": 4,
            "max_discoveries_per_session": 12,
            "blob_threshold_tokens": 900,
            "max_blobs_per_session": 64,
            "max_slices_per_session": 32,
            "read_cache_ttl_seconds": 300.0,
            "read_cache_max_entries": 256,
            "max_tool_calls_per_turn": 6,
        }
    else:
        raise MigrationError(f"unknown migration profile: {profile!r}")
    base["finops"] = before.finops.model_copy(update=finops_overrides)
    return base


def _load_yaml(path: Path) -> dict[str, Any]:
    try:
        with path.open(encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except FileNotFoundError as exc:
        raise MigrationError(f"policy file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise MigrationError(f"policy YAML is corrupt: {path}: {exc}") from exc
    except OSError as exc:
        raise MigrationError(f"cannot read policy {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise MigrationError(
            f"policy YAML must be a mapping, got {type(data).__name__}: {path}"
        )
    return data


def _changed_fields(
    before: EnterprisePolicyConfig, after: EnterprisePolicyConfig
) -> tuple[str, ...]:
    old = before.model_dump(mode="json")
    new = after.model_dump(mode="json")
    return tuple(sorted(key for key in new if old.get(key) != new.get(key)))


def _atomic_write_text(destination: Path, text: str) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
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


def migrate_policy_v1_to_v2(
    source_path: str | Path,
    *,
    output_path: str | Path | None = None,
    in_place: bool = False,
    profile: MigrationProfile = "strict",
    lock: bool = False,
) -> MigrationResult:
    """Migrate one V1 policy YAML to V2, validating before any write."""
    source = Path(source_path)
    if in_place and output_path is not None:
        raise MigrationError("--in-place and --out are mutually exclusive")
    if not in_place and output_path is None:
        raise MigrationError(
            "either --out or --in-place is required: the source policy is "
            "never overwritten implicitly"
        )
    destination = source if in_place else Path(output_path)
    if not in_place and destination.resolve() == source.resolve():
        raise MigrationError(
            f"destination {destination} resolves to the source policy; "
            "pass --in-place to rewrite it explicitly"
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    data = _load_yaml(source)
    try:
        before = EnterprisePolicyConfig.model_validate(data)
    except Exception as exc:
        raise MigrationError(f"policy does not validate: {source}: {exc}") from exc

    updates = _profile_updates(profile, before)
    merged = {**before.model_dump(mode="python"), **updates}
    try:
        migrated = EnterprisePolicyConfig.model_validate(merged)
    except Exception as exc:
        raise MigrationError(f"migrated policy does not validate: {exc}") from exc
    findings = lint_policy(migrated)
    errors = tuple(
        f"{item.code} [{item.target}] {item.message}"
        for item in findings
        if item.severity == "ERROR"
    )
    if errors:
        raise MigrationError(
            "migrated policy failed lint; nothing written: " + "; ".join(errors)
        )

    text = yaml.safe_dump(
        migrated.model_dump(mode="json"),
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
    )
    sha256: str | None = None
    if lock:
        # Lock a temporary sibling first: the destination is only replaced
        # once locking has succeeded, so a failed lock never mutates it.
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(destination.parent),
            delete=False,
            suffix=".locktmp",
        ) as handle:
            temp_lock = Path(handle.name)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            sha256, lock_findings = lock_policy_yaml(temp_lock)
            if not sha256:
                raise MigrationError(
                    "policy could not be locked (destination untouched): "
                    + "; ".join(
                        f"{item.code} [{item.target}]"
                        for item in lock_findings
                        if item.severity == "ERROR"
                    )
                )
            _atomic_write_text(
                destination, temp_lock.read_text(encoding="utf-8")
            )
        finally:
            temp_lock.unlink(missing_ok=True)
        migrated = EnterprisePolicyConfig.from_yaml(destination)
    else:
        _atomic_write_text(destination, text)

    return MigrationResult(
        source=source,
        destination=destination,
        profile=profile,
        before_version=before.policy_version,
        after_version=migrated.policy_version,
        tool_rules=len(migrated.tool_rules),
        changed_fields=_changed_fields(before, migrated),
        effective_modes={
            key: str(getattr(migrated, prop)) for key, prop in _EFFECTIVE_PROPERTIES
        },
        locked=bool(lock),
        policy_sha256=sha256,
        lint_errors=errors,
    )


def migration_summary_json(result: MigrationResult) -> str:
    """Stable JSON rendering used by ``--json``."""
    return json.dumps(result.to_dict(), indent=2, sort_keys=True)
