"""Production developer-experience commands for AegisMCP v2 (Phase 9)."""

from aegismcp.cli_dx.doctor import DoctorCheck, DoctorReport, run_doctor
from aegismcp.cli_dx.migrator import (
    MigrationError,
    MigrationResult,
    migrate_policy_v1_to_v2,
)
from aegismcp.cli_dx.setup_ide import (
    SetupResult,
    init_mcp_client,
    rollback_mcp_client,
)

__all__ = [
    "DoctorCheck",
    "DoctorReport",
    "MigrationError",
    "MigrationResult",
    "SetupResult",
    "init_mcp_client",
    "migrate_policy_v1_to_v2",
    "rollback_mcp_client",
    "run_doctor",
]
