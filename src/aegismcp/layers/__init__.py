"""Deterministic 4-layer security engine (L1-L4) and AegisEngine facade."""

from aegismcp.core.models import SurrogateFormat
from aegismcp.layers.egress_guard import EgressGuard
from aegismcp.layers.engine import AegisEngine
from aegismcp.layers.ifc_vault import TRUSTED_USER_LABEL, SessionIFCManager
from aegismcp.layers.manifest_guard import (
    ManifestGuard,
    ToolSchemaDescriptor,
    compute_manifest_pin,
)
from aegismcp.layers.quarantined_extractor import (
    DeterministicValueValidator,
    ExtractorBackend,
    GeminiExtractorBackend,
    QuarantinedExtractor,
)
from aegismcp.layers.sink_guard import (
    ParameterContractGuard,
    SinkGuard,
    classify_effective_sink,
    compute_hitl_token,
)

__all__ = [
    "AegisEngine",
    "DeterministicValueValidator",
    "EgressGuard",
    "ExtractorBackend",
    "GeminiExtractorBackend",
    "ManifestGuard",
    "ParameterContractGuard",
    "QuarantinedExtractor",
    "SessionIFCManager",
    "SinkGuard",
    "SurrogateFormat",
    "TRUSTED_USER_LABEL",
    "ToolSchemaDescriptor",
    "classify_effective_sink",
    "compute_hitl_token",
    "compute_manifest_pin",
]
