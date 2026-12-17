"""Dual-Boundary Runtime Proxy: MCP bridge, stdio wrapper, FastAPI sidecar."""

from aegismcp.proxy.audit_sink import RedactingAuditSink
from aegismcp.proxy.mcp_bridge import (
    LocalEngineBackend,
    MCPBridge,
    PolicyBackend,
    SidecarHTTPBackend,
)
from aegismcp.proxy.sidecar import (
    HTTPUpstreamLLMClient,
    SidecarConfig,
    UpstreamLLMClient,
    create_sidecar_app,
)
from aegismcp.proxy.stdio_wrapper import MAX_JSONRPC_BYTES, StdioMCPWrapper

__all__ = [
    "MAX_JSONRPC_BYTES",
    "HTTPUpstreamLLMClient",
    "LocalEngineBackend",
    "MCPBridge",
    "PolicyBackend",
    "RedactingAuditSink",
    "SidecarConfig",
    "SidecarHTTPBackend",
    "StdioMCPWrapper",
    "UpstreamLLMClient",
    "create_sidecar_app",
]