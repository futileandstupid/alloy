"""Public portal for Alloy's CLI, stdio MCP server, and workspace sealer."""

from alloy.gateway.cli import CliFusionResult, CliIngestResult, main, run_alloy_cli
from alloy.gateway.mcp_server import (
    IngestBatchToolReport,
    build_alloy_mcp_server,
    run_alloy_mcp_stdio,
)
from alloy.gateway.sealer import seal_alloy_workspace

__all__ = [
    "CliFusionResult",
    "CliIngestResult",
    "IngestBatchToolReport",
    "build_alloy_mcp_server",
    "main",
    "run_alloy_cli",
    "run_alloy_mcp_stdio",
    "seal_alloy_workspace",
]
