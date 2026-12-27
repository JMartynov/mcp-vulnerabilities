"""Pure-stdlib Language Server Protocol (LSP) server for MCP client configurations."""

from __future__ import annotations

from .diagnostics import (
    LSP_SOURCE,
    SEVERITY_ERROR,
    SEVERITY_INFO,
    SEVERITY_WARNING,
    compute_code_actions,
    compute_diagnostics,
    detect_format_from_uri,
    find_server_range,
    map_severity,
    uri_to_path,
)
from .server import McpConfigLspServer
from .transport import read_message, write_message

__all__ = [
    "LSP_SOURCE",
    "McpConfigLspServer",
    "SEVERITY_ERROR",
    "SEVERITY_INFO",
    "SEVERITY_WARNING",
    "compute_code_actions",
    "compute_diagnostics",
    "detect_format_from_uri",
    "find_server_range",
    "map_severity",
    "read_message",
    "uri_to_path",
    "write_message",
]
