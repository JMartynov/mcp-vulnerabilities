"""CLI handler for the pure-stdlib LSP server (``mcp-vuln lsp --stdio``)."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from mcp_vulnerabilities.audit.matcher import VulnerabilityMatcher
from mcp_vulnerabilities.lsp.server import McpConfigLspServer


def _configure_stderr_logging() -> None:
    """Ensures log records never pollute stdout during LSP stdio transport."""
    root = logging.getLogger()
    for handler in list(root.handlers):
        stream = getattr(handler, "stream", None)
        if stream is sys.stdout:
            handler.setStream(sys.stderr)  # type: ignore[attr-defined]


def _load_matcher(args: argparse.Namespace) -> VulnerabilityMatcher:
    snapshot_arg = getattr(args, "snapshot", None) or "vulnerabilities.json.gz"
    data_dir_arg = getattr(args, "data_dir", None) or "data/vulnerabilities"

    snap_path = Path(snapshot_arg)
    data_path = Path(data_dir_arg)
    if snap_path.is_file():
        return VulnerabilityMatcher.from_snapshot(snap_path)
    if data_path.is_dir():
        return VulnerabilityMatcher.from_directory(data_path)
    return VulnerabilityMatcher([])


def handle_lsp(args: argparse.Namespace) -> None:
    """Starts the MCP configuration LSP server over stdio."""
    _configure_stderr_logging()
    use_stdio = getattr(args, "stdio", True)
    if not use_stdio:
        print("Error: Only --stdio transport is currently supported.", file=sys.stderr)
        sys.exit(2)

    raw_out = sys.stdout.buffer
    prev_stdout = sys.stdout
    sys.stdout = sys.stderr
    try:
        matcher = _load_matcher(args)
        server = McpConfigLspServer(
            matcher=matcher,
            in_stream=sys.stdin.buffer,
            out_stream=raw_out,
        )
        exit_code = server.run()
    finally:
        sys.stdout = prev_stdout
    sys.exit(exit_code)
