"""Pure-stdlib JSON-RPC 2.0 stdio LSP server for MCP vulnerability diagnostics."""

from __future__ import annotations

import logging
import sys
from typing import Any, BinaryIO

from mcp_vulnerabilities import __version__
from mcp_vulnerabilities.audit.matcher import VulnerabilityMatcher

from .diagnostics import (
    _split_lines_keepends,
    compute_code_actions,
    compute_diagnostics,
    uri_to_path,
)
from .transport import InvalidRequestError, read_message, write_message

logger = logging.getLogger(__name__)


def _apply_content_changes(text: str, changes: list[dict[str, Any]]) -> str:
    """Applies LSP ``TextDocumentContentChangeEvent`` items (full or incremental)."""
    result = text
    for change in changes:
        new_text = change.get("text", "")
        if "range" not in change or change["range"] is None:
            result = new_text
            continue
        rng = change["range"]
        start_offset = _position_to_offset(result, rng["start"]["line"], rng["start"]["character"])
        end_offset = _position_to_offset(result, rng["end"]["line"], rng["end"]["character"])
        if start_offset > end_offset:
            start_offset, end_offset = end_offset, start_offset
        result = result[:start_offset] + new_text + result[end_offset:]
    return result


def _position_to_offset(text: str, line: int, character: int) -> int:
    """Converts a 0-indexed LSP (line, utf-16 character) position to a string offset."""
    if line < 0:
        return 0
    if character < 0:
        character = 0
    lines = _split_lines_keepends(text)
    if line >= len(lines):
        return len(text)
    offset = sum(len(ln) for ln in lines[:line])
    target_line = lines[line]
    line_body = target_line.rstrip("\r\n")
    utf16_pos = 0
    col = 0
    while col < len(line_body) and utf16_pos < character:
        ch = line_body[col]
        utf16_pos += 2 if ord(ch) > 0xFFFF else 1
        col += 1
    return offset + col


class McpConfigLspServer:
    """Lightweight LSP server providing inline diagnostics and quick fixes for MCP configs."""

    def __init__(
        self,
        matcher: VulnerabilityMatcher,
        in_stream: BinaryIO | None = None,
        out_stream: BinaryIO | None = None,
    ) -> None:
        self.matcher = matcher
        self.in_stream: BinaryIO = in_stream if in_stream is not None else sys.stdin.buffer
        self.out_stream: BinaryIO = out_stream if out_stream is not None else sys.stdout.buffer
        self._documents: dict[str, tuple[str, int | None]] = {}
        self._shutdown_requested = False
        self._exit_requested = False
        self._exit_code = 1

    def _send(self, payload: dict[str, Any]) -> None:
        write_message(self.out_stream, payload)

    def _send_result(self, req_id: Any, result: Any) -> None:
        self._send({"jsonrpc": "2.0", "id": req_id, "result": result})

    def _send_error(self, req_id: Any, code: int, message: str) -> None:
        self._send(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": code, "message": message},
            }
        )

    def _publish_diagnostics(
        self,
        uri: str,
        diagnostics: list[dict[str, Any]],
        version: int | None = None,
    ) -> None:
        params: dict[str, Any] = {"uri": uri, "diagnostics": diagnostics}
        if version is not None:
            params["version"] = version
        self._send(
            {
                "jsonrpc": "2.0",
                "method": "textDocument/publishDiagnostics",
                "params": params,
            }
        )

    def handle_message(self, msg: dict[str, Any]) -> None:
        """Dispatches a single decoded JSON-RPC 2.0 request or notification."""
        method = msg.get("method")
        req_id = msg.get("id")
        has_id = "id" in msg
        params = msg.get("params") or {}

        if not isinstance(method, str):
            if has_id:
                self._send_error(req_id, -32600, "Invalid Request: missing method")
            return

        if method == "exit":
            self._exit_requested = True
            self._exit_code = 0 if self._shutdown_requested else 1
            return

        if self._shutdown_requested:
            if has_id:
                self._send_error(req_id, -32600, "Server is shutting down")
            return

        if method == "initialize":
            self._send_result(
                req_id,
                {
                    "capabilities": {
                        "textDocumentSync": {
                            "openClose": True,
                            "change": 2,  # Incremental document sync
                            "save": {"includeText": True},
                        },
                        "codeActionProvider": {
                            "codeActionKinds": ["quickfix"],
                        },
                    },
                    "serverInfo": {
                        "name": "mcp-vulnerabilities-lsp",
                        "version": __version__,
                    },
                },
            )
            return

        if method == "initialized":
            return

        if method == "shutdown":
            self._shutdown_requested = True
            self._send_result(req_id, None)
            return

        if method == "textDocument/didOpen":
            doc = params.get("textDocument") or {}
            uri = doc.get("uri", "")
            text = doc.get("text", "")
            version = doc.get("version")
            if uri:
                self._documents[uri] = (text, version)
                diags = compute_diagnostics(text, uri, self.matcher)
                self._publish_diagnostics(uri, diags, version=version)
            return

        if method == "textDocument/didChange":
            doc = params.get("textDocument") or {}
            uri = doc.get("uri", "")
            version = doc.get("version")
            changes = params.get("contentChanges") or []
            if uri:
                prev_text, _ = self._documents.get(uri, ("", None))
                updated_text = _apply_content_changes(prev_text, changes)
                self._documents[uri] = (updated_text, version)
                diags = compute_diagnostics(updated_text, uri, self.matcher)
                self._publish_diagnostics(uri, diags, version=version)
            return

        if method == "textDocument/didSave":
            doc = params.get("textDocument") or {}
            uri = doc.get("uri", "")
            if not uri:
                return
            if "text" in params and params["text"] is not None:
                text = params["text"]
                version = self._documents.get(uri, ("", None))[1]
                self._documents[uri] = (text, version)
            elif uri in self._documents:
                text, version = self._documents[uri]
            else:
                path = uri_to_path(uri)
                if path is None or not path.is_file():
                    return
                try:
                    text = path.read_text(encoding="utf-8")
                except OSError:
                    return
                version = None
                self._documents[uri] = (text, version)
            diags = compute_diagnostics(text, uri, self.matcher)
            self._publish_diagnostics(uri, diags, version=version)
            return

        if method == "textDocument/didClose":
            doc = params.get("textDocument") or {}
            uri = doc.get("uri", "")
            if uri:
                self._documents.pop(uri, None)
                self._publish_diagnostics(uri, [])
            return

        if method == "textDocument/codeAction":
            doc = params.get("textDocument") or {}
            uri = doc.get("uri", "")
            req_range = params.get("range") or {
                "start": {"line": 0, "character": 0},
                "end": {"line": 0, "character": 0},
            }
            ctx = params.get("context") or {}
            ctx_diags = ctx.get("diagnostics")
            text = self._documents.get(uri, ("", None))[0]
            if not text and uri:
                path = uri_to_path(uri)
                if path is not None and path.is_file():
                    try:
                        text = path.read_text(encoding="utf-8")
                    except OSError:
                        text = ""
            actions = (
                compute_code_actions(text, uri, req_range, ctx_diags, self.matcher)
                if uri
                else []
            )
            self._send_result(req_id, actions)
            return

        if has_id:
            self._send_error(req_id, -32601, f"Method not found: {method}")

    def run(self) -> int:
        """Runs the stdio message loop until ``exit`` or EOF."""
        while not self._exit_requested:
            try:
                msg = read_message(self.in_stream)
            except InvalidRequestError as exc:
                logger.debug("LSP invalid request: %s", exc)
                try:
                    self._send_error(None, -32600, f"Invalid Request: {exc}")
                except (BrokenPipeError, OSError):
                    return 0 if self._shutdown_requested else self._exit_code
                continue
            except ValueError as exc:
                logger.debug("LSP parse error: %s", exc)
                try:
                    self._send_error(None, -32700, f"Parse error: {exc}")
                except (BrokenPipeError, OSError):
                    return 0 if self._shutdown_requested else self._exit_code
                continue

            if msg is None:
                return 0 if self._shutdown_requested else self._exit_code

            try:
                self.handle_message(msg)
            except (BrokenPipeError, OSError):
                return 0 if self._shutdown_requested else self._exit_code
            except Exception as exc:  # pragma: no cover - defensive guard
                logger.debug("LSP handler error: %s", exc)
                if "id" in msg:
                    try:
                        self._send_error(msg.get("id"), -32603, f"Internal error: {exc}")
                    except (BrokenPipeError, OSError):
                        return 0 if self._shutdown_requested else self._exit_code

        return self._exit_code
