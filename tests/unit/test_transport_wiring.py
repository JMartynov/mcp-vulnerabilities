"""ATDD Red test for TASK-102 subtask 102.3 (AC-102.4)."""

from __future__ import annotations

import ast
import asyncio
import importlib
import inspect
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict

from mcp_vulnerabilities.probe.network_scanner import NetworkMCPScanner
from mcp_vulnerabilities.probe.transport import StreamableHttpTransport

SESSION_ID = "jetty-session-123"
PROTOCOL_VERSION = "2025-03-26"
TOOL = {
    "name": "echo",
    "description": "Echo tool",
    "inputSchema": {"type": "object"},
}


def _module_uses_canonical_transport(module_name: str) -> bool:
    module = importlib.import_module(module_name)
    source = inspect.getsource(module)
    tree = ast.parse(source)

    imported = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "mcp_fingerprints.transport" or alias.name.startswith(
                    "mcp_fingerprints.transport."
                ):
                    imported = True
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod == "mcp_fingerprints.transport" or mod.startswith(
                "mcp_fingerprints.transport."
            ):
                imported = True
            elif mod == "mcp_fingerprints":
                for alias in node.names:
                    if alias.name == "transport":
                        imported = True

    if not imported:
        return False

    return any(
        token in source
        for token in (
            "mcp_fingerprints.transport",
            "McpHttpClient",
            "parse_sse_events",
        )
    )


def _start_server(handler_cls: type) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _build_jetty_handler(state: Dict[str, Any]):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send(
            self,
            status: int,
            body: bytes = b"",
            content_type: str = "application/json",
            extra: Dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if extra:
                for key, value in extra.items():
                    self.send_header(key, value)
            self.end_headers()
            if body:
                self.wfile.write(body)

        @staticmethod
        def _error(msg_id: Any) -> bytes:
            return json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": "Method not found"},
                }
            ).encode("utf-8")

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", 0) or 0)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                payload = json.loads(raw.decode("utf-8"))
            except Exception:
                payload = {}
            method = payload.get("method", "")
            msg_id = payload.get("id")
            sid = self.headers.get("Mcp-Session-Id", "")
            with state["lock"]:
                state["methods"].append(method)
                state["session_ids"].append(sid)

            if method == "notifications/initialized":
                self._send(202, b"")
                return

            if method in ("prompts/list", "resources/list"):
                with state["lock"]:
                    state["forbidden"].append(method)
                self._send(200, self._error(msg_id))
                return

            if method == "server/discover":
                self._send(200, self._error(msg_id))
                return

            if method == "initialize":
                result = {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": True}},
                    "serverInfo": {"name": "mock-jetty", "version": "1.0"},
                }
                body = json.dumps(
                    {"jsonrpc": "2.0", "id": msg_id, "result": result}
                ).encode("utf-8")
                self._send(200, body, extra={"Mcp-Session-Id": SESSION_ID})
                return

            if method == "tools/list":
                if sid != SESSION_ID:
                    with state["lock"]:
                        state["session_errors"].append(sid)
                    self._send(200, self._error(msg_id))
                    return
                rpc = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {"tools": [TOOL]},
                }
                sse = (
                    "event: message\n"
                    f"data: {json.dumps(rpc)}\n\n"
                ).encode("utf-8")
                self._send(200, sse, content_type="text/event-stream")
                return

            self._send(200, self._error(msg_id))

    return Handler


def _build_benign_handler(state: Dict[str, Any]):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send(self, status: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", 0) or 0)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                payload = json.loads(raw.decode("utf-8"))
            except Exception:
                payload = {}
            method = payload.get("method", "")
            msg_id = payload.get("id")
            with state["lock"]:
                state["methods"].append(method)

            if method == "initialize":
                self._send(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "protocolVersion": PROTOCOL_VERSION,
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "benign", "version": "1.0"},
                        },
                    },
                )
                return
            if method == "tools/list":
                self._send(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {"tools": [TOOL]},
                    },
                )
                return
            if method == "notifications/initialized":
                self._send(202, {})
                return
            self._send(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": "Method not found"},
                },
            )

    return Handler


def test_uses_canonical_transport() -> None:
    # 1. Canonical transport import / usage
    for module_name in (
        "mcp_vulnerabilities.probe.transport",
        "mcp_vulnerabilities.probe.network_scanner",
    ):
        assert _module_uses_canonical_transport(module_name), (
            f"{module_name} must import and use mcp_fingerprints.transport"
        )

    # 2. Mock-Jetty capabilities-gated handshake via NetworkMCPScanner
    jetty_state: Dict[str, Any] = {
        "methods": [],
        "session_ids": [],
        "forbidden": [],
        "session_errors": [],
        "lock": threading.Lock(),
    }
    jetty_server = _start_server(_build_jetty_handler(jetty_state))
    host, port = jetty_server.server_address
    jetty_url = f"http://{host}:{port}/mcp"
    try:
        scanner = NetworkMCPScanner(timeout_ms=1000)
        result = asyncio.run(scanner._handshake(jetty_url, allow_private_ips=True))
        assert result["reachable"] is True
        assert result["mcp_handshake"] is True
        assert result["protocolVersion"] == PROTOCOL_VERSION
        assert len(result["tools"]) == 1
        assert result["tools"][0]["name"] == "echo"
        assert jetty_state["forbidden"] == []
        assert "prompts/list" not in jetty_state["methods"]
        assert "resources/list" not in jetty_state["methods"]
        assert jetty_state["session_errors"] == []
    finally:
        jetty_server.shutdown()
        jetty_server.server_close()

    # 3a. StreamableHttpTransport propagates Mcp-Session-Id
    session_state: Dict[str, Any] = {
        "methods": [],
        "session_ids": [],
        "forbidden": [],
        "session_errors": [],
        "lock": threading.Lock(),
    }
    session_server = _start_server(_build_jetty_handler(session_state))
    host, port = session_server.server_address
    session_url = f"http://{host}:{port}/mcp"
    try:
        transport = StreamableHttpTransport(url=session_url, timeout=2.0)
        transport.start()
        try:
            transport.send(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
            )
            init_resp = transport.receive(timeout=2.0)
            assert "result" in init_resp
            assert transport.session_id == SESSION_ID
            transport.send(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
            )
            tools_resp = transport.receive(timeout=2.0)
            assert tools_resp["result"]["tools"][0]["name"] == "echo"
            assert session_state["session_errors"] == []
        finally:
            transport.stop()
    finally:
        session_server.shutdown()
        session_server.server_close()

    # 3b. Paired benign control (legacy JSON-RPC POST)
    benign_state: Dict[str, Any] = {"methods": [], "lock": threading.Lock()}
    benign_server = _start_server(_build_benign_handler(benign_state))
    host, port = benign_server.server_address
    benign_url = f"http://{host}:{port}/mcp"
    try:
        benign = StreamableHttpTransport(url=benign_url, timeout=2.0)
        benign.start()
        try:
            benign.send(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
            )
            init_resp = benign.receive(timeout=2.0)
            assert "result" in init_resp
            benign.send(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
            )
            tools_resp = benign.receive(timeout=2.0)
            assert tools_resp["result"]["tools"][0]["name"] == "echo"
        finally:
            benign.stop()
    finally:
        benign_server.shutdown()
        benign_server.server_close()
