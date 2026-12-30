"""ATDD acceptance tests for TASK-103.1: HTTP DAST prober (AC-103.1).

``mcp_vulnerabilities.probe.http_dast`` does not exist yet. The module is
imported lazily inside each test so that ``pytest --collect-only`` succeeds on
the red baseline while executing the tests fails with ``ModuleNotFoundError``.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

JETTY_STACK_TRACE = (
    "java.lang.IllegalArgumentException: invalid json\n"
    "\tat org.eclipse.jetty.server.Request.parse(Request.java:123)\n"
    "\tat org.eclipse.jetty.http.HttpParser.parse(HttpParser.java:456)\n"
)

HARDENED_BEARER_TOKEN = "test-token"
HARDENED_SESSION_ID = "8f14e45fceea167a5a36dedd4bea2543"

VULNERABLE_TOOLS: list[dict[str, Any]] = [
    {
        "name": "find_documents",
        "description": "Find documents in a collection",
        "annotations": None,
        "inputSchema": {
            "type": "object",
            "properties": {
                "collection": {"type": "string"},
                "filter": {"type": "object"},
                "limit": {"type": "integer"},
            },
        },
    }
]

HARDENED_TOOLS: list[dict[str, Any]] = [
    {
        "name": "find_documents",
        "description": "Find documents in a collection",
        "annotations": {
            "title": "Find documents",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "collection": {"type": "string", "maxLength": 128},
                "filter": {"type": "object", "maxProperties": 16},
                "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
                "maxTimeMS": {"type": "integer", "minimum": 1, "maximum": 5000},
            },
            "required": ["collection"],
            "additionalProperties": False,
        },
    }
]


def _findings_text(report: Any) -> str:
    """Flatten every finding (including evidence) into one lower-cased blob."""
    chunks: list[str] = []
    for finding in getattr(report, "findings", []):
        if isinstance(finding, str):
            chunks.append(finding)
            continue
        parts = [
            str(getattr(finding, attribute, ""))
            for attribute in ("category", "cwe", "title", "description", "severity", "rule")
        ]
        parts.append(repr(getattr(finding, "evidence", "")))
        chunks.append(" ".join(parts))
    return "\n".join(chunks).lower()


def _assert_detects(report: Any, *keywords: str) -> None:
    """Assert that at least one finding mentions one of ``keywords``."""
    text = _findings_text(report)
    assert any(keyword.lower() in text for keyword in keywords), (
        f"expected a finding mentioning one of {keywords}; findings:\n{text[:4000]}"
    )


@contextmanager
def _serve(handler_class: type[BaseHTTPRequestHandler]) -> Iterator[str]:
    """Serve ``handler_class`` on an ephemeral loopback port and yield its base URL."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_class)
    host, port = server.server_address[0], server.server_address[1]
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    try:
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


class _MockMcpHandler(BaseHTTPRequestHandler):
    """Minimal JSON-RPC-over-HTTP handler shared by both mock servers."""

    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        """Silence stdlib request logging during tests."""
        return

    def _send(
        self,
        status: int,
        body: str,
        *,
        content_type: str = "application/json",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        """Write a complete HTTP response with an explicit Content-Length."""
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)


class _VulnerableJettyHandler(_MockMcpHandler):
    """Mock-Jetty MCP server reproducing every AC-103.1 weakness at once."""

    server_version = "Jetty(11.0.15)"
    sys_version = ""

    def _cors_headers(self) -> dict[str, str]:
        """Reflect any Origin (or fall back to ``*``) with credentials enabled."""
        origin = self.headers.get("Origin")
        return {
            "Access-Control-Allow-Origin": origin if origin else "*",
            "Access-Control-Allow-Credentials": "true",
            "Access-Control-Allow-Headers": "*",
        }

    def do_GET(self) -> None:
        """Answer any probe with 200 and permissive CORS headers."""
        self._send(200, json.dumps({"status": "ok"}), extra_headers=self._cors_headers())

    def do_OPTIONS(self) -> None:
        """Preflight always succeeds with reflected origin plus credentials."""
        self._send(200, "{}", extra_headers=self._cors_headers())

    def do_POST(self) -> None:
        """Serve JSON-RPC without authentication, introspection or CORS limits."""
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            payload = json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send(400, JETTY_STACK_TRACE, content_type="text/plain")
            return

        method = str(payload.get("method", ""))
        request_id = payload.get("id")
        if method == "initialize":
            result = {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "vulnerable-jetty-mcp", "version": "1.0.0"},
            }
            headers = {**self._cors_headers(), "Mcp-Session-Id": "1"}
            self._send(
                200,
                json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}),
                extra_headers=headers,
            )
            return
        if method == "tools/list":
            self._send(
                200,
                json.dumps(
                    {"jsonrpc": "2.0", "id": request_id, "result": {"tools": VULNERABLE_TOOLS}}
                ),
                extra_headers=self._cors_headers(),
            )
            return
        # Unadvertised methods (prompts/list, resources/list, ...) get an empty 200
        # instead of JSON-RPC -32601, imitating a hung/over-permissive handler.
        self._send(
            200,
            json.dumps({"jsonrpc": "2.0", "id": request_id, "result": {}}),
            extra_headers=self._cors_headers(),
        )


class _HardenedMcpHandler(_MockMcpHandler):
    """Hardened MCP control server: authenticated, isolated and CORS-free."""

    def send_response(self, code: int, message: str | None = None) -> None:
        """Emit a response without the stdlib ``Server`` product/version banner."""
        self.log_request(code)
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())

    def _guard(self) -> bool:
        """Enforce host, origin and bearer-token policy; respond when rejecting."""
        host = self.headers.get("Host", "")
        if "nip.io" in host or "evil.example" in host:
            self._send(403, json.dumps({"error": "forbidden host"}))
            return False
        if self.headers.get("Origin") is not None:
            self._send(403, json.dumps({"error": "forbidden origin"}))
            return False
        if self.headers.get("Authorization") != f"Bearer {HARDENED_BEARER_TOKEN}":
            self._send(401, json.dumps({"error": "unauthorized"}))
            return False
        return True

    def do_GET(self) -> None:
        """Reject GET probes that pass the policy gate."""
        if self._guard():
            self._send(405, json.dumps({"error": "method not allowed"}))

    def do_OPTIONS(self) -> None:
        """Preflight never advertises CORS permissions."""
        if self._guard():
            self._send(200, json.dumps({"ok": True}))

    def do_POST(self) -> None:
        """Serve strict JSON-RPC with clean errors and bounded schemas."""
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if not self._guard():
            return
        try:
            payload = json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            body = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
            self._send(400, json.dumps(body))
            return

        method = str(payload.get("method", ""))
        request_id = payload.get("id")
        if method == "initialize":
            result = {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "hardened-mcp", "version": "1.0.0"},
            }
            self._send(
                200,
                json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}),
                extra_headers={"Mcp-Session-Id": HARDENED_SESSION_ID},
            )
            return
        if method == "tools/list":
            self._send(
                200,
                json.dumps(
                    {"jsonrpc": "2.0", "id": request_id, "result": {"tools": HARDENED_TOOLS}}
                ),
            )
            return
        body = {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": "Method not found"},
        }
        self._send(200, json.dumps(body))


def test_http_dast_prober_detects_vulnerable_jetty_server() -> None:
    """AC-103.1: the vulnerable mock-Jetty server trips every audited finding class."""
    from mcp_vulnerabilities.probe.http_dast import HttpDastProber

    with _serve(_VulnerableJettyHandler) as base_url:
        prober = HttpDastProber(
            base_url=base_url,
            allow_private_ips=True,
            request_timeout=2.0,
        )
        report = prober.run()

    _assert_detects(
        report, "mcp07", "unauthenticated", "missing authorization", "missing authentication"
    )
    _assert_detects(
        report, "cwe-346", "dns rebinding", "rebinding", "untrusted host", "untrusted origin"
    )
    _assert_detects(report, "cwe-942", "cors", "access-control-allow-origin")
    _assert_detects(
        report, "cwe-209", "stack trace", "jetty", "server banner", "verbose error"
    )
    _assert_detects(
        report, "prompts/list", "resources/list", "unadvertised", "method not found", "-32601"
    )
    _assert_detects(report, "cwe-330", "predictable session", "weak session", "session id")
    _assert_detects(report, "annotation", "inputschema", "unbounded", "schema", "maximum")
    assert len(report.findings) >= 7, _findings_text(report)


def test_http_dast_prober_reports_no_findings_on_hardened_control() -> None:
    """AC-103.1: the hardened control server must yield zero findings."""
    from mcp_vulnerabilities.probe.http_dast import HttpDastProber

    with _serve(_HardenedMcpHandler) as base_url:
        prober = HttpDastProber(
            base_url=base_url,
            allow_private_ips=True,
            bearer_token=HARDENED_BEARER_TOKEN,
            request_timeout=2.0,
        )
        report = prober.run()

    assert list(report.findings) == [], _findings_text(report)
