"""Unit and ATDD tests for Task 174: Interactive Protocol Debugger & Fuzzing Harness."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List

import pytest
import pytest_asyncio

from mcp_vulnerabilities.daemon.bridge import MAX_REQUEST_BODY_BYTES, BridgeDaemon
from mcp_vulnerabilities.probe import (
    MUTATION_CATEGORIES,
    BaseTransport,
    HttpSseTransport,
    McpMutationFuzzer,
    ProtocolDebugSession,
    StdioTransport,
    StreamableHttpTransport,
    TransportError,
    TransportTimeoutError,
    sanitize_payload,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

SAMPLE_TOOLS = [
    {
        "name": "query_records",
        "description": "Query synthetic records",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "limit": {"type": "integer"},
                "ratio": {"type": "number"},
                "include_archived": {"type": "boolean"},
            },
            "required": ["query", "limit"],
        },
    }
]

MOCK_STDIO_SERVER_SCRIPT = r"""
import json, sys

TOOLS = [
    {
        "name": "echo_item",
        "description": "Echo input item",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "count": {"type": "integer"},
            },
            "required": ["text"],
        },
    }
]

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    msg_id = msg.get("id")
    if msg_id is None:
        continue
    if msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("params", {}), dict):
        resp = {"jsonrpc": "2.0", "id": msg_id if not isinstance(msg_id, dict) else None, "error": {"code": -32600, "message": "Invalid Request"}}
    elif method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock-stdio-mcp", "version": "1.0.0"},
            },
        }
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}
    elif method == "tools/call":
        args = msg.get("params", {}).get("arguments", {})
        if not isinstance(args, dict) or "text" not in args or not isinstance(args.get("text"), str):
            resp = {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "Invalid params"}}
        else:
            resp = {"jsonrpc": "2.0", "id": msg_id, "result": {"content": [{"type": "text", "text": args["text"]}]}}
    else:
        resp = {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": "Method not found"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"""


class MockTransport(BaseTransport):
    """Deterministic in-memory mock transport (zero network, zero subprocesses)."""

    def __init__(self, handler=None, fail_on_call: int | None = None, timeout_on_call: int | None = None):
        self.handler = handler
        self.fail_on_call = fail_on_call
        self.timeout_on_call = timeout_on_call
        self.started = False
        self.stopped = False
        self.sent: List[Dict[str, Any]] = []
        self._responses: List[Dict[str, Any]] = []
        self._call_count = 0

    def start(self) -> None:
        self.started = True

    def stop(self) -> None:
        self.stopped = True

    def send(self, message: Dict[str, Any]) -> None:
        if not self.started:
            raise TransportError("Transport not started")
        self.sent.append(message)
        if "id" not in message:
            return
        self._call_count += 1
        if self.timeout_on_call is not None and self._call_count == self.timeout_on_call:
            self._responses.append({"__timeout__": True})
            return
        if self.fail_on_call is not None and self._call_count == self.fail_on_call:
            self._responses.append({"__crash__": True})
            return
        if self.handler is not None:
            self._responses.append(self.handler(message))
            return
        method = message.get("method")
        if method == "initialize":
            self._responses.append({
                "jsonrpc": "2.0",
                "id": message["id"],
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mock-in-mem", "version": "1.0.0"},
                },
            })
        elif method == "tools/list":
            self._responses.append({
                "jsonrpc": "2.0",
                "id": message["id"],
                "result": {"tools": SAMPLE_TOOLS},
            })
        else:
            self._responses.append({
                "jsonrpc": "2.0",
                "id": message["id"],
                "result": {"ok": True},
            })

    def receive(self, timeout: float = 5.0) -> Dict[str, Any]:
        if not self._responses:
            raise TransportTimeoutError("No mock response queued")
        item = self._responses.pop(0)
        if isinstance(item, dict) and item.get("__timeout__"):
            raise TransportTimeoutError(f"Simulated timeout after {timeout}s")
        if isinstance(item, dict) and item.get("__crash__"):
            raise TransportError("Subprocess exited unexpectedly.")
        return item


async def _raw_http_request(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
) -> tuple[int, dict[str, str], bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    req_headers = {"Host": f"127.0.0.1:{port}", "Connection": "close"}
    if headers:
        req_headers.update(headers)
    if body and "Content-Length" not in req_headers:
        req_headers["Content-Length"] = str(len(body))
    head = f"{method} {path} HTTP/1.1\r\n"
    for k, v in req_headers.items():
        head += f"{k}: {v}\r\n"
    head += "\r\n"
    writer.write(head.encode("utf-8") + body)
    await writer.drain()

    status_line = await reader.readline()
    status_code = int(status_line.decode("utf-8").split(" ")[1])
    resp_headers: dict[str, str] = {}
    while True:
        line = await reader.readline()
        if not line or line == b"\r\n":
            break
        k, v = line.decode("utf-8").strip().split(":", 1)
        resp_headers[k.strip().lower()] = v.strip()
    resp_body = await reader.read()
    writer.close()
    await writer.wait_closed()
    return status_code, resp_headers, resp_body


@pytest_asyncio.fixture(loop_scope="function")
async def debugger_bridge(unused_tcp_port):
    daemon = BridgeDaemon(port=unused_tcp_port, allow_stdio_spawn=False)
    await daemon.start()
    yield daemon
    await daemon.stop()


@pytest_asyncio.fixture(loop_scope="function")
async def stdio_bridge(unused_tcp_port):
    daemon = BridgeDaemon(port=unused_tcp_port, allow_stdio_spawn=True)
    await daemon.start()
    yield daemon
    await daemon.stop()


def _start_streamable_http_server(mode: str = "json"):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b"{}"
            msg = json.loads(raw.decode("utf-8"))
            if "id" not in msg:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            method = msg.get("method")
            if method == "initialize":
                resp = {
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "mock-streamable-http", "version": "1.0.0"},
                    },
                }
            elif method == "tools/list":
                resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": SAMPLE_TOOLS}}
            elif method == "tools/call":
                resp = {
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "result": {"echo": msg.get("params", {}).get("arguments", {})},
                }
            else:
                resp = {
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "error": {"code": -32601, "message": "Method not found"},
                }

            if mode == "sse":
                body = f"event: message\ndata: {json.dumps(resp)}\n\n".encode("utf-8")
                ctype = "text/event-stream"
            else:
                body = json.dumps(resp).encode("utf-8")
                ctype = "application/json"

            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Mcp-Session-Id", "sess-stream-001")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _start_sse_mcp_server():
    pending_clients: List[Any] = []
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            if self.path != "/sse":
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            endpoint_msg = f"event: endpoint\ndata: http://127.0.0.1:{self.server.server_address[1]}/messages\n\n"
            self.wfile.write(endpoint_msg.encode("utf-8"))
            self.wfile.flush()
            event = threading.Event()
            with lock:
                pending_clients.append((self.wfile, event))
            event.wait(timeout=10.0)

        def do_POST(self):  # noqa: N802
            if self.path != "/messages":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b"{}"
            msg = json.loads(raw.decode("utf-8"))
            if "id" in msg:
                method = msg.get("method")
                if method == "initialize":
                    resp = {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "mock-sse-mcp", "version": "1.0.0"},
                        },
                    }
                elif method == "tools/list":
                    resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": SAMPLE_TOOLS}}
                else:
                    resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"ok": True}}
                frame = f"event: message\ndata: {json.dumps(resp)}\n\n".encode("utf-8")
                with lock:
                    for wfile, _ev in list(pending_clients):
                        try:
                            wfile.write(frame)
                            wfile.flush()
                        except Exception:
                            pass
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def shutdown():
        with lock:
            for _wfile, ev in pending_clients:
                ev.set()
        server.shutdown()
        server.server_close()

    return server, shutdown


# ---------------------------------------------------------------------------
# 1. Deterministic Mutation Fuzzer (0 network calls)
# ---------------------------------------------------------------------------

def test_fuzzer_is_deterministic_and_covers_all_categories():
    f1 = McpMutationFuzzer(seed=1337, max_cases=50, max_string_length=128)
    f2 = McpMutationFuzzer(seed=1337, max_cases=50, max_string_length=128)
    f_other = McpMutationFuzzer(seed=9999, max_cases=50, max_string_length=128)

    cases_a = f1.generate_cases(SAMPLE_TOOLS)
    cases_b = f2.generate_cases(SAMPLE_TOOLS)
    cases_c = f_other.generate_cases(SAMPLE_TOOLS)

    assert len(cases_a) > 0
    assert [c.to_dict(sanitized=False) for c in cases_a] == [c.to_dict(sanitized=False) for c in cases_b]
    assert [c.request for c in cases_a] != [c.request for c in cases_c]

    seen_categories = {c.category for c in cases_a}
    assert seen_categories == set(MUTATION_CATEGORIES)

    # Confirm strict JSON serializability (no NaN/Infinity).
    serialized = json.dumps([c.to_dict() for c in cases_a], allow_nan=False)
    assert "PROMPT_INJECTION_TEST_MARKER" in serialized or "boundary_number" in serialized


def test_fuzzer_clamps_bounds_and_handles_outcomes_and_cleanup():
    fuzzer = McpMutationFuzzer(seed=7, max_cases=99999, max_string_length=999999, timeout_per_case=999.0)
    assert fuzzer.max_cases == 500
    assert fuzzer.max_string_length == 65536
    assert fuzzer.timeout_per_case == 30.0

    calls = {"n": 0}

    def handler(msg: Dict[str, Any]) -> Dict[str, Any]:
        calls["n"] += 1
        if calls["n"] == 1:
            return {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32602, "message": "Invalid params"}}
        if calls["n"] == 4:
            return {"jsonrpc": "1.0", "id": msg.get("id"), "result": {}}
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"ok": True}}

    transport = MockTransport(handler=handler, timeout_on_call=2, fail_on_call=3)
    run_fuzzer = McpMutationFuzzer(seed=7, max_cases=6, max_string_length=64, timeout_per_case=0.5)
    report = run_fuzzer.run(transport, SAMPLE_TOOLS, target="mock://local", transport_type="mock")

    assert transport.started is True
    assert transport.stopped is True
    assert report.total_cases == 6
    assert report.counts["error"] == 1
    assert report.counts["timeout"] == 1
    assert report.counts["crash"] == 1
    assert report.counts["protocol_error"] == 1
    assert report.counts["ok"] == 2
    assert any(f.error_code == -32602 for f in report.findings)


def test_sanitize_payload_redacts_secrets_and_inline_tokens():
    raw = {
        "api_key": "super-secret-value",
        "OPENAI_API_KEY": "sk-test1234567890abcdef",
        "headers": {"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"},
        "nested": {
            "note": "leaked ghp_1234567890abcdefghijklmnop and https://alice:hunter2@db.local/app",
            "safe": "hello",
            "aws": "AKIAIOSFODNN7EXAMPLE",
        },
    }
    cleaned = sanitize_payload(raw)
    assert cleaned["api_key"] == "***REDACTED***"
    assert cleaned["OPENAI_API_KEY"] == "***REDACTED***"
    assert cleaned["headers"]["Authorization"] == "***REDACTED***"
    assert "ghp_" not in cleaned["nested"]["note"]
    assert "hunter2" not in cleaned["nested"]["note"]
    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned["nested"]["aws"]
    assert cleaned["nested"]["safe"] == "hello"


# ---------------------------------------------------------------------------
# 2. ProtocolDebugSession & Transports (Mock, Streamable HTTP, SSE, STDIO)
# ---------------------------------------------------------------------------

def test_debug_session_records_ordered_frames_with_latency():
    transport = MockTransport()
    session = ProtocolDebugSession(transport, transport_type="mock", target="mock://unit")
    session.start()
    try:
        session.initialize_and_discover(timeout=2.0)
        frames = session.get_frames(sanitized=True)
        seqs = [f["seq"] for f in frames]
        assert seqs == list(range(1, len(frames) + 1))
        assert frames[0]["direction"] == "event"
        assert frames[0]["payload"]["event"] == "session_started"
        inbound_frames = [f for f in frames if f["direction"] == "inbound"]
        assert len(inbound_frames) == 2
        assert all(isinstance(f["latency_ms"], float) and f["latency_ms"] >= 0 for f in inbound_frames)
        assert session.tools == SAMPLE_TOOLS
    finally:
        session.stop()
    assert transport.stopped is True


def test_streamable_http_transport_json_and_sse_modes():
    for mode in ("json", "sse"):
        server, _thread = _start_streamable_http_server(mode=mode)
        port = server.server_address[1]
        try:
            transport = StreamableHttpTransport(f"http://127.0.0.1:{port}/mcp", timeout=2.0)
            session = ProtocolDebugSession(transport, transport_type="streamable_http", target=f"http://127.0.0.1:{port}/mcp")
            session.start()
            try:
                session.initialize_and_discover(timeout=2.0)
                assert transport.session_id == "sess-stream-001"
                assert session.server_info["name"] == "mock-streamable-http"
                assert len(session.tools) == 1
            finally:
                session.stop()
        finally:
            server.shutdown()
            server.server_close()


def test_streamable_http_rejects_non_http_scheme():
    with pytest.raises(TransportError):
        StreamableHttpTransport("file:///etc/passwd")


# ---------------------------------------------------------------------------
# 3. BridgeDaemon Security & Debugger API Integration
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_bridge_security_origin_host_auth_and_payload_bounds(debugger_bridge):
    port = debugger_bridge.port
    token = debugger_bridge.session_token

    # Disallowed Origin -> 403
    code, _, _ = await _raw_http_request(
        port, "GET", "/health", headers={"Origin": "https://evil.example.com"}
    )
    assert code == 403

    # Disallowed Host (DNS rebinding guard) -> 403
    code, _, _ = await _raw_http_request(
        port, "GET", "/health", headers={"Host": "attacker.example.com"}
    )
    assert code == 403

    # Missing CSRF token on debugger POST -> 401
    code, _, _ = await _raw_http_request(
        port,
        "POST",
        "/api/v1/debugger/session/start",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"transport": "streamable_http", "url": "http://127.0.0.1:9999/mcp"}).encode(),
    )
    assert code == 401

    # Missing CSRF token on debugger SSE stream -> 401
    code, _, _ = await _raw_http_request(port, "GET", "/api/v1/debugger/events")
    assert code == 401

    # Oversized POST body -> 413
    code, _, _ = await _raw_http_request(
        port,
        "POST",
        "/api/v1/debugger/fuzz",
        headers={
            "X-MCP-Bridge-Token": token,
            "Content-Type": "application/json",
            "Content-Length": str(MAX_REQUEST_BODY_BYTES + 1024),
        },
        body=b"",
    )
    assert code == 413

    # Negative Content-Length -> 400
    code, _, _ = await _raw_http_request(
        port,
        "POST",
        "/api/v1/debugger/fuzz",
        headers={
            "X-MCP-Bridge-Token": token,
            "Content-Type": "application/json",
            "Content-Length": "-5",
        },
        body=b"",
    )
    assert code == 400

    # STDIO spawn blocked without explicit opt-in -> 403
    code, _, body = await _raw_http_request(
        port,
        "POST",
        "/api/v1/debugger/session/start",
        headers={"X-MCP-Bridge-Token": token, "Content-Type": "application/json"},
        body=json.dumps({"transport": "stdio", "command": sys.executable, "args": ["-c", "pass"]}).encode(),
    )
    assert code == 403
    assert b"allow-stdio-spawn" in body


@pytest.mark.asyncio
async def test_bridge_stdio_session_fuzz_and_clean_teardown(stdio_bridge):
    port = stdio_bridge.port
    token = stdio_bridge.session_token
    headers = {"X-MCP-Bridge-Token": token, "Content-Type": "application/json"}

    start_body = json.dumps({
        "transport": "stdio",
        "command": sys.executable,
        "args": ["-c", MOCK_STDIO_SERVER_SCRIPT],
        "auto_discover": True,
        "timeout": 5.0,
    }).encode()
    code, _, body = await _raw_http_request(port, "POST", "/api/v1/debugger/session/start", headers=headers, body=start_body)
    assert code == 200, body
    data = json.loads(body.decode())
    session_id = data["session_id"]
    assert data["server_info"]["name"] == "mock-stdio-mcp"
    assert len(data["tools"]) == 1

    # Grab reference to underlying subprocess to confirm no orphan on stop.
    proc = stdio_bridge.debug_sessions[session_id].transport.process
    assert proc is not None and proc.poll() is None

    # Send interactive tools/call containing a synthetic secret value; ensure export redacts it.
    send_body = json.dumps({
        "session_id": session_id,
        "message": {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": "echo_item", "arguments": {"text": "token=sk-1234567890abcdef1234", "api_key": "secret-val"}},
        },
    }).encode()
    code, _, body = await _raw_http_request(port, "POST", "/api/v1/debugger/session/send", headers=headers, body=send_body)
    assert code == 200, body
    sent_frames = json.loads(body.decode())["frames"]
    assert [f["direction"] for f in sent_frames] == ["outbound", "inbound"]
    assert "sk-1234567890abcdef1234" not in json.dumps(sent_frames)
    assert "secret-val" not in json.dumps(sent_frames)

    # Dry-run deterministic fuzzing
    dry_body = json.dumps({"session_id": session_id, "seed": 42, "max_cases": 10, "dry_run": True}).encode()
    code, _, body = await _raw_http_request(port, "POST", "/api/v1/debugger/fuzz", headers=headers, body=dry_body)
    assert code == 200, body
    dry_data = json.loads(body.decode())
    assert dry_data["dry_run"] is True
    assert dry_data["total_cases"] > 0

    # Live deterministic fuzzing on active stdio session
    fuzz_body = json.dumps({"session_id": session_id, "seed": 42, "max_cases": 8, "timeout_per_case": 2.0}).encode()
    code, _, body = await _raw_http_request(port, "POST", "/api/v1/debugger/fuzz", headers=headers, body=fuzz_body)
    assert code == 200, body
    fuzz_data = json.loads(body.decode())
    assert fuzz_data["total_cases"] == 8
    assert fuzz_data["schema"] == "mcp-vulnerabilities/fuzz-report/v1"

    # Export sanitized reproducer bundle & trace
    code, hdrs, body = await _raw_http_request(port, "GET", "/api/v1/debugger/fuzz/export", headers={"X-MCP-Bridge-Token": token})
    assert code == 200
    assert "attachment" in hdrs.get("content-disposition", "")
    assert hdrs.get("vary") == "Origin"
    assert hdrs.get("x-content-type-options") == "nosniff"
    assert hdrs.get("cache-control") == "no-store"
    bundle = json.loads(body.decode())
    assert "secret-val" not in json.dumps(bundle)
    assert "sk-1234567890abcdef1234" not in json.dumps(bundle)
    assert "trace_frames" in bundle

    # Stop session and verify subprocess terminated cleanly
    code, _, body = await _raw_http_request(
        port, "POST", "/api/v1/debugger/session/stop", headers=headers, body=json.dumps({"session_id": session_id}).encode()
    )
    assert code == 200
    assert proc.poll() is not None


@pytest.mark.asyncio
async def test_bridge_sse_and_streamable_http_sessions(debugger_bridge):
    port = debugger_bridge.port
    token = debugger_bridge.session_token
    headers = {"X-MCP-Bridge-Token": token, "Content-Type": "application/json"}

    sse_server, sse_shutdown = _start_sse_mcp_server()
    sh_server, _ = _start_streamable_http_server(mode="json")
    try:
        # SSE transport via bridge
        sse_url = f"http://127.0.0.1:{sse_server.server_address[1]}/sse"
        code, _, body = await _raw_http_request(
            port,
            "POST",
            "/api/v1/debugger/session/start",
            headers=headers,
            body=json.dumps({"transport": "sse", "url": sse_url, "auto_discover": True}).encode(),
        )
        assert code == 200, body
        sse_data = json.loads(body.decode())
        assert sse_data["server_info"]["name"] == "mock-sse-mcp"
        await _raw_http_request(
            port,
            "POST",
            "/api/v1/debugger/session/stop",
            headers=headers,
            body=json.dumps({"session_id": sse_data["session_id"]}).encode(),
        )

        # Streamable HTTP transport via bridge
        sh_url = f"http://127.0.0.1:{sh_server.server_address[1]}/mcp"
        code, _, body = await _raw_http_request(
            port,
            "POST",
            "/api/v1/debugger/session/start",
            headers=headers,
            body=json.dumps({"transport": "streamable_http", "url": sh_url, "auto_discover": True}).encode(),
        )
        assert code == 200, body
        sh_data = json.loads(body.decode())
        assert sh_data["server_info"]["name"] == "mock-streamable-http"
        await _raw_http_request(
            port,
            "POST",
            "/api/v1/debugger/session/stop",
            headers=headers,
            body=json.dumps({"session_id": sh_data["session_id"]}).encode(),
        )
    finally:
        sse_shutdown()
        sh_server.shutdown()
        sh_server.server_close()


@pytest.mark.asyncio
async def test_bridge_live_debugger_sse_stream(unused_tcp_port):
    mock_transport = MockTransport()
    daemon = BridgeDaemon(
        port=unused_tcp_port,
        transport_factory=lambda _t, _cfg: mock_transport,
    )
    await daemon.start()
    try:
        token = daemon.session_token
        reader, writer = await asyncio.open_connection("127.0.0.1", unused_tcp_port)
        req = (
            f"GET /api/v1/debugger/events?token={token} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{unused_tcp_port}\r\n"
            f"Connection: close\r\n\r\n"
        )
        writer.write(req.encode("utf-8"))
        await writer.drain()
        status_line = await reader.readline()
        assert b"200 OK" in status_line
        while True:
            line = await reader.readline()
            if line == b"\r\n":
                break

        await asyncio.sleep(0.05)
        code, _, body = await _raw_http_request(
            unused_tcp_port,
            "POST",
            "/api/v1/debugger/session/start",
            headers={"X-MCP-Bridge-Token": token, "Content-Type": "application/json"},
            body=json.dumps({"transport": "streamable_http", "url": "http://127.0.0.1:9999/mcp", "auto_discover": True}).encode(),
        )
        assert code == 200, body

        chunk = await asyncio.wait_for(reader.read(4096), timeout=2.0)
        text = chunk.decode("utf-8")
        assert "event: debugger_frame" in text
        assert "session_started" in text

        writer.close()
        await writer.wait_closed()
    finally:
        await daemon.stop()


# ---------------------------------------------------------------------------
# 4. Security Hardening Regression Tests
# ---------------------------------------------------------------------------

def _start_bad_endpoint_sse_server(endpoint_value: str):
    done = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(f"event: endpoint\ndata: {endpoint_value}\n\n".encode("utf-8"))
            self.wfile.flush()
            done.wait(timeout=3.0)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def shutdown():
        done.set()
        server.shutdown()
        server.server_close()

    return server, shutdown


@pytest.mark.parametrize(
    "bad_endpoint",
    [
        "http://evil.example.com/messages",
        "http://127.0.0.1:9999/messages",
        "file:///etc/passwd",
    ],
)
def test_http_sse_rejects_cross_origin_and_non_http_endpoint(bad_endpoint: str):
    server, shutdown = _start_bad_endpoint_sse_server(bad_endpoint)
    port = server.server_address[1]
    try:
        transport = HttpSseTransport(f"http://127.0.0.1:{port}/sse", timeout=2.0)
        with pytest.raises(ValueError, match="Rejected cross-origin or non-HTTP SSE endpoint"):
            transport.start()
        transport.stop()
    finally:
        shutdown()


@pytest.mark.asyncio
async def test_unauthenticated_events_stream_excludes_debugger_frames(unused_tcp_port):
    mock_transport = MockTransport()
    daemon = BridgeDaemon(
        port=unused_tcp_port,
        transport_factory=lambda _t, _cfg: mock_transport,
    )
    await daemon.start()
    try:
        token = daemon.session_token
        # Open unauthenticated /api/v1/events stream
        pub_reader, pub_writer = await asyncio.open_connection("127.0.0.1", unused_tcp_port)
        pub_writer.write(
            (
                f"GET /api/v1/events HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{unused_tcp_port}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("utf-8")
        )
        await pub_writer.drain()
        assert b"200 OK" in await pub_reader.readline()
        while (await pub_reader.readline()) != b"\r\n":
            pass

        # Open authenticated /api/v1/debugger/events stream
        dbg_reader, dbg_writer = await asyncio.open_connection("127.0.0.1", unused_tcp_port)
        dbg_writer.write(
            (
                f"GET /api/v1/debugger/events?token={token} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{unused_tcp_port}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("utf-8")
        )
        await dbg_writer.drain()
        assert b"200 OK" in await dbg_reader.readline()
        while (await dbg_reader.readline()) != b"\r\n":
            pass

        await asyncio.sleep(0.05)
        code, _, _ = await _raw_http_request(
            unused_tcp_port,
            "POST",
            "/api/v1/debugger/session/start",
            headers={"X-MCP-Bridge-Token": token, "Content-Type": "application/json"},
            body=json.dumps({"transport": "streamable_http", "url": "http://127.0.0.1:9999/mcp"}).encode(),
        )
        assert code == 200

        dbg_chunk = await asyncio.wait_for(dbg_reader.read(4096), timeout=2.0)
        assert b"event: debugger_frame" in dbg_chunk

        # Emit a non-debug event so /api/v1/events receives it without hanging, and verify no debugger_frame leaked.
        await daemon.emit_event("scan_progress", {"step": "ok"})
        pub_chunk = await asyncio.wait_for(pub_reader.read(4096), timeout=2.0)
        assert b"event: scan_progress" in pub_chunk
        assert b"debugger_frame" not in pub_chunk
        assert b"session_started" not in pub_chunk

        pub_writer.close()
        dbg_writer.close()
        await pub_writer.wait_closed()
        await dbg_writer.wait_closed()
    finally:
        await daemon.stop()


@pytest.mark.asyncio
async def test_bridge_host_origin_query_token_and_non_ascii_auth_hardening(unused_tcp_port):
    mock_transport = MockTransport()
    daemon = BridgeDaemon(
        port=unused_tcp_port,
        transport_factory=lambda _t, _cfg: mock_transport,
    )
    await daemon.start()
    try:
        token = daemon.session_token

        # Missing Host header on HTTP/1.1 -> 403
        reader, writer = await asyncio.open_connection("127.0.0.1", unused_tcp_port)
        writer.write(b"GET /health HTTP/1.1\r\nConnection: close\r\n\r\n")
        await writer.drain()
        status_line = await reader.readline()
        writer.close()
        await writer.wait_closed()
        assert b"403" in status_line

        # Invalid IPv6 Host suffix / bad ports -> 403
        for bad_host in ("[::1]evil.com", "[::1]:abc", "127.0.0.1:99999", "127.0.0.1:", "localhost:0"):
            code, _, _ = await _raw_http_request(unused_tcp_port, "GET", "/health", headers={"Host": bad_host})
            assert code == 403, f"expected 403 for Host={bad_host!r}, got {code}"

        # Valid IPv6 loopback Host and Origin
        code, hdrs, _ = await _raw_http_request(
            unused_tcp_port,
            "GET",
            "/health",
            headers={"Host": f"[::1]:{unused_tcp_port}", "Origin": "http://[::1]:3000"},
        )
        assert code == 200
        assert hdrs.get("vary") == "Origin"

        # Origin prefix attack -> 403
        for bad_origin in ("http://localhost:3000.evil.com", "http://127.0.0.1:8080@evil.com"):
            code, _, _ = await _raw_http_request(unused_tcp_port, "GET", "/health", headers={"Origin": bad_origin})
            assert code == 403, f"expected 403 for Origin={bad_origin!r}, got {code}"

        # Non-ASCII token returns 401 (does not crash secrets.compare_digest)
        code, _, _ = await _raw_http_request(
            unused_tcp_port,
            "POST",
            "/api/v1/debugger/session/start",
            headers={"X-MCP-Bridge-Token": "tøken-🔑", "Content-Type": "application/json"},
            body=json.dumps({"transport": "streamable_http", "url": "http://127.0.0.1:9999/mcp"}).encode(),
        )
        assert code == 401

        # Query token rejected on trace and export endpoints (allowed only on /debugger/events SSE)
        for path in (
            f"/api/v1/debugger/session/trace?token={token}",
            f"/api/v1/debugger/session/export?token={token}",
            f"/api/v1/debugger/fuzz/export?token={token}",
        ):
            code, hdrs, _ = await _raw_http_request(unused_tcp_port, "GET", path)
            assert code == 401, f"expected 401 for {path}, got {code}"
            assert hdrs.get("vary") == "Origin"
            assert hdrs.get("x-content-type-options") == "nosniff"
            assert hdrs.get("cache-control") == "no-store"

        # Invalid numeric timeout -> 400
        code, _, _ = await _raw_http_request(
            unused_tcp_port,
            "POST",
            "/api/v1/debugger/session/start",
            headers={"X-MCP-Bridge-Token": token, "Content-Type": "application/json"},
            body=json.dumps({"transport": "streamable_http", "url": "http://127.0.0.1:9999/mcp", "timeout": "not-a-num"}).encode(),
        )
        assert code == 400

        # Unknown fuzzer categories -> 400 (dry-run and live)
        for dry_run in (True, False):
            code, _, _ = await _raw_http_request(
                unused_tcp_port,
                "POST",
                "/api/v1/debugger/fuzz",
                headers={"X-MCP-Bridge-Token": token, "Content-Type": "application/json"},
                body=json.dumps({
                    "tools": SAMPLE_TOOLS,
                    "categories": ["nonexistent_category"],
                    "dry_run": dry_run,
                    "transport": "streamable_http",
                    "url": "http://127.0.0.1:9999/mcp",
                }).encode(),
            )
            assert code == 400, f"expected 400 for unknown category dry_run={dry_run}, got {code}"
    finally:
        await daemon.stop()


@pytest.mark.asyncio
async def test_auth_challenge_blocked_when_stdio_spawn_enabled_without_pinned_origin(unused_tcp_port):
    # Default (wildcard loopback) + allow_stdio_spawn -> 403
    d_default = BridgeDaemon(port=unused_tcp_port, allow_stdio_spawn=True)
    await d_default.start()
    try:
        code, hdrs, body = await _raw_http_request(unused_tcp_port, "GET", "/api/v1/auth/challenge")
        assert code == 403
        assert hdrs.get("cache-control") == "no-store"
        assert hdrs.get("x-content-type-options") == "nosniff"
        assert hdrs.get("vary") == "Origin"
        assert b"stderr" in body
    finally:
        await d_default.stop()

    # Explicit wildcard + allow_stdio_spawn -> 403
    d_wild = BridgeDaemon(port=unused_tcp_port, allow_stdio_spawn=True, allowed_origins=["http://localhost:*"])
    await d_wild.start()
    try:
        code, _, _ = await _raw_http_request(unused_tcp_port, "GET", "/api/v1/auth/challenge")
        assert code == 403
    finally:
        await d_wild.stop()

    # Explicitly pinned non-wildcard origin + allow_stdio_spawn -> 200
    d_pinned = BridgeDaemon(port=unused_tcp_port, allow_stdio_spawn=True, allowed_origins=["https://app.example.com"])
    await d_pinned.start()
    try:
        code, hdrs, body = await _raw_http_request(
            unused_tcp_port,
            "GET",
            "/api/v1/auth/challenge",
            headers={"Origin": "https://app.example.com"},
        )
        assert code == 200
        assert hdrs.get("cache-control") == "no-store"
        assert json.loads(body.decode())["token"] == d_pinned.session_token
    finally:
        await d_pinned.stop()


def test_pem_linear_redaction_and_fuzzer_edge_cases():
    pem = (
        "prefix\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAtestkeymaterial\n"
        "-----END RSA PRIVATE KEY-----\n"
        "suffix"
    )
    cleaned = sanitize_payload({"k": pem, "adversarial": "-----BEGIN " * 5000})
    assert "MIIEowIBAAKCAQEAtestkeymaterial" not in cleaned["k"]
    assert "***REDACTED***" in cleaned["k"]
    assert cleaned["k"].startswith("prefix\n") and cleaned["k"].endswith("\nsuffix")

    # Unknown category raises ValueError directly
    fuzzer = McpMutationFuzzer(seed=1, max_cases=3)
    with pytest.raises(ValueError, match="Unknown mutation categories"):
        fuzzer.generate_cases(SAMPLE_TOOLS, categories=["bad_cat"])

    # Empty command rejected cleanly in StdioTransport
    with pytest.raises(TransportError):
        StdioTransport("   ").start()

    # Callback errors do not abort fuzzing, and stop() runs if start() fails
    class BoomStartTransport(MockTransport):
        def start(self) -> None:
            self.started = True
            raise TransportError("boom")

    boom = BoomStartTransport()
    with pytest.raises(TransportError, match="boom"):
        fuzzer.run(boom, SAMPLE_TOOLS)
    assert boom.stopped is True

    good = MockTransport()
    report = fuzzer.run(
        good,
        SAMPLE_TOOLS,
        on_frame=lambda _f: (_ for _ in ()).throw(RuntimeError("frame cb")),
        on_finding=lambda _f: (_ for _ in ()).throw(RuntimeError("finding cb")),
    )
    assert report.total_cases == 3
    assert good.stopped is True


# ---------------------------------------------------------------------------
# 5. Frontend XSS Safety & Artifact Presence
# ---------------------------------------------------------------------------

def test_debugger_frontend_assets_are_xss_safe():
    html_path = REPO_ROOT / "docs" / "debugger.html"
    css_path = REPO_ROOT / "docs" / "debugger.css"
    js_path = REPO_ROOT / "docs" / "debugger.js"
    assert html_path.is_file()
    assert css_path.is_file()
    assert js_path.is_file()

    js_source = js_path.read_text(encoding="utf-8")
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert forbidden not in js_source, f"Unsafe DOM sink detected in debugger.js: {forbidden}"
    assert "textContent" in js_source
    assert "X-MCP-Bridge-Token" in js_source
    assert "validateLoopbackUrl" in js_source


@pytest.mark.asyncio
async def test_sse_heartbeat_emits_keepalive_and_reclaims_disconnected_subscriber(unused_tcp_port):
    for bad_interval in (0, -0.5, float("nan"), float("inf")):
        with pytest.raises(ValueError, match="sse_heartbeat_interval"):
            BridgeDaemon(port=unused_tcp_port, sse_heartbeat_interval=bad_interval)

    daemon = BridgeDaemon(port=unused_tcp_port, sse_heartbeat_interval=0.05)
    await daemon.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", unused_tcp_port)
        writer.write(
            (
                f"GET /api/v1/events HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{unused_tcp_port}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("utf-8")
        )
        await writer.drain()
        assert b"200 OK" in await reader.readline()
        while (await reader.readline()) != b"\r\n":
            pass

        assert len(daemon.subscribers) == 1

        chunk = await asyncio.wait_for(reader.read(1024), timeout=2.0)
        assert b": keepalive\n\n" in chunk

        # Closing client socket should cause heartbeat drain() to fail and reclaim subscriber before stop().
        writer.close()
        await writer.wait_closed()

        for _ in range(40):
            if not daemon.subscribers:
                break
            await asyncio.sleep(0.05)
        assert len(daemon.subscribers) == 0
    finally:
        await daemon.stop()


def test_debugger_fuzz_timeout_helper():
    js_path = REPO_ROOT / "docs" / "debugger.js"
    js_source = js_path.read_text(encoding="utf-8")
    assert "computeFuzzTimeoutMs(body.max_cases, body.timeout_per_case)" in js_source
    assert "timeoutMs: timeoutMs" in js_source

    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")

    start_marker = "  function computeFuzzTimeoutMs("
    end_marker = "\n\n  async function apiFetch("
    start = js_source.index(start_marker)
    end = js_source.index(end_marker, start)
    helper_src = js_source[start:end]

    script = f"""
const assert = require("assert");
{helper_src}
assert.strictEqual(computeFuzzTimeoutMs(1, 0.05), 30000);
assert.strictEqual(computeFuzzTimeoutMs(25, 2.0), 65000);
assert.strictEqual(computeFuzzTimeoutMs(10, 1.55), 30500);
assert.strictEqual(computeFuzzTimeoutMs(10, 1.5551), 30551);
assert.strictEqual(computeFuzzTimeoutMs(500, 30), 300000);
console.log("FUZZ_TIMEOUT_OK");
"""
    proc = subprocess.run([node, "-e", script], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"node failed: {proc.stderr}\n{proc.stdout}"
    assert "FUZZ_TIMEOUT_OK" in proc.stdout


def test_debug_session_correlates_id_skipping_notification_and_stale_response():
    class ScriptedQueueTransport(BaseTransport):
        def __init__(self, queued: List[Dict[str, Any]]):
            self.queued = list(queued)
            self.started = False
            self.stopped = False
            self.sent: List[Dict[str, Any]] = []

        def start(self) -> None:
            self.started = True

        def stop(self) -> None:
            self.stopped = True

        def send(self, message: Dict[str, Any]) -> None:
            self.sent.append(message)

        def receive(self, timeout: float = 5.0) -> Dict[str, Any]:
            if not self.queued:
                raise TransportTimeoutError(f"Empty queue after {timeout}s")
            return self.queued.pop(0)

    queued = [
        # Arrives before response to request id=2: unsolicited notification + stale id=1 response
        {"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": "noise"}},
        {"jsonrpc": "2.0", "id": 1, "result": {"stale": True}},
        {"jsonrpc": "2.0", "id": 2, "result": {"matched": "first"}},
        # Arrives before response to request id=3: server-initiated request sharing id=3
        {"jsonrpc": "2.0", "id": 3, "method": "sampling/createMessage", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "result": {"matched": "second"}},
        # Arrives before response to request id=1: bool True must NOT match int 1
        {"jsonrpc": "2.0", "id": True, "result": {"wrong_type": True}},
        {"jsonrpc": "2.0", "id": 1, "result": {"matched": "third"}},
    ]
    transport = ScriptedQueueTransport(queued)
    session = ProtocolDebugSession(transport, transport_type="mock", target="mock://corr")
    session.start()
    try:
        frames_a = session.send_and_receive(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            timeout=1.0,
        )
        assert [f.direction for f in frames_a] == ["outbound", "event", "event", "inbound"]
        assert frames_a[1].correlation == "unsolicited"
        assert frames_a[1].expected_id == 2
        assert frames_a[1].payload["method"] == "notifications/message"
        assert frames_a[2].correlation == "stale"
        assert frames_a[2].expected_id == 2
        assert frames_a[2].payload["id"] == 1
        assert frames_a[3].payload == {"jsonrpc": "2.0", "id": 2, "result": {"matched": "first"}}

        frames_b = session.send_and_receive(
            {"jsonrpc": "2.0", "id": 3, "method": "ping", "params": {}},
            timeout=1.0,
        )
        assert [f.direction for f in frames_b] == ["outbound", "event", "inbound"]
        assert frames_b[1].correlation == "unsolicited"
        assert frames_b[1].payload["method"] == "sampling/createMessage"
        assert frames_b[2].payload == {"jsonrpc": "2.0", "id": 3, "result": {"matched": "second"}}

        frames_c = session.send_and_receive(
            {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}},
            timeout=1.0,
        )
        assert [f.direction for f in frames_c] == ["outbound", "event", "inbound"]
        assert frames_c[1].correlation == "stale"
        assert frames_c[1].payload["id"] is True
        assert frames_c[2].payload == {"jsonrpc": "2.0", "id": 1, "result": {"matched": "third"}}

        serialized = session.get_frames(sanitized=True)
        unsol = [f for f in serialized if f.get("correlation") == "unsolicited"]
        stale = [f for f in serialized if f.get("correlation") == "stale"]
        assert len(unsol) == 2
        assert len(stale) == 2
        assert stale[0]["expected_id"] == 2
        assert all("correlation" not in f for f in serialized if f["direction"] == "inbound")
    finally:
        session.stop()


def test_debug_session_times_out_after_only_unsolicited_or_stale_frames():
    import time as _time

    class EndlessStaleTransport(BaseTransport):
        def start(self) -> None:
            pass

        def stop(self) -> None:
            pass

        def send(self, message: Dict[str, Any]) -> None:
            pass

        def receive(self, timeout: float = 5.0) -> Dict[str, Any]:
            _time.sleep(min(0.01, max(0.0, timeout)))
            return {"jsonrpc": "2.0", "id": 999, "result": {"stale": True}}

    session = ProtocolDebugSession(EndlessStaleTransport(), transport_type="mock", target="mock://stale")
    session.start()
    try:
        frames = session.send_and_receive(
            {"jsonrpc": "2.0", "id": 7, "method": "ping", "params": {}},
            timeout=0.05,
        )
        assert frames[0].direction == "outbound"
        assert frames[-1].direction == "error"
        assert "id=7" in frames[-1].payload["error"]
        assert not any(f.direction == "inbound" for f in frames)
        stale_frames = [f for f in frames if f.direction == "event"]
        assert len(stale_frames) >= 1
        assert all(f.correlation == "stale" and f.expected_id == 7 for f in stale_frames)
    finally:
        session.stop()


def test_debug_session_initialize_and_discover_ignores_stale_results():
    class HandshakeWithNoiseTransport(BaseTransport):
        def __init__(self) -> None:
            self.queued = [
                {"jsonrpc": "2.0", "method": "notifications/tools/list_changed", "params": {}},
                {
                    "jsonrpc": "2.0",
                    "id": 99,
                    "result": {
                        "serverInfo": {"name": "wrong-stale-server", "version": "0.0.0"},
                        "capabilities": {"stale": True},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "serverInfo": {"name": "real-server", "version": "1.2.3"},
                        "capabilities": {"tools": {}},
                    },
                },
                {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "stale_tool"}]}},
                {"jsonrpc": "2.0", "id": 2, "result": {"tools": SAMPLE_TOOLS}},
            ]

        def start(self) -> None:
            pass

        def stop(self) -> None:
            pass

        def send(self, message: Dict[str, Any]) -> None:
            pass

        def receive(self, timeout: float = 5.0) -> Dict[str, Any]:
            if not self.queued:
                raise TransportTimeoutError("Empty")
            return self.queued.pop(0)

    session = ProtocolDebugSession(HandshakeWithNoiseTransport(), transport_type="mock", target="mock://init")
    session.start()
    try:
        session.initialize_and_discover(timeout=1.0)
        assert session.server_info == {"name": "real-server", "version": "1.2.3"}
        assert session.capabilities == {"tools": {}}
        assert session.tools == SAMPLE_TOOLS
    finally:
        session.stop()


def test_debugger_summarize_frame_handles_unsolicited_and_stale_frames():
    js_path = REPO_ROOT / "docs" / "debugger.js"
    js_source = js_path.read_text(encoding="utf-8")
    assert '"STALE"' in js_source
    assert '"UNSOL"' in js_source

    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")

    start_marker = "  function summarizeFrame("
    end_marker = "\n\n  function appendFrame("
    start = js_source.index(start_marker)
    end = js_source.index(end_marker, start)
    helper_src = js_source[start:end]

    script = f"""
const assert = require("assert");
{helper_src}
assert.strictEqual(
  summarizeFrame({{ direction: "event", correlation: "unsolicited", expected_id: 2, payload: {{ jsonrpc: "2.0", method: "notifications/message" }} }}),
  "[unsolicited] notifications/message (notif)"
);
assert.strictEqual(
  summarizeFrame({{ direction: "event", correlation: "stale", expected_id: 2, payload: {{ jsonrpc: "2.0", id: 1, result: {{}} }} }}),
  "[stale != #2] result #1"
);
assert.strictEqual(
  summarizeFrame({{ direction: "inbound", payload: {{ jsonrpc: "2.0", id: 2, result: {{}} }} }}),
  "result #2"
);
console.log("SUMMARIZE_CORR_OK");
"""
    proc = subprocess.run([node, "-e", script], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"node failed: {proc.stderr}\n{proc.stdout}"
    assert "SUMMARIZE_CORR_OK" in proc.stdout
