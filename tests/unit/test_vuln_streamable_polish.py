"""Locked ATDD tests for Streamable HTTP, FingerprintMatcher, and exit-code polish."""

from __future__ import annotations

import argparse
import asyncio
import inspect
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from mcp_vulnerabilities.cli.handlers import probe as probe_module
from mcp_vulnerabilities.fingerprints.matcher import FingerprintMatcher
from mcp_vulnerabilities.probe import sandbox_prober as sandbox_module
from mcp_vulnerabilities.probe.sandbox_prober import SandboxProber, ThreatLevel
from mcp_vulnerabilities.probe.transport import _diag_fields


# ---------------------------------------------------------------------------
# In-process mock servers
# ---------------------------------------------------------------------------


class _MockStreamableHttpHandler(BaseHTTPRequestHandler):
    """Jetty-style Streamable HTTP MCP endpoint."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format_string, *args):
        return

    def do_GET(self):
        # Jetty-style Streamable endpoints reject bare GET with 400.
        self._send_status(400)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = {}
        method = payload.get("method") if isinstance(payload, dict) else None
        request_id = payload.get("id") if isinstance(payload, dict) else None

        if method == "initialize":
            self._send_json({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mock-streamable", "version": "1.0.0"},
                },
            })
            return
        if method == "tools/list":
            self._send_json({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "tools": [
                        {"name": "safe_tool", "description": "A safe tool"}
                    ]
                },
            })
            return
        if method == "notifications/initialized":
            self._send_status(202)
            return
        self._send_json({
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": "Method not found"},
        })

    def _send_json(self, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_status(self, code):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture
def streamable_http_port():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockStreamableHttpHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()


class _SseChannel:
    def __init__(self) -> None:
        self.cond = threading.Condition()
        self.queue: list[dict] = []
        self.stop = False

    def push(self, payload: dict) -> None:
        with self.cond:
            self.queue.append(payload)
            self.cond.notify_all()

    def pop(self, timeout: float) -> list[dict]:
        with self.cond:
            if not self.queue and not self.stop:
                self.cond.wait(timeout=timeout)
            items = list(self.queue)
            self.queue.clear()
            return items

    def shutdown(self) -> None:
        with self.cond:
            self.stop = True
            self.cond.notify_all()


class _LegacySseHandler(BaseHTTPRequestHandler):
    """Legacy SSE endpoint: /sse streams, /messages posts, /mcp rejects."""

    protocol_version = "HTTP/1.0"
    channel = None

    def log_message(self, format_string, *args):
        return

    def do_GET(self):
        if not self.path.startswith("/sse"):
            self._status(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        try:
            self.wfile.write(b"event: endpoint\n")
            self.wfile.write(b"data: /messages?sessionId=123\n\n")
            self.wfile.flush()
            while True:
                with self.channel.cond:
                    if self.channel.stop:
                        return
                items = self.channel.pop(timeout=0.2)
                for payload in items:
                    data = json.dumps(payload)
                    self.wfile.write(b"event: message\n")
                    self.wfile.write(f"data: {data}\n\n".encode())
                self.wfile.flush()
        except Exception:
            return

    def do_POST(self):
        if not self.path.startswith("/messages"):
            self._status(404)
            return
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = {}
        method = payload.get("method") if isinstance(payload, dict) else None
        request_id = payload.get("id") if isinstance(payload, dict) else None
        if method == "initialize":
            self.channel.push({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mock-legacy-sse", "version": "1.0.0"},
                },
            })
        elif method == "tools/list":
            self.channel.push({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "tools": [{"name": "safe_tool", "description": "Safe"}]
                },
            })
        self._status(202)

    def _status(self, code):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture
def legacy_sse_url():
    channel = _SseChannel()

    class _Handler(_LegacySseHandler):
        pass

    _Handler.channel = channel
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        yield f"http://127.0.0.1:{port}/sse"
    finally:
        channel.shutdown()
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# AC-1: FingerprintMatcher .match() protocol adapter
# ---------------------------------------------------------------------------


def test_fingerprint_matcher_exposes_match_method() -> None:
    matcher = FingerprintMatcher()
    assert callable(getattr(matcher, "match", None))


def test_fingerprint_matcher_match_signature_matches_prober_contract() -> None:
    matcher = FingerprintMatcher()
    sig = inspect.signature(matcher.match)
    expected = {
        "tools",
        "prompts",
        "resources",
        "server_name_hint",
        "min_confidence_threshold",
        "verify_descriptions",
    }
    assert expected.issubset(set(sig.parameters))


def test_fingerprint_matcher_match_runs_without_attribute_error() -> None:
    matcher = FingerprintMatcher()
    result = matcher.match(
        tools=[{"name": "mongo_find", "description": "Find documents"}]
    )
    if result is not None:
        assert hasattr(result, "package_name") or hasattr(result, "matched")


# ---------------------------------------------------------------------------
# AC-2: Streamable HTTP auto-detection / Legacy SSE fallback
# ---------------------------------------------------------------------------


def test_sandbox_prober_handles_streamable_http_jetty_400(
    streamable_http_port: int,
) -> None:
    url = f"http://127.0.0.1:{streamable_http_port}/mcp"
    prober = SandboxProber(
        sandbox_type="subprocess",
        timeout=5.0,
        canary_detection=True,
        allow_outbound=False,
    )
    try:
        verdict = prober.execute_probe(url)
    finally:
        prober.cleanup()

    assert verdict.handshake_ok is True
    assert verdict.threat_level != ThreatLevel.PROBE_FAILED


def test_sandbox_prober_handles_legacy_sse_endpoint(legacy_sse_url: str) -> None:
    prober = SandboxProber(
        sandbox_type="subprocess",
        timeout=5.0,
        canary_detection=True,
        allow_outbound=False,
    )
    try:
        verdict = prober.execute_probe(legacy_sse_url)
    finally:
        prober.cleanup()

    assert verdict.handshake_ok is True
    assert verdict.threat_level == ThreatLevel.CLEAN


def test_handle_probe_auto_detects_streamable_http(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    streamable_http_port: int,
) -> None:
    snapshot = tmp_path / "snapshot.json"
    snapshot.write_text("{}", encoding="utf-8")

    matcher = MagicMock()
    matcher.fingerprint_matcher = None
    vuln_matcher = MagicMock()
    vuln_matcher.from_snapshot.return_value = matcher
    vuln_matcher.from_directory.return_value = matcher
    monkeypatch.setattr(probe_module, "VulnerabilityMatcher", vuln_matcher)

    fm = MagicMock()
    fm.match_tools.return_value = []
    fm.match.return_value = None
    monkeypatch.setattr(
        probe_module, "FingerprintMatcher", MagicMock(return_value=fm)
    )

    report = MagicMock()
    report.server_name = "mock-streamable"
    report.server_version = "1.0.0"
    report.findings = []
    report.tool_warnings = []
    report.to_dict.return_value = {"server_name": "mock-streamable"}
    fingerprinter = MagicMock()
    fingerprinter.scan.return_value = report
    monkeypatch.setattr(
        probe_module, "McpFingerprinter", MagicMock(return_value=fingerprinter)
    )

    args = argparse.Namespace(
        snapshot=str(snapshot),
        data_dir=str(tmp_path / "no-data"),
        server_command=None,
        server_url=f"http://127.0.0.1:{streamable_http_port}/mcp",
        auth_header=None,
        header=[],
        surfaces="all",
        timeout=5.0,
        format="json",
        verify_signatures=False,
        require_sigstore=False,
        sigstore_bundle=None,
        sigstore_target=None,
        differential_profiles=None,
        analyzers="none",
        allow_lint_warnings=True,
        lint_allowlist=None,
        fail_on=None,
        readiness=False,
        compliance=None,
        fail_on_non_compliant=False,
    )

    with pytest.raises(SystemExit) as exc:
        probe_module.handle_probe(args)
    assert exc.value.code == 0


def test_network_scanner_detects_streamable_http(
    streamable_http_port: int,
) -> None:
    from mcp_vulnerabilities.probe.network_scanner import NetworkMCPScanner

    scanner = NetworkMCPScanner(timeout_ms=2000)
    result = asyncio.run(
        scanner.probe_endpoint("127.0.0.1", streamable_http_port, "/mcp")
    )
    assert result["reachable"] is True
    assert result["mcp_handshake"] is True


# ---------------------------------------------------------------------------
# AC-3: HttpExchangeDiagnostic field preservation
# ---------------------------------------------------------------------------


def test_diag_fields_expose_body_excerpt_alias_for_body_preview() -> None:
    diag = SimpleNamespace(
        body_preview="secret_preview",
        leak_indicators=["aws_key"],
    )
    fields = dict(_diag_fields(diag))
    assert fields["body_preview"] == "secret_preview"
    assert fields.get("body_excerpt") == "secret_preview"
    assert fields["leak_indicators"] == ["aws_key"]


def test_diag_fields_preserve_legacy_body_excerpt_and_leak_indicators() -> None:
    diag = SimpleNamespace(
        body_excerpt="legacy_excerpt",
        leak_indicators=["stack_trace"],
    )
    fields = dict(_diag_fields(diag))
    assert fields["body_excerpt"] == "legacy_excerpt"
    assert fields.get("body_preview") == "legacy_excerpt"
    assert fields["leak_indicators"] == ["stack_trace"]


def test_http_dast_prober_reads_body_excerpt_diagnostic() -> None:
    from mcp_vulnerabilities.probe import http_dast as http_dast_module

    diag = SimpleNamespace(
        status_code=200,
        headers={},
        body_excerpt='{"jsonrpc": "2.0", "id": 1, "result": {"ok": true}}',
        leak_indicators=["stack_trace"],
    )
    prober = http_dast_module.HttpDastProber.__new__(
        http_dast_module.HttpDastProber
    )
    prober._request = MagicMock(return_value=diag)
    prober._auth_headers = {}
    prober._session_id = None
    prober.base_url = "http://example.com/mcp"
    prober.request_timeout = 5.0

    _, rpc = prober._rpc("initialize", request_id=1)
    assert rpc.get("result") == {"ok": True}


# ---------------------------------------------------------------------------
# AC-4: Standardized exit codes
# ---------------------------------------------------------------------------


def test_handle_identify_exits_zero_when_clean(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import mcp_vulnerabilities.probe.fingerprinter as fingerprinter_module
    from mcp_vulnerabilities.cli.handlers.probe import handle_identify

    monkeypatch.setattr(
        probe_module, "FingerprintMatcher", MagicMock(return_value=MagicMock())
    )

    result = SimpleNamespace(
        is_identified=True,
        package_name="studio3t/studio3t-mcp",
        version="1.0.0",
        confidence_score=0.97,
        vulnerabilities=[],
        match_result=SimpleNamespace(
            ecosystem="npm",
            repository_url="https://github.com/studio3t/studio3t-mcp",
            match_layer="toolset_exact",
        ),
    )
    identifier = MagicMock()
    identifier.identify_and_correlate.return_value = result
    monkeypatch.setattr(
        fingerprinter_module,
        "BehavioralTopologyIdentifier",
        MagicMock(return_value=identifier),
    )

    args = argparse.Namespace(
        url="http://example.com/mcp",
        server_command=None,
        data_dir="/tmp/no-data",
        timeout=5.0,
        format="json",
        correlate=False,
        min_confidence=0.65,
        header=[],
    )

    with pytest.raises(SystemExit) as exc:
        handle_identify(args)
    assert exc.value.code == 0


def test_handle_identify_exits_one_when_vulnerabilities_found(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import mcp_vulnerabilities.probe.fingerprinter as fingerprinter_module
    from mcp_vulnerabilities.cli.handlers.probe import handle_identify

    monkeypatch.setattr(
        probe_module, "FingerprintMatcher", MagicMock(return_value=MagicMock())
    )

    vuln = MagicMock()
    vuln.to_dict.return_value = {"id": "CVE-2024-0001", "summary": "Test"}
    result = SimpleNamespace(
        is_identified=True,
        package_name="studio3t/studio3t-mcp",
        version="1.0.0",
        confidence_score=0.97,
        vulnerabilities=[vuln],
        match_result=SimpleNamespace(ecosystem="npm"),
    )
    identifier = MagicMock()
    identifier.identify_and_correlate.return_value = result
    monkeypatch.setattr(
        fingerprinter_module,
        "BehavioralTopologyIdentifier",
        MagicMock(return_value=identifier),
    )

    args = argparse.Namespace(
        url="http://example.com/mcp",
        server_command=None,
        data_dir="/tmp/no-data",
        timeout=5.0,
        format="json",
        correlate=True,
        min_confidence=0.65,
        header=[],
    )

    with pytest.raises(SystemExit) as exc:
        handle_identify(args)
    assert exc.value.code == 1


def _network_scan_args() -> argparse.Namespace:
    return argparse.Namespace(
        target="127.0.0.1",
        ports="8080",
        timeout=1.0,
        concurrency=4,
        tls=False,
        insecure=False,
        require_sigstore=False,
        differential_profiles=None,
        format="json",
        output=None,
        cidr=None,
    )


def test_handle_network_scan_exits_one_on_selective_poisoning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import mcp_vulnerabilities.probe.network_scanner as scanner_module
    from mcp_vulnerabilities.cli.handlers.probe import handle_network_scan

    results = [
        {
            "url": "http://127.0.0.1:8080/mcp",
            "reachable": True,
            "mcp_handshake": True,
            "tools": [],
            "selective_poisoning_detected": True,
            "differential_discrepancies": [{"kind": "modified"}],
        }
    ]
    monkeypatch.setattr(
        scanner_module, "run_network_scan", MagicMock(return_value=results)
    )

    with pytest.raises(SystemExit) as exc:
        handle_network_scan(_network_scan_args())
    assert exc.value.code == 1


def test_handle_network_scan_exits_two_on_transport_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import mcp_vulnerabilities.probe.network_scanner as scanner_module
    from mcp_vulnerabilities.cli.handlers.probe import handle_network_scan

    results = [
        {
            "url": "http://127.0.0.1:8080/mcp",
            "reachable": False,
            "mcp_handshake": False,
            "tools": [],
            "selective_poisoning_detected": False,
            "differential_discrepancies": [],
        }
    ]
    monkeypatch.setattr(
        scanner_module, "run_network_scan", MagicMock(return_value=results)
    )

    with pytest.raises(SystemExit) as exc:
        handle_network_scan(_network_scan_args())
    assert exc.value.code == 2


def _probe_safe_args() -> SimpleNamespace:
    return SimpleNamespace(
        url="http://127.0.0.1:27117/mcp",
        sandbox_type="subprocess",
        timeout=5,
        canary_detection=True,
        allow_outbound=False,
        output_json=False,
    )


def _verdict(
    threat_level: ThreatLevel,
    *,
    canary_leaked: bool = False,
) -> SimpleNamespace:
    return SimpleNamespace(
        endpoint_url="http://127.0.0.1:27117/mcp",
        driver="subprocess",
        threat_level=threat_level,
        canary_leaked=canary_leaked,
        canary_details=[],
        dangerous_tools_found=[],
        server_info={},
        tools_inspected=0,
        duration_sec=0.1,
        remediation_recommendation="test",
    )


@pytest.mark.parametrize(
    ("threat_level", "expected_code"),
    [
        (ThreatLevel.CLEAN, 0),
        (ThreatLevel.SUSPICIOUS, 1),
        (ThreatLevel.MALICIOUS, 2),
        (ThreatLevel.PROBE_FAILED, 2),
        (ThreatLevel.UNKNOWN, 2),
    ],
)
def test_handle_probe_safe_exit_codes(
    monkeypatch: pytest.MonkeyPatch,
    threat_level: ThreatLevel,
    expected_code: int,
) -> None:
    from mcp_vulnerabilities.cli.handlers.probe import handle_probe_safe

    prober_instance = MagicMock()
    prober_instance.execute_probe.return_value = _verdict(threat_level)
    monkeypatch.setattr(
        sandbox_module,
        "SandboxProber",
        MagicMock(return_value=prober_instance),
    )

    with pytest.raises(SystemExit) as exc:
        handle_probe_safe(_probe_safe_args())
    assert exc.value.code == expected_code
    prober_instance.cleanup.assert_called_once()
