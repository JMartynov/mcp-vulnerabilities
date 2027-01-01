"""ATDD acceptance tests for TASK-129.

Covers HTTP DAST DNS rebinding (origin/host), unadvertised-method hang
detection gated behind ``protocol_checks``, legacy stateful protocol
detection, and ``--protocol-checks`` CLI wiring. All servers bind to an
ephemeral loopback port; no external network calls are made.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

_BAD_ORIGINS = ("https://evil.example", "null")

_BENIGN_TOOLS: list[dict[str, Any]] = [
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
                "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
            },
            "required": ["collection"],
            "additionalProperties": False,
        },
    }
]


def _is_bad_origin(value: str | None) -> bool:
    """Return True when ``value`` is a spoofed/null Origin header."""
    if not value:
        return False
    normalized = value.strip().lower()
    return normalized in _BAD_ORIGINS or "evil.example" in normalized


def _is_bad_host(value: str | None) -> bool:
    """Return True when ``value`` is a non-loopback (spoofed) Host header."""
    if not value:
        return False
    host = value.strip().lower()
    if host.startswith("["):
        host = host.split("]", 1)[0].strip("[")
    else:
        host = host.split(":", 1)[0]
    return host not in ("127.0.0.1", "localhost", "::1")


class _ConfigurableMcpHandler(BaseHTTPRequestHandler):
    """Configurable JSON-RPC-over-HTTP mock server for TASK-129 tests."""

    protocol_version = "HTTP/1.1"
    mcp_protocol_version = "2025-03-26"
    reject_bad_hosts = False
    reject_bad_origins = False
    unadvertised_sleep = 0.0
    unadvertised_fast_error = False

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
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            for key, value in (extra_headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(payload)
        except OSError:
            return

    def _guard(self) -> bool:
        """Enforce configured Host/Origin policy; respond when rejecting."""
        if self.reject_bad_hosts and _is_bad_host(self.headers.get("Host")):
            self._send(403, json.dumps({"error": "forbidden host"}))
            return False
        if self.reject_bad_origins and _is_bad_origin(
            self.headers.get("Origin")
        ):
            self._send(403, json.dumps({"error": "forbidden origin"}))
            return False
        return True

    def _send_rpc_error(self, request_id: Any, code: int, message: str) -> None:
        """Send a JSON-RPC error envelope with HTTP 200."""
        body = {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message},
        }
        self._send(200, json.dumps(body))

    def do_GET(self) -> None:
        """Accept GET probes when policy allows them."""
        if self._guard():
            self._send(200, json.dumps({"status": "ok"}))

    def do_OPTIONS(self) -> None:
        """Answer CORS preflight without advertising permissive CORS."""
        if self._guard():
            self._send(200, "{}")

    def do_POST(self) -> None:
        """Serve minimal JSON-RPC MCP traffic under the configured policy."""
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

        if not isinstance(payload, dict):
            self._send_rpc_error(None, -32600, "Invalid Request")
            return

        method = str(payload.get("method", ""))
        request_id = payload.get("id")

        if method.startswith("notifications/"):
            self._send(202, "")
            return

        if method == "initialize":
            result = {
                "protocolVersion": self.mcp_protocol_version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock-mcp", "version": "1.0.0"},
            }
            self._send(
                200,
                json.dumps(
                    {"jsonrpc": "2.0", "id": request_id, "result": result}
                ),
            )
            return

        if method == "tools/list":
            self._send(
                200,
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {"tools": _BENIGN_TOOLS},
                    }
                ),
            )
            return

        if method in ("prompts/list", "resources/list"):
            if self.unadvertised_sleep > 0:
                time.sleep(self.unadvertised_sleep)
            if self.unadvertised_fast_error:
                self._send_rpc_error(request_id, -32601, "Method not found")
            else:
                self._send(
                    200,
                    json.dumps(
                        {"jsonrpc": "2.0", "id": request_id, "result": {}}
                    ),
                )
            return

        self._send_rpc_error(request_id, -32601, "Method not found")


def _make_handler(
    *,
    reject_bad_hosts: bool = False,
    reject_bad_origins: bool = False,
    mcp_protocol_version: str = "2025-03-26",
    unadvertised_sleep: float = 0.0,
    unadvertised_fast_error: bool = False,
) -> type[BaseHTTPRequestHandler]:
    """Return a mock handler class configured with the given policy."""

    class _ConfiguredHandler(_ConfigurableMcpHandler):
        pass

    _ConfiguredHandler.reject_bad_hosts = reject_bad_hosts
    _ConfiguredHandler.reject_bad_origins = reject_bad_origins
    _ConfiguredHandler.mcp_protocol_version = mcp_protocol_version
    _ConfiguredHandler.unadvertised_sleep = unadvertised_sleep
    _ConfiguredHandler.unadvertised_fast_error = unadvertised_fast_error
    return _ConfiguredHandler


@contextmanager
def _serve(handler_class: type[BaseHTTPRequestHandler]) -> Iterator[str]:
    """Serve ``handler_class`` on a loopback port and yield its base URL."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_class)
    host, port = server.server_address[0], server.server_address[1]
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.05},
        daemon=True,
    )
    thread.start()
    try:
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def _findings(report: Any) -> list[Any]:
    """Return the report findings as a list."""
    return list(getattr(report, "findings", []) or [])


def _rule_id(finding: Any) -> str | None:
    """Return a finding's rule identifier from ``rule_id`` or ``rule``."""
    rule = getattr(finding, "rule_id", None)
    if rule is None:
        rule = getattr(finding, "rule", None)
    return str(rule) if rule is not None else None


def _findings_by_rule(report: Any, rule_id: str) -> list[Any]:
    """Return all findings whose rule identifier matches ``rule_id``."""
    return [f for f in _findings(report) if _rule_id(f) == rule_id]


def _assert_rule_present(report: Any, rule_id: str) -> Any:
    """Assert at least one finding carries ``rule_id`` and return the first."""
    matches = _findings_by_rule(report, rule_id)
    observed = sorted({_rule_id(f) or "<none>" for f in _findings(report)})
    assert matches, f"expected finding {rule_id}; observed rules: {observed}"
    return matches[0]


def _findings_text(report: Any) -> str:
    """Flatten every finding and its evidence into one lower-cased blob."""
    chunks: list[str] = []
    for finding in _findings(report):
        parts = [
            str(getattr(finding, attribute, ""))
            for attribute in (
                "category",
                "cwe",
                "title",
                "description",
                "severity",
                "rule",
                "rule_id",
            )
        ]
        parts.append(repr(getattr(finding, "evidence", "")))
        chunks.append(" ".join(parts))
    return "\n".join(chunks).lower()


def _severity(finding: Any) -> str:
    """Return the finding severity normalised to lower-case."""
    return str(getattr(finding, "severity", "")).lower()


def test_dns_rebinding_origin_and_host_acceptance() -> None:
    """AC-129: accepting spoofed Origin and Host emits both findings."""
    from mcp_vulnerabilities.probe.http_dast import HttpDastProber

    with _serve(_make_handler()) as base_url:
        report = HttpDastProber(
            base_url, allow_private_ips=True, request_timeout=1.5
        ).run()

    origin_finding = _assert_rule_present(
        report, "MCP-HTTP-DNS-REBINDING-ORIGIN"
    )
    host_finding = _assert_rule_present(
        report, "MCP-HTTP-DNS-REBINDING-HOST"
    )
    for finding in (origin_finding, host_finding):
        assert getattr(finding, "cwe", None) == "CWE-346"
        assert _severity(finding) == "high"
        assert getattr(finding, "owasp_mcp_id", None) == "MCP07"


def test_dns_rebinding_origin_only_when_host_is_rejected() -> None:
    """AC-129: rejecting spoofed Host suppresses the Host finding only."""
    from mcp_vulnerabilities.probe.http_dast import HttpDastProber

    handler = _make_handler(reject_bad_hosts=True)
    with _serve(handler) as base_url:
        report = HttpDastProber(
            base_url, allow_private_ips=True, request_timeout=1.5
        ).run()

    _assert_rule_present(report, "MCP-HTTP-DNS-REBINDING-ORIGIN")
    assert not _findings_by_rule(report, "MCP-HTTP-DNS-REBINDING-HOST")


def test_dns_rebinding_host_only_when_origin_is_rejected() -> None:
    """AC-129: rejecting spoofed Origin suppresses the Origin finding only."""
    from mcp_vulnerabilities.probe.http_dast import HttpDastProber

    handler = _make_handler(reject_bad_origins=True)
    with _serve(handler) as base_url:
        report = HttpDastProber(
            base_url, allow_private_ips=True, request_timeout=1.5
        ).run()

    _assert_rule_present(report, "MCP-HTTP-DNS-REBINDING-HOST")
    assert not _findings_by_rule(report, "MCP-HTTP-DNS-REBINDING-ORIGIN")


def test_unadvertised_method_hang_flagged_when_protocol_checks_enabled() -> None:
    """AC-129: slow unadvertised methods emit the hang finding when enabled."""
    from mcp_vulnerabilities.probe.http_dast import HttpDastProber

    handler = _make_handler(unadvertised_sleep=2.0)
    with _serve(handler) as base_url:
        report = HttpDastProber(
            base_url,
            allow_private_ips=True,
            request_timeout=1.5,
            protocol_checks=True,
        ).run()

    finding = _assert_rule_present(report, "MCP-HTTP-UNADVERTISED-HANG")
    assert getattr(finding, "cwe", None) == "CWE-400"
    assert _severity(finding) == "low"


def test_unadvertised_method_hang_not_flagged_without_protocol_checks() -> None:
    """AC-129: the hang finding is gated behind ``protocol_checks``."""
    from mcp_vulnerabilities.probe.http_dast import HttpDastProber

    with _serve(_make_handler()) as base_url:
        report = HttpDastProber(
            base_url, allow_private_ips=True, request_timeout=1.5
        ).run()

    assert not _findings_by_rule(report, "MCP-HTTP-UNADVERTISED-HANG")
    text = _findings_text(report)
    assert (
        "prompts/list" in text
        or "resources/list" in text
        or "unadvertised" in text
    )


def test_legacy_stateful_protocol_flagged_unconditionally() -> None:
    """AC-129: protocolVersion before 2026-07-28 emits legacy finding."""
    from mcp_vulnerabilities.probe.http_dast import HttpDastProber

    handler = _make_handler(mcp_protocol_version="2025-03-26")
    with _serve(handler) as base_url:
        report = HttpDastProber(
            base_url, allow_private_ips=True, request_timeout=1.5
        ).run()

    finding = _assert_rule_present(report, "MCP-PROTO-LEGACY-STATEFUL")
    assert _severity(finding) == "info"


def test_cli_parser_accepts_protocol_checks_flag() -> None:
    """AC-129: ``--protocol-checks`` parses on probe, network-scan, audit."""
    from mcp_vulnerabilities.cli.parser import create_parser

    parser = create_parser()
    probe_args = parser.parse_args(
        ["probe", "--url", "http://127.0.0.1:27117", "--protocol-checks"]
    )
    assert probe_args.protocol_checks is True

    network_args = parser.parse_args(["network-scan", "--protocol-checks"])
    assert network_args.protocol_checks is True

    audit_args = parser.parse_args(
        ["audit", "--live-probe", "--protocol-checks"]
    )
    assert audit_args.protocol_checks is True


def test_hardened_control_emits_no_protocol_or_rebinding_findings() -> None:
    """AC-129: a hardened server yields none of the four new findings."""
    from mcp_vulnerabilities.probe.http_dast import HttpDastProber

    handler = _make_handler(
        reject_bad_hosts=True,
        reject_bad_origins=True,
        mcp_protocol_version="2026-07-28",
        unadvertised_fast_error=True,
    )
    with _serve(handler) as base_url:
        report = HttpDastProber(
            base_url,
            allow_private_ips=True,
            request_timeout=1.5,
            protocol_checks=True,
        ).run()

    rules = {
        "MCP-HTTP-DNS-REBINDING-ORIGIN",
        "MCP-HTTP-DNS-REBINDING-HOST",
        "MCP-HTTP-UNADVERTISED-HANG",
        "MCP-PROTO-LEGACY-STATEFUL",
    }
    observed = {_rule_id(f) for f in _findings(report)}
    assert not (rules & observed), _findings_text(report)


class _FlexibleStub:
    """Attribute-tolerant stub for monkeypatched collaborators."""

    def __init__(self, **attributes: Any) -> None:
        self.__dict__.update(attributes)

    def __getattr__(self, name: str) -> Any:
        return lambda *args, **kwargs: []

    def __enter__(self) -> "_FlexibleStub":
        return self

    def __exit__(self, *args: Any) -> bool:
        return False


class _FakeHttpDastProber:
    """Prober stub returning a prebuilt report."""

    def __init__(self, report: Any) -> None:
        self._report = report

    def run(self) -> Any:
        return self._report


def _sarif_probe_args() -> Any:
    """Build a Namespace mirroring a ``probe --format sarif`` invocation."""
    from argparse import Namespace

    return Namespace(
        format="sarif",
        protocol_checks=True,
        server_url="http://127.0.0.1:27117",
        server_command=None,
        auth_header=None,
        header=[],
        surfaces="all",
        timeout=1.5,
        transport="auto",
        snapshot="nonexistent.json.gz",
        data_dir="data/vulnerabilities",
        analyzers="osv",
        fail_on=None,
        allow_lint_warnings=True,
        lint_allowlist=None,
        readiness=False,
        compliance=None,
        verify_signatures=False,
        require_sigstore=False,
        sigstore_bundle=None,
        sigstore_target=None,
        differential_profiles=None,
        fail_on_non_compliant=False,
    )


def _make_http_finding(**fields: Any) -> Any:
    """Build an ``HttpDastFinding`` without depending on constructor defaults."""
    from mcp_vulnerabilities.probe.http_dast import HttpDastFinding

    try:
        return HttpDastFinding(**fields)
    except TypeError:
        finding = object.__new__(HttpDastFinding)
        for key, value in fields.items():
            setattr(finding, key, value)
        if not hasattr(finding, "evidence"):
            finding.evidence = {}
        return finding


def _make_http_report(findings: list[Any]) -> Any:
    """Build an ``HttpDastReport`` containing ``findings``."""
    from mcp_vulnerabilities.probe.http_dast import HttpDastReport

    try:
        return HttpDastReport(
            base_url="http://127.0.0.1:27117", findings=findings
        )
    except TypeError:
        report = object.__new__(HttpDastReport)
        report.findings = findings
        return report


def _patch_probe_dependencies(monkeypatch: Any, report: Any) -> None:
    """Patch probe collaborators so only SARIF emission is exercised."""
    import mcp_vulnerabilities.probe.http_dast as http_dast_module
    from mcp_vulnerabilities.cli.handlers import probe as probe_handlers

    matcher = _FlexibleStub(match=lambda *args, **kwargs: [])
    monkeypatch.setattr(
        probe_handlers.VulnerabilityMatcher,
        "from_directory",
        lambda *args, **kwargs: matcher,
    )

    client = _FlexibleStub(
        tools=[],
        prompts=[],
        resources=[],
        server_info={"name": "mock-mcp", "version": "1.0.0"},
    )
    monkeypatch.setattr(
        probe_handlers, "connect_http_client", lambda *args, **kwargs: client
    )

    fingerprint = _FlexibleStub(
        server_name="mock-mcp",
        server_version="1.0.0",
        findings=[],
        tool_warnings=[],
        to_dict=lambda: {"server_name": "mock-mcp", "findings": []},
    )
    monkeypatch.setattr(
        probe_handlers.McpFingerprinter,
        "scan",
        lambda *args, **kwargs: fingerprint,
    )

    def prober_factory(*args: Any, **kwargs: Any) -> _FakeHttpDastProber:
        return _FakeHttpDastProber(report)
    monkeypatch.setattr(http_dast_module, "HttpDastProber", prober_factory)
    if hasattr(probe_handlers, "HttpDastProber"):
        monkeypatch.setattr(probe_handlers, "HttpDastProber", prober_factory)


def _run_sarif_probe(
    capsys: Any, monkeypatch: Any, report: Any
) -> dict[str, Any]:
    """Invoke ``handle_probe --format sarif`` and return parsed SARIF JSON."""
    import pytest

    from mcp_vulnerabilities.cli.handlers.probe import handle_probe

    _patch_probe_dependencies(monkeypatch, report)
    with pytest.raises(SystemExit) as excinfo:
        handle_probe(_sarif_probe_args())
    assert excinfo.value.code == 0
    return json.loads(capsys.readouterr().out)


def test_handle_probe_sarif_includes_http_dast_findings(
    capsys: Any, monkeypatch: Any
) -> None:
    """SARIF output maps HTTP DAST findings to results and rule metadata."""
    report = _make_http_report(
        [
            _make_http_finding(
                rule="MCP-HTTP-DNS-REBINDING-ORIGIN",
                cwe="CWE-346",
                severity="HIGH",
                title="DNS rebinding origin",
                description="Spoofed Origin accepted",
                category="dns-rebinding",
                owasp_mcp_id="MCP07",
            ),
            _make_http_finding(
                rule="MCP-HTTP-UNADVERTISED-HANG",
                cwe="CWE-400",
                severity="LOW",
                title="Unadvertised method hang",
                description="Server hangs on unadvertised method",
                category="dos",
                owasp_mcp_id="MCP05",
            ),
        ]
    )

    sarif = _run_sarif_probe(capsys, monkeypatch, report)
    run = sarif["runs"][0]
    results_by_rule = {result["ruleId"]: result for result in run["results"]}

    assert (
        results_by_rule["MCP-HTTP-DNS-REBINDING-ORIGIN"]["level"] == "error"
    )
    assert results_by_rule["MCP-HTTP-UNADVERTISED-HANG"]["level"] == "note"

    rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert {
        "MCP-HTTP-DNS-REBINDING-ORIGIN",
        "MCP-HTTP-UNADVERTISED-HANG",
    } <= rule_ids


def test_handle_probe_sarif_empty_http_dast_findings_adds_no_results(
    capsys: Any, monkeypatch: Any
) -> None:
    """Empty HTTP DAST findings produce no SARIF results."""
    sarif = _run_sarif_probe(capsys, monkeypatch, _make_http_report([]))

    assert sarif["runs"][0]["results"] == []


def test_handle_probe_sarif_compliance_includes_http_dast_findings(
    capsys: Any, monkeypatch: Any
) -> None:
    """Compliance SARIF preserves compliance rules and appends deduplicated HTTP DAST findings."""
    import pytest

    from mcp_vulnerabilities.cli.handlers.probe import handle_probe
    from mcp_vulnerabilities.compliance.models import (
        ComplianceTier,
        ComplianceViolation,
        OwaspComplianceReport,
    )
    from mcp_vulnerabilities.compliance.owasp import OwaspComplianceScorer

    compliance_report = OwaspComplianceReport(
        score=70,
        tier=ComplianceTier.PARTIALLY_COMPLIANT,
        violations=[
            ComplianceViolation(
                owasp_id="LLM05:2025",
                owasp_mcp_id="MCP05",
                category_name="Command Injection",
                severity="HIGH",
                target="demo_tool",
                description="Unsafe shell execution",
                remediation_guidance="Validate input",
                original_rule_id="MCP-R005",
            )
        ],
    )
    monkeypatch.setattr(
        OwaspComplianceScorer,
        "evaluate",
        lambda *args, **kwargs: compliance_report,
    )

    report = _make_http_report(
        [
            _make_http_finding(
                rule="error-banner-disclosure",
                cwe="CWE-209",
                severity="HIGH",
                title="Error banner disclosure",
                description="Stack trace returned on malformed request",
                category="info-disclosure",
                owasp_mcp_id="MCP07",
            ),
            _make_http_finding(
                rule="error-banner-disclosure",
                cwe="CWE-209",
                severity="HIGH",
                title="Error banner disclosure",
                description="Duplicate stack trace finding",
                category="info-disclosure",
                owasp_mcp_id="MCP07",
            ),
            _make_http_finding(
                rule="unadvertised-method",
                cwe="CWE-400",
                severity="LOW",
                title="Unadvertised method",
                description="Server accepts unadvertised JSON-RPC method",
                category="protocol",
                owasp_mcp_id="MCP05",
            ),
        ]
    )
    _patch_probe_dependencies(monkeypatch, report)

    args = _sarif_probe_args()
    args.compliance = "owasp-mcp-top-10"
    with pytest.raises(SystemExit) as excinfo:
        handle_probe(args)
    assert excinfo.value.code == 0

    sarif = json.loads(capsys.readouterr().out)
    run = sarif["runs"][0]
    result_rule_ids = [result["ruleId"] for result in run["results"]]
    assert "MCP-R005" in result_rule_ids
    assert result_rule_ids.count("error-banner-disclosure") == 2
    assert result_rule_ids.count("unadvertised-method") == 1

    rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
    assert len(rule_ids) == len(set(rule_ids))
    assert {"MCP-R005", "error-banner-disclosure", "unadvertised-method"} <= set(
        rule_ids
    )

    banner_results = [
        r for r in run["results"] if r["ruleId"] == "error-banner-disclosure"
    ]
    assert all(r["level"] == "error" for r in banner_results)
    assert all(r.get("properties", {}).get("cwe") == "CWE-209" for r in banner_results)
    unadv_result = next(
        r for r in run["results"] if r["ruleId"] == "unadvertised-method"
    )
    assert unadv_result["level"] == "note"
