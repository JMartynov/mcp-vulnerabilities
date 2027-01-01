"""ATDD red contract tests for v10 Wave 2 contract bundles."""

from __future__ import annotations

import asyncio
import gzip
import json
import sys
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from mcp_vulnerabilities.analyzers.models import (
    ReadinessIssue,
    ReadinessReport,
)
from mcp_vulnerabilities.compliance.owasp import OwaspComplianceScorer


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

    for kwargs in (
        {"target": "http://127.0.0.1:27117", "findings": findings},
        {"base_url": "http://127.0.0.1:27117", "findings": findings},
    ):
        try:
            return HttpDastReport(**kwargs)
        except TypeError:
            continue
    report = object.__new__(HttpDastReport)
    report.findings = findings
    report.target = "http://127.0.0.1:27117"
    return report


def _probe_args(**overrides: Any) -> Namespace:
    """Build a Namespace mirroring a ``probe`` invocation."""
    base: dict[str, Any] = {
        "format": "sarif",
        "protocol_checks": True,
        "server_url": "http://127.0.0.1:27117",
        "server_command": None,
        "auth_header": None,
        "header": [],
        "surfaces": "all",
        "timeout": 1.5,
        "transport": "auto",
        "snapshot": "nonexistent.json.gz",
        "data_dir": ".",
        "analyzers": "threat",
        "fail_on": None,
        "allow_lint_warnings": True,
        "lint_allowlist": None,
        "readiness": True,
        "compliance": None,
        "verify_signatures": False,
        "require_sigstore": False,
        "sigstore_bundle": None,
        "sigstore_target": None,
        "differential_profiles": None,
        "fail_on_non_compliant": False,
    }
    base.update(overrides)
    return Namespace(**base)


def _patch_probe(
    monkeypatch: Any,
    *,
    threat_findings: list[Any],
    readiness_issues: list[ReadinessIssue],
    http_dast_findings: list[Any],
) -> None:
    """Patch probe collaborators so only orchestration is exercised."""
    import mcp_vulnerabilities.cli.handlers.probe as probe_handlers
    import mcp_vulnerabilities.probe.http_dast as http_dast_module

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
        probe_handlers,
        "connect_http_client",
        lambda *args, **kwargs: client,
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

    monkeypatch.setattr(
        probe_handlers.ThreatEngine,
        "analyze",
        lambda *args, **kwargs: list(threat_findings),
    )

    readiness_report = ReadinessReport(
        target_name="mock-mcp",
        score=40,
        grade="F",
        issues=list(readiness_issues),
    )
    monkeypatch.setattr(
        probe_handlers.ReadinessLinter,
        "lint_schema",
        lambda *args, **kwargs: readiness_report,
    )

    dast_report = _make_http_report(http_dast_findings)

    def prober_factory(*args: Any, **kwargs: Any) -> _FakeHttpDastProber:
        return _FakeHttpDastProber(dast_report)

    monkeypatch.setattr(http_dast_module, "HttpDastProber", prober_factory)
    if hasattr(probe_handlers, "HttpDastProber"):
        monkeypatch.setattr(probe_handlers, "HttpDastProber", prober_factory)


def _run_probe(
    capsys: Any, monkeypatch: Any, args: Namespace, **patch_kwargs: Any
) -> str:
    """Invoke ``handle_probe`` and return its stdout payload."""
    from mcp_vulnerabilities.cli.handlers.probe import handle_probe

    _patch_probe(monkeypatch, **patch_kwargs)
    with pytest.raises(SystemExit) as excinfo:
        handle_probe(args)
    assert excinfo.value.code == 0
    return capsys.readouterr().out


def _http_dast_medium_findings() -> list[Any]:
    return [
        _make_http_finding(
            rule="error-banner-disclosure",
            cwe="CWE-209",
            severity="MEDIUM",
            title="Error banner disclosure",
            description="Stack trace returned",
            category="info-disclosure",
            owasp_mcp_id="MCP07",
        ),
        _make_http_finding(
            rule="unadvertised-method",
            cwe="CWE-400",
            severity="MEDIUM",
            title="Unadvertised method",
            description="Server accepts unadvertised method",
            category="protocol",
            owasp_mcp_id="MCP05",
        ),
    ]


# ---------------------------------------------------------------------------
# Bundle C - E2c SARIF (locations, fingerprints, driver stability)
# ---------------------------------------------------------------------------


def test_probe_sarif_non_compliance_mcp_r005_distinct_targets_locations_and_fingerprints(
    capsys: Any, monkeypatch: Any
) -> None:
    targets = [
        "tool:find_documents.param:filter",
        "tool:analyze_schema",
        "tool:assess_collection_health.param:options",
        "tool:find_documents.param:sort",
    ]
    readiness_issues = [
        ReadinessIssue(
            rule_id="MCP-R005",
            severity="WARNING",
            target=target,
            message="Broad permissions",
            recommendation="Restrict",
        )
        for target in targets
    ]
    args = _probe_args(
        format="sarif",
        readiness=True,
        compliance=None,
        protocol_checks=True,
        analyzers="osv",
    )
    output = _run_probe(
        capsys,
        monkeypatch,
        args,
        threat_findings=[],
        readiness_issues=readiness_issues,
        http_dast_findings=[],
    )
    sarif = json.loads(output)
    results = sarif["runs"][0]["results"]
    r005 = [r for r in results if r["ruleId"] == "MCP-R005"]
    assert len(r005) == 4

    for target in targets:
        matching = [
            r
            for r in r005
            if target in r.get("message", {}).get("text", "")
        ]
        assert matching, f"SARIF message text missing target {target!r}"
        result = matching[0]
        assert result.get("locations"), f"{target!r}: missing locations"
        assert result.get(
            "partialFingerprints"
        ), f"{target!r}: missing partialFingerprints"


def test_probe_sarif_http_dast_results_have_locations_and_fingerprints(
    capsys: Any, monkeypatch: Any
) -> None:
    args = _probe_args(
        format="sarif",
        readiness=True,
        compliance="owasp-mcp-top-10",
        protocol_checks=True,
        analyzers="osv",
    )
    output = _run_probe(
        capsys,
        monkeypatch,
        args,
        threat_findings=[],
        readiness_issues=[],
        http_dast_findings=_http_dast_medium_findings(),
    )
    sarif = json.loads(output)
    results = sarif["runs"][0]["results"]
    by_rule = {r["ruleId"]: r for r in results}
    for rule in ("error-banner-disclosure", "unadvertised-method"):
        assert rule in by_rule, f"missing SARIF result for {rule}"
        result = by_rule[rule]
        assert result.get("locations"), f"{rule}: missing locations"
        assert result.get(
            "partialFingerprints"
        ), f"{rule}: missing partialFingerprints"


def test_probe_sarif_driver_name_consistent_across_compliance_modes(
    capsys: Any, monkeypatch: Any
) -> None:
    readiness_issues = [
        ReadinessIssue(
            rule_id="MCP-R005",
            severity="WARNING",
            target="tool:find_documents",
            message="Broad permissions",
            recommendation="Restrict",
        )
    ]
    patch_kwargs: dict[str, Any] = {
        "threat_findings": [],
        "readiness_issues": readiness_issues,
        "http_dast_findings": [],
    }
    with_args = _probe_args(
        format="sarif",
        readiness=True,
        compliance="owasp-mcp-top-10",
        protocol_checks=True,
        analyzers="osv",
    )
    without_args = _probe_args(
        format="sarif",
        readiness=True,
        compliance=None,
        protocol_checks=True,
        analyzers="osv",
    )
    with_out = json.loads(
        _run_probe(capsys, monkeypatch, with_args, **patch_kwargs)
    )
    without_out = json.loads(
        _run_probe(capsys, monkeypatch, without_args, **patch_kwargs)
    )
    with_name = with_out["runs"][0]["tool"]["driver"]["name"]
    without_name = without_out["runs"][0]["tool"]["driver"]["name"]
    assert with_name == without_name, (
        "driver name must match across compliance modes, got "
        f"{with_name!r} vs {without_name!r}"
    )


# ---------------------------------------------------------------------------
# Bundle D - split-brain scoring and HTTP DAST owasp_mcp_id coverage
# ---------------------------------------------------------------------------


def test_probe_json_surfaces_http_dast_findings_and_penalizes_score(
    capsys: Any, monkeypatch: Any
) -> None:
    args = _probe_args(
        format="json",
        readiness=True,
        compliance="owasp-mcp-top-10",
        protocol_checks=True,
        analyzers="osv",
    )
    output = _run_probe(
        capsys,
        monkeypatch,
        args,
        threat_findings=[],
        readiness_issues=[],
        http_dast_findings=_http_dast_medium_findings(),
    )
    out = json.loads(output)
    assert out.get("http_dast_findings"), (
        "JSON http_dast_findings must surface HTTP DAST findings"
    )
    assert not out.get("findings"), (
        "HTTP DAST findings must not be duplicated into JSON findings"
    )
    compliance = out.get("compliance") or {}
    assert compliance.get("score", 100) < 96, (
        "HTTP DAST findings must penalize compliance score"
    )


def test_http_dast_error_disclosure_and_unadvertised_method_set_owasp_mcp_id(
    monkeypatch: Any,
) -> None:
    from mcp_vulnerabilities.probe.http_dast import HttpDastProber

    prober = object.__new__(HttpDastProber)
    prober.base_url = "http://127.0.0.1:27117"
    prober._auth_headers = {}
    prober._session_id = None
    prober.request_timeout = 1.5
    prober.timeout = 1.5
    prober.protocol_checks = False
    prober.insecure = False
    prober.allow_private_ips = True
    prober._client = None

    def _fake_error_request(*_args: Any, **_kwargs: Any) -> Any:
        return SimpleNamespace(
            status_code=500,
            headers={
                "Server": "nginx/1.25",
                "Content-Type": "application/json",
            },
            body_preview="Traceback (most recent call last):\n  line 1\n  line 2",
            body_excerpt="",
            leak_indicators=[],
        )

    monkeypatch.setattr(HttpDastProber, "_request", _fake_error_request)

    error_findings: list[Any] = []
    prober._check_error_disclosure(error_findings)
    assert error_findings, "expected error-disclosure finding"
    finding = error_findings[0]
    assert finding.rule == "error-banner-disclosure"
    assert finding.cwe == "CWE-209"
    assert finding.cwe_id == "CWE-209"
    assert finding.owasp_mcp_id != "MCP07"
    assert finding.owasp_mcp_id is None, (
        "error-banner-disclosure must not hardcode MCP07"
    )

    def _fake_unadvertised_request(*_args: Any, **_kwargs: Any) -> Any:
        return SimpleNamespace(
            status_code=200,
            headers={"Content-Type": "application/json"},
            body_preview='{"jsonrpc": "2.0", "id": 5, "result": {}}',
            body_excerpt="",
            leak_indicators=[],
        )

    monkeypatch.setattr(
        HttpDastProber, "_request", _fake_unadvertised_request
    )

    unadvertised_findings: list[Any] = []
    prober._check_unadvertised_methods(unadvertised_findings)
    assert unadvertised_findings, "expected unadvertised-method finding"
    finding = next(
        f for f in unadvertised_findings if f.rule == "unadvertised-method"
    )
    assert finding.cwe == "CWE-400"
    assert finding.cwe_id == "CWE-400"
    assert finding.owasp_mcp_id != "MCP05"
    assert finding.owasp_mcp_id is None, (
        "unadvertised-method must not hardcode MCP05"
    )


# ---------------------------------------------------------------------------
# Bundle E1 - MCP-R005 category label
# ---------------------------------------------------------------------------


def test_mcp_r005_owasp_category_is_unbounded_consumption() -> None:
    owasp_id, _, category = OwaspComplianceScorer._map_rule("MCP-R005")
    assert category == "Unbounded Consumption", (
        f"MCP-R005 category must be 'Unbounded Consumption', got {category!r}"
    )
    assert owasp_id == "LLM10:2025"


# ---------------------------------------------------------------------------
# Bundle F2 - network-scan tool enumeration without capability
# ---------------------------------------------------------------------------


def test_collect_surface_lists_attempts_tools_list_without_capability(
    monkeypatch: Any,
) -> None:
    from mcp_vulnerabilities.probe.network_scanner import NetworkMCPScanner

    scanner = NetworkMCPScanner(timeout_ms=100)
    calls: list[int] = []

    async def _fake_post_json(
        *_args: Any, **_kwargs: Any
    ) -> tuple[int, dict[str, Any]]:
        calls.append(1)
        return 200, {
            "result": {
                "tools": [{"name": "ping", "inputSchema": {"type": "object"}}]
            }
        }

    monkeypatch.setattr(NetworkMCPScanner, "_post_json", _fake_post_json)

    out: dict[str, Any] = {"tools": [], "prompts": [], "resources": []}
    asyncio.run(
        scanner._collect_surface_lists(
            "http://127.0.0.1:8000/mcp",
            {},
            headers={},
            insecure=False,
            allow_private_ips=True,
            protocol_version=None,
            session_holder={},
            out=out,
        )
    )
    assert calls, (
        "_collect_surface_lists must attempt tools/list when capabilities omit it"
    )
    assert out["tools"], "tools list must be populated"
    assert out["tools"][0]["name"] == "ping"


def test_collect_surface_lists_ignores_method_not_found_without_capability(
    monkeypatch: Any,
) -> None:
    from mcp_vulnerabilities.probe.network_scanner import NetworkMCPScanner

    scanner = NetworkMCPScanner(timeout_ms=100)
    calls: list[int] = []

    async def _fake_post_json(
        *_args: Any, **_kwargs: Any
    ) -> tuple[int, dict[str, Any]]:
        calls.append(1)
        return 200, {"error": {"code": -32601, "message": "Method not found"}}

    monkeypatch.setattr(NetworkMCPScanner, "_post_json", _fake_post_json)

    out: dict[str, Any] = {"tools": [], "prompts": [], "resources": []}
    asyncio.run(
        scanner._collect_surface_lists(
            "http://127.0.0.1:8000/mcp",
            {},
            headers={},
            insecure=False,
            allow_private_ips=True,
            protocol_version=None,
            session_holder={},
            out=out,
        )
    )
    assert calls, (
        "_collect_surface_lists must attempt tools/list when capabilities omit it"
    )
    assert out.get("tools", []) == []


# ---------------------------------------------------------------------------
# Bundle Perf - FingerprintMatcher snapshot caching
# ---------------------------------------------------------------------------


def test_fingerprint_matcher_caches_gzip_snapshot_across_instantiations(
    tmp_path: Path, monkeypatch: Any
) -> None:
    from mcp_vulnerabilities.fingerprints.matcher import FingerprintMatcher

    snapshot_data = {
        "passports": [
            {
                "package_name": "demo-pkg",
                "purl": "pkg:npm/demo-pkg",
                "ecosystem": "npm",
                "repository_url": "https://example.com/demo",
                "versions": [
                    {
                        "version": "1.0.0",
                        "toolset_canonical_hash": "hash-1",
                        "tool_signatures": [],
                    }
                ],
            }
        ]
    }
    snapshot = tmp_path / "passports.json.gz"
    snapshot.write_bytes(
        gzip.compress(json.dumps(snapshot_data).encode("utf-8"))
    )

    real_gzip_open = gzip.open
    gzip_calls: list[int] = []

    def _counting_gzip_open(*args: Any, **kwargs: Any) -> Any:
        gzip_calls.append(1)
        return real_gzip_open(*args, **kwargs)

    monkeypatch.setattr(gzip, "open", _counting_gzip_open)

    first = FingerprintMatcher(data_path=snapshot)
    assert len(gzip_calls) == 1, "snapshot must be opened on first load"
    assert len(first.packages) == 1

    second = FingerprintMatcher(data_path=snapshot)
    assert len(gzip_calls) == 1, (
        "snapshot must be cached across instantiations (no re-open)"
    )
    assert len(second.packages) == 1


# ---------------------------------------------------------------------------
# Bundle F3 - urllib fallback for truncated SSE tools/list response
# ---------------------------------------------------------------------------


def test_post_json_falls_back_to_urllib_for_truncated_sse_response(
    monkeypatch: Any,
) -> None:
    import mcp_vulnerabilities.probe.network_scanner as scanner_module

    monkeypatch.setitem(sys.modules, "httpx", None)

    monkeypatch.setattr(
        scanner_module,
        "_call_raw_request",
        lambda *args, **kwargs: SimpleNamespace(
            status_code=200,
            headers={"content-type": "text/event-stream;charset=utf-8"},
            body_preview=(
                'id: s1\nevent: message\ndata: {"jsonrpc":"2.0",'
                '"id":2,"result":{"tools":[{"na'
            ),
            body_truncated=True,
        ),
    )

    full_sse = (
        "id: s1\nevent: message\n"
        'data: {"jsonrpc":"2.0","id":2,"result":{"tools":'
        '[{"name":"list_connections"}]}}\n\n'
    )

    class _FakeResponse:
        status = 200
        headers = {
            "Content-Type": "text/event-stream;charset=utf-8",
            "mcp-session-id": "s1",
        }

        def read(self, size: int = -1) -> bytes:
            return full_sse.encode("utf-8")

        def __enter__(self) -> "_FakeResponse":
            return self

        def __exit__(self, *args: Any) -> bool:
            return False

    monkeypatch.setattr(
        scanner_module,
        "_open_url_no_redirect",
        lambda *args, **kwargs: _FakeResponse(),
    )

    scanner = scanner_module.NetworkMCPScanner(timeout_ms=1000)
    session_holder: dict[str, Any] = {}
    status, rpc = asyncio.run(
        scanner._post_json(
            "http://127.0.0.1:27117/mcp",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            session_holder=session_holder,
        )
    )
    assert status == 200
    assert rpc["result"]["tools"][0]["name"] == "list_connections"
    assert session_holder["session_id"] == "s1"
