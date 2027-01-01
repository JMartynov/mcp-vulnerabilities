"""ATDD contract tests for v13 Wave 2 fixes.

These tests are written against the desired post-fix contract and are expected
to fail on current buggy code where the corresponding fix has not yet been
implemented. They should collect cleanly with zero syntax/import errors.
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from mcp_fingerprints.transport import HttpExchangeDiagnostic
from mcp_vulnerabilities.audit.matcher import VulnerabilityMatcher
from mcp_vulnerabilities.cli.handlers import probe as probe_handler
from mcp_vulnerabilities.compliance.owasp import (
    OwaspComplianceScorer,
    _normalize_http_dast_finding,
)
from mcp_vulnerabilities.probe.http_dast import HttpDastProber


# ---------------------------------------------------------------------------
# Shared fixtures and doubles
# ---------------------------------------------------------------------------


class _FakeTransport:
    """Deterministic HTTP transport double for ``HttpDastProber`` tests."""

    def __init__(
        self,
        *,
        session_id: str = "SESSION-abc",
        hang_methods: tuple[str, ...] = (),
    ) -> None:
        self.session_id = session_id
        self.hang_methods = hang_methods
        self.calls: list[dict[str, Any]] = []

    def _diag(
        self,
        status_code: int,
        headers: dict[str, str],
        body: str,
    ) -> HttpExchangeDiagnostic:
        return HttpExchangeDiagnostic(
            status_code=status_code,
            headers=headers,
            body_preview=body,
            elapsed_ms=1.0,
            leak_indicators=(),
            error=None,
        )

    def request(
        self,
        method: str,
        url: str | None = None,
        *,
        headers: dict[str, str] | None = None,
        data: Any = None,
        timeout: float | None = None,
    ) -> HttpExchangeDiagnostic:
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers or {}),
                "data": data,
                "timeout": timeout,
            }
        )
        if isinstance(data, dict):
            rpc_method = data.get("method")
            rpc_id = data.get("id", 1)
        else:
            rpc_method = None
            rpc_id = 1

        if rpc_method == "initialize":
            body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "protocolVersion": "2026-07-28",
                        "capabilities": {},
                        "serverInfo": {"name": "test-server", "version": "1.0.0"},
                    },
                }
            )
            return self._diag(200, {"Mcp-Session-Id": self.session_id}, body)

        if rpc_method in self.hang_methods:
            return HttpExchangeDiagnostic(
                status_code=0,
                headers={},
                body_preview="TimeoutError: timed out",
                elapsed_ms=1500.0,
                leak_indicators=(),
                error="TimeoutError: timed out",
            )

        if rpc_method in {"prompts/list", "resources/list"}:
            body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": {"code": -32601, "message": "Method not found"},
                }
            )
            return self._diag(200, {}, body)

        if rpc_method == "tools/list":
            body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {"tools": []},
                }
            )
            return self._diag(200, {}, body)

        body = json.dumps({"jsonrpc": "2.0", "id": rpc_id, "result": {}})
        return self._diag(200, {}, body)


@pytest.fixture()
def fake_transport(monkeypatch: pytest.MonkeyPatch) -> _FakeTransport:
    transport = _FakeTransport()
    monkeypatch.setattr(HttpDastProber, "_request", transport.request)
    return transport


class _StubReport:
    """Minimal stand-in for ``McpFingerprinter`` result objects."""

    def __init__(self) -> None:
        self.server_name = "test-server"
        self.server_version = "1.0.0"
        self.findings: list[Any] = []
        self.tool_warnings: list[Any] = []

    def to_dict(self) -> dict[str, Any]:
        return {
            "server_name": self.server_name,
            "server_version": self.server_version,
            "findings": [],
            "tool_warnings": [],
        }


class _StubDastFinding:
    """Attribute-and-dict compatible DAST finding double."""

    def __init__(self, mapping: dict[str, Any]) -> None:
        self.__dict__.update(mapping)

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@pytest.fixture()
def probe_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """Drive ``handle_probe`` with fully deterministic stubs."""
    snapshot = tmp_path / "vulnerabilities.json"
    snapshot.write_text("[]", encoding="utf-8")

    tools = [
        {
            "name": "assess_collection_health",
            "description": "Health check",
            "inputSchema": {
                "type": "object",
                "properties": {"sampleSize": {"type": "integer"}},
            },
        }
    ]

    mock_client = SimpleNamespace(
        tools=tools,
        prompts=[],
        resources=[],
        instructions="",
        capabilities={},
        server_info={"name": "test-server", "version": "1.0.0"},
        surface=SimpleNamespace(
            tools=tools,
            prompts=[],
            resources=[],
            instructions="",
            capabilities={},
        ),
    )

    monkeypatch.setattr(
        probe_handler,
        "connect_http_client",
        lambda cls, url, **kwargs: mock_client,
    )

    monkeypatch.setattr(
        probe_handler.McpFingerprinter,
        "scan",
        lambda self, client, target: _StubReport(),
    )

    monkeypatch.setattr(
        probe_handler.ThreatEngine,
        "analyze",
        lambda self, target: [],
    )

    readiness_issue = SimpleNamespace(
        rule_id="MCP-R005",
        severity="MEDIUM",
        target="tool:assess_collection_health.param:sampleSize",
        message="Unbounded integer parameter",
        recommendation="Add a maximum bound",
    )

    monkeypatch.setattr(
        probe_handler.ReadinessLinter,
        "lint_schema",
        lambda self, tools, target_name=None: SimpleNamespace(
            score=75, grade="B", issues=[readiness_issue]
        ),
    )

    from mcp_vulnerabilities.probe import http_dast as http_dast_module

    dast_findings = [
        _StubDastFinding(
            {
                "rule_id": "error-banner-disclosure",
                "rule": "error-banner-disclosure",
                "category": "MCP-ErrorHandling",
                "cwe_id": "CWE-209",
                "title": "Verbose error or server banner disclosure (CWE-209)",
                "description": "Verbose error or server banner disclosure (CWE-209)",
                "severity": "LOW",
                "owasp_mcp_id": None,
                "evidence": {},
                "target": "probe",
            }
        ),
        _StubDastFinding(
            {
                "rule_id": "unadvertised-method",
                "rule": "unadvertised-method",
                "category": "MCP-Exposure",
                "cwe_id": "CWE-400",
                "title": "Unadvertised MCP methods not rejected (CWE-400)",
                "description": "Unadvertised MCP methods not rejected (CWE-400)",
                "severity": "MEDIUM",
                "owasp_mcp_id": None,
                "evidence": {},
                "target": "probe",
            }
        ),
    ]

    monkeypatch.setattr(
        http_dast_module.HttpDastProber,
        "run",
        lambda self: SimpleNamespace(findings=dast_findings),
    )

    def _build_args(**overrides: Any) -> argparse.Namespace:
        base: dict[str, Any] = {
            "snapshot": str(snapshot),
            "data_dir": str(tmp_path),
            "server_url": "http://127.0.0.1:9999/mcp",
            "server_command": None,
            "format": "sarif",
            "analyzers": "threat",
            "timeout": 2.0,
            "surfaces": "all",
            "header": [],
            "auth_header": None,
            "transport": "auto",
            "readiness": True,
            "compliance": None,
            "verify_signatures": False,
            "require_sigstore": False,
            "sigstore_bundle": None,
            "sigstore_target": None,
            "expected_oidc_identity": None,
            "expected_oidc_issuer": None,
            "differential_profiles": None,
            "fail_on": None,
            "allow_lint_warnings": True,
            "lint_allowlist": None,
            "protocol_checks": True,
            "fail_on_non_compliant": False,
        }
        base.update(overrides)
        return argparse.Namespace(**base)

    return SimpleNamespace(
        build_args=_build_args,
        readiness_issue=readiness_issue,
        dast_findings=dast_findings,
    )


# ---------------------------------------------------------------------------
# Contract 1: HttpDastProber initialize params and session handling
# ---------------------------------------------------------------------------


class TestHttpDastInitializeContract:
    def test_initialize_params_include_protocol_capabilities_and_client_info(
        self, fake_transport: _FakeTransport
    ) -> None:
        prober = HttpDastProber(
            "http://example.invalid:8080/mcp", allow_private_ips=True
        )
        prober.run()

        init_calls = [
            c
            for c in fake_transport.calls
            if isinstance(c["data"], dict)
            and c["data"].get("method") == "initialize"
        ]
        assert init_calls, "Expected an initialize request"
        params = init_calls[0]["data"].get("params") or {}
        assert "protocolVersion" in params
        assert "capabilities" in params
        assert "clientInfo" in params

    def test_session_header_propagates_to_unadvertised_method_calls(
        self, fake_transport: _FakeTransport
    ) -> None:
        prober = HttpDastProber(
            "http://example.invalid:8080/mcp", allow_private_ips=True
        )
        prober.run()

        subsequent = [
            c
            for c in fake_transport.calls
            if isinstance(c["data"], dict)
            and c["data"].get("method") in {"prompts/list", "resources/list"}
        ]
        assert subsequent, "Expected calls for prompts/list and resources/list"
        for call in subsequent:
            assert call["headers"].get("Mcp-Session-Id") == "SESSION-abc"

    def test_compliant_server_returning_32601_emits_zero_unadvertised_findings(
        self, fake_transport: _FakeTransport
    ) -> None:
        prober = HttpDastProber(
            "http://example.invalid:8080/mcp", allow_private_ips=True
        )
        report = prober.run()

        unadvertised = [
            f
            for f in report.findings
            if (f.rule_id or f.rule) == "unadvertised-method"
        ]
        assert unadvertised == []

    def test_hanging_unadvertised_method_emits_timed_out_finding(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        transport = _FakeTransport(
            hang_methods=("prompts/list", "resources/list")
        )
        monkeypatch.setattr(HttpDastProber, "_request", transport.request)
        prober = HttpDastProber(
            "http://example.invalid:8080/mcp",
            allow_private_ips=True,
            protocol_checks=True,
        )
        report = prober.run()

        timed_out = [
            f
            for f in report.findings
            if isinstance(f.evidence, dict)
            and f.evidence.get("timed_out") is True
        ]
        assert timed_out, (
            "Expected a finding with evidence['timed_out'] is True for "
            "hanging unadvertised methods"
        )
        assert any(
            (f.rule_id or f.rule) == "unadvertised-method" for f in timed_out
        ), "Hanging methods should be reported as unadvertised-method findings"


# ---------------------------------------------------------------------------
# Contract 2: E2 (compliance) vs E2c (default) SARIF parity
# ---------------------------------------------------------------------------


class TestSarifParityContract:
    @staticmethod
    def _fingerprints(sarif: dict[str, Any]) -> set[str]:
        return {
            r["partialFingerprints"]["mcp/v1"]
            for r in sarif["runs"][0]["results"]
            if "partialFingerprints" in r
        }

    @staticmethod
    def _locations(sarif: dict[str, Any]) -> dict[str, set[str]]:
        mapping: dict[str, set[str]] = {}
        for r in sarif["runs"][0]["results"]:
            uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            mapping.setdefault(r["ruleId"], set()).add(uri)
        return mapping

    def test_fingerprints_match_between_compliance_and_default_probe_sarif(
        self, probe_env: SimpleNamespace, capsys: pytest.CaptureFixture[str]
    ) -> None:
        args_e2 = probe_env.build_args(
            format="sarif", compliance="owasp-mcp-top-10"
        )
        with pytest.raises(SystemExit):
            probe_handler.handle_probe(args_e2)
        e2 = json.loads(capsys.readouterr().out)

        args_e2c = probe_env.build_args(format="sarif", compliance=None)
        with pytest.raises(SystemExit):
            probe_handler.handle_probe(args_e2c)
        e2c = json.loads(capsys.readouterr().out)

        e2_fps = self._fingerprints(e2)
        e2c_fps = self._fingerprints(e2c)
        assert e2_fps, "E2 (compliance) SARIF must emit fingerprints"
        assert e2c_fps, "E2c (default) SARIF must emit fingerprints"
        assert e2_fps == e2c_fps

    def test_locations_match_per_finding(
        self, probe_env: SimpleNamespace, capsys: pytest.CaptureFixture[str]
    ) -> None:
        args_e2 = probe_env.build_args(
            format="sarif", compliance="owasp-mcp-top-10"
        )
        with pytest.raises(SystemExit):
            probe_handler.handle_probe(args_e2)
        e2 = json.loads(capsys.readouterr().out)

        args_e2c = probe_env.build_args(format="sarif", compliance=None)
        with pytest.raises(SystemExit):
            probe_handler.handle_probe(args_e2c)
        e2c = json.loads(capsys.readouterr().out)

        e2_loc = self._locations(e2)
        e2c_loc = self._locations(e2c)
        assert e2_loc.keys() == e2c_loc.keys()
        for rule_id in e2_loc:
            assert e2_loc[rule_id] == e2c_loc[rule_id], (
                f"Location mismatch for {rule_id}: "
                f"E2={e2_loc[rule_id]} E2c={e2c_loc[rule_id]}"
            )
        assert "tool:assess_collection_health.param:sampleSize" in e2_loc.get(
            "MCP-R005", set()
        )
        assert "probe" in e2_loc.get("error-banner-disclosure", set())

    def test_mcp_r005_not_labeled_tool_poisoning(
        self, probe_env: SimpleNamespace, capsys: pytest.CaptureFixture[str]
    ) -> None:
        args_e2 = probe_env.build_args(
            format="sarif", compliance="owasp-mcp-top-10"
        )
        with pytest.raises(SystemExit):
            probe_handler.handle_probe(args_e2)
        e2 = json.loads(capsys.readouterr().out)

        r005_results = [
            r for r in e2["runs"][0]["results"] if r["ruleId"] == "MCP-R005"
        ]
        assert r005_results, "Expected an MCP-R005 SARIF result"
        for result in r005_results:
            text = result["message"]["text"]
            assert "Tool Poisoning (MCP03)" not in text, (
                "MCP-R005 must map to LLM10:2025 Unbounded Consumption, "
                f"but message was: {text}"
            )

        rules = e2["runs"][0]["tool"]["driver"].get("rules", [])
        for rule in rules:
            if rule.get("id") == "MCP-R005":
                short_desc = rule.get("shortDescription", {}).get("text", "")
                assert "Tool Poisoning (MCP03)" not in short_desc


# ---------------------------------------------------------------------------
# Contract 3: OWASP tags and mappings
# ---------------------------------------------------------------------------


class TestOwaspTagsAndMappingsContract:
    def test_normalize_http_dast_finding_does_not_emit_non_owasp_tags(
        self,
    ) -> None:
        for category in ("MCP-ErrorHandling", "MCP-Exposure"):
            normalized = _normalize_http_dast_finding(
                {
                    "rule_id": "some-rule",
                    "category": category,
                    "severity": "MEDIUM",
                    "title": "Some title",
                    "description": "Some description",
                }
            )
            assert normalized is not None
            owasp_mcp_id = normalized["owasp_mcp_id"]
            if owasp_mcp_id is not None:
                assert re.match(r"^MCP(0[1-9]|10)$", owasp_mcp_id), (
                    f"Non-OWASP MCP id {owasp_mcp_id!r} leaked from "
                    f"category {category!r}"
                )

    def test_unadvertised_method_maps_to_llm10_not_llm06(self) -> None:
        owasp_id, mcp_id, cat_name = OwaspComplianceScorer._map_rule(
            "unadvertised-method"
        )
        assert owasp_id == "LLM10:2025", (
            "unadvertised-method should map to LLM10:2025 "
            f"(Unbounded Consumption); got {owasp_id!r}"
        )
        assert "Unbounded Consumption" in cat_name

    def test_mcp_r005_maps_to_llm10_and_not_tool_poisoning(self) -> None:
        from mcp_vulnerabilities.sarif import _mcp_category_label

        owasp_id, mcp_id, cat_name = OwaspComplianceScorer._map_rule(
            "MCP-R005"
        )
        assert owasp_id == "LLM10:2025"
        assert "Unbounded Consumption" in cat_name
        label = _mcp_category_label(mcp_id, cat_name)
        assert "Tool Poisoning" not in label, (
            f"MCP-R005 must not be labelled Tool Poisoning; got {label!r}"
        )


# ---------------------------------------------------------------------------
# Contract 4: probe --format json summary block
# ---------------------------------------------------------------------------


class TestProbeJsonSummaryContract:
    def test_json_output_includes_summary_block(
        self, probe_env: SimpleNamespace, capsys: pytest.CaptureFixture[str]
    ) -> None:
        args = probe_env.build_args(format="json", compliance=None)
        with pytest.raises(SystemExit):
            probe_handler.handle_probe(args)
        output = json.loads(capsys.readouterr().out)

        assert "summary" in output, (
            "Expected a top-level 'summary' block in probe --format json "
            f"output; keys were: {sorted(output.keys())}"
        )
        summary = output["summary"]
        assert {
            "total_findings",
            "findings_count",
            "readiness_issues_count",
            "http_dast_findings_count",
        } <= set(summary.keys())
        assert summary["findings_count"] == 0
        assert summary["readiness_issues_count"] == 1
        assert summary["http_dast_findings_count"] == 2
        assert summary["total_findings"] == 3


# ---------------------------------------------------------------------------
# Contract 5: VulnerabilityMatcher.from_snapshot cache
# ---------------------------------------------------------------------------


class TestVulnerabilityMatcherSnapshotCacheContract:
    def test_snapshot_cache_written_under_cache_root_and_reused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        snapshot = tmp_path / "snapshot.json.gz"
        payload = [
            {
                "id": "TEST-1",
                "summary": "Test advisory",
                "affected": [],
            }
        ]
        with gzip.open(snapshot, "wt", encoding="utf-8") as fh:
            json.dump(payload, fh)

        cache_root = tmp_path / "cache"
        home_dir = tmp_path / "home"
        home_dir.mkdir()
        monkeypatch.setenv("XDG_CACHE_HOME", str(cache_root))
        monkeypatch.setenv("HOME", str(home_dir))

        matcher1 = VulnerabilityMatcher.from_snapshot(snapshot)
        assert len(matcher1.advisories) == 1

        candidate_dirs = [
            cache_root / "mcp-vulnerabilities",
            home_dir / ".cache" / "mcp-vulnerabilities",
            home_dir / "Library" / "Caches" / "mcp-vulnerabilities",
        ]
        cache_files: list[Path] = []
        for candidate in candidate_dirs:
            if candidate.exists():
                cache_files.extend(f for f in candidate.iterdir() if f.is_file())
        assert cache_files, (
            "Expected from_snapshot to write a cache file under one of "
            f"{candidate_dirs}"
        )

        assert list(tmp_path.glob("*.cache.pkl")) == [], (
            "Cache implementation must not write a .cache.pkl into the "
            "snapshot parent directory"
        )

        cache_file = cache_files[0]
        before_mtime = cache_file.stat().st_mtime_ns
        matcher2 = VulnerabilityMatcher.from_snapshot(snapshot)
        assert len(matcher2.advisories) == len(matcher1.advisories)
        after_mtime = cache_file.stat().st_mtime_ns
        assert after_mtime == before_mtime, (
            "Cache file should be reused on the second from_snapshot call "
            "(mtime changed, indicating a rewrite)"
        )
