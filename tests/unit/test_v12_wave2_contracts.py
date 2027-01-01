"""Wave 2 ATDD RED contract tests (A-F).

These tests assert the target Wave 2 behavior and are expected to FAIL against
the current implementation until Wave 2 lands.
"""

from __future__ import annotations

import argparse
import json
import re
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from mcp_vulnerabilities.cli.handlers import probe as probe_handler
from mcp_vulnerabilities.compliance.models import (
    ComplianceTier,
    ComplianceViolation,
    OwaspComplianceReport,
)
from mcp_vulnerabilities.compliance.owasp import OwaspComplianceScorer
from mcp_vulnerabilities.fingerprints.matcher import _snapshot_cache_path
from mcp_vulnerabilities.probe.http_dast import HttpDastFinding, HttpDastProber
from mcp_vulnerabilities.sarif import ComplianceSarifReporter


# ---------------------------------------------------------------------------
# Requirement A: unadvertised-method evidence + OWASP override removal
# ---------------------------------------------------------------------------


def _make_diagnostic(
    *,
    status_code: int | None = 400,
    headers: dict | None = None,
    body_preview: str = "",
    error: str | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        status_code=status_code,
        headers=headers or {},
        body_preview=body_preview,
        leak_indicators=(),
        error=error,
        elapsed_ms=10.0,
    )


def test_a1_unadvertised_method_evidence_on_fast_400() -> None:
    prober = HttpDastProber("http://example.com", protocol_checks=False)
    diag = _make_diagnostic(status_code=400)
    findings: list[HttpDastFinding] = []
    with patch.object(prober, "_request", return_value=diag):
        prober._check_unadvertised_methods(findings)

    relevant = [f for f in findings if f.rule_id == "unadvertised-method"]
    assert relevant, "expected an 'unadvertised-method' finding"
    evidence = relevant[0].evidence
    assert "timed_out" in evidence, "evidence must record timed_out"
    assert evidence["timed_out"] is False
    assert isinstance(evidence["timed_out"], bool)
    assert evidence.get("status_code") == 400


def test_a2_unadvertised_method_evidence_on_timeout() -> None:
    prober = HttpDastProber("http://example.com", protocol_checks=False)
    diag = _make_diagnostic(
        status_code=0, error="timed out", body_preview="timeout"
    )
    findings: list[HttpDastFinding] = []
    with patch.object(prober, "_request", return_value=diag):
        prober._check_unadvertised_methods(findings)

    assert findings, "expected at least one finding for unadvertised methods"
    relevant = [
        f
        for f in findings
        if f.rule_id in ("unadvertised-method", "MCP-HTTP-UNADVERTISED-HANG")
    ]
    assert relevant, (
        f"no unadvertised-method finding: {[f.rule_id for f in findings]}"
    )
    evidence = relevant[0].evidence
    assert "timed_out" in evidence, "evidence must record timed_out"
    assert evidence["timed_out"] is True
    assert isinstance(evidence["timed_out"], bool)
    assert evidence.get("status_code") is None


def test_a3_error_banner_disclosure_does_not_hardcode_owasp_id() -> None:
    prober = HttpDastProber("http://example.com")
    diag = _make_diagnostic(
        status_code=400, headers={"Server": "nginx/1.0"}, body_preview=""
    )
    findings: list[HttpDastFinding] = []
    with patch.object(prober, "_request", return_value=diag):
        prober._check_error_disclosure(findings)

    assert findings, "expected an 'error-banner-disclosure' finding"
    assert findings[0].owasp_mcp_id != "MCP07"


def test_a3_unadvertised_method_does_not_hardcode_owasp_id() -> None:
    prober = HttpDastProber("http://example.com", protocol_checks=False)
    diag = _make_diagnostic(status_code=400)
    findings: list[HttpDastFinding] = []
    with patch.object(prober, "_request", return_value=diag):
        prober._check_unadvertised_methods(findings)

    relevant = [f for f in findings if f.rule_id == "unadvertised-method"]
    assert relevant
    assert relevant[0].owasp_mcp_id != "MCP05"


def test_a4_to_dict_omits_redundant_cwe_and_rule_keys() -> None:
    finding = HttpDastFinding(
        category="MCP-Exposure",
        cwe="CWE-400",
        title="t",
        description="d",
        severity="high",
        rule="my-rule",
    )
    payload = finding.to_dict()
    assert "cwe_id" in payload
    assert "rule_id" in payload
    assert "cwe" not in payload, "to_dict must not emit redundant 'cwe' key"
    assert "rule" not in payload, "to_dict must not emit redundant 'rule' key"


# ---------------------------------------------------------------------------
# Requirement B: unified SARIF fingerprint format + affected_tools cleanup
# ---------------------------------------------------------------------------


def test_b1_compliance_sarif_uses_full_sha256_fingerprint() -> None:
    violation = ComplianceViolation(
        owasp_id="LLM10:2025",
        owasp_mcp_id="MCP03",
        category_name="Unbounded Consumption",
        severity="HIGH",
        target="tool:foo",
        description="desc",
        remediation_guidance="fix",
        original_rule_id="MCP-R005",
    )
    report = OwaspComplianceReport(
        score=50,
        tier=ComplianceTier.NON_COMPLIANT,
        violations=[violation],
    )
    sarif = ComplianceSarifReporter.generate_compliance_sarif(
        report, target_path="tool:foo"
    )
    result = sarif["runs"][0]["results"][0]
    fp = result["partialFingerprints"]["mcp/v1"]
    assert re.fullmatch(r"[0-9a-f]{64}", fp), (
        f"Compliance SARIF fingerprint must be a full 64-hex sha256, got {fp!r}"
    )
    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "tool:foo"


def test_b1_probe_http_dast_sarif_uses_full_sha256_fingerprint() -> None:
    sarif_out = {
        "version": "2.1.0",
        "runs": [
            {"tool": {"driver": {"name": "probe", "rules": []}}, "results": []}
        ],
    }
    findings = [
        {
            "rule_id": "http-unauthenticated-mcp",
            "title": "Unauthenticated",
            "description": "desc",
            "severity": "CRITICAL",
            "target": "http://example.com/mcp",
        }
    ]
    probe_handler._append_http_dast_sarif_findings(
        sarif_out,
        findings,
        {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"},
    )
    result = sarif_out["runs"][0]["results"][0]
    fp = result["partialFingerprints"]["mcp/v1"]
    assert re.fullmatch(r"[0-9a-f]{64}", fp)
    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "http://example.com/mcp"


def test_b2_affected_tools_excludes_probe() -> None:
    compliance_report = SimpleNamespace(
        violations=[
            SimpleNamespace(target="tool:my_tool"),
            SimpleNamespace(target="probe"),
        ]
    )
    report = SimpleNamespace(tool_warnings=[], findings=[])
    result = probe_handler._collect_affected_tools(
        None, report, [], compliance_report=compliance_report
    )
    assert "probe" not in result, (
        f"'probe' must not appear in affected_tools; got {result!r}"
    )
    assert "my_tool" in result


# ---------------------------------------------------------------------------
# Requirement C: canonical OWASP labels + rule-specific remediation
# ---------------------------------------------------------------------------


def test_c1_compliance_sarif_does_not_mix_llm_label_with_mcp_id() -> None:
    violation = ComplianceViolation(
        owasp_id="LLM10:2025",
        owasp_mcp_id="MCP03",
        category_name="Unbounded Consumption",
        severity="HIGH",
        target="tool:foo",
        description="desc",
        remediation_guidance="fix",
        original_rule_id="MCP-R005",
    )
    report = OwaspComplianceReport(
        score=50,
        tier=ComplianceTier.NON_COMPLIANT,
        violations=[violation],
    )
    sarif = ComplianceSarifReporter.generate_compliance_sarif(
        report,
        target_path="tool:foo",
        framework="owasp-mcp-top-10",
    )
    message = sarif["runs"][0]["results"][0]["message"]["text"]
    assert "MCP03" in message
    assert "Unbounded Consumption" not in message, (
        "MCP SARIF must not render LLM10 label alongside MCP03: "
        f"got {message!r}"
    )


def test_c2_http_dast_violation_has_rule_specific_remediation() -> None:
    finding = {
        "rule_id": "http-unauthenticated-mcp",
        "severity": "CRITICAL",
        "title": "Unauthenticated MCP HTTP endpoint",
        "description": "initialize succeeded without auth",
        "owasp_mcp_id": "MCP07",
        "target": "http://example.com/mcp",
    }
    report = OwaspComplianceScorer.evaluate(http_dast_findings=[finding])
    assert report.violations, "expected a compliance violation"
    remediation = report.violations[0].remediation_guidance
    assert remediation
    assert remediation != "Remediate HTTP DAST finding", (
        "HTTP DAST violations must carry rule-specific remediation"
    )


# ---------------------------------------------------------------------------
# Requirement D: probe JSON output consistency
# ---------------------------------------------------------------------------


def _run_handle_probe_json(
    tmp_path: Path,
    capsys,
    *,
    readiness: bool = False,
    protocol_checks: bool = False,
    http_dast_findings: list | None = None,
) -> dict:
    snapshot = tmp_path / "vulns.json.gz"
    snapshot.write_bytes(b"{}")

    args = argparse.Namespace(
        snapshot=str(snapshot),
        data_dir=str(tmp_path),
        server_command=None,
        server_url="http://example.com/mcp",
        auth_header=None,
        header=[],
        surfaces="all",
        timeout=2.0,
        format="json",
        analyzers="none",
        fail_on=None,
        readiness=readiness,
        compliance=None,
        protocol_checks=protocol_checks,
        transport="auto",
        verify_signatures=False,
        require_sigstore=False,
        sigstore_bundle=None,
        sigstore_target=None,
        differential_profiles=None,
        allow_lint_warnings=False,
        lint_allowlist=None,
        fail_on_non_compliant=False,
    )

    mock_matcher = MagicMock()
    mock_client = MagicMock()
    mock_client.tools = []
    mock_client.prompts = []
    mock_client.resources = []

    mock_report = MagicMock()
    mock_report.to_dict.side_effect = lambda: {
        "findings": [],
        "tool_warnings": [],
        "server_name": "test",
        "server_version": "1.0",
    }
    mock_report.findings = []
    mock_report.tool_warnings = []
    mock_report.server_name = "test"
    mock_report.server_version = "1.0"

    mock_fp_instance = MagicMock()
    mock_fp_instance.scan.return_value = mock_report

    mock_readiness_report = MagicMock()
    mock_readiness_report.score = 90
    mock_readiness_report.grade = "A"
    mock_readiness_report.issues = []

    mock_dast_report = MagicMock()
    mock_dast_report.findings = []
    for raw in http_dast_findings or []:
        f = MagicMock()
        f.to_dict.return_value = raw
        f.rule_id = raw.get("rule_id", "")
        f.rule = raw.get("rule", raw.get("rule_id", ""))
        f.title = raw.get("title", "")
        mock_dast_report.findings.append(f)

    with patch(
        "mcp_vulnerabilities.cli.handlers.probe.VulnerabilityMatcher"
    ) as mock_vm:
        mock_vm.from_snapshot.return_value = mock_matcher
        with patch(
            "mcp_vulnerabilities.cli.handlers.probe.connect_http_client",
            return_value=mock_client,
        ):
            with patch(
                "mcp_vulnerabilities.cli.handlers.probe.McpFingerprinter"
            ) as mock_fp_cls:
                mock_fp_cls.return_value = mock_fp_instance
                with patch(
                    "mcp_vulnerabilities.cli.handlers.probe.ReadinessLinter"
                ) as mock_rl_cls:
                    mock_rl_cls.return_value.lint_schema.return_value = (
                        mock_readiness_report
                    )
                    with patch(
                        "mcp_vulnerabilities.probe.http_dast.HttpDastProber"
                    ) as mock_dp_cls:
                        mock_dp_cls.return_value.run.return_value = mock_dast_report
                        with pytest.raises(SystemExit):
                            probe_handler.handle_probe(args)

    return json.loads(capsys.readouterr().out)


def test_d1_probe_json_findings_no_http_dast_duplication(
    tmp_path: Path, capsys
) -> None:
    dast = {
        "rule_id": "http-unauthenticated-mcp",
        "rule": "http-unauthenticated-mcp",
        "title": "Unauthenticated",
        "description": "desc",
        "severity": "CRITICAL",
        "owasp_mcp_id": "MCP07",
    }
    out = _run_handle_probe_json(
        tmp_path, capsys, protocol_checks=True, http_dast_findings=[dast]
    )
    findings = out.get("findings", [])
    http_dast = out.get("http_dast_findings", [])
    assert http_dast, "expected http_dast_findings to be populated"
    assert not any(f in http_dast for f in findings), (
        "out['findings'] must not duplicate items already in "
        "out['http_dast_findings']"
    )


def test_d2_probe_json_schema_readiness_score_alias(
    tmp_path: Path, capsys
) -> None:
    out = _run_handle_probe_json(tmp_path, capsys, readiness=True)
    assert "readiness_score" in out, f"readiness_score missing: {list(out)}"
    assert "schema_readiness_score" in out, (
        "probe JSON must include schema_readiness_score mirroring readiness_score"
    )
    assert out["schema_readiness_score"] == out["readiness_score"]


# ---------------------------------------------------------------------------
# Requirement E: cache path + identify no-double-load
# ---------------------------------------------------------------------------


def test_e1_snapshot_cache_path_not_in_data_directory(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    snapshot = data_dir / "passports.json.gz"

    cache = _snapshot_cache_path(snapshot)

    assert data_dir not in cache.parents, (
        f"cache path {cache} must not live under the data/ directory"
    )
    user_cache_root = tmp_path / ".cache" / "mcp-vulnerabilities"
    temp_root = Path(tempfile.gettempdir())
    in_user_cache = str(cache).startswith(str(user_cache_root))
    in_temp = str(cache).startswith(str(temp_root))
    assert in_user_cache or in_temp, (
        f"cache path {cache} must be under ~/.cache/mcp-vulnerabilities/ or temp"
    )


def test_e2_identify_correlate_does_not_double_load_passports(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "data" / "vulnerabilities").mkdir(parents=True)
    (tmp_path / "data" / "vulnerabilities" / "dummy.json").write_text(
        "{}", encoding="utf-8"
    )

    data_dir = tmp_path / "passports_dir"
    data_dir.mkdir()
    (data_dir / "passports.json.gz").write_bytes(b"")

    args = argparse.Namespace(
        server_command=None,
        url="http://example.com",
        timeout=5.0,
        data_dir=str(data_dir),
        correlate=True,
        min_confidence=0.85,
        format="text",
        header=[],
    )

    with patch("mcp_vulnerabilities.catalog.load_passport_data") as mock_load:
        mock_load.return_value = {}
        with patch.object(probe_handler, "FingerprintMatcher") as mock_fm_cls:
            mock_fm = MagicMock()
            mock_fm.match_tools.return_value = []
            mock_fm.passports = {}
            mock_fm.raw_passports = {}
            mock_fm.get_passports = MagicMock(return_value={})
            mock_fm_cls.return_value = mock_fm
            with patch.object(
                probe_handler, "VulnerabilityMatcher"
            ) as mock_vm_cls:
                mock_vm_cls.from_directory.return_value = MagicMock()
                mock_vm_cls.from_snapshot.return_value = MagicMock()
                with patch(
                    "mcp_vulnerabilities.fingerprints.correlator."
                    "VulnerabilityCorrelator"
                ):
                    with patch(
                        "mcp_vulnerabilities.probe.fingerprinter."
                        "BehavioralTopologyIdentifier"
                    ) as mock_bti_cls:
                        mock_res = MagicMock()
                        mock_res.is_identified = False
                        mock_res.vulnerabilities = []
                        mock_res.confidence_score = 0.0
                        mock_res.package_name = None
                        mock_res.version = None
                        mock_res.match_result = None
                        bti = mock_bti_cls.return_value
                        bti.identify_and_correlate.return_value = mock_res
                        with pytest.raises(SystemExit):
                            probe_handler.handle_identify(args)

    assert mock_load.call_count == 0, (
        "load_passport_data must not be re-invoked when FingerprintMatcher "
        "has already loaded the snapshot"
    )


# ---------------------------------------------------------------------------
# Requirement F: CVE-2026-159017 summary truncation
# ---------------------------------------------------------------------------


def test_f_cve_2026_159017_summary_not_mid_word_truncated() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    cve_path = repo_root / "data" / "vulnerabilities" / "CVE-2026-159017.json"
    assert cve_path.is_file(), f"missing data file: {cve_path}"

    data = json.loads(cve_path.read_text(encoding="utf-8"))
    summary = data.get("summary", "")
    assert isinstance(summary, str) and summary
    assert not summary.endswith("exporte"), (
        f"summary is mid-word truncated: ends with {summary[-20:]!r}"
    )
