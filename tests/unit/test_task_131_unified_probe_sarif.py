"""ATDD acceptance tests for TASK-131 (unified probe SARIF merging)."""

from __future__ import annotations

import json
from argparse import Namespace
from typing import Any

import pytest

from mcp_vulnerabilities.analyzers.models import (
    ReadinessIssue,
    ReadinessReport,
    ThreatCategory,
    ThreatFinding,
    ThreatSeverity,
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

    try:
        return HttpDastReport(
            base_url="http://127.0.0.1:27117", findings=findings
        )
    except TypeError:
        report = object.__new__(HttpDastReport)
        report.findings = findings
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
    threat_findings: list[ThreatFinding],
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


def _json_rule_counts(payload: dict[str, Any]) -> dict[str, int]:
    """Count rule identifiers present across every JSON section."""
    counts: dict[str, int] = {}

    def bump(rule_id: Any) -> None:
        if not rule_id:
            return
        key = str(rule_id)
        counts[key] = counts.get(key, 0) + 1

    for issue in payload.get("readiness_issues", []) or []:
        bump(issue.get("rule_id"))
    for finding in payload.get("http_dast_findings", []) or []:
        bump(finding.get("rule_id") or finding.get("rule"))
    for threat in payload.get("threat_findings", []) or []:
        bump(threat.get("rule_id"))
    compliance = payload.get("compliance") or {}
    for violation in compliance.get("violations", []) or []:
        bump(violation.get("original_rule_id"))
    return counts


def _high_risk_finding(rule_id: str, target: str) -> ThreatFinding:
    """Build a HIGH-severity prompt-injection threat finding."""
    return ThreatFinding(
        rule_id=rule_id,
        category=ThreatCategory.PROMPT_INJECTION,
        severity=ThreatSeverity.HIGH,
        title="Prompt injection",
        description="Prompt injection content detected",
        matched_target=target,
        matched_pattern="ignore previous instructions",
        remediation_guidance="Sanitize tool metadata",
        cwe_id="CWE-77",
    )


def test_handle_probe_compliance_sarif_merges_threats_readiness_and_http_dast(
    capsys: Any, monkeypatch: Any
) -> None:
    """Compliance SARIF includes threats, readiness, and HTTP DAST findings."""
    threat = _high_risk_finding("THREAT-PROMPT-01", "tool:find_documents")
    readiness_issues = [
        ReadinessIssue(
            rule_id="MCP-R005",
            severity="WARNING",
            target="tool:find_documents.param:filter",
            message="Broad filter permissions",
            recommendation="Restrict filter usage",
        ),
        ReadinessIssue(
            rule_id="MCP-R005",
            severity="WARNING",
            target="tool:analyze_schema",
            message="Broad schema permissions",
            recommendation="Restrict schema usage",
        ),
        ReadinessIssue(
            rule_id="MCP-R005",
            severity="WARNING",
            target="tool:assess_collection_health.param:options",
            message="Broad health permissions",
            recommendation="Restrict health usage",
        ),
        ReadinessIssue(
            rule_id="MCP-R005",
            severity="WARNING",
            target="tool:find_documents.param:sort",
            message="Broad sort permissions",
            recommendation="Restrict sort usage",
        ),
    ]
    http_dast = [
        _make_http_finding(
            rule="error-banner-disclosure",
            cwe="CWE-209",
            severity="HIGH",
            title="Error banner disclosure",
            description="Stack trace returned",
            category="info-disclosure",
            owasp_mcp_id="MCP07",
        ),
        _make_http_finding(
            rule="unadvertised-method",
            cwe="CWE-400",
            severity="LOW",
            title="Unadvertised method",
            description="Server accepts unadvertised method",
            category="protocol",
            owasp_mcp_id="MCP05",
        ),
    ]
    args = _probe_args(
        format="sarif",
        readiness=True,
        compliance="owasp-mcp-top-10",
        protocol_checks=True,
        analyzers="threat",
    )
    output = _run_probe(
        capsys,
        monkeypatch,
        args,
        threat_findings=[threat],
        readiness_issues=readiness_issues,
        http_dast_findings=http_dast,
    )
    sarif = json.loads(output)
    run = sarif["runs"][0]
    rule_ids = [result["ruleId"] for result in run["results"]]

    assert "THREAT-PROMPT-01" in rule_ids
    assert rule_ids.count("MCP-R005") == 4
    assert "error-banner-disclosure" in rule_ids
    assert "unadvertised-method" in rule_ids

    driver_rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
    assert len(driver_rule_ids) == len(set(driver_rule_ids))
    assert {
        "MCP-R005",
        "error-banner-disclosure",
        "unadvertised-method",
        "THREAT-PROMPT-01",
    } <= set(driver_rule_ids)


def test_handle_probe_readiness_sarif_without_compliance_includes_readiness_and_http_dast(
    capsys: Any, monkeypatch: Any
) -> None:
    """Readiness results land in SARIF even without compliance."""
    readiness_issues = [
        ReadinessIssue(
            rule_id="MCP-R005",
            severity="WARNING",
            target=f"tool:tool_{index}",
            message=f"message {index}",
            recommendation=f"recommendation {index}",
        )
        for index in range(4)
    ]
    http_dast = [
        _make_http_finding(
            rule="error-banner-disclosure",
            cwe="CWE-209",
            severity="HIGH",
            title="Error banner disclosure",
            description="Stack trace returned",
            category="info-disclosure",
            owasp_mcp_id="MCP07",
        ),
        _make_http_finding(
            rule="unadvertised-method",
            cwe="CWE-400",
            severity="LOW",
            title="Unadvertised method",
            description="Server accepts unadvertised method",
            category="protocol",
            owasp_mcp_id="MCP05",
        ),
    ]
    patch_kwargs = {
        "threat_findings": [],
        "readiness_issues": readiness_issues,
        "http_dast_findings": http_dast,
    }

    sarif_args = _probe_args(
        format="sarif",
        readiness=True,
        compliance=None,
        protocol_checks=True,
        analyzers="osv",
    )
    sarif_output = _run_probe(capsys, monkeypatch, sarif_args, **patch_kwargs)
    sarif = json.loads(sarif_output)
    run = sarif["runs"][0]
    rule_ids = [result["ruleId"] for result in run["results"]]

    assert rule_ids.count("MCP-R005") == 4
    assert "error-banner-disclosure" in rule_ids
    assert "unadvertised-method" in rule_ids

    driver_rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
    assert len(driver_rule_ids) == len(set(driver_rule_ids))
    assert {
        "MCP-R005",
        "error-banner-disclosure",
        "unadvertised-method",
    } <= set(driver_rule_ids)

    json_args = _probe_args(
        format="json",
        readiness=True,
        compliance=None,
        protocol_checks=True,
        analyzers="osv",
    )
    json_output = _run_probe(capsys, monkeypatch, json_args, **patch_kwargs)
    payload = json.loads(json_output)
    json_counts = _json_rule_counts(payload)

    assert rule_ids.count("MCP-R005") == json_counts.get("MCP-R005", 0)
    assert rule_ids.count("error-banner-disclosure") == json_counts.get(
        "error-banner-disclosure", 0
    )
    assert rule_ids.count("unadvertised-method") == json_counts.get(
        "unadvertised-method", 0
    )


def test_handle_probe_affected_tools_extracted_and_sorted_in_json_and_sarif(
    capsys: Any, monkeypatch: Any
) -> None:
    """Affected tool names are normalised, deduplicated, and sorted."""
    threats = [
        _high_risk_finding("THREAT-PROMPT-01", "tool:find_documents"),
        _high_risk_finding(
            "THREAT-PROMPT-02",
            "tool:analyze_schema.param:sample_size",
        ),
    ]
    readiness_issues = [
        ReadinessIssue(
            rule_id="MCP-R005",
            severity="WARNING",
            target="tool:assess_collection_health.param:options",
            message="Broad permissions",
            recommendation="Restrict",
        ),
        ReadinessIssue(
            rule_id="MCP-R005",
            severity="WARNING",
            target="tool:find_documents.param:filter",
            message="Broad permissions",
            recommendation="Restrict",
        ),
    ]
    patch_kwargs = {
        "threat_findings": threats,
        "readiness_issues": readiness_issues,
        "http_dast_findings": [],
    }
    expected = [
        "analyze_schema",
        "assess_collection_health",
        "find_documents",
    ]

    json_args = _probe_args(
        format="json",
        readiness=True,
        compliance="owasp-mcp-top-10",
        protocol_checks=True,
        analyzers="threat",
    )
    json_output = _run_probe(capsys, monkeypatch, json_args, **patch_kwargs)
    json_out = json.loads(json_output)
    assert json_out["affected_tools"] == expected

    sarif_args = _probe_args(
        format="sarif",
        readiness=True,
        compliance="owasp-mcp-top-10",
        protocol_checks=True,
        analyzers="threat",
    )
    sarif_output = _run_probe(capsys, monkeypatch, sarif_args, **patch_kwargs)
    sarif = json.loads(sarif_output)
    assert sarif["runs"][0]["properties"]["affected_tools"] == expected


def test_owasp_scorer_maps_mcp_r005_to_llm10_2025() -> None:
    """MCP-R005 maps to LLM10:2025 rather than the LLM00 sentinel."""
    owasp_id, owasp_mcp_id, category = OwaspComplianceScorer._map_rule(
        "MCP-R005"
    )
    assert owasp_id == "LLM10:2025"
    assert owasp_mcp_id is None
    assert category == "Unbounded Consumption"


def test_handle_probe_compliance_llm_2025_sarif_tags_and_message(
    capsys: Any, monkeypatch: Any
) -> None:
    """LLM 2025 compliance SARIF surfaces LLM10 tags and messaging."""
    readiness_issues = [
        ReadinessIssue(
            rule_id="MCP-R005",
            severity="WARNING",
            target="tool:find_documents",
            message="Broad permissions",
            recommendation="Restrict",
        ),
    ]
    args = _probe_args(
        format="sarif",
        readiness=True,
        compliance="owasp-llm-2025",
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
    target = next(
        result for result in results if result["ruleId"] == "MCP-R005"
    )
    tags = target.get("properties", {}).get("tags", [])
    assert "owasp-llm:LLM10:2025" in tags
    assert "owasp-llm:LLM00" not in tags
    assert "LLM10:2025" in target["message"]["text"]
    assert "MCP03" not in target["message"]["text"]


def test_handle_probe_compliance_mcp_top_10_sarif_emits_full_llm_tag(
    capsys: Any, monkeypatch: Any
) -> None:
    """MCP top 10 SARIF still emits the full LLM10:2025 tag."""
    readiness_issues = [
        ReadinessIssue(
            rule_id="MCP-R005",
            severity="WARNING",
            target="tool:find_documents",
            message="Broad permissions",
            recommendation="Restrict",
        ),
    ]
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
        readiness_issues=readiness_issues,
        http_dast_findings=[],
    )
    sarif = json.loads(output)
    results = sarif["runs"][0]["results"]
    target = next(
        result for result in results if result["ruleId"] == "MCP-R005"
    )
    tags = target.get("properties", {}).get("tags", [])
    assert "owasp-llm:LLM10:2025" in tags
    assert "owasp-llm:LLM10" not in tags
    message_text = target["message"]["text"]
    assert "Unbounded Consumption" in message_text
    assert "(None)" not in message_text
    assert "MCP03" not in message_text
