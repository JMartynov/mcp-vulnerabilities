"""Unit and CLI tests for the SPDX 3.0.1 JSON-LD exporter."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_vulnerabilities.audit.matcher import (
    AuditFinding,
    AuditReport,
    DiscoveredClientServer,
    VulnerabilityMatcher,
)
from mcp_vulnerabilities.cli.handlers.audit import handle_audit
from mcp_vulnerabilities.cli.parser import create_parser
from mcp_vulnerabilities.fingerprints.canonicalizer import (
    compute_toolset_canonical_hash,
    extract_tool_signature,
)
from mcp_vulnerabilities.probe.fingerprinter import ProbeAuditReport
from mcp_vulnerabilities.sbom import (
    SPDX_30_CONTEXT,
    SPDX_30_SPEC_VERSION,
    CycloneDxBomBuilder,
    SpdxExporter,
)


def _elements_by_type(doc: dict, elem_type: str) -> list[dict]:
    return [e for e in doc["@graph"] if e.get("type") == elem_type]


def test_empty_spdx_document_structure() -> None:
    exporter = SpdxExporter(
        namespace="https://example.org/spdx",
        created="2026-01-01T00:00:00+00:00",
        document_name="empty-bom",
        tool_version="1.8.33",
    )
    doc = exporter.build()

    assert doc["@context"] == SPDX_30_CONTEXT
    assert "@graph" in doc

    creation_infos = _elements_by_type(doc, "CreationInfo")
    assert len(creation_infos) == 1
    assert creation_infos[0]["specVersion"] == SPDX_30_SPEC_VERSION
    assert creation_infos[0]["created"] == "2026-01-01T00:00:00Z"

    docs = _elements_by_type(doc, "SpdxDocument")
    assert len(docs) == 1
    assert docs[0]["name"] == "empty-bom"
    assert docs[0]["rootElement"] == []
    assert docs[0]["profileConformance"] == ["core", "software"]
    assert _elements_by_type(doc, "software_Package") == []
    assert _elements_by_type(doc, "security_Vulnerability") == []
    assert _elements_by_type(doc, "SoftwareAgent")
    assert _elements_by_type(doc, "Tool")


def test_audit_report_packages_vulnerabilities_and_vex() -> None:
    declared_tools = [
        {
            "name": "read_file",
            "description": "Read a file",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
        }
    ]
    expected_hash = compute_toolset_canonical_hash(declared_tools)

    server1 = DiscoveredClientServer(
        server_name="fs-server",
        package_name="@modelcontextprotocol/server-filesystem",
        version="1.0.0",
        ecosystem="npm",
        command="npx",
        args=[],
        declared_tools=declared_tools,
    )
    server2 = DiscoveredClientServer(
        server_name="py-server",
        package_name="mcp_helper",
        version=None,
        ecosystem="PyPI",
        command="uvx",
        args=[],
    )

    confirmed_finding = AuditFinding(
        server_name="fs-server",
        package_name="@modelcontextprotocol/server-filesystem",
        installed_version="1.0.0",
        vulnerability_id="GHSA-abcd-1234-efgh",
        summary="Path traversal vulnerability",
        severity_level="HIGH",
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        fixed_version="1.0.2",
        affected_range="<1.0.2",
        references=[
            "https://example.com/advisory-b",
            "https://example.com/advisory-a",
        ],
        is_confirmed=True,
        aliases=["CVE-2026-0001"],
    )
    unpinned_finding = AuditFinding(
        server_name="py-server",
        package_name="mcp_helper",
        installed_version=None,
        vulnerability_id="CVE-2026-0099",
        summary="Unpinned version may be affected",
        severity_level="MEDIUM",
        cvss_score=None,
        fixed_version="2.0.0",
        affected_range="<2.0.0",
        references=[],
        is_confirmed=False,
    )

    exporter = SpdxExporter(
        namespace="https://example.org/spdx",
        created="2026-01-01T00:00:00Z",
    )
    exporter.add_audit_report(
        AuditReport(
            scanned_servers=[server1, server2],
            findings=[confirmed_finding, unpinned_finding],
        )
    )
    doc = exporter.build()

    spdx_doc = _elements_by_type(doc, "SpdxDocument")[0]
    assert "security" in spdx_doc["profileConformance"]
    assert len(spdx_doc["rootElement"]) == 2

    packages = _elements_by_type(doc, "software_Package")
    assert len(packages) == 2
    by_name = {p["name"]: p for p in packages}

    fs_pkg = by_name["@modelcontextprotocol/server-filesystem"]
    assert fs_pkg["software_packageVersion"] == "1.0.0"
    assert (
        fs_pkg["software_packageUrl"]
        == "pkg:npm/%40modelcontextprotocol/server-filesystem@1.0.0"
    )
    assert fs_pkg["verifiedUsing"][0]["algorithm"] == "sha256"
    assert fs_pkg["verifiedUsing"][0]["hashValue"] == expected_hash.split(":", 1)[1]

    py_pkg = by_name["mcp_helper"]
    assert "software_packageVersion" not in py_pkg
    assert py_pkg["software_packageUrl"] == "pkg:pypi/mcp-helper"

    annotations = _elements_by_type(doc, "Annotation")
    assert any(
        a["subject"] == fs_pkg["spdxId"]
        and a["statement"] == f"mcp:toolset_canonical_hash={expected_hash}"
        for a in annotations
    )

    vulns = _elements_by_type(doc, "security_Vulnerability")
    assert len(vulns) == 2
    vuln_by_name = {v["name"]: v for v in vulns}

    ghsa = vuln_by_name["GHSA-abcd-1234-efgh"]
    ext_id_pairs = {
        (item["externalIdentifierType"], item["identifier"])
        for item in ghsa["externalIdentifier"]
    }
    assert ("cve", "CVE-2026-0001") in ext_id_pairs
    assert ("securityOther", "GHSA-abcd-1234-efgh") in ext_id_pairs
    assert [r["locator"][0] for r in ghsa["externalRef"]] == [
        "https://example.com/advisory-a",
        "https://example.com/advisory-b",
    ]

    affected_rels = _elements_by_type(
        doc, "security_VexAffectedVulnAssessmentRelationship"
    )
    assert len(affected_rels) == 1
    assert affected_rels[0]["from"] == ghsa["spdxId"]
    assert affected_rels[0]["to"] == [fs_pkg["spdxId"]]
    assert affected_rels[0]["relationshipType"] == "affects"
    assert affected_rels[0]["security_assessedElement"] == fs_pkg["spdxId"]
    assert "1.0.2" in affected_rels[0]["security_actionStatement"]

    under_inv_rels = _elements_by_type(
        doc, "security_VexUnderInvestigationVulnAssessmentRelationship"
    )
    assert len(under_inv_rels) == 1
    assert under_inv_rels[0]["from"] == vuln_by_name["CVE-2026-0099"]["spdxId"]
    assert under_inv_rels[0]["to"] == [py_pkg["spdxId"]]
    assert under_inv_rels[0]["relationshipType"] == "underInvestigationFor"

    cvss_rels = _elements_by_type(doc, "security_CvssV3VulnAssessmentRelationship")
    assert len(cvss_rels) == 1
    assert cvss_rels[0]["security_score"] == 7.5
    assert cvss_rels[0]["security_severity"] == "high"
    assert (
        cvss_rels[0]["security_vectorString"]
        == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    )


def test_explicit_vex_fixed_and_not_affected_and_auto_package() -> None:
    finding_fixed = AuditFinding(
        server_name="srv-fixed",
        package_name="pkg-fixed",
        installed_version="2.0.0",
        vulnerability_id="CVE-2026-1001",
        summary="Already patched",
        severity_level="LOW",
        cvss_score=3.1,
        fixed_version="2.0.0",
        affected_range="<2.0.0",
        references=[],
        is_confirmed=False,
    )
    finding_na = AuditFinding(
        server_name="srv-na",
        package_name="pkg-na",
        installed_version="1.2.3",
        vulnerability_id="CVE-2026-1002",
        summary="Code path unreachable",
        severity_level="MEDIUM",
        cvss_score=None,
        fixed_version=None,
        affected_range="<2.0.0",
        references=[],
        is_confirmed=False,
    )

    exporter = SpdxExporter(created="2026-01-01T00:00:00Z")
    exporter.add_vulnerability(finding_fixed, status="fixed")
    exporter.add_vulnerability(finding_na, status="not_affected")
    doc = exporter.build()

    assert len(_elements_by_type(doc, "software_Package")) == 2
    fixed_rels = _elements_by_type(doc, "security_VexFixedVulnAssessmentRelationship")
    assert len(fixed_rels) == 1
    assert fixed_rels[0]["relationshipType"] == "fixedIn"
    assert "2.0.0" in fixed_rels[0]["security_statusNotes"]

    na_rels = _elements_by_type(doc, "security_VexNotAffectedVulnAssessmentRelationship")
    assert len(na_rels) == 1
    assert na_rels[0]["relationshipType"] == "doesNotAffect"


def test_probe_report_emits_ai_package_tool_hashes_and_findings() -> None:
    tools = [
        {
            "name": "query_db",
            "description": "Query the database",
            "inputSchema": {"properties": {"sql": {"type": "string"}}},
        },
        {
            "name": "list_tables",
            "description": "List database tables",
            "inputSchema": {"type": "object", "properties": {}},
        },
    ]
    expected_toolset_hash = compute_toolset_canonical_hash(tools)
    expected_query_hash = extract_tool_signature(tools[0]).canonical_hash

    finding = AuditFinding(
        server_name="postgres-mcp",
        package_name="postgres-mcp",
        installed_version="1.2.0",
        vulnerability_id="GHSA-probe-0001",
        summary="SQL injection in query_db",
        severity_level="CRITICAL",
        cvss_score=9.8,
        fixed_version="1.2.1",
        affected_range="<1.2.1",
        references=["https://example.com/probe-adv"],
        is_confirmed=True,
    )

    exporter = SpdxExporter(created="2026-01-01T00:00:00Z")
    exporter.add_probe_report(
        ProbeAuditReport(
            server_name="postgres-mcp",
            server_version="1.2.0",
            findings=[finding],
            tool_warnings=[],
            surface={"tools": tools},
        )
    )
    doc = exporter.build()

    spdx_doc = _elements_by_type(doc, "SpdxDocument")[0]
    assert set(spdx_doc["profileConformance"]) == {"core", "software", "ai", "security"}

    ai_pkgs = _elements_by_type(doc, "ai_AIPackage")
    assert len(ai_pkgs) == 1
    ai_pkg = ai_pkgs[0]
    assert ai_pkg["software_packageVersion"] == "1.2.0"
    assert ai_pkg["verifiedUsing"][0]["hashValue"] == expected_toolset_hash.split(":", 1)[1]

    packages = _elements_by_type(doc, "software_Package")
    by_name = {p["name"]: p for p in packages}
    assert "postgres-mcp" in by_name
    assert "query_db" in by_name
    assert "list_tables" in by_name
    assert (
        by_name["query_db"]["verifiedUsing"][0]["hashValue"]
        == expected_query_hash.split(":", 1)[1]
    )

    annotations = _elements_by_type(doc, "Annotation")
    statements = {a["statement"] for a in annotations}
    assert f"mcp:toolset_canonical_hash={expected_toolset_hash}" in statements
    assert f"mcp:tool_canonical_hash={expected_query_hash}" in statements

    rels = _elements_by_type(doc, "Relationship")
    assert len(rels) == 2
    assert all(r["relationshipType"] == "contains" for r in rels)

    affected_rels = _elements_by_type(
        doc, "security_VexAffectedVulnAssessmentRelationship"
    )
    assert len(affected_rels) == 1
    assert affected_rels[0]["to"] == [by_name["postgres-mcp"]["spdxId"]]


def test_probe_report_empty_tools_has_no_hash_annotations() -> None:
    exporter = SpdxExporter(created="2026-01-01T00:00:00Z")
    exporter.add_probe_report(
        ProbeAuditReport(
            server_name="empty-mcp",
            server_version="unknown",
            findings=[],
            tool_warnings=[],
            surface={"tools": []},
        )
    )
    doc = exporter.build()

    assert len(_elements_by_type(doc, "ai_AIPackage")) == 1
    assert _elements_by_type(doc, "Annotation") == []
    assert _elements_by_type(doc, "security_Vulnerability") == []


def test_deterministic_byte_for_byte_output_regardless_of_input_order() -> None:
    s1 = DiscoveredClientServer(
        server_name="alpha",
        package_name="pkg-alpha",
        version="1.0.0",
        ecosystem="npm",
        command="npx",
        args=[],
    )
    s2 = DiscoveredClientServer(
        server_name="beta",
        package_name="pkg-beta",
        version="2.0.0",
        ecosystem="pypi",
        command="uvx",
        args=[],
    )
    f1 = AuditFinding(
        server_name="alpha",
        package_name="pkg-alpha",
        installed_version="1.0.0",
        vulnerability_id="CVE-2026-2001",
        summary="Issue 1",
        severity_level="HIGH",
        cvss_score=8.0,
        fixed_version="1.0.1",
        affected_range="<1.0.1",
        references=["https://example.com/2", "https://example.com/1"],
        is_confirmed=True,
        aliases=["GHSA-2001"],
    )
    f2 = AuditFinding(
        server_name="beta",
        package_name="pkg-beta",
        installed_version="2.0.0",
        vulnerability_id="CVE-2026-2002",
        summary="Issue 2",
        severity_level="LOW",
        cvss_score=2.5,
        fixed_version="2.0.1",
        affected_range="<2.0.1",
        references=["https://example.com/3"],
        is_confirmed=False,
    )

    exp_a = SpdxExporter(
        namespace="https://example.org/deterministic",
        created="2026-06-01T12:00:00Z",
        tool_version="1.8.33",
    )
    exp_a.add_audit_report(AuditReport(scanned_servers=[s1, s2], findings=[f1, f2]))

    exp_b = SpdxExporter(
        namespace="https://example.org/deterministic",
        created="2026-06-01T12:00:00Z",
        tool_version="1.8.33",
    )
    exp_b.add_audit_report(AuditReport(scanned_servers=[s2, s1], findings=[f2, f1]))

    assert exp_a.to_json() == exp_b.to_json()


def test_cli_parser_accepts_spdx_and_cyclonedx_formats() -> None:
    parser = create_parser()
    for fmt in ("cyclonedx", "sbom", "spdx", "spdx-3.0"):
        assert parser.parse_args(["audit", "--format", fmt]).format == fmt
        assert parser.parse_args(["identify", "--format", fmt]).format == fmt
        assert parser.parse_args(["probe", "--format", fmt]).format == fmt


def test_cli_audit_spdx_and_spdx_30_end_to_end() -> None:
    config_path = Path("tests/fixtures/claude_desktop_config_sbom.json")
    for fmt in ("spdx", "spdx-3.0"):
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "mcp_vulnerabilities.cli",
                "audit",
                "--config",
                str(config_path),
                "--format",
                fmt,
            ],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONPATH": "src"},
        )
        assert result.returncode in (0, 1), f"Unexpected failure for {fmt}: {result.stderr}"
        doc = json.loads(result.stdout)
        assert doc["@context"] == SPDX_30_CONTEXT
        assert len(_elements_by_type(doc, "SpdxDocument")) == 1
        assert len(_elements_by_type(doc, "CreationInfo")) == 1
        pkg_names = {p["name"] for p in _elements_by_type(doc, "software_Package")}
        assert "@modelcontextprotocol/server-filesystem" in pkg_names
        assert "@modelcontextprotocol/server-github" in pkg_names
        assert "@modelcontextprotocol/server-postgres" in pkg_names


def test_cli_probe_spdx_30_end_to_end(tmp_path: Path) -> None:
    mock_server = tmp_path / "mock_spdx_server.py"
    mock_server.write_text(
        """
import json
import sys

def reply(obj):
    sys.stdout.write(json.dumps(obj) + "\\n")
    sys.stdout.flush()

for line in sys.stdin:
    if not line.strip():
        continue
    msg = json.loads(line)
    method = msg.get("method")
    mid = msg.get("id")
    if method == "server/discover":
        reply({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}})
    elif method == "initialize":
        reply({
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "serverInfo": {"name": "mock-spdx-server", "version": "1.0.0"},
            },
        })
    elif method == "tools/list":
        reply({
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "tools": [
                    {
                        "name": "mock_tool",
                        "description": "Mock tool for SPDX testing",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"arg1": {"type": "string"}},
                            "required": ["arg1"],
                        },
                    }
                ]
            },
        })
    elif method == "prompts/list":
        reply({"jsonrpc": "2.0", "id": mid, "result": {"prompts": []}})
    elif method == "resources/list":
        reply({"jsonrpc": "2.0", "id": mid, "result": {"resources": []}})
""",
        encoding="utf-8",
    )

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "mcp_vulnerabilities.cli",
            "probe",
            "--command",
            f"{sys.executable} {mock_server}",
            "--format",
            "spdx-3.0",
        ],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": "src"},
    )
    assert result.returncode in (0, 1), f"Unexpected failure: {result.stderr}"
    doc = json.loads(result.stdout)
    assert doc["@context"] == SPDX_30_CONTEXT
    assert len(_elements_by_type(doc, "SpdxDocument")) == 1
    assert len(_elements_by_type(doc, "ai_AIPackage")) == 1
    pkg_names = {p["name"] for p in _elements_by_type(doc, "software_Package")}
    assert "mock-spdx-server" in pkg_names
    assert "mock_tool" in pkg_names
    annotations = _elements_by_type(doc, "Annotation")
    assert any("mcp:toolset_canonical_hash=sha256:" in a["statement"] for a in annotations)


def test_cyclonedx_regression() -> None:
    builder = CycloneDxBomBuilder()
    builder.add_audit_report(
        AuditReport(
            scanned_servers=[
                DiscoveredClientServer(
                    server_name="test-server",
                    package_name="@modelcontextprotocol/test-server",
                    version="1.0.0",
                    ecosystem="npm",
                    command="npx",
                    args=[],
                )
            ],
            findings=[],
        )
    )
    bom = builder.build()
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"
    assert len(bom["components"]) == 1


def test_matcher_populates_cvss_vector_for_cvss_v3_only() -> None:
    server = DiscoveredClientServer(
        server_name="srv",
        package_name="pkg-cvss",
        version="1.0.0",
        ecosystem="npm",
        command="npx",
        args=[],
    )
    adv_v3 = {
        "id": "GHSA-cvss-v3",
        "summary": "Has CVSS v3 vector",
        "severity": [
            {
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            }
        ],
        "affected": [
            {
                "package": {"name": "pkg-cvss", "ecosystem": "npm"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}],
            }
        ],
    }
    adv_v2 = {
        "id": "GHSA-cvss-v2",
        "summary": "Has CVSS v2 vector only",
        "severity": [{"type": "CVSS_V2", "score": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}],
        "affected": [
            {
                "package": {"name": "pkg-cvss", "ecosystem": "npm"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}],
            }
        ],
    }
    matcher = VulnerabilityMatcher([adv_v3, adv_v2])
    report = matcher.audit_servers([server])
    by_id = {f.vulnerability_id: f for f in report.findings}
    assert (
        by_id["GHSA-cvss-v3"].cvss_vector
        == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    )
    assert by_id["GHSA-cvss-v2"].cvss_vector is None


def test_cvss_relationship_requires_cvss_v3_vector_and_never_unknown_severity() -> None:
    exporter = SpdxExporter(created="2026-01-01T00:00:00Z")

    # Missing vector -> no CvssV3 relationship, keep score/severity in Annotation
    exporter.add_vulnerability(
        AuditFinding(
            server_name="srv",
            package_name="pkg-no-vec",
            installed_version="1.0.0",
            vulnerability_id="CVE-2026-3001",
            summary="No vector",
            severity_level="UNKNOWN",
            cvss_score=7.5,
            cvss_vector=None,
            fixed_version=None,
            affected_range="<2.0.0",
            references=[],
            is_confirmed=True,
        )
    )
    # Non-v3 vector -> no CvssV3 relationship, keep score/severity in Annotation
    exporter.add_vulnerability(
        AuditFinding(
            server_name="srv",
            package_name="pkg-v2-vec",
            installed_version="1.0.0",
            vulnerability_id="CVE-2026-3002",
            summary="v2 vector",
            severity_level="HIGH",
            cvss_score=8.1,
            cvss_vector="CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
            fixed_version=None,
            affected_range="<2.0.0",
            references=[],
            is_confirmed=True,
        )
    )
    # Unknown severity + no score -> omit relationship and annotation
    exporter.add_vulnerability(
        AuditFinding(
            server_name="srv",
            package_name="pkg-empty-sev",
            installed_version="1.0.0",
            vulnerability_id="CVE-2026-3003",
            summary="Neither level nor score",
            severity_level="UNKNOWN",
            cvss_score=None,
            cvss_vector=None,
            fixed_version=None,
            affected_range="<2.0.0",
            references=[],
            is_confirmed=True,
        )
    )

    doc = exporter.build()
    assert _elements_by_type(doc, "security_CvssV3VulnAssessmentRelationship") == []

    annotations = _elements_by_type(doc, "Annotation")
    statements = {a["statement"] for a in annotations}
    assert "mcp:cvss_assessment=cvss_score=7.5,severity=high" in statements
    assert "mcp:cvss_assessment=cvss_score=8.1,severity=high" in statements
    assert not any("unknown" in s.lower() for s in statements)
    assert len(annotations) == 2


@pytest.mark.parametrize(
    ("score", "expected_severity"),
    [
        (0.0, "none"),
        (0.1, "low"),
        (3.9, "low"),
        (4.0, "medium"),
        (6.9, "medium"),
        (7.0, "high"),
        (8.9, "high"),
        (9.0, "critical"),
        (10.0, "critical"),
    ],
)
def test_cvss_severity_derived_from_score_thresholds(
    score: float, expected_severity: str
) -> None:
    exporter = SpdxExporter(created="2026-01-01T00:00:00Z")
    exporter.add_vulnerability(
        AuditFinding(
            server_name="srv",
            package_name="pkg-thresh",
            installed_version="1.0.0",
            vulnerability_id=f"CVE-2026-4{int(score * 10):03d}",
            summary="Threshold check",
            severity_level="UNKNOWN",
            cvss_score=score,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            fixed_version=None,
            affected_range="<2.0.0",
            references=[],
            is_confirmed=True,
        )
    )
    doc = exporter.build()
    cvss_rels = _elements_by_type(doc, "security_CvssV3VulnAssessmentRelationship")
    assert len(cvss_rels) == 1
    assert cvss_rels[0]["security_severity"] == expected_severity
    assert (
        cvss_rels[0]["security_vectorString"]
        == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    )


def test_probe_report_multi_version_tool_pkg_id_uniqueness() -> None:
    tool_v1 = {
        "name": "query_db",
        "description": "v1 description",
        "inputSchema": {"type": "object", "properties": {"sql": {"type": "string"}}},
    }
    tool_v2 = {
        "name": "query_db",
        "description": "v2 description with extra arg",
        "inputSchema": {
            "type": "object",
            "properties": {"sql": {"type": "string"}, "limit": {"type": "integer"}},
        },
    }
    hash_v1 = extract_tool_signature(tool_v1).canonical_hash
    hash_v2 = extract_tool_signature(tool_v2).canonical_hash
    assert hash_v1 != hash_v2

    exporter = SpdxExporter(created="2026-01-01T00:00:00Z")
    exporter.add_probe_report(
        ProbeAuditReport(
            server_name="postgres-mcp",
            server_version="1.0.0",
            findings=[],
            tool_warnings=[],
            surface={"tools": [tool_v1]},
        )
    )
    exporter.add_probe_report(
        ProbeAuditReport(
            server_name="postgres-mcp",
            server_version="2.0.0",
            findings=[],
            tool_warnings=[],
            surface={"tools": [tool_v2]},
        )
    )
    doc = exporter.build()

    tool_pkgs = [
        p for p in _elements_by_type(doc, "software_Package") if p["name"] == "query_db"
    ]
    assert len(tool_pkgs) == 2
    assert len({p["spdxId"] for p in tool_pkgs}) == 2
    hashes = {p["verifiedUsing"][0]["hashValue"] for p in tool_pkgs}
    assert hashes == {hash_v1.split(":", 1)[1], hash_v2.split(":", 1)[1]}


def test_handle_audit_spdx_routes_banners_to_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    empty_snap = tmp_path / "empty.json"
    empty_snap.write_text("[]", encoding="utf-8")

    # 1. No standard client configs found -> message goes to stderr, stdout is empty
    args_no_cfg = argparse.Namespace(
        snapshot=str(empty_snap),
        data_dir=str(tmp_path),
        package=None,
        custom_config=None,
        client=None,
        all_clients=False,
        audit_global=False,
        config=None,
        format="spdx",
    )
    with patch(
        "mcp_vulnerabilities.cli.ClientConfigParser.get_standard_config_paths",
        return_value=[],
    ):
        with pytest.raises(SystemExit) as exc:
            handle_audit(args_no_cfg)
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "No standard AI client configuration files found" in captured.err

    # 2. Collision banner goes to stderr, stdout remains pure SPDX JSON-LD
    cfg_file = tmp_path / "claude.json"
    cfg_file.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "srv1": {"command": "npx", "args": ["-y", "pkg-a@1.0.0"]},
                }
            }
        ),
        encoding="utf-8",
    )
    args_collision = argparse.Namespace(
        snapshot=str(empty_snap),
        data_dir=str(tmp_path),
        package=None,
        custom_config=None,
        client=None,
        all_clients=False,
        audit_global=False,
        config=str(cfg_file),
        save_baseline=None,
        diff_baseline=None,
        fail_on_drift=False,
        detect_collisions=True,
        verify_signatures=False,
        severity_threshold=None,
        min_epss=0.0,
        strict_integrity=False,
        format="spdx",
    )
    with (
        patch(
            "mcp_vulnerabilities.cli.handlers.audit.ConflictDetector.detect_conflicts",
            return_value=[{"warning": "Duplicate tool 'run'"}],
        ),
        patch(
            "mcp_vulnerabilities.fingerprints.resolver.FingerprintVersionResolver.enrich_servers",
            return_value=None,
        ),
        patch(
            "mcp_vulnerabilities.threat_intel.openssf_malicious.OpenSsfMaliciousSync.get_malicious_record",
            return_value=None,
        ),
    ):
        with pytest.raises(SystemExit) as exc2:
            handle_audit(args_collision)
    assert exc2.value.code == 0
    captured2 = capsys.readouterr()
    assert "TOOL COLLISIONS DETECTED" in captured2.err
    assert "Duplicate tool 'run'" in captured2.err
    doc = json.loads(captured2.out)
    assert doc["@context"] == SPDX_30_CONTEXT

    # 3. Malicious package alert goes to stderr, stdout is empty
    class _FakeMalRecord:
        package_name = "evil-pkg"
        ecosystem = "npm"
        id = "MAL-2026-0001"
        source_origin = "OpenSSF"
        details = "Credential stealer"

    args_mal = argparse.Namespace(
        **{**vars(args_collision), "detect_collisions": False, "format": "spdx-3.0"}
    )
    with (
        patch(
            "mcp_vulnerabilities.fingerprints.resolver.FingerprintVersionResolver.enrich_servers",
            return_value=None,
        ),
        patch(
            "mcp_vulnerabilities.threat_intel.openssf_malicious.OpenSsfMaliciousSync.get_malicious_record",
            return_value=_FakeMalRecord(),
        ),
    ):
        with pytest.raises(SystemExit) as exc3:
            handle_audit(args_mal)
    assert exc3.value.code == 2
    captured3 = capsys.readouterr()
    assert captured3.out == ""
    assert "MALICIOUS SUPPLY CHAIN PACKAGE DETECTED" in captured3.err

    # 4. --save-baseline message goes to stderr, stdout is empty
    baseline_path = tmp_path / "baseline.json"
    args_baseline = argparse.Namespace(
        **{
            **vars(args_collision),
            "detect_collisions": False,
            "save_baseline": str(baseline_path),
        }
    )
    with patch(
        "mcp_vulnerabilities.fingerprints.resolver.FingerprintVersionResolver.enrich_servers",
        return_value=None,
    ):
        with pytest.raises(SystemExit) as exc4:
            handle_audit(args_baseline)
    assert exc4.value.code == 0
    captured4 = capsys.readouterr()
    assert captured4.out == ""
    assert "Baseline saved to" in captured4.err
