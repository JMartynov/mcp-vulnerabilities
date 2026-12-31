"""ATDD tests for TASK-128: exporter version parity and affected_tools propagation."""

from __future__ import annotations

import json
import logging
import sys
from types import SimpleNamespace
from typing import Any

import pytest

import mcp_vulnerabilities


def _build_threat_finding(matched_target: str) -> Any:
    from mcp_vulnerabilities.analyzers import ThreatSeverity

    return SimpleNamespace(
        matched_target=matched_target,
        severity=ThreatSeverity.LOW,
        rule_id="THREAT-LOW-1",
        title="Low threat",
        description="low",
        remediation_guidance="none",
        cwe_id="CWE-0",
        category=SimpleNamespace(value="injection"),
        to_dict=lambda: {"rule_id": "THREAT-LOW-1", "matched_target": matched_target},
    )


class _ProbeReport:
    def __init__(self, tool_warnings: list[Any]) -> None:
        self.server_name = "test-server"
        self.server_version = "1.0.0"
        self.findings: list[Any] = []
        self.tool_warnings = tool_warnings
        self.surface = SimpleNamespace(tools=[], prompts=[], resources=[])

    def to_dict(self) -> dict[str, Any]:
        return {"server_name": self.server_name, "findings": []}


def _run_probe(
    tmp_path,
    monkeypatch,
    capsys,
    *,
    fmt: str,
    threat_findings: list[Any],
    tool_warnings: list[Any],
    tamper_incidents: list[Any],
    verify_signatures: bool,
) -> str:
    from mcp_vulnerabilities.cli.handlers import probe as probe_mod

    report = _ProbeReport(tool_warnings)

    matcher = SimpleNamespace(fingerprint_matcher=None)
    monkeypatch.setattr(
        probe_mod,
        "VulnerabilityMatcher",
        SimpleNamespace(
            from_directory=staticmethod(lambda _p: matcher),
            from_snapshot=staticmethod(lambda _p: matcher),
        ),
    )

    client = SimpleNamespace(
        server_info={"name": "test-server"},
        surface=SimpleNamespace(tools=[], prompts=[], resources=[]),
        tools=[],
        prompts=[],
        resources=[],
        instructions="",
        capabilities={},
        connect_and_discover=lambda *a, **k: None,
    )

    monkeypatch.setattr(probe_mod, "StdioTransport", lambda _cmd: SimpleNamespace())
    monkeypatch.setattr(probe_mod, "McpProbeClient", lambda _t: client)

    import mcp_vulnerabilities.cli as cli_pkg

    monkeypatch.setattr(cli_pkg, "McpProbeClient", lambda _t: client, raising=False)

    def _make_fingerprinter(_matcher):
        return SimpleNamespace(scan=lambda _c, _t: report)

    monkeypatch.setattr(probe_mod, "McpFingerprinter", _make_fingerprinter)

    engine = SimpleNamespace(analyze=lambda _target: list(threat_findings))
    monkeypatch.setattr(probe_mod, "ThreatEngine", lambda *a, **k: engine)

    tamper_report = SimpleNamespace(
        status="TAMPERED" if tamper_incidents else "INTEGRITY_VERIFIED",
        incidents=list(tamper_incidents),
    )
    detector = SimpleNamespace(
        verify_server_integrity=lambda _srv, _tools: tamper_report
    )

    import mcp_vulnerabilities.audit.tamper_detector as tamper_mod

    monkeypatch.setattr(tamper_mod, "SupplyChainTamperDetector", lambda _fp: detector)

    args = SimpleNamespace(
        snapshot=str(tmp_path / "missing_snapshot.json.gz"),
        data_dir=str(tmp_path),
        server_command="mcp-test-server",
        server_url=None,
        auth_header=None,
        header=[],
        timeout=1.0,
        surfaces="tools",
        transport="auto",
        format=fmt,
        analyzers="threat",
        fail_on=None,
        verify_signatures=verify_signatures,
        require_sigstore=False,
        sigstore_bundle=None,
        sigstore_target=None,
        expected_oidc_identity=None,
        expected_oidc_issuer=None,
        readiness=False,
        compliance=None,
        fail_on_non_compliant=False,
        allow_lint_warnings=False,
        lint_allowlist=None,
        differential_profiles=None,
    )

    with pytest.raises(SystemExit):
        probe_mod.handle_probe(args)

    return capsys.readouterr().out


def _sarif_affected_tools(sarif: dict[str, Any]) -> list[str]:
    run = sarif["runs"][0]
    props = run.get("properties") or {}
    if "affected_tools" in props:
        return list(props["affected_tools"])
    collected: list[str] = []
    for res in run.get("results", []):
        vals = (res.get("properties") or {}).get("affected_tools")
        if vals:
            collected.extend(vals)
    return collected


def _affected_fixture_data():
    warn_tools = ["tool_warn_b", "tool_shared"] + [
        f"tool_warn_extra_{i}" for i in range(10)
    ]
    tool_warnings = [
        SimpleNamespace(tool_name=name, reason="r", description="d")
        for name in warn_tools
    ]
    tamper_incidents = [
        SimpleNamespace(affected_tools=["tool_tamper_a", "tool_shared"])
    ]
    threat_findings = [_build_threat_finding("tool_threat_c")]
    expected = {
        "tool_tamper_a",
        "tool_shared",
        "tool_warn_b",
        "tool_threat_c",
        *[f"tool_warn_extra_{i}" for i in range(10)],
    }
    return tool_warnings, tamper_incidents, threat_findings, expected


def test_cyclonedx_metadata_version_parity():
    from mcp_vulnerabilities.sbom.cyclonedx import CycloneDxBomBuilder

    bom = CycloneDxBomBuilder().build()
    version = bom["metadata"]["tools"]["components"][0]["version"]
    assert version == mcp_vulnerabilities.__version__
    assert version != "1.0.0"


def test_compliance_sarif_driver_version_parity():
    from mcp_vulnerabilities.sarif import ComplianceSarifReporter

    report = SimpleNamespace(violations=[])
    sarif = ComplianceSarifReporter.generate_compliance_sarif(report)
    version = sarif["runs"][0]["tool"]["driver"]["version"]
    assert version == mcp_vulnerabilities.__version__
    assert version != "1.0.0"


def test_sarif_reporter_base_and_audit_driver_version_parity():
    from mcp_vulnerabilities.audit.reporters import SarifReporter

    base = SarifReporter._create_base_sarif()
    base_version = base["runs"][0]["tool"]["driver"]["version"]
    assert base_version == mcp_vulnerabilities.__version__
    assert base_version != "1.0.0"

    audit_report = SimpleNamespace(findings=[])
    audit_sarif = SarifReporter.generate_audit_sarif(audit_report)
    audit_version = audit_sarif["runs"][0]["tool"]["driver"]["version"]
    assert audit_version == mcp_vulnerabilities.__version__
    assert audit_version != "1.0.0"


def test_scan_binaries_sarif_driver_version_parity(tmp_path, monkeypatch, capsys):
    from mcp_vulnerabilities.analyzers import binary_malware
    from mcp_vulnerabilities.cli.handlers import probe as probe_mod

    scan_report = SimpleNamespace(
        results=[], malicious_count=0, scanned_count=0, errors=[]
    )
    scanner = SimpleNamespace(scan_directory=lambda _d, max_files=None: scan_report)
    monkeypatch.setattr(binary_malware, "BinaryMalwareScanner", lambda **k: scanner)

    args = SimpleNamespace(
        target_dir=str(tmp_path),
        blocklist=None,
        enable_vt=False,
        max_files=10,
        format="sarif",
        fail_on_malware=False,
    )

    with pytest.raises(SystemExit):
        probe_mod.handle_scan_binaries(args)

    out = capsys.readouterr().out
    sarif = json.loads(out)
    version = sarif["runs"][0]["tool"]["driver"]["version"]
    assert version == mcp_vulnerabilities.__version__
    assert version != "1.0"


def test_handle_probe_sarif_driver_version_parity(tmp_path, monkeypatch, capsys):
    out = _run_probe(
        tmp_path,
        monkeypatch,
        capsys,
        fmt="sarif",
        threat_findings=[],
        tool_warnings=[],
        tamper_incidents=[],
        verify_signatures=False,
    )
    sarif = json.loads(out)
    version = sarif["runs"][0]["tool"]["driver"]["version"]
    assert version == mcp_vulnerabilities.__version__
    assert version != "1.0.0"


def test_handle_probe_json_affected_tools(tmp_path, monkeypatch, capsys):
    tool_warnings, tamper_incidents, threat_findings, expected = (
        _affected_fixture_data()
    )
    out = _run_probe(
        tmp_path,
        monkeypatch,
        capsys,
        fmt="json",
        threat_findings=threat_findings,
        tool_warnings=tool_warnings,
        tamper_incidents=tamper_incidents,
        verify_signatures=True,
    )
    payload = json.loads(out)
    assert "affected_tools" in payload
    affected = payload["affected_tools"]
    assert set(affected) == expected
    assert len(affected) == len(expected)


def test_handle_probe_sarif_affected_tools(tmp_path, monkeypatch, capsys):
    tool_warnings, tamper_incidents, threat_findings, expected = (
        _affected_fixture_data()
    )
    out = _run_probe(
        tmp_path,
        monkeypatch,
        capsys,
        fmt="sarif",
        threat_findings=threat_findings,
        tool_warnings=tool_warnings,
        tamper_incidents=tamper_incidents,
        verify_signatures=True,
    )
    sarif = json.loads(out)
    affected = _sarif_affected_tools(sarif)
    assert set(affected) == expected
    assert len(affected) == len(expected)


def test_handle_probe_json_benign_affected_tools_empty(tmp_path, monkeypatch, capsys):
    out = _run_probe(
        tmp_path,
        monkeypatch,
        capsys,
        fmt="json",
        threat_findings=[],
        tool_warnings=[],
        tamper_incidents=[],
        verify_signatures=False,
    )
    payload = json.loads(out)
    assert payload.get("affected_tools") == []


def test_handle_probe_sarif_benign_affected_tools_empty(
    tmp_path, monkeypatch, capsys
):
    out = _run_probe(
        tmp_path,
        monkeypatch,
        capsys,
        fmt="sarif",
        threat_findings=[],
        tool_warnings=[],
        tamper_incidents=[],
        verify_signatures=False,
    )
    sarif = json.loads(out)
    run = sarif["runs"][0]
    assert (run.get("properties") or {}).get("affected_tools") == []


@pytest.mark.parametrize("fmt", ["json", "sarif"])
def test_handle_probe_stdout_clean_when_logging_to_stdout(
    tmp_path, monkeypatch, capsys, fmt
):
    from mcp_vulnerabilities.cli.handlers import probe as probe_mod

    root = logging.getLogger()
    old_level = root.level
    root.setLevel(logging.INFO)

    probe_logger = probe_mod.logger
    old_probe_level = probe_logger.level
    old_propagate = probe_logger.propagate
    probe_logger.setLevel(logging.INFO)
    probe_logger.propagate = True

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(message)s"))
    root.addHandler(handler)

    try:
        out = _run_probe(
            tmp_path,
            monkeypatch,
            capsys,
            fmt=fmt,
            threat_findings=[],
            tool_warnings=[],
            tamper_incidents=[],
            verify_signatures=False,
        )
    finally:
        root.removeHandler(handler)
        root.setLevel(old_level)
        probe_logger.setLevel(old_probe_level)
        probe_logger.propagate = old_propagate

    # stdout must contain only the machine-readable payload
    payload = json.loads(out)
    assert isinstance(payload, dict)
    # any stdout-bound logging handler must be redirected to stderr
    assert handler.stream is sys.stderr


def test_generate_tamper_sarif_affected_tools_deduplicated():
    from mcp_vulnerabilities.audit.reporters import SarifReporter

    incidents = [
        SimpleNamespace(
            incident_type="SHADOW_TOOL_INJECTED",
            severity="HIGH",
            details="shadow",
            affected_tools=["tool_a", "tool_b"],
        ),
        SimpleNamespace(
            incident_type="SCHEMA_TAMPERING",
            severity="HIGH",
            details="tampered",
            affected_tools=["tool_b", "tool_c"],
        ),
    ]
    report = SimpleNamespace(
        status="TAMPERED",
        package_name="pkg",
        version="1.0.0",
        baseline_hash="abc",
        live_hash="def",
        incidents=incidents,
    )

    sarif = SarifReporter.generate_tamper_sarif([report])
    assert sarif["runs"][0]["properties"]["affected_tools"] == [
        "tool_a",
        "tool_b",
        "tool_c",
    ]


def test_generate_tamper_sarif_affected_tools_clean_empty():
    from mcp_vulnerabilities.audit.reporters import SarifReporter

    clean_report = SimpleNamespace(
        status="INTEGRITY_VERIFIED",
        package_name="pkg",
        version="1.0.0",
        baseline_hash="abc",
        live_hash="abc",
        incidents=[],
    )

    sarif = SarifReporter.generate_tamper_sarif([clean_report])
    assert sarif["runs"][0]["properties"]["affected_tools"] == []


def _run_audit(tmp_path, monkeypatch, capsys, fmt, tamper_incidents):
    from mcp_vulnerabilities.audit.matcher import AuditReport
    from mcp_vulnerabilities.cli.handlers import audit as audit_mod
    import mcp_vulnerabilities.cli as cli_pkg
    import mcp_vulnerabilities.audit.tamper_detector as tamper_mod
    import mcp_vulnerabilities.fingerprints.resolver as resolver_mod
    import mcp_vulnerabilities.threat_intel.openssf_malicious as mal_mod

    cfg_file = tmp_path / "cfg.json"
    cfg_file.write_text("{}", encoding="utf-8")

    def _audit_servers(servers, severity_threshold=None):
        return AuditReport(scanned_servers=servers, findings=[])

    matcher = SimpleNamespace(
        fingerprint_matcher=None,
        audit_servers=_audit_servers,
    )
    matcher_ns = SimpleNamespace(
        from_directory=staticmethod(lambda _p: matcher),
        from_snapshot=staticmethod(lambda _p: matcher),
    )

    srv = SimpleNamespace(
        name="srv",
        server_name="srv",
        package_name="pkg",
        version="1.0.0",
        ecosystem="npm",
        declared_tools=[],
        url=None,
        command="npx",
        args=[],
        client_name=None,
        source_file=None,
    )
    parser_ns = SimpleNamespace(parse_file=staticmethod(lambda _p: [srv]))

    monkeypatch.setattr(audit_mod, "VulnerabilityMatcher", matcher_ns)
    monkeypatch.setattr(cli_pkg, "VulnerabilityMatcher", matcher_ns, raising=False)
    monkeypatch.setattr(audit_mod, "ClientConfigParser", parser_ns)
    monkeypatch.setattr(cli_pkg, "ClientConfigParser", parser_ns, raising=False)

    monkeypatch.setattr(
        resolver_mod,
        "FingerprintVersionResolver",
        lambda: SimpleNamespace(enrich_servers=lambda _s: None),
    )
    monkeypatch.setattr(
        mal_mod,
        "OpenSsfMaliciousSync",
        lambda: SimpleNamespace(get_malicious_record=lambda *a, **k: None),
    )

    epss_ns = SimpleNamespace(get_scores=lambda _cves: {})
    monkeypatch.setattr(audit_mod, "EpssClient", lambda: epss_ns)

    tamper_report = SimpleNamespace(
        status="TAMPERED" if tamper_incidents else "INTEGRITY_VERIFIED",
        package_name="pkg",
        version="1.0.0",
        baseline_hash="a",
        live_hash="b",
        incidents=list(tamper_incidents),
        to_dict=lambda: {
            "status": "TAMPERED" if tamper_incidents else "INTEGRITY_VERIFIED",
            "incidents": [],
        },
    )
    detector = SimpleNamespace(
        verify_server_integrity=lambda _srv, _tools: tamper_report
    )
    monkeypatch.setattr(
        tamper_mod, "SupplyChainTamperDetector", lambda _fp: detector
    )

    args = SimpleNamespace(
        config=str(cfg_file),
        client=None,
        format=fmt,
        verify_signatures=bool(tamper_incidents),
        severity_threshold="LOW",
        snapshot=str(tmp_path / "missing.json.gz"),
        data_dir=str(tmp_path),
        package=None,
        custom_config=None,
        all_clients=False,
        audit_global=False,
        live_probe=False,
        save_baseline=None,
        diff_baseline=None,
        fail_on_drift=False,
        detect_collisions=False,
        strict_integrity=False,
    )

    try:
        audit_mod.handle_audit(args)
    except SystemExit:
        pass

    return capsys.readouterr().out


@pytest.mark.parametrize("fmt", ["json", "sarif"])
@pytest.mark.parametrize(
    "tamper_incidents",
    [
        [
            SimpleNamespace(
                incident_type="SHADOW_TOOL_INJECTED",
                severity="HIGH",
                details="shadow",
                affected_tools=["tool_x", "tool_y"],
            )
        ],
        [],
    ],
)
def test_handle_audit_json_and_sarif_affected_tools(
    tmp_path, monkeypatch, capsys, fmt, tamper_incidents
):
    out = _run_audit(tmp_path, monkeypatch, capsys, fmt, tamper_incidents)
    payload = json.loads(out)
    expected = ["tool_x", "tool_y"] if tamper_incidents else []
    if fmt == "json":
        assert payload["affected_tools"] == expected
    else:
        assert payload["runs"][0]["properties"]["affected_tools"] == expected
