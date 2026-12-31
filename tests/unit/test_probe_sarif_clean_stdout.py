"""ATDD red tests: ``handle_probe`` must keep machine-readable stdout clean."""

from __future__ import annotations

import argparse
import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from mcp_vulnerabilities.cli.handlers import probe as probe_module


def _probe_args(tmp_path, fmt: str) -> argparse.Namespace:
    snapshot = tmp_path / "snapshot.json"
    snapshot.write_text("{}", encoding="utf-8")
    return argparse.Namespace(
        snapshot=str(snapshot),
        data_dir=str(tmp_path / "no-data"),
        server_command=None,
        server_url="http://127.0.0.1:27117/mcp",
        auth_header=None,
        header=[],
        surfaces="all",
        timeout=5.0,
        format=fmt,
        verify_signatures=False,
        require_sigstore=False,
        sigstore_bundle=None,
        sigstore_target=None,
        differential_profiles=None,
        analyzers="all",
        allow_lint_warnings=True,
        lint_allowlist=None,
        fail_on=None,
        readiness=True,
        compliance=None,
        fail_on_non_compliant=False,
    )


def _patch_offline_dependencies(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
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

    client = MagicMock()
    client.tools = []
    client.prompts = []
    client.resources = []
    client.server_info = {"name": "mock-server", "version": "1.0.0"}
    client.surface = SimpleNamespace(
        tools=[],
        prompts=[],
        resources=[],
        instructions="",
        capabilities={},
    )
    monkeypatch.setattr(
        probe_module,
        "connect_http_client",
        MagicMock(return_value=client),
    )

    report = MagicMock()
    report.server_name = "mock-server"
    report.server_version = "1.0.0"
    report.findings = []
    report.tool_warnings = []
    report.to_dict.return_value = {"server_name": "mock-server"}
    fingerprinter = MagicMock()
    fingerprinter.scan.return_value = report
    monkeypatch.setattr(
        probe_module, "McpFingerprinter", MagicMock(return_value=fingerprinter)
    )

    threat_engine = MagicMock()
    threat_engine.analyze.return_value = []
    monkeypatch.setattr(
        probe_module, "ThreatEngine", MagicMock(return_value=threat_engine)
    )

    readiness_report = SimpleNamespace(score=100, grade="A", issues=[])
    readiness_linter = MagicMock()
    readiness_linter.lint_schema.return_value = readiness_report
    monkeypatch.setattr(
        probe_module, "ReadinessLinter", MagicMock(return_value=readiness_linter)
    )


def test_handle_probe_sarif_clean_stdout(monkeypatch, tmp_path, capsys) -> None:
    _patch_offline_dependencies(monkeypatch, tmp_path)
    args = _probe_args(tmp_path, "sarif")

    with pytest.raises(SystemExit) as exc:
        probe_module.handle_probe(args)
    assert exc.value.code == 0

    out = capsys.readouterr().out
    assert "HEURISTIC THREAT ANALYSIS" not in out
    assert "PRODUCTION READINESS SCORECARD" not in out
    data = json.loads(out)
    assert data.get("version") == "2.1.0"


def test_handle_probe_json_clean_stdout(monkeypatch, tmp_path, capsys) -> None:
    _patch_offline_dependencies(monkeypatch, tmp_path)
    args = _probe_args(tmp_path, "json")

    with pytest.raises(SystemExit) as exc:
        probe_module.handle_probe(args)
    assert exc.value.code == 0

    out = capsys.readouterr().out
    data = json.loads(out)
    assert isinstance(data, dict)
