"""Locked ATDD tests for AC-101.2 (remote config detection + live probing)."""

import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from mcp_vulnerabilities.probe.sandbox_prober import ThreatLevel


def _write_url_only_config(path, url="http://127.0.0.1:27117/mcp"):
    path.write_text(
        json.dumps({"mcpServers": {"remote-srv": {"url": url}}}),
        encoding="utf-8",
    )


def _audit_args(tmp_path, config_path, fmt="table", live_probe=False):
    data_dir = tmp_path / "advisories"
    data_dir.mkdir(exist_ok=True)
    return SimpleNamespace(
        snapshot=str(tmp_path / "vulnerabilities.json.gz"),
        data_dir=str(data_dir),
        package=None,
        custom_config=None,
        client=None,
        all_clients=False,
        audit_global=False,
        config=str(config_path),
        format=fmt,
        severity_threshold=None,
        save_baseline=None,
        diff_baseline=None,
        fail_on_drift=False,
        detect_collisions=False,
        verify_signatures=False,
        strict_integrity=False,
        min_epss=0.0,
        live_probe=live_probe,
    )


def _run_handle_audit(args):
    with patch(
        "mcp_vulnerabilities.cli.handlers.audit.EpssClient"
    ) as epss_cls, patch(
        "mcp_vulnerabilities.fingerprints.resolver.FingerprintVersionResolver"
    ), patch(
        "mcp_vulnerabilities.threat_intel.openssf_malicious.OpenSsfMaliciousSync"
    ) as malicious_cls:
        epss_cls.return_value.get_scores.return_value = {}
        malicious_cls.return_value.get_malicious_record.return_value = None
        from mcp_vulnerabilities.cli.handlers.audit import handle_audit

        with pytest.raises(SystemExit):
            handle_audit(args)


def test_unscanned_remote_and_live_probe(tmp_path, capsys):
    """URL-only remote servers parse with no declared tools, are flagged
    UNSCANNED_REMOTE in the report (never as synthetic findings), and the table
    output surfaces the UNSCANNED_REMOTE state."""
    from mcp_vulnerabilities.audit.matcher import VulnerabilityMatcher
    from mcp_vulnerabilities.audit.parsers import ClientConfigParser

    remote_url = "http://127.0.0.1:27117/mcp"
    config_path = tmp_path / "claude_desktop_config.json"
    _write_url_only_config(config_path, url=remote_url)

    servers = ClientConfigParser.parse_file(config_path)
    assert len(servers) == 1
    server = servers[0]
    assert server.url == remote_url
    assert server.declared_tools == []
    assert not server.command

    matcher = VulnerabilityMatcher(advisories=[])
    report = matcher.audit_servers(servers)
    payload = report.to_dict()
    assert payload["status"] == "UNSCANNED_REMOTE"
    assert payload["unscanned_remote_count"] == 1
    assert all(f.vulnerability_id != "UNSCANNED_REMOTE" for f in report.findings)

    args = _audit_args(tmp_path, config_path, fmt="table")
    _run_handle_audit(args)

    out = capsys.readouterr().out
    assert "[UNSCANNED_REMOTE]" in out


def test_audit_cli_subparsers_accept_live_probe():
    """--live-probe must be accepted by both `audit` and its `audit-config` alias."""
    from mcp_vulnerabilities.cli.parser import create_parser

    parser = create_parser()

    audit_ns = parser.parse_args(["audit", "--live-probe"])
    assert getattr(audit_ns, "live_probe", False) is True

    audit_config_ns = parser.parse_args(["audit-config", "--live-probe"])
    assert getattr(audit_config_ns, "live_probe", False) is True


@patch("mcp_vulnerabilities.cli.handlers.audit.SandboxProber", create=True)
@patch("mcp_vulnerabilities.probe.sandbox_prober.SandboxProber")
def test_live_probe_scans_remote_config(
    mock_source_prober, mock_handler_prober, tmp_path
):
    """--live-probe must invoke the sandbox prober against each remote URL."""
    remote_url = "http://127.0.0.1:27117/mcp"
    config_path = tmp_path / "claude_desktop_config.json"
    _write_url_only_config(config_path, url=remote_url)

    fake_verdict = SimpleNamespace(
        endpoint_url=remote_url,
        driver="subprocess",
        threat_level=ThreatLevel.CLEAN,
        canary_leaked=False,
        canary_details=[],
        dangerous_tools_found=[],
        server_info={"name": "remote-tool"},
        tools_inspected=1,
        duration_sec=0.05,
        remediation_recommendation="Safe to use.",
    )

    mock_source_prober.return_value.execute_probe.return_value = fake_verdict
    mock_handler_prober.return_value.execute_probe.return_value = fake_verdict

    args = _audit_args(tmp_path, config_path, fmt="json", live_probe=True)
    _run_handle_audit(args)

    probe_calls = []
    for mock_prober in (mock_source_prober, mock_handler_prober):
        instance = mock_prober.return_value
        probe_calls.extend(instance.execute_probe.call_args_list)

    assert probe_calls, (
        "Expected --live-probe to invoke SandboxProber.execute_probe for the "
        "remote URL, but it was never called."
    )

    targeted_remote = any(
        remote_url in str(part)
        for call in probe_calls
        for part in list(call.args) + list(call.kwargs.values())
    )
    assert targeted_remote, (
        f"Expected SandboxProber.execute_probe to target {remote_url}, got: "
        f"{probe_calls}"
    )


def test_local_stdio_not_marked_unscanned_remote(tmp_path):
    """A local stdio server (with a command) must never be UNSCANNED_REMOTE."""
    from mcp_vulnerabilities.audit.matcher import VulnerabilityMatcher
    from mcp_vulnerabilities.audit.parsers import ClientConfigParser

    config_path = tmp_path / "claude_desktop_config.json"
    config_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "local-fs": {
                        "command": "npx",
                        "args": ["@modelcontextprotocol/server-filesystem@0.5.0"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    servers = ClientConfigParser.parse_file(config_path)
    assert len(servers) == 1
    server = servers[0]
    assert server.command == "npx"
    assert not server.url

    matcher = VulnerabilityMatcher(advisories=[])
    report = matcher.audit_servers(servers)
    payload = report.to_dict()
    assert payload["unscanned_remote_count"] == 0
    assert payload["status"] != "UNSCANNED_REMOTE"


def test_remote_with_declared_tools_is_not_unscanned(tmp_path):
    """A remote entry that declares tools is already mapped, not UNSCANNED_REMOTE."""
    from mcp_vulnerabilities.audit.matcher import VulnerabilityMatcher
    from mcp_vulnerabilities.audit.parsers import ClientConfigParser

    config_path = tmp_path / "cursor_mcp.json"
    config_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "remote-declared": {
                        "url": "http://127.0.0.1:27117/mcp",
                        "tools": [
                            {"name": "read_file", "description": "Read a file"}
                        ],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    servers = ClientConfigParser.parse_file(config_path)
    assert len(servers) == 1
    server = servers[0]
    assert server.url == "http://127.0.0.1:27117/mcp"
    assert len(server.declared_tools) == 1

    matcher = VulnerabilityMatcher(advisories=[])
    report = matcher.audit_servers(servers)
    payload = report.to_dict()
    assert payload["unscanned_remote_count"] == 0
