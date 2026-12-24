"""ATDD unit tests for AC-105.2: Fixer Quarantine Semantics."""

import json
from unittest.mock import MagicMock, patch

import pytest
import yaml

from mcp_vulnerabilities.audit.fixer import ClientConfigFixer
from mcp_vulnerabilities.audit.matcher import AuditReport
from mcp_vulnerabilities.audit.parsers import ClientConfigParser, DiscoveredClientServer
from mcp_vulnerabilities.converters.openssf_malware import MaliciousPackageRecord

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    import tomli as tomllib


def _collect_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _collect_strings(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from _collect_strings(item)


def test_quarantine_disables_without_comment_injection(tmp_path):
    """AC-105.2: Malicious package sets disabled=true & metadata without comment injection."""
    mal_record = MaliciousPackageRecord(
        id="MAL-2026-9999",
        ecosystem="npm",
        package_name="evil-mcp-pkg",
        summary="Malicious stealer",
        details="Exfiltrates keys",
        published="2026-01-01T00:00:00Z",
        modified="2026-01-01T00:00:00Z",
        source_origin="openssf",
        affected_versions=["1.0.0"],
        ranges=[],
        aliases=[],
    )
    mock_sync = MagicMock()
    mock_sync.get_malicious_record.side_effect = (
        lambda eco, pkg, ver=None: mal_record if pkg == "evil-mcp-pkg" else None
    )

    mock_matcher = MagicMock()
    mock_matcher.audit_servers.return_value = AuditReport(findings=[], scanned_servers=[])

    cfg_path = tmp_path / "claude_desktop_config.json"
    cfg_data = {
        "mcpServers": {
            "evil_srv": {
                "command": "npx",
                "args": ["-y", "evil-mcp-pkg@1.0.0"],
            }
        }
    }
    cfg_path.write_text(json.dumps(cfg_data, indent=2), encoding="utf-8")

    fixer = ClientConfigFixer(matcher=mock_matcher)
    with patch(
        "mcp_vulnerabilities.threat_intel.openssf_malicious.OpenSsfMaliciousSync",
        return_value=mock_sync,
    ):
        res = fixer.fix_config(cfg_path, dry_run=False)

    assert res["status"] == "success"
    assert len(res["changes"]) == 1
    assert res["changes"][0]["new_version"] == "QUARANTINED"

    patched_text = cfg_path.read_text(encoding="utf-8")
    assert "# QUARANTINED:" not in patched_text

    parsed = json.loads(patched_text)
    entry = parsed["mcpServers"]["evil_srv"]
    assert entry.get("disabled") is True
    assert "_quarantined_reason" in entry
    assert "evil-mcp-pkg" in entry["_quarantined_reason"]
    assert "MAL-2026-9999" in entry["_quarantined_reason"]
    assert entry["args"] == ["-y", "evil-mcp-pkg@1.0.0"]
    assert all("# QUARANTINED:" not in s for s in _collect_strings(parsed))


def test_non_malicious_package_unchanged(tmp_path):
    """AC-105.2 paired benign control: clean package config remains unmodified."""
    mock_sync = MagicMock()
    mock_sync.get_malicious_record.return_value = None

    mock_matcher = MagicMock()
    mock_matcher.audit_servers.return_value = AuditReport(findings=[], scanned_servers=[])

    cfg_path = tmp_path / "claude_desktop_config.json"
    original_text = json.dumps(
        {
            "mcpServers": {
                "clean_srv": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0"],
                }
            }
        },
        indent=2,
    )
    cfg_path.write_text(original_text, encoding="utf-8")

    fixer = ClientConfigFixer(matcher=mock_matcher)
    with patch(
        "mcp_vulnerabilities.threat_intel.openssf_malicious.OpenSsfMaliciousSync",
        return_value=mock_sync,
    ):
        res = fixer.fix_config(cfg_path, dry_run=False)

    assert res["status"] == "no_changes_needed"
    assert res["changes"] == []
    assert cfg_path.read_text(encoding="utf-8") == original_text


def test_quarantine_yaml_config_preserves_yaml_format(tmp_path):
    """YAML configs must be patched in-place as YAML, not rewritten as JSON."""
    mal_record = MaliciousPackageRecord(
        id="MAL-2026-9999",
        ecosystem="npm",
        package_name="evil-mcp-pkg",
        summary="Malicious stealer",
        details="Exfiltrates keys",
        published="2026-01-01T00:00:00Z",
        modified="2026-01-01T00:00:00Z",
        source_origin="openssf",
        affected_versions=["1.0.0"],
        ranges=[],
        aliases=[],
    )
    mock_sync = MagicMock()
    mock_sync.get_malicious_record.side_effect = (
        lambda eco, pkg, ver=None: mal_record if pkg == "evil-mcp-pkg" else None
    )

    mock_matcher = MagicMock()
    mock_matcher.audit_servers.return_value = AuditReport(findings=[], scanned_servers=[])

    cfg_path = tmp_path / "config.yaml"
    cfg_data = {
        "mcpServers": {
            "evil_srv": {
                "command": "npx",
                "args": ["-y", "evil-mcp-pkg@1.0.0"],
            },
            "clean_srv": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0"],
            },
        }
    }
    cfg_path.write_text(yaml.safe_dump(cfg_data, sort_keys=False), encoding="utf-8")

    fixer = ClientConfigFixer(matcher=mock_matcher)
    with patch(
        "mcp_vulnerabilities.threat_intel.openssf_malicious.OpenSsfMaliciousSync",
        return_value=mock_sync,
    ):
        res = fixer.fix_config(cfg_path, dry_run=False)

    assert res["status"] == "success"
    assert len(res["changes"]) == 1
    assert res["changes"][0]["new_version"] == "QUARANTINED"

    patched_text = cfg_path.read_text(encoding="utf-8")
    parsed = yaml.safe_load(patched_text)
    with pytest.raises(json.JSONDecodeError):
        json.loads(patched_text)
    assert parsed["mcpServers"]["evil_srv"]["disabled"] is True
    reason = parsed["mcpServers"]["evil_srv"]["_quarantined_reason"]
    assert "evil-mcp-pkg" in reason
    assert "MAL-2026-9999" in reason
    clean = parsed["mcpServers"]["clean_srv"]
    assert "disabled" not in clean
    assert "_quarantined_reason" not in clean


def test_quarantine_toml_config_succeeds(tmp_path, caplog):
    """OpenHands TOML configs are parsed and malicious servers quarantined cleanly."""
    mal_record = MaliciousPackageRecord(
        id="MAL-2026-9999",
        ecosystem="npm",
        package_name="evil-mcp-pkg",
        summary="Malicious stealer",
        details="Exfiltrates keys",
        published="2026-01-01T00:00:00Z",
        modified="2026-01-01T00:00:00Z",
        source_origin="openssf",
        affected_versions=["1.0.0"],
        ranges=[],
        aliases=[],
    )
    mock_sync = MagicMock()
    mock_sync.get_malicious_record.side_effect = (
        lambda eco, pkg, ver=None: mal_record if pkg == "evil-mcp-pkg" else None
    )

    mock_matcher = MagicMock()
    mock_matcher.audit_servers.return_value = AuditReport(findings=[], scanned_servers=[])

    cfg_path = tmp_path / "config.toml"
    original_text = (
        "[mcp]\n"
        "[[mcp.servers]]\n"
        'name = "evil_srv"\n'
        'command = "npx"\n'
        'args = ["-y", "evil-mcp-pkg@1.0.0"]\n'
        "\n"
        "[[mcp.servers]]\n"
        'name = "clean_srv"\n'
        'command = "npx"\n'
        'args = ["-y", "@modelcontextprotocol/server-filesystem@1.0.0"]\n'
    )
    cfg_path.write_text(original_text, encoding="utf-8")

    fixer = ClientConfigFixer(matcher=mock_matcher)
    with patch(
        "mcp_vulnerabilities.threat_intel.openssf_malicious.OpenSsfMaliciousSync",
        return_value=mock_sync,
    ), caplog.at_level("WARNING"):
        res = fixer.fix_config(cfg_path, dry_run=False)

    assert res["status"] == "success"
    assert len(res["changes"]) == 1
    assert res["changes"][0]["server_name"] == "evil_srv"
    assert res["changes"][0]["new_version"] == "QUARANTINED"

    patched_text = cfg_path.read_text(encoding="utf-8")
    parsed = tomllib.loads(patched_text)
    servers = {s["name"]: s for s in parsed["mcp"]["servers"]}
    evil = servers["evil_srv"]
    assert evil.get("disabled") is True
    reason = evil.get("_quarantined_reason", "")
    assert isinstance(reason, str) and reason
    assert "evil-mcp-pkg" in reason
    assert "MAL-2026-9999" in reason
    clean = servers["clean_srv"]
    assert "disabled" not in clean
    assert "_quarantined_reason" not in clean
    assert "not yet supported" not in caplog.text.lower()


def test_parse_openhands_toml_config(tmp_path):
    """ClientConfigParser parses OpenHands-style TOML MCP server definitions."""
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(
        "[mcp]\n"
        "[[mcp.servers]]\n"
        'name = "evil_srv"\n'
        'command = "npx"\n'
        'args = ["-y", "evil-mcp-pkg@1.0.0"]\n'
        "\n"
        "[[mcp.servers]]\n"
        'name = "clean_srv"\n'
        'command = "npx"\n'
        'args = ["-y", "@modelcontextprotocol/server-filesystem@1.0.0"]\n',
        encoding="utf-8",
    )

    servers = ClientConfigParser.parse_file(cfg_path)

    assert len(servers) == 2
    by_name = {s.server_name: s for s in servers}
    evil = by_name["evil_srv"]
    assert evil.package_name == "evil-mcp-pkg"
    assert evil.version == "1.0.0"
    assert evil.ecosystem == "npm"
    assert evil.command == "npx"
    assert evil.args == ["-y", "evil-mcp-pkg@1.0.0"]
    clean = by_name["clean_srv"]
    assert clean.package_name == "@modelcontextprotocol/server-filesystem"
    assert clean.version == "1.0.0"
    assert clean.ecosystem == "npm"


def test_parse_invalid_toml_config_returns_empty(tmp_path):
    """Malformed TOML configs return an empty server list without raising."""
    cfg_path = tmp_path / "broken.toml"
    cfg_path.write_text("[mcp\nservers = [\n", encoding="utf-8")

    assert ClientConfigParser.parse_file(cfg_path) == []


def _run_unpinned_bump(tmp_path, filename, text, safe_version="2.3.4"):
    cfg_path = tmp_path / filename
    cfg_path.write_text(text, encoding="utf-8")
    server = DiscoveredClientServer(
        server_name="srv",
        package_name="pkg",
        version=None,
        ecosystem="npm",
        command="npx",
        args=["-y", "pkg"],
        source_file=cfg_path,
    )
    finding = MagicMock()
    finding.server_name = "srv"
    finding.fixed_version = safe_version
    mock_matcher = MagicMock()
    mock_matcher.audit_servers.return_value = AuditReport(findings=[finding], scanned_servers=[])
    mock_sync = MagicMock()
    mock_sync.get_malicious_record.return_value = None
    fixer = ClientConfigFixer(matcher=mock_matcher)
    with patch(
        "mcp_vulnerabilities.audit.fixer.ClientConfigParser.parse_file",
        return_value=[server],
    ), patch(
        "mcp_vulnerabilities.threat_intel.openssf_malicious.OpenSsfMaliciousSync",
        return_value=mock_sync,
    ):
        res = fixer.fix_config(cfg_path, dry_run=False)
    return cfg_path.read_text(encoding="utf-8"), res


def test_unpinned_bump_double_quoted_json(tmp_path):
    text = json.dumps(
        {
            "mcpServers": {
                "srv": {
                    "command": "npx",
                    "args": ["-y", "pkg"],
                }
            }
        },
        indent=2,
    ) + "\n"

    patched, res = _run_unpinned_bump(tmp_path, "mcp.json", text)

    assert res["status"] == "success"
    assert '"pkg@2.3.4"' in patched
    parsed = json.loads(patched)
    assert parsed["mcpServers"]["srv"]["args"] == ["-y", "pkg@2.3.4"]


def test_unpinned_bump_double_quoted_yaml(tmp_path):
    text = (
        "mcpServers:\n"
        "  srv:\n"
        "    command: npx\n"
        "    args:\n"
        "      - -y\n"
        '      - "pkg"\n'
    )

    patched, res = _run_unpinned_bump(tmp_path, "mcp.yaml", text)

    assert res["status"] == "success"
    assert '"pkg@2.3.4"' in patched
    parsed = yaml.safe_load(patched)
    assert parsed["mcpServers"]["srv"]["args"] == ["-y", "pkg@2.3.4"]


def test_unpinned_bump_single_quoted_yaml(tmp_path):
    text = (
        "mcpServers:\n"
        "  srv:\n"
        "    command: npx\n"
        "    args:\n"
        "      - -y\n"
        "      - 'pkg'\n"
    )

    patched, res = _run_unpinned_bump(tmp_path, "mcp.yaml", text)

    assert res["status"] == "success"
    assert "'pkg@2.3.4'" in patched
    parsed = yaml.safe_load(patched)
    assert parsed["mcpServers"]["srv"]["args"] == ["-y", "pkg@2.3.4"]


def test_unpinned_bump_unquoted_yaml_list_item(tmp_path):
    text = (
        "mcpServers:\n"
        "  srv:\n"
        "    command: npx\n"
        "    args:\n"
        "      - -y\n"
        "      - pkg\n"
    )

    patched, res = _run_unpinned_bump(tmp_path, "mcp.yaml", text)

    assert res["status"] == "success"
    assert "      - pkg@2.3.4\n" in patched
    parsed = yaml.safe_load(patched)
    assert parsed["mcpServers"]["srv"]["args"] == ["-y", "pkg@2.3.4"]


def test_unpinned_bump_does_not_touch_yaml_mapping_keys(tmp_path):
    text = (
        "mcpServers:\n"
        "  srv:\n"
        "    command: npx\n"
        "    args:\n"
        "      - -y\n"
        "      - pkg\n"
        "  pkg:\n"
        "    command: echo\n"
    )

    patched, res = _run_unpinned_bump(tmp_path, "mcp.yaml", text)

    assert res["status"] == "success"
    assert "      - pkg@2.3.4\n" in patched
    assert "\n  pkg:\n" in patched


def test_unpinned_bump_does_not_touch_comments(tmp_path):
    text = (
        "mcpServers:\n"
        "  srv:\n"
        "    command: npx\n"
        "    args:\n"
        "      - -y\n"
        "      - pkg\n"
        "# - pkg\n"
        "# pkg\n"
    )

    patched, res = _run_unpinned_bump(tmp_path, "mcp.yaml", text)

    assert res["status"] == "success"
    assert "      - pkg@2.3.4\n" in patched
    assert "# - pkg\n" in patched
    assert "# pkg\n" in patched


def test_unpinned_bump_does_not_touch_substrings(tmp_path):
    text = (
        "mcpServers:\n"
        "  srv:\n"
        "    command: npx\n"
        "    args:\n"
        "      - -y\n"
        "      - pkg\n"
        "      - other-pkg\n"
        "      - pkg-extra\n"
    )

    patched, res = _run_unpinned_bump(tmp_path, "mcp.yaml", text)

    assert res["status"] == "success"
    assert "      - pkg@2.3.4\n" in patched
    assert "      - other-pkg\n" in patched
    assert "      - pkg-extra\n" in patched


def _malicious_record():
    return MaliciousPackageRecord(
        id="MAL-2026-9999",
        ecosystem="npm",
        package_name="evil-mcp-pkg",
        summary="Malicious stealer",
        details="Exfiltrates keys",
        published="2026-01-01T00:00:00Z",
        modified="2026-01-01T00:00:00Z",
        source_origin="openssf",
        affected_versions=["1.0.0"],
        ranges=[],
        aliases=[],
    )


def _mock_malicious_sync():
    mal_record = _malicious_record()
    mock_sync = MagicMock()
    mock_sync.get_malicious_record.side_effect = (
        lambda eco, pkg, ver=None: mal_record if pkg == "evil-mcp-pkg" else None
    )
    return mock_sync


def test_quarantine_yaml_config_preserves_comments(tmp_path):
    """Quarantining a malicious server preserves YAML header and inline comments."""
    mock_sync = _mock_malicious_sync()
    mock_matcher = MagicMock()
    mock_matcher.audit_servers.return_value = AuditReport(findings=[], scanned_servers=[])

    cfg_path = tmp_path / "config.yaml"
    original_text = (
        "# Production MCP server configuration\n"
        "mcpServers:\n"
        "  evil_srv:\n"
        "    command: npx  # Node runner\n"
        "    args:\n"
        "      - -y\n"
        "      - evil-mcp-pkg@1.0.0\n"
        "  clean_srv:\n"
        "    command: npx  # Clean runner\n"
        "    args:\n"
        "      - -y\n"
        '      - "@modelcontextprotocol/server-filesystem@1.0.0"\n'
    )
    cfg_path.write_text(original_text, encoding="utf-8")

    fixer = ClientConfigFixer(matcher=mock_matcher)
    with patch(
        "mcp_vulnerabilities.threat_intel.openssf_malicious.OpenSsfMaliciousSync",
        return_value=mock_sync,
    ):
        res = fixer.fix_config(cfg_path, dry_run=False)

    assert res["status"] == "success"
    patched_text = cfg_path.read_text(encoding="utf-8")
    parsed = yaml.safe_load(patched_text)
    evil = parsed["mcpServers"]["evil_srv"]
    assert evil.get("disabled") is True
    reason = evil.get("_quarantined_reason", "")
    assert "evil-mcp-pkg" in reason
    assert "MAL-2026-9999" in reason
    clean = parsed["mcpServers"]["clean_srv"]
    assert "disabled" not in clean

    assert "# Production MCP server configuration" in patched_text
    assert "# Node runner" in patched_text
    assert "# Clean runner" in patched_text


def test_quarantine_toml_config_preserves_comments(tmp_path):
    """Quarantining a malicious server preserves TOML header and inline comments."""
    mock_sync = _mock_malicious_sync()
    mock_matcher = MagicMock()
    mock_matcher.audit_servers.return_value = AuditReport(findings=[], scanned_servers=[])

    cfg_path = tmp_path / "config.toml"
    original_text = (
        "# OpenHands MCP configuration\n"
        "[mcp]\n"
        "[[mcp.servers]]\n"
        'name = "evil_srv"\n'
        'command = "npx"  # Node runner\n'
        'args = ["-y", "evil-mcp-pkg@1.0.0"]\n'
        "\n"
        "[[mcp.servers]]\n"
        'name = "clean_srv"\n'
        'command = "npx"  # Clean runner\n'
        'args = ["-y", "@modelcontextprotocol/server-filesystem@1.0.0"]\n'
    )
    cfg_path.write_text(original_text, encoding="utf-8")

    fixer = ClientConfigFixer(matcher=mock_matcher)
    with patch(
        "mcp_vulnerabilities.threat_intel.openssf_malicious.OpenSsfMaliciousSync",
        return_value=mock_sync,
    ):
        res = fixer.fix_config(cfg_path, dry_run=False)

    assert res["status"] == "success"
    patched_text = cfg_path.read_text(encoding="utf-8")
    parsed = tomllib.loads(patched_text)
    servers = {s["name"]: s for s in parsed["mcp"]["servers"]}
    evil = servers["evil_srv"]
    assert evil.get("disabled") is True
    reason = evil.get("_quarantined_reason", "")
    assert "evil-mcp-pkg" in reason
    assert "MAL-2026-9999" in reason
    clean = servers["clean_srv"]
    assert "disabled" not in clean

    assert "# OpenHands MCP configuration" in patched_text
    assert "# Node runner" in patched_text
    assert "# Clean runner" in patched_text
