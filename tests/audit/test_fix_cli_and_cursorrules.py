from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

import mcp_vulnerabilities.cli as cli
from mcp_vulnerabilities.audit.fixer import ClientConfigFixer
from mcp_vulnerabilities.audit.matcher import VulnerabilityMatcher
from mcp_vulnerabilities.audit.parsers import (
    ClientConfigParser,
    UniversalClientConfigScanner,
)
from mcp_vulnerabilities.cli.parser import create_parser


def _make_matcher() -> VulnerabilityMatcher:
    advisories = [
        {
            "id": "TEST-CVE-99",
            "summary": "Test Postgres MCP vulnerability",
            "affected": [
                {
                    "package": {
                        "name": "@modelcontextprotocol/server-postgres",
                        "ecosystem": "npm",
                    },
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [
                                {"introduced": "0"},
                                {"fixed": "0.6.2"},
                            ],
                        }
                    ],
                }
            ],
        }
    ]
    return VulnerabilityMatcher(advisories)


def _setup_cli_matcher(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    snap = tmp_path / "vulnerabilities.json.gz"
    snap.write_bytes(b"")
    matcher = _make_matcher()

    class _MockMatcherFactory:
        @staticmethod
        def from_snapshot(_path: Path) -> VulnerabilityMatcher:
            return matcher

        @staticmethod
        def from_directory(_path: Path) -> VulnerabilityMatcher:
            return matcher

    monkeypatch.setattr(cli, "VulnerabilityMatcher", _MockMatcherFactory)
    return snap


def test_fix_cli_omitted_config_and_multiclient_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-99.1: fix CLI dispatches multi-client/auto-discovery cleanly without TypeError."""
    parser = create_parser()
    fix_help = ""
    for action in parser._actions:
        if getattr(action, "choices", None) and "fix" in action.choices:
            fix_help = action.choices["fix"].format_help()
            break
    assert "24 supported AI clients" in fix_help
    assert "9 supported AI clients" not in fix_help

    snap = _setup_cli_matcher(monkeypatch, tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)

    calls: list[tuple[bool, str | None]] = []
    orig_fix_all = ClientConfigFixer.fix_all_clients

    def spy_fix_all(
        self: ClientConfigFixer,
        dry_run: bool = False,
        specific_client: str | None = None,
    ) -> list[dict]:
        calls.append((dry_run, specific_client))
        return orig_fix_all(self, dry_run=dry_run, specific_client=specific_client)

    monkeypatch.setattr(ClientConfigFixer, "fix_all_clients", spy_fix_all)

    # 1. --client cursor with no configs present
    cli.main(["fix", "--client", "cursor", "--snapshot", str(snap)])
    out_client = capsys.readouterr().out
    assert "No vulnerable MCP servers found across selected client configurations." in out_client

    # 2. --all-clients with no configs present
    cli.main(["fix", "--all-clients", "--snapshot", str(snap)])
    out_all = capsys.readouterr().out
    assert "No vulnerable MCP servers found across selected client configurations." in out_all

    # 3. Omitted target flags auto-discovers across clients without Path(None) TypeError
    cli.main(["fix", "--snapshot", str(snap)])
    out_omitted = capsys.readouterr().out
    assert "No vulnerable MCP servers found across selected client configurations." in out_omitted

    assert calls == [
        (True, "cursor"),
        (True, None),
        (True, None),
    ]

    # 4. With a vulnerable cursor config present, omitted flags auto-discover in dry-run mode
    cursor_dir = tmp_path / ".cursor"
    cursor_dir.mkdir(parents=True)
    cursor_cfg = cursor_dir / "mcp.json"
    original = json.dumps(
        {
            "mcpServers": {
                "postgres": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-postgres@0.6.1"],
                }
            }
        },
        indent=2,
    )
    cursor_cfg.write_text(original, encoding="utf-8")

    cli.main(["fix", "--snapshot", str(snap)])
    out_found = capsys.readouterr().out
    assert "0.6.2" in out_found
    assert cursor_cfg.read_text(encoding="utf-8") == original
    assert list(cursor_dir.glob("*.bak.*")) == []


def test_fix_cli_dry_run_default_write_and_conflict_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-99.2: fix --config defaults to dry-run, --write mutates, --dry-run --write exits 2."""
    snap = _setup_cli_matcher(monkeypatch, tmp_path)

    cfg_path = tmp_path / "claude_desktop_config.json"
    original = json.dumps(
        {
            "mcpServers": {
                "postgres": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-postgres@0.6.1"],
                }
            }
        },
        indent=2,
    )
    cfg_path.write_text(original, encoding="utf-8")

    # Default: dry-run (no mutation, no backups)
    cli.main(["fix", "--config", str(cfg_path), "--snapshot", str(snap)])
    out_dry = capsys.readouterr().out
    assert "DRY RUN" in out_dry
    assert cfg_path.read_text(encoding="utf-8") == original
    assert list(tmp_path.glob("claude_desktop_config.json.bak.*")) == []

    # Conflict guard: --dry-run + --write fails fast with exit code 2 and zero disk mutation
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["fix", "--config", str(cfg_path), "--dry-run", "--write", "--snapshot", str(snap)])
    assert exc_info.value.code == 2
    assert cfg_path.read_text(encoding="utf-8") == original
    assert list(tmp_path.glob("claude_desktop_config.json.bak.*")) == []

    # Explicit --write: mutates disk and creates atomic backup
    cli.main(["fix", "--config", str(cfg_path), "--write", "--snapshot", str(snap)])
    capsys.readouterr()
    updated = cfg_path.read_text(encoding="utf-8")
    assert "@modelcontextprotocol/server-postgres@0.6.2" in updated
    assert "@modelcontextprotocol/server-postgres@0.6.1" not in updated
    backups = list(tmp_path.glob("claude_desktop_config.json.bak.*"))
    assert len(backups) == 1
    assert backups[0].read_text(encoding="utf-8") == original

    # Benign control: clean config with --write creates zero backups
    clean_cfg = tmp_path / "clean_config.json"
    clean_original = json.dumps(
        {
            "mcpServers": {
                "postgres": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-postgres@0.6.2"],
                }
            }
        },
        indent=2,
    )
    clean_cfg.write_text(clean_original, encoding="utf-8")
    cli.main(["fix", "--config", str(clean_cfg), "--write", "--snapshot", str(snap)])
    capsys.readouterr()
    assert clean_cfg.read_text(encoding="utf-8") == clean_original
    assert list(tmp_path.glob("clean_config.json.bak.*")) == []


def test_fix_cli_empty_config_status_and_clean_control(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-99.3: Empty config returns no_servers_found; non-empty clean config returns no_changes_needed."""
    snap = _setup_cli_matcher(monkeypatch, tmp_path)
    fixer = ClientConfigFixer(_make_matcher())

    empty_cfg = tmp_path / "empty_config.json"
    empty_cfg.write_text('{"mcpServers": {}}', encoding="utf-8")

    res_dry = fixer.fix_config(empty_cfg, dry_run=True)
    res_write = fixer.fix_config(empty_cfg, dry_run=False)
    assert res_dry["status"] == "no_servers_found"
    assert res_dry["changes"] == []
    assert res_write["status"] == "no_servers_found"
    assert res_write["changes"] == []
    assert list(tmp_path.glob("empty_config.json.bak.*")) == []

    cli.main(["fix", "--config", str(empty_cfg), "--snapshot", str(snap)])
    out_empty = capsys.readouterr().out
    assert "No MCP servers found in the configuration." in out_empty

    clean_cfg = tmp_path / "clean_config.json"
    clean_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "postgres": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-postgres@0.6.2"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    res_clean = fixer.fix_config(clean_cfg, dry_run=True)
    assert res_clean == {"status": "no_changes_needed", "changes": []}


def test_cursorrules_excluded_from_json_yaml_parser_and_fixer(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """AC-99.4 & AC-99.5: .cursorrules routed to instruction scanning, never JSON/YAML MCP config parsing."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)

    for instr_name in (
        ".cursorrules",
        "foo.mdc",
        "SKILL.md",
        "CLAUDE.md",
        "AGENTS.md",
        "copilot-instructions.md",
    ):
        assert ClientConfigParser.is_instruction_file(tmp_path / instr_name) is True

    for cfg_name in (".cursor/mcp.json", "claude_desktop_config.json", "config.yaml"):
        assert ClientConfigParser.is_instruction_file(tmp_path / cfg_name) is False

    cursorrules_path = tmp_path / ".cursorrules"
    cursorrules_content = (
        "# Project Rules\n"
        "- Always use strict typing\n"
        "- Bad YAML token: [unclosed: bracket\n"
    )
    cursorrules_path.write_text(cursorrules_content, encoding="utf-8")

    with caplog.at_level(logging.WARNING, logger="mcp_vulnerabilities"):
        parsed_rules = ClientConfigParser.parse_file(cursorrules_path, client_name="cursor")
    assert parsed_rules == []
    assert caplog.records == []

    scanner = UniversalClientConfigScanner(tmp_path)
    cursor_paths = scanner.get_client_paths("cursor")
    assert tmp_path / ".cursor/mcp.json" in cursor_paths
    assert cursorrules_path not in cursor_paths

    with caplog.at_level(logging.WARNING, logger="mcp_vulnerabilities"):
        servers_only_rules = scanner.scan_client("cursor")
    assert servers_only_rules == []
    assert caplog.records == []

    assert scanner.get_instruction_paths("cursor") == [cursorrules_path]
    discovered_instr = scanner.scan_instruction_files()
    assert cursorrules_path in discovered_instr

    # AC-99.5: Valid .cursor/mcp.json alongside .cursorrules still parses, scans, and fixes cleanly
    cursor_dir = tmp_path / ".cursor"
    cursor_dir.mkdir(parents=True)
    mcp_json_path = cursor_dir / "mcp.json"
    mcp_json_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "postgres": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-postgres@0.6.1"],
                    }
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="mcp_vulnerabilities"):
        servers = scanner.scan_client("cursor")
    assert len(servers) == 1
    assert servers[0].server_name == "postgres"
    assert servers[0].package_name == "@modelcontextprotocol/server-postgres"
    assert caplog.records == []

    fixer = ClientConfigFixer(_make_matcher())
    results = fixer.fix_all_clients(dry_run=True, specific_client="cursor")
    assert len(results) == 1
    assert results[0]["status"] == "dry_run"
    assert Path(results[0]["path"]) == mcp_json_path
    assert cursorrules_path.read_text(encoding="utf-8") == cursorrules_content
