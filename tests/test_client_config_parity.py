"""ATDD acceptance contract for Task 171: 15-client MCP config parity and npx cache scanning."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from mcp_vulnerabilities.audit.parsers import (
    ClientConfigParser,
    DiscoveredClientServer,
    UniversalClientConfigScanner,
)
from mcp_vulnerabilities.cli.handlers import audit as audit_handler


def _write_json(path: Path, payload: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _std_mcp_payload(server_name: str, pkg: str) -> dict:
    return {
        "mcpServers": {
            server_name: {
                "command": "npx",
                "args": ["-y", pkg],
            }
        }
    }


def _setup_platform_env(
    monkeypatch: pytest.MonkeyPatch,
    platform: str,
    home_dir: Path,
    cwd_dir: Path,
    appdata_dir: Path,
    localappdata_dir: Path,
) -> None:
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home_dir))
    monkeypatch.chdir(cwd_dir)
    if platform == "win32":
        monkeypatch.setenv("APPDATA", str(appdata_dir))
        monkeypatch.setenv("LOCALAPPDATA", str(localappdata_dir))
    else:
        monkeypatch.delenv("APPDATA", raising=False)
        monkeypatch.delenv("LOCALAPPDATA", raising=False)


# ---------------------------------------------------------------------------
# 1. 15-Client Cross-Platform Path & Scan Parity (darwin / linux / win32)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("platform", ["darwin", "linux", "win32"])
def test_15_clients_cross_platform_paths_and_scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    platform: str,
) -> None:
    """All 15 core clients resolve canonical OS paths and discover configs on scan_client."""
    home_dir = tmp_path / "home"
    cwd_dir = tmp_path / "workspace"
    appdata_dir = tmp_path / "appdata"
    localappdata_dir = tmp_path / "localappdata"
    for d in (home_dir, cwd_dir, appdata_dir, localappdata_dir):
        d.mkdir(parents=True, exist_ok=True)

    _setup_platform_env(monkeypatch, platform, home_dir, cwd_dir, appdata_dir, localappdata_dir)

    # Expected canonical paths per client on the target platform
    if platform == "darwin":
        claude_desktop_path = home_dir / "Library/Application Support/Claude/claude_desktop_config.json"
        zed_path = home_dir / ".config/zed/settings.json"
        cline_path = (
            home_dir
            / "Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"
        )
        roo_path = (
            home_dir
            / "Library/Application Support/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/cline_mcp_settings.json"
        )
        goose_path = home_dir / ".config/goose/config.yaml"
        vscode_global_path = (
            home_dir / "Library/Application Support/Code/User/globalStorage/github.copilot/mcp.json"
        )
    elif platform == "linux":
        claude_desktop_path = home_dir / ".config/claude-desktop/config.json"
        zed_path = home_dir / ".config/zed/settings.json"
        cline_path = (
            home_dir
            / ".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"
        )
        roo_path = (
            home_dir
            / ".config/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/cline_mcp_settings.json"
        )
        goose_path = home_dir / ".config/goose/config.yaml"
        vscode_global_path = (
            home_dir / ".config/Code/User/globalStorage/github.copilot/mcp.json"
        )
    else:  # win32
        claude_desktop_path = appdata_dir / "Claude/claude_desktop_config.json"
        zed_path = localappdata_dir / "Zed/settings.json"
        cline_path = (
            appdata_dir
            / "Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"
        )
        roo_path = (
            appdata_dir
            / "Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/cline_mcp_settings.json"
        )
        goose_path = localappdata_dir / "goose/config.yaml"
        vscode_global_path = (
            appdata_dir / "Code/User/globalStorage/github.copilot/mcp.json"
        )

    expected_cases: list[tuple[str, Path, dict | str]] = [
        ("claude_desktop", claude_desktop_path, _std_mcp_payload("cd_srv", "@mcp/cd@1.0.0")),
        ("claude_code", home_dir / ".claude.json", _std_mcp_payload("cc_home", "@mcp/cc-home@1.0.0")),
        ("claude_code", cwd_dir / ".mcp.json", _std_mcp_payload("cc_cwd", "@mcp/cc-cwd@1.0.0")),
        ("cursor", home_dir / ".cursor/mcp.json", _std_mcp_payload("cur_home", "@mcp/cur-home@1.0.0")),
        ("cursor", cwd_dir / ".cursor/mcp.json", _std_mcp_payload("cur_cwd", "@mcp/cur-cwd@1.0.0")),
        ("windsurf", home_dir / ".codeium/windsurf/mcp_config.json", _std_mcp_payload("ws_srv", "@mcp/ws@1.0.0")),
        (
            "zed",
            zed_path,
            {
                "context_servers": {
                    "zed_srv": {
                        "command": {"path": "npx", "args": ["-y", "@mcp/zed@1.0.0"]}
                    }
                }
            },
        ),
        ("cline", cline_path, _std_mcp_payload("cline_srv", "@mcp/cline@1.0.0")),
        ("roo_code", roo_path, _std_mcp_payload("roo_srv", "@mcp/roo@1.0.0")),
        (
            "goose",
            goose_path,
            "extensions:\n  goose_srv:\n    cmd: npx\n    args: ['-y', '@mcp/goose@1.0.0']\n",
        ),
        ("continue", home_dir / ".continue/config.json", _std_mcp_payload("cont_srv", "@mcp/continue@1.0.0")),
        ("jetbrains_junie", cwd_dir / ".idea/mcp.json", _std_mcp_payload("junie_srv", "@mcp/junie@1.0.0")),
        ("vscode", vscode_global_path, {"servers": {"vscode_srv": {"command": "npx", "args": ["-y", "@mcp/vscode@1.0.0"]}}}),
        ("antigravity", home_dir / ".gemini/config/mcp_config.json", _std_mcp_payload("agy_srv", "@mcp/agy@1.0.0")),
        ("openhands", home_dir / ".openhands/mcp.json", _std_mcp_payload("oh_srv", "@mcp/oh@1.0.0")),
        ("trae", home_dir / ".trae/mcp.json", _std_mcp_payload("trae_srv", "@mcp/trae@1.0.0")),
        ("lm_studio", home_dir / ".lmstudio/mcp.json", _std_mcp_payload("lms_srv", "@mcp/lms@1.0.0")),
    ]

    for _, cfg_path, content in expected_cases:
        if isinstance(content, str):
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            cfg_path.write_text(content, encoding="utf-8")
        else:
            _write_json(cfg_path, content)

    scanner = UniversalClientConfigScanner(root=home_dir)

    for client_name, expected_path, _ in expected_cases:
        paths = scanner.get_client_paths(client_name)
        assert expected_path in paths, (
            f"[{platform}] {client_name} missing canonical path {expected_path} in {paths}"
        )
        discovered = scanner.scan_client(client_name)
        discovered_sources = {s.source_file for s in discovered}
        assert expected_path in discovered_sources, (
            f"[{platform}] {client_name} failed to scan {expected_path}; got {discovered_sources}"
        )
        assert all(s.client_name == client_name for s in discovered)


def test_legacy_fallback_paths_remain_discoverable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Legacy paths for antigravity, lm_studio, jetbrains_junie, and vscode .vscode/mcp.json remain supported."""
    home_dir = tmp_path / "home"
    cwd_dir = tmp_path / "workspace"
    home_dir.mkdir()
    cwd_dir.mkdir()
    _setup_platform_env(monkeypatch, "darwin", home_dir, cwd_dir, tmp_path / "app", tmp_path / "local")

    legacy_cases = [
        ("antigravity", home_dir / ".gemini/antigravity/mcp_config.json", _std_mcp_payload("agy_legacy", "@mcp/agy-old@1.0.0")),
        ("lm_studio", home_dir / ".cache/lm-studio/mcp/config.json", _std_mcp_payload("lms_legacy", "@mcp/lms-old@1.0.0")),
        ("jetbrains_junie", home_dir / "Library/Application Support/JetBrains/Junie/mcp.json", _std_mcp_payload("junie_legacy", "@mcp/junie-old@1.0.0")),
        ("vscode", home_dir / ".vscode/mcp.json", {"servers": {"vs_local": {"command": "npx", "args": ["-y", "@mcp/vs-local@1.0.0"]}}}),
    ]

    for _, path, payload in legacy_cases:
        _write_json(path, payload)

    scanner = UniversalClientConfigScanner(root=home_dir)
    for client_name, expected_path, _ in legacy_cases:
        assert expected_path in scanner.get_client_paths(client_name)
        discovered = scanner.scan_client(client_name)
        assert expected_path in {s.source_file for s in discovered}


# ---------------------------------------------------------------------------
# 2. ClientConfigParser.get_standard_config_paths() Parity
# ---------------------------------------------------------------------------


def test_get_standard_config_paths_linux_parity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """get_standard_config_paths() discovers canonical Linux paths including claude-desktop, antigravity, lmstudio."""
    home_dir = tmp_path / "home"
    cwd_dir = tmp_path / "workspace"
    home_dir.mkdir()
    cwd_dir.mkdir()
    _setup_platform_env(monkeypatch, "linux", home_dir, cwd_dir, tmp_path / "app", tmp_path / "local")

    expected_existing = [
        home_dir / ".config/claude-desktop/config.json",
        home_dir / ".claude.json",
        home_dir / ".cursor/mcp.json",
        home_dir / ".codeium/windsurf/mcp_config.json",
        home_dir / ".config/zed/settings.json",
        home_dir / ".continue/config.json",
        home_dir / ".gemini/config/mcp_config.json",
        home_dir / ".openhands/mcp.json",
        home_dir / ".trae/mcp.json",
        home_dir / ".lmstudio/mcp.json",
    ]
    for path in expected_existing:
        _write_json(path, {})

    found = ClientConfigParser.get_standard_config_paths()
    for path in expected_existing:
        assert path in found, f"Expected {path} in get_standard_config_paths(), got {found}"

    # Non-existent files must not be returned
    assert (home_dir / ".config/goose/config.yaml") not in found


def test_get_standard_config_paths_windows_parity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """get_standard_config_paths() discovers Windows APPDATA/LOCALAPPDATA config paths."""
    home_dir = tmp_path / "home"
    cwd_dir = tmp_path / "workspace"
    appdata_dir = tmp_path / "appdata"
    localappdata_dir = tmp_path / "localappdata"
    for d in (home_dir, cwd_dir, appdata_dir, localappdata_dir):
        d.mkdir()
    _setup_platform_env(monkeypatch, "win32", home_dir, cwd_dir, appdata_dir, localappdata_dir)

    expected_win = [
        appdata_dir / "Claude/claude_desktop_config.json",
        localappdata_dir / "Zed/settings.json",
        appdata_dir / "Code/User/globalStorage/github.copilot/mcp.json",
        localappdata_dir / "goose/config.yaml",
    ]
    for path in expected_win:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")

    found = ClientConfigParser.get_standard_config_paths()
    for path in expected_win:
        assert path in found, f"Expected Windows path {path} in get_standard_config_paths(), got {found}"


# ---------------------------------------------------------------------------
# 3. Claude Code `projects.<project>.mcpServers` Parsing
# ---------------------------------------------------------------------------


def test_parse_claude_code_projects_standalone(tmp_path: Path) -> None:
    """Claude Code config with only projects.<project>.mcpServers discovers all per-project servers."""
    cfg = _write_json(
        tmp_path / ".claude.json",
        {
            "projects": {
                "/Users/dev/app-a": {
                    "mcpServers": {
                        "postgres": {
                            "command": "npx",
                            "args": ["-y", "@modelcontextprotocol/server-postgres@0.6.2"],
                        }
                    }
                },
                "/Users/dev/app-b": {
                    "mcpServers": {
                        "postgres": {
                            "command": "uvx",
                            "args": ["mcp-server-git==0.1.0"],
                        }
                    }
                },
            }
        },
    )

    servers = ClientConfigParser.parse_file(cfg, client_name="claude_code")
    assert len(servers) == 2

    by_pkg = {s.package_name: s for s in servers}
    assert "@modelcontextprotocol/server-postgres" in by_pkg
    assert by_pkg["@modelcontextprotocol/server-postgres"].version == "0.6.2"
    assert by_pkg["@modelcontextprotocol/server-postgres"].ecosystem == "npm"
    assert "postgres" in by_pkg["@modelcontextprotocol/server-postgres"].server_name

    assert "mcp-server-git" in by_pkg
    assert by_pkg["mcp-server-git"].version == "0.1.0"
    assert by_pkg["mcp-server-git"].ecosystem == "PyPI"


def test_parse_claude_code_top_level_and_projects_combined(tmp_path: Path) -> None:
    """Claude Code config with both top-level mcpServers and projects.<proj>.mcpServers discovers both."""
    cfg = _write_json(
        tmp_path / ".claude.json",
        {
            "mcpServers": {
                "global_fs": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.0"],
                }
            },
            "projects": {
                "/Users/dev/repo": {
                    "allowedTools": ["Bash"],
                    "mcpServers": {
                        "proj_sqlite": {
                            "command": "uvx",
                            "args": ["mcp-server-sqlite==0.2.0"],
                        }
                    },
                }
            },
        },
    )

    servers = ClientConfigParser.parse_file(cfg, client_name="claude_code")
    assert len(servers) == 2
    packages = {s.package_name: s for s in servers}
    assert "@modelcontextprotocol/server-filesystem" in packages
    assert packages["@modelcontextprotocol/server-filesystem"].version == "0.6.0"
    assert "mcp-server-sqlite" in packages
    assert packages["mcp-server-sqlite"].version == "0.2.0"


# ---------------------------------------------------------------------------
# 4. Goose `extensions.<name>.{cmd, args, envs, uri}` Mapping & Redaction
# ---------------------------------------------------------------------------


def test_parse_goose_extensions_envs_and_uri(tmp_path: Path) -> None:
    """Goose extensions map cmd->command, envs->env (with redaction), and uri->url + transport."""
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        """
extensions:
  stdio_ext:
    cmd: npx
    args:
      - "-y"
      - "@modelcontextprotocol/server-github@0.5.0"
    envs:
      GITHUB_PERSONAL_ACCESS_TOKEN: "ghp_supersecret12345"
      DATABASE_URL: "postgres://user:secretpw@db.internal/app"
      LOG_LEVEL: "info"
  sse_ext:
    uri: "https://mcp.example.com/sse"
    envs:
      API_KEY: "secret-api-key"
      REGION: "us-east-1"
  http_ext:
    uri: "https://mcp.example.com/mcp"
""",
        encoding="utf-8",
    )

    servers = ClientConfigParser.parse_file(cfg, client_name="goose")
    by_name = {s.server_name: s for s in servers}

    assert set(by_name.keys()) == {"stdio_ext", "sse_ext", "http_ext"}

    stdio = by_name["stdio_ext"]
    assert stdio.command == "npx"
    assert stdio.package_name == "@modelcontextprotocol/server-github"
    assert stdio.version == "0.5.0"
    assert stdio.ecosystem == "npm"
    assert stdio.env["GITHUB_PERSONAL_ACCESS_TOKEN"] == "***REDACTED***"
    assert stdio.env["DATABASE_URL"] == "***REDACTED***"
    assert stdio.env["LOG_LEVEL"] == "info"

    sse = by_name["sse_ext"]
    assert sse.url == "https://mcp.example.com/sse"
    assert sse.transport == "sse"
    assert sse.env["API_KEY"] == "***REDACTED***"
    assert sse.env["REGION"] == "us-east-1"

    http = by_name["http_ext"]
    assert http.url == "https://mcp.example.com/mcp"
    assert http.transport == "streamable-http"


# ---------------------------------------------------------------------------
# 5. Zed `context_servers` and VS Code `servers` / `mcpServers` Variants
# ---------------------------------------------------------------------------


def test_parse_zed_context_servers_command_dict(tmp_path: Path) -> None:
    """Zed context_servers extracts nested command.{path, args, env} and redacts secrets."""
    cfg = _write_json(
        tmp_path / "settings.json",
        {
            "context_servers": {
                "sqlite_ctx": {
                    "command": {
                        "path": "uvx",
                        "args": ["mcp-server-sqlite==0.2.0"],
                        "env": {
                            "AUTH_TOKEN": "tok-secret-99",
                            "SQLITE_MODE": "ro",
                        },
                    }
                }
            }
        },
    )

    servers = ClientConfigParser.parse_file(cfg, client_name="zed")
    assert len(servers) == 1
    srv = servers[0]
    assert srv.server_name == "sqlite_ctx"
    assert srv.command == "uvx"
    assert srv.args == ["mcp-server-sqlite==0.2.0"]
    assert srv.package_name == "mcp-server-sqlite"
    assert srv.version == "0.2.0"
    assert srv.ecosystem == "PyPI"
    assert srv.env["AUTH_TOKEN"] == "***REDACTED***"
    assert srv.env["SQLITE_MODE"] == "ro"


def test_parse_vscode_servers_and_mcpservers_variants(tmp_path: Path) -> None:
    """VS Code supports servers dict, servers list, command dict, and mcpServers dict."""
    # Variant A: servers dict with string command and nested command dict
    cfg_dict = _write_json(
        tmp_path / "vscode_dict.json",
        {
            "servers": {
                "str_cmd": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-memory@1.0.0"],
                },
                "dict_cmd": {
                    "command": {
                        "command": "uvx",
                        "args": ["mcp-server-fetch==0.1.0"],
                        "env": {"API_SECRET": "shh", "MODE": "fast"},
                    }
                },
            }
        },
    )
    servers_a = ClientConfigParser.parse_file(cfg_dict, client_name="vscode")
    by_a = {s.server_name: s for s in servers_a}
    assert by_a["str_cmd"].package_name == "@modelcontextprotocol/server-memory"
    assert by_a["str_cmd"].version == "1.0.0"
    assert by_a["dict_cmd"].command == "uvx"
    assert by_a["dict_cmd"].package_name == "mcp-server-fetch"
    assert by_a["dict_cmd"].version == "0.1.0"
    assert by_a["dict_cmd"].env["API_SECRET"] == "***REDACTED***"
    assert by_a["dict_cmd"].env["MODE"] == "fast"

    # Variant B: servers as list
    cfg_list = _write_json(
        tmp_path / "vscode_list.json",
        {
            "servers": [
                {
                    "name": "list_srv",
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-brave-search@0.2.0"],
                }
            ]
        },
    )
    servers_b = ClientConfigParser.parse_file(cfg_list, client_name="vscode")
    assert len(servers_b) == 1
    assert servers_b[0].server_name == "list_srv"
    assert servers_b[0].package_name == "@modelcontextprotocol/server-brave-search"
    assert servers_b[0].version == "0.2.0"

    # Variant C: mcpServers dict
    cfg_mcp = _write_json(
        tmp_path / "vscode_mcp.json",
        {
            "mcpServers": {
                "mcp_srv": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.0"],
                }
            }
        },
    )
    servers_c = ClientConfigParser.parse_file(cfg_mcp, client_name="vscode")
    assert len(servers_c) == 1
    assert servers_c[0].server_name == "mcp_srv"
    assert servers_c[0].package_name == "@modelcontextprotocol/server-filesystem"


# ---------------------------------------------------------------------------
# 6. UniversalClientConfigScanner.scan_global() + npx Cache Scanning
# ---------------------------------------------------------------------------


def test_scan_global_discovers_both_npm_global_and_npx_cache_mocked(tmp_path: Path) -> None:
    """scan_global() invokes and combines both scan_global_npm() and scan_npx_cache()."""
    scanner = UniversalClientConfigScanner(root=tmp_path)
    scanner.global_scanner = MagicMock()
    scanner.global_scanner.scan_global_npm.return_value = [
        {
            "client": "npm-global",
            "name": "@modelcontextprotocol/server-memory",
            "command": "mcp-server-memory",
            "args": [],
            "source": "/usr/local/lib/node_modules/@modelcontextprotocol/server-memory/package.json",
            "version": "1.0.0",
        }
    ]
    scanner.global_scanner.scan_npx_cache.return_value = [
        {
            "client": "npx-cache",
            "name": "@modelcontextprotocol/server-filesystem",
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-filesystem"],
            "source": "/home/user/.npm/_npx/abc123/node_modules/@modelcontextprotocol/server-filesystem/package.json",
            "version": "0.6.2",
        }
    ]

    results = scanner.scan_global()
    scanner.global_scanner.scan_global_npm.assert_called_once()
    scanner.global_scanner.scan_npx_cache.assert_called_once()

    by_pkg = {s.package_name: s for s in results}
    assert "@modelcontextprotocol/server-memory" in by_pkg
    assert by_pkg["@modelcontextprotocol/server-memory"].client_name == "global_npm"
    assert by_pkg["@modelcontextprotocol/server-memory"].version == "1.0.0"
    assert by_pkg["@modelcontextprotocol/server-memory"].ecosystem == "npm"

    assert "@modelcontextprotocol/server-filesystem" in by_pkg
    assert by_pkg["@modelcontextprotocol/server-filesystem"].client_name == "npx_cache"
    assert by_pkg["@modelcontextprotocol/server-filesystem"].version == "0.6.2"
    assert by_pkg["@modelcontextprotocol/server-filesystem"].ecosystem == "npm"
    assert isinstance(by_pkg["@modelcontextprotocol/server-filesystem"], DiscoveredClientServer)


def test_scan_global_resilient_when_one_scanner_raises(tmp_path: Path) -> None:
    """Failure in scan_global_npm() does not prevent scan_npx_cache() results from returning."""
    scanner = UniversalClientConfigScanner(root=tmp_path)
    scanner.global_scanner = MagicMock()
    scanner.global_scanner.scan_global_npm.side_effect = RuntimeError("npm dir unreadable")
    scanner.global_scanner.scan_npx_cache.return_value = [
        {
            "client": "npx-cache",
            "name": "mcp-cached-pkg",
            "command": "npx",
            "args": ["-y", "mcp-cached-pkg"],
            "source": "/home/user/.npm/_npx/def456/node_modules/mcp-cached-pkg/package.json",
            "version": "2.1.0",
        }
    ]

    results = scanner.scan_global()
    assert len(results) == 1
    assert results[0].package_name == "mcp-cached-pkg"
    assert results[0].client_name == "npx_cache"


def test_scan_global_real_posix_npx_cache_fixture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """scan_global() discovers real ~/.npm/_npx/<hash>/node_modules/... packages on POSIX."""
    home_dir = tmp_path / "home"
    cwd_dir = tmp_path / "workspace"
    home_dir.mkdir()
    cwd_dir.mkdir()
    _setup_platform_env(monkeypatch, "linux", home_dir, cwd_dir, tmp_path / "app", tmp_path / "local")

    scoped_pkg = _write_json(
        home_dir / ".npm/_npx/deadbeef1234/node_modules/@modelcontextprotocol/server-github/package.json",
        {
            "name": "@modelcontextprotocol/server-github",
            "version": "0.5.1",
            "dependencies": {"@modelcontextprotocol/sdk": "^1.0.0"},
        },
    )
    unscoped_pkg = _write_json(
        home_dir / ".npm/_npx/cafebabe5678/node_modules/mcp-server-custom/package.json",
        {
            "name": "mcp-server-custom",
            "version": "1.2.3",
            "keywords": ["mcp-server"],
        },
    )

    scanner = UniversalClientConfigScanner(root=home_dir)
    monkeypatch.setattr(scanner.global_scanner, "scan_global_npm", lambda: [])

    results = scanner.scan_global()
    by_pkg = {s.package_name: s for s in results}

    assert "@modelcontextprotocol/server-github" in by_pkg
    assert by_pkg["@modelcontextprotocol/server-github"].version == "0.5.1"
    assert by_pkg["@modelcontextprotocol/server-github"].client_name == "npx_cache"
    assert by_pkg["@modelcontextprotocol/server-github"].source_file == scoped_pkg

    assert "mcp-server-custom" in by_pkg
    assert by_pkg["mcp-server-custom"].version == "1.2.3"
    assert by_pkg["mcp-server-custom"].client_name == "npx_cache"
    assert by_pkg["mcp-server-custom"].source_file == unscoped_pkg


def test_scan_global_real_windows_npx_cache_fixture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """scan_global() discovers real %LOCALAPPDATA%\\npm-cache\\_npx\\... packages on Windows."""
    home_dir = tmp_path / "home"
    cwd_dir = tmp_path / "workspace"
    appdata_dir = tmp_path / "appdata"
    localappdata_dir = tmp_path / "localappdata"
    for d in (home_dir, cwd_dir, appdata_dir, localappdata_dir):
        d.mkdir()
    _setup_platform_env(monkeypatch, "win32", home_dir, cwd_dir, appdata_dir, localappdata_dir)

    win_pkg = _write_json(
        localappdata_dir / "npm-cache/_npx/winhash01/node_modules/@modelcontextprotocol/server-slack/package.json",
        {
            "name": "@modelcontextprotocol/server-slack",
            "version": "0.8.0",
            "dependencies": {"@modelcontextprotocol/sdk": "^1.0.0"},
        },
    )

    scanner = UniversalClientConfigScanner(root=home_dir)
    monkeypatch.setattr(scanner.global_scanner, "scan_global_npm", lambda: [])

    results = scanner.scan_global()
    by_pkg = {s.package_name: s for s in results}

    assert "@modelcontextprotocol/server-slack" in by_pkg
    assert by_pkg["@modelcontextprotocol/server-slack"].version == "0.8.0"
    assert by_pkg["@modelcontextprotocol/server-slack"].client_name == "npx_cache"
    assert by_pkg["@modelcontextprotocol/server-slack"].source_file == win_pkg


# ---------------------------------------------------------------------------
# 7. Preservation of All 9 Extra Clients
# ---------------------------------------------------------------------------


EXTRA_9_CLIENTS = (
    ("librechat", ".librechat/librechat.yaml"),
    ("openwebui", ".openwebui/config.json"),
    ("copilot_cli", ".config/github-copilot/mcp.json"),
    ("typingmind", "Library/Application Support/TypingMind/mcp.json"),
    ("chatbox", "Library/Application Support/chatbox/mcp.json"),
    ("bolt", ".bolt/mcp.json"),
    ("jan", "Library/Application Support/jan/mcp.json"),
    ("enso", ".enso/mcp.json"),
    ("sourcegraph_cody", "Library/Application Support/Code/User/globalStorage/sourcegraph.cody-ai/mcp.json"),
)


def test_extra_9_clients_preserved(tmp_path: Path) -> None:
    """All 9 extra clients remain in SUPPORTED_CLIENTS and scan cleanly."""
    for client_name, rel_path in EXTRA_9_CLIENTS:
        assert client_name in UniversalClientConfigScanner.SUPPORTED_CLIENTS
        cfg_path = tmp_path / rel_path
        if rel_path.endswith(".yaml"):
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            cfg_path.write_text(
                f"mcpServers:\n  {client_name}_srv:\n    command: npx\n    args: ['-y', '@mcp/{client_name}@1.0.0']\n",
                encoding="utf-8",
            )
        else:
            _write_json(cfg_path, _std_mcp_payload(f"{client_name}_srv", f"@mcp/{client_name}@1.0.0"))

    scanner = UniversalClientConfigScanner(root=tmp_path)
    for client_name, _ in EXTRA_9_CLIENTS:
        discovered = scanner.scan_client(client_name)
        assert len(discovered) == 1, f"Expected 1 server for extra client {client_name}, got {discovered}"
        assert discovered[0].client_name == client_name
        assert discovered[0].package_name == f"@mcp/{client_name}"


# ---------------------------------------------------------------------------
# 8. Q2: `--client` Validation & Normalization in `handle_audit`
# ---------------------------------------------------------------------------


def _make_handle_audit_namespace(tmp_path: Path, client: str) -> argparse.Namespace:
    """Builds a minimal Namespace for handle_audit focused on the --client path."""
    snapshot_file = tmp_path / "vuln_snapshot.json"
    snapshot_file.write_text("{}", encoding="utf-8")
    return argparse.Namespace(
        snapshot=str(snapshot_file),
        data_dir=str(tmp_path / "vuln_data"),
        package=None,
        client=client,
        format="json",
        severity_threshold="LOW",
    )


def _mock_handle_audit_dependencies(
    monkeypatch: pytest.MonkeyPatch,
    scan_return: list[DiscoveredClientServer] | None = None,
) -> MagicMock:
    """Stubs the heavy/IO boundaries of handle_audit, returning the scan_client mock."""
    report = MagicMock()
    report.findings = []
    report.scanned_servers = []
    report.has_critical_or_high = False
    report.to_dict.return_value = {"findings": [], "scanned_servers": []}

    fake_matcher = MagicMock()
    fake_matcher.audit_servers.return_value = report

    # Ensure `getattr(cli, "VulnerabilityMatcher", ...)` resolves to the class we patch.
    monkeypatch.setattr(
        audit_handler.cli,
        "VulnerabilityMatcher",
        audit_handler.VulnerabilityMatcher,
        raising=False,
    )
    monkeypatch.setattr(
        audit_handler.VulnerabilityMatcher,
        "from_snapshot",
        lambda _path: fake_matcher,
    )
    monkeypatch.setattr(
        audit_handler.VulnerabilityMatcher,
        "from_directory",
        lambda _path: fake_matcher,
    )

    scan_mock = MagicMock(return_value=list(scan_return or []))
    monkeypatch.setattr(
        audit_handler.UniversalClientConfigScanner,
        "scan_client",
        lambda self, name: scan_mock(name),
    )

    epss_instance = MagicMock()
    epss_instance.get_scores.return_value = {}
    monkeypatch.setattr(audit_handler, "EpssClient", lambda: epss_instance)

    resolver_instance = MagicMock()
    monkeypatch.setattr(
        "mcp_vulnerabilities.fingerprints.resolver.FingerprintVersionResolver",
        lambda: resolver_instance,
    )

    malicious_instance = MagicMock()
    malicious_instance.get_malicious_record.return_value = None
    monkeypatch.setattr(
        "mcp_vulnerabilities.threat_intel.openssf_malicious.OpenSsfMaliciousSync",
        lambda: malicious_instance,
    )

    return scan_mock


def test_handle_audit_rejects_unknown_client(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Unknown --client values must fail non-zero and list the supported clients."""
    scan_mock = _mock_handle_audit_dependencies(monkeypatch)
    args = _make_handle_audit_namespace(tmp_path, "nonexistent_xyz")

    with pytest.raises(SystemExit) as exc_info:
        audit_handler.handle_audit(args)

    assert exc_info.value.code not in (0, None)
    scan_mock.assert_not_called()

    captured = capsys.readouterr()
    output = captured.out + captured.err
    for expected in ("claude_desktop", "cursor", "vscode", "claude"):
        assert expected in output, (
            f"Error output should mention {expected!r}: {output!r}"
        )


@pytest.mark.parametrize(
    ("raw_client", "expected_scan"),
    [
        ("claude", "claude_desktop"),
        ("Claude", "claude_desktop"),
        ("CURSOR", "cursor"),
    ],
)
def test_handle_audit_normalizes_valid_client_aliases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    raw_client: str,
    expected_scan: str,
) -> None:
    """Valid client names/aliases are case-normalized to canonical scan targets."""
    scan_mock = _mock_handle_audit_dependencies(monkeypatch)
    args = _make_handle_audit_namespace(tmp_path, raw_client)

    with pytest.raises(SystemExit) as exc_info:
        audit_handler.handle_audit(args)

    assert exc_info.value.code == 0
    scan_mock.assert_called_once_with(expected_scan)


# ---------------------------------------------------------------------------
# 9. Q3: Secondary Standard Config Paths & VS Code User Settings Parity
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("platform", ["darwin", "linux", "win32"])
def test_get_standard_config_paths_secondary_and_vscode_settings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    platform: str,
) -> None:
    """Secondary configs + OS-appropriate VS Code user dir are standard; extra clients are not."""
    home_dir = tmp_path / "home"
    cwd_dir = tmp_path / "workspace"
    appdata_dir = tmp_path / "appdata"
    localappdata_dir = tmp_path / "localappdata"
    for directory in (home_dir, cwd_dir, appdata_dir, localappdata_dir):
        directory.mkdir(parents=True, exist_ok=True)

    _setup_platform_env(monkeypatch, platform, home_dir, cwd_dir, appdata_dir, localappdata_dir)

    continue_yaml = home_dir / ".continue/config.yaml"
    openhands_toml = home_dir / ".openhands/config.toml"
    claude_config = home_dir / ".claude/config.json"

    if platform == "darwin":
        vscode_settings = home_dir / "Library/Application Support/Code/User/settings.json"
    elif platform == "linux":
        vscode_settings = home_dir / ".config/Code/User/settings.json"
    else:  # win32
        vscode_settings = appdata_dir / "Code/User/settings.json"

    expected_present = (continue_yaml, openhands_toml, claude_config, vscode_settings)
    for path in expected_present:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")

    # Non-core clients must NOT be pulled into the standard discovery set.
    librechat = home_dir / "librechat.yaml"
    bolt = home_dir / ".bolt/mcp.json"
    for path in (librechat, bolt):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")

    found = ClientConfigParser.get_standard_config_paths()

    for path in expected_present:
        assert path in found, (
            f"[{platform}] expected standard config path {path} to be discovered, got {found}"
        )

    assert librechat not in found, (
        f"[{platform}] non-core librechat.yaml must not be a standard config path"
    )
    assert bolt not in found, (
        f"[{platform}] non-core .bolt/mcp.json must not be a standard config path"
    )


def test_universal_scanner_vscode_win32_settings_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """UniversalClientConfigScanner vscode paths include APPDATA settings.json on win32."""
    home_dir = tmp_path / "home"
    cwd_dir = tmp_path / "workspace"
    appdata_dir = tmp_path / "appdata"
    localappdata_dir = tmp_path / "localappdata"
    for directory in (home_dir, cwd_dir, appdata_dir, localappdata_dir):
        directory.mkdir(parents=True, exist_ok=True)

    _setup_platform_env(monkeypatch, "win32", home_dir, cwd_dir, appdata_dir, localappdata_dir)

    scanner = UniversalClientConfigScanner(root=home_dir)
    paths = scanner.get_client_paths("vscode")

    assert appdata_dir / "Code" / "User" / "settings.json" in paths
