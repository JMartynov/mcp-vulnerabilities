"""Parsers for extracting MCP server definitions and versions from AI client configurations."""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

if sys.version_info >= (3, 11):
    import tomllib
else:
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib

from mcp_fingerprints.config_scanner import ConfigScanner, NpmGlobalScanner

logger = logging.getLogger(__name__)


@dataclass
class DiscoveredClientServer:
    server_name: str
    package_name: str
    version: str | None
    ecosystem: str | None
    command: str
    args: list[str]
    source_file: Path | None = None
    client_name: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    declared_tools: list[dict[str, Any]] = field(default_factory=list)
    url: str | None = None
    transport: str | None = None
    original_version: str | None = None
    resolution_source: str | None = None


class ClientConfigParser:
    """Parses various AI client configuration formats to extract MCP server definitions."""

    @staticmethod
    def get_standard_config_paths() -> list[Path]:
        """Returns standard locations for AI client MCP configs cross-platform."""
        home = Path.home()
        cwd = Path.cwd()
        is_win = sys.platform == "win32"
        appdata = os.environ.get("APPDATA")
        localappdata = os.environ.get("LOCALAPPDATA")

        paths: list[Path | None] = []

        if is_win and appdata:
            paths.extend([
                Path(appdata) / "Claude" / "claude_desktop_config.json",
                Path(appdata) / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json",
                Path(appdata) / "Code" / "User" / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "cline_mcp_settings.json",
                Path(appdata) / "Code" / "User" / "globalStorage" / "github.copilot" / "mcp.json",
                Path(appdata) / "Code" / "User" / "settings.json",
            ])
        if is_win and localappdata:
            paths.extend([
                Path(localappdata) / "Zed" / "settings.json",
                Path(localappdata) / "goose" / "config.yaml",
            ])

        paths.extend([
            # Claude Desktop
            home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
            home / ".config" / "claude-desktop" / "config.json",
            home / ".config" / "Claude" / "claude_desktop_config.json",
            # Claude Code
            home / ".claude.json",
            cwd / ".mcp.json",
            home / ".claude" / "config.json",
            # Cursor
            home / ".cursor" / "mcp.json",
            cwd / ".cursor" / "mcp.json",
            # Windsurf
            home / ".codeium" / "windsurf" / "mcp_config.json",
            # Zed
            home / ".config" / "zed" / "settings.json",
            home / "Library" / "Application Support" / "Zed" / "settings.json",
            # Cline
            home / "Library" / "Application Support" / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json",
            home / ".config" / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json",
            # Roo Code
            home / "Library" / "Application Support" / "Code" / "User" / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "cline_mcp_settings.json",
            home / ".config" / "Code" / "User" / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "cline_mcp_settings.json",
            # Goose
            home / ".config" / "goose" / "config.yaml",
            # Continue
            home / ".continue" / "config.json",
            home / ".continue" / "config.yaml",
            # JetBrains Junie
            cwd / ".idea" / "mcp.json",
            home / ".idea" / "mcp.json",
            home / "Library" / "Application Support" / "JetBrains" / "Junie" / "mcp.json",
            # VS Code
            home / "Library" / "Application Support" / "Code" / "User" / "globalStorage" / "github.copilot" / "mcp.json",
            home / ".config" / "Code" / "User" / "globalStorage" / "github.copilot" / "mcp.json",
            home / "Library" / "Application Support" / "Code" / "User" / "settings.json",
            home / ".config" / "Code" / "User" / "settings.json",
            cwd / ".vscode" / "mcp.json",
            home / ".vscode" / "mcp.json",
            # Antigravity
            home / ".gemini" / "config" / "mcp_config.json",
            home / ".gemini" / "antigravity" / "mcp_config.json",
            # OpenHands
            home / ".openhands" / "mcp.json",
            home / ".openhands" / "config.toml",
            # Trae
            home / ".trae" / "mcp.json",
            # LM Studio
            home / ".lmstudio" / "mcp.json",
            home / ".cache" / "lm-studio" / "mcp" / "config.json",
        ])

        result: list[Path] = []
        seen: set[Path] = set()
        for p in paths:
            if p is None:
                continue
            if p in seen:
                continue
            seen.add(p)
            if p.exists() and p.is_file():
                result.append(p)
        return result

    @staticmethod
    def is_instruction_file(path: Path) -> bool:
        """Returns True if the path is an agent instruction file, not an MCP config."""
        name = path.name.lower()
        if name in (
            ".cursorrules",
            "skill.md",
            "claude.md",
            "agents.md",
            "copilot-instructions.md",
        ):
            return True
        return path.suffix.lower() == ".mdc"

    @classmethod
    def parse_file(cls, path: Path, client_name: str | None = None) -> list[DiscoveredClientServer]:
        """Parses a specific client config file (JSON, JSONC, YAML, or TOML)."""
        if not path.exists():
            raise FileNotFoundError(f"Configuration file not found: {path}")

        if cls.is_instruction_file(path):
            return []

        # Read text, strip BOM if present
        text = path.read_text(encoding="utf-8")
        if text.startswith('\ufeff'):
            text = text[1:]

        # TOML configs must be parsed as TOML before JSONC comment/trailing-comma stripping
        if path.suffix.lower() == ".toml":
            try:
                data = tomllib.loads(text)
            except tomllib.TOMLDecodeError as e:
                logger.warning(f"Could not parse TOML config file {path}: {e}")
                return []
            if not isinstance(data, dict):
                return []
            return cls.parse_dict(data, source_file=path, client_name=client_name)

        # Handle comments
        # Strip /* */ comments
        clean_text = re.sub(r'/\*.*?\*/', '', text, flags=re.DOTALL)

        # Strip // comments carefully avoiding strings
        string_re = r'"(?:\\.|[^"\\])*"'
        sl_comment_re = r'//.*?\n|//.*?$'
        pattern = re.compile(f'({string_re})|({sl_comment_re})', re.MULTILINE)

        def repl(m):
            if m.group(1): return m.group(1)
            return "\n" if m.group(0).endswith('\n') else ""

        clean_text = pattern.sub(repl, clean_text)

        # Handle trailing commas
        clean_text = re.sub(r',\s*([\]}])', r'\1', clean_text)

        data = None
        try:
            data = json.loads(clean_text)
        except Exception:
            try:
                data = yaml.safe_load(clean_text)
            except Exception as e:
                logger.warning(f"Could not parse config file {path}: {e}")
                return []

        if not isinstance(data, dict):
            return []

        return cls.parse_dict(data, source_file=path, client_name=client_name)

    @classmethod
    def parse_dict(
        cls,
        data: dict[str, Any],
        source_file: Path | None = None,
        client_name: str | None = None,
    ) -> list[DiscoveredClientServer]:
        """Parses a loaded config dictionary containing server configurations."""
        servers: list[DiscoveredClientServer] = []
        mcp_block = data.get("mcp")
        mcp_servers = mcp_block.get("servers") if isinstance(mcp_block, dict) else None
        raw_servers = (
            data.get("mcpServers")
            or data.get("mcp_servers")
            or data.get("context_servers")
            or data.get("servers")
            or data.get("extensions")  # Goose
            or mcp_servers  # OpenHands
        )

        if not raw_servers and "experimental" in data and "modelContextProtocolServers" in data["experimental"]:
            raw_servers = data["experimental"]["modelContextProtocolServers"] # Continue

        if isinstance(raw_servers, list):
            for srv_conf in raw_servers:
                if not isinstance(srv_conf, dict):
                    continue
                name = srv_conf.get("name", "unknown")
                parsed = cls._parse_server_entry(name, srv_conf, source_file, client_name=client_name)
                if parsed:
                    servers.append(parsed)
        elif isinstance(raw_servers, dict):
            for name, srv_conf in raw_servers.items():
                if not isinstance(srv_conf, dict):
                    continue
                parsed = cls._parse_server_entry(name, srv_conf, source_file, client_name=client_name)
                if parsed:
                    servers.append(parsed)
        else:
            # Check if root itself is a dictionary of server configs
            if data and all(
                isinstance(v, dict) and ("command" in v or "args" in v or "cmd" in v or "url" in v)
                for v in data.values()
            ):
                for name, srv_conf in data.items():
                    parsed = cls._parse_server_entry(name, srv_conf, source_file, client_name=client_name)
                    if parsed:
                        servers.append(parsed)

        # Claude Code per-project servers: projects.<project>.mcpServers
        projects = data.get("projects")
        if isinstance(projects, dict):
            for proj, proj_data in projects.items():
                if not isinstance(proj_data, dict):
                    continue
                proj_servers = proj_data.get("mcpServers")
                if not isinstance(proj_servers, dict):
                    continue
                for srv_name, srv_conf in proj_servers.items():
                    if not isinstance(srv_conf, dict):
                        continue
                    parsed = cls._parse_server_entry(
                        f"{proj}:{srv_name}", srv_conf, source_file, client_name=client_name
                    )
                    if parsed:
                        servers.append(parsed)

        return servers

    @classmethod
    def _parse_server_entry(
        cls,
        name: str,
        conf: dict[str, Any],
        source_file: Path | None = None,
        client_name: str | None = None,
    ) -> DiscoveredClientServer | None:
        # Continue nested transport
        if "transport" in conf and isinstance(conf["transport"], dict):
            transport_conf = conf["transport"]
            conf = {**conf, **transport_conf}

        command_val = conf.get("command", conf.get("cmd", ""))
        url_val = conf.get("url", conf.get("uri", ""))

        def _pick_env(source: Any) -> Any:
            if not isinstance(source, dict):
                return {}
            if "env" in source:
                return source["env"]
            if "envs" in source:
                return source["envs"]
            return {}

        if isinstance(command_val, dict):
            # Zed context_servers format: command: { path: "...", args: [...] }
            cmd_path = command_val.get("path") or command_val.get("command", command_val.get("cmd", ""))
            command = str(cmd_path).strip()
            args = [str(a) for a in command_val.get("args", conf.get("args", []))]
            if "env" in command_val or "envs" in command_val:
                env = _pick_env(command_val)
            else:
                env = _pick_env(conf)
        else:
            command = str(command_val).strip()
            args = [str(a) for a in conf.get("args", [])]
            env = _pick_env(conf)

        if not isinstance(env, dict):
            env = {}

        if not command and not args and not url_val:
            return None

        transport = None
        url = None
        if url_val and not command:
            # SSE or HTTP transport
            url = str(url_val).strip()
            if "sse" in url.lower():
                transport = "sse"
            else:
                transport = "streamable-http"

        # Cross-platform path normalization
        if command:
            command = command.replace("\\", "/")

        # Environment variable expansion
        args = [os.path.expandvars(a) for a in args]

        # Secret Redaction: redact secret-bearing keys while preserving benign URL configuration keys
        secret_key_pattern = re.compile(
            r"KEY|TOKEN|SECRET|PASSWORD|AUTH|CREDENTIAL|DATABASE_URL|CONNECTION_URL",
            re.IGNORECASE,
        )
        cred_url_pattern = re.compile(r"://[^/\s@]*:[^/\s@]*@")
        redacted_env = {}
        for k, v in env.items():
            str_v = str(v) if v is not None else ""
            if secret_key_pattern.search(k) or cred_url_pattern.search(str_v):
                redacted_env[k] = "***REDACTED***"
            else:
                redacted_env[k] = v
        env = redacted_env

        cmd_lower = Path(command).name.lower() if command else ""
        package_name = name
        version: str | None = None
        ecosystem: str | None = None

        if cmd_lower in ("npx", "pnpx", "bunx"):
            ecosystem = "npm"
            for arg in args:
                if arg.startswith("-"):
                    continue
                pkg, ver = cls._extract_npm_package_and_version(arg)
                package_name = pkg
                version = ver
                break

        elif cmd_lower in ("uvx", "pipx"):
            ecosystem = "PyPI"
            for arg in args:
                if arg.startswith("-"):
                    continue
                pkg, ver = cls._extract_python_package_and_version(arg)
                package_name = pkg
                version = ver
                break

        elif cmd_lower in ("python", "python3"):
            ecosystem = "PyPI"
            for i, arg in enumerate(args):
                if arg == "-m" and i + 1 < len(args):
                    mod = args[i + 1]
                    package_name = mod.replace("_", "-")
                elif arg in ("--version", "-v") and i + 1 < len(args):
                    version = args[i + 1]
                elif arg.startswith("--version="):
                    version = arg.split("=", 1)[1]
                elif arg.startswith("-v="):
                    version = arg.split("=", 1)[1]

        elif cmd_lower == "node":
            ecosystem = "npm"
            for arg in args:
                if not arg.startswith("-"):
                    package_name = Path(arg).stem
                    break

        elif cmd_lower == "docker":
            ecosystem = "Docker"
            for arg in reversed(args):
                if not arg.startswith("-") and arg not in ("run", "exec", "container"):
                    if ":" in arg:
                        pkg, ver = arg.rsplit(":", 1)
                        package_name = pkg
                        version = ver
                    else:
                        package_name = arg
                    break

        declared_tools = conf.get("tools", command_val.get("tools", []) if isinstance(command_val, dict) else [])
        if not isinstance(declared_tools, list):
            declared_tools = []

        return DiscoveredClientServer(
            server_name=name,
            package_name=package_name,
            version=version,
            ecosystem=ecosystem,
            command=command,
            args=args,
            source_file=source_file,
            client_name=client_name,
            env=env,
            declared_tools=declared_tools,
            url=url,
            transport=transport,
        )

    @staticmethod
    def _extract_npm_package_and_version(spec: str) -> tuple[str, str | None]:
        spec = spec.strip()
        if spec.startswith("@"):
            parts = spec[1:].split("@", 1)
            pkg = f"@{parts[0]}"
            ver = parts[1] if len(parts) > 1 else None
            return pkg, ver
        else:
            parts = spec.split("@", 1)
            pkg = parts[0]
            ver = parts[1] if len(parts) > 1 else None
            return pkg, ver

    @staticmethod
    def _extract_python_package_and_version(spec: str) -> tuple[str, str | None]:
        spec = spec.strip()
        match = re.split(r"(==|>=|<=|>|<|~=|@)", spec, maxsplit=1)
        pkg = match[0].strip()
        ver = match[2].strip() if len(match) > 2 else None
        return pkg, ver


class UniversalClientConfigScanner:
    """Discovers and parses MCP configurations across 24 AI clients + global npm/npx packages."""

    SUPPORTED_CLIENTS = (
        "claude_desktop",
        "claude_code",
        "cursor",
        "windsurf",
        "zed",
        "cline",
        "roo_code",
        "goose",
        "continue",
        "jetbrains_junie",
        "vscode",
        "antigravity",
        "openhands",
        "trae",
        "lm_studio",
        "librechat",
        "openwebui",
        "copilot_cli",
        "typingmind",
        "chatbox",
        "bolt",
        "jan",
        "enso",
        "sourcegraph_cody",
    )

    def __init__(self, root: Path | None = None) -> None:
        self.root = root or Path.home()
        self.config_scanner = ConfigScanner()
        self.global_scanner = NpmGlobalScanner()

    def get_client_paths(self, client_name: str) -> list[Path]:
        c = client_name.lower()
        cwd = Path.cwd()
        is_win = sys.platform == "win32"
        appdata = os.environ.get("APPDATA")
        localappdata = os.environ.get("LOCALAPPDATA")

        paths: list[Path] = []

        if c in ("claude", "claude_desktop"):
            if is_win and appdata:
                paths.append(Path(appdata) / "Claude" / "claude_desktop_config.json")
            paths.extend([
                self.root / "Library/Application Support/Claude/claude_desktop_config.json",
                self.root / ".config/claude-desktop/config.json",
                self.root / ".config/Claude/claude_desktop_config.json",
            ])
        elif c == "claude_code":
            paths.extend([
                self.root / ".claude.json",
                cwd / ".mcp.json",
                self.root / ".mcp.json",
                self.root / ".claude/config.json",
            ])
        elif c == "cursor":
            paths.extend([
                self.root / ".cursor/mcp.json",
                cwd / ".cursor/mcp.json",
            ])
        elif c == "windsurf":
            paths.append(self.root / ".codeium/windsurf/mcp_config.json")
        elif c == "zed":
            paths.append(self.root / ".config/zed/settings.json")
            paths.append(self.root / "Library/Application Support/Zed/settings.json")
            if is_win and localappdata:
                paths.append(Path(localappdata) / "Zed" / "settings.json")
        elif c == "cline":
            paths.append(self.root / "Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json")
            paths.append(self.root / ".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json")
            if is_win and appdata:
                paths.append(Path(appdata) / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json")
        elif c == "roo_code":
            paths.append(self.root / "Library/Application Support/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/cline_mcp_settings.json")
            paths.append(self.root / ".config/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/cline_mcp_settings.json")
            if is_win and appdata:
                paths.append(Path(appdata) / "Code" / "User" / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "cline_mcp_settings.json")
        elif c == "goose":
            paths.append(self.root / ".config/goose/config.yaml")
            if is_win and localappdata:
                paths.append(Path(localappdata) / "goose" / "config.yaml")
        elif c == "continue":
            paths.extend([
                self.root / ".continue/config.json",
                self.root / ".continue/config.yaml",
            ])
        elif c == "jetbrains_junie":
            paths.extend([
                cwd / ".idea/mcp.json",
                self.root / ".idea/mcp.json",
                self.root / "Library/Application Support/JetBrains/Junie/mcp.json",
            ])
        elif c == "vscode":
            paths.append(self.root / "Library/Application Support/Code/User/globalStorage/github.copilot/mcp.json")
            paths.append(self.root / ".config/Code/User/globalStorage/github.copilot/mcp.json")
            if is_win and appdata:
                paths.append(Path(appdata) / "Code" / "User" / "globalStorage" / "github.copilot" / "mcp.json")
                paths.append(Path(appdata) / "Code" / "User" / "settings.json")
            paths.extend([
                cwd / ".vscode/mcp.json",
                self.root / ".vscode/mcp.json",
                self.root / "Library/Application Support/Code/User/settings.json",
                self.root / ".config/Code/User/settings.json",
            ])
        elif c == "antigravity":
            paths.extend([
                self.root / ".gemini/config/mcp_config.json",
                self.root / ".gemini/antigravity/mcp_config.json",
            ])
        elif c == "openhands":
            paths.extend([
                self.root / ".openhands/mcp.json",
                self.root / ".openhands/config.toml",
            ])
        elif c == "trae":
            paths.append(self.root / ".trae/mcp.json")
        elif c == "lm_studio":
            paths.extend([
                self.root / ".lmstudio/mcp.json",
                self.root / ".cache/lm-studio/mcp/config.json",
            ])
        elif c == "librechat":
            paths.extend([
                self.root / "librechat.yaml",
                self.root / ".librechat/librechat.yaml",
            ])
        elif c == "openwebui":
            paths.extend([
                self.root / "openwebui_mcp.json",
                self.root / ".openwebui/config.json",
            ])
        elif c == "copilot_cli":
            paths.extend([
                self.root / ".github/copilot-cli/mcp.json",
                self.root / ".config/github-copilot/mcp.json",
            ])
        elif c == "typingmind":
            paths.extend([
                self.root / "Library/Application Support/TypingMind/mcp.json",
                self.root / ".config/typingmind/mcp.json",
            ])
        elif c == "chatbox":
            paths.extend([
                self.root / "Library/Application Support/chatbox/mcp.json",
                self.root / ".config/chatbox/mcp.json",
            ])
        elif c == "bolt":
            paths.append(self.root / ".bolt/mcp.json")
        elif c == "jan":
            paths.extend([
                self.root / "Library/Application Support/jan/mcp.json",
                self.root / ".config/jan/mcp.json",
                self.root / "jan/mcp.json",
            ])
        elif c == "enso":
            paths.append(self.root / ".enso/mcp.json")
        elif c == "sourcegraph_cody":
            paths.extend([
                self.root / "Library/Application Support/Code/User/globalStorage/sourcegraph.cody-ai/mcp.json",
                self.root / ".config/Code/User/globalStorage/sourcegraph.cody-ai/mcp.json",
            ])

        result: list[Path] = []
        seen: set[Path] = set()
        for p in paths:
            if p not in seen:
                seen.add(p)
                result.append(p)
        return result

    def get_instruction_paths(self, client_name: str) -> list[Path]:
        """Returns existing, client-scoped agent instruction files.

        Workspace-wide conventions (``AGENTS.md``, ``SKILL.md``) are deliberately
        excluded here; they are discovered once by ``scan_instruction_files``.
        """
        c = client_name.lower()
        cwd = Path.cwd()
        candidates: list[Path] = []

        if c == "cursor":
            candidates.extend([self.root / ".cursorrules", cwd / ".cursorrules"])
            for base in (
                self.root / ".cursor" / "rules",
                cwd / ".cursor" / "rules",
            ):
                if base.is_dir():
                    candidates.extend(sorted(base.glob("*.mdc")))
        elif c in ("claude", "claude_code"):
            candidates.extend([cwd / "CLAUDE.md", self.root / "CLAUDE.md"])
        elif c in ("copilot_cli", "vscode"):
            candidates.extend([
                cwd / ".github" / "copilot-instructions.md",
                self.root / ".github" / "copilot-instructions.md",
            ])

        result: list[Path] = []
        seen: set[Path] = set()
        for p in candidates:
            if p in seen:
                continue
            seen.add(p)
            if p.exists():
                result.append(p)
        return result

    def scan_instruction_files(self) -> list[Path]:
        """Discovers every existing agent instruction file across clients and workspace.

        Iterates all supported clients, so client-scoped files (``.cursorrules``,
        ``.cursor/rules/*.mdc``, ``CLAUDE.md``, ``copilot-instructions.md``) are found
        alongside workspace-wide ``AGENTS.md`` / ``SKILL.md`` conventions. Results are
        deduplicated, since the scan root and the working directory often overlap.
        """
        result: list[Path] = []
        seen: set[Path] = set()
        for client in self.SUPPORTED_CLIENTS:
            for p in self.get_instruction_paths(client):
                if p not in seen:
                    seen.add(p)
                    result.append(p)
        for extra in (
            Path.cwd() / "AGENTS.md",
            Path.cwd() / "SKILL.md",
            self.root / "AGENTS.md",
            self.root / "SKILL.md",
        ):
            if extra.exists() and extra not in seen:
                seen.add(extra)
                result.append(extra)
        return result

    def scan_client(self, client_name: str) -> list[DiscoveredClientServer]:
        servers: list[DiscoveredClientServer] = []
        paths = self.get_client_paths(client_name)
        for p in paths:
            if p and p.is_file():
                try:
                    res = ClientConfigParser.parse_file(p, client_name=client_name)
                    servers.extend(res)
                except Exception as e:
                    logger.debug(f"Error scanning {client_name} at {p}: {e}")
        return servers

    def scan_all_clients(self) -> list[DiscoveredClientServer]:
        all_servers: list[DiscoveredClientServer] = []
        for client in self.SUPPORTED_CLIENTS:
            all_servers.extend(self.scan_client(client))
        return all_servers

    def scan_global(self) -> list[DiscoveredClientServer]:
        """Discovers globally installed npm and npx cached MCP servers."""
        discovered: list[DiscoveredClientServer] = []

        def _convert(items: Any, default_client: str) -> list[DiscoveredClientServer]:
            converted: list[DiscoveredClientServer] = []
            for item in items or []:
                if not isinstance(item, dict):
                    continue
                pkg_name = item.get("package_name") or item.get("name") or ""
                if not pkg_name:
                    continue
                version = item.get("version")
                raw_client = item.get("client")
                if raw_client == "npx-cache":
                    client_label = "npx_cache"
                elif raw_client == "npm-global":
                    client_label = "global_npm"
                else:
                    client_label = default_client
                source = item.get("path") or item.get("source") or default_client
                converted.append(
                    DiscoveredClientServer(
                        server_name=pkg_name,
                        package_name=pkg_name,
                        version=version,
                        ecosystem="npm",
                        command=item.get("command") or "npx",
                        args=[f"{pkg_name}@{version}"] if version else [pkg_name],
                        source_file=Path(source),
                        client_name=client_label,
                    )
                )
            return converted

        try:
            discovered.extend(_convert(self.global_scanner.scan_global_npm(), "global_npm"))
        except Exception as e:
            logger.debug(f"Error scanning global npm packages: {e}")

        try:
            discovered.extend(_convert(self.global_scanner.scan_npx_cache(), "npx_cache"))
        except Exception as e:
            logger.debug(f"Error scanning npx cache: {e}")

        return discovered
