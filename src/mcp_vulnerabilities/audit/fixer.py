"""Automated remediation for vulnerable MCP servers in client configurations."""

import io
import json
import logging
import os
import re
import shutil
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

import tomlkit
from packaging.version import InvalidVersion, Version
from ruamel.yaml import YAML

from .matcher import VulnerabilityMatcher, AuditFinding
import difflib

from .parsers import ClientConfigParser, UniversalClientConfigScanner

logger = logging.getLogger(__name__)


class ClientConfigFixer:
    """Identifies and remediates vulnerable MCP servers in client configurations."""

    def __init__(self, matcher: VulnerabilityMatcher):
        self.matcher = matcher

    @staticmethod
    def _detect_format(config_path: Path) -> str:
        """Detects the config file format from its suffix."""
        suffix = config_path.suffix.lower()
        if suffix in (".yaml", ".yml"):
            return "yaml"
        if suffix == ".toml":
            return "toml"
        return "json"

    @staticmethod
    def _yaml() -> YAML:
        """Returns a ruamel.yaml round-trip instance preserving comments and quotes."""
        y = YAML()
        y.preserve_quotes = True
        return y

    @classmethod
    def _loads_for_format(cls, text: str, fmt: str) -> Any:
        """Parses config text according to the detected format."""
        if fmt == "yaml":
            return cls._yaml().load(text)
        if fmt == "json":
            return cls._loads_lenient(text)
        if fmt == "toml":
            return tomlkit.parse(text)
        raise ValueError(f"Unsupported config format for quarantine: {fmt!r}")

    @classmethod
    def _dumps_for_format(cls, data: Any, fmt: str) -> str:
        """Serializes config data according to the detected format."""
        if fmt == "yaml":
            buf = io.StringIO()
            cls._yaml().dump(data, buf)
            return buf.getvalue()
        if fmt == "json":
            return json.dumps(data, indent=2) + "\n"
        if fmt == "toml":
            return tomlkit.dumps(data)
        raise ValueError(f"Unsupported config format for quarantine: {fmt!r}")

    @staticmethod
    def _loads_lenient(text: str) -> Any:
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
        stripped = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
        stripped = re.sub(r"(?<!:)//[^\n]*", "", stripped)
        stripped = re.sub(r",(\s*[}\]])", r"\1", stripped)
        return json.loads(stripped)

    @staticmethod
    def _server_containers(data: Any) -> Iterator[dict[str, Any]]:
        if not isinstance(data, dict):
            return
        for key in (
            "mcpServers",
            "servers",
            "mcp_servers",
            "context_servers",
            "extensions",
        ):
            container = data.get(key)
            if isinstance(container, dict):
                yield container
            elif isinstance(container, list):
                for item in container:
                    if isinstance(item, dict):
                        name = item.get("name") or item.get("server_name")
                        if name:
                            yield {name: item}
        mcp = data.get("mcp")
        if isinstance(mcp, dict):
            nested = mcp.get("servers")
            if isinstance(nested, dict):
                yield nested
            elif isinstance(nested, list):
                for item in nested:
                    if isinstance(item, dict):
                        name = item.get("name") or item.get("server_name")
                        if name:
                            yield {name: item}
        # Claude Code per-project servers: projects.<project>.mcpServers
        projects = data.get("projects")
        if isinstance(projects, dict):
            for proj, proj_data in projects.items():
                if not isinstance(proj_data, dict):
                    continue
                proj_servers = proj_data.get("mcpServers")
                if isinstance(proj_servers, dict):
                    yield {
                        f"{proj}:{srv_name}": srv_conf
                        for srv_name, srv_conf in proj_servers.items()
                    }

    @classmethod
    def _find_server_entry(cls, data: Any, server_name: str) -> dict[str, Any] | None:
        for container in cls._server_containers(data):
            entry = container.get(server_name)
            if isinstance(entry, dict):
                return entry
        return None

    def _calculate_minimum_safe_version(self, findings: list[AuditFinding]) -> str | None:
        """Calculates the highest fixed version among all findings."""
        if not findings:
            return None

        max_version: Version | None = None
        best_version_str: str | None = None

        for f in findings:
            if not f.fixed_version:
                continue

            try:
                v = Version(f.fixed_version)
                if max_version is None or v > max_version:
                    max_version = v
                    best_version_str = f.fixed_version
            except InvalidVersion:
                # If we can't parse semver, just take the first one or continue
                if max_version is None:
                    best_version_str = f.fixed_version

        return best_version_str

    def fix_config(self, config_path: Path, dry_run: bool = False, client_name: str | None = None) -> dict[str, Any]:
        """Fixes a client configuration file by replacing vulnerable versions, preserving format and comments."""
        if not config_path.exists():
            raise FileNotFoundError(f"Configuration file not found: {config_path}")

        servers = ClientConfigParser.parse_file(config_path, client_name=client_name)
        if not servers:
            return {"status": "no_servers_found", "changes": []}
        original_text = config_path.read_text(encoding="utf-8")
        patched_text = original_text

        report = self.matcher.audit_servers(servers)

        # Group findings by server name
        findings_by_server: dict[str, list[AuditFinding]] = {}
        for f in report.findings:
            findings_by_server.setdefault(f.server_name, []).append(f)

        changes_made = []
        from mcp_vulnerabilities.threat_intel.openssf_malicious import OpenSsfMaliciousSync
        malicious_sync = OpenSsfMaliciousSync()

        config_format = self._detect_format(config_path)

        for server in servers:
            mal_record = malicious_sync.get_malicious_record(server.ecosystem, server.package_name, server.version)
            if mal_record:
                logger.warning(f"Quarantining malicious server {server.server_name} from config.")
                try:
                    data = self._loads_for_format(patched_text, config_format)
                except Exception as exc:
                    logger.error(f"Failed to parse config for quarantine: {exc}")
                    continue
                entry = self._find_server_entry(data, server.server_name)
                if entry is None:
                    logger.warning(
                        f"Could not locate server entry '{server.server_name}' for quarantine."
                    )
                    continue
                mal_id = getattr(mal_record, "id", None)
                if not mal_id and isinstance(mal_record, dict):
                    mal_id = mal_record.get("id")
                mal_id = mal_id or "MAL-UNKNOWN"
                entry["disabled"] = True
                entry["_quarantined_reason"] = (
                    f"MALICIOUS PACKAGE {server.package_name} ({mal_id})"
                )
                try:
                    new_text = self._dumps_for_format(data, config_format)
                except Exception as exc:
                    logger.error(f"Failed to serialize config after quarantine: {exc}")
                    continue
                if new_text != patched_text:
                    changes_made.append({
                        "server_name": server.server_name,
                        "package_name": server.package_name,
                        "old_version": server.version or "unpinned",
                        "new_version": "QUARANTINED"
                    })
                    original_text = new_text
                    patched_text = new_text
                continue

            findings = findings_by_server.get(server.server_name)
            if not findings:
                continue

            safe_version = self._calculate_minimum_safe_version(findings)
            if not safe_version:
                logger.warning(f"No safe version found for {server.server_name}, skipping.")
                continue

            # If the current version is already >= safe_version (e.g. unpinned), skip
            try:
                if server.version and Version(server.version) >= Version(safe_version):
                    continue
            except InvalidVersion:
                pass

            old_version = server.version or "unpinned"

            pkg_esc = re.escape(server.package_name)

            # Safe string replacement for the config file text
            if old_version and old_version != "unpinned":
                old_esc = re.escape(old_version)
                if server.ecosystem == "npm":
                    pattern = rf'({pkg_esc}@){old_esc}'
                    patched_text = re.sub(pattern, rf'\g<1>{safe_version}', patched_text)
                elif server.ecosystem == "PyPI":
                    pattern = rf'({pkg_esc}(?:==|>=|<=|>|<|~=|@)){old_esc}'
                    patched_text = re.sub(pattern, rf'\g<1>{safe_version}', patched_text)
                elif server.ecosystem == "Docker":
                    pattern = rf'({pkg_esc}:){old_esc}'
                    patched_text = re.sub(pattern, rf'\g<1>{safe_version}', patched_text)
            else:
                sep = {"npm": "@", "PyPI": "==", "Docker": ":"}.get(server.ecosystem or "")
                if sep:
                    replacement = f"{server.package_name}{sep}{safe_version}"
                    patched_text = re.sub(
                        rf'"{pkg_esc}"(?![ \t]*:)',
                        lambda _m: f'"{replacement}"',
                        patched_text,
                    )
                    patched_text = re.sub(
                        rf"'{pkg_esc}'(?![ \t]*:)",
                        lambda _m: f"'{replacement}'",
                        patched_text,
                    )
                    patched_text = re.sub(
                        rf"(?m)^([ \t]*-[ \t]+){pkg_esc}(?=[ \t]*(?:#.*)?$)",
                        lambda m: f"{m.group(1)}{replacement}",
                        patched_text,
                    )

            if patched_text != original_text:
                changes_made.append({
                    "server_name": server.server_name,
                    "package_name": server.package_name,
                    "old_version": old_version,
                    "new_version": safe_version
                })
                # Update original text baseline for multiple changes
                original_text = patched_text

        if not changes_made:
            return {"status": "no_changes_needed", "changes": []}

        if dry_run:
            diff = list(difflib.unified_diff(
                config_path.read_text(encoding="utf-8").splitlines(keepends=True),
                patched_text.splitlines(keepends=True),
                fromfile=f"a/{config_path.name}",
                tofile=f"b/{config_path.name}"
            ))
            diff_text = "".join(diff)
            print(diff_text)
            return {
                "status": "dry_run",
                "changes": changes_made,
                "diff": diff_text
            }

        import sys

        timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
        backup_path = config_path.with_name(f"{config_path.name}.bak.{timestamp}")

        # Create atomic backup
        shutil.copy2(config_path, backup_path)

        # Atomically write
        tmp_path = config_path.with_name(f"{config_path.name}.tmp")

        try:
            tmp_path.write_text(patched_text, encoding="utf-8")
            os.replace(tmp_path, config_path)
        except Exception as e:
            logger.error(f"Failed to write config file {config_path}: {e}")
            if tmp_path.exists():
                tmp_path.unlink()
            # Restore from backup
            if backup_path.exists():
                shutil.copy2(backup_path, config_path)
            sys.exit(1)

        return {
            "status": "success",
            "changes": changes_made,
            "backup_path": str(backup_path)
        }

    def fix_all_clients(self, dry_run: bool = False, specific_client: str | None = None) -> list[dict[str, Any]]:
        """Fixes configurations across all supported clients or a specific one."""
        scanner = UniversalClientConfigScanner()
        results = []

        clients_to_scan = [specific_client] if specific_client else scanner.SUPPORTED_CLIENTS

        for client in clients_to_scan:
            paths = scanner.get_client_paths(client)
            for path in paths:
                if path.exists():
                    try:
                        res = self.fix_config(path, dry_run=dry_run, client_name=client)
                        if res["status"] in ("success", "dry_run"):
                            res["client"] = client
                            res["path"] = str(path)
                            results.append(res)
                    except Exception as e:
                        logger.error(f"Error fixing {client} config at {path}: {e}")
        return results

