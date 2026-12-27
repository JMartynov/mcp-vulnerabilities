"""Deterministic, injection-safe install and client configuration recipes.

Generates pinned, copy-paste-safe CLI install commands and AI client JSON
configuration snippets (Claude Desktop, Cursor, VS Code, ``mcp.json``) for
verified safe MCP server releases across npm, PyPI, Cargo, Go, Maven, and
Docker ecosystems.

All inputs (ecosystem, package identifier, version/digest, server name,
environment variable names, and placeholders) are strictly validated before
formatting to prevent shell command injection and unpinned installs.
"""

from __future__ import annotations

import html
import json
import re
import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

SUPPORTED_ECOSYSTEMS: tuple[str, ...] = (
    "npm",
    "pypi",
    "cargo",
    "go",
    "maven",
    "docker",
)

SUPPORTED_CLIENTS: tuple[str, ...] = (
    "claude_desktop",
    "cursor",
    "vscode",
    "mcp.json",
)

_ECOSYSTEM_ALIASES: dict[str, str] = {
    "npm": "npm",
    "node": "npm",
    "javascript": "npm",
    "typescript": "npm",
    "pypi": "pypi",
    "python": "pypi",
    "pip": "pypi",
    "cargo": "cargo",
    "crates": "cargo",
    "crates.io": "cargo",
    "rust": "cargo",
    "go": "go",
    "golang": "go",
    "maven": "maven",
    "java": "maven",
    "docker": "docker",
    "oci": "docker",
    "container": "docker",
}

_FLOATING_VERSIONS: frozenset[str] = frozenset(
    {
        "latest",
        "next",
        "canary",
        "nightly",
        "edge",
        "dev",
        "main",
        "master",
        "head",
        "trunk",
        "snapshot",
        "beta",
        "alpha",
        "stable",
        "lts",
        "current",
        "default",
        "unpinned",
        "unknown",
        "none",
        "null",
    }
)

# Any ASCII control char, whitespace, or shell/HTML metacharacter.
_FORBIDDEN_CHAR_RE = re.compile(r"[\x00-\x20\x7f;|&$`()<>\\'\"*?\[\]{}!~#%^=,]")

_NPM_NAME_RE = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
_PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_CARGO_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")
_GO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*$")
_MAVEN_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$")
_DOCKER_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*$")

_STRICT_VERSION_RE = re.compile(r"^[0-9][A-Za-z0-9._+-]{0,63}$")
_GO_VERSION_RE = re.compile(r"^v?[0-9][A-Za-z0-9._+-]{0,63}$")
_DOCKER_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_DOCKER_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_WILDCARD_VERSION_RE = re.compile(r"(?:^|\.)[xX](?:$|[._+-])")
_DOCKER_FLOATING_TAG_RE = re.compile(
    r"(?:^|[-._])(?:latest|nightly|edge|canary|snapshot)(?:$|[-._])",
    re.IGNORECASE,
)
_GO_MAJOR_VERSION_SUFFIX_RE = re.compile(r"v(?:[2-9]|[1-9][0-9]+)")
_STRICT_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")

_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_ENV_PLACEHOLDER_RE = re.compile(r"^[A-Za-z0-9_<>.-]{1,128}$")
_SERVER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ADVISORY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class RecipeValidationError(ValueError):
    """Raised when recipe input fails strict safety or pinning validation."""


@dataclass(frozen=True)
class InstallRecipe:
    """Immutable, deterministic install recipe for a single server version."""

    ecosystem: str
    package_name: str
    version: str
    server_name: str
    is_safe: bool
    status: str  # "safe" | "vulnerable_with_fix" | "vulnerable_no_fix"
    cli_command: str | None = None
    alternate_commands: dict[str, str] = field(default_factory=dict)
    command: str | None = None
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    client_configs: dict[str, dict[str, Any]] = field(default_factory=dict)
    client_snippets: dict[str, str] = field(default_factory=dict)
    warning: str | None = None
    recommended_safe_version: str | None = None
    recommended_recipe: InstallRecipe | None = None
    advisory_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize recipe to a JSON-compatible dictionary."""
        return {
            "ecosystem": self.ecosystem,
            "package_name": self.package_name,
            "version": self.version,
            "server_name": self.server_name,
            "is_safe": self.is_safe,
            "status": self.status,
            "cli_command": self.cli_command,
            "alternate_commands": dict(self.alternate_commands),
            "command": self.command,
            "args": list(self.args),
            "env": dict(self.env),
            "client_configs": {k: v for k, v in self.client_configs.items()},
            "client_snippets": dict(self.client_snippets),
            "warning": self.warning,
            "recommended_safe_version": self.recommended_safe_version,
            "recommended_recipe": (
                self.recommended_recipe.to_dict()
                if self.recommended_recipe is not None
                else None
            ),
            "advisory_ids": list(self.advisory_ids),
        }


def normalize_ecosystem(ecosystem: str) -> str:
    """Normalize and validate an ecosystem identifier."""
    if not isinstance(ecosystem, str):
        raise RecipeValidationError("Ecosystem must be a string.")
    cleaned = ecosystem.strip().lower()
    canonical = _ECOSYSTEM_ALIASES.get(cleaned)
    if canonical is None:
        raise RecipeValidationError(
            f"Unsupported ecosystem {ecosystem!r}. "
            f"Supported: {', '.join(SUPPORTED_ECOSYSTEMS)}."
        )
    return canonical


def _reject_forbidden_chars(value: str, label: str) -> None:
    if not isinstance(value, str) or not value:
        raise RecipeValidationError(f"{label} must be a non-empty string.")
    if value != value.strip():
        raise RecipeValidationError(f"{label} must not have leading or trailing whitespace.")
    if _FORBIDDEN_CHAR_RE.search(value):
        raise RecipeValidationError(
            f"{label} contains disallowed shell or control characters: {value!r}"
        )


def validate_package_name(ecosystem: str, package_name: str) -> str:
    """Strictly validate a package or container image name for an ecosystem."""
    eco = normalize_ecosystem(ecosystem)
    _reject_forbidden_chars(package_name, "Package name")

    if ".." in package_name or "//" in package_name:
        raise RecipeValidationError(
            f"Package name must not contain path traversal segments: {package_name!r}"
        )
    if package_name.startswith("-"):
        raise RecipeValidationError(
            f"Package name must not start with '-': {package_name!r}"
        )

    if eco == "npm":
        if len(package_name) > 214 or not _NPM_NAME_RE.fullmatch(package_name):
            raise RecipeValidationError(f"Invalid npm package name: {package_name!r}")
    elif eco == "pypi":
        if len(package_name) > 128 or not _PYPI_NAME_RE.fullmatch(package_name):
            raise RecipeValidationError(f"Invalid PyPI package name: {package_name!r}")
    elif eco == "cargo":
        if len(package_name) > 64 or not _CARGO_NAME_RE.fullmatch(package_name):
            raise RecipeValidationError(f"Invalid Cargo crate name: {package_name!r}")
    elif eco == "go":
        if len(package_name) > 256 or not _GO_NAME_RE.fullmatch(package_name):
            raise RecipeValidationError(f"Invalid Go module path: {package_name!r}")
    elif eco == "maven":
        if len(package_name) > 256 or not _MAVEN_NAME_RE.fullmatch(package_name):
            raise RecipeValidationError(
                f"Invalid Maven coordinate (expected groupId:artifactId): {package_name!r}"
            )
    elif eco == "docker":
        if ":" in package_name or "@" in package_name:
            raise RecipeValidationError(
                f"Docker image name must omit tag/digest (pass via version): {package_name!r}"
            )
        if (
            len(package_name) > 255
            or package_name.endswith("/")
            or not _DOCKER_IMAGE_RE.fullmatch(package_name)
        ):
            raise RecipeValidationError(f"Invalid Docker image name: {package_name!r}")

    return package_name


def validate_pinned_version(ecosystem: str, version: str) -> str:
    """Strictly validate that a version or Docker digest is pinned and safe."""
    eco = normalize_ecosystem(ecosystem)
    _reject_forbidden_chars(version, "Version")

    if ".." in version:
        raise RecipeValidationError(f"Version must not contain '..': {version!r}")
    if version.lower() in _FLOATING_VERSIONS:
        raise RecipeValidationError(
            f"Unpinned floating version {version!r} is not allowed; specify an exact version."
        )
    if _WILDCARD_VERSION_RE.search(version):
        raise RecipeValidationError(
            f"Wildcard version {version!r} is not allowed; specify an exact version."
        )

    if eco == "docker":
        if _DOCKER_DIGEST_RE.fullmatch(version):
            return version
        if not _DOCKER_TAG_RE.fullmatch(version):
            raise RecipeValidationError(
                f"Invalid Docker tag or sha256 digest: {version!r}"
            )
        if _DOCKER_FLOATING_TAG_RE.search(version):
            raise RecipeValidationError(
                f"Floating Docker tag {version!r} is not allowed; specify an exact tag or digest."
            )
        return version

    if eco == "go":
        if not _GO_VERSION_RE.fullmatch(version):
            raise RecipeValidationError(f"Invalid pinned Go version: {version!r}")
        return version

    if not _STRICT_VERSION_RE.fullmatch(version):
        raise RecipeValidationError(
            f"Invalid pinned {eco} version: {version!r}"
        )
    return version


def validate_env_vars(
    env_vars: Sequence[str] | Mapping[str, str] | None,
) -> dict[str, str]:
    """Validate environment variable names and placeholder values."""
    if not env_vars:
        return {}

    result: dict[str, str] = {}
    if isinstance(env_vars, Mapping):
        items = sorted(env_vars.items(), key=lambda pair: str(pair[0]))
        for raw_key, raw_val in items:
            if not isinstance(raw_key, str) or not _ENV_KEY_RE.fullmatch(raw_key):
                raise RecipeValidationError(
                    f"Invalid environment variable name: {raw_key!r}"
                )
            if not isinstance(raw_val, str) or not _ENV_PLACEHOLDER_RE.fullmatch(raw_val):
                raise RecipeValidationError(
                    f"Invalid environment variable placeholder for {raw_key}: {raw_val!r}"
                )
            if "\x00" in raw_val:
                raise RecipeValidationError(
                    f"Environment variable placeholder contains NUL byte for {raw_key}."
                )
            result[raw_key] = raw_val
    else:
        for raw_key in sorted(set(env_vars)):
            if not isinstance(raw_key, str) or not _ENV_KEY_RE.fullmatch(raw_key):
                raise RecipeValidationError(
                    f"Invalid environment variable name: {raw_key!r}"
                )
            result[raw_key] = f"<YOUR_{raw_key}>"

    return result


def derive_server_name(package_name: str, explicit_name: str | None = None) -> str:
    """Derive or validate a safe MCP config key name."""
    if explicit_name is not None:
        _reject_forbidden_chars(explicit_name, "Server name")
        if not _SERVER_NAME_RE.fullmatch(explicit_name):
            raise RecipeValidationError(f"Invalid server name: {explicit_name!r}")
        return explicit_name

    slug = package_name.lstrip("@").lower()
    slug = re.sub(r"[^a-z0-9._-]+", "-", slug)
    slug = re.sub(r"-{2,}", "-", slug).strip(".-_")
    if not slug:
        raise RecipeValidationError(
            f"Unable to derive a safe server name from {package_name!r}."
        )
    return slug[:64].rstrip(".-_")


def _parse_simple_semver(version: str) -> tuple[int, int, int] | None:
    """Parse standard ``v?X.Y.Z`` semver into ``(major, minor, patch)`` or ``None``."""
    match = _STRICT_SEMVER_RE.fullmatch(version)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _validate_advisory_ids(advisory_ids: Sequence[str] | None) -> tuple[str, ...]:
    if not advisory_ids:
        return ()
    cleaned: list[str] = []
    for raw_id in sorted(set(advisory_ids)):
        if isinstance(raw_id, str) and _ADVISORY_ID_RE.fullmatch(raw_id):
            cleaned.append(raw_id)
    return tuple(cleaned)


def _format_shell_command(tokens: Sequence[str]) -> str:
    """Join command tokens safely for POSIX shells."""
    return " ".join(shlex.quote(tok) for tok in tokens)


def _build_client_configs(
    server_name: str,
    command: str,
    args: tuple[str, ...],
    env: dict[str, str],
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Build valid JSON configuration objects and formatted snippets per client."""
    base_entry: dict[str, Any] = {
        "command": command,
        "args": list(args),
    }
    if env:
        base_entry["env"] = dict(env)

    vscode_entry: dict[str, Any] = {
        "type": "stdio",
        "command": command,
        "args": list(args),
    }
    if env:
        vscode_entry["env"] = dict(env)

    configs: dict[str, dict[str, Any]] = {
        "claude_desktop": {"mcpServers": {server_name: dict(base_entry)}},
        "cursor": {"mcpServers": {server_name: dict(base_entry)}},
        "vscode": {"servers": {server_name: vscode_entry}},
        "mcp.json": {"mcpServers": {server_name: dict(base_entry)}},
    }
    snippets = {
        client: json.dumps(cfg, indent=2, ensure_ascii=False)
        for client, cfg in configs.items()
    }
    return configs, snippets


def _build_ecosystem_commands(
    eco: str,
    pkg: str,
    ver: str,
    env: dict[str, str],
) -> tuple[str, dict[str, str], str, tuple[str, ...]]:
    """Return ``(primary_cli, alternates, runtime_cmd, runtime_args)``."""
    if eco == "npm":
        spec = f"{pkg}@{ver}"
        primary = _format_shell_command(["npx", "-y", spec])
        alternates = {
            "npm": _format_shell_command(["npm", "install", "-g", spec]),
        }
        return primary, alternates, "npx", ("-y", spec)

    if eco == "pypi":
        spec = f"{pkg}=={ver}"
        primary = _format_shell_command(["uvx", spec])
        alternates = {
            "pipx": _format_shell_command(["pipx", "run", spec]),
            "pip": _format_shell_command(["pip", "install", spec]),
        }
        return primary, alternates, "uvx", (spec,)

    if eco == "cargo":
        primary = _format_shell_command(
            ["cargo", "install", pkg, "--version", ver, "--locked"]
        )
        return primary, {}, pkg, ()

    if eco == "go":
        go_ver = ver if ver.startswith("v") else f"v{ver}"
        spec = f"{pkg}@{go_ver}"
        primary = _format_shell_command(["go", "install", spec])
        parts = pkg.split("/")
        if len(parts) >= 2 and _GO_MAJOR_VERSION_SUFFIX_RE.fullmatch(parts[-1]):
            binary_name = parts[-2]
        else:
            binary_name = parts[-1]
        return primary, {}, binary_name, ()

    if eco == "maven":
        coord = f"{pkg}:{ver}"
        primary = _format_shell_command(
            ["mvn", "dependency:get", f"-Dartifact={coord}"]
        )
        alternates = {
            "jbang": _format_shell_command(["jbang", coord]),
        }
        return primary, alternates, "jbang", (coord,)

    # docker
    image_ref = f"{pkg}@{ver}" if ver.startswith("sha256:") else f"{pkg}:{ver}"
    env_flags: list[str] = []
    for key in sorted(env):
        env_flags.extend(["-e", key])
    args = ("run", "-i", "--rm", *env_flags, image_ref)
    primary = _format_shell_command(["docker", *args])
    alternates = {
        "docker_pull": _format_shell_command(["docker", "pull", image_ref]),
    }
    return primary, alternates, "docker", args


def escape_for_html(value: str) -> str:
    """Escape a recipe string safely for HTML text or attribute contexts."""
    return html.escape(str(value), quote=True)


def generate_install_recipe(
    ecosystem: str,
    package_name: str,
    version: str,
    *,
    env_vars: Sequence[str] | Mapping[str, str] | None = None,
    server_name: str | None = None,
    is_vulnerable: bool = False,
    recommended_safe_version: str | None = None,
    advisory_ids: Sequence[str] | None = None,
) -> InstallRecipe:
    """Generate a deterministic, pinned install recipe for an MCP server release.

    Vulnerable releases NEVER return an unqualified safe install command; they
    return a warning and, when ``recommended_safe_version`` is provided, attach
    a validated ``recommended_recipe`` pointing to that safe version.
    """
    eco = normalize_ecosystem(ecosystem)
    pkg = validate_package_name(eco, package_name)
    ver = validate_pinned_version(eco, version)
    env = validate_env_vars(env_vars)
    srv_name = derive_server_name(pkg, server_name)
    clean_advisories = _validate_advisory_ids(advisory_ids)

    if is_vulnerable:
        adv_suffix = f" ({', '.join(clean_advisories)})" if clean_advisories else ""
        if recommended_safe_version is not None:
            safe_ver = validate_pinned_version(eco, recommended_safe_version)
            if safe_ver == ver:
                raise RecipeValidationError(
                    "recommended_safe_version must differ from the vulnerable version."
                )
            ver_semver = _parse_simple_semver(ver)
            safe_semver = _parse_simple_semver(safe_ver)
            if (
                ver_semver is not None
                and safe_semver is not None
                and safe_semver < ver_semver
            ):
                raise RecipeValidationError(
                    f"recommended_safe_version {safe_ver!r} must not be lower than "
                    f"vulnerable version {ver!r}."
                )
            rec_recipe = generate_install_recipe(
                eco,
                pkg,
                safe_ver,
                env_vars=env,
                server_name=srv_name,
                is_vulnerable=False,
            )
            return InstallRecipe(
                ecosystem=eco,
                package_name=pkg,
                version=ver,
                server_name=srv_name,
                is_safe=False,
                status="vulnerable_with_fix",
                warning=(
                    f"Version {ver} of {pkg} is affected by known vulnerabilities{adv_suffix}. "
                    f"Do not install this version; upgrade to {safe_ver}."
                ),
                recommended_safe_version=safe_ver,
                recommended_recipe=rec_recipe,
                advisory_ids=clean_advisories,
            )

        return InstallRecipe(
            ecosystem=eco,
            package_name=pkg,
            version=ver,
            server_name=srv_name,
            is_safe=False,
            status="vulnerable_no_fix",
            warning=(
                f"Version {ver} of {pkg} is affected by known vulnerabilities{adv_suffix} "
                "and no fixed version is available upstream yet."
            ),
            advisory_ids=clean_advisories,
        )

    primary_cli, alternates, runtime_cmd, runtime_args = _build_ecosystem_commands(
        eco, pkg, ver, env
    )
    client_configs, client_snippets = _build_client_configs(
        srv_name, runtime_cmd, runtime_args, env
    )
    return InstallRecipe(
        ecosystem=eco,
        package_name=pkg,
        version=ver,
        server_name=srv_name,
        is_safe=True,
        status="safe",
        cli_command=primary_cli,
        alternate_commands=alternates,
        command=runtime_cmd,
        args=runtime_args,
        env=env,
        client_configs=client_configs,
        client_snippets=client_snippets,
    )


__all__ = [
    "SUPPORTED_CLIENTS",
    "SUPPORTED_ECOSYSTEMS",
    "InstallRecipe",
    "RecipeValidationError",
    "derive_server_name",
    "escape_for_html",
    "generate_install_recipe",
    "normalize_ecosystem",
    "validate_env_vars",
    "validate_package_name",
    "validate_pinned_version",
]
