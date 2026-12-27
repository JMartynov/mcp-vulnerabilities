"""Unit and ATDD tests for deterministic install recipes (Task 177)."""

from __future__ import annotations

import json
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

from mcp_vulnerabilities.audit.recipes import (
    SUPPORTED_CLIENTS,
    SUPPORTED_ECOSYSTEMS,
    RecipeValidationError,
    derive_server_name,
    escape_for_html,
    generate_install_recipe,
    normalize_ecosystem,
    validate_env_vars,
    validate_package_name,
    validate_pinned_version,
)


class TestEcosystemRecipes:
    """AC 1: Pinned, copy-paste-safe CLI commands and valid client JSON snippets."""

    def test_npm_scoped_package_recipe(self) -> None:
        recipe = generate_install_recipe(
            "npm",
            "@modelcontextprotocol/server-filesystem",
            "0.6.2",
        )
        assert recipe.is_safe is True
        assert recipe.status == "safe"
        assert recipe.ecosystem == "npm"
        assert recipe.cli_command == "npx -y @modelcontextprotocol/server-filesystem@0.6.2"
        assert recipe.alternate_commands["npm"] == (
            "npm install -g @modelcontextprotocol/server-filesystem@0.6.2"
        )
        assert shlex.split(recipe.cli_command) == [
            "npx",
            "-y",
            "@modelcontextprotocol/server-filesystem@0.6.2",
        ]
        assert recipe.server_name == "modelcontextprotocol-server-filesystem"
        assert set(recipe.client_configs) == set(SUPPORTED_CLIENTS)
        assert set(recipe.client_snippets) == set(SUPPORTED_CLIENTS)

        for client, snippet in recipe.client_snippets.items():
            parsed = json.loads(snippet)
            assert parsed == recipe.client_configs[client]

        claude = recipe.client_configs["claude_desktop"]
        assert claude["mcpServers"][recipe.server_name] == {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2"],
        }
        vscode = recipe.client_configs["vscode"]
        assert vscode["servers"][recipe.server_name] == {
            "type": "stdio",
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2"],
        }

    def test_pypi_recipe_with_uvx_pipx_and_env(self) -> None:
        recipe = generate_install_recipe(
            "PyPI",
            "mcp-server-sqlite",
            "2025.1.14",
            env_vars=["DB_PATH", "API_TOKEN"],
        )
        assert recipe.ecosystem == "pypi"
        assert recipe.cli_command == "uvx mcp-server-sqlite==2025.1.14"
        assert recipe.alternate_commands["pipx"] == "pipx run mcp-server-sqlite==2025.1.14"
        assert recipe.alternate_commands["pip"] == "pip install mcp-server-sqlite==2025.1.14"
        assert recipe.env == {
            "API_TOKEN": "<YOUR_API_TOKEN>",
            "DB_PATH": "<YOUR_DB_PATH>",
        }
        mcp_json = json.loads(recipe.client_snippets["mcp.json"])
        assert mcp_json["mcpServers"]["mcp-server-sqlite"]["env"] == {
            "API_TOKEN": "<YOUR_API_TOKEN>",
            "DB_PATH": "<YOUR_DB_PATH>",
        }

    def test_docker_pinned_tag_and_digest_recipes(self) -> None:
        tag_recipe = generate_install_recipe(
            "docker",
            "ghcr.io/modelcontextprotocol/server-github",
            "1.4.0",
            env_vars=["GITHUB_PERSONAL_ACCESS_TOKEN"],
        )
        assert tag_recipe.cli_command == (
            "docker run -i --rm -e GITHUB_PERSONAL_ACCESS_TOKEN "
            "ghcr.io/modelcontextprotocol/server-github:1.4.0"
        )
        assert tag_recipe.alternate_commands["docker_pull"] == (
            "docker pull ghcr.io/modelcontextprotocol/server-github:1.4.0"
        )
        cursor_cfg = json.loads(tag_recipe.client_snippets["cursor"])
        entry = cursor_cfg["mcpServers"][tag_recipe.server_name]
        assert entry["command"] == "docker"
        assert entry["args"] == [
            "run",
            "-i",
            "--rm",
            "-e",
            "GITHUB_PERSONAL_ACCESS_TOKEN",
            "ghcr.io/modelcontextprotocol/server-github:1.4.0",
        ]
        assert entry["env"] == {
            "GITHUB_PERSONAL_ACCESS_TOKEN": "<YOUR_GITHUB_PERSONAL_ACCESS_TOKEN>"
        }

        digest = "sha256:" + "a" * 64
        digest_recipe = generate_install_recipe("oci", "mcp/server-fetch", digest)
        assert digest_recipe.ecosystem == "docker"
        assert digest_recipe.cli_command == f"docker run -i --rm mcp/server-fetch@{digest}"

    def test_cargo_go_and_maven_recipes(self) -> None:
        cargo = generate_install_recipe("cargo", "mcp-server-fs", "0.3.1")
        assert cargo.cli_command == "cargo install mcp-server-fs --version 0.3.1 --locked"

        go_no_v = generate_install_recipe("golang", "github.com/example/mcp-tool", "1.2.3")
        assert go_no_v.ecosystem == "go"
        assert go_no_v.cli_command == "go install github.com/example/mcp-tool@v1.2.3"
        assert go_no_v.command == "mcp-tool"

        go_with_v = generate_install_recipe("go", "github.com/example/mcp-tool", "v1.2.3")
        assert go_with_v.cli_command == "go install github.com/example/mcp-tool@v1.2.3"

        maven = generate_install_recipe("maven", "io.modelcontextprotocol:mcp-server", "0.9.0")
        assert maven.cli_command == (
            "mvn dependency:get -Dartifact=io.modelcontextprotocol:mcp-server:0.9.0"
        )
        assert maven.alternate_commands["jbang"] == "jbang io.modelcontextprotocol:mcp-server:0.9.0"

    def test_go_major_version_binary_name(self) -> None:
        v2 = generate_install_recipe("go", "github.com/org/repo/v2", "2.1.0")
        assert v2.cli_command == "go install github.com/org/repo/v2@v2.1.0"
        assert v2.command == "repo"
        claude_cfg = json.loads(v2.client_snippets["claude_desktop"])
        assert claude_cfg["mcpServers"][v2.server_name]["command"] == "repo"

        v12 = generate_install_recipe("go", "github.com/org/repo/v12", "12.0.1")
        assert v12.command == "repo"

        non_major = generate_install_recipe("go", "github.com/org/repo/v2alpha", "1.0.0")
        assert non_major.command == "v2alpha"

    def test_aliases_and_deterministic_serialization(self) -> None:
        assert normalize_ecosystem("Node") == "npm"
        assert normalize_ecosystem("python") == "pypi"
        assert normalize_ecosystem("crates.io") == "cargo"
        assert normalize_ecosystem("golang") == "go"
        assert normalize_ecosystem("java") == "maven"
        assert normalize_ecosystem("container") == "docker"
        assert len(SUPPORTED_ECOSYSTEMS) == 6

        r1 = generate_install_recipe("npm", "example-mcp", "1.0.0", env_vars=["Z_KEY", "A_KEY"])
        r2 = generate_install_recipe("npm", "example-mcp", "1.0.0", env_vars=["A_KEY", "Z_KEY"])
        assert json.dumps(r1.to_dict(), sort_keys=True) == json.dumps(r2.to_dict(), sort_keys=True)


class TestVulnerableVersionGuard:
    """AC 2: Vulnerable releases never emit unqualified safe install recipes."""

    def test_vulnerable_with_fixed_version_warns_and_points_to_fix(self) -> None:
        recipe = generate_install_recipe(
            "npm",
            "@acme/mcp-db",
            "1.0.0",
            is_vulnerable=True,
            recommended_safe_version="1.2.4",
            advisory_ids=["GHSA-1234-5678-90ab", "CVE-2025-0001"],
        )
        assert recipe.is_safe is False
        assert recipe.status == "vulnerable_with_fix"
        assert recipe.cli_command is None
        assert recipe.alternate_commands == {}
        assert recipe.client_configs == {}
        assert recipe.client_snippets == {}
        assert recipe.warning is not None
        assert "1.0.0" in recipe.warning
        assert "1.2.4" in recipe.warning
        assert "CVE-2025-0001" in recipe.warning
        assert "GHSA-1234-5678-90ab" in recipe.warning
        assert recipe.recommended_safe_version == "1.2.4"
        assert recipe.recommended_recipe is not None
        assert recipe.recommended_recipe.is_safe is True
        assert recipe.recommended_recipe.cli_command == "npx -y @acme/mcp-db@1.2.4"

    def test_vulnerable_without_fix_warns_with_no_recipe(self) -> None:
        recipe = generate_install_recipe(
            "pypi",
            "vuln-mcp",
            "0.1.0",
            is_vulnerable=True,
            advisory_ids=["OSV-2025-9999"],
        )
        assert recipe.is_safe is False
        assert recipe.status == "vulnerable_no_fix"
        assert recipe.cli_command is None
        assert recipe.recommended_recipe is None
        assert recipe.warning is not None
        assert "no fixed version" in recipe.warning.lower()

    def test_vulnerable_same_recommended_version_rejected(self) -> None:
        with pytest.raises(RecipeValidationError):
            generate_install_recipe(
                "npm",
                "vuln-mcp",
                "1.0.0",
                is_vulnerable=True,
                recommended_safe_version="1.0.0",
            )

    @pytest.mark.parametrize(
        ("eco", "vuln_ver", "safe_ver"),
        [
            ("npm", "1.2.3", "1.2.2"),
            ("npm", "1.10.0", "1.2.0"),
            ("pypi", "2.0.0", "1.9.9"),
            ("go", "v1.5.0", "v1.4.9"),
            ("go", "v2.0.0", "1.9.9"),
        ],
    )
    def test_vulnerable_semver_downgrade_rejected(
        self, eco: str, vuln_ver: str, safe_ver: str
    ) -> None:
        pkg = "github.com/org/repo" if eco == "go" else "vuln-mcp"
        with pytest.raises(RecipeValidationError, match="must not be lower"):
            generate_install_recipe(
                eco,
                pkg,
                vuln_ver,
                is_vulnerable=True,
                recommended_safe_version=safe_ver,
            )

    def test_vulnerable_semver_upgrade_and_non_semver_passthrough(self) -> None:
        upgraded = generate_install_recipe(
            "npm",
            "acme-mcp",
            "1.2.0",
            is_vulnerable=True,
            recommended_safe_version="1.10.0",
        )
        assert upgraded.status == "vulnerable_with_fix"
        assert upgraded.recommended_safe_version == "1.10.0"

        digest_to_tag = generate_install_recipe(
            "docker",
            "mcp/server-fetch",
            "sha256:" + "a" * 64,
            is_vulnerable=True,
            recommended_safe_version="1.0.0",
        )
        assert digest_to_tag.recommended_safe_version == "1.0.0"

        prerelease = generate_install_recipe(
            "npm",
            "acme-mcp",
            "1.2.3-rc.1",
            is_vulnerable=True,
            recommended_safe_version="1.2.2",
        )
        assert prerelease.recommended_safe_version == "1.2.2"

        two_part = generate_install_recipe(
            "pypi",
            "acme-mcp",
            "2025.1",
            is_vulnerable=True,
            recommended_safe_version="2024.12",
        )
        assert two_part.recommended_safe_version == "2024.12"

        same_numeric_go = generate_install_recipe(
            "go",
            "github.com/org/repo",
            "v1.2.3",
            is_vulnerable=True,
            recommended_safe_version="1.2.3",
        )
        assert same_numeric_go.recommended_safe_version == "1.2.3"


class TestSecurityAndValidation:
    """AC 3: Strict input validation prevents command injection, unpinned installs, and XSS."""

    @pytest.mark.parametrize(
        "bad_pkg",
        [
            "pkg;rm -rf /",
            "pkg && whoami",
            "pkg|cat /etc/passwd",
            "$(id)",
            "`whoami`",
            "pkg\nmalicious",
            "../evil",
            "--option-injection",
            "<script>alert(1)</script>",
            "pkg'quote",
            'pkg"double',
            "pkg with space",
            "",
        ],
    )
    def test_rejects_shell_metacharacters_in_package_name(self, bad_pkg: str) -> None:
        with pytest.raises(RecipeValidationError):
            validate_package_name("npm", bad_pkg)
        with pytest.raises(RecipeValidationError):
            generate_install_recipe("npm", bad_pkg, "1.0.0")

    @pytest.mark.parametrize(
        "bad_ver",
        [
            "",
            "latest",
            "LATEST",
            "next",
            "canary",
            "nightly",
            "edge",
            "main",
            "master",
            "1.x",
            "1.x.0",
            "1.X.2",
            "1.x-beta",
            "1.x+build",
            "1.x_1",
            "1.2.*",
            "^1.2.3",
            "~1.2.3",
            ">=1.0.0",
            "1.0.0;id",
            "1.0.0$(evil)",
            "1.0.0 && curl x",
            "1.0.0\nid",
            " 1.0.0 ",
        ],
    )
    def test_rejects_unpinned_or_malicious_versions(self, bad_ver: str) -> None:
        with pytest.raises(RecipeValidationError):
            validate_pinned_version("npm", bad_ver)
        with pytest.raises(RecipeValidationError):
            generate_install_recipe("pypi", "valid-pkg", bad_ver)

    def test_rejects_unknown_ecosystem(self) -> None:
        with pytest.raises(RecipeValidationError, match="Unsupported ecosystem"):
            generate_install_recipe("rubygems", "evil-gem", "1.0.0")

    def test_rejects_docker_tag_in_image_name(self) -> None:
        with pytest.raises(RecipeValidationError):
            validate_package_name("docker", "mcp/server:latest")
        with pytest.raises(RecipeValidationError):
            validate_package_name("docker", "mcp/server@sha256:" + "a" * 64)

    @pytest.mark.parametrize(
        "bad_tag",
        [
            "1.0-latest",
            "latest-amd64",
            "1.0.latest.2",
            "1.0-nightly",
            "nightly_2025",
            "edge-arm64",
            "2.0-edge",
            "1.0-canary",
            "canary-linux",
            "1.0-snapshot",
            "snapshot-20250101",
            "v1-LATEST-amd64",
        ],
    )
    def test_rejects_compound_docker_floating_tags(self, bad_tag: str) -> None:
        with pytest.raises(RecipeValidationError):
            validate_pinned_version("docker", bad_tag)
        with pytest.raises(RecipeValidationError):
            generate_install_recipe("docker", "mcp/server-fetch", bad_tag)

    def test_accepts_non_floating_docker_tags_and_x_substrings(self) -> None:
        assert validate_pinned_version("docker", "1.2.3-knowledge") == "1.2.3-knowledge"
        assert validate_pinned_version("docker", "1.2.3-snapshots") == "1.2.3-snapshots"
        assert validate_pinned_version("npm", "1.2.3-extra") == "1.2.3-extra"
        assert validate_pinned_version("npm", "1.2.3-x86_64") == "1.2.3-x86_64"

    def test_rejects_malicious_env_vars_and_placeholders(self) -> None:
        with pytest.raises(RecipeValidationError):
            validate_env_vars(["BAD-KEY"])
        with pytest.raises(RecipeValidationError):
            validate_env_vars(["lower_key"])
        with pytest.raises(RecipeValidationError):
            validate_env_vars({"API_KEY": "$(cat /etc/passwd)"})
        with pytest.raises(RecipeValidationError):
            validate_env_vars({"API_KEY": "val;rm -rf /"})
        with pytest.raises(RecipeValidationError):
            validate_env_vars({"API_KEY": "has space"})

    def test_accepts_safe_env_placeholder_mapping(self) -> None:
        env = validate_env_vars({"API_KEY": "<YOUR_API_KEY>", "HOST": "localhost"})
        assert env == {"API_KEY": "<YOUR_API_KEY>", "HOST": "localhost"}

    def test_rejects_invalid_explicit_server_name(self) -> None:
        with pytest.raises(RecipeValidationError):
            derive_server_name("valid-pkg", "<img src=x onerror=alert(1)>")

    def test_advisory_ids_sanitized(self) -> None:
        recipe = generate_install_recipe(
            "npm",
            "acme-mcp",
            "1.0.0",
            is_vulnerable=True,
            advisory_ids=["CVE-2025-1111", "<script>alert(1)</script>", "bad;id"],
        )
        assert recipe.advisory_ids == ("CVE-2025-1111",)
        assert "<script>" not in (recipe.warning or "")

    def test_escape_for_html_neutralizes_xss(self) -> None:
        escaped = escape_for_html('<script>"x\'&y</script>')
        assert "<" not in escaped
        assert ">" not in escaped
        assert '"' not in escaped
        assert "'" not in escaped
        assert "&amp;" in escaped


class TestPortalIntegration:
    """AC 4: Web Security Explorer renders accessible, escaped install recipes."""

    def test_app_js_wires_install_recipes_safely(self) -> None:
        app_js = Path("docs/app.js").read_text(encoding="utf-8")
        assert "function buildInstallRecipeData(" in app_js
        assert "function renderInstallRecipesHtml(" in app_js
        assert "function bindInstallRecipeEvents(" in app_js
        assert 'role="tablist"' in app_js
        assert 'role="tab"' in app_js
        assert 'role="tabpanel"' in app_js
        assert 'aria-live="polite"' in app_js
        assert "RECIPE_FLOATING_VERSIONS" in app_js
        assert "RECIPE_FORBIDDEN_RE" in app_js
        assert "RECIPE_WILDCARD_RE" in app_js
        assert "RECIPE_DOCKER_FLOATING_TAG_RE" in app_js
        assert "copyTextToClipboard(" in app_js
        assert "isVulnerable" in app_js

    def test_app_js_build_install_recipe_data_node_parity(self) -> None:
        node = shutil.which("node")
        if node is None:
            pytest.skip("node is not installed")

        app_js = Path("docs/app.js").read_text(encoding="utf-8")
        start_marker = "  const RECIPE_ECOSYSTEM_ALIASES = {"
        end_marker = "\n  function renderInstallRecipesHtml("
        start = app_js.index(start_marker)
        end = app_js.index(end_marker, start)
        snippet = app_js[start:end]

        script = f"""
const assert = require("assert");
{snippet}

// Safe npm recipe parity
const npmRecipe = buildInstallRecipeData("npm", "@acme/mcp-server", "1.2.3", ["API_KEY"]);
assert.ok(npmRecipe);
assert.strictEqual(npmRecipe.cliCommand, "npx -y @acme/mcp-server@1.2.3");
assert.deepStrictEqual(
  JSON.parse(npmRecipe.clientSnippets.claude_desktop).mcpServers["acme-mcp-server"].env,
  {{ API_KEY: "<YOUR_API_KEY>" }}
);

// Defense-in-depth isVulnerable guard
assert.strictEqual(buildInstallRecipeData("npm", "@acme/mcp-server", "1.2.3", [], true), null);

// Non-trailing wildcards rejected
for (const badVer of ["1.x", "1.x.0", "1.X.2", "1.x-beta", "1.x+build", "1.x_1"]) {{
  assert.strictEqual(buildInstallRecipeData("npm", "acme-mcp", badVer), null, `expected reject for ${{badVer}}`);
}}

// Valid version containing non-wildcard 'x' accepted
assert.ok(buildInstallRecipeData("npm", "acme-mcp", "1.2.3-extra"));
assert.ok(buildInstallRecipeData("npm", "acme-mcp", "1.2.3-x86_64"));

// Compound floating Docker tags rejected
for (const badTag of ["1.0-latest", "latest-amd64", "1.0.latest.2", "1.0_nightly_linux", "edge-arm64", "2.0-edge", "1.0-canary", "1.0-snapshot", "snapshot-20250101", "v1-LATEST-amd64"]) {{
  assert.strictEqual(buildInstallRecipeData("docker", "mcp/server-fetch", badTag), null, `expected reject for ${{badTag}}`);
}}

// Valid Docker tags & digest accepted
assert.ok(buildInstallRecipeData("docker", "mcp/server-fetch", "1.4.0"));
assert.ok(buildInstallRecipeData("docker", "mcp/server-fetch", "1.2.3-knowledge"));
assert.ok(buildInstallRecipeData("docker", "mcp/server-fetch", "sha256:" + "a".repeat(64)));

// Go major-versioned module paths strip /vN suffix for binary name
const goV2 = buildInstallRecipeData("go", "github.com/org/repo/v2", "2.1.0");
assert.ok(goV2);
assert.strictEqual(goV2.cliCommand, "go install github.com/org/repo/v2@v2.1.0");
assert.strictEqual(JSON.parse(goV2.clientSnippets.claude_desktop).mcpServers[goV2.serverName].command, "repo");

const goV12 = buildInstallRecipeData("go", "github.com/org/repo/v12", "12.0.1");
assert.ok(goV12);
assert.strictEqual(JSON.parse(goV12.clientSnippets.claude_desktop).mcpServers[goV12.serverName].command, "repo");

const goNonMajor = buildInstallRecipeData("go", "github.com/org/repo/v2alpha", "1.0.0");
assert.ok(goNonMajor);
assert.strictEqual(JSON.parse(goNonMajor.clientSnippets.claude_desktop).mcpServers[goNonMajor.serverName].command, "v2alpha");

// Guarded clipboard helper calls onFailure when clipboard API is absent
let fallbackCalled = false;
copyTextToClipboard("cmd", () => {{ throw new Error("unexpected success"); }}, () => {{ fallbackCalled = true; }});
assert.strictEqual(fallbackCalled, true);

console.log("NODE_PARITY_OK");
"""
        proc = subprocess.run(
            [node, "-e", script],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"node failed: {proc.stderr}\n{proc.stdout}"
        assert "NODE_PARITY_OK" in proc.stdout

    def test_style_css_includes_recipe_styles(self) -> None:
        css = Path("docs/style.css").read_text(encoding="utf-8")
        assert ".install-recipes-box" in css
        assert ".install-recipe-tabs" in css
        assert ".install-recipe-tab" in css
        assert ".btn-copy-recipe.copied" in css
        assert ".sr-only" in css
