"""Contract tests for TASK-112-UPSTREAM GitHub workflow repairs (AC-112.2, AC-112.3)."""

from pathlib import Path

import pytest
import yaml

from mcp_vulnerabilities.provenance import find_at_mentions

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_DIR = REPO_ROOT / ".github" / "workflows"


def _load_workflow(name: str) -> dict:
    return yaml.safe_load((WORKFLOW_DIR / name).read_text(encoding="utf-8"))


def _workflow_text(name: str) -> str:
    return (WORKFLOW_DIR / name).read_text(encoding="utf-8")


def _events(workflow: dict) -> dict:
    # PyYAML parses unquoted YAML `on:` as boolean True.
    return workflow.get(True, workflow.get("on", {}))


def test_cross_repo_sync_schedule_staggered_to_0500_utc():
    """AC-112.2: cross_repo_sync.yml runs at 0 5 * * * after mcp-fingerprints (0 4 * * *)."""
    wf = _load_workflow("cross_repo_sync.yml")
    schedules = _events(wf).get("schedule", [])
    crons = [entry.get("cron") for entry in schedules]
    assert crons == ["0 5 * * *"]


def test_cross_repo_sync_dispatch_payload_contract():
    """AC-112.3: cross_repo_sync.yml consumes upstream_version and passports_count."""
    wf = _load_workflow("cross_repo_sync.yml")
    dispatch = _events(wf)["repository_dispatch"]
    assert "upstream_fingerprints_updated" in dispatch["types"]

    text = (WORKFLOW_DIR / "cross_repo_sync.yml").read_text(encoding="utf-8")
    assert "github.event.client_payload.upstream_version" in text
    assert "github.event.client_payload.passports_count" in text


@pytest.mark.parametrize("workflow_name", ["cross_repo_sync.yml", "daily_sync.yml"])
def test_release_assets_and_ref_dispatches(workflow_name: str):
    """AC-112.2: attach snapshot + OSV assets + SHA256SUMS.txt and pass --ref."""
    text = _workflow_text(workflow_name)

    assert (
        "sha256sum vulnerabilities.json.gz dist/osv/all.zip dist/osv/manifest.json > SHA256SUMS.txt"
        in text
    )
    expected_assets = "vulnerabilities.json.gz dist/osv/all.zip dist/osv/manifest.json SHA256SUMS.txt"
    assert f'gh release create "v${{NEW_VERSION}}" {expected_assets}' in text

    for target in ("release.yaml", "docker.yml", "sign_release.yml"):
        expected_cmd = f'gh workflow run {target} --ref "v${{NEW_VERSION}}"'
        assert expected_cmd in text, f"{workflow_name} missing {expected_cmd}"
        assert f"{expected_cmd} || true" not in text, (
            f"{workflow_name} must not swallow dispatch failures for {target}"
        )


@pytest.mark.parametrize("workflow_name", ["cross_repo_sync.yml", "daily_sync.yml"])
def test_sync_workflows_do_not_dispatch_downstream(workflow_name: str):
    """Downstream verityredteam dispatches are retired in favour of an automation branch + PR."""
    text = _workflow_text(workflow_name)

    assert "JMartynov/verityredteam-free" not in text
    assert "JMartynov/verityredteam" not in text
    assert "repos/${target}/dispatches" not in text
    assert "event_type=upstream_vulnerabilities_updated" not in text


@pytest.mark.parametrize("workflow_name", ["cross_repo_sync.yml", "daily_sync.yml"])
def test_sync_workflows_use_automation_branch_and_pr(workflow_name: str):
    """Syncs push to an automation/<name> branch and merge through a pull request."""
    text = _workflow_text(workflow_name)

    assert 'git checkout -B "$SYNC_BRANCH"' in text
    assert 'git push -f -u origin "$SYNC_BRANCH"' in text
    assert "gh pr create --base main" in text
    assert '--head "$SYNC_BRANCH"' in text
    assert "gh pr checks" in text
    assert "gh pr merge --auto --squash" in text
    if workflow_name == "daily_sync.yml":
        assert 'SYNC_BRANCH="automation/daily-sync"' in text
    else:
        assert 'SYNC_BRANCH="automation/cross-repo-sync"' in text


@pytest.mark.parametrize("workflow_name", ["cross_repo_sync.yml", "daily_sync.yml"])
def test_sync_workflows_carry_canonical_trailers(workflow_name: str):
    """Release/sync commits carry canonical Git trailers and no @username mentions."""
    text = _workflow_text(workflow_name)

    assert "Package-PURL: pkg:pypi/mcp-vulnerabilities@${NEW_VERSION}" in text
    assert "Upstream-Repo: https://github.com/JMartynov/mcp-fingerprints" in text
    assert "chore(sync): automated sync of MCP security advisories [skip ci]" in text
    assert find_at_mentions(text) == [], (
        f"{workflow_name} contains an @mention in its content"
    )


@pytest.mark.parametrize("workflow_name", ["cross_repo_sync.yml", "daily_sync.yml"])
def test_sync_workflows_use_repo_dispatch_pat_or_github_token(workflow_name: str):
    text = _workflow_text(workflow_name)
    assert "REPO_DISPATCH_PAT || github.token" in text


def test_cross_repo_sync_exports_osv_bucket_before_pr():
    text = _workflow_text("cross_repo_sync.yml")
    export_cmd = (
        "python -m mcp_vulnerabilities.cli export-osv "
        "--data-dir data/vulnerabilities --output-dir dist/osv"
    )
    assert export_cmd in text
    assert text.index(export_cmd) < text.index("gh pr create --base main")


@pytest.mark.parametrize(
    "workflow_name",
    ["ci.yml", "pages.yml", "sign_release.yml", "docker.yml", "release.yaml"],
)
def test_downstream_triggered_workflows_have_valid_triggers_and_permissions(workflow_name: str):
    """Verify ci.yml, pages.yml, sign_release.yml, docker.yml, release.yaml accept workflow_dispatch."""
    wf = _load_workflow(workflow_name)
    events = _events(wf)
    assert "workflow_dispatch" in events, f"{workflow_name} missing workflow_dispatch trigger"

    if workflow_name == "sign_release.yml":
        perms = wf["jobs"]["sign"]["permissions"]
        assert perms.get("id-token") == "write"
        assert perms.get("contents") == "write"
    elif workflow_name == "pages.yml":
        perms = wf.get("permissions", {})
        assert perms.get("pages") == "write"
        assert perms.get("id-token") == "write"
        text = (WORKFLOW_DIR / workflow_name).read_text(encoding="utf-8")
        assert "actions/upload-pages-artifact@v4" in text
        assert "actions/deploy-pages@v4" in text
    elif workflow_name == "docker.yml":
        perms = wf["jobs"]["build-and-push"]["permissions"]
        assert perms.get("packages") == "write"


def test_release_workflow_attaches_osv_assets_after_pypi_publish():
    """release.yaml attaches OSV assets after PyPI publish and dispatches downstream."""
    text = _workflow_text("release.yaml")

    pypi_publish_idx = text.index("pypa/gh-action-pypi-publish@release/v1")
    osv_assets_idx = text.index("Attach OSV and snapshot assets to GitHub Release")
    dispatch_idx = text.index("Dispatch downstream repository updates (post-PyPI)")

    assert pypi_publish_idx < osv_assets_idx
    assert pypi_publish_idx < dispatch_idx

    assert "dist/osv/all.zip" in text
    assert "dist/osv/manifest.json" in text
    assert (
        "sha256sum vulnerabilities.json.gz dist/osv/all.zip dist/osv/manifest.json > SHA256SUMS.txt"
        in text
    )

    assert "repos/${target}/dispatches" in text
    assert "event_type=upstream_vulnerabilities_updated" in text
    assert "for target in JMartynov/verityredteam-free JMartynov/verityredteam" in text

    wf = _load_workflow("release.yaml")
    perms = wf["jobs"]["pypi-publish"]["permissions"]
    assert perms.get("contents") == "write"
    assert perms.get("attestations") == "write"
    assert perms.get("id-token") == "write"


def test_sign_release_uploads_sigstore_bundles():
    text = _workflow_text("sign_release.yml")

    assert "sigstore/gh-action-sigstore-python@v3.0.0" in text
    assert "Upload Sigstore bundles to GitHub Release" in text
    assert "gh release upload" in text
    assert ".sigstore.json" in text


def test_sign_release_prefers_root_vulnerabilities_gz():
    text = _workflow_text("sign_release.yml")
    assert "cp -f vulnerabilities.json.gz docs/data/vulnerabilities.json.gz" in text
    root_check_idx = text.index("if [ -f vulnerabilities.json.gz ]; then")
    fallback_idx = text.index("elif [ -f docs/data/vulnerabilities.json ]; then")
    assert root_check_idx < fallback_idx


def test_validate_provenance_workflow_contract():
    wf = _load_workflow("validate-provenance.yml")
    events = _events(wf)
    assert "pull_request" in events
    assert "push" in events
    assert "workflow_dispatch" in events

    text = _workflow_text("validate-provenance.yml")
    assert "find_at_mentions" in text
    assert "validate_osv_aliases_related" in text
    assert "fetch-depth: 0" in text


def test_check_cross_refs_workflow_contract():
    wf = _load_workflow("check-cross-refs.yml")
    events = _events(wf)
    assert "pull_request" in events
    assert "workflow_dispatch" in events

    text = _workflow_text("check-cross-refs.yml")
    assert "find_at_mentions" in text
    assert "approved-upstream-ping" in text
    assert "Upstream reference:" in text
    assert "Fixes" in text
    assert "Closes" in text
    assert "Resolves" in text


def test_pr_template_enforces_phase_2_guardrails():
    template = (REPO_ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md").read_text(encoding="utf-8")

    assert "Upstream reference: owner/repo#123" in template
    assert "approved-upstream-ping" in template
    for forbidden in ("Fixes", "Closes", "Resolves"):
        assert forbidden in template
