"""Workflow YAML invariant tests for concurrency groups and self-trigger exclusion."""

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_DIR = REPO_ROOT / ".github" / "workflows"


def _load_workflow(name: str) -> dict:
    return yaml.safe_load((WORKFLOW_DIR / name).read_text(encoding="utf-8"))


def _events(workflow: dict) -> dict:
    # PyYAML parses unquoted YAML `on:` as boolean True.
    return workflow.get(True, workflow.get("on", {}))


def test_daily_sync_excludes_init_version_bump_from_push_paths():
    """daily_sync.yml must exclude src/mcp_vulnerabilities/__init__.py from push triggers."""
    wf = _load_workflow("daily_sync.yml")
    events = _events(wf)
    push_paths = events.get("push", {}).get("paths", [])

    assert "!src/mcp_vulnerabilities/__init__.py" in push_paths


def test_sync_workflows_use_distinct_non_cancelling_concurrency_groups():
    """daily_sync.yml and cross_repo_sync.yml must not share a concurrency group."""
    daily_wf = _load_workflow("daily_sync.yml")
    cross_wf = _load_workflow("cross_repo_sync.yml")

    daily_conc = daily_wf.get("concurrency", {})
    cross_conc = cross_wf.get("concurrency", {})

    assert daily_conc.get("group") == "mcp-vuln-data-sync"
    assert cross_conc.get("group") == "mcp-vuln-cross-repo-sync"
    assert daily_conc.get("group") != cross_conc.get("group")

    assert daily_conc.get("cancel-in-progress") is False
    assert cross_conc.get("cancel-in-progress") is False
