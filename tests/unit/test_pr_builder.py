"""ATDD unit tests for AC-105.3: PR Builder Real Hashes."""

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

import pytest

from mcp_vulnerabilities.audit.matcher import AuditFinding, AuditReport
from mcp_vulnerabilities.bot.pr_builder import PRBuilder
from mcp_vulnerabilities.bot.scanner import RemediationPlan


def _extract_delta_hashes(body: str) -> tuple[str, str]:
    match = re.search(r"`([^`\s]+)`\s*➔\s*`([^`\s]+)`", body)
    assert match is not None, f"Could not find fingerprint delta line in PR body:\n{body}"
    return match.group(1), match.group(2)


def test_real_config_hashes(tmp_path):
    """AC-105.3: PR body emits real SHA-256 digests of canonical JSON, never placeholders."""
    old_cfg = {"mcpServers": {"srv": {"command": "npx", "args": ["-y", "pkg@1.0.0"]}}}
    new_cfg = {"mcpServers": {"srv": {"command": "npx", "args": ["-y", "pkg@1.0.1"]}}}

    plan = RemediationPlan(
        config_path=Path("claude_desktop_config.json"),
        original_text=json.dumps(old_cfg, indent=2),
        patched_text=json.dumps(new_cfg, indent=2),
        diff_text="-1.0.0\n+1.0.1",
        changes=[
            {
                "server_name": "srv",
                "package_name": "pkg",
                "old_version": "1.0.0",
                "new_version": "1.0.1",
            }
        ],
        report=AuditReport(
            findings=[
                AuditFinding(
                    server_name="srv",
                    package_name="pkg",
                    vulnerability_id="CVE-2026-0001",
                    severity_level="HIGH",
                    cvss_score=7.5,
                    installed_version="1.0.0",
                    fixed_version="1.0.1",
                    affected_range="<1.0.1",
                    summary="Test vuln",
                    is_confirmed=True,
                    references=["https://example.com/CVE-2026-0001"],
                )
            ],
            scanned_servers=[],
        ),
    )

    body = PRBuilder(tmp_path).format_pr_body(plan)
    assert "old_hash" not in body
    assert "new_hash" not in body

    old_digest, new_digest = _extract_delta_hashes(body)
    assert re.fullmatch(r"[0-9a-f]{64}", old_digest)
    assert re.fullmatch(r"[0-9a-f]{64}", new_digest)
    assert old_digest != new_digest

    expected_old = hashlib.sha256(
        json.dumps(old_cfg, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    expected_new = hashlib.sha256(
        json.dumps(new_cfg, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert old_digest == expected_old
    assert new_digest == expected_new


def test_noop_change_equal_hashes(tmp_path):
    """AC-105.3 paired benign control: identical configs produce identical 64-hex digests."""
    cfg_text = json.dumps({"mcpServers": {"srv": {"command": "npx", "args": ["-y", "pkg@1.0.1"]}}})
    plan = RemediationPlan(
        config_path=Path("mcp.json"),
        original_text=cfg_text,
        patched_text=cfg_text,
        diff_text="",
        changes=[],
        report=AuditReport(findings=[], scanned_servers=[]),
    )

    body = PRBuilder(tmp_path).format_pr_body(plan)
    old_digest, new_digest = _extract_delta_hashes(body)
    assert re.fullmatch(r"[0-9a-f]{64}", old_digest)
    assert re.fullmatch(r"[0-9a-f]{64}", new_digest)
    assert old_digest == new_digest


def _run_git(cwd, *args):
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    )


def _setup_remote_pr_repo(tmp_path, pr_branch, pr_file_text):
    origin = tmp_path / "origin.git"
    subprocess.run(
        ["git", "init", "--bare", str(origin)], check=True, capture_output=True
    )
    repo = tmp_path / "work"
    subprocess.run(
        ["git", "clone", str(origin), str(repo)], check=True, capture_output=True
    )
    _run_git(repo, "config", "user.name", "Test User")
    _run_git(repo, "config", "user.email", "test@example.com")
    _run_git(repo, "checkout", "-b", "main")
    (repo / "mcp.json").write_text('{"mcpServers": {}}', encoding="utf-8")
    _run_git(repo, "add", "mcp.json")
    _run_git(repo, "commit", "-m", "initial")
    _run_git(repo, "push", "-u", "origin", "main")

    _run_git(repo, "checkout", "-b", pr_branch)
    (repo / "mcp.json").write_text(pr_file_text, encoding="utf-8")
    _run_git(repo, "add", "mcp.json")
    _run_git(repo, "commit", "-m", "prior pr commit")
    _run_git(repo, "push", "-u", "origin", pr_branch)
    prior_sha = _run_git(repo, "rev-parse", "HEAD").stdout.strip()
    _run_git(repo, "checkout", "main")
    return repo, prior_sha


@pytest.fixture
def fake_gh(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gh = bin_dir / "gh"
    gh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    gh.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    return bin_dir


def _make_plan(repo, patched_text):
    return RemediationPlan(
        config_path=repo / "mcp.json",
        original_text='{"version": "0.9.0"}',
        patched_text=patched_text,
        diff_text="- 0.9.0\n+ 1.0.1",
        changes=[
            {
                "server_name": "srv",
                "package_name": "pkg",
                "old_version": "1.0.0",
                "new_version": "1.0.1",
            }
        ],
        report=AuditReport(findings=[], scanned_servers=[]),
    )


def test_update_existing_remote_pr_branch(tmp_path, monkeypatch, fake_gh):
    pr_branch = "mcp-vuln/fix-pkg-20260101000000"
    repo, prior_sha = _setup_remote_pr_repo(
        tmp_path, pr_branch, '{"version": "0.9.0"}'
    )

    plan = _make_plan(repo, '{"version": "1.0.1"}')

    monkeypatch.setattr(
        PRBuilder,
        "_get_existing_prs",
        lambda self: [{"headRefName": pr_branch, "url": "http://example.com/pr/1"}],
    )

    PRBuilder(repo).create_or_update_pr(plan)

    _run_git(repo, "fetch", "origin")
    new_sha = _run_git(repo, "rev-parse", f"origin/{pr_branch}").stdout.strip()
    parent_sha = _run_git(
        repo, "rev-parse", f"origin/{pr_branch}^"
    ).stdout.strip()
    assert new_sha != prior_sha
    assert parent_sha == prior_sha


def test_noop_update_skips_commit_and_push(tmp_path, monkeypatch, fake_gh):
    pr_branch = "mcp-vuln/fix-pkg-20260101000000"
    patched = '{"version": "1.0.1"}'
    repo, prior_sha = _setup_remote_pr_repo(tmp_path, pr_branch, patched)

    plan = _make_plan(repo, patched)

    monkeypatch.setattr(
        PRBuilder,
        "_get_existing_prs",
        lambda self: [{"headRefName": pr_branch, "url": "http://example.com/pr/1"}],
    )

    PRBuilder(repo).create_or_update_pr(plan)

    _run_git(repo, "fetch", "origin")
    remote_sha = _run_git(repo, "rev-parse", f"origin/{pr_branch}").stdout.strip()
    assert remote_sha == prior_sha
