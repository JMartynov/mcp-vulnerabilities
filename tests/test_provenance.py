from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from mcp_vulnerabilities.provenance import (
    MAX_SYNC_DELTA_CHARS,
    extract_fingerprints_delta_counts,
    extract_staged_vulnerability_delta,
    find_at_mentions,
    format_commit_message,
    format_pr_body,
    format_sync_delta_markdown,
    resolve_provenance_urls,
    sanitize_at_mentions,
    summarize_osv_directory,
    truncate_sync_delta,
    validate_osv_aliases_related,
)

def test_resolve_provenance_urls_none():
    result = resolve_provenance_urls("GHSA-1234", aliases=None)
    assert result["osv"] == "https://osv.dev/vulnerability/GHSA-1234"
    assert result["ghsa"] == "https://github.com/advisories/GHSA-1234"
    assert "cve" not in result

def test_resolve_provenance_urls_empty_list():
    result = resolve_provenance_urls("GHSA-1234", aliases=[])
    assert result["osv"] == "https://osv.dev/vulnerability/GHSA-1234"
    assert result["ghsa"] == "https://github.com/advisories/GHSA-1234"
    assert "cve" not in result

def test_resolve_provenance_urls_list():
    result = resolve_provenance_urls("GHSA-1234", aliases=["CVE-2024-1234"])
    assert result["osv"] == "https://osv.dev/vulnerability/GHSA-1234"
    assert result["ghsa"] == "https://github.com/advisories/GHSA-1234"
    assert result["cve"] == "https://www.cve.org/CVERecord?id=CVE-2024-1234"
    assert result["nvd"] == "https://nvd.nist.gov/vuln/detail/CVE-2024-1234"

def test_resolve_provenance_urls_tuple():
    result = resolve_provenance_urls("GHSA-1234", aliases=("CVE-2024-1234",))
    assert result["osv"] == "https://osv.dev/vulnerability/GHSA-1234"
    assert result["ghsa"] == "https://github.com/advisories/GHSA-1234"
    assert result["cve"] == "https://www.cve.org/CVERecord?id=CVE-2024-1234"
    assert result["nvd"] == "https://nvd.nist.gov/vuln/detail/CVE-2024-1234"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", []),
        ("No mentions here.", []),
        ("Thanks @alice for the report.", ["alice"]),
        ("(@bob)", ["bob"]),
        ('quoted "@carol" mention', ["carol"]),
        ("[@dave]", ["dave"]),
        ("start @erin end", ["erin"]),
        ("@start-of-string", ["start-of-string"]),
        ("repeated @alice and @alice again", ["alice", "alice"]),
        ("ping @user-a and @user-b", ["user-a", "user-b"]),
    ],
)
def test_find_at_mentions_matches(text, expected):
    assert find_at_mentions(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("contact user@example.com for details", []),
        ("email: someone@sub.example.org", []),
        ("See pkg:npm/@scope/pkg@1.0.0 for details", []),
        ("Scope @scope/pkg should not match", []),
        ("maven coordinate org.example:artifact@1.2.3", []),
        ("inline @mentions_like_this_are_too_long_to_be_usernames_here", []),
    ],
)
def test_find_at_mentions_ignores_non_mentions(text, expected):
    assert find_at_mentions(text) == expected


def test_validate_osv_aliases_related_clean():
    vuln = {
        "id": "GHSA-1234",
        "aliases": ["CVE-2024-1234"],
        "related": ["GHSA-5678"],
    }
    assert validate_osv_aliases_related(vuln) == []


def test_validate_osv_aliases_related_overlap():
    vuln = {
        "id": "GHSA-1234",
        "aliases": ["CVE-2024-1234", "GHSA-5678"],
        "related": ["GHSA-5678"],
    }
    errors = validate_osv_aliases_related(vuln)
    assert any("aliases and related overlap" in err for err in errors)
    assert "GHSA-5678" in "\n".join(errors)


def test_validate_osv_aliases_related_self_reference_in_aliases():
    vuln = {"id": "GHSA-1234", "aliases": ["GHSA-1234"], "related": []}
    errors = validate_osv_aliases_related(vuln)
    assert any("lists itself as an alias" in err for err in errors)


def test_validate_osv_aliases_related_self_reference_in_related():
    vuln = {"id": "GHSA-1234", "aliases": [], "related": ["GHSA-1234"]}
    errors = validate_osv_aliases_related(vuln)
    assert any("lists itself as a related id" in err for err in errors)


def test_validate_osv_aliases_related_missing_id():
    errors = validate_osv_aliases_related({})
    assert errors and "missing required 'id'" in errors[0]


def _write_advisory(base: Path, filename: str, data: dict) -> None:
    (base / f"{filename}.json").write_text(json.dumps(data), encoding="utf-8")


def test_summarize_osv_directory_counts(tmp_path: Path):
    _write_advisory(
        tmp_path,
        "GHSA-1",
        {
            "id": "GHSA-1",
            "summary": "a",
            "details": "b",
            "aliases": ["CVE-2024-1"],
            "related": ["GHSA-2"],
        },
    )
    _write_advisory(
        tmp_path,
        "GHSA-2",
        {
            "id": "GHSA-2",
            "summary": "c",
            "details": "d",
            "aliases": ["CVE-2024-2", "GHSA-3"],
            "related": ["GHSA-3"],
        },
    )
    summary = summarize_osv_directory(tmp_path)
    assert summary["advisory_count"] == 2
    assert summary["aliases_count"] == 3
    assert summary["related_count"] == 2
    assert summary["overlap_count"] == 1


def test_summarize_osv_directory_empty(tmp_path: Path):
    assert summarize_osv_directory(tmp_path) == {
        "advisory_count": 0,
        "aliases_count": 0,
        "related_count": 0,
        "overlap_count": 0,
    }


def test_summarize_osv_directory_skips_index_and_state(tmp_path: Path):
    (tmp_path / "index.json").write_text('{"vulnerabilities": []}', encoding="utf-8")
    (tmp_path / "sync_state.json").write_text("{}", encoding="utf-8")
    _write_advisory(
        tmp_path,
        "GHSA-9",
        {"id": "GHSA-9", "summary": "s", "details": "d", "aliases": [], "related": []},
    )
    summary = summarize_osv_directory(tmp_path)
    assert summary["advisory_count"] == 1


# ---------------------------------------------------------------------------
# Staged vulnerability delta extraction
# ---------------------------------------------------------------------------


def _init_git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=repo, check=True)
    (repo / "data" / "vulnerabilities").mkdir(parents=True, exist_ok=True)
    return repo


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def _git_add_commit(repo: Path, message: str = "init") -> None:
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", message], cwd=repo, check=True)


def test_extract_staged_delta_new_vulnerabilities(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    _write_json(repo / "data" / "vulnerabilities" / "GHSA-back.json", {"id": "GHSA-back"})
    _git_add_commit(repo)

    advisory = {
        "id": "GHSA-1111",
        "aliases": ["CVE-2024-1111"],
        "affected": [
            {
                "package": {
                    "name": "@scope/pkg",
                    "ecosystem": "npm",
                    "purl": "pkg:npm/%40scope/pkg",
                },
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "1.2.3"}],
                    }
                ],
            }
        ],
        "references": [
            {"type": "REPOSITORY", "url": "https://github.com/example/pkg"},
            {"type": "ADVISORY", "url": "https://github.com/advisories/GHSA-1111"},
        ],
    }
    _write_json(repo / "data" / "vulnerabilities" / "GHSA-1111.json", advisory)
    subprocess.run(["git", "add", "data/vulnerabilities/GHSA-1111.json"], cwd=repo, check=True)

    delta = extract_staged_vulnerability_delta(repo)
    assert len(delta["new_vulnerabilities"]) == 1
    entry = delta["new_vulnerabilities"][0]
    assert entry["id"] == "GHSA-1111"
    assert "CVE-2024-1111" in entry["aliases"]
    assert entry["packages"][0]["purl"] == "pkg:npm/%40scope/pkg"
    assert entry["repo_url"] == "https://github.com/example/pkg"
    assert entry["advisory_url"] == "https://github.com/advisories/GHSA-1111"
    assert delta["fixed_vulnerabilities"] == []
    assert delta["routine_modified_count"] == 0


def test_extract_staged_delta_without_head(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    _write_json(repo / "data" / "vulnerabilities" / "GHSA-noh-1.json", {"id": "GHSA-noh-1"})
    subprocess.run(["git", "add", "data/vulnerabilities/GHSA-noh-1.json"], cwd=repo, check=True)
    delta = extract_staged_vulnerability_delta(repo)
    assert [v["id"] for v in delta["new_vulnerabilities"]] == ["GHSA-noh-1"]


def test_extract_staged_delta_fixed_vulnerabilities(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    path = repo / "data" / "vulnerabilities" / "GHSA-2222.json"
    base = {
        "id": "GHSA-2222",
        "aliases": ["CVE-2024-2222"],
        "affected": [
            {
                "package": {"name": "pkg-a", "ecosystem": "PyPI", "purl": "pkg:pypi/pkg-a"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}
                ],
            }
        ],
        "references": [{"type": "FIX", "url": "https://github.com/example/pkg-a/commit/abc"}],
    }
    _write_json(path, base)
    _git_add_commit(repo)

    modified = json.loads(json.dumps(base))
    modified["affected"][0]["ranges"][0]["events"].append({"fixed": "1.1.0"})
    _write_json(path, modified)
    subprocess.run(["git", "add", "data/vulnerabilities/GHSA-2222.json"], cwd=repo, check=True)

    delta = extract_staged_vulnerability_delta(repo)
    assert len(delta["fixed_vulnerabilities"]) == 1
    entry = delta["fixed_vulnerabilities"][0]
    assert entry["id"] == "GHSA-2222"
    assert "1.1.0" in entry["fixed_versions"]
    assert entry["fix_url"] == "https://github.com/example/pkg-a/commit/abc"
    assert delta["new_vulnerabilities"] == []
    assert delta["routine_modified_count"] == 0


def test_extract_staged_delta_routine_changes(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    path = repo / "data" / "vulnerabilities" / "GHSA-3333.json"
    base = {
        "id": "GHSA-3333",
        "affected": [
            {
                "package": {"name": "pkg-b", "ecosystem": "npm", "purl": "pkg:npm/%40scope/pkg-b"},
                "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}
                ],
            }
        ],
        "references": [{"type": "WEB", "url": "https://example.com/a"}],
    }
    _write_json(path, base)
    _git_add_commit(repo)

    modified = json.loads(json.dumps(base))
    modified["affected"][0]["package"]["purl"] = "pkg:npm/@scope/pkg-b"  # %40 -> @
    modified["references"] = [{"type": "WEB", "url": "https://example.com/b"}]
    _write_json(path, modified)
    subprocess.run(["git", "add", "data/vulnerabilities/GHSA-3333.json"], cwd=repo, check=True)

    delta = extract_staged_vulnerability_delta(repo)
    assert delta["fixed_vulnerabilities"] == []
    assert delta["routine_modified_count"] == 1


def _sample_delta() -> dict:
    return {
        "new_vulnerabilities": [
            {
                "id": "GHSA-1111",
                "aliases": ["CVE-2024-1111"],
                "packages": [
                    {"name": "@scope/pkg", "ecosystem": "npm", "purl": "pkg:npm/%40scope/pkg"}
                ],
                "repo_url": "https://github.com/example/pkg",
                "advisory_url": "https://github.com/advisories/GHSA-1111",
            }
        ],
        "fixed_vulnerabilities": [
            {
                "id": "GHSA-2222",
                "aliases": [],
                "packages": [
                    {"name": "pkg-a", "ecosystem": "PyPI", "purl": "pkg:pypi/pkg-a"}
                ],
                "fixed_versions": ["1.1.0"],
                "repo_url": "https://github.com/example/pkg-a",
                "fix_url": "https://github.com/example/pkg-a/commit/abc",
                "advisory_url": "https://github.com/advisories/GHSA-2222",
            }
        ],
        "routine_modified_count": 3,
        "deleted_count": 0,
    }


def test_format_sync_delta_markdown_no_tables_and_no_mentions():
    md = format_sync_delta_markdown(
        _sample_delta(),
        version="1.2.3",
        is_release=True,
        summary={
            "advisory_count": 10,
            "aliases_count": 2,
            "related_count": 1,
            "overlap_count": 0,
        },
        sha256s={"vulnerabilities.json.gz": "deadbeef"},
    )
    assert "|---" not in md
    assert "|" not in md
    assert "`pkg:npm/%40scope/pkg`" in md
    assert "New Vulnerabilities: 1" in md
    assert "Fixed Vulnerabilities: 1" in md
    assert "Routine updates / normalizations: 3" in md
    assert find_at_mentions(md) == []


def test_format_sync_delta_markdown_embeds_fingerprints_delta_verbatim():
    fingerprints = "## mcp-fingerprints Release Delta\n\n- Added: 4\n- Updated: 2\n\nThanks!"
    md = format_sync_delta_markdown(
        _sample_delta(), version="1.2.3", is_release=True, fingerprints_delta=fingerprints
    )
    assert "mcp-fingerprints Added / Updated: 4 / 2" in md
    assert fingerprints in md
    assert md.index("## Fixed Vulnerabilities") < md.index("## mcp-fingerprints Release Delta")


def test_extract_fingerprints_delta_counts():
    assert extract_fingerprints_delta_counts("") == (None, None)
    assert extract_fingerprints_delta_counts("- Added: 4\n- Updated: 2") == (4, 2)
    assert extract_fingerprints_delta_counts("Added (7)\nUpdated (3)") == (7, 3)
    assert extract_fingerprints_delta_counts("no counts here") == (None, None)


def test_sanitize_at_mentions_defuses_and_preserves_emails_and_purls():
    text = (
        "Thanks @alice and @bob for reports. mail me at user@example.com "
        "scope @scope/pkg purl pkg:npm/@scope/pkg@1.0.0"
    )
    sanitized = sanitize_at_mentions(text)
    assert find_at_mentions(sanitized) == []
    assert "user@example.com" in sanitized
    assert "@scope/pkg" in sanitized
    assert "pkg:npm/@scope/pkg@1.0.0" in sanitized


def test_truncate_sync_delta_preserves_prefix_and_suffix():
    text = "\n".join(f"line {i}" for i in range(10000))
    result = truncate_sync_delta(
        text,
        max_chars=1000,
        full_doc_path="docs/data/updates/v1.0.0.md",
        prefix="PREFIX\n",
        suffix="\nSUFFIX",
    )
    assert len(result) <= 1000
    assert result.startswith("PREFIX\n")
    assert result.endswith("\nSUFFIX")
    assert "docs/data/updates/v1.0.0.md" in result


def test_format_commit_message_caps_and_preserves_structure():
    assert MAX_SYNC_DELTA_CHARS == 50_000
    big_body = "\n".join(f"- line {i} " + ("x" * 80) for i in range(2000))
    subject = "chore(sync): automated sync of MCP security advisories [skip ci]"
    trailers = [
        "Package-PURL: pkg:pypi/mcp-vulnerabilities@1.2.3",
        "Upstream-Repo: https://github.com/JMartynov/mcp-fingerprints",
    ]
    msg = format_commit_message(
        big_body,
        subject,
        trailers=trailers,
        max_chars=5000,
        full_doc_path="docs/data/updates/v1.2.3.md",
    )
    assert len(msg) <= 5000
    assert msg.startswith(subject)
    assert "Package-PURL: pkg:pypi/mcp-vulnerabilities@1.2.3" in msg
    assert "Upstream-Repo: https://github.com/JMartynov/mcp-fingerprints" in msg
    assert "docs/data/updates/v1.2.3.md" in msg
    assert find_at_mentions(msg) == []


def test_format_pr_body_caps_with_truncation_notice():
    big_body = "\n".join(f"- row {i} " + ("y" * 80) for i in range(2000))
    body = format_pr_body(
        big_body, max_chars=4000, full_doc_path="docs/data/updates/v9.9.9.md"
    )
    assert len(body) <= 4000
    assert "docs/data/updates/v9.9.9.md" in body
    assert (
        "https://github.com/JMartynov/mcp-vulnerabilities/blob/main/docs/data/updates/v9.9.9.md"
        in body
    )
