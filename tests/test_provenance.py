from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_vulnerabilities.provenance import (
    find_at_mentions,
    resolve_provenance_urls,
    summarize_osv_directory,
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
