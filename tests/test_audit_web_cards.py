import os
import sys
import json
import pytest

# Add scripts directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from scripts.audit_web_cards import is_valid_url
from mcp_vulnerabilities.site_builder import _compute_composite_risk, _extract_advisory_severity

def get_highest_cve_severity(advisories):
    rank_map = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "MODERATE": 2, "LOW": 1, "NONE": 0, "UNKNOWN": 0}
    tier_map = {4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW", 0: "LOW"}
    max_rank = 0
    for adv in advisories:
        sev = _extract_advisory_severity(adv)
        rank = rank_map.get(sev.upper(), 0)
        if rank > max_rank:
            max_rank = rank
    if max_rank == 0 and len(advisories) > 0:
        return "HIGH"
    return tier_map[max_rank]

def test_is_valid_url():
    assert is_valid_url("https://example.com")
    assert is_valid_url("http://github.com/foo/bar")
    assert is_valid_url(None)
    assert is_valid_url("")
    assert not is_valid_url("not a url")
    assert is_valid_url("mcp.noteboxd.com")
    assert is_valid_url("github:felixhorobot/Notion-Desktop-MCP")
    assert is_valid_url("gitlab:org/repo")
    assert is_valid_url("bitbucket:org/repo")
    assert is_valid_url("git+https://github.com/org/repo.git")

def test_compute_composite_risk():
    assert _compute_composite_risk("LOW", False, [])[1] == "LOW"
    assert _compute_composite_risk("LOW", True, [{"is_vulnerable": True, "advisories": [{"severity": "HIGH"}]}])[1] == "HIGH"
    assert _compute_composite_risk("CRITICAL", True, [{"is_vulnerable": True, "advisories": [{"severity": "LOW"}]}])[1] == "CRITICAL"
    assert _compute_composite_risk(None, True, [{"is_vulnerable": True, "advisories": []}])[1] == "HIGH"
    assert _compute_composite_risk("MODERATE", True, [{"is_vulnerable": True, "advisories": [{"severity": "CRITICAL"}]}])[1] == "CRITICAL"

def test_get_highest_cve_severity():
    advs = [
        {"database_specific": {"severity": "LOW"}},
        {"database_specific": {"severity": "CRITICAL"}},
        {"database_specific": {"severity": "HIGH"}}
    ]
    assert get_highest_cve_severity(advs) == "CRITICAL"

    assert get_highest_cve_severity([]) == "LOW"

    assert get_highest_cve_severity([{}]) == "CRITICAL"

def test_audit_script_execution(monkeypatch, tmp_path):
    catalog_path = tmp_path / "catalog.json"
    shards_dir = tmp_path / "shards"
    shards_dir.mkdir()
    vuln_dir = tmp_path / "vulns"
    vuln_dir.mkdir()
    report_dir = tmp_path / "reports"

    catalog_data = [
        {
            "id": "MCP:ValidPkg",
            "package_name": "ValidPkg",
            "shard_file": "shard_01.json",
            "is_vulnerable": True,
            "highest_cve_severity": "HIGH",
            "static_risk_tier": "LOW",
            "composite_risk_tier": "HIGH",
            "repository_url": "https://github.com/valid/pkg"
        },
        {
            "id": "MCP:InvalidPkg",
            "package_name": "InvalidPkg",
            "shard_file": "shard_02.json",
            "tools_count": -1,
            "repository_url": "not-a-url"
        }
    ]
    catalog_path.write_text(json.dumps(catalog_data))

    shard_01 = shards_dir / "shard_01.json"
    shard_01.write_text(json.dumps({"ValidPkg": {}}))

    # Missing shard_02 on purpose

    adv_data = {
        "id": "CVE-1234-5678",
        "affected": [
            {"package": {"name": "ValidPkg"}}
        ],
        "database_specific": {"severity": "HIGH"}
    }
    (vuln_dir / "adv1.json").write_text(json.dumps(adv_data))

    monkeypatch.setattr("sys.argv", [
        "audit_web_cards.py",
        "--catalog", str(catalog_path),
        "--shards-dir", str(shards_dir),
        "--vulnerabilities", str(vuln_dir),
        "--report-dir", str(report_dir),
        "--strict"
    ])

    from scripts.audit_web_cards import audit

    with pytest.raises(SystemExit) as e:
        audit()

    assert e.type is SystemExit
    assert e.value.code == 1

    assert (report_dir / "audit_latest.json").exists()

    with open(report_dir / "audit_latest.json") as f:
        report = json.load(f)

    assert report["total_packages"] == 2
    assert report["discrepancies_count"] > 0

    discrepancies_text = " ".join(report["discrepancies"])
    assert "negative tools_count" in discrepancies_text
    assert "invalid repository_url" in discrepancies_text
    assert "missing for InvalidPkg: shard_02.json" in discrepancies_text


def _run_audit(monkeypatch, tmp_path, catalog_data, shards, advisories):
    catalog_path = tmp_path / "catalog.json"
    shards_dir = tmp_path / "shards"
    shards_dir.mkdir()
    vuln_dir = tmp_path / "vulns"
    vuln_dir.mkdir()
    report_dir = tmp_path / "reports"

    catalog_path.write_text(json.dumps(catalog_data))
    for filename, payload in shards.items():
        (shards_dir / filename).write_text(json.dumps(payload))
    for index, payload in enumerate(advisories):
        (vuln_dir / f"adv_{index}.json").write_text(json.dumps(payload))

    monkeypatch.setattr("sys.argv", [
        "audit_web_cards.py",
        "--catalog", str(catalog_path),
        "--shards-dir", str(shards_dir),
        "--vulnerabilities", str(vuln_dir),
        "--report-dir", str(report_dir),
        "--strict",
    ])

    from scripts.audit_web_cards import audit

    exit_code = 0
    try:
        audit()
    except SystemExit as exc:
        exit_code = exc.code if isinstance(exc.code, int) else 1

    report = json.loads((report_dir / "audit_latest.json").read_text())
    return exit_code, report


def test_audit_patched_package_passes(monkeypatch, tmp_path):
    sev, composite = _compute_composite_risk("LOW", False, [])
    catalog = [
        {
            "id": "MCP:PatchedPkg",
            "package_name": "PatchedPkg",
            "ecosystem": "npm",
            "shard_file": "shard_patched.json",
            "latest_version": "2.0.0",
            "is_vulnerable": False,
            "static_risk_tier": "LOW",
            "highest_cve_severity": sev,
            "composite_risk_tier": composite,
            "repository_url": "https://github.com/example/patched",
            "tools_count": 1,
        }
    ]
    advisory = {
        "id": "CVE-2026-00001",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "PatchedPkg"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.15.0"},
                        ],
                    }
                ],
            }
        ],
        "database_specific": {"severity": "HIGH"},
    }

    exit_code, report = _run_audit(
        monkeypatch,
        tmp_path,
        catalog,
        {"shard_patched.json": {"PatchedPkg": {}}},
        [advisory],
    )

    assert exit_code == 0
    assert report["discrepancies_count"] == 0
    assert report["discrepancies"] == []


def test_audit_vulnerable_package_flagged(monkeypatch, tmp_path):
    sev, composite = _compute_composite_risk("LOW", False, [])
    catalog = [
        {
            "id": "MCP:VulnPkg",
            "package_name": "VulnPkg",
            "ecosystem": "npm",
            "shard_file": "shard_vuln.json",
            "latest_version": "1.0.0",
            "is_vulnerable": False,
            "static_risk_tier": "LOW",
            "highest_cve_severity": sev,
            "composite_risk_tier": composite,
            "repository_url": "https://github.com/example/vuln",
            "tools_count": 1,
        }
    ]
    advisory = {
        "id": "CVE-2026-00002",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "VulnPkg"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.15.0"},
                        ],
                    }
                ],
            }
        ],
        "database_specific": {"severity": "HIGH"},
    }

    exit_code, report = _run_audit(
        monkeypatch,
        tmp_path,
        catalog,
        {"shard_vuln.json": {"VulnPkg": {}}},
        [advisory],
    )

    assert exit_code == 1
    discrepancies_text = " ".join(report["discrepancies"])
    assert "should be vulnerable according to OSV data" in discrepancies_text
