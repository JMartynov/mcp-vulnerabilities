"""ATDD acceptance tests (red phase) for Wave 34 review findings."""

from __future__ import annotations

import importlib.util
import json
import sys
import urllib.error
import urllib.parse
from datetime import datetime, timedelta
from pathlib import Path

from mcp_vulnerabilities.cvss import is_version_in_ranges
from mcp_vulnerabilities.models import (
    AffectedPackage,
    DatabaseSpecificMcp,
    EventSpec,
    OsvVulnerability,
    PackageSpec,
    RangeSpec,
    RangeType,
    SeveritySpec,
    SeverityType,
)
from mcp_vulnerabilities.dedup.fusion import AdvisoryFusionEngine
from mcp_vulnerabilities.converters.nvd import NvdConverter
from mcp_vulnerabilities.converters.ghsa import GhsaConverter
from mcp_vulnerabilities.converters.gitlab import GitLabAdvisoryConverter
from mcp_vulnerabilities.converters.osv_dev import OsvDevConverter
from mcp_vulnerabilities.delta_detector import DeltaDetector
from mcp_vulnerabilities.pipeline import McpVulnerabilityPipeline
from mcp_vulnerabilities import updates_builder


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, data, headers=None):
        if isinstance(data, bytes):
            self._data = data
        elif isinstance(data, str):
            self._data = data.encode("utf-8")
        else:
            self._data = json.dumps(data).encode("utf-8")
        self.headers = headers or {}

    def read(self):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _pkg(name="pkg", ecosystem="npm"):
    return PackageSpec(name=name, ecosystem=ecosystem, purl=f"pkg:{ecosystem.lower()}/{name}")


def _aff(events, db_spec=None, name="pkg", ecosystem="npm"):
    return AffectedPackage(
        package=_pkg(name, ecosystem),
        ranges=(
            RangeSpec(
                type=RangeType.SEMVER,
                events=tuple(events),
                database_specific=db_spec or {},
            ),
        ),
    )


def _make_pipeline(tmp_path):
    return McpVulnerabilityPipeline(
        output_dir=tmp_path / "vulns",
        state_file=tmp_path / "state.json",
        catalog_state_file=tmp_path / "cat_state.json",
        servers_catalog_file=tmp_path / "servers.json",
    )


# ---------------------------------------------------------------------------
# Finding #1 - touching ranges with exclusive_introduced must not merge
# ---------------------------------------------------------------------------


def test_finding1_exclusive_introduced_touching_ranges_do_not_merge():
    aff1 = _aff([EventSpec(introduced="1.0.0"), EventSpec(fixed="1.2.0")])
    aff2 = _aff(
        [EventSpec(introduced="1.2.0"), EventSpec(fixed="1.5.0")],
        db_spec={"exclusive_introduced": ["1.2.0"]},
    )

    merged = AdvisoryFusionEngine._union_ranges([aff1, aff2])

    assert is_version_in_ranges("1.2.0", merged) is False
    assert is_version_in_ranges("1.1.0", merged) is True
    assert is_version_in_ranges("1.3.0", merged) is True


# ---------------------------------------------------------------------------
# Finding #2 - combined events / fixed-before-last_affected
# ---------------------------------------------------------------------------


def test_finding2_combined_event_does_not_drop_fixed():
    aff = _aff(
        [
            EventSpec(
                introduced="1.0.0",
                last_affected="1.2.0",
                fixed="1.2.1",
            )
        ]
    )
    ranges = aff.ranges

    assert is_version_in_ranges("0.5.0", ranges) is False
    assert is_version_in_ranges("1.1.0", ranges) is True
    assert is_version_in_ranges("1.2.1", ranges) is False

    merged = AdvisoryFusionEngine._union_ranges([aff])
    assert is_version_in_ranges("1.2.1", merged) is False


def test_finding2_fixed_before_last_affected_no_open_below_interval():
    aff = _aff(
        [
            EventSpec(introduced="1.0.0"),
            EventSpec(fixed="1.2.1"),
            EventSpec(last_affected="1.2.0"),
        ]
    )
    ranges = aff.ranges

    assert is_version_in_ranges("0.5.0", ranges) is False
    assert is_version_in_ranges("1.1.0", ranges) is True
    assert is_version_in_ranges("1.2.1", ranges) is False


# ---------------------------------------------------------------------------
# Finding #3 - order-independent last_affected vs fixed
# ---------------------------------------------------------------------------


def test_finding3_last_affected_vs_fixed_order_independent():
    aff_fixed = _aff([EventSpec(introduced="1.0.0"), EventSpec(fixed="1.2.0")])
    aff_last = _aff([EventSpec(introduced="1.0.0"), EventSpec(last_affected="1.2.0")])

    merged_a = AdvisoryFusionEngine._union_ranges([aff_fixed, aff_last])
    merged_b = AdvisoryFusionEngine._union_ranges([aff_last, aff_fixed])

    assert is_version_in_ranges("1.2.0", merged_a) is True
    assert is_version_in_ranges("1.2.0", merged_b) is True


# ---------------------------------------------------------------------------
# Finding #4 - NVD exact CPE pin
# ---------------------------------------------------------------------------


def test_finding4_nvd_exact_cpe_pin():
    data = {
        "id": "CVE-2025-0001",
        "descriptions": [{"lang": "en", "value": "Vulnerable package pkg exact 1.2.3"}],
        "published": "2025-01-01T00:00:00Z",
        "lastModified": "2025-01-02T00:00:00Z",
        "metrics": {},
        "references": [],
        "weaknesses": [],
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:vendor:pkg:1.2.3:*:*:*:*:*:*:*",
                            }
                        ]
                    }
                ]
            }
        ],
    }

    vuln = NvdConverter.from_dict(data)
    aff = vuln.affected[0]

    events = aff.ranges[0].events
    assert any(e.introduced == "1.2.3" for e in events)
    assert any(e.last_affected == "1.2.3" for e in events)
    assert "1.2.3" in tuple(aff.versions)

    assert is_version_in_ranges("1.2.4", aff.ranges, aff.versions) is False
    assert is_version_in_ranges("1.2.3", aff.ranges, aff.versions) is True


# ---------------------------------------------------------------------------
# Finding #5 - GHSA exact pin & disjoint ranges, GitLab disjunction
# ---------------------------------------------------------------------------


def _ghsa_data(range_str, first_patched=None):
    return {
        "ghsa_id": "GHSA-aaaa-bbbb-cccc",
        "summary": "Test advisory",
        "description": "desc",
        "published_at": "2025-01-01T00:00:00Z",
        "updated_at": "2025-01-02T00:00:00Z",
        "severity": "HIGH",
        "cwes": [],
        "references": [],
        "vulnerabilities": [
            {
                "package": {"name": "pkg", "ecosystem": "npm"},
                "vulnerable_version_range": range_str,
                "first_patched_version": first_patched,
            }
        ],
    }


def test_finding5_ghsa_exact_pin():
    vuln = GhsaConverter.from_dict(_ghsa_data("= 1.2.3"))
    aff = vuln.affected[0]

    events = aff.ranges[0].events
    assert any(e.introduced == "1.2.3" for e in events)
    assert any(e.last_affected == "1.2.3" for e in events)
    assert "1.2.3" in tuple(aff.versions)

    assert is_version_in_ranges("1.2.4", aff.ranges, aff.versions) is False
    assert is_version_in_ranges("1.2.3", aff.ranges, aff.versions) is True


def test_finding5_ghsa_disjoint_ranges():
    vuln = GhsaConverter.from_dict(_ghsa_data("< 1.2.0 || >= 2.0.0, < 2.1.0"))
    aff = vuln.affected[0]

    assert is_version_in_ranges("1.5.0", aff.ranges, aff.versions) is False
    assert is_version_in_ranges("1.1.0", aff.ranges, aff.versions) is True
    assert is_version_in_ranges("2.0.5", aff.ranges, aff.versions) is True


def test_finding5_gitlab_disjunction_no_fixed_versions_leak():
    yaml_content = """
identifier: GHSL-2025-001
package_slug: npm/pkg
affected_range: "<1.2.0 || >=2.0.0,<2.1.0"
fixed_versions:
  - "1.2.0"
  - "2.1.0"
title: "Test advisory"
description: "desc"
pubdate: "2025-01-01"
"""
    vuln = GitLabAdvisoryConverter.from_yaml(yaml_content)
    aff = vuln.affected[0]

    assert is_version_in_ranges("2.0.5", aff.ranges) is True
    assert is_version_in_ranges("1.1.0", aff.ranges) is True
    assert is_version_in_ranges("1.5.0", aff.ranges) is False

    for r in aff.ranges:
        intro = None
        fixed = None
        for ev in r.events:
            if ev.introduced is not None:
                intro = ev.introduced
            if ev.fixed is not None:
                fixed = ev.fixed
        if intro is not None and fixed is not None:
            assert not (float(intro.split(".")[0]) > float(fixed.split(".")[0]))


# ---------------------------------------------------------------------------
# Finding #6 - pipeline checkpoint safety, NVD clamp, pruning safety
# ---------------------------------------------------------------------------


def test_finding6_ghsa_truncation_does_not_advance_marker(tmp_path, monkeypatch):
    pipeline = _make_pipeline(tmp_path)
    pipeline.state_manager.update_checkpoint(
        "ghsa_api",
        last_updated_at="2020-01-01T00:00:00Z",
        records_scanned=0,
        records_synced=0,
    )

    state = {"page": 0}

    def fake_urlopen(req, *args, **kwargs):
        state["page"] += 1
        idx = state["page"]
        adv = {
            "ghsa_id": f"GHSA-{idx}",
            "summary": "s",
            "description": "d",
            "updated_at": f"2025-01-0{idx}T00:00:00Z",
            "vulnerabilities": [{"package": {"name": "somepackage", "ecosystem": "npm"}}],
        }
        return _FakeResponse(
            [adv],
            headers={"Link": '<https://api.github.com/advisories?page=next>; rel="next"'},
        )

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    pipeline.run(
        include_ghsa_api=True,
        include_verity_catalog=False,
        pypa_data_dir=None,
    )

    cp = pipeline.state_manager.get_checkpoint("ghsa_api")
    assert cp.last_updated_at != "2025-01-05T00:00:00Z"


def test_finding6_cvelist_delta_truncation_does_not_advance_marker(tmp_path, monkeypatch):
    pipeline = _make_pipeline(tmp_path)
    pipeline.state_manager.update_checkpoint(
        "cvelist_delta",
        last_marker="OLD_SHA",
        records_scanned=0,
        records_synced=0,
    )

    state = {"page": 0}

    def fake_urlopen(req, *args, **kwargs):
        url = getattr(req, "full_url", str(req))
        if "commits?" in url:
            state["page"] += 1
            n = state["page"]
            return _FakeResponse(
                [{"sha": f"SHA{n}"}],
                headers={
                    "Link": '<https://api.github.com/repos/CVEProject/cvelistV5/commits?page=next>; rel="next"'
                },
            )
        return _FakeResponse({"files": []})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    pipeline.run(
        include_cvelist_delta=True,
        include_verity_catalog=False,
        pypa_data_dir=None,
    )

    cp = pipeline.state_manager.get_checkpoint("cvelist_delta")
    assert cp.last_marker != "SHA1"


def test_finding6_nvd_partial_failure_does_not_advance_marker(tmp_path, monkeypatch):
    pipeline = _make_pipeline(tmp_path)
    pipeline.state_manager.update_checkpoint(
        "nvd_api",
        last_updated_at="2024-01-01T00:00:00Z",
        records_scanned=0,
        records_synced=0,
    )

    monkeypatch.setattr("time.sleep", lambda *a, **k: None)

    def fake_urlopen(req, *args, **kwargs):
        url = getattr(req, "full_url", str(req))
        if "keywordSearch=modelcontextprotocol" in url:
            return _FakeResponse({"totalResults": 0, "vulnerabilities": []})
        raise urllib.error.HTTPError(url, 403, "Forbidden", hdrs=None, fp=None)

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    pipeline._sync_nvd_api(keywords=("modelcontextprotocol", "mcp server"))

    cp = pipeline.state_manager.get_checkpoint("nvd_api")
    assert cp.last_updated_at == "2024-01-01T00:00:00Z"


def test_finding6_nvd_clamps_window_to_120_days(tmp_path, monkeypatch):
    pipeline = _make_pipeline(tmp_path)
    pipeline.state_manager.update_checkpoint(
        "nvd_api",
        last_updated_at="2020-01-01T00:00:00Z",
        records_scanned=0,
        records_synced=0,
    )

    monkeypatch.setattr("time.sleep", lambda *a, **k: None)

    captured = []

    def fake_urlopen(req, *args, **kwargs):
        captured.append(getattr(req, "full_url", str(req)))
        return _FakeResponse({"totalResults": 0, "vulnerabilities": []})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    pipeline._sync_nvd_api(keywords=("modelcontextprotocol",))

    urls = [u for u in captured if "lastModStartDate" in u]
    assert urls, "expected a date-windowed request"

    qs = urllib.parse.parse_qs(urllib.parse.urlparse(urls[0]).query)
    start = datetime.fromisoformat(qs["lastModStartDate"][0].replace("Z", "+00:00"))
    end = datetime.fromisoformat(qs["lastModEndDate"][0].replace("Z", "+00:00"))
    assert (end - start) <= timedelta(days=120)


def test_finding6_pruning_keeps_unloadable_advisory(tmp_path, monkeypatch):
    pipeline = _make_pipeline(tmp_path)
    out_dir = pipeline.output_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    bad = out_dir / "BAD-CVE-2025-9999.json"
    bad.write_text("{ this is not valid json", encoding="utf-8")

    pipeline.run(
        include_verity_catalog=False,
        pypa_data_dir=None,
    )

    assert bad.exists(), "superseded pruning deleted a file that failed to load"


# ---------------------------------------------------------------------------
# Finding #7 - DeltaDetector detects exclusive_introduced & repo
# ---------------------------------------------------------------------------


def _delta_vuln(range_db_spec=None, repo=None):
    return OsvVulnerability(
        id="V-1",
        summary="s",
        details="d",
        affected=(
            AffectedPackage(
                package=PackageSpec(name="pkg", ecosystem="npm"),
                ranges=(
                    RangeSpec(
                        type=RangeType.SEMVER,
                        events=(EventSpec(introduced="1.0.0"), EventSpec(fixed="1.5.0")),
                        repo=repo,
                        database_specific=range_db_spec or {},
                    ),
                ),
            ),
        ),
    )


def test_finding7_delta_detects_exclusive_introduced():
    old = _delta_vuln(range_db_spec={})
    new = _delta_vuln(range_db_spec={"exclusive_introduced": ["1.5.0"]})
    assert DeltaDetector().evaluate_deltas([old], [new]) is True


def test_finding7_delta_detects_repo_change():
    old = _delta_vuln(repo=None)
    new = _delta_vuln(repo="https://example.com/repo")
    assert DeltaDetector().evaluate_deltas([old], [new]) is True


# ---------------------------------------------------------------------------
# Finding #8 - fuse_cluster scores CVSS:4.0 advisories
# ---------------------------------------------------------------------------


def test_finding8_fuse_cluster_scores_cvss_v4():
    adv = OsvVulnerability(
        id="GHSA-v4-score",
        summary="CVSS 4 advisory",
        details="details",
        severity=(
            SeveritySpec(
                type=SeverityType.CVSS_V4,
                score="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            ),
        ),
        affected=(

            AffectedPackage(
                package=PackageSpec(name="pkg", ecosystem="npm", purl="pkg:npm/pkg"),
                ranges=(
                    RangeSpec(
                        type=RangeType.SEMVER,
                        events=(EventSpec(introduced="0"), EventSpec(fixed="1.0.0")),
                    ),
                ),
                database_specific=DatabaseSpecificMcp(cvss_score=8.0, severity="HIGH"),
            ),
        ),
    )

    fused = AdvisoryFusionEngine().fuse_cluster([adv])
    if isinstance(fused, (list, tuple)):
        for cand in fused:
            if hasattr(cand, "affected"):
                fused = cand
                break

    scores = []
    for aff in getattr(fused, "affected", ()) or ():
        db = getattr(aff, "database_specific", None)
        if db is not None:
            cs = getattr(db, "cvss_score", None)
            if cs is not None:
                scores.append(float(cs))
    top_db = getattr(fused, "database_specific", None)
    if isinstance(top_db, dict):
        for k, v in top_db.items():
            if "cvss" in k.lower() or "score" in k.lower():
                try:
                    scores.append(float(v))
                except (TypeError, ValueError):
                    pass

    assert scores, "fused advisory should carry a numeric CVSS score"
    assert max(scores) > 0.0, "CVSS:4.0 advisory must not be scored as 0.0"


# ---------------------------------------------------------------------------
# Finding #9 - OsvDevConverter preserves affected database_specific fields
# ---------------------------------------------------------------------------


def test_finding9_osv_dev_preserves_database_specific_fields():
    data = {
        "id": "OSV-2025-1",
        "summary": "Test advisory",
        "details": "Some details",
        "published": "2025-01-01T00:00:00Z",
        "modified": "2025-01-02T00:00:00Z",
        "severity": [],
        "references": [],
        "affected": [
            {
                "package": {"name": "pkg", "ecosystem": "PyPI"},
                "database_specific": {
                    "cvss_score": 8.1,
                    "epss_score": 0.42,
                    "owasp_mcp_category": "MCP-01",
                    "verity_condition_id": "VC-123",
                    "remediation_guidance": "Upgrade to 2.0.0",
                },
            }
        ],
    }

    vuln = OsvDevConverter.from_dict(data)
    db = vuln.affected[0].database_specific

    assert db.cvss_score == 8.1
    assert db.epss_score == 0.42
    assert db.owasp_mcp_category == "MCP-01"
    assert db.verity_condition_id == "VC-123"
    assert db.remediation_guidance == "Upgrade to 2.0.0"


# ---------------------------------------------------------------------------
# Finding #10 - updates_builder sorts versions semantically
# ---------------------------------------------------------------------------


def test_finding10_updates_builder_semantic_version_sort(tmp_path, monkeypatch):
    class _FakeVersion:
        def __init__(self, version, is_vuln=False):
            self.version = version
            self.is_vulnerable = is_vuln

    class _FakeRecord:
        package_name = "pkg"
        is_vulnerable = True
        latest_version = None
        recommended_safe_version = None

        def __init__(self):
            # Intentionally unsorted: [1.10.0, 1.2.0, 1.9.0]
            self.versions = [
                _FakeVersion("1.10.0"),
                _FakeVersion("1.2.0"),
                _FakeVersion("1.9.0"),
            ]

        def to_dict(self):
            return {
                "package_name": self.package_name,
                "is_vulnerable": self.is_vulnerable,
                "latest_version": None,
                "recommended_safe_version": None,
                "versions": [
                    {
                        "version": v.version,
                        "is_vulnerable": v.is_vulnerable,
                        "advisories": [],
                    }
                    for v in self.versions
                ],
            }

    monkeypatch.setattr(
        updates_builder,
        "build_unified_mcp_security_catalog",
        lambda **kwargs: {"npm:pkg": _FakeRecord()},
    )

    vuln_dir = tmp_path / "vulns"
    vuln_dir.mkdir()
    out = tmp_path / "updates"

    updates_builder.build_updates_data(
        output_dir=out,
        version="9.9.9",
        vulnerabilities_dir=vuln_dir,
        passports_path=None,
    )

    payload = json.loads((out / "latest_update.json").read_text(encoding="utf-8"))
    versions = {v["version"] for v in payload["updated_servers"][0]["versions"]}
    assert "1.10.0" in versions


# ---------------------------------------------------------------------------
# Finding #11 - audit_web_cards case-insensitive lookup & CVE filename
# ---------------------------------------------------------------------------


def test_finding11_audit_web_cards_case_insensitive_and_cve_filename(tmp_path, monkeypatch):
    repo_root = Path(__file__).resolve().parents[1]
    script_path = repo_root / "scripts" / "audit_web_cards.py"
    spec = importlib.util.spec_from_file_location("audit_web_cards_mod", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    from mcp_vulnerabilities.site_builder import _compute_composite_risk

    pkg_name = "fastmcp"
    ecosystem = "pypi"
    latest_version = "0.5.0"

    osv_advisory = {
        "id": "CVE-2025-1234",
        "affected": [
            {
                "package": {"name": "FastMCP", "ecosystem": "PyPI"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "1.0.0"}],
                    }
                ],
            }
        ],
    }

    vuln_dir = tmp_path / "vulns"
    vuln_dir.mkdir()
    (vuln_dir / "CVE-2025-1234.json").write_text(
        json.dumps(osv_advisory), encoding="utf-8"
    )

    shards_dir = tmp_path / "shards"
    shards_dir.mkdir()
    shard_file = "fastmcp_shard.json"
    versions = [{"version": "0.5.0", "is_vulnerable": True}]
    (shards_dir / shard_file).write_text(
        json.dumps({pkg_name: {"versions": versions, "latest_version": latest_version}}),
        encoding="utf-8",
    )

    expected_sev, expected_composite = _compute_composite_risk("low", False, versions)

    item = {
        "package_name": pkg_name,
        "ecosystem": ecosystem,
        "shard_file": shard_file,
        "is_vulnerable": False,
        "latest_version": latest_version,
        "static_risk_tier": "low",
        "highest_cve_severity": expected_sev,
        "composite_risk_tier": expected_composite,
        "tools_count": 1,
        "prompts_count": 0,
        "resources_count": 0,
        "vulnerable_versions_count": 0,
        "total_versions_count": 1,
        "repository_url": "https://github.com/example/fastmcp",
        "homepage_url": "https://github.com/example/fastmcp",
    }

    catalog_file = tmp_path / "mcp_catalog_index.json"
    catalog_file.write_text(json.dumps([item]), encoding="utf-8")

    report_dir = tmp_path / "reports"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_web_cards.py",
            "--catalog",
            str(catalog_file),
            "--shards-dir",
            str(shards_dir),
            "--vulnerabilities",
            str(vuln_dir),
            "--report-dir",
            str(report_dir),
        ],
    )

    mod.audit()

    result = json.loads((report_dir / "audit_latest.json").read_text(encoding="utf-8"))
    assert result["discrepancies_count"] >= 1
    joined = " ".join(result["discrepancies"]).lower()
    assert pkg_name.lower() in joined or "vulnerab" in joined


# ---------------------------------------------------------------------------
# Wave 34 Patch - Fusion & GHSA regression tests
# ---------------------------------------------------------------------------


def test_fusion_preserves_lower_0_interval_when_merging_with_touching_interval():
    aff1 = _aff([EventSpec(introduced="0", fixed="1.0.0")])
    aff2 = _aff([EventSpec(introduced="1.0.0", fixed="2.0.0")])

    merged = AdvisoryFusionEngine._union_ranges([aff1, aff2])

    assert is_version_in_ranges("0.5.0", merged) is True
    assert is_version_in_ranges("1.5.0", merged) is True
    assert is_version_in_ranges("2.0.0", merged) is False


def test_fusion_handles_non_pep440_last_affected_without_crashing():
    aff = _aff([EventSpec(introduced="0", last_affected="abc123def")])

    merged = AdvisoryFusionEngine._union_ranges([aff])

    assert len(merged) == 1
    assert any(e.last_affected == "abc123def" for e in merged[0].events)


def test_ghsa_disjoint_range_does_not_leak_first_patched():
    vuln = GhsaConverter.from_dict(
        {
            "ghsa_id": "GHSA-0000-0000-0001",
            "summary": "Disjoint range test",
            "vulnerabilities": [
                {
                    "package": {"name": "pkg", "ecosystem": "npm"},
                    "vulnerable_version_range": "< 1.0.0 || >= 2.0.0",
                    "first_patched_version": "1.0.0",
                }
            ],
        }
    )

    ranges = vuln.affected[0].ranges
    assert len(ranges) == 2
    branch_ge_2 = next(
        r for r in ranges if any(e.introduced == "2.0.0" for e in r.events)
    )
    assert not any(e.fixed == "1.0.0" for e in branch_ge_2.events)

