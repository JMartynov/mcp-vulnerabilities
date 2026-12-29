"""ATDD acceptance tests for Phases P0, P1, and P2 of vulnerability extraction."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from mcp_vulnerabilities.converters.ghsa import GhsaConverter
from mcp_vulnerabilities.converters.gitlab import GitLabAdvisoryConverter
from mcp_vulnerabilities.converters.nvd import NvdConverter
from mcp_vulnerabilities.dedup.fusion import AdvisoryFusionEngine
from mcp_vulnerabilities.delta_detector import DeltaDetector
from mcp_vulnerabilities.filter import McpRelevanceFilter
from mcp_vulnerabilities.models import (
    AffectedPackage,
    DatabaseSpecificMcp,
    EventSpec,
    OsvVulnerability,
    PackageSpec,
    RangeSpec,
    RangeType,
)
from mcp_vulnerabilities.pipeline import McpVulnerabilityPipeline
from mcp_vulnerabilities.updates_builder import build_updates_data


class _FakeResponse:
    """Minimal urllib response stub for monkeypatched network calls."""

    def __init__(
        self, payload: Any, headers: dict[str, str] | None = None
    ) -> None:
        self._payload = payload
        self.headers = headers or {}

    def read(self) -> bytes:
        return json.dumps(self._payload).encode("utf-8")

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False


def _make_affected(
    name: str = "mcp-server-demo",
    ecosystem: str = "PyPI",
    introduced: str = "0",
    fixed: str | None = None,
    versions: tuple[str, ...] = (),
    db: DatabaseSpecificMcp | None = None,
) -> AffectedPackage:
    events = [EventSpec(introduced=introduced)]
    if fixed is not None:
        events.append(EventSpec(fixed=fixed))
    return AffectedPackage(
        package=PackageSpec(name=name, ecosystem=ecosystem),
        ranges=(RangeSpec(type=RangeType.SEMVER, events=tuple(events)),),
        versions=versions,
        database_specific=db or DatabaseSpecificMcp(),
    )


def _make_vuln(
    vuln_id: str,
    *,
    aliases: tuple[str, ...] = (),
    summary: str = "Test vulnerability",
    details: str = "Test vulnerability details.",
    affected: tuple[AffectedPackage, ...] = (),
    database_specific: dict[str, Any] | None = None,
    threat_intelligence: dict[str, Any] | None = None,
    withdrawn: str | None = None,
    published: str = "2025-01-01T00:00:00Z",
    modified: str = "2025-01-01T00:00:00Z",
) -> OsvVulnerability:
    return OsvVulnerability(
        id=vuln_id,
        summary=summary,
        details=details,
        published=published,
        modified=modified,
        withdrawn=withdrawn,
        aliases=aliases,
        affected=affected,
        database_specific=database_specific or {},
        threat_intelligence=threat_intelligence or {},
    )


def _ghsa_advisory(
    adv_id: str,
    updated_at: str,
    vulnerabilities: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "ghsa_id": adv_id,
        "cve_id": None,
        "summary": "Sample advisory",
        "description": "A detailed description of the advisory.",
        "severity": "high",
        "published_at": "2025-01-01T00:00:00Z",
        "updated_at": updated_at,
        "vulnerabilities": vulnerabilities,
        "references": [],
        "cwes": [],
    }


def _make_pipeline(
    tmp_path: Path, name: str = "vulns"
) -> tuple[McpVulnerabilityPipeline, Path]:
    out_dir = tmp_path / name
    out_dir.mkdir(parents=True, exist_ok=True)
    pipeline = McpVulnerabilityPipeline(
        output_dir=out_dir,
        state_file=tmp_path / f"{name}_sync_state.json",
        catalog_state_file=tmp_path / f"{name}_catalog_state.json",
        servers_catalog_file=tmp_path / f"{name}_mcp_servers.json",
    )
    return pipeline, out_dir


def _always_mcp_relevant(**_: Any) -> tuple[bool, list[str]]:
    return True, ["mcp"]


# ---------------------------------------------------------------------------
# P0 - Cross-source fusion & pipeline deduplication
# ---------------------------------------------------------------------------


def test_fuse_all_groups_duplicate_ids_without_overwriting() -> None:
    engine = AdvisoryFusionEngine()
    shared_id = "CVE-2025-1234"
    v1 = _make_vuln(
        shared_id,
        affected=(_make_affected(introduced="0", fixed="1.0.0"),),
        database_specific={
            "is_cisa_kev": True,
            "cisa_kev_date_added": "2025-02-01",
            "cisa_kev_due_date": "2025-03-01",
            "raw_nvd": {"id": shared_id, "vulnStatus": "Analyzed"},
        },
        threat_intelligence={"cisa_kev": {"known_exploited": True}},
    )
    v2 = _make_vuln(
        shared_id,
        affected=(_make_affected(introduced="2.0.0", fixed="3.0.0"),),
        database_specific={
            "source": "GHSA",
            "remediation": "Upgrade to 3.0.0",
        },
    )

    fused = engine.fuse_all([v1, v2])

    assert len(fused) == 1
    record = fused[0]
    assert record.id == shared_id

    assert len(record.affected) == 1
    all_events = [
        ev for rng in record.affected[0].ranges for ev in rng.events
    ]
    introduced = {ev.introduced for ev in all_events if ev.introduced is not None}
    fixed = {ev.fixed for ev in all_events if ev.fixed is not None}
    assert {"0", "2.0.0"} <= introduced
    assert {"1.0.0", "3.0.0"} <= fixed

    for key in (
        "is_cisa_kev",
        "cisa_kev_date_added",
        "cisa_kev_due_date",
        "raw_nvd",
        "source",
        "remediation",
    ):
        assert key in record.database_specific

    assert record.threat_intelligence.get("cisa_kev") is not None


def test_pipeline_removes_superseded_ghsa_file(tmp_path: Path) -> None:
    pipeline, out_dir = _make_pipeline(tmp_path, "superseded")

    ghsa_id = "GHSA-abcd-1234-efgh"
    ghsa = _make_vuln(ghsa_id)
    cve = _make_vuln("CVE-2025-5678", aliases=(ghsa_id,))

    (out_dir / f"{ghsa_id}.json").write_text(ghsa.to_json(), encoding="utf-8")
    (out_dir / "CVE-2025-5678.json").write_text(cve.to_json(), encoding="utf-8")

    pipeline.run(
        include_verity_catalog=False,
        include_ghsa_api=False,
        include_osv_api=False,
        include_nvd_api=False,
        include_gitlab_sync=False,
        include_cisa_kev=False,
        include_cvelist_delta=False,
        pypa_data_dir=None,
    )

    assert not (out_dir / f"{ghsa_id}.json").exists()
    assert (out_dir / "CVE-2025-5678.json").exists()


# ---------------------------------------------------------------------------
# P1 - Converter range & metadata extraction
# ---------------------------------------------------------------------------


def test_nvd_converter_extracts_cpe_bounds_into_ranges() -> None:
    payload = {
        "id": "CVE-2025-9999",
        "descriptions": [
            {
                "lang": "en",
                "value": "Vulnerable MCP server package my-mcp-server issue.",
            }
        ],
        "published": "2025-01-01T00:00:00Z",
        "lastModified": "2025-01-02T00:00:00Z",
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "criteria": (
                                    "cpe:2.3:a:vendor:my-mcp-server:"
                                    "*:*:*:*:*:*:*:*"
                                ),
                                "vulnerable": True,
                                "versionStartIncluding": "1.0.0",
                                "versionEndExcluding": "2.0.0",
                            }
                        ]
                    }
                ]
            }
        ],
    }

    converted = NvdConverter.from_dict(payload)

    assert converted.affected
    pkg = converted.affected[0].package
    assert "my-mcp-server" in pkg.name.lower()

    all_events = [
        ev for rng in converted.affected[0].ranges for ev in rng.events
    ]
    introduced = {ev.introduced for ev in all_events if ev.introduced is not None}
    fixed = {ev.fixed for ev in all_events if ev.fixed is not None}
    assert "1.0.0" in introduced
    assert "2.0.0" in fixed


def test_ghsa_parser_strict_greater_bound_bumps_patch() -> None:
    advisory = _ghsa_advisory(
        "GHSA-test-0001",
        "2025-02-01T00:00:00Z",
        [
            {
                "package": {"ecosystem": "npm", "name": "test-pkg"},
                "vulnerable_version_range": "> 1.0.0, < 1.2.3",
                "first_patched_version": "1.2.3",
            }
        ],
    )
    vuln = GhsaConverter.from_dict(advisory)
    range_spec = vuln.affected[0].ranges[0]
    introduced = [ev.introduced for ev in range_spec.events if ev.introduced is not None]
    fixed = [ev.fixed for ev in range_spec.events if ev.fixed is not None]
    assert "1.0.0" in introduced
    assert "1.2.3" in fixed
    assert range_spec.database_specific["exclusive_introduced"] == ["1.0.0"]


def test_gitlab_converter_strict_greater_bound_bumps_patch() -> None:
    data = {
        "identifier": "GMS-2025-1",
        "package_slug": "pypi/my-mcp-server",
        "title": "Test advisory",
        "description": "Test advisory description.",
        "affected_range": "> 1.0.0, < 1.2.3",
        "fixed_versions": ["1.2.3"],
        "cvss_v3": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "urls": ["https://example.com/advisory"],
        "pubdate": "2025-01-01",
    }

    converted = GitLabAdvisoryConverter.from_dict(data)
    range_spec = converted.affected[0].ranges[0]
    introduced = [ev.introduced for ev in range_spec.events if ev.introduced is not None]
    fixed = [ev.fixed for ev in range_spec.events if ev.fixed is not None]
    assert "1.0.0" in introduced
    assert "1.2.3" in fixed
    assert range_spec.database_specific["exclusive_introduced"] == ["1.0.0"]


def test_ghsa_api_checks_all_vulnerability_entries(
    monkeypatch, tmp_path: Path
) -> None:
    captured: list[str | None] = []

    def _record_is_relevant(
        package_name: str | None = None,
        summary: str = "",
        details: str = "",
        raw_data: Any = None,
        **_: Any,
    ) -> tuple[bool, list[str]]:
        captured.append(package_name)
        return True, ["mcp"]

    monkeypatch.setattr(
        McpRelevanceFilter,
        "is_relevant",
        staticmethod(_record_is_relevant),
    )

    advisory = _ghsa_advisory(
        "GHSA-aaaa-bbbb-cccc",
        "2025-02-01T00:00:00Z",
        [
            {
                "package": {"name": "random-non-mcp-lib", "ecosystem": "npm"},
                "vulnerable_version_range": "< 1.0.0",
                "first_patched_version": "1.0.0",
            },
            {
                "package": {"name": "mcp-server-foo", "ecosystem": "npm"},
                "vulnerable_version_range": "< 1.0.0",
                "first_patched_version": "1.0.0",
            },
        ],
    )

    def _fake_urlopen(req, *args, **kwargs):
        return _FakeResponse([advisory], headers={})

    monkeypatch.setattr("urllib.request.urlopen", _fake_urlopen)

    pipeline, _ = _make_pipeline(tmp_path, "all_entries")
    pipeline.run(
        include_verity_catalog=False,
        include_ghsa_api=True,
        include_osv_api=False,
        include_nvd_api=False,
        include_gitlab_sync=False,
        include_cisa_kev=False,
        include_cvelist_delta=False,
        pypa_data_dir=None,
    )

    assert any(
        "mcp-server-foo" in (name or "") for name in captured
    ), "Pipeline should consider all vulnerabilities[] entries."


def test_ghsa_api_paginates_by_updated_at(
    monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        McpRelevanceFilter,
        "is_relevant",
        staticmethod(_always_mcp_relevant),
    )

    def _advisory(adv_id: str, updated_at: str) -> dict[str, Any]:
        return _ghsa_advisory(
            adv_id,
            updated_at,
            [
                {
                    "package": {"name": "mcp-server-foo", "ecosystem": "npm"},
                    "vulnerable_version_range": "< 1.0.0",
                    "first_patched_version": "1.0.0",
                }
            ],
        )

    page1 = [
        _advisory("GHSA-new-1", "2025-02-01T00:00:00Z"),
        _advisory("GHSA-new-2", "2025-01-20T00:00:00Z"),
    ]
    page2 = [
        _advisory("GHSA-old-1", "2025-01-10T00:00:00Z"),
        _advisory("GHSA-old-2", "2025-01-05T00:00:00Z"),
    ]

    def _fake_urlopen(req, *args, **kwargs):
        url = getattr(req, "full_url", None) or str(req)
        if "page=2" in url:
            return _FakeResponse(page2, headers={})
        return _FakeResponse(
            page1,
            headers={
                "Link": (
                    "<https://api.github.com/advisories"
                    '?per_page=100&page=2>; rel="next"'
                )
            },
        )

    monkeypatch.setattr("urllib.request.urlopen", _fake_urlopen)

    pipeline, _ = _make_pipeline(tmp_path, "pagination")
    pipeline.state_manager.update_checkpoint(
        "ghsa_api",
        last_updated_at="2025-01-15T00:00:00Z",
        records_scanned=0,
        records_synced=0,
    )

    result = pipeline.run(
        include_verity_catalog=False,
        include_ghsa_api=True,
        include_osv_api=False,
        include_nvd_api=False,
        include_gitlab_sync=False,
        include_cisa_kev=False,
        include_cvelist_delta=False,
        pypa_data_dir=None,
    )

    old_emitted = [e for e in result.emitted_ids if "GHSA-old" in e]
    assert len(old_emitted) < 2, (
        "Pagination should stop once updated_at <= last_marker."
    )


def test_cvelist_delta_paginates_commits_until_marker(
    monkeypatch, tmp_path: Path
) -> None:
    requested_urls: list[str] = []

    def _fake_urlopen(req, *args, **kwargs):
        url = getattr(req, "full_url", None) or str(req)
        requested_urls.append(url)
        if "/commits/" in url:
            return _FakeResponse({"files": []})
        if "page=2" in url:
            return _FakeResponse(
                [{"sha": "sha_page2_1"}, {"sha": "sha_marker"}],
                headers={},
            )
        return _FakeResponse(
            [
                {"sha": "sha1"},
                {"sha": "sha2"},
                {"sha": "sha3"},
                {"sha": "sha4"},
                {"sha": "sha5"},
            ],
            headers={
                "Link": (
                    "<https://api.github.com/repos/CVEProject/cvelistV5"
                    '/commits?per_page=5&page=2>; rel="next"'
                )
            },
        )

    monkeypatch.setattr("urllib.request.urlopen", _fake_urlopen)

    pipeline, _ = _make_pipeline(tmp_path, "cvelist_delta")
    pipeline.state_manager.update_checkpoint(
        "cvelist_delta",
        last_marker="sha_marker",
        records_scanned=0,
        records_synced=0,
    )

    pipeline.run(
        include_verity_catalog=False,
        include_ghsa_api=False,
        include_osv_api=False,
        include_nvd_api=False,
        include_gitlab_sync=False,
        include_cisa_kev=False,
        include_cvelist_delta=True,
        pypa_data_dir=None,
    )

    commit_list_urls = [
        u
        for u in requested_urls
        if "cvelistV5/commits" in u and "/commits/" not in u
    ]
    assert any("page=2" in u for u in commit_list_urls), (
        "cvelist_delta must paginate commits until the last_marker is reached."
    )


# ---------------------------------------------------------------------------
# P2 - Delta detection & release updates builder
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("old_kwargs", "new_kwargs"),
    [
        pytest.param(
            {"affected": (_make_affected(versions=("1.0.0",)),)},
            {
                "affected": (
                    _make_affected(versions=("1.0.0", "1.1.0")),
                )
            },
            id="affected_versions",
        ),
        pytest.param(
            {"withdrawn": None},
            {"withdrawn": "2025-06-01T00:00:00Z"},
            id="withdrawn",
        ),
        pytest.param(
            {"aliases": ("GHSA-0001",)},
            {"aliases": ("GHSA-0001", "GHSA-0002")},
            id="aliases",
        ),
        pytest.param(
            {
                "affected": (
                    _make_affected(
                        db=DatabaseSpecificMcp(cwe_ids=("CWE-79",)),
                    ),
                )
            },
            {
                "affected": (
                    _make_affected(
                        db=DatabaseSpecificMcp(
                            cwe_ids=("CWE-79", "CWE-89")
                        ),
                    ),
                )
            },
            id="cwe_ids",
        ),
        pytest.param(
            {"database_specific": {"is_cisa_kev": False}},
            {"database_specific": {"is_cisa_kev": True}},
            id="is_cisa_kev",
        ),
        pytest.param(
            {"database_specific": {"known_exploited": False}},
            {"database_specific": {"known_exploited": True}},
            id="known_exploited",
        ),
    ],
)
def test_delta_detector_detects_changes(
    old_kwargs: dict[str, Any], new_kwargs: dict[str, Any]
) -> None:
    old = _make_vuln("CVE-2025-1111", **old_kwargs)
    new = _make_vuln("CVE-2025-1111", **new_kwargs)
    assert DeltaDetector().evaluate_deltas([old], [new]) is True


def test_build_updates_data_reports_updated_advisories(
    tmp_path: Path,
) -> None:
    vuln_dir = tmp_path / "vulnerabilities"
    vuln_dir.mkdir()

    advisory = _make_vuln(
        "CVE-2025-2222",
        published="2025-01-01T00:00:00Z",
        modified="2025-02-01T00:00:00Z",
        affected=(_make_affected(name="mcp-server-demo", ecosystem="PyPI"),),
    )
    (vuln_dir / "CVE-2025-2222.json").write_text(
        advisory.to_json(), encoding="utf-8"
    )

    out_dir = tmp_path / "updates"
    result = build_updates_data(
        output_dir=out_dir,
        version="0.1.0",
        vulnerabilities_dir=vuln_dir,
        passports_path=None,
    )

    latest_data = json.loads(
        Path(result["latest"]).read_text(encoding="utf-8")
    )
    updated = latest_data["summary_counts"]["updated_advisories"]
    assert updated > 0
