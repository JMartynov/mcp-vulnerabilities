"""Wave 33 ATDD acceptance tests (red phase before implementation fixes)."""

import json
from pathlib import Path

from mcp_vulnerabilities.converters.osv_dev import OsvDevConverter
from mcp_vulnerabilities.dedup.fusion import AdvisoryFusionEngine
from mcp_vulnerabilities.models import (
    AffectedPackage,
    DatabaseSpecificMcp,
    EventSpec,
    OsvVulnerability,
    PackageSpec,
    RangeSpec,
    RangeType,
)


def _make_advisory(adv_id: str, package_names: list[str]) -> OsvVulnerability:
    affected = tuple(
        AffectedPackage(
            package=PackageSpec(
                name=name,
                ecosystem="npm",
                purl=f"pkg:npm/{name}",
            ),
            ranges=(
                RangeSpec(
                    type=RangeType.SEMVER,
                    events=(
                        EventSpec(introduced="0"),
                        EventSpec(fixed="1.15.0"),
                    ),
                ),
            ),
            versions=(),
            ecosystem_specific={},
            database_specific=DatabaseSpecificMcp(
                vulnerable_tools=(),
                cwe_ids=(),
            ),
        )
        for name in package_names
    )
    return OsvVulnerability(
        id=adv_id,
        summary="test summary",
        details="test details",
        published="2026-01-01T00:00:00Z",
        modified="2026-01-01T00:00:00Z",
        aliases=(),
        severity=(),
        affected=affected,
        references=(),
        database_specific={},
        threat_intelligence={},
    )


def test_osv_dev_converter_drops_ghsa_placeholder_affected():
    adv_id = "GHSA-xxxx-yyyy-zzzz"
    data = {
        "id": adv_id,
        "summary": "placeholder test",
        "details": "details",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": adv_id},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.15.0"},
                        ],
                    }
                ],
            },
            {
                "package": {"ecosystem": "npm", "name": "real-pkg"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.15.0"},
                        ],
                    }
                ],
            },
        ],
    }

    vuln = OsvDevConverter.from_dict(data)
    names = [a.package.name for a in vuln.affected]

    assert "real-pkg" in names
    assert adv_id not in names
    assert all(not n.startswith(("GHSA-", "CVE-")) for n in names)


def test_osv_dev_converter_drops_cve_placeholder_affected():
    adv_id = "CVE-2026-99999"
    data = {
        "id": adv_id,
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": adv_id},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.0.0"},
                        ],
                    }
                ],
            },
            {
                "package": {"ecosystem": "npm", "name": "real-pkg"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.0.0"},
                        ],
                    }
                ],
            },
        ],
    }

    vuln = OsvDevConverter.from_dict(data)
    names = [a.package.name for a in vuln.affected]

    assert "real-pkg" in names
    assert adv_id not in names
    assert all(not n.startswith(("GHSA-", "CVE-")) for n in names)


def test_osv_dev_converter_empty_affected_fallback():
    vuln = OsvDevConverter.from_dict({"id": "CVE-2026-00000"})
    assert len(vuln.affected) == 1


def test_fusion_drops_placeholder_affected_entries():
    real = _make_advisory("CVE-2026-11111", ["real-pkg"])
    placeholder = _make_advisory(
        "GHSA-aaaa-bbbb-cccc", ["GHSA-aaaa-bbbb-cccc"]
    )

    fused = AdvisoryFusionEngine().fuse_cluster([real, placeholder])
    names = [a.package.name for a in fused.affected]

    assert "real-pkg" in names
    assert all(not n.startswith(("GHSA-", "CVE-")) for n in names)


def _load_advisory_files():
    vuln_dir = Path(__file__).resolve().parents[1] / "data" / "vulnerabilities"
    excluded = {"index.json", "sync_state.json"}
    return [
        p
        for p in sorted(vuln_dir.glob("*.json"))
        if p.name not in excluded
    ]


def test_dataset_no_advisory_without_ranges_or_versions():
    offenders = []
    for path in _load_advisory_files():
        advisory = json.loads(path.read_text())
        affected = advisory.get("affected", [])
        has_bounds = any(
            entry.get("ranges") or entry.get("versions")
            for entry in affected
        )
        if not has_bounds:
            offenders.append(path.name)

    assert offenders == [], (
        f"Advisories lacking ranges/versions: {offenders[:10]}"
    )


def test_dataset_no_placeholder_package_names():
    offenders = []
    for path in _load_advisory_files():
        advisory = json.loads(path.read_text())
        for entry in advisory.get("affected", []):
            package = entry.get("package") or {}
            name = package.get("name") or ""
            if name.startswith(("GHSA-", "CVE-")):
                offenders.append((path.name, name))

    assert offenders == [], (
        f"Advisories with placeholder package names: {offenders[:10]}"
    )


def _make_advisory_with_events(
    adv_id: str, pkg_name: str, events: tuple[EventSpec, ...]
) -> OsvVulnerability:
    return OsvVulnerability(
        id=adv_id,
        summary="test summary",
        details="test details",
        published="2026-01-01T00:00:00Z",
        modified="2026-01-01T00:00:00Z",
        aliases=(),
        severity=(),
        affected=(
            AffectedPackage(
                package=PackageSpec(
                    name=pkg_name,
                    ecosystem="npm",
                    purl=f"pkg:npm/{pkg_name}",
                ),
                ranges=(
                    RangeSpec(
                        type=RangeType.SEMVER,
                        events=events,
                    ),
                ),
                versions=(),
                ecosystem_specific={},
                database_specific=DatabaseSpecificMcp(
                    vulnerable_tools=(),
                    cwe_ids=(),
                ),
            ),
        ),
        references=(),
        database_specific={},
        threat_intelligence={},
    )


def test_fusion_narrows_unbounded_introduced_0_when_fixed_arrives():
    unbounded = _make_advisory_with_events(
        "CVE-2026-20001", "narrow-pkg", (EventSpec(introduced="0"),)
    )
    bounded = _make_advisory_with_events(
        "GHSA-2000-0001-0001",
        "narrow-pkg",
        (EventSpec(introduced="0"), EventSpec(fixed="1.2.3")),
    )
    fused = AdvisoryFusionEngine().fuse_cluster([unbounded, bounded])
    events = list(fused.affected[0].ranges[0].events)
    assert events == [EventSpec(introduced="0"), EventSpec(fixed="1.2.3")]

    open_later = _make_advisory_with_events(
        "CVE-2026-20002", "narrow-pkg", (EventSpec(introduced="2.0.0"),)
    )
    fused_both = AdvisoryFusionEngine().fuse_cluster([open_later, bounded])
    events_both = list(fused_both.affected[0].ranges[0].events)
    assert any(e.fixed == "1.2.3" for e in events_both)
    assert any(e.introduced == "2.0.0" for e in events_both)

