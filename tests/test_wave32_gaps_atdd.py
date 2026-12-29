"""ATDD acceptance tests for Wave 32 strict `>` bound handling and CLI discover."""

from __future__ import annotations

from mcp_vulnerabilities.cli.parser import create_parser
from mcp_vulnerabilities.converters.ghsa import GhsaConverter
from mcp_vulnerabilities.converters.gitlab import GitLabAdvisoryConverter
from mcp_vulnerabilities.converters.nvd import NvdConverter
from mcp_vulnerabilities.cvss import is_version_in_ranges
from mcp_vulnerabilities.dedup.fusion import AdvisoryFusionEngine
from mcp_vulnerabilities.models import (
    AffectedPackage,
    EventSpec,
    PackageSpec,
    RangeSpec,
    RangeType,
)
from mcp_vulnerabilities.validator import OsvValidator


def _all_ranges(vuln) -> list[RangeSpec]:
    return [rng for aff in vuln.affected for rng in aff.ranges]


def test_ghsa_strict_greater_bound_preserves_exclusive_introduced() -> None:
    data = {
        "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
        "summary": "Test GHSA strict > bound",
        "details": "Details",
        "published_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
        "vulnerabilities": [
            {
                "package": {"ecosystem": "npm", "name": "test-pkg"},
                "vulnerable_version_range": "> 1.0.0, < 1.2.3",
                "first_patched_version": "1.2.3",
            }
        ],
    }

    vuln = GhsaConverter.from_dict(data)
    range_spec = _all_ranges(vuln)[0]

    introduced = [
        ev.introduced for ev in range_spec.events if ev.introduced is not None
    ]
    assert "1.0.0" in introduced
    assert "1.0.1" not in introduced
    assert range_spec.database_specific["exclusive_introduced"] == ["1.0.0"]
    assert OsvValidator.validate(vuln) == []


def test_gitlab_strict_greater_bound_preserves_exclusive_introduced() -> None:
    data = {
        "identifier": "CVE-2026-0001",
        "title": "Test GitLab strict > bound",
        "description": "Details",
        "pubdate": "2026-01-01",
        "package_slug": "npm/test-pkg",
        "affected_range": ">1.0.0 <1.2.3",
        "fixed_versions": ["1.2.3"],
    }

    vuln = GitLabAdvisoryConverter.from_dict(data)
    range_spec = _all_ranges(vuln)[0]

    introduced = [
        ev.introduced for ev in range_spec.events if ev.introduced is not None
    ]
    assert "1.0.0" in introduced
    assert "1.0.1" not in introduced
    assert range_spec.database_specific["exclusive_introduced"] == ["1.0.0"]
    assert OsvValidator.validate(vuln) == []


def test_nvd_version_start_excluding_preserves_exclusive_introduced() -> None:
    data = {
        "id": "CVE-2026-0002",
        "published": "2026-01-01T00:00:00.000",
        "lastModified": "2026-01-01T00:00:00.000",
        "descriptions": [{"lang": "en", "value": "Test NVD strict > bound"}],
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": (
                                    "cpe:2.3:a:vendor:product:"
                                    "*:*:*:*:*:*:*:*"
                                ),
                                "versionStartExcluding": "1.0.0",
                                "versionEndExcluding": "1.2.3",
                            }
                        ]
                    }
                ]
            }
        ],
    }

    vuln = NvdConverter.from_dict(data)
    range_spec = _all_ranges(vuln)[0]

    introduced = [
        ev.introduced for ev in range_spec.events if ev.introduced is not None
    ]
    assert "1.0.0" in introduced
    assert "1.0.1" not in introduced
    assert range_spec.database_specific["exclusive_introduced"] == ["1.0.0"]
    assert OsvValidator.validate(vuln) == []


def test_is_version_in_ranges_respects_exclusive_introduced() -> None:
    ranges = [
        RangeSpec(
            type=RangeType.SEMVER,
            events=(
                EventSpec(introduced="1.0.0"),
                EventSpec(fixed="1.2.3"),
            ),
            database_specific={"exclusive_introduced": ["1.0.0"]},
        )
    ]

    assert is_version_in_ranges("1.0.0", ranges) is False
    assert is_version_in_ranges("1.0.0.post1", ranges) is True
    assert is_version_in_ranges("1.0.1a1", ranges) is True
    assert is_version_in_ranges("1.0.1", ranges) is True
    assert is_version_in_ranges("1.2.3", ranges) is False


def test_fusion_union_ranges_preserves_exclusive_introduced() -> None:
    pkg = PackageSpec(ecosystem="npm", name="test-pkg")

    aff1 = AffectedPackage(
        package=pkg,
        ranges=(
            RangeSpec(
                type=RangeType.SEMVER,
                events=(
                    EventSpec(introduced="1.0.0"),
                    EventSpec(fixed="1.2.3"),
                ),
                database_specific={"exclusive_introduced": ["1.0.0"]},
            ),
        ),
    )
    aff2 = AffectedPackage(
        package=pkg,
        ranges=(
            RangeSpec(
                type=RangeType.SEMVER,
                events=(
                    EventSpec(introduced="1.1.0"),
                    EventSpec(fixed="1.3.0"),
                ),
            ),
        ),
    )

    merged = AdvisoryFusionEngine._union_ranges([aff1, aff2])

    assert len(merged) == 1
    assert merged[0].database_specific.get("exclusive_introduced") == ["1.0.0"]
    assert is_version_in_ranges("1.0.0", merged) is False
    assert is_version_in_ranges("1.0.0.post1", merged) is True
    assert is_version_in_ranges("1.2.5", merged) is True


def test_cli_discover_parser_arguments() -> None:
    args = create_parser().parse_args(
        ["discover", "--no-npm", "--no-pypi", "--prune"]
    )
    assert args.command == "discover"
    assert args.no_npm is True
    assert args.no_pypi is True
    assert args.prune is True
