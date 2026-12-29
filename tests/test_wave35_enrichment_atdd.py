"""ATDD (red phase) tests for Wave 35 advisory enrichment."""

from __future__ import annotations


class TestInferPackageFromAdvisoryPyPI:
    def test_pypi_url_reference(self) -> None:
        from mcp_vulnerabilities.converters.common import infer_package_from_advisory

        result = infer_package_from_advisory(
            summary="Some PyPI package advisory",
            details="",
            references=["https://pypi.org/project/utcp-mcp/"],
        )
        assert result == ("PyPI", "utcp-mcp", "pkg:pypi/utcp-mcp")


class TestInferPackageFromAdvisoryNpm:
    def test_npm_url_reference(self) -> None:
        from mcp_vulnerabilities.converters.common import infer_package_from_advisory

        result = infer_package_from_advisory(
            summary="Some npm package advisory",
            details="",
            references=["https://www.npmjs.com/package/@scope/mcp-pkg"],
        )
        assert result == ("npm", "@scope/mcp-pkg", "pkg:npm/@scope/mcp-pkg")


class TestInferPackageFromAdvisoryGitHub:
    def test_github_url_fallback(self) -> None:
        from mcp_vulnerabilities.converters.common import infer_package_from_advisory

        result = infer_package_from_advisory(
            summary="Some GitHub advisory",
            details="",
            references=["https://github.com/alexei-led/aws-mcp-server"],
        )
        assert result is not None
        _ecosystem, name, _purl = result
        assert name == "aws-mcp-server"
        assert name != "unknown"

    def test_github_url_with_catalog_map(self) -> None:
        from mcp_vulnerabilities.converters.common import infer_package_from_advisory

        catalog_map = {
            "github.com/alexei-led/aws-mcp-server": (
                "PyPI",
                "aws-mcp-server",
                "pkg:pypi/aws-mcp-server",
            )
        }
        result = infer_package_from_advisory(
            summary="Some GitHub advisory",
            details="",
            references=["https://github.com/alexei-led/aws-mcp-server"],
            catalog_map=catalog_map,
        )
        assert result == ("PyPI", "aws-mcp-server", "pkg:pypi/aws-mcp-server")


class TestInferPackageFromAdvisoryProse:
    def test_splunk_mcp_server_prose(self) -> None:
        from mcp_vulnerabilities.converters.common import infer_package_from_advisory

        result = infer_package_from_advisory(
            summary="In Splunk MCP Server app versions below 0.2.4, an issue exists.",
            details="",
            references=[],
        )
        assert result == ("MCP", "splunk-mcp-server", "pkg:mcp/splunk-mcp-server")


class TestInferRangesFromText:
    def test_before_version(self) -> None:
        from mcp_vulnerabilities.converters.common import infer_ranges_from_text
        from mcp_vulnerabilities.models import EventSpec

        result = infer_ranges_from_text("Flowise before 3.0.6 allows remote code execution.")
        assert result == (EventSpec(introduced="0"), EventSpec(fixed="3.0.6"))

    def test_through_version(self) -> None:
        from mcp_vulnerabilities.converters.common import infer_ranges_from_text
        from mcp_vulnerabilities.models import EventSpec

        result = infer_ranges_from_text("utcp-mcp through 1.1.2 is vulnerable.")
        assert result == (EventSpec(introduced="0"), EventSpec(last_affected="1.1.2"))

    def test_prior_to_version(self) -> None:
        from mcp_vulnerabilities.converters.common import infer_ranges_from_text
        from mcp_vulnerabilities.models import EventSpec

        result = infer_ranges_from_text("Vulnerable in versions prior to 1.1.9.")
        assert result == (EventSpec(introduced="0"), EventSpec(fixed="1.1.9"))

    def test_no_version_numbers(self) -> None:
        from mcp_vulnerabilities.converters.common import infer_ranges_from_text

        assert infer_ranges_from_text("No version numbers here") is None


class TestNvdConverterWave35Enrichment:
    def test_affected_package_and_range_from_github_reference(self) -> None:
        from mcp_vulnerabilities.converters.nvd import NvdConverter
        from mcp_vulnerabilities.models import EventSpec

        payload = {
            "id": "CVE-2025-99999",
            "descriptions": [
                {
                    "lang": "en",
                    "value": "aws-mcp-server before 1.2.3 allows command injection.",
                }
            ],
            "references": [{"url": "https://github.com/alexei-led/aws-mcp-server"}],
        }

        advisory = NvdConverter.from_dict(payload)

        assert advisory.affected, "expected non-empty affected packages"
        affected = advisory.affected[0]
        assert affected.package.name == "aws-mcp-server"
        assert affected.package.name != "unknown"

        events = [
            event
            for range_spec in affected.ranges
            for event in range_spec.events
        ]
        assert any(event.fixed == "1.2.3" for event in events), events
        assert any(isinstance(event, EventSpec) for event in events)
