"""Unit tests for discovery providers and orchestrator."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock, patch

from mcp_vulnerabilities.discovery import (
    CatalogVersionEnricher,
    McpDiscoveryOrchestrator,
)
from mcp_vulnerabilities.discovery.github_curated import GitHubCuratedDiscoveryProvider
from mcp_vulnerabilities.discovery.glama import GlamaDiscoveryProvider
from mcp_vulnerabilities.discovery.npm import NpmDiscoveryProvider
from mcp_vulnerabilities.discovery.pypi import PypiDiscoveryProvider
from mcp_vulnerabilities.discovery.registries import MultiRegistryDiscoveryProvider
from mcp_vulnerabilities.discovery.smithery import SmitheryDiscoveryProvider


def _fake_urlopen_response(payload: str) -> MagicMock:
    """Build a context-manager mock mimicking urllib.request.urlopen."""
    response = MagicMock()
    response.read.return_value = payload.encode("utf-8")
    response.__enter__.return_value = response
    return response


class TestDiscoveryProviders(unittest.TestCase):
    def test_pypi_provider_filters_mcp(self) -> None:
        mock_response = json.dumps({
            "projects": [
                {"name": "requests"},
                {"name": "mcp-server-sqlite"},
                {"name": "django"},
                {"name": "fastmcp"},
                {"name": "numpy"},
                {"name": "something-mcp-server"},
            ]
        }).encode("utf-8")

        with patch("urllib.request.urlopen") as mock_url:
            mock_cm = MagicMock()
            mock_cm.read.return_value = mock_response
            mock_url.return_value.__enter__.return_value = mock_cm

            discovered = PypiDiscoveryProvider.discover()
            names = [p["name"] for p in discovered]
            self.assertIn("mcp-server-sqlite", names)
            self.assertIn("fastmcp", names)
            self.assertIn("something-mcp-server", names)
            self.assertNotIn("requests", names)
            self.assertNotIn("django", names)

    def test_npm_provider_filters_and_extracts_metadata(self) -> None:
        mock_response = json.dumps({
            "objects": [
                {
                    "package": {
                        "name": "@modelcontextprotocol/server-postgres",
                        "version": "0.6.2",
                        "description": "Model Context Protocol PostgreSQL Server",
                        "links": {"repository": "https://github.com/modelcontextprotocol/servers"},
                    }
                },
                {
                    "package": {
                        "name": "random-irrelevant-pkg",
                        "version": "1.0.0",
                        "description": "Nothing to do with AI",
                    }
                },
            ]
        }).encode("utf-8")

        with patch("urllib.request.urlopen") as mock_url:
            mock_cm = MagicMock()
            mock_cm.read.return_value = mock_response
            mock_url.return_value.__enter__.return_value = mock_cm

            discovered = NpmDiscoveryProvider.discover(queries=("test-query",))
            self.assertEqual(len(discovered), 1)
            self.assertEqual(discovered[0]["name"], "@modelcontextprotocol/server-postgres")
            self.assertEqual(discovered[0]["version"], "0.6.2")

    def test_orchestrator_saves_and_loads_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_file = Path(tmpdir) / "mcp_servers.json"
            orchestrator = McpDiscoveryOrchestrator(catalog_file=catalog_file)

            # Test loading non-existent
            self.assertEqual(orchestrator.load_catalog(), [])

            # Mock individual discovery methods
            with patch.object(NpmDiscoveryProvider, "discover", return_value=[{"name": "mcp-npm", "ecosystem": "npm"}]), \
                 patch.object(PypiDiscoveryProvider, "discover", return_value=[{"name": "mcp-pypi", "ecosystem": "PyPI", "version": "1.0.0"}]), \
                 patch.object(GitHubCuratedDiscoveryProvider, "discover", return_value=[{"name": "org/mcp-gh", "ecosystem": "GitHub"}]), \
                 patch.object(SmitheryDiscoveryProvider, "discover", return_value=[]), \
                 patch.object(GlamaDiscoveryProvider, "discover", return_value=[]), \
                 patch.object(MultiRegistryDiscoveryProvider, "discover_crates_io", return_value=[]), \
                 patch.object(MultiRegistryDiscoveryProvider, "discover_rubygems", return_value=[]), \
                 patch.object(MultiRegistryDiscoveryProvider, "discover_docker_hub", return_value=[]):

                servers = orchestrator.run_discovery()
                self.assertEqual(len(servers), 3)
                self.assertTrue(catalog_file.exists())

                loaded = orchestrator.load_catalog()
                self.assertEqual(len(loaded), 3)


    def test_catalog_version_enricher(self) -> None:
        initial_data = {
            "servers": {
                "pypi:mcp-server-one": {"name": "mcp-server-one", "ecosystem": "PyPI", "version": ""},
                "pypi:mcp-server-two": {"name": "mcp-server-two", "ecosystem": "PyPI", "version": "1.0.0"},
                "npm:mcp-server-three": {"name": "mcp-server-three", "ecosystem": "npm", "version": ""},
            }
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_file = Path(tmpdir) / "mcp_servers.json"
            catalog_file.write_text(json.dumps(initial_data), encoding="utf-8")

            # Mock resolution
            def mock_resolve(name, timeout):
                if name == "mcp-server-one":
                    return "2.5.0"
                return ""

            with patch.object(PypiDiscoveryProvider, "resolve_package_version", side_effect=mock_resolve):
                enricher = CatalogVersionEnricher(catalog_file=catalog_file, max_workers=2)
                stats = enricher.run_enrichment()

                self.assertEqual(stats["attempted"], 1)  # only pypi with no version
                self.assertEqual(stats["updated"], 1)
                self.assertEqual(stats["failed"], 0)

            # verify file was updated atomically
            updated_data = json.loads(catalog_file.read_text(encoding="utf-8"))
            self.assertEqual(updated_data["servers"]["pypi:mcp-server-one"]["version"], "2.5.0")
            self.assertEqual(updated_data["servers"]["pypi:mcp-server-two"]["version"], "1.0.0")
            self.assertEqual(updated_data["servers"]["npm:mcp-server-three"]["version"], "")

            # Test force enrichment
            with patch.object(PypiDiscoveryProvider, "resolve_package_version", return_value="2.0.0"):
                enricher = CatalogVersionEnricher(catalog_file=catalog_file, max_workers=2)
                stats = enricher.run_enrichment(force=True)

                self.assertEqual(stats["attempted"], 2)  # both pypi packages
                self.assertEqual(stats["updated"], 2)

            updated_data2 = json.loads(catalog_file.read_text(encoding="utf-8"))
            self.assertEqual(updated_data2["servers"]["pypi:mcp-server-two"]["version"], "2.0.0")

    def test_github_discover_sends_token_on_topic_search(self) -> None:
        captured: list[urllib.request.Request] = []

        def fake_urlopen(req: urllib.request.Request, *_args: object, **_kwargs: object) -> MagicMock:
            captured.append(req)
            if "search/repositories" in req.full_url:
                return _fake_urlopen_response(json.dumps({"items": []}))
            return _fake_urlopen_response("# Awesome MCP\n")

        with patch("urllib.request.urlopen", side_effect=fake_urlopen), patch.dict(
            os.environ, {"GITHUB_TOKEN": "token-123"}, clear=False
        ):
            GitHubCuratedDiscoveryProvider.discover()

        topic_requests = [r for r in captured if "search/repositories" in r.full_url]
        self.assertEqual(len(topic_requests), 1)
        self.assertEqual(topic_requests[0].get_header("Authorization"), "Bearer token-123")

    def test_github_discover_handles_rate_limit_without_crashing(self) -> None:
        readme = (
            "- [MCP Server One](https://github.com/acme/mcp-server-one)\n"
            "- [MCP Server Two](https://github.com/acme/mcp-server-two)\n"
        )
        repo_calls: list[str] = []

        def fake_urlopen(req: urllib.request.Request, *_args: object, **_kwargs: object) -> MagicMock:
            url = req.full_url
            if "raw.githubusercontent.com" in url:
                return _fake_urlopen_response(readme)
            if "api.github.com/repos/" in url:
                repo_calls.append(url)
                raise urllib.error.HTTPError(url, 429, "Too Many Requests", {}, None)
            if "search/repositories" in url:
                return _fake_urlopen_response(json.dumps({"items": []}))
            raise AssertionError(f"Unexpected URL: {url}")

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            discovered = GitHubCuratedDiscoveryProvider.discover()

        self.assertEqual(
            [d["name"] for d in discovered],
            ["acme/mcp-server-one", "acme/mcp-server-two"],
        )
        for entry in discovered:
            self.assertFalse(entry["is_deleted"])
            self.assertFalse(entry["is_archived"])
        self.assertGreaterEqual(len(repo_calls), 1)

    def test_github_discover_preserves_order_under_concurrent_metadata(self) -> None:
        readme = (
            "- [MCP Server One](https://github.com/acme/mcp-server-one)\n"
            "- [MCP Server Two](https://github.com/acme/mcp-server-two)\n"
            "- [MCP Server Three](https://github.com/acme/mcp-server-three)\n"
        )
        delays = {
            "acme/mcp-server-one": 0.05,
            "acme/mcp-server-two": 0.01,
            "acme/mcp-server-three": 0.0,
        }

        def fake_urlopen(req: urllib.request.Request, *_args: object, **_kwargs: object) -> MagicMock:
            url = req.full_url
            if "raw.githubusercontent.com" in url:
                return _fake_urlopen_response(readme)
            if "api.github.com/repos/" in url:
                repo_name = url.split("https://api.github.com/repos/")[-1]
                time.sleep(delays.get(repo_name, 0.0))
                archived = repo_name.endswith("two")
                return _fake_urlopen_response(json.dumps({"archived": archived, "disabled": False}))
            if "search/repositories" in url:
                return _fake_urlopen_response(json.dumps({"items": []}))
            raise AssertionError(f"Unexpected URL: {url}")

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            discovered = GitHubCuratedDiscoveryProvider.discover()

        self.assertEqual(
            [d["name"] for d in discovered],
            ["acme/mcp-server-one", "acme/mcp-server-two", "acme/mcp-server-three"],
        )
        self.assertEqual([d["is_archived"] for d in discovered], [False, True, False])

    def test_npm_provider_deprecation_and_order_under_concurrent_metadata(self) -> None:
        search_payload = {
            "objects": [
                {
                    "package": {
                        "name": "mcp-server-alpha",
                        "version": "1.0.0",
                        "description": "MCP server alpha",
                        "links": {"repository": "https://github.com/acme/mcp-server-alpha"},
                    }
                },
                {
                    "package": {
                        "name": "mcp-server-beta",
                        "version": "2.0.0",
                        "description": "MCP server beta",
                        "links": {"repository": "https://github.com/acme/mcp-server-beta"},
                    }
                },
                {
                    "package": {
                        "name": "mcp-server-gamma",
                        "version": "3.0.0",
                        "description": "MCP server gamma",
                        "links": {"repository": "https://github.com/acme/mcp-server-gamma.git"},
                    }
                },
            ]
        }
        metadata_by_name = {
            "mcp-server-alpha": {
                "dist-tags": {"latest": "1.0.0"},
                "versions": {"1.0.0": {"deprecated": "use mcp-server-omega"}},
            },
            "mcp-server-beta": {
                "dist-tags": {"latest": "2.0.0"},
                "versions": {"2.0.0": {}},
            },
            "mcp-server-gamma": {
                "dist-tags": {"latest": "3.0.0"},
                "versions": {"3.0.0": {"deprecated": "no longer maintained"}},
            },
        }
        delays = {
            "mcp-server-alpha": 0.05,
            "mcp-server-beta": 0.01,
            "mcp-server-gamma": 0.0,
        }

        def fake_urlopen(req: urllib.request.Request, *_args: object, **_kwargs: object) -> MagicMock:
            url = req.full_url
            if "registry.npmjs.org/-/v1/search" in url:
                return _fake_urlopen_response(json.dumps(search_payload))
            if url.startswith("https://registry.npmjs.org/"):
                name = urllib.parse.unquote(url.split("https://registry.npmjs.org/", 1)[-1])
                time.sleep(delays.get(name, 0.0))
                return _fake_urlopen_response(json.dumps(metadata_by_name[name]))
            raise AssertionError(f"Unexpected URL: {url}")

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            discovered = NpmDiscoveryProvider.discover(queries=("test-query",))

        self.assertEqual(
            [d["name"] for d in discovered],
            ["mcp-server-alpha", "mcp-server-beta", "mcp-server-gamma"],
        )
        by_name = {d["name"]: d for d in discovered}
        self.assertTrue(by_name["mcp-server-alpha"]["is_deprecated"])
        self.assertEqual(by_name["mcp-server-alpha"]["deprecation_reason"], "use mcp-server-omega")
        self.assertFalse(by_name["mcp-server-beta"]["is_deprecated"])
        self.assertEqual(by_name["mcp-server-beta"]["deprecation_reason"], "")
        self.assertTrue(by_name["mcp-server-gamma"]["is_deprecated"])
        self.assertEqual(by_name["mcp-server-gamma"]["deprecation_reason"], "no longer maintained")


if __name__ == "__main__":
    unittest.main()
