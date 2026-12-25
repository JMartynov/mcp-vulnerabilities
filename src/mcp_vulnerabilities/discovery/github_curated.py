"""GitHub Curated lists & Topic discovery provider for MCP servers."""

from __future__ import annotations

import concurrent.futures
import json
import logging
import os
import re
import ssl
import threading
import urllib.error
import urllib.request
from typing import Any

from mcp_vulnerabilities.filter import McpRelevanceFilter
from mcp_vulnerabilities.ssl_utils import get_ssl_context

logger = logging.getLogger("mcp_vulnerabilities.discovery.github_curated")


def _get_ssl_context() -> ssl.SSLContext:
    return get_ssl_context()


class GitHubCuratedDiscoveryProvider:
    """Discovers MCP servers from curated Awesome-lists and GitHub Topic APIs."""

    AWESOME_URLS: tuple[str, ...] = (
        "https://raw.githubusercontent.com/punkpeye/awesome-mcp-servers/main/README.md",
        "https://raw.githubusercontent.com/wong2/awesome-mcp-servers/main/README.md",
    )

    LINK_REGEX = re.compile(r"\[([^\]]+)\]\((https://github\.com/[^/)]+/[^/)]+)\)")

    @staticmethod
    def _github_headers(accept: str = "application/vnd.github.v3+json") -> dict[str, str]:
        """Build GitHub API headers, including optional bearer token."""
        headers = {"User-Agent": "McpVulnerabilities/1.0", "Accept": accept}
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token.strip()}"
        return headers

    @classmethod
    def is_repository_archived_or_pruned(cls, repo_name_or_url: str, repo_metadata: dict | None = None) -> bool:
        """Check if a repository is archived, disabled, deleted, or otherwise pruned."""
        if repo_metadata is not None:
            return repo_metadata.get("archived", False) or repo_metadata.get("disabled", False)

        repo_name = repo_name_or_url.split("https://github.com/")[-1].strip("/")
        api_url = f"https://api.github.com/repos/{repo_name}"
        repo_req = urllib.request.Request(api_url, headers=cls._github_headers())
        try:
            with urllib.request.urlopen(repo_req, timeout=5.0, context=_get_ssl_context()) as repo_resp:
                repo_data = json.loads(repo_resp.read().decode("utf-8"))
                return repo_data.get("archived", False) or repo_data.get("disabled", False)
        except urllib.error.HTTPError as he:
            if he.code in (404, 410):
                return True
        except Exception:
            pass
        return False

    @classmethod
    def _fetch_repo_metadata(cls, repo_name: str, rate_limited: threading.Event) -> tuple[bool, bool]:
        """Return (is_deleted, is_archived) for a repository, honoring rate-limit state."""
        if rate_limited.is_set():
            return False, False

        api_url = f"https://api.github.com/repos/{repo_name}"
        repo_req = urllib.request.Request(api_url, headers=cls._github_headers())
        try:
            with urllib.request.urlopen(repo_req, timeout=5.0, context=_get_ssl_context()) as repo_resp:
                repo_data = json.loads(repo_resp.read().decode("utf-8"))
                return False, cls.is_repository_archived_or_pruned(repo_name, repo_data)
        except urllib.error.HTTPError as he:
            if he.code in (403, 429):
                rate_limited.set()
                return False, False
            if he.code in (404, 410):
                return True, False
        except Exception:
            pass
        return False, False

    @classmethod
    def discover(cls) -> list[dict[str, Any]]:
        """Harvest curated repositories and topics."""
        discovered: dict[str, dict[str, Any]] = {}

        # 1. Collect candidates from Awesome Lists in deterministic order
        candidates: list[tuple[str, str, str, list[str]]] = []
        seen: set[str] = set()
        for url in cls.AWESOME_URLS:
            req = urllib.request.Request(url, headers={"User-Agent": "McpVulnerabilities/1.0"})
            try:
                with urllib.request.urlopen(req, timeout=10.0, context=_get_ssl_context()) as resp:
                    text = resp.read().decode("utf-8")
            except Exception as exc:
                logger.warning("Failed to fetch awesome list %s: %s", url, exc)
                continue

            for title, repo in cls.LINK_REGEX.findall(text):
                if any(x in repo.lower() for x in ("/actions", "/topics", "awesome-mcp")):
                    continue
                repo_name = repo.split("https://github.com/")[-1].strip("/")
                if repo_name in seen:
                    continue
                is_rel, reasons = McpRelevanceFilter.is_relevant(
                    package_name=title,
                    summary=f"Curated MCP server: {title}",
                    repo_url=repo,
                )
                if not is_rel:
                    continue
                seen.add(repo_name)
                candidates.append((repo_name, repo, title, list(reasons)))

        rate_limited = threading.Event()
        metadata: dict[str, tuple[bool, bool]] = {}
        if candidates:
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
                futures = {
                    executor.submit(cls._fetch_repo_metadata, repo_name, rate_limited): repo_name
                    for repo_name, _repo, _title, _reasons in candidates
                }
                for future in concurrent.futures.as_completed(futures):
                    repo_name = futures[future]
                    try:
                        metadata[repo_name] = future.result()
                    except Exception:
                        metadata[repo_name] = (False, False)

        for repo_name, repo, title, reasons in candidates:
            is_deleted, is_archived = metadata.get(repo_name, (False, False))
            discovered[repo_name] = {
                "name": repo_name,
                "ecosystem": "GitHub",
                "repository": repo,
                "title": title,
                "reasons": list(reasons),
                "is_deleted": is_deleted,
                "is_archived": is_archived,
            }

        # 2. GitHub Topic Search
        topic_url = "https://api.github.com/search/repositories?q=topic:mcp-server&per_page=100&sort=stars"
        req = urllib.request.Request(topic_url, headers=cls._github_headers())
        try:
            with urllib.request.urlopen(req, timeout=10.0, context=_get_ssl_context()) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                for it in data.get("items", []):
                    full_name = it.get("full_name")
                    if not full_name or full_name in discovered:
                        continue
                    html_url = it.get("html_url")
                    desc = it.get("description") or ""
                    is_rel, reasons = McpRelevanceFilter.is_relevant(
                        package_name=full_name,
                        summary=desc,
                        repo_url=html_url,
                    )

                    if cls.is_repository_archived_or_pruned(full_name, repo_metadata=it):
                        continue
                    if is_rel:
                        discovered[full_name] = {
                            "name": full_name,
                            "ecosystem": "GitHub",
                            "repository": html_url,
                            "description": desc,
                            "stars": it.get("stargazers_count", 0),
                            "reasons": list(reasons),
                        }
        except Exception as exc:
            logger.warning("GitHub topic search failed: %s", exc)

        return list(discovered.values())
