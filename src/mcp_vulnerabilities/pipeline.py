"""Multi-source vulnerability ingestion and synchronization pipeline."""

from __future__ import annotations

import json
import logging
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


from mcp_vulnerabilities.catalog import McpCatalogState
from mcp_vulnerabilities.cvss import is_version_in_ranges
from mcp_vulnerabilities.converters.cve_json5 import CveJson5Converter
from mcp_vulnerabilities.converters.ghsa import GhsaConverter
from mcp_vulnerabilities.converters.gitlab import GitLabAdvisoryConverter
from mcp_vulnerabilities.converters.markdown_cve import MarkdownAdvisoryConverter
from mcp_vulnerabilities.converters.nvd import NvdConverter
from mcp_vulnerabilities.converters.osv_dev import OsvDevConverter
from mcp_vulnerabilities.converters.verity import VerityCatalogConverter
from mcp_vulnerabilities.discovery.gitlab import GitLabAdvisorySync
from mcp_vulnerabilities.discovery.pypa import PyPaAdvisorySync
from mcp_vulnerabilities.dedup.fusion import AdvisoryFusionEngine
from mcp_vulnerabilities.deduplicator import OsvDeduplicator
from mcp_vulnerabilities.filter import McpRelevanceFilter
from mcp_vulnerabilities.models import OsvVulnerability, RangeSpec
from mcp_vulnerabilities.ssl_utils import get_ssl_context
from mcp_vulnerabilities.state import SyncStateManager
from mcp_vulnerabilities.validator import OsvValidator

logger = logging.getLogger("mcp_vulnerabilities.pipeline")



def _get_nvd_headers() -> dict[str, str]:
    headers = {
        "User-Agent": "mcp-vulnerabilities-ingest/1.0",
        "Accept": "application/json",
    }
    token = os.environ.get("NVD_API_KEY")
    if token:
        headers["apiKey"] = token.strip()
    return headers

def _get_github_headers() -> dict[str, str]:
    headers = {
        "User-Agent": "McpVulnerabilities/1.0 (Security Research; +https://github.com/JMartynov/mcp-vulnerabilities)",
        "Accept": "application/vnd.github.v3+json",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token.strip()}"
    return headers


def is_version_affected(version_str: str | None, ranges: tuple[RangeSpec, ...]) -> bool:
    """Evaluates if a given version is affected based on OSV RangeSpecs."""
    return is_version_in_ranges(version_str, ranges=ranges)


def _get_ssl_context() -> ssl.SSLContext:
    return get_ssl_context()


KNOWN_MCP_PACKAGES: tuple[tuple[str, str], ...] = (
    ("npm", "mcp-remote"),
    ("npm", "@modelcontextprotocol/server-postgres"),
    ("npm", "@modelcontextprotocol/server-sqlite"),
    ("npm", "@modelcontextprotocol/server-filesystem"),
    ("npm", "@modelcontextprotocol/server-github"),
    ("npm", "@modelcontextprotocol/server-git"),
    ("npm", "@modelcontextprotocol/server-brave-search"),
    ("npm", "@modelcontextprotocol/server-everything"),
    ("npm", "@modelcontextprotocol/sdk"),
    ("npm", "@cyanheads/git-mcp-server"),
    ("npm", "sammcj/mcp-package-docs"),
    ("npm", "@aborruso/ckan-mcp-server"),
    ("npm", "mcp-server-figma"),
    ("npm", "mcp-server-kubernetes"),
    ("npm", "excel-mcp-server"),
    ("npm", "mcp-framework"),
    ("PyPI", "mcp"),
    ("PyPI", "fastmcp"),
    ("PyPI", "mcp-neo4j-cypher"),
    ("PyPI", "mcp-server-sqlite"),
    ("PyPI", "mcp-server-git"),
    ("PyPI", "awslabs.aws-api-mcp-server"),
    ("PyPI", "mcp-server-kubernetes"),
    ("Go", "github.com/modelcontextprotocol/go-sdk"),
    ("crates.io", "rust-mcp-sdk"),
    ("crates.io", "rmcp"),
    ("RubyGems", "mcp"),
    ("RubyGems", "fast-mcp"),
)



@dataclass(frozen=True)
class PipelineResult:
    """Execution summary of vulnerability ingestion run."""

    collected_count: int
    merged_count: int
    emitted_count: int
    output_dir: str
    emitted_ids: tuple[str, ...]
    state_file: str
    errors: tuple[str, ...] = field(default_factory=tuple)


class McpVulnerabilityPipeline:

    def _sync_nvd_api(
        self,
        keywords: tuple[str, ...] = ("modelcontextprotocol", "mcp server"),
        results_per_page: int = 100,
    ) -> list[OsvVulnerability]:
        """Fetches and processes CVEs from the live NVD 2.0 REST API."""
        import time

        nvd_chk = self.state_manager.get_checkpoint("nvd_api")
        nvd_scanned = 0
        nvd_synced = 0
        collected: list[OsvVulnerability] = []

        import datetime as _dt

        run_now = _dt.datetime.now(_dt.timezone.utc)
        last_mod_end = run_now.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")
        run_marker = run_now.strftime("%Y-%m-%dT%H:%M:%SZ")

        last_mod_start = None
        if nvd_chk.last_updated_at:
            try:
                start_dt = _dt.datetime.fromisoformat(
                    nvd_chk.last_updated_at.replace("Z", "+00:00")
                )
                if start_dt.tzinfo is None:
                    start_dt = start_dt.replace(tzinfo=_dt.timezone.utc)
                max_window = _dt.timedelta(days=120)
                if (run_now - start_dt) > max_window:
                    start_dt = run_now - max_window
                last_mod_start = start_dt.astimezone(_dt.timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%S.000+00:00"
                )
            except Exception:
                last_mod_start = None

        headers = _get_nvd_headers()
        has_api_key = "apiKey" in headers
        # Wait 6s without key, 0.65s with key
        delay = 0.65 if has_api_key else 6.0

        fetched_any = False
        all_keywords_ok = True
        for keyword in keywords:
            start_index = 0
            total_results = 1  # Dummy value to enter loop

            while start_index < total_results:
                url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={urllib.parse.quote(keyword)}&resultsPerPage={results_per_page}&startIndex={start_index}"
                if last_mod_start and last_mod_end:
                    url += (
                        f"&lastModStartDate={urllib.parse.quote(last_mod_start)}"
                        f"&lastModEndDate={urllib.parse.quote(last_mod_end)}"
                    )
                req = urllib.request.Request(url, headers=headers)

                retries = 3
                data = None

                while retries > 0:
                    try:
                        time.sleep(delay)
                        with urllib.request.urlopen(req, timeout=15.0, context=_get_ssl_context()) as resp:
                            data = json.loads(resp.read().decode("utf-8"))
                        break
                    except urllib.error.HTTPError as e:
                        if e.code in (403, 429):
                            logger.warning(f"NVD API rate limit exceeded ({e.code}). Retrying...")
                            backoff = delay * (2 ** (3 - retries))
                            time.sleep(backoff)
                            retries -= 1
                        else:
                            raise

                if not data:
                    logger.error(f"Failed to fetch NVD data for {keyword} at {start_index}")
                    all_keywords_ok = False
                    break

                fetched_any = True
                total_results = data.get("totalResults", 0)
                vulnerabilities = data.get("vulnerabilities", [])
                nvd_scanned += len(vulnerabilities)

                for vuln_wrap in vulnerabilities:
                    cve_item = vuln_wrap.get("cve", {})
                    if not cve_item:
                        continue

                    try:
                        vuln = NvdConverter.from_dict(vuln_wrap)

                        desc = ""
                        for d in cve_item.get("descriptions", []):
                            if d.get("lang") == "en":
                                desc = d.get("value", "")
                                break

                        is_rel, _ = McpRelevanceFilter.is_relevant(
                            summary=desc[:200],
                            details=desc,
                            raw_data=cve_item,
                        )
                        if is_rel:
                            collected.append(vuln)
                            nvd_synced += 1
                    except Exception as e:
                        logger.debug("NVD conversion error: %s", e)

                start_index += results_per_page

        self.state_manager.update_checkpoint(
            "nvd_api",
            last_updated_at=(
                run_marker
                if (fetched_any and all_keywords_ok)
                else nvd_chk.last_updated_at
            ),
            records_scanned=nvd_chk.records_scanned + nvd_scanned,
            records_synced=nvd_chk.records_synced + nvd_synced,
        )
        return collected

    """Orchestrates multi-source vulnerability collection, normalization, and persistence."""

    def __init__(
        self,
        output_dir: str | Path = "data/vulnerabilities",
        state_file: str | Path = "data/vulnerabilities/sync_state.json",
        catalog_state_file: str | Path = "data/mcp_catalog_state.json",
        servers_catalog_file: str | Path = "data/mcp_servers.json",
    ) -> None:
        self.output_dir = Path(output_dir)
        self.state_file = Path(state_file)
        self.catalog_state_file = Path(catalog_state_file)
        self.state_manager = SyncStateManager(state_file=self.state_file)
        self.catalog_state = McpCatalogState(state_file=self.catalog_state_file)
        self.servers_catalog_file = Path(servers_catalog_file)

    def run(
        self,
        include_markdown_dirs: list[str | Path] | None = None,
        include_cvelistv5_dirs: list[str | Path] | None = None,
        include_gitlab_dirs: list[str | Path] | None = None,
        include_cvelist_delta: bool = False,
        include_ghsa_api: bool = False,
        include_osv_api: bool = False,
        include_nvd_api: bool = False,
        include_gitlab_sync: bool = False,
        include_cisa_kev: bool = False,
        include_verity_catalog: bool = True,
        pypa_data_dir: str | Path | None = "data/sources/pypa",
        offline_fallback_fixtures: str | Path | None = None,
        reset_checkpoints: bool = False,
        include_pruning: bool = False,
    ) -> PipelineResult:
        """Execute end-to-end ingestion pipeline with incremental state checkpointing."""
        if reset_checkpoints:
            self.state_manager = SyncStateManager(state_file=self.state_file)
            self.state_manager.state.sources.clear()
            self.catalog_state.records.clear()

        collected: list[OsvVulnerability] = []
        errors: list[str] = []

        if include_pruning:
            from mcp_vulnerabilities.discovery.github_curated import GitHubCuratedDiscoveryProvider

            candidate_repos = []
            if self.servers_catalog_file.exists():
                try:
                    cat_data = json.loads(self.servers_catalog_file.read_text(encoding="utf-8"))
                    for s in cat_data.get("servers", {}).values():
                        eco = s.get("ecosystem", "")
                        name = s.get("name", "")
                        repo = s.get("repository", "")
                        if eco and name and repo and eco.lower() == "github":
                            candidate_repos.append((eco, name, repo))
                except Exception as cat_e:
                    logger.debug("Catalog file parse error during pruning check: %s", cat_e)

            for eco, name, repo in candidate_repos:
                try:
                    is_dead = GitHubCuratedDiscoveryProvider.is_repository_archived_or_pruned(repo)
                    if is_dead:
                        logger.info("Pruning dead repository: %s", repo)
                        self.catalog_state.record_deprecation(eco, name, "deleted_404")
                except Exception as e:
                    logger.debug("Error checking repository status for %s: %s", repo, e)
            self.catalog_state.save()

        # 0. Pre-load historical advisories
        unloadable_files: set[Path] = set()
        if not reset_checkpoints and self.output_dir.is_dir():
            for j_file in self.output_dir.glob("*.json"):
                if j_file.name in ("index.json", "sync_state.json"):
                    continue
                try:
                    data = json.loads(j_file.read_text(encoding="utf-8"))
                    record = OsvVulnerability.from_dict(data)
                except Exception as exc:
                    unloadable_files.add(j_file)
                    errors.append(f"Failed to load historical advisory {j_file.name}: {exc}")
                    continue
                try:
                    val_errors = OsvValidator.validate(record)
                except Exception as exc:
                    unloadable_files.add(j_file)
                    errors.append(f"Failed to validate historical advisory {j_file.name}: {exc}")
                    continue
                if val_errors:
                    unloadable_files.add(j_file)
                collected.append(record)

        # 1. Ingest from internal Verity benchmark catalog
        if include_verity_catalog:
            try:
                verity_records = VerityCatalogConverter.convert_all()
                collected.extend(verity_records)
                self.state_manager.update_checkpoint(
                    "verity_catalog",
                    records_scanned=len(verity_records),
                    records_synced=len(verity_records),
                )
                logger.info(
                    "Ingested %d records from Verity Benchmark Catalog.", len(verity_records)
                )
            except Exception as exc:
                errors.append(f"VerityCatalog error: {exc}")

        # 2. Ingest from Markdown advisory directories
        if include_markdown_dirs:
            md_scanned = 0
            md_synced = 0
            for m_dir in include_markdown_dirs:
                path = Path(m_dir)
                if path.is_dir():
                    for md_file in sorted(path.glob("*.md")):
                        md_scanned += 1
                        try:
                            vuln = MarkdownAdvisoryConverter.from_file(md_file)
                            is_rel, _ = McpRelevanceFilter.is_relevant(
                                package_name=vuln.affected[0].package.name
                                if vuln.affected
                                else None,
                                summary=vuln.summary,
                                details=vuln.details,
                            )
                            if is_rel:
                                collected.append(vuln)
                                md_synced += 1
                        except Exception as exc:
                            errors.append(f"Markdown parse error in {md_file.name}: {exc}")
            self.state_manager.update_checkpoint(
                "markdown_curated",
                records_scanned=md_scanned,
                records_synced=md_synced,
            )

        # 3. Ingest from CVE JSON 5.x directories (cvelistV5) with checkpoint resumption
        if include_cvelistv5_dirs:
            cve_chk = self.state_manager.get_checkpoint("cvelist_v5")
            last_marker = cve_chk.last_marker
            cve_scanned = 0
            cve_synced = 0
            last_seen_marker = last_marker
            last_scan_dt = None
            if cve_chk.last_scan_utc:
                try:
                    import datetime
                    last_scan_dt = datetime.datetime.fromisoformat(cve_chk.last_scan_utc).replace(tzinfo=datetime.timezone.utc)
                except Exception:
                    pass

            for c_dir in include_cvelistv5_dirs:
                path = Path(c_dir)
                if path.is_dir():
                    all_json_files = sorted(path.glob("**/*.json"))
                    for j_file in all_json_files:
                        if not j_file.name.startswith("CVE-"):
                            continue
                        file_rel_str = str(j_file.relative_to(path))
                        # Checkpoint filter: skip if already processed in prior run
                        # Unless the file has been modified since the last scan
                        skip_file = False
                        if last_marker and file_rel_str <= last_marker:
                            skip_file = True
                            if last_scan_dt:
                                try:
                                    import datetime
                                    mtime = j_file.stat().st_mtime
                                    mtime_dt = datetime.datetime.fromtimestamp(mtime, datetime.timezone.utc)
                                    if mtime_dt > last_scan_dt:
                                        skip_file = False
                                except Exception:
                                    pass
                        if skip_file:
                            continue

                        cve_scanned += 1
                        last_seen_marker = file_rel_str
                        try:
                            raw_data = json.loads(j_file.read_text(encoding="utf-8"))
                            if not isinstance(raw_data, dict):
                                continue
                            if raw_data.get("dataType") != "CVE_RECORD":
                                continue

                            # Evaluate MCP relevance
                            cna = raw_data.get("containers", {}).get("cna", {})
                            pkg_name = None
                            repo_url = None
                            for aff in cna.get("affected", []):
                                pkg_name = aff.get("packageName") or aff.get("product")
                                repo_url = aff.get("repo")
                                if pkg_name:
                                    break

                            desc_text = " ".join(
                                [d.get("value", "") for d in cna.get("descriptions", [])]
                            )

                            is_rel, reasons = McpRelevanceFilter.is_relevant(
                                package_name=pkg_name,
                                summary=desc_text[:200],
                                details=desc_text,
                                repo_url=repo_url,
                                raw_data=raw_data,
                            )
                            if is_rel:
                                vuln = CveJson5Converter.from_dict(raw_data)
                                collected.append(vuln)
                                cve_synced += 1
                                logger.debug(
                                    "Ingested MCP CVE JSON 5.x record %s (%s)",
                                    vuln.id,
                                    ", ".join(reasons),
                                )
                        except Exception as exc:
                            errors.append(f"CVE JSON 5.x error in {j_file.name}: {exc}")

            self.state_manager.update_checkpoint(
                "cvelist_v5",
                last_marker=last_seen_marker,
                records_scanned=cve_chk.records_scanned + cve_scanned,
                records_synced=cve_chk.records_synced + cve_synced,
            )

        # 4. Ingest from GitHub Security Advisories (GHSA) live REST API
        if include_ghsa_api:
            ghsa_chk = self.state_manager.get_checkpoint("ghsa_api")
            last_updated_at = ghsa_chk.last_updated_at

            ghsa_scanned = 0
            ghsa_synced = 0
            newest_advisory_updated_at = last_updated_at

            try:
                base_ghsa_url = "https://api.github.com/advisories?per_page=100&direction=desc&sort=updated"
                if last_updated_at:
                    base_ghsa_url += f"&since={last_updated_at}"

                next_url = base_ghsa_url
                pages_fetched = 0
                max_pages = 5

                while next_url and pages_fetched < max_pages:
                    req = urllib.request.Request(
                        next_url,
                        headers=_get_github_headers(),
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=12.0, context=_get_ssl_context()) as resp:
                            data = json.loads(resp.read().decode("utf-8"))

                            stop_due_to_marker = False
                            if isinstance(data, list):
                                ghsa_scanned += len(data)
                                for adv in data:
                                    adv_updated_at = adv.get("updated_at")
                                    if last_updated_at and adv_updated_at and adv_updated_at <= last_updated_at:
                                        stop_due_to_marker = True
                                        break
                                    if adv_updated_at:
                                        if not newest_advisory_updated_at or adv_updated_at > newest_advisory_updated_at:
                                            newest_advisory_updated_at = adv_updated_at

                                    is_rel = False
                                    for v_entry in (adv.get("vulnerabilities") or [{}]):
                                        pkg_name = (v_entry.get("package") or {}).get("name")
                                        entry_rel, _ = McpRelevanceFilter.is_relevant(
                                            package_name=pkg_name,
                                            summary=adv.get("summary", ""),
                                            details=adv.get("description", ""),
                                            raw_data=adv,
                                        )
                                        if entry_rel:
                                            is_rel = True
                                    if is_rel:
                                        try:
                                            vuln = GhsaConverter.from_dict(adv)
                                            collected.append(vuln)
                                            ghsa_synced += 1
                                            # Invalidate package in catalog state so full context is refreshed
                                            for aff in vuln.affected:
                                                self.catalog_state.mark_stale(aff.package.ecosystem, aff.package.name)
                                        except Exception as conv_e:
                                            logger.debug("GHSA conversion error: %s", conv_e)

                            next_url = None
                            if not stop_due_to_marker:
                                link_header = resp.headers.get("Link")
                                if link_header:
                                    links = link_header.split(",")
                                    for link in links:
                                        if 'rel="next"' in link:
                                            start_idx = link.find("<") + 1
                                            end_idx = link.find(">")
                                            if start_idx > 0 and end_idx > start_idx:
                                                next_url = link[start_idx:end_idx]
                                            break
                    except urllib.error.HTTPError as e:
                        if e.code in (403, 429):
                            logger.error(f"GitHub API rate limit exceeded ({e.code}). Please configure GITHUB_TOKEN to elevate quotas.")
                            break
                        raise

                    pages_fetched += 1

                completed_cleanly = next_url is None
                self.state_manager.update_checkpoint(
                    "ghsa_api",
                    last_updated_at=(
                        newest_advisory_updated_at
                        if completed_cleanly
                        else last_updated_at
                    ),
                    records_scanned=ghsa_chk.records_scanned + ghsa_scanned,
                    records_synced=ghsa_chk.records_synced + ghsa_synced,
                )
                logger.info("GHSA live API ingestion: scanned=%d, synced=%d", ghsa_scanned, ghsa_synced)
            except Exception as exc:
                errors.append(f"GHSA API ingestion error: {exc}")

        # 5. Ingest from CVEListV5 GitHub Commits delta stream
        if include_cvelist_delta:
            cve_delta_chk = self.state_manager.get_checkpoint("cvelist_delta")
            last_marker = cve_delta_chk.last_marker

            cve_delta_scanned = 0
            cve_delta_synced = 0
            newest_head_sha = last_marker

            try:
                next_delta_url = "https://api.github.com/repos/CVEProject/cvelistV5/commits?per_page=30"
                delta_pages = 0
                max_delta_pages = 10
                marker_reached = False
                delta_aborted = False

                while (
                    next_delta_url
                    and delta_pages < max_delta_pages
                    and not marker_reached
                    and not delta_aborted
                ):
                    req = urllib.request.Request(
                        next_delta_url,
                        headers=_get_github_headers(),
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=12.0, context=_get_ssl_context()) as resp:
                            commits = json.loads(resp.read().decode("utf-8"))
                            next_delta_url = None
                            link_header = resp.headers.get("Link")
                            if link_header:
                                for link in link_header.split(","):
                                    if 'rel="next"' in link:
                                        s_idx = link.find("<") + 1
                                        e_idx = link.find(">")
                                        if s_idx > 0 and e_idx > s_idx:
                                            next_delta_url = link[s_idx:e_idx]
                                        break

                            if isinstance(commits, list) and commits:
                                if newest_head_sha == last_marker:
                                    newest_head_sha = commits[0]["sha"]

                                for commit in commits:
                                    commit_sha = commit["sha"]
                                    if last_marker and commit_sha == last_marker:
                                        marker_reached = True
                                        break

                                    detail_url = f"https://api.github.com/repos/CVEProject/cvelistV5/commits/{commit_sha}"
                                    detail_req = urllib.request.Request(
                                        detail_url,
                                        headers=_get_github_headers(),
                                    )
                                    try:
                                        with urllib.request.urlopen(detail_req, timeout=12.0, context=_get_ssl_context()) as d_resp:
                                            detail = json.loads(d_resp.read().decode("utf-8"))
                                            for f_item in detail.get("files", []):
                                                f_name = f_item.get("filename", "")
                                                if f_name.endswith(".json") and "CVE-" in f_name:
                                                    cve_delta_scanned += 1
                                                    raw_url = f_item.get("raw_url")
                                                    if raw_url:
                                                        try:
                                                            with urllib.request.urlopen(raw_url, timeout=5.0, context=_get_ssl_context()) as r_resp:
                                                                raw_cve = json.loads(r_resp.read().decode("utf-8"))
                                                                cna = raw_cve.get("containers", {}).get("cna", {})
                                                                desc_val = " ".join([d.get("value", "") for d in cna.get("descriptions", [])])
                                                                is_rel, _ = McpRelevanceFilter.is_relevant(
                                                                    summary=desc_val[:200],
                                                                    details=desc_val,
                                                                    raw_data=raw_cve,
                                                                )
                                                                if is_rel:
                                                                    collected.append(CveJson5Converter.from_dict(raw_cve))
                                                                    cve_delta_synced += 1
                                                        except urllib.error.HTTPError as cve_fetch_err:
                                                            if cve_fetch_err.code in (403, 429):
                                                                logger.error(
                                                                    "GitHub API rate limit exceeded (%s) while fetching raw CVE %s. Please configure GITHUB_TOKEN.",
                                                                    cve_fetch_err.code,
                                                                    f_name,
                                                                )
                                                                delta_aborted = True
                                                                break
                                                            logger.debug("Failed to fetch raw CVE %s: %s", f_name, cve_fetch_err)
                                                        except Exception as cve_fetch_err:
                                                            logger.debug("Failed to fetch raw CVE %s: %s", f_name, cve_fetch_err)
                                            if delta_aborted:
                                                break
                                    except urllib.error.HTTPError as e:
                                        if e.code in (403, 429):
                                            logger.error(f"GitHub API rate limit exceeded ({e.code}) while fetching commit {commit_sha}. Please configure GITHUB_TOKEN.")
                                            delta_aborted = True
                                            break
                                        raise
                    except urllib.error.HTTPError as e:
                        if e.code in (403, 429):
                            logger.error(f"GitHub API rate limit exceeded ({e.code}). Please configure GITHUB_TOKEN to elevate quotas.")
                            delta_aborted = True
                            break
                        raise
                    delta_pages += 1

                completed_cleanly = not delta_aborted and (
                    next_delta_url is None or marker_reached
                )
                self.state_manager.update_checkpoint(
                    "cvelist_delta",
                    last_marker=newest_head_sha if completed_cleanly else last_marker,
                    records_scanned=cve_delta_chk.records_scanned + cve_delta_scanned,
                    records_synced=cve_delta_chk.records_synced + cve_delta_synced,
                )
                logger.info("CVEListV5 delta ingestion: scanned=%d, synced=%d", cve_delta_scanned, cve_delta_synced)
            except Exception as exc:
                errors.append(f"CVEListV5 delta error: {exc}")

        # 6. Ingest from OSV.dev REST/Batch API with Version-Aware Caching
        if include_osv_api:
            candidate_map: dict[tuple[str, str], str] = {}
            if self.servers_catalog_file.exists():
                try:
                    cat_data = json.loads(self.servers_catalog_file.read_text(encoding="utf-8"))
                    for s in cat_data.get("servers", {}).values():
                        eco = s.get("ecosystem", "")
                        name = s.get("name", "")
                        ver = s.get("version", "")
                        if eco and name and eco in ("npm", "PyPI", "crates.io", "RubyGems"):
                            candidate_map[(eco, name)] = ver
                except Exception as cat_e:
                    logger.debug("Catalog file parse error: %s", cat_e)

            for eco, pkg in KNOWN_MCP_PACKAGES:
                if (eco, pkg) not in candidate_map:
                    candidate_map[(eco, pkg)] = ""

            from mcp_vulnerabilities.threat_intel.openssf_malicious import OpenSsfMaliciousSync
            malicious_sync = OpenSsfMaliciousSync()
            quarantined_servers = []

            safe_candidates = []
            for (eco, name), ver in candidate_map.items():
                record = malicious_sync.get_malicious_record(eco, name, ver or None)
                if record:
                    self.catalog_state.record_deprecation(
                        ecosystem=eco,
                        name=name,
                        reason="malicious_package",
                        details=f"Quarantined: {record.id} - {record.summary}"
                    )
                    quarantined_servers.append({
                        "ecosystem": eco,
                        "name": name,
                        "version": ver,
                        "advisory_id": record.id,
                        "summary": record.summary,
                        "details": record.details,
                        "origin": record.source_origin
                    })
                else:
                    safe_candidates.append((eco, name, ver))

            if quarantined_servers:
                quarantine_file = Path("data/quarantined_malicious_servers.json")
                quarantine_file.parent.mkdir(parents=True, exist_ok=True)
                existing_quarantined = []
                if quarantine_file.exists():
                    try:
                        existing_quarantined = json.loads(quarantine_file.read_text(encoding="utf-8"))
                    except Exception:
                        pass
                # Merge logic
                existing_keys = {(q.get("ecosystem"), q.get("name")) for q in existing_quarantined}
                for new_q in quarantined_servers:
                    if (new_q["ecosystem"], new_q["name"]) not in existing_keys:
                        existing_quarantined.append(new_q)

                quarantine_file.write_text(json.dumps(existing_quarantined, indent=2, ensure_ascii=False), encoding="utf-8")

            candidates_to_query = [
                {"ecosystem": eco, "name": name, "version": ver}
                for (eco, name, ver) in safe_candidates
                if self.catalog_state.should_query(eco, name, ver or None) and self.catalog_state.package_key(eco, name) not in self.catalog_state.tombstones
            ]
            skipped_count = len(candidate_map) - len(candidates_to_query)
            logger.info(
                "OSV Batch Ingestion: Total candidates=%d, Needs audit=%d, Cached skips=%d",
                len(candidate_map),
                len(candidates_to_query),
                skipped_count,
            )

            batch_size = 50
            osv_synced = 0
            for i in range(0, len(candidates_to_query), batch_size):
                chunk = candidates_to_query[i : i + batch_size]
                try:
                    res_map = self._query_osv_batch(chunk)
                    for item in chunk:
                        c_key = f"{item['ecosystem'].lower()}:{item['name'].lower()}"
                        vulns = res_map.get(c_key, [])
                        vuln_ids = []
                        for v in vulns:
                            is_rel, _ = McpRelevanceFilter.is_relevant(
                                package_name=item["name"],
                                summary=v.summary,
                                details=v.details,
                            )
                            if is_rel:
                                collected.append(v)
                                vuln_ids.append(v.id)
                                osv_synced += 1
                        self.catalog_state.update_record(
                            ecosystem=item["ecosystem"],
                            name=item["name"],
                            version=item["version"],
                            vulnerabilities=vuln_ids,
                        )
                except Exception as exc:
                    errors.append(f"OSV batch query error: {exc}")

            self.catalog_state.save()
            self.state_manager.update_checkpoint(
                "osv_dev",
                records_scanned=len(candidates_to_query),
                records_synced=osv_synced,
            )



        # 7. Ingest from NVD 2.0 API
        if include_nvd_api:
            try:
                nvd_records = self._sync_nvd_api()
                collected.extend(nvd_records)
            except Exception as exc:
                errors.append(f"NVD API error: {exc}")

        if include_gitlab_dirs:
            for p in include_gitlab_dirs:
                path = Path(p)
                if path.is_dir():
                    syncer = GitLabAdvisorySync(storage_dir=str(path))
                    scanned = syncer.scan_advisories(target_dir=path)
                    for v in scanned:
                        is_rel, _ = McpRelevanceFilter.is_relevant(
                            package_name=v.affected[0].package.name if v.affected else None,
                            summary=v.summary,
                            details=v.details,
                        )
                        if is_rel:
                            collected.append(v)

        if include_gitlab_sync:
            gitlab_chk = self.state_manager.get_checkpoint("gitlab_advisories")
            gitlab_scanned = 0
            gitlab_synced = 0

            try:
                syncer = GitLabAdvisorySync()
                repo_path = syncer.sync_repository()
                scanned_vulns = syncer.scan_advisories(target_dir=repo_path)

                gitlab_scanned = len(scanned_vulns)

                for v in scanned_vulns:
                    is_rel, _ = McpRelevanceFilter.is_relevant(
                        package_name=v.affected[0].package.name if v.affected else None,
                        summary=v.summary,
                        details=v.details,
                    )
                    if is_rel:
                        collected.append(v)
                        gitlab_synced += 1

                self.state_manager.update_checkpoint(
                    "gitlab_advisories",
                    records_scanned=gitlab_chk.records_scanned + gitlab_scanned,
                    records_synced=gitlab_chk.records_synced + gitlab_synced,
                )
                logger.info("GitLab Advisory ingestion: scanned=%d, synced=%d", gitlab_scanned, gitlab_synced)
            except Exception as exc:
                errors.append(f"GitLab Advisory sync error: {exc}")

        # 7b. Ingest from PyPA Advisory Database
        if pypa_data_dir:
            try:
                target_packages = set()
                if self.catalog_state and self.catalog_state.records:
                    for k in self.catalog_state.records.keys():
                        if k.startswith("pypi:"):
                            target_packages.add(k.split(":", 1)[1])

                # We always fall back to common tools if catalog is empty
                if not target_packages:
                    target_packages = {"fastmcp", "mcp", "langchain-core", "langchain-community", "llama-index-core", "uvicorn"}

                pypa_records = PyPaAdvisorySync.sync_local(pypa_data_dir, target_packages=target_packages)
                collected.extend(pypa_records)
                logger.info("Ingested %d records from PyPA database.", len(pypa_records))
            except Exception as exc:
                errors.append(f"PyPA Sync error: {exc}")

        # 5. Ingest from offline fallback fixtures if specified
        if offline_fallback_fixtures:
            f_dir = Path(offline_fallback_fixtures)
            if f_dir.is_dir():
                for md_path in (f_dir / "markdown").glob("*.md"):
                    try:
                        v = MarkdownAdvisoryConverter.from_file(md_path)
                        is_rel, _ = McpRelevanceFilter.is_relevant(
                            package_name=v.affected[0].package.name if v.affected else None,
                            summary=v.summary,
                            details=v.details,
                        )
                        if is_rel:
                            collected.append(v)
                    except Exception as exc:
                        errors.append(f"Fixture markdown error: {exc}")

                for ghsa_path in (f_dir / "ghsa").glob("*.json"):
                    try:
                        data = json.loads(ghsa_path.read_text(encoding="utf-8"))
                        v = GhsaConverter.from_dict(data)
                        is_rel, _ = McpRelevanceFilter.is_relevant(
                            package_name=v.affected[0].package.name if v.affected else None,
                            summary=v.summary,
                            details=v.details,
                            raw_data=data,
                        )
                        if is_rel:
                            collected.append(v)
                    except Exception as exc:
                        errors.append(f"Fixture GHSA error: {exc}")

                for nvd_path in (f_dir / "nvd").glob("*.json"):
                    try:
                        data = json.loads(nvd_path.read_text(encoding="utf-8"))
                        v = NvdConverter.from_dict(data)
                        is_rel, _ = McpRelevanceFilter.is_relevant(
                            package_name=v.affected[0].package.name if v.affected else None,
                            summary=v.summary,
                            details=v.details,
                            raw_data=data,
                        )
                        if is_rel:
                            collected.append(v)
                    except Exception as exc:
                        errors.append(f"Fixture NVD error: {exc}")

                for osv_path in (f_dir / "osv_dev").glob("*.json"):
                    try:
                        data = json.loads(osv_path.read_text(encoding="utf-8"))
                        v = OsvDevConverter.from_dict(data)
                        is_rel, _ = McpRelevanceFilter.is_relevant(
                            package_name=v.affected[0].package.name if v.affected else None,
                            summary=v.summary,
                            details=v.details,
                        )
                        if is_rel:
                            collected.append(v)
                    except Exception as exc:
                        errors.append(f"Fixture OSV error: {exc}")

                for cve5_path in (f_dir / "cve_json5").glob("*.json"):
                    try:
                        data = json.loads(cve5_path.read_text(encoding="utf-8"))
                        cna = data.get("containers", {}).get("cna", {})
                        pkg_name = None
                        for aff in cna.get("affected", []):
                            pkg_name = aff.get("packageName") or aff.get("product")
                            if pkg_name:
                                break
                        desc_text = " ".join(
                            [d.get("value", "") for d in cna.get("descriptions", [])]
                        )
                        is_rel, _ = McpRelevanceFilter.is_relevant(
                            package_name=pkg_name,
                            summary=desc_text[:200],
                            details=desc_text,
                            raw_data=data,
                        )
                        if is_rel:
                            collected.append(CveJson5Converter.from_dict(data))
                    except Exception as exc:
                        errors.append(f"Fixture CVE JSON 5 error: {exc}")

                for gitlab_path in list((f_dir / "gitlab").glob("*.yml")) + list((f_dir / "gitlab").glob("*.yaml")):
                    try:
                        v = GitLabAdvisoryConverter.from_file(gitlab_path)
                        is_rel, _ = McpRelevanceFilter.is_relevant(
                            package_name=v.affected[0].package.name if v.affected else None,
                            summary=v.summary,
                            details=v.details,
                        )
                        if is_rel:
                            collected.append(v)
                    except Exception as exc:
                        errors.append(f"Fixture GitLab Advisory error: {exc}")

        # 6. Deduplicate and merge
        merged = OsvDeduplicator.deduplicate_and_merge(collected)

        # 6.1 Cross-source fusion (P0): collapse alias-linked advisories
        # (e.g. a GHSA superseded by a CVE) into their canonical record.
        # ``collected`` is used as a fallback when the deduplicator has no
        # survivors (for example when it filters out records without affected
        # packages).
        merged = AdvisoryFusionEngine().fuse_all(merged or collected)

        # 6.5 Threat Intelligence Enrichment (CISA KEV)
        if include_cisa_kev:
            try:
                from mcp_vulnerabilities.threat_intel.cisa_kev import CisaKevClient
                kev_client = CisaKevClient()
                kev_client.sync()

                for adv in merged:
                    # Check if advisory ID or aliases are in KEV
                    kev_record = kev_client.get_record(adv.id)
                    if not kev_record:
                        for alias in adv.aliases:
                            kev_record = kev_client.get_record(alias)
                            if kev_record:
                                break

                    if kev_record:
                        # Stamping CISA KEV data
                        if "cisa_kev" not in adv.database_specific:
                            adv.database_specific["is_cisa_kev"] = True
                            adv.database_specific["cisa_kev_date_added"] = kev_record.date_added
                            adv.database_specific["cisa_kev_due_date"] = kev_record.due_date

                        if adv.threat_intelligence is None:
                            object.__setattr__(adv, "threat_intelligence", {})

                        adv.threat_intelligence["cisa_kev"] = {
                            "known_exploited": True,
                            "date_added": kev_record.date_added,
                            "due_date": kev_record.due_date,
                            "ransomware_use": kev_record.known_ransomware_campaign_use,
                            "required_action": kev_record.required_action,
                        }
            except Exception as exc:
                errors.append(f"CISA KEV enrichment error: {exc}")

        # 7. Validate each record and persist
        self.output_dir.mkdir(parents=True, exist_ok=True)
        emitted_ids: list[str] = []
        index_entries: list[dict[str, Any]] = []

        for record in merged:
            val_errors = OsvValidator.validate(record)
            if val_errors:
                # Advisories with no affected section (e.g. metadata-only
                # historical files whose version data is now carried by a
                # different canonical record) still need to be persisted. Let
                # them through when the record carries enough content to be
                # useful, but keep blocking truly invalid records.
                if not record.affected and record.id and (record.summary or record.details):
                    logger.debug(
                        "Persisting empty-affected advisory %s despite validator output: %s",
                        record.id,
                        val_errors,
                    )
                else:
                    errors.append(f"Validation failed for {record.id}: {', '.join(val_errors)}")
                    continue

            file_path = self.output_dir / f"{record.id}.json"
            file_path.write_text(record.to_json(), encoding="utf-8")
            emitted_ids.append(record.id)

            # Build search index entry
            pkgs = []
            for aff in record.affected:
                cat_key = self.catalog_state.package_key(aff.package.ecosystem, aff.package.name)
                cat_record = self.catalog_state.records.get(cat_key)
                candidate_version = cat_record.last_version_seen if cat_record else None

                pkgs.append(
                    {
                        "name": aff.package.name,
                        "ecosystem": aff.package.ecosystem,
                        "purl": aff.package.purl,
                        "severity": aff.database_specific.severity,
                        "cvss_score": aff.database_specific.cvss_score,
                        "currently_vulnerable": is_version_affected(candidate_version, aff.ranges),
                    }
                )

            index_entries.append(
                {
                    "id": record.id,
                    "summary": record.summary,
                    "aliases": list(record.aliases),
                    "modified": record.modified,
                    "packages": pkgs,
                }
            )

        # Write index.json
        index_file = self.output_dir / "index.json"
        index_data = {
            "version": "1.0.0",
            "count": len(emitted_ids),
            "vulnerabilities": index_entries,
        }
        tmp_index_file = self.output_dir / "index.json.tmp"
        tmp_index_file.write_text(json.dumps(index_data, indent=2, sort_keys=True), encoding="utf-8")
        tmp_index_file.replace(index_file)

        # Remove superseded advisory files not present in this run's emitted set.
        # Protect index + state/catalog sidecar JSONs both by their conventional
        # names and by whatever paths were configured for this pipeline instance,
        # in case a caller places them inside ``output_dir``.
        protected_names = {
            "index.json",
            "sync_state.json",
            "sync_state.json.bak",
            "mcp_catalog_state.json",
            "mcp_servers.json",
            self.state_file.name,
            self.catalog_state_file.name,
            self.servers_catalog_file.name,
        }
        emitted_id_set = set(emitted_ids)
        for existing_file in self.output_dir.glob("*.json"):
            if not existing_file.is_file():
                continue
            if existing_file.name in protected_names:
                continue
            if existing_file in unloadable_files:
                continue
            if existing_file.stem in emitted_id_set:
                continue
            try:
                existing_file.unlink()
            except OSError as cleanup_exc:
                errors.append(
                    f"Failed to remove stale advisory {existing_file.name}: {cleanup_exc}"
                )

        # Save sync checkpoints to disk
        self.state_manager.save()

        return PipelineResult(
            collected_count=len(collected),
            merged_count=len(merged),
            emitted_count=len(emitted_ids),
            output_dir=str(self.output_dir),
            emitted_ids=tuple(emitted_ids),
            state_file=str(self.state_file),
            errors=tuple(errors),
        )

    def _query_osv_dev(self, ecosystem: str, package_name: str) -> list[OsvVulnerability]:
        """Query live OSV.dev REST API for a package."""
        url = "https://api.osv.dev/v1/query"
        payload = json.dumps({"package": {"name": package_name, "ecosystem": ecosystem}}).encode(
            "utf-8"
        )
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "VerityRedTeam/1.0"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5.0, context=_get_ssl_context()) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            vulns = data.get("vulns", [])
            return [OsvDevConverter.from_dict(v) for v in vulns]

    def _query_osv_batch(
        self, packages: list[dict[str, str]]
    ) -> dict[str, list[OsvVulnerability]]:
        """Query OSV.dev /v1/querybatch and return mapping by package key."""
        if not packages:
            return {}
        url = "https://api.osv.dev/v1/querybatch"
        queries = []
        for p in packages:
            q: dict[str, Any] = {"package": {"name": p["name"], "ecosystem": p["ecosystem"]}}
            if p.get("version"):
                q["version"] = p["version"]
            queries.append(q)

        payload = json.dumps({"queries": queries}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "McpVulnerabilities/1.0"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15.0, context=_get_ssl_context()) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            results = data.get("results", [])
            mapping: dict[str, list[OsvVulnerability]] = {}
            for pkg, res in zip(packages, results):
                key = f"{pkg['ecosystem'].lower()}:{pkg['name'].lower()}"
                raw_vulns = res.get("vulns", [])
                converted = []
                for v in raw_vulns:
                    try:
                        converted.append(OsvDevConverter.from_dict(v))
                    except Exception as conv_err:
                        logger.debug("Failed to convert OSV item: %s", conv_err)
                mapping[key] = converted
            return mapping

