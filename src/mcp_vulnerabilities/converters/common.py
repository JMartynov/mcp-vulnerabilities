"""Shared helper functions and common utilities for multi-format vulnerability converters."""

from __future__ import annotations

import re

from mcp_vulnerabilities.models import EventSpec, build_purl

KEYWORDS: tuple[str, ...] = (
    "query",
    "get",
    "search",
    "read",
    "write",
    "exec",
    "init",
    "add",
    "diff",
    "checkout",
    "install",
    "fetch",
    "delete",
    "update",
    "cypher",
)


def infer_vulnerable_tools(text: str) -> list[str]:
    """Infer vulnerable MCP tool names mentioned in vulnerability descriptions.

    Scans text for backtick code identifiers matching keywords (e.g. `get_customer`, `cypher_query`),
    with context-aware fallbacks for common domain-specific servers (e.g. cypher_query, git_init).

    Args:
        text: The vulnerability details or description string.

    Returns:
        Sorted list of unique inferred vulnerable tool names.
    """
    if not text:
        return []

    tools: set[str] = set()
    lower = text.lower()

    for match in re.finditer(r"`([a-z][a-z0-9_]{2,30})`", text):
        candidate = match.group(1)
        if any(term in candidate for term in KEYWORDS):
            tools.add(candidate)

    # Context-aware fallback for domain-specific servers
    if not tools:
        if "cypher query" in lower or "cypher" in lower:
            tools.add("cypher_query")
        elif "git_init" in lower:
            tools.add("git_init")

    return sorted(tools)


_PYPI_URL_RE = re.compile(r"pypi\.org/project/([^/?#]+)", re.IGNORECASE)
_NPM_URL_RE = re.compile(r"npmjs\.com/package/(@[^/?#]+/[^/?#]+|[^/?#]+)", re.IGNORECASE)
_GITHUB_URL_RE = re.compile(r"github\.com/([^/?#]+)/([^/?#]+)", re.IGNORECASE)
_MCP_SERVER_RE = re.compile(r"\bMCP\s+Server\b", re.IGNORECASE)
_PROSE_STOPWORDS = {
    "in", "the", "a", "an", "for", "with", "from", "on", "at", "by", "to",
    "of", "via", "using", "and", "or", "is", "are", "this", "that", "app",
    "apps", "versions", "version",
}


def _clean_pkg(raw: str) -> str:
    return raw.strip().rstrip("/").split("?")[0].split("#")[0].strip()


def infer_package_from_advisory(
    summary: str,
    details: str,
    references: list[str] | tuple[str, ...],
    catalog_map: dict[str, tuple[str, str, str]] | None = None,
) -> tuple[str, str, str] | None:
    """Infer (ecosystem, name, purl) from advisory references and prose."""
    ref_list = list(references or [])

    # Priority 1: explicit PyPI / npm project URLs
    for ref in ref_list:
        if not ref:
            continue
        m = _PYPI_URL_RE.search(ref)
        if m:
            pkg = _clean_pkg(m.group(1))
            if pkg:
                return ("PyPI", pkg, build_purl("PyPI", pkg))
        m = _NPM_URL_RE.search(ref)
        if m:
            pkg = _clean_pkg(m.group(1))
            if pkg:
                purl = f"pkg:npm/{pkg}" if pkg.startswith("@") else build_purl("npm", pkg)
                return ("npm", pkg, purl)

    # Priority 2: GitHub repository URLs
    norm_catalog: dict[str, tuple[str, str, str]] = {}
    if catalog_map:
        for k, v in catalog_map.items():
            norm_catalog[k.lower()] = v

    for ref in ref_list:
        if not ref:
            continue
        if "/security/advisories" in ref.lower():
            continue
        m = _GITHUB_URL_RE.search(ref)
        if not m:
            continue
        owner = m.group(1).lower()
        repo = m.group(2).split("?")[0].split("#")[0]
        if repo.endswith(".git"):
            repo = repo[:-4]
        if owner == "advisories" or repo.lower() == "cvelistv5":
            continue
        key = f"github.com/{owner}/{repo.lower()}"
        if key in norm_catalog:
            return norm_catalog[key]
        return ("MCP", repo, f"pkg:mcp/{repo}")

    # Priority 3: prose "<Product> MCP Server"
    text = f"{summary}\n{details}"
    for match in _MCP_SERVER_RE.finditer(text):
        prefix = text[: match.start()]
        words = re.findall(r"[A-Za-z0-9][A-Za-z0-9.+-]*", prefix)
        collected: list[str] = []
        for w in reversed(words):
            if w.lower() in _PROSE_STOPWORDS:
                break
            if w[0].isupper() or w[0].isdigit():
                collected.append(w)
            else:
                break
        collected.reverse()
        if collected:
            phrase = " ".join(collected) + " MCP Server"
            slug = re.sub(r"[^a-z0-9]+", "-", phrase.lower()).strip("-")
            if slug:
                return ("MCP", slug, f"pkg:mcp/{slug}")

    return None


_RANGE_FIXED_RE = re.compile(
    r"(?:before|below|prior to|fixed in|patched in|versions?\s*<(?!=))"
    r"\s*v?(\d+\.\d+(?:\.\d+)*(?:-[0-9A-Za-z.]+)?)",
    re.IGNORECASE,
)
_RANGE_LAST_RE = re.compile(
    r"(?:through|up to|versions?\s*<=)"
    r"\s*v?(\d+\.\d+(?:\.\d+)*(?:-[0-9A-Za-z.]+)?)",
    re.IGNORECASE,
)


def infer_ranges_from_text(text: str) -> tuple[EventSpec, ...] | None:
    """Infer event ranges from prose like 'before 1.2.3' or 'through 1.1.2'."""
    if not text:
        return None
    m = _RANGE_FIXED_RE.search(text)
    if m:
        return (EventSpec(introduced="0"), EventSpec(fixed=m.group(1)))
    m = _RANGE_LAST_RE.search(text)
    if m:
        return (EventSpec(introduced="0"), EventSpec(last_affected=m.group(1)))
    return None


# Backward-compatible alias for tests/callers expecting private identifier
_infer_vulnerable_tools = infer_vulnerable_tools

__all__ = [
    "_infer_vulnerable_tools",
    "infer_package_from_advisory",
    "infer_ranges_from_text",
    "infer_vulnerable_tools",
]
