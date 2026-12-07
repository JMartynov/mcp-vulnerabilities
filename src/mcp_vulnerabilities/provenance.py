import json
import re
import subprocess
from collections.abc import Iterable
from pathlib import Path
from typing import Any

_URL_SCHEME_REGEX = re.compile(r"^https?://")
_AT_MENTION_RE = re.compile(r"(?:^|[\s(\[\"'])@([a-zA-Z][a-zA-Z0-9-]{0,38})(?![/\w.-])")
_SKIP_FILES = frozenset({"sync_state.json", "index.json", ".vuln_index.pickle"})


def resolve_provenance_urls(advisory_id: str, aliases: Iterable[str] | None = None) -> dict[str, str]:
    """
    Resolves authoritative source URLs for an advisory ID and its aliases.

    Returns a dictionary containing 'osv', and conditionally 'cve', 'nvd', and 'ghsa'.
    """
    urls = {}
    all_ids = [advisory_id] + list(aliases or [])

    # OSV is always available
    urls["osv"] = f"https://osv.dev/vulnerability/{advisory_id}"

    cve_id = None
    ghsa_id = None

    for aid in all_ids:
        if aid.startswith("CVE-") and not cve_id:
            cve_id = aid
        elif aid.startswith("GHSA-") and not ghsa_id:
            ghsa_id = aid

    if cve_id:
        urls["cve"] = f"https://www.cve.org/CVERecord?id={cve_id}"
        urls["nvd"] = f"https://nvd.nist.gov/vuln/detail/{cve_id}"

    if ghsa_id:
        urls["ghsa"] = f"https://github.com/advisories/{ghsa_id}"

    return urls


def find_at_mentions(text: str) -> list[str]:
    """Return the list of @username mentions found in ``text``.

    Emails (``user@example.com``), npm-like scopes (``@scope/pkg``) and
    PURLs (``pkg:npm/@scope/pkg@1.0.0``) are intentionally ignored.
    """
    if not text:
        return []
    return _AT_MENTION_RE.findall(text)


def validate_advisory_provenance(advisory: dict[str, Any]) -> list[str]:
    """Validate that an advisory's resolved provenance URLs are well-formed."""
    adv_id = advisory.get("id")
    if not adv_id:
        return ["advisory missing required 'id' for provenance validation"]

    aliases = advisory.get("aliases") or []
    urls = resolve_provenance_urls(str(adv_id), aliases=aliases)
    errors: list[str] = []
    for key, url in urls.items():
        if not isinstance(url, str) or not _URL_SCHEME_REGEX.match(url):
            errors.append(f"advisory '{adv_id}' has invalid {key} URL: '{url}'")
    return errors


def validate_osv_aliases_related(vuln: dict[str, Any]) -> list[str]:
    """Validate that ``aliases`` and ``related`` neither overlap nor self-reference."""
    vuln_id = vuln.get("id")
    if not vuln_id:
        return ["advisory missing required 'id' for aliases/related validation"]

    aliases = [str(alias) for alias in (vuln.get("aliases") or [])]
    related = [str(rel) for rel in (vuln.get("related") or [])]
    errors: list[str] = []

    overlap = sorted(set(aliases) & set(related))
    if overlap:
        errors.append(f"aliases and related overlap: {', '.join(overlap)}")

    if vuln_id in aliases:
        errors.append(f"advisory '{vuln_id}' lists itself as an alias")
    if vuln_id in related:
        errors.append(f"advisory '{vuln_id}' lists itself as a related id")

    return errors


def check_cross_references(advisory: dict[str, Any], known_ids: set[str]) -> list[str]:
    """Verify aliases and related identifiers do not self-reference or overlap."""
    if not advisory.get("id"):
        return ["advisory missing required 'id' for cross-reference check"]
    return validate_osv_aliases_related(advisory)


def _iter_advisories(directory: Path):
    if not directory.is_dir():
        return
    for j_file in sorted(directory.rglob("*.json")):
        if j_file.name in _SKIP_FILES:
            continue
        try:
            data = json.loads(j_file.read_text(encoding="utf-8"))
        except Exception:
            continue
        if isinstance(data, dict) and "id" in data:
            yield data


def validate_provenance_directory(directory: str | Path) -> tuple[int, int, list[str]]:
    """Validate provenance URLs for every advisory in a directory tree."""
    valid = 0
    invalid = 0
    all_errors: list[str] = []

    for advisory in _iter_advisories(Path(directory)):
        errors = validate_advisory_provenance(advisory)
        if errors:
            invalid += 1
            all_errors.extend(errors)
        else:
            valid += 1

    return valid, invalid, all_errors


def check_cross_references_directory(directory: str | Path) -> tuple[int, int, list[str]]:
    """Validate cross-references among advisories in a directory tree."""
    advisories = list(_iter_advisories(Path(directory)))
    known_ids = {str(adv.get("id")) for adv in advisories if adv.get("id")}
    valid = 0
    invalid = 0
    all_errors: list[str] = []

    for advisory in advisories:
        errors = check_cross_references(advisory, known_ids)
        if errors:
            invalid += 1
            all_errors.extend(errors)
        else:
            valid += 1

    return valid, invalid, all_errors


def summarize_osv_directory(data_dir: str | Path) -> dict[str, int]:
    """Summarize advisories, aliases, related ids and overlaps in a directory tree."""
    advisory_count = 0
    aliases_count = 0
    related_count = 0
    overlap_count = 0

    for advisory in _iter_advisories(Path(data_dir)):
        advisory_count += 1
        aliases = [str(alias) for alias in (advisory.get("aliases") or [])]
        related = [str(rel) for rel in (advisory.get("related") or [])]
        aliases_count += len(aliases)
        related_count += len(related)
        overlap_count += len(set(aliases) & set(related))

    return {
        "advisory_count": advisory_count,
        "aliases_count": aliases_count,
        "related_count": related_count,
        "overlap_count": overlap_count,
    }


def check_at_mentions_directory(directory: str | Path) -> tuple[int, int, list[str]]:
    """Scan advisory JSON files for external @username mentions in textual fields."""
    valid = 0
    invalid = 0
    all_errors: list[str] = []

    for advisory in _iter_advisories(Path(directory)):
        adv_id = advisory.get("id", "<unknown>")
        errors: list[str] = []
        texts: list[tuple[str, str]] = []
        for field_name in ("summary", "details"):
            texts.append((field_name, str(advisory.get(field_name) or "")))
        for credit in advisory.get("credits") or []:
            texts.append(("credits.name", str(credit.get("name", ""))))
            for contact in credit.get("contact") or []:
                texts.append(("credits.contact", str(contact)))
        for alias in advisory.get("aliases") or []:
            texts.append(("aliases", str(alias)))
        for rel in advisory.get("related") or []:
            texts.append(("related", str(rel)))

        for field_name, text in texts:
            for mention in find_at_mentions(text):
                errors.append(
                    f"advisory '{adv_id}' has @mention '@{mention}' in {field_name}"
                )

        if errors:
            invalid += 1
            all_errors.extend(errors)
        else:
            valid += 1

    return valid, invalid, all_errors


MAX_SYNC_DELTA_CHARS = 50_000


def sanitize_at_mentions(text: str) -> str:
    """Defuse @username mentions while preserving emails, npm scopes and PURLs."""
    if not text:
        return text
    return _AT_MENTION_RE.sub(lambda m: m.group(0).replace("@", ""), text)


def _git_run(repo_root: Path, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=str(repo_root), capture_output=True)


def _git_show(repo_root: Path, spec: str) -> str | None:
    r = _git_run(repo_root, ["show", spec])
    if r.returncode != 0:
        return None
    try:
        return r.stdout.decode("utf-8")
    except UnicodeDecodeError:
        return r.stdout.decode("utf-8", errors="replace")


def _has_head(repo_root: Path) -> bool:
    return _git_run(repo_root, ["rev-parse", "--verify", "HEAD"]).returncode == 0


def _normalize_purl_or_name(value: Any) -> str:
    if value is None:
        return ""
    s = str(value)
    s = s.replace("%40", "@").replace("%40".lower(), "@")
    s = s.replace("%2F", "/").replace("%2f", "/")
    return s.lower()


def _extract_packages(data: dict[str, Any]) -> list[dict[str, Any]]:
    packages: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for affected in data.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package") or {}
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        ecosystem = pkg.get("ecosystem")
        purl = pkg.get("purl")
        if not (name or ecosystem or purl):
            continue
        key = (str(name), str(ecosystem), str(purl))
        if key in seen:
            continue
        seen.add(key)
        packages.append({"name": name, "ecosystem": ecosystem, "purl": purl})
    return packages


def _extract_repo_url(data: dict[str, Any]) -> str | None:
    refs = data.get("references") or []
    for ref in refs:
        if isinstance(ref, dict) and ref.get("type") in ("REPOSITORY", "PACKAGE"):
            url = ref.get("url")
            if url:
                return str(url)
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        url = str(ref.get("url") or "")
        m = re.match(r"https?://github\.com/([^/\s]+)/([^/\s#?]+)", url)
        if m:
            return f"https://github.com/{m.group(1)}/{m.group(2)}"
    return None


def _extract_advisory_url(data: dict[str, Any]) -> str | None:
    refs = data.get("references") or []
    for ref in refs:
        if isinstance(ref, dict) and ref.get("type") == "ADVISORY":
            url = ref.get("url")
            if url:
                return str(url)
    adv_id = data.get("id")
    aliases = [str(a) for a in (data.get("aliases") or [])]
    urls = resolve_provenance_urls(str(adv_id or ""), aliases=aliases)
    return urls.get("ghsa") or urls.get("osv") or urls.get("cve")


def _extract_fix_url(data: dict[str, Any]) -> str | None:
    for ref in data.get("references") or []:
        if isinstance(ref, dict) and ref.get("type") == "FIX":
            url = ref.get("url")
            if url:
                return str(url)
    return None


def _extract_fixed_events(data: dict[str, Any]) -> set[tuple[str, str]]:
    events: set[tuple[str, str]] = set()
    for affected in data.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package")
        if not isinstance(pkg, dict):
            pkg = {}
        key = _normalize_purl_or_name(pkg.get("purl") or pkg.get("name"))
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for ev in rng.get("events") or []:
                if not isinstance(ev, dict):
                    continue
                fixed = ev.get("fixed")
                if fixed:
                    events.add((key, str(fixed)))
    return events


def _extract_fixed_values(data: dict[str, Any]) -> set[str]:
    vals: set[str] = set()
    for affected in data.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for ev in rng.get("events") or []:
                if not isinstance(ev, dict):
                    continue
                fixed = ev.get("fixed")
                if fixed:
                    vals.add(str(fixed))
    return vals


def extract_staged_vulnerability_delta(
    repo_root: str | Path = ".",
    data_subdir: str = "data/vulnerabilities",
) -> dict[str, Any]:
    """Classify staged advisory changes into new / fixed / routine buckets."""
    repo_root = Path(repo_root)
    has_head = _has_head(repo_root)
    diff_args = ["diff", "--cached", "--name-status", "--no-renames", "-z"]
    if has_head:
        diff_args.append("HEAD")
    diff_args.extend(["--", data_subdir])
    r = _git_run(repo_root, diff_args)
    raw = r.stdout.decode("utf-8", errors="replace") if r.returncode == 0 else ""
    fields = [f for f in raw.split("\0") if f]

    new_vulnerabilities: list[dict[str, Any]] = []
    fixed_vulnerabilities: list[dict[str, Any]] = []
    routine_modified_count = 0
    deleted_count = 0

    for status, path in zip(fields[0::2], fields[1::2]):
        st = status[0] if status else ""
        base = Path(path).name
        if not path.endswith(".json"):
            continue
        if base in _SKIP_FILES or base.endswith(".bak"):
            continue
        if base in ("mcp_catalog_state.json", "mcp_servers.json"):
            continue

        if st == "A":
            text = _git_show(repo_root, f":{path}")
            if text is None:
                fp = repo_root / path
                if fp.exists():
                    try:
                        text = fp.read_text(encoding="utf-8")
                    except Exception:
                        text = None
            if text is None:
                continue
            try:
                data = json.loads(text)
            except Exception:
                continue
            if not isinstance(data, dict):
                continue
            new_vulnerabilities.append(
                {
                    "id": str(data.get("id") or Path(path).stem),
                    "aliases": [str(a) for a in (data.get("aliases") or [])],
                    "packages": _extract_packages(data),
                    "repo_url": _extract_repo_url(data),
                    "advisory_url": _extract_advisory_url(data),
                }
            )
        elif st == "M":
            new_text = _git_show(repo_root, f":{path}")
            if new_text is None:
                fp = repo_root / path
                if fp.exists():
                    try:
                        new_text = fp.read_text(encoding="utf-8")
                    except Exception:
                        new_text = None
            if new_text is None:
                continue
            try:
                new_data = json.loads(new_text)
            except Exception:
                continue
            if not isinstance(new_data, dict):
                continue
            old_data: dict[str, Any] = {}
            if has_head:
                old_text = _git_show(repo_root, f"HEAD:{path}")
                if old_text:
                    try:
                        parsed = json.loads(old_text)
                        if isinstance(parsed, dict):
                            old_data = parsed
                    except Exception:
                        old_data = {}
            added_events = _extract_fixed_events(new_data) - _extract_fixed_events(old_data)
            added_vals = _extract_fixed_values(new_data) - _extract_fixed_values(old_data)
            if added_events or added_vals:
                fixed_versions = sorted({v for (_k, v) in added_events} | added_vals)
                fixed_vulnerabilities.append(
                    {
                        "id": str(new_data.get("id") or Path(path).stem),
                        "aliases": [str(a) for a in (new_data.get("aliases") or [])],
                        "packages": _extract_packages(new_data),
                        "fixed_versions": fixed_versions,
                        "repo_url": _extract_repo_url(new_data),
                        "fix_url": _extract_fix_url(new_data),
                        "advisory_url": _extract_advisory_url(new_data),
                    }
                )
            else:
                routine_modified_count += 1
        elif st == "D":
            deleted_count += 1

    new_vulnerabilities.sort(key=lambda v: v["id"])
    fixed_vulnerabilities.sort(key=lambda v: v["id"])
    return {
        "new_vulnerabilities": new_vulnerabilities,
        "fixed_vulnerabilities": fixed_vulnerabilities,
        "routine_modified_count": routine_modified_count,
        "deleted_count": deleted_count,
    }


def extract_fingerprints_delta_counts(fingerprints_delta: str) -> tuple[int | None, int | None]:
    """Best-effort parse of Added/Updated counts from a RELEASE_DELTA.md blob."""
    if not fingerprints_delta:
        return (None, None)

    def _find(label: str) -> int | None:
        patterns = [
            rf"{label}\s*\(\s*(\d+)\s*\)",
            rf"{label}\s*[:=]\s*\**\s*(\d+)",
            rf"{label}\**[^\d\n]{{0,30}}(\d+)",
        ]
        for pat in patterns:
            m = re.search(pat, fingerprints_delta, re.IGNORECASE)
            if m:
                try:
                    return int(m.group(1))
                except (ValueError, IndexError):
                    continue
        return None

    return (_find("Added"), _find("Updated"))


def _md_safe(value: Any) -> str:
    return sanitize_at_mentions(str(value)) if value is not None else ""


def _format_delta_entry(v: dict[str, Any], include_fixed: bool) -> list[str]:
    lines: list[str] = []
    lines.append(f"### {_md_safe(v.get('id') or '')}")
    lines.append("")

    aliases = [_md_safe(a) for a in (v.get("aliases") or []) if a]
    if aliases:
        lines.append("- Aliases: " + ", ".join(f"`{a}`" for a in aliases))

    for pkg in v.get("packages") or []:
        name = pkg.get("name") or ""
        eco = pkg.get("ecosystem") or ""
        purl = pkg.get("purl") or ""
        label = ""
        if name and eco:
            label = f"{name} ({eco})"
        elif name:
            label = str(name)
        elif eco:
            label = str(eco)
        parts: list[str] = []
        if label:
            parts.append(_md_safe(label))
        if purl:
            parts.append(f"`{_md_safe(purl)}`")
        if parts:
            lines.append("- Package: " + " ".join(parts))

    if include_fixed:
        fixed_versions = v.get("fixed_versions") or []
        if fixed_versions:
            joined = ", ".join(f"`{_md_safe(fv)}`" for fv in fixed_versions)
            lines.append(f"- Fixed version(s): {joined}")

    repo_url = v.get("repo_url")
    if repo_url:
        lines.append(f"- Repository: {repo_url}")

    if include_fixed and v.get("fix_url"):
        lines.append(f"- Fix: {v.get('fix_url')}")

    if v.get("advisory_url"):
        lines.append(f"- Advisory: {v.get('advisory_url')}")

    return lines


def format_sync_delta_markdown(
    delta: dict[str, Any],
    version: str | None = None,
    is_release: bool = False,
    summary: dict[str, int] | None = None,
    sha256s: dict[str, str] | None = None,
    fingerprints_delta: str | None = None,
    source_links: list[str] | None = None,
) -> str:
    """Render the human-readable New/Fixed vulnerability delta as Markdown."""
    new_vulns = delta.get("new_vulnerabilities") or []
    fixed_vulns = delta.get("fixed_vulnerabilities") or []
    routine = int(delta.get("routine_modified_count") or 0)
    deleted = int(delta.get("deleted_count") or 0)

    lines: list[str] = []
    lines.append("# MCP Vulnerabilities Sync Delta")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    if version:
        lines.append(f"- Version: `v{version}`")
    lines.append(f"- Release: **{'yes' if is_release else 'no'}**")
    if summary:
        lines.append(f"- Total advisories: {summary.get('advisory_count', 0)}")
        lines.append(f"  - Aliases: {summary.get('aliases_count', 0)}")
        lines.append(f"  - Related: {summary.get('related_count', 0)}")
        lines.append(f"  - Aliases/related overlaps: {summary.get('overlap_count', 0)}")
    lines.append(f"- New Vulnerabilities: {len(new_vulns)}")
    lines.append(f"- Fixed Vulnerabilities: {len(fixed_vulns)}")
    lines.append(f"- Routine updates / normalizations: {routine}")
    if deleted:
        lines.append(f"- Deleted advisories: {deleted}")

    if fingerprints_delta and fingerprints_delta.strip():
        added, updated = extract_fingerprints_delta_counts(fingerprints_delta)
        if added is not None or updated is not None:
            a_str = added if added is not None else "?"
            u_str = updated if updated is not None else "?"
            lines.append(f"- mcp-fingerprints Added / Updated: {a_str} / {u_str}")
        else:
            lines.append("- mcp-fingerprints delta: embedded below")

    if sha256s:
        for name in ("vulnerabilities.json.gz", "dist/osv/all.zip", "dist/osv/manifest.json"):
            if name in sha256s:
                lines.append(f"- `{name}` sha256: `{sha256s[name]}`")

    links = source_links if source_links else ["https://github.com/JMartynov/mcp-fingerprints"]
    for link in links:
        lines.append(f"- Source: {link}")

    lines.append("")
    lines.append("## New Vulnerabilities")
    lines.append("")
    if not new_vulns:
        lines.append("- None")
    else:
        for v in new_vulns:
            lines.extend(_format_delta_entry(v, include_fixed=False))
            lines.append("")

    lines.append("## Fixed Vulnerabilities")
    lines.append("")
    if not fixed_vulns:
        lines.append("- None")
    else:
        for v in fixed_vulns:
            lines.extend(_format_delta_entry(v, include_fixed=True))
            lines.append("")

    body = "\n".join(lines).rstrip() + "\n"
    body = sanitize_at_mentions(body)

    if fingerprints_delta and fingerprints_delta.strip():
        body = body + "\n---\n\n" + fingerprints_delta.strip() + "\n"

    return body


def _build_truncation_notice(full_doc_path: str | None) -> str:
    notice = "\n\n> **Note:** This document was truncated."
    if full_doc_path:
        notice += f" Full document: `{full_doc_path}`"
        notice += (
            " (https://github.com/JMartynov/mcp-vulnerabilities/blob/main/"
            f"{full_doc_path})"
        )
    return notice + "\n"


def truncate_sync_delta(
    text: str,
    max_chars: int = MAX_SYNC_DELTA_CHARS,
    full_doc_path: str | None = None,
    prefix: str = "",
    suffix: str = "",
) -> str:
    """Ensure ``prefix + text + suffix`` fits within ``max_chars``."""
    if len(prefix + text + suffix) <= max_chars:
        return prefix + text + suffix

    notice = _build_truncation_notice(full_doc_path)
    available = max_chars - len(prefix) - len(suffix) - len(notice)
    if available <= 0:
        combined = prefix + suffix
        return combined[:max_chars]
    if len(text) <= available:
        return prefix + text + notice + suffix
    cut = text[:available]
    nl = cut.rfind("\n")
    if nl > 0:
        cut = cut[:nl]
    return prefix + cut + notice + suffix


def format_commit_message(
    delta_markdown: str,
    subject: str,
    trailers: list[str] | None = None,
    max_chars: int = MAX_SYNC_DELTA_CHARS,
    full_doc_path: str | None = None,
) -> str:
    """Compose a capped commit message with subject + delta + trailers."""
    safe_subject = sanitize_at_mentions(subject).strip()
    safe_delta = sanitize_at_mentions(delta_markdown).strip()
    safe_trailers = [sanitize_at_mentions(t).strip() for t in (trailers or []) if t]
    prefix = safe_subject + "\n\n"
    suffix = ("\n\n" + "\n".join(safe_trailers) + "\n") if safe_trailers else "\n"
    return truncate_sync_delta(
        safe_delta,
        max_chars=max_chars,
        full_doc_path=full_doc_path,
        prefix=prefix,
        suffix=suffix,
    )


def format_pr_body(
    delta_markdown: str,
    max_chars: int = MAX_SYNC_DELTA_CHARS,
    full_doc_path: str | None = None,
) -> str:
    """Compose a capped pull-request body from the delta markdown."""
    body = delta_markdown.rstrip() + "\n"
    return truncate_sync_delta(body, max_chars=max_chars, full_doc_path=full_doc_path)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for provenance and cross-reference validation."""
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="Validate MCP advisory provenance.")
    parser.add_argument(
        "directory",
        nargs="?",
        default="data/vulnerabilities",
        help="Directory containing OSV advisory JSON files.",
    )
    parser.add_argument(
        "--mode",
        choices=["provenance", "cross-refs", "mentions", "all"],
        default="all",
        help="Validation mode to run.",
    )
    args = parser.parse_args(argv)

    exit_code = 0
    if args.mode in ("provenance", "all"):
        valid, invalid, errors = validate_provenance_directory(args.directory)
        print(f"Provenance: {valid} valid, {invalid} invalid")
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        if invalid:
            exit_code = 1

    if args.mode in ("cross-refs", "all"):
        valid, invalid, errors = check_cross_references_directory(args.directory)
        print(f"Cross-references: {valid} valid, {invalid} invalid")
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        if invalid:
            exit_code = 1

    if args.mode in ("mentions", "all"):
        valid, invalid, errors = check_at_mentions_directory(args.directory)
        print(f"Mentions: {valid} valid, {invalid} invalid")
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        if invalid:
            exit_code = 1

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())

