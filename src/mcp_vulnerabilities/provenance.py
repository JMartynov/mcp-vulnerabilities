import json
import re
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

