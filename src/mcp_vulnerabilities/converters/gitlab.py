import re
from pathlib import Path
from typing import Any

import yaml

from mcp_vulnerabilities.models import (
    AffectedPackage,
    DatabaseSpecificMcp,
    EventSpec,
    OsvVulnerability,
    PackageSpec,
    RangeSpec,
    RangeType,
    ReferenceSpec,
    ReferenceType,
    SeveritySpec,
    SeverityType,
)


class GitLabAdvisoryConverter:
    """Converter for GitLab Advisory Database YAML records to OSV."""

    @classmethod
    def from_yaml(cls, yaml_content: str | bytes) -> OsvVulnerability:
        try:
            data = yaml.safe_load(yaml_content)
        except yaml.composer.ComposerError:
            docs = [d for d in yaml.safe_load_all(yaml_content) if isinstance(d, dict)]
            data = docs[0] if docs else {}
        return cls.from_dict(data or {})

    @classmethod
    def from_file(cls, path: str | Path) -> OsvVulnerability:
        with open(path, "r", encoding="utf-8") as f:
            return cls.from_yaml(f.read())

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OsvVulnerability:
        identifier = data.get("identifier", "")
        identifiers = data.get("identifiers", [])
        aliases = tuple(id for id in identifiers if id != identifier)

        # Map package slug
        package_slug = data.get("package_slug", "")
        ecosystem_str, _, package_name = package_slug.partition("/")

        ecosystem_map = {
            "npm": "npm",
            "pypi": "PyPI",
            "go": "Go",
        }
        purl_eco_map = {
            "npm": "npm",
            "pypi": "pypi",
            "go": "golang",
        }

        eco = ecosystem_map.get(ecosystem_str.lower(), ecosystem_str)
        purl_eco = purl_eco_map.get(ecosystem_str.lower(), ecosystem_str.lower())
        purl = f"pkg:{purl_eco}/{package_name}"

        # Dates
        pubdate = data.get("pubdate") or data.get("date", "")
        if pubdate:
            if not pubdate.endswith("Z") and "T" not in pubdate:
                pubdate = f"{pubdate}T00:00:00Z"
            elif not pubdate.endswith("Z") and not ("+" in pubdate or "-" in pubdate[11:]):
                 pubdate = f"{pubdate}Z"

        date = data.get("date") or pubdate
        if date:
            if not date.endswith("Z") and "T" not in date:
                date = f"{date}T00:00:00Z"
            elif not date.endswith("Z") and not ("+" in date or "-" in date[11:]):
                date = f"{date}Z"

        # Ranges
        ranges = []
        exact_versions: list[str] = []
        affected_range = data.get("affected_range")
        if affected_range:
            ver_pat = r"(\d+\.\d+(?:\.\d+)?(?:[a-zA-Z0-9_.-]+)?)"
            fixed_versions = data.get("fixed_versions") or []
            # Handle disjunctions
            disjunctions = [r.strip() for r in affected_range.split("||")]
            for dj in disjunctions:
                introduced = "0"
                fixed = None
                last_affected = None
                exclusive_introduced: list[str] = []
                exact_version: str | None = None

                exact_m = re.search(r"(?<![<>!])=+\s*" + ver_pat, dj)
                intro_m = re.search(r">=\s*" + ver_pat, dj)
                strict_gt_m = re.search(r">\s*" + ver_pat, dj)
                last_aff_m = re.search(r"<=\s*" + ver_pat, dj)
                fixed_m = re.search(r"<\s*" + ver_pat, dj)

                if exact_m:
                    exact_version = exact_m.group(1)
                else:
                    if intro_m:
                        introduced = intro_m.group(1)
                    elif strict_gt_m:
                        introduced = strict_gt_m.group(1)
                        exclusive_introduced.append(introduced)
                    if last_aff_m:
                        last_affected = last_aff_m.group(1)
                    if fixed_m:
                        fixed = fixed_m.group(1)

                if exact_version is not None:
                    if exact_version not in exact_versions:
                        exact_versions.append(exact_version)
                    events = [
                        EventSpec(introduced=exact_version),
                        EventSpec(last_affected=exact_version),
                    ]
                    ranges.append(RangeSpec(type=RangeType.SEMVER, events=tuple(events)))
                    continue

                if fixed is None and last_affected is None and fixed_versions:
                    candidate = cls._pick_fixed_version(introduced, fixed_versions)
                    if candidate is not None:
                        fixed = candidate

                events = []
                if introduced:
                    events.append(EventSpec(introduced=introduced))
                if fixed:
                    events.append(EventSpec(fixed=fixed))
                if last_affected:
                    events.append(EventSpec(last_affected=last_affected))

                if events:
                    range_kwargs: dict[str, Any] = {}
                    if exclusive_introduced:
                        range_kwargs["database_specific"] = {"exclusive_introduced": exclusive_introduced}
                    ranges.append(RangeSpec(type=RangeType.SEMVER, events=tuple(events), **range_kwargs))

        if not ranges and data.get("fixed_versions"):
            events = [EventSpec(introduced="0"), EventSpec(fixed=str(data["fixed_versions"][0]))]
            ranges.append(RangeSpec(type=RangeType.SEMVER, events=tuple(events)))


        severity = []
        db_specific_mcp = None
        db_specific = {}

        cvss_v3 = data.get("cvss_v3")
        if cvss_v3:
            severity.append(SeveritySpec(type=SeverityType.CVSS_V3, score=cvss_v3))

        solution = data.get("solution")
        if solution:
            db_specific["remediation"] = solution
            db_specific_mcp = DatabaseSpecificMcp(cvss_v3_vector=cvss_v3, remediation_guidance=solution)
        elif cvss_v3:
            db_specific_mcp = DatabaseSpecificMcp(cvss_v3_vector=cvss_v3)
        else:
            db_specific_mcp = DatabaseSpecificMcp()

        affected = (
            AffectedPackage(
                package=PackageSpec(
                    name=package_name,
                    ecosystem=eco,
                    purl=purl
                ),
                ranges=tuple(ranges),
                versions=tuple(exact_versions),
                database_specific=db_specific_mcp
            ),
        )

        urls = data.get("urls", [])
        references = []
        for u in urls:
            references.append(ReferenceSpec(url=u, type=ReferenceType.WEB))

        uuid = data.get("uuid")
        if uuid:
            db_specific["gitlab_uuid"] = uuid

        osv_vuln = OsvVulnerability(
            id=identifier,
            summary=data.get("title", ""),
            details=data.get("description", ""),
            published=pubdate,
            modified=date,
            aliases=aliases,
            affected=affected,
            severity=tuple(severity),
            references=tuple(references),
            database_specific=db_specific,
        )

        return osv_vuln

    @classmethod
    def _pick_fixed_version(
        cls, introduced: str | None, fixed_versions: list[Any]
    ) -> str | None:
        """Pick the smallest fixed version strictly greater than introduced."""
        if not fixed_versions:
            return None

        def _key(version: str) -> tuple[int, ...]:
            nums = re.findall(r"\d+", version)
            return tuple(int(n) for n in nums[:3])

        intro_key = _key(introduced) if introduced else (0,)
        candidates = [
            str(fv) for fv in fixed_versions if _key(str(fv)) > intro_key
        ]
        if not candidates:
            return None
        candidates.sort(key=_key)
        return candidates[0]


GitLabConverter = GitLabAdvisoryConverter
