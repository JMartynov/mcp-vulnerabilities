from collections import defaultdict
from collections.abc import Iterable
from mcp_vulnerabilities.models import (
    OsvVulnerability,
    SeveritySpec,
    AffectedPackage,
    RangeSpec,
    EventSpec,
    DatabaseSpecificMcp,
)
from mcp_vulnerabilities.graph.alias_graph import CanonicalAliasGraph
from mcp_vulnerabilities.dedup.url_normalizer import deduplicate_references
from packaging.version import InvalidVersion, parse as parse_version
import re
from typing import Any

_PLACEHOLDER_PACKAGE_RE = re.compile(r"^(?:GHSA-|CVE-)", re.IGNORECASE)


def _merge_prefer_truthy(target: dict[str, Any], source: dict[str, Any]) -> None:
    """Recursively merge ``source`` into ``target``, preferring truthy values.

    ``None`` values are treated as absent. Falsy-but-present values
    (``False``, ``0``, ``0.0``, ``""``) are kept when no truthy value exists
    for that key, and nested dicts are merged recursively so partially
    overlapping sub-records (e.g. ``threat_intelligence["cisa_kev"]`` coming
    from multiple sources) are combined instead of letting the first truthy
    entry shadow the rest.
    """
    for key, value in source.items():
        if value is None:
            continue
        if key not in target:
            target[key] = value
            continue
        existing = target[key]
        if not existing:
            target[key] = value
        elif isinstance(existing, dict) and isinstance(value, dict):
            _merge_prefer_truthy(existing, value)


class AdvisoryFusionEngine:
    """Fuses a cluster of interconnected vulnerabilities into a single canonical advisory."""

    def __init__(self) -> None:
        pass

    def fuse_cluster(self, group: list[OsvVulnerability], alias_graph: CanonicalAliasGraph | None = None) -> OsvVulnerability:
        if not group:
            raise ValueError("Cannot fuse an empty group of vulnerabilities")

        if len(group) == 1 and not alias_graph:
            return group[0]

        # 1. Canonical ID & Aliases
        all_ids = set()
        for v in group:
            all_ids.add(v.id)
            all_ids.update(v.aliases)

        if alias_graph:
            # Gather all IDs from the cluster if provided an alias_graph
            first_id = group[0].id
            cluster = alias_graph.get_cluster(first_id)
            all_ids.update(cluster)

        canonical_id = CanonicalAliasGraph.get_canonical_id(all_ids)
        aliases = tuple(sorted([a for a in all_ids if a != canonical_id]))

        # 2. Severity & CVSS Priority
        # NVD v3.1/v4.0 > GHSA > GitLab > Highest nominal score
        divergent_severities = {}
        authoritative_severity = None

        # Collect severities
        def get_severity_score(s: SeveritySpec) -> float:
            score_str = str(s.score) if s.score is not None else ""
            # Try to extract base score from a CVSS v3 vector.
            match = re.search(
                r"AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]",
                score_str,
            )
            if match:
                from mcp_vulnerabilities.cvss import calculate_cvss_v3_score

                score = calculate_cvss_v3_score(score_str)
                if score is not None:
                    return score
            # Directly numeric score (e.g. "8.1").
            try:
                return float(score_str)
            except (ValueError, TypeError):
                return 0.0

        # Representative scores for nominal severity tiers, used only when a
        # vector cannot be scored directly (e.g. CVSS:4.0 vectors).
        _SEVERITY_TIER_SCORES = {
            "CRITICAL": 9.5,
            "HIGH": 7.5,
            "MEDIUM": 5.0,
            "LOW": 2.5,
        }

        def _db_fallback_score(v: OsvVulnerability) -> float:
            """Best effort score for advisories whose vectors we cannot parse."""
            best = 0.0
            for aff in v.affected:
                db = getattr(aff, "database_specific", None)
                if db is None:
                    continue
                cs = getattr(db, "cvss_score", None)
                if cs is None:
                    continue
                try:
                    val = float(cs)
                except (TypeError, ValueError):
                    continue
                if val > best:
                    best = val
            if best > 0.0:
                return best
            for aff in v.affected:
                db = getattr(aff, "database_specific", None)
                if db is None:
                    continue
                sev = getattr(db, "severity", None)
                if sev:
                    mapped = _SEVERITY_TIER_SCORES.get(str(sev).upper(), 0.0)
                    if mapped > best:
                        best = mapped
            return best

        best_score = -1.0
        best_priority = 999
        best_severity = None

        # We also need to extract from database_specific to handle "GHSA CVSS vector", etc.
        for v in group:
            # We'll assign a priority to the source based on its ID prefix
            src_prio = 99
            if v.id.startswith("CVE-"): src_prio = 1
            elif v.id.startswith("GHSA-"): src_prio = 2
            elif v.id.startswith("GLAD-"): src_prio = 3

            fallback_score: float | None = None
            for s in v.severity:
                score = get_severity_score(s)
                if score <= 0.0:
                    # Vector could not be scored directly (e.g. CVSS:4.0); fall
                    # back to a database_specific score or severity tier.
                    if fallback_score is None:
                        fallback_score = _db_fallback_score(v)
                    score = fallback_score
                # We try to prioritize based on source and then score
                if src_prio < best_priority:
                    best_priority = src_prio
                    best_severity = s
                    best_score = score
                elif src_prio == best_priority:
                     if score > best_score:
                         best_severity = s
                         best_score = score

        if not best_severity and group:
            # Collect from anywhere if no explicit severity list
            for v in group:
                if v.severity:
                    best_severity = v.severity[0]
                    break

        if best_severity:
            authoritative_severity = best_severity

        for v in group:
            if v.severity:
                 for s in v.severity:
                     if s != authoritative_severity:
                         divergent_severities[v.id] = s.score

        severity_tuple = (authoritative_severity,) if authoritative_severity else ()

        # 4. Descriptions & Summaries
        # Prefer CVE/NVD or GitLab for summary
        summary_candidates = [(v.id, v.summary) for v in group if v.summary]
        summary_candidates.sort(key=lambda x: (1 if x[0].startswith("CVE-") else (2 if x[0].startswith("GLAD-") else 3), len(x[1])))
        best_summary = summary_candidates[0][1] if summary_candidates else f"Advisory {canonical_id}"

        # Prefer GHSA for details (longest formatted)
        details_candidates = [(v.id, v.details) for v in group if v.details]
        details_candidates.sort(key=lambda x: (1 if x[0].startswith("GHSA-") else 2, -len(x[1])))
        best_details = details_candidates[0][1] if details_candidates else best_summary

        # 7. Timestamps
        published = min((v.published for v in group if v.published), default="")
        modified = max((v.modified for v in group if v.modified), default="")

        # 5. References & Provenance Preservation
        all_refs: list[Any] = []
        for v in group:
            all_refs.extend(v.references)

        merged_refs = deduplicate_references(all_refs)

        origin_sources = sorted(list({v.id for v in group}))

        # Merge Affected Packages
        merged_affected = self._merge_affected_packages(group)

        # 6. Threat Intelligence Attachment & DB Specific merging
        sources_merged = sorted(list({v.id for v in group}))

        db_specific: dict[str, Any] = {
            "sources_merged": sources_merged,
            "origin_sources": origin_sources,
        }
        if divergent_severities:
            db_specific["divergent_severities"] = divergent_severities

        # Check KEV, EPSS, Malware
        is_known_exploited = False
        epss_score = None
        epss_percentile = None
        is_malware = any(v.id.startswith("MAL-") or any(a.startswith("MAL-") for a in v.aliases) for v in group)

        for v in group:
            db = v.database_specific
            if db.get("known_exploited"):
                is_known_exploited = True
            if "epss_score" in db and db["epss_score"] is not None:
                epss_score = max(epss_score or 0.0, db["epss_score"])
            if "epss_percentile" in db and db["epss_percentile"] is not None:
                epss_percentile = max(epss_percentile or 0.0, db["epss_percentile"])

        if is_known_exploited:
            db_specific["known_exploited"] = True
        if epss_score is not None:
            db_specific["epss_score"] = epss_score
        if epss_percentile is not None:
            db_specific["epss_percentile"] = epss_percentile

        # Preserve arbitrary database_specific metadata from all clustered sources.
        # Deep-merge nested dicts so a partially-populated entry (e.g. only
        # ``known_exploited: False`` from one source) does not shadow a fuller
        # record from another source.
        for v in group:
            _merge_prefer_truthy(db_specific, v.database_specific)

        # Merge threat_intelligence payloads across the cluster, deep-merging
        # nested dicts (e.g. ``{"cisa_kev": {...}}``) across sources.
        merged_threat_intel: dict[str, Any] = {}
        for v in group:
            intel = getattr(v, "threat_intelligence", None)
            if intel:
                _merge_prefer_truthy(merged_threat_intel, intel)

        # Preserve withdrawn status (latest non-empty value wins)
        withdrawn_values = [v.withdrawn for v in group if v.withdrawn]
        merged_withdrawn = max(withdrawn_values) if withdrawn_values else None

        # OpenSSF Malware severity promotion
        if is_malware:
             # Promote severity tier in affected packages
             new_affected = []
             for aff in merged_affected:
                 aff_db_dict = aff.database_specific.__dict__.copy()
                 aff_db_dict["severity"] = "CRITICAL"
                 new_aff = AffectedPackage(
                     package=aff.package,
                     ranges=aff.ranges,
                     versions=aff.versions,
                     ecosystem_specific=aff.ecosystem_specific,
                     database_specific=DatabaseSpecificMcp(**aff_db_dict)
                 )
                 new_affected.append(new_aff)
             merged_affected = new_affected

        return OsvVulnerability(
            id=canonical_id,
            summary=best_summary,
            details=best_details,
            published=published,
            modified=modified,
            aliases=aliases,
            severity=severity_tuple,
            affected=tuple(merged_affected),
            references=merged_refs,
            database_specific=db_specific,
            threat_intelligence=merged_threat_intel,
            withdrawn=merged_withdrawn,
        )

    def fuse_all(self, vulnerabilities: Iterable[OsvVulnerability]) -> list[OsvVulnerability]:
        vuln_list = list(vulnerabilities)
        if not vuln_list:
            return []

        alias_graph = CanonicalAliasGraph()
        for v in vuln_list:
            alias_graph.add_aliases(v.id, v.aliases)

        clusters = alias_graph.get_all_clusters()

        id_to_vulns: dict[str, list[OsvVulnerability]] = defaultdict(list)
        for v in vuln_list:
            id_to_vulns[v.id].append(v)

        merged_results = []
        for cluster_ids in clusters:
            group: list[OsvVulnerability] = []
            for vid in cluster_ids:
                group.extend(id_to_vulns.get(vid, []))
            if not group:
                continue
            fused = self.fuse_cluster(group, alias_graph)
            merged_results.append(fused)

        return sorted(merged_results, key=lambda v: v.id)

    @classmethod
    def _merge_affected_packages(cls, group: list[OsvVulnerability]) -> list[AffectedPackage]:
        # Borrow implementation base from Deduplicator, but enhance union for version ranges
        all_affected = [aff for v in group for aff in v.affected]
        has_non_placeholder = any(
            not _PLACEHOLDER_PACKAGE_RE.match(aff.package.name or "")
            for aff in all_affected
        )

        pkg_map: dict[str, list[AffectedPackage]] = {}

        for v in group:
            for aff in v.affected:
                if has_non_placeholder and _PLACEHOLDER_PACKAGE_RE.match(
                    aff.package.name or ""
                ):
                    continue
                key = f"{aff.package.ecosystem.lower()}:{aff.package.name.lower()}"
                pkg_map.setdefault(key, []).append(aff)

        merged_pkgs: list[AffectedPackage] = []

        for aff_list in pkg_map.values():
            base_aff = aff_list[0]
            pkg_spec = base_aff.package

            # Normalize PURL for output consistency
            purl = pkg_spec.purl
            if purl:
                eco_map = {"mcp": "mcp", "npm": "npm", "pypi": "pypi", "golang": "golang", "cargo": "cargo", "docker": "docker", "github": "github"}
                for k, v in eco_map.items():
                    if pkg_spec.ecosystem.lower() == k:
                        if not purl.startswith(f"pkg:{v}/"):
                            pkg_spec = pkg_spec.__class__(ecosystem=pkg_spec.ecosystem, name=pkg_spec.name, purl=f"pkg:{v}/{pkg_spec.name}")
                        break

            # 3. Affected Version Ranges (Union)
            all_versions: set[str] = set()
            for a in aff_list:
                all_versions.update(a.versions)

            sorted_versions = tuple(
                sorted(
                    all_versions,
                    key=lambda v: (0, parse_version(v)) if _is_valid_version(v) else (1, str(v)),
                )
            )

            merged_ranges = cls._union_ranges(aff_list)

            # Merge database_specific
            all_tools: set[str] = set()
            all_cwes: set[str] = set()
            owasp_cat = None
            epss = None
            cvss_v3 = None
            cvss_v4 = None
            cvss_score = None
            severity_tier = None
            remediation = None
            verity_cond = None

            for a in aff_list:
                db = a.database_specific
                all_tools.update(db.vulnerable_tools)
                all_cwes.update(db.cwe_ids)
                if db.owasp_mcp_category and not owasp_cat:
                    owasp_cat = db.owasp_mcp_category
                if db.epss_score is not None:
                    epss = max(epss or 0.0, db.epss_score)
                if db.cvss_v3_vector and not cvss_v3:
                    cvss_v3 = db.cvss_v3_vector
                if db.cvss_v4_vector and not cvss_v4:
                    cvss_v4 = db.cvss_v4_vector
                if db.cvss_score is not None:
                    cvss_score = max(cvss_score or 0.0, db.cvss_score)
                if db.severity and not severity_tier:
                    severity_tier = db.severity
                if db.remediation_guidance and (
                    not remediation or len(db.remediation_guidance) > len(remediation)
                ):
                    remediation = db.remediation_guidance
                if db.verity_condition_id and not verity_cond:
                    verity_cond = db.verity_condition_id

            merged_db = DatabaseSpecificMcp(
                vulnerable_tools=tuple(sorted(all_tools)),
                cwe_ids=tuple(sorted(all_cwes)),
                owasp_mcp_category=owasp_cat,
                epss_score=epss,
                cvss_v3_vector=cvss_v3,
                cvss_v4_vector=cvss_v4,
                cvss_score=cvss_score,
                severity=severity_tier,
                remediation_guidance=remediation,
                verity_condition_id=verity_cond,
            )

            merged_pkgs.append(
                AffectedPackage(
                    package=pkg_spec,
                    ranges=tuple(merged_ranges),
                    versions=sorted_versions,
                    database_specific=merged_db,
                )
            )

        return merged_pkgs

    @classmethod
    def _union_ranges(cls, aff_list: list[AffectedPackage]) -> list[RangeSpec]:
        """Compute the mathematical union of affected intervals."""
        intervals: list[tuple[str, str | None, Any, str | None, set[str]]] = []
        for a in aff_list:
            for r in a.ranges:
                r_db = getattr(r, "database_specific", None)
                if r_db is None and isinstance(r, dict):
                    r_db = r.get("database_specific")
                excl_list: list[Any] = []
                if isinstance(r_db, dict):
                    raw_excl = r_db.get("exclusive_introduced")
                    if isinstance(raw_excl, (list, tuple, set)):
                        excl_list = list(raw_excl)
                excl_set = {str(x) for x in excl_list}

                # ``None`` sentinel: no introduced event seen yet. This matters
                # for ``EventSpec(introduced="0")``-only ranges, which mean "all
                # versions affected"; the previous ``"0"`` sentinel conflated
                # that value with "no pending intro" and silently dropped the
                # range during union.
                current_intro: str | None = None
                pending_bounds: list[tuple[str, str]] = []

                def _flush_segment() -> None:
                    nonlocal current_intro, pending_bounds
                    if not pending_bounds:
                        if current_intro is not None:
                            start = current_intro
                            ival_excl = (
                                {start} & excl_set if start != "0" else set()
                            )
                            intervals.append(
                                (start, None, r.type, r.repo, ival_excl)
                            )
                        current_intro = None
                        return
                    start = current_intro if current_intro is not None else "0"
                    ival_excl = (
                        {start} & excl_set
                        if (current_intro is not None and start != "0")
                        else set()
                    )

                    def _bound_key(item: tuple[str, str]) -> tuple[Any, int]:
                        val, kind = item
                        # Equal version: ``fixed``/``limit`` (exclusive) is the
                        # tighter bound when intersected within one segment.
                        if kind == "last":
                            return (
                                parse_version(val.replace("-last", "")),
                                1,
                            )
                        if kind == "limit":
                            return (
                                parse_version(val.replace("-limit", "")),
                                0,
                            )
                        return (
                            parse_version(val) if _is_valid_version(val) else parse_version("0"),
                            0,
                        )

                    best_val, _ = min(pending_bounds, key=_bound_key)
                    intervals.append(
                        (start, best_val, r.type, r.repo, ival_excl)
                    )
                    current_intro = None
                    pending_bounds = []

                for e in r.events:
                    if e.introduced is not None:
                        if pending_bounds:
                            _flush_segment()
                        else:
                            # Consecutive ``introduced`` events with no bound in
                            # between are malformed; discard the incomplete
                            # segment instead of emitting a spurious
                            # open-ended interval.
                            current_intro = None
                        current_intro = e.introduced
                    if e.last_affected is not None:
                        pending_bounds.append((e.last_affected + "-last", "last"))
                    if e.fixed is not None:
                        pending_bounds.append((e.fixed, "fixed"))
                    if e.limit is not None:
                        pending_bounds.append((e.limit + "-limit", "limit"))

                _flush_segment()

        if not intervals:
            return []

        # Group by type and repo
        grouped_intervals: dict[tuple[Any, str | None], list[tuple[str, str | None, set[str]]]] = {}
        for intro, fixed, r_type, repo, excl in intervals:
            grouped_intervals.setdefault((r_type, repo), []).append((intro, fixed, excl))

        merged_ranges: list[RangeSpec] = []
        for (r_type, repo), ivals in grouped_intervals.items():
            if any(end is not None for _, end, *_ in ivals):
                ivals = [
                    iv for iv in ivals if not (iv[0] == "0" and iv[1] is None)
                ]
            # A simplistic union implementation for parsing versions
            # In a robust system we'd use packaging.version for SemVer intervals
            # For this exercise, we will sort and merge overlapping intervals.

            def v_parse(v):
                if v is None: return parse_version("999999.999999.999999") # Infinity
                if v.endswith("-last"): return parse_version(v.replace("-last", "")) # Approximations
                if v.endswith("-limit"): return parse_version(v.replace("-limit", ""))
                return parse_version(v) if _is_valid_version(v) else parse_version("0")

            def end_key(v: str | None) -> tuple[Any, int]:
                # (version, rank): at equal version the higher rank wins in the
                # union's max-end comparison. ``last_affected`` is inclusive
                # (rank 1), ``fixed``/``limit`` are exclusive (rank 0), and
                # ``None`` is +infinity.
                if v is None:
                    return (parse_version("999999.999999.999999"), 2)
                if v.endswith("-last"):
                    return (parse_version(v.replace("-last", "")), 1)
                if v.endswith("-limit"):
                    return (parse_version(v.replace("-limit", "")), 0)
                return (
                    parse_version(v) if _is_valid_version(v) else parse_version("0"),
                    0,
                )

            sorted_ivals = sorted(ivals, key=lambda x: v_parse(x[0]))

            merged: list[tuple[str, str | None, set[str]]] = []
            for current in sorted_ivals:
                if not merged:
                    merged.append(current)
                    continue
                last = merged[-1]
                last_end = last[1]
                curr_start_v = v_parse(current[0])
                if last_end is None:
                    should_merge = True
                else:
                    last_end_v, last_end_rank = end_key(last_end)
                    if curr_start_v < last_end_v:
                        should_merge = True
                    elif curr_start_v == last_end_v:
                        # Touching at an equal version: there is no gap iff the
                        # boundary version is included by at least one interval.
                        # ``fixed``/``limit`` end exclusive and the next start is
                        # also exclusive -> the boundary version is uncovered,
                        # so keep the intervals separate.
                        last_inclusive = last_end_rank == 1
                        curr_exclusive = current[0] in current[2]
                        should_merge = last_inclusive or not curr_exclusive
                    else:
                        should_merge = False
                if should_merge:
                    if last_end is None or current[1] is None:
                        new_end = None
                    elif end_key(current[1]) > end_key(last_end):
                        new_end = current[1]
                    else:
                        new_end = last_end
                    # Keep the earliest concrete start. Only collapse the
                    # OSV ``0`` sentinel into a concrete start when the two
                    # intervals merely touch at a boundary (the concrete
                    # interval starts exactly where the sentinel range ends).
                    # If the concrete interval starts strictly inside the
                    # sentinel range, the true lower bound is still ``0`` and
                    # must be preserved.
                    new_start = last[0]
                    via_sentinel_collapse = False
                    if (
                        new_start == "0"
                        and current[0] != "0"
                        and last_end is not None
                        and curr_start_v == end_key(last_end)[0]
                    ):
                        new_start = current[0]
                        via_sentinel_collapse = True
                    # Determine exclusivity of merged lower bound
                    if via_sentinel_collapse:
                        new_excl = set(current[2])
                    elif curr_start_v == v_parse(last[0]):
                        new_excl = set(last[2]) & set(current[2])
                    else:
                        new_excl = set(last[2])
                    merged[-1] = (new_start, new_end, new_excl)
                else:
                    merged.append(current)

            def _build_events(
                items: list[tuple[str, str | None, set[str]]],
            ) -> list[EventSpec]:
                built: list[EventSpec] = []
                for intro, fixed, _excl in items:
                    built.append(EventSpec(introduced=intro))
                    if fixed is not None:
                        if fixed.endswith("-last"):
                            built.append(
                                EventSpec(last_affected=fixed.replace("-last", ""))
                            )
                        elif fixed.endswith("-limit"):
                            built.append(
                                EventSpec(limit=fixed.replace("-limit", ""))
                            )
                        else:
                            built.append(EventSpec(fixed=fixed))
                return built

            # Preserve the OSV "0"-anchored combined-event representation;
            # otherwise emit one RangeSpec per merged interval.
            if any(iv[0] == "0" for iv in merged):
                combined_excl: set[str] = set()
                for _intro, _fixed, iv_excl in merged:
                    combined_excl |= set(iv_excl)
                evs = _build_events(merged)
                if not evs:
                    continue
                range_kwargs: dict[str, Any] = {}
                if combined_excl:
                    range_kwargs["database_specific"] = {
                        "exclusive_introduced": sorted(combined_excl)
                    }
                merged_ranges.append(
                    RangeSpec(type=r_type, repo=repo, events=tuple(evs), **range_kwargs)
                )
                continue

            for intro, fixed, iv_excl in merged:
                evs = _build_events([(intro, fixed, iv_excl)])
                if not evs:
                    continue
                range_kwargs = {}
                if iv_excl:
                    range_kwargs["database_specific"] = {
                        "exclusive_introduced": sorted(iv_excl)
                    }
                merged_ranges.append(
                    RangeSpec(type=r_type, repo=repo, events=tuple(evs), **range_kwargs)
                )

        # Sort merged ranges to be deterministic
        merged_ranges.sort(key=lambda r: (r.type.value, r.repo or "", r.events[0].introduced if r.events and r.events[0].introduced else ""))
        return merged_ranges

def _is_valid_version(v: str) -> bool:
    try:
        parse_version(v)
        return True
    except (InvalidVersion, TypeError, ValueError):
        return False
