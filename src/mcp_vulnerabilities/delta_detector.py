"""Automated sync delta detector for substantive security data updates."""

from __future__ import annotations

import json
from typing import Any, Dict, Sequence

from .models import OsvVulnerability


def _extract_cwe_ids(affected: Any) -> tuple[str, ...]:
    """Return the sorted CWE identifiers attached to an affected package."""
    db = getattr(affected, "database_specific", None)
    if db is None:
        return ()
    if isinstance(db, dict):
        cwe = db.get("cwe_ids") or ()
    else:
        cwe = getattr(db, "cwe_ids", ()) or ()
    if isinstance(cwe, str):
        cwe = (cwe,)
    return tuple(sorted(str(c) for c in cwe))


def _extract_db_flag(vuln: OsvVulnerability, key: str) -> Any:
    """Read a flag from the top-level ``database_specific`` mapping or model."""
    db = getattr(vuln, "database_specific", None)
    if isinstance(db, dict):
        return db.get(key)
    if db is None:
        return None
    return getattr(db, key, None)


class DeltaDetector:
    """
    Evaluates new advisories, version changes, and severity updates.
    """

    @staticmethod
    def _signature(vuln: OsvVulnerability) -> str:
        """Build a canonical, deterministic signature for an advisory."""
        affected_parts: list[dict[str, Any]] = []
        for affected in vuln.affected or ():
            pkg = affected.package
            ranges = []
            for r in affected.ranges or ():
                events = [
                    {
                        "introduced": ev.introduced,
                        "fixed": ev.fixed,
                        "last_affected": ev.last_affected,
                        "limit": ev.limit,
                    }
                    for ev in r.events
                ]
                ranges.append(
                    {
                        "type": r.type.value,
                        "events": events,
                        "repo": getattr(r, "repo", None),
                        "database_specific": getattr(r, "database_specific", None),
                    }
                )
            ranges.sort(
                key=lambda item: json.dumps(item, sort_keys=True, default=str)
            )
            affected_parts.append(
                {
                    "package": f"{pkg.ecosystem}:{pkg.name}",
                    "ranges": ranges,
                    "versions": sorted(str(v) for v in (getattr(affected, "versions", ()) or ())),
                    "cwe_ids": list(_extract_cwe_ids(affected)),
                }
            )
        affected_parts.sort(
            key=lambda item: json.dumps(item, sort_keys=True, default=str)
        )

        severities = [
            {"type": s.type.value, "score": s.score}
            for s in (vuln.severity or ())
        ]

        payload = {
            "withdrawn": getattr(vuln, "withdrawn", None),
            "aliases": sorted(str(alias) for alias in (getattr(vuln, "aliases", ()) or ())),
            "affected": affected_parts,
            "severity": severities,
            "is_cisa_kev": _extract_db_flag(vuln, "is_cisa_kev"),
            "known_exploited": _extract_db_flag(vuln, "known_exploited"),
        }
        return json.dumps(payload, sort_keys=True, default=str)

    def evaluate_deltas(
        self,
        old_data: Sequence[OsvVulnerability],
        new_data: Sequence[OsvVulnerability],
    ) -> bool:
        """
        Returns True if substantive security data updates exist.

        Substantive updates include:
        1. Newly added or removed advisories.
        2. Changed version/range coverage (affected versions or ranges).
        3. Updated risk assessments (severity, CWE ids, KEV/exploited flags).
        4. Lifecycle/metadata changes (withdrawn state, aliases).
        """
        old_map: Dict[str, OsvVulnerability] = {v.id: v for v in old_data}
        new_map: Dict[str, OsvVulnerability] = {v.id: v for v in new_data}

        # 1. New or removed advisories
        if set(new_map.keys()) != set(old_map.keys()):
            return True

        # 2. Changed substantive fields for existing advisories
        for v_id, new_v in new_map.items():
            old_v = old_map[v_id]
            if self._signature(old_v) != self._signature(new_v):
                return True

        return False


__all__ = ["DeltaDetector"]
