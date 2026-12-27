"""Deterministic SPDX 3.0.1 JSON-LD AI-BOM/SBOM exporter for MCP servers."""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from typing import Any

from mcp_vulnerabilities.audit.matcher import AuditFinding, AuditReport
from mcp_vulnerabilities.audit.parsers import DiscoveredClientServer
from mcp_vulnerabilities.fingerprints.canonicalizer import (
    compute_toolset_canonical_hash,
    extract_tool_signature,
)
from mcp_vulnerabilities.models import build_purl
from mcp_vulnerabilities.probe.fingerprinter import ProbeAuditReport
from mcp_vulnerabilities.sbom.models import (
    DEFAULT_SPDX_DOCUMENT_NAME,
    DEFAULT_SPDX_NAMESPACE,
    SPDX_30_CONTEXT,
    SPDX_30_SPEC_VERSION,
    VEX_STATUS_TO_SPDX_TYPE,
    VexStatus,
)

_CREATION_INFO_ID = "_:creationinfo_1"

_SEVERITY_MAP: dict[str, str] = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "MODERATE": "medium",
    "LOW": "low",
    "NONE": "none",
}


def _score_to_spdx_cvss_severity(score: float) -> str | None:
    """Map a CVSS v3 numeric score (0.0–10.0) to SPDX 3.0.1 CvssSeverityType."""
    if score < 0.0 or score > 10.0:
        return None
    if score == 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"

_HASH_ALG_MAP: dict[str, str] = {
    "sha256": "sha256",
    "sha-256": "sha256",
    "sha384": "sha384",
    "sha-384": "sha384",
    "sha512": "sha512",
    "sha-512": "sha512",
    "sha1": "sha1",
    "sha-1": "sha1",
    "md5": "md5",
}


def _default_tool_version() -> str:
    try:
        from mcp_vulnerabilities import __version__

        return str(__version__)
    except Exception:
        return "0.0.0"


def _normalize_timestamp(created: str | None) -> str:
    if created is None:
        return (
            datetime.datetime.now(datetime.timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
    ts = created.strip()
    if ts.endswith("+00:00"):
        ts = ts[:-6] + "Z"
    return ts


def _short_digest(value: str, length: int = 16) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:length]


def _slugify(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip()).strip("-")
    return cleaned.lower() or "item"


def _parse_hash(raw_hash: str) -> dict[str, str]:
    if ":" in raw_hash:
        alg_raw, content = raw_hash.split(":", 1)
        alg = _HASH_ALG_MAP.get(alg_raw.strip().lower(), "sha256")
    else:
        alg = "sha256"
        content = raw_hash.strip()
    return {
        "type": "Hash",
        "algorithm": alg,
        "hashValue": content,
    }


def _build_package_purl(server: DiscoveredClientServer) -> str:
    ecosystem = (server.ecosystem or "generic").strip().lower()
    if ecosystem == "unknown":
        ecosystem = "generic"
    return build_purl(ecosystem, server.package_name, server.version)


class SpdxExporter:
    """Builds standards-compliant SPDX 3.0.1 JSON-LD documents from MCP scans."""

    def __init__(
        self,
        *,
        namespace: str = DEFAULT_SPDX_NAMESPACE,
        created: str | None = None,
        document_name: str = DEFAULT_SPDX_DOCUMENT_NAME,
        tool_version: str | None = None,
    ) -> None:
        self.namespace = namespace.rstrip("/")
        self.created = _normalize_timestamp(created)
        self.document_name = document_name
        self.tool_version = tool_version or _default_tool_version()

        self._agent_id = f"{self.namespace}/agent/mcp-vuln"
        self._tool_id = f"{self.namespace}/tool/mcp-vuln"
        self._doc_id = f"{self.namespace}/document"

        self._elements: dict[str, dict[str, Any]] = {}
        self._root_elements: set[str] = set()
        self._has_ai_elements = False
        self._has_security_elements = False

    def _register_element(
        self,
        element: dict[str, Any],
        *,
        is_root: bool = False,
    ) -> str:
        spdx_id = str(element["spdxId"])
        if spdx_id not in self._elements:
            self._elements[spdx_id] = element
        if is_root:
            self._root_elements.add(spdx_id)
        return spdx_id

    def _package_spdx_id(self, purl: str) -> str:
        return f"{self.namespace}/package/{_short_digest(purl)}"

    def _vulnerability_spdx_id(self, vulnerability_id: str) -> str:
        return f"{self.namespace}/vulnerability/{_slugify(vulnerability_id)}-{_short_digest(vulnerability_id, 8)}"

    def _add_annotation(
        self,
        subject_id: str,
        statement: str,
        annotation_type: str = "other",
    ) -> str:
        ann_id = f"{self.namespace}/annotation/{_short_digest(f'{subject_id}|{annotation_type}|{statement}')}"
        return self._register_element(
            {
                "type": "Annotation",
                "spdxId": ann_id,
                "creationInfo": _CREATION_INFO_ID,
                "annotationType": annotation_type,
                "subject": subject_id,
                "statement": statement,
            }
        )

    def _add_relationship(
        self,
        relationship_type: str,
        from_id: str,
        to_ids: list[str],
    ) -> str:
        sorted_to = sorted(set(to_ids))
        rel_id = f"{self.namespace}/relationship/{_short_digest(f'{relationship_type}|{from_id}|' + '|'.join(sorted_to))}"
        return self._register_element(
            {
                "type": "Relationship",
                "spdxId": rel_id,
                "creationInfo": _CREATION_INFO_ID,
                "relationshipType": relationship_type,
                "from": from_id,
                "to": sorted_to,
            }
        )

    def _add_toolset_hash_metadata(
        self,
        package_id: str,
        tools: list[dict[str, Any]],
    ) -> str | None:
        if not tools:
            return None
        toolset_hash = compute_toolset_canonical_hash(tools)
        if not toolset_hash:
            return None
        elem = self._elements.get(package_id)
        if elem is not None:
            existing_hashes = list(elem.get("verifiedUsing", []))
            hash_obj = _parse_hash(toolset_hash)
            if hash_obj not in existing_hashes:
                existing_hashes.append(hash_obj)
                existing_hashes.sort(key=lambda h: (h["algorithm"], h["hashValue"]))
                elem["verifiedUsing"] = existing_hashes
        self._add_annotation(
            package_id,
            f"mcp:toolset_canonical_hash={toolset_hash}",
        )
        return toolset_hash

    def add_server_package(
        self,
        server: DiscoveredClientServer,
        *,
        is_root: bool = True,
    ) -> str:
        """Add an MCP server as a ``software_Package`` and return its ``spdxId``."""
        purl = _build_package_purl(server)
        pkg_id = self._package_spdx_id(purl)

        if pkg_id not in self._elements:
            pkg: dict[str, Any] = {
                "type": "software_Package",
                "spdxId": pkg_id,
                "creationInfo": _CREATION_INFO_ID,
                "name": server.package_name,
                "software_packageUrl": purl,
                "software_primaryPurpose": "application",
            }
            if server.version:
                pkg["software_packageVersion"] = server.version
            if server.server_name:
                pkg["description"] = f"MCP server '{server.server_name}'"
            self._register_element(pkg, is_root=is_root)
        elif is_root:
            self._root_elements.add(pkg_id)

        if server.declared_tools:
            tool_dicts = [t for t in server.declared_tools if isinstance(t, dict)]
            if tool_dicts:
                self._add_toolset_hash_metadata(pkg_id, tool_dicts)

        return pkg_id

    def add_vulnerability(
        self,
        finding: AuditFinding,
        package_spdx_id: str | None = None,
        *,
        status: VexStatus | None = None,
    ) -> str:
        """Add a ``security_Vulnerability`` and linked VEX assessment relationship."""
        self._has_security_elements = True

        if package_spdx_id is None:
            purl = build_purl(
                "generic",
                finding.package_name,
                finding.installed_version,
            )
            package_spdx_id = self._package_spdx_id(purl)
            if package_spdx_id not in self._elements:
                package_spdx_id = self.add_server_package(
                    DiscoveredClientServer(
                        server_name=finding.server_name,
                        package_name=finding.package_name,
                        version=finding.installed_version,
                        ecosystem="generic",
                        command="",
                        args=[],
                    )
                )

        vuln_id = self._vulnerability_spdx_id(finding.vulnerability_id)
        if vuln_id not in self._elements:
            ext_ids: list[dict[str, str]] = []
            seen_ids: set[tuple[str, str]] = set()
            for raw_id in [finding.vulnerability_id, *(finding.aliases or [])]:
                if not raw_id:
                    continue
                id_type = "cve" if raw_id.upper().startswith("CVE-") else "securityOther"
                key = (id_type, raw_id)
                if key not in seen_ids:
                    seen_ids.add(key)
                    ext_ids.append(
                        {
                            "type": "ExternalIdentifier",
                            "externalIdentifierType": id_type,
                            "identifier": raw_id,
                        }
                    )
            ext_ids.sort(key=lambda item: (item["externalIdentifierType"], item["identifier"]))

            vuln_elem: dict[str, Any] = {
                "type": "security_Vulnerability",
                "spdxId": vuln_id,
                "creationInfo": _CREATION_INFO_ID,
                "name": finding.vulnerability_id,
                "description": finding.summary or "No summary provided.",
            }
            if ext_ids:
                vuln_elem["externalIdentifier"] = ext_ids
            if finding.references:
                sorted_refs = sorted({ref for ref in finding.references if ref})
                if sorted_refs:
                    vuln_elem["externalRef"] = [
                        {
                            "type": "ExternalRef",
                            "externalRefType": "securityAdvisory",
                            "locator": [ref],
                        }
                        for ref in sorted_refs
                    ]
            self._register_element(vuln_elem)

        resolved_status: VexStatus = status or (
            "affected" if finding.is_confirmed else "under_investigation"
        )
        vex_type, rel_type = VEX_STATUS_TO_SPDX_TYPE[resolved_status]
        vex_id = (
            f"{self.namespace}/vex/"
            f"{_short_digest(f'{resolved_status}|{finding.vulnerability_id}|{package_spdx_id}')}"
        )
        vex_elem: dict[str, Any] = {
            "type": vex_type,
            "spdxId": vex_id,
            "creationInfo": _CREATION_INFO_ID,
            "relationshipType": rel_type,
            "from": vuln_id,
            "to": [package_spdx_id],
            "security_assessedElement": package_spdx_id,
        }
        if resolved_status == "affected":
            vex_elem["security_actionStatement"] = (
                f"Upgrade {finding.package_name} to {finding.fixed_version}"
                if finding.fixed_version
                else f"Review and mitigate {finding.vulnerability_id} affecting {finding.package_name}"
            )
        elif resolved_status == "under_investigation":
            vex_elem["security_statusNotes"] = (
                finding.summary
                or "Version unpinned; vulnerability status under investigation."
            )
        elif resolved_status == "fixed":
            vex_elem["security_statusNotes"] = (
                f"Fixed in {finding.fixed_version}"
                if finding.fixed_version
                else f"Remediated for {finding.package_name}."
            )
        elif resolved_status == "not_affected":
            vex_elem["security_statusNotes"] = (
                finding.summary or f"{finding.package_name} is not affected."
            )
        self._register_element(vex_elem)

        cvss_vector = (
            finding.cvss_vector.strip()
            if isinstance(finding.cvss_vector, str)
            else ""
        )
        has_valid_cvss_v3 = cvss_vector.startswith("CVSS:3.")
        score: float | None = (
            float(finding.cvss_score) if finding.cvss_score is not None else None
        )
        mapped_sev = _SEVERITY_MAP.get((finding.severity_level or "").upper())
        if mapped_sev is None and score is not None:
            mapped_sev = _score_to_spdx_cvss_severity(score)

        if has_valid_cvss_v3 and score is not None and mapped_sev is not None:
            cvss_id = (
                f"{self.namespace}/cvss/"
                f"{_short_digest(f'{finding.vulnerability_id}|{package_spdx_id}|{score}|{mapped_sev}|{cvss_vector}')}"
            )
            self._register_element(
                {
                    "type": "security_CvssV3VulnAssessmentRelationship",
                    "spdxId": cvss_id,
                    "creationInfo": _CREATION_INFO_ID,
                    "relationshipType": "hasAssessmentFor",
                    "from": vuln_id,
                    "to": [package_spdx_id],
                    "security_score": score,
                    "security_severity": mapped_sev,
                    "security_vectorString": cvss_vector,
                }
            )
        elif score is not None or mapped_sev is not None:
            parts: list[str] = []
            if score is not None:
                parts.append(f"cvss_score={score}")
            if mapped_sev is not None:
                parts.append(f"severity={mapped_sev}")
            self._add_annotation(
                vuln_id,
                f"mcp:cvss_assessment={','.join(parts)}",
            )

        return vuln_id

    def add_audit_report(self, report: AuditReport) -> None:
        """Ingest an ``AuditReport`` into the SPDX 3.0 graph."""
        package_ids_by_server: dict[tuple[str, str, str | None], str] = {}
        package_ids_by_name_version: dict[tuple[str, str | None], str] = {}

        for server in report.scanned_servers:
            pkg_id = self.add_server_package(server)
            package_ids_by_server[(server.server_name, server.package_name, server.version)] = pkg_id
            package_ids_by_name_version[(server.package_name, server.version)] = pkg_id

        for finding in report.findings:
            pkg_id = package_ids_by_server.get(
                (finding.server_name, finding.package_name, finding.installed_version)
            ) or package_ids_by_name_version.get(
                (finding.package_name, finding.installed_version)
            )
            self.add_vulnerability(finding, pkg_id)

    def add_probe_report(self, report: ProbeAuditReport) -> None:
        """Ingest a live ``ProbeAuditReport`` including AI package and tool hashes."""
        self._has_ai_elements = True
        version = (
            report.server_version
            if report.server_version and report.server_version != "unknown"
            else None
        )
        server_pkg_id = self.add_server_package(
            DiscoveredClientServer(
                server_name=report.server_name,
                package_name=report.server_name,
                version=version,
                ecosystem="generic",
                command="probe",
                args=[],
            )
        )

        tools = [t for t in report.surface.get("tools", []) if isinstance(t, dict)]
        toolset_hash = self._add_toolset_hash_metadata(server_pkg_id, tools)

        server_ver_key = report.server_version or ""
        ai_pkg_id = (
            f"{self.namespace}/ai-package/"
            f"{_short_digest(f'ai:{report.server_name}@{server_ver_key}')}"
        )
        ai_pkg: dict[str, Any] = {
            "type": "ai_AIPackage",
            "spdxId": ai_pkg_id,
            "creationInfo": _CREATION_INFO_ID,
            "name": f"{report.server_name} MCP toolset",
            "description": f"Discovered MCP AI tool surface for '{report.server_name}'",
            "ai_autonomyType": "no",
        }
        if version:
            ai_pkg["software_packageVersion"] = version
        if toolset_hash:
            ai_pkg["verifiedUsing"] = [_parse_hash(toolset_hash)]
        self._register_element(ai_pkg)
        if toolset_hash:
            self._add_annotation(
                ai_pkg_id,
                f"mcp:toolset_canonical_hash={toolset_hash}",
            )
        self._add_relationship("contains", server_pkg_id, [ai_pkg_id])

        tool_pkg_ids: list[str] = []
        for tool in sorted(tools, key=lambda t: str(t.get("name", ""))):
            sig = extract_tool_signature(tool)
            tool_pkg_id = (
                f"{self.namespace}/tool-package/"
                f"{_short_digest(f'tool:{report.server_name}@{server_ver_key}:{sig.name}')}"
            )
            tool_elem: dict[str, Any] = {
                "type": "software_Package",
                "spdxId": tool_pkg_id,
                "creationInfo": _CREATION_INFO_ID,
                "name": sig.name,
                "description": sig.description or "",
                "software_primaryPurpose": "application",
                "software_downloadLocation": f"mcp://{report.server_name}/tools/{sig.name}",
            }
            if sig.canonical_hash:
                tool_elem["verifiedUsing"] = [_parse_hash(sig.canonical_hash)]
            self._register_element(tool_elem)
            if sig.canonical_hash:
                self._add_annotation(
                    tool_pkg_id,
                    f"mcp:tool_canonical_hash={sig.canonical_hash}",
                )
            tool_pkg_ids.append(tool_pkg_id)

        if tool_pkg_ids:
            self._add_relationship("contains", ai_pkg_id, tool_pkg_ids)

        for finding in report.findings:
            if isinstance(finding, AuditFinding):
                target_pkg_id = (
                    server_pkg_id
                    if finding.package_name == report.server_name
                    and (
                        finding.installed_version == version
                        or (finding.installed_version in (None, "unknown") and version is None)
                    )
                    else None
                )
                self.add_vulnerability(finding, target_pkg_id)

    def build(self) -> dict[str, Any]:
        """Return the complete SPDX 3.0.1 JSON-LD document dictionary."""
        creation_info: dict[str, Any] = {
            "type": "CreationInfo",
            "@id": _CREATION_INFO_ID,
            "specVersion": SPDX_30_SPEC_VERSION,
            "created": self.created,
            "createdBy": [self._agent_id],
            "createdUsing": [self._tool_id],
        }
        agent: dict[str, Any] = {
            "type": "SoftwareAgent",
            "spdxId": self._agent_id,
            "creationInfo": _CREATION_INFO_ID,
            "name": "mcp-vuln",
        }
        tool: dict[str, Any] = {
            "type": "Tool",
            "spdxId": self._tool_id,
            "creationInfo": _CREATION_INFO_ID,
            "name": f"mcp-vulnerabilities/{self.tool_version}",
        }

        profiles = ["core", "software"]
        if self._has_ai_elements:
            profiles.append("ai")
        if self._has_security_elements:
            profiles.append("security")

        sorted_elements = sorted(
            self._elements.values(),
            key=lambda elem: (str(elem.get("type", "")), str(elem.get("spdxId", ""))),
        )
        all_element_ids = sorted(
            {self._agent_id, self._tool_id, *self._elements.keys()}
        )
        document: dict[str, Any] = {
            "type": "SpdxDocument",
            "spdxId": self._doc_id,
            "creationInfo": _CREATION_INFO_ID,
            "name": self.document_name,
            "profileConformance": profiles,
            "rootElement": sorted(self._root_elements),
            "element": all_element_ids,
        }

        graph: list[dict[str, Any]] = [creation_info, agent, tool, document]
        graph.extend(sorted_elements)

        return {
            "@context": SPDX_30_CONTEXT,
            "@graph": graph,
        }

    def to_json(self, indent: int = 2) -> str:
        """Serialize the SPDX 3.0.1 JSON-LD document deterministically."""
        return json.dumps(self.build(), indent=indent, sort_keys=True)
