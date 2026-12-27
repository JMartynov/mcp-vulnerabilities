"""SBOM Data Models and shared specification constants."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

SPDX_30_CONTEXT = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
SPDX_30_SPEC_VERSION = "3.0.1"
DEFAULT_SPDX_NAMESPACE = "https://mcp-vulnerabilities.local/spdx/3.0"
DEFAULT_SPDX_DOCUMENT_NAME = "mcp-vulnerabilities-ai-bom"

VexStatus = Literal["affected", "fixed", "not_affected", "under_investigation"]

VEX_STATUS_TO_SPDX_TYPE: dict[str, tuple[str, str]] = {
    "affected": ("security_VexAffectedVulnAssessmentRelationship", "affects"),
    "fixed": ("security_VexFixedVulnAssessmentRelationship", "fixedIn"),
    "not_affected": ("security_VexNotAffectedVulnAssessmentRelationship", "doesNotAffect"),
    "under_investigation": (
        "security_VexUnderInvestigationVulnAssessmentRelationship",
        "underInvestigationFor",
    ),
}


@dataclass(frozen=True)
class SpdxExportOptions:
    """Configuration controlling deterministic SPDX 3.0 JSON-LD generation."""

    namespace: str = DEFAULT_SPDX_NAMESPACE
    created: str | None = None
    document_name: str = DEFAULT_SPDX_DOCUMENT_NAME
    tool_version: str | None = None
