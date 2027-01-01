import re
from typing import List, Any, Tuple, Optional
from .models import ComplianceTier, ComplianceViolation, OwaspComplianceReport

from mcp_vulnerabilities.analyzers.models import ReadinessIssue, ThreatFinding

_MCP_ID_RE = re.compile(r"^MCP(0[1-9]|10)$")

# Mapping of original rule IDs to OWASP IDs
# We map Readiness rules, Threat Categories, and potentially AST taint categories.
RULE_MAPPINGS = {
    # Threats
    "SUPPLY_CHAIN": ("LLM03:2025", "MCP04", "Supply Chain Vulnerabilities"),
    "MALWARE": ("LLM03:2025", "MCP04", "Supply Chain Vulnerabilities"),
    "PROMPT_INJECTION": ("LLM01:2025", "MCP06", "Prompt Injection"),
    "CREDENTIAL_EXFILTRATION": ("LLM02:2025", "MCP01", "Sensitive Information Disclosure"),

    # AST Taint (typically string representation)
    "COMMAND_INJECTION": ("LLM05:2025", "MCP05", "Improper Output Handling"),
    "CODE_EVALUATION": ("LLM05:2025", "MCP05", "Improper Output Handling"),
    "SQL_INJECTION": ("LLM05:2025", "MCP05", "Improper Output Handling"),

    # Readiness
    "MCP-R006": ("LLM06:2025", "MCP02", "Excessive Agency"),
    "MCP-R007": ("LLM06:2025", "MCP02", "Excessive Agency"),
    "MCP-R001": ("LLM00", "MCP09", "Tool Poisoning"),
    "MCP-R002": ("LLM00", "MCP09", "Tool Poisoning"),
    "MCP-R003": ("LLM00", "MCP09", "Tool Poisoning"),
    "MCP-R004": ("LLM00", "MCP09", "Tool Poisoning"),
    "MCP-R005": ("LLM10:2025", None, "Unbounded Consumption"),

    # HTTP DAST
    "error-banner-disclosure": ("LLM02:2025", "MCP01", "Information Disclosure"),
    "unadvertised-method": ("LLM10:2025", "MCP02", "Unbounded Consumption"),

    # Tool Poisoning (threat category / generic)
    "TOOL_POISONING": ("LLM00", "MCP09", "Tool Poisoning"),
}

_HTTP_DAST_REMEDIATION = {
    "http-unauthenticated-mcp": (
        "Require an Authorization header for MCP transport endpoints and "
        "reject unauthenticated initialize requests."
    ),
    "error-banner-disclosure": (
        "Disable verbose error responses and remove Server / X-Powered-By "
        "headers in production."
    ),
    "unadvertised-method": (
        "Return JSON-RPC error -32601 (method not found) for unadvertised "
        "MCP methods."
    ),
    "MCP-HTTP-UNADVERTISED-HANG": (
        "Fail fast with JSON-RPC -32601 for unadvertised methods instead of "
        "hanging."
    ),
    "cors-preflight": (
        "Restrict Access-Control-Allow-Origin to trusted origins and disable "
        "credentials on wildcard origins."
    ),
    "session-entropy": (
        "Issue high-entropy (>=128-bit) random session identifiers."
    ),
    "MCP-HTTP-DNS-REBINDING-ORIGIN": (
        "Validate the Origin header and reject untrusted origins to prevent "
        "DNS rebinding."
    ),
    "MCP-HTTP-DNS-REBINDING-HOST": (
        "Validate the Host header and reject untrusted hosts to prevent DNS "
        "rebinding."
    ),
    "tool-annotations": (
        "Add annotations to every tool describing its behavior and risk."
    ),
    "tool-schema-bounds": (
        "Add maximum/maxLength/maxItems bounds to inputSchema fields."
    ),
    "MCP-PROTO-LEGACY-STATEFUL": (
        "Upgrade to the stateless 2026-07-28+ MCP protocol version."
    ),
}

_GENERIC_HTTP_DAST_REMEDIATION = "Remediate HTTP DAST finding"


def _http_dast_remediation(rule_id: str, fallback: Optional[str]) -> str:
    """Return a rule-specific remediation string for an HTTP DAST finding."""
    if rule_id in _HTTP_DAST_REMEDIATION:
        return _HTTP_DAST_REMEDIATION[rule_id]
    cleaned = (fallback or "").strip()
    if cleaned and cleaned != _GENERIC_HTTP_DAST_REMEDIATION:
        return cleaned
    return (
        f"Review and remediate the '{rule_id or 'HTTP DAST'}' HTTP transport "
        "finding."
    )


class OwaspComplianceScorer:
    @classmethod
    def _map_rule(cls, rule_id: str) -> Tuple[str, str, str]:
        if rule_id in RULE_MAPPINGS:
            return RULE_MAPPINGS[rule_id]

        # Fallbacks or string matching
        if "PROMPT_INJECTION" in rule_id.upper() or rule_id.endswith(".yar"):
             return ("LLM01:2025", "MCP06", "Prompt Injection")
        if "EXFILTRATION" in rule_id.upper() or "CREDENTIAL" in rule_id.upper():
             return ("LLM02:2025", "MCP01", "Sensitive Information Disclosure")
        if "POISON" in rule_id.upper():
             return ("LLM00", "MCP09", "Tool Poisoning")
        if "INJECTION" in rule_id.upper() or "EVAL" in rule_id.upper():
             return ("LLM05:2025", "MCP05", "Improper Output Handling")
        if rule_id.startswith("MCP-R"):
             return ("LLM00", "MCP09", "Tool Poisoning")

        # Default fallback
        return ("LLMXX:2025", "MCPXX", "Unknown Vulnerability")

    @classmethod
    def evaluate(
        cls,
        readiness_issues: List[ReadinessIssue] = None,
        threat_findings: List[ThreatFinding] = None,
        taint_findings: List[Any] = None,
        http_dast_findings: List[Any] = None,
    ) -> OwaspComplianceReport:
        readiness_issues = readiness_issues or []
        threat_findings = threat_findings or []
        taint_findings = taint_findings or []

        violations = []
        score = 100

        for issue in readiness_issues:
            owasp_id, mcp_id, cat_name = cls._map_rule(issue.rule_id)
            violations.append(
                ComplianceViolation(
                    owasp_id=owasp_id,
                    owasp_mcp_id=mcp_id,
                    category_name=cat_name,
                    severity=issue.severity,
                    target=issue.target,
                    description=issue.message,
                    remediation_guidance=issue.recommendation,
                    original_rule_id=issue.rule_id
                )
            )
            score -= cls._penalty(issue.severity)

        for finding in threat_findings:
            owasp_id, mcp_id, cat_name = cls._map_rule(finding.category.value)
            violations.append(
                ComplianceViolation(
                    owasp_id=owasp_id,
                    owasp_mcp_id=mcp_id,
                    category_name=cat_name,
                    severity=finding.severity.value,
                    target=finding.matched_target,
                    description=finding.description,
                    remediation_guidance=finding.remediation_guidance,
                    original_rule_id=finding.rule_id
                )
            )
            score -= cls._penalty(finding.severity.value)

        for taint in taint_findings:
            # Assuming taint object has sink_category, severity, sink_call, remediation
            cat = getattr(taint, "sink_category", "UNKNOWN")
            owasp_id, mcp_id, cat_name = cls._map_rule(cat)
            sev = getattr(taint, "severity", "HIGH")
            target = getattr(taint, "tool_name", "unknown")
            desc = f"Dangerous AST taint: {getattr(taint, 'sink_call', cat)}"
            rem = getattr(taint, "remediation", "Review input sanitation")
            violations.append(
                ComplianceViolation(
                    owasp_id=owasp_id,
                    owasp_mcp_id=mcp_id,
                    category_name=cat_name,
                    severity=sev,
                    target=f"tool:{target}",
                    description=desc,
                    remediation_guidance=rem,
                    original_rule_id=cat
                )
            )
            score -= cls._penalty(sev)

        for entry in http_dast_findings or []:
            normalized = _normalize_http_dast_finding(entry)
            if not normalized:
                continue
            owasp_id, default_mcp, cat_name = cls._map_rule(normalized["rule_id"])
            if cat_name == "Unknown Vulnerability":
                cat_name = normalized["title"] or normalized["rule_id"]
            mcp_id = normalized["owasp_mcp_id"] or default_mcp
            sev = normalized["severity"]
            violations.append(
                ComplianceViolation(
                    owasp_id=owasp_id,
                    owasp_mcp_id=mcp_id,
                    category_name=cat_name,
                    severity=sev,
                    target=normalized["target"],
                    description=normalized["description"],
                    remediation_guidance=normalized["remediation"],
                    original_rule_id=normalized["rule_id"],
                )
            )
            score -= cls._penalty(sev)

        score = max(0, score)

        tier = ComplianceTier.COMPLIANT
        if score < 70:
            tier = ComplianceTier.NON_COMPLIANT
        elif score < 100:
            tier = ComplianceTier.PARTIALLY_COMPLIANT

        # Sort violations by severity and category
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "WARNING": 4, "INFO": 5}
        violations.sort(
            key=lambda x: (
                severity_order.get(x.severity, 99),
                x.owasp_mcp_id or "",
            )
        )

        return OwaspComplianceReport(
            score=score,
            tier=tier,
            violations=violations
        )

    @staticmethod
    def _penalty(severity: str) -> int:
        sev = severity.upper()
        if sev == "CRITICAL": return 20
        if sev == "HIGH": return 15
        if sev == "MEDIUM" or sev == "WARNING": return 5
        if sev == "LOW" or sev == "INFO": return 1
        return 0


def _normalize_http_dast_finding(entry: Any) -> Optional[dict]:
    """Coerce a dict/object HTTP DAST finding into normalized fields."""
    raw_remediation: Optional[str] = None
    if isinstance(entry, dict):
        rule_id = str(entry.get("rule_id") or entry.get("rule") or "")
        severity = str(entry.get("severity") or "MEDIUM")
        title = str(entry.get("title") or entry.get("description") or rule_id)
        description = str(entry.get("description") or title)
        raw_owasp_mcp_id = entry.get("owasp_mcp_id")
        owasp_mcp_id = (
            raw_owasp_mcp_id
            if isinstance(raw_owasp_mcp_id, str)
            and _MCP_ID_RE.match(raw_owasp_mcp_id)
            else None
        )
        target = str(entry.get("target") or "probe")
        raw_remediation = (
            entry.get("recommendation") or entry.get("remediation_guidance")
        )
    else:
        rule_id = str(
            getattr(entry, "rule_id", None) or getattr(entry, "rule", "") or ""
        )
        severity = str(getattr(entry, "severity", "MEDIUM") or "MEDIUM")
        title = str(
            getattr(entry, "title", None)
            or getattr(entry, "description", None)
            or rule_id
        )
        description = str(getattr(entry, "description", None) or title)
        raw_owasp_mcp_id = getattr(entry, "owasp_mcp_id", None)
        owasp_mcp_id = (
            raw_owasp_mcp_id
            if isinstance(raw_owasp_mcp_id, str)
            and _MCP_ID_RE.match(raw_owasp_mcp_id)
            else None
        )
        target = str(getattr(entry, "target", None) or "probe")
        raw_remediation = getattr(entry, "recommendation", None) or getattr(
            entry, "remediation_guidance", None
        )
    if not rule_id:
        return None
    remediation = _http_dast_remediation(
        rule_id, str(raw_remediation) if raw_remediation else None
    )
    return {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "description": description,
        "owasp_mcp_id": str(owasp_mcp_id) if owasp_mcp_id else None,
        "target": target,
        "remediation": remediation,
    }
