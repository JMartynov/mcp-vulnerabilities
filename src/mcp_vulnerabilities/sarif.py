import hashlib
from typing import Dict, Any, Optional
from mcp_vulnerabilities.compliance.models import OwaspComplianceReport


_MCP_CATEGORY_NAMES = {
    "MCP01": "Token Mismanagement & Secret Exposure",
    "MCP02": "Privilege Escalation",
    "MCP03": "Tool Poisoning",
    "MCP04": "Software Supply Chain Attacks & Dependency Tampering",
    "MCP05": "Command Injection & Execution",
    "MCP06": "Intent Flow Subversion",
    "MCP07": "Insufficient Authentication & Authorization",
    "MCP08": "Lack of Audit and Telemetry",
    "MCP09": "Shadow Servers & Unauthorized Deployment",
    "MCP10": "Context Injection & Over-Sharing",
}


def build_fingerprint(*parts: str) -> str:
    """Return the canonical 64-char SHA-256 SARIF fingerprint for ``parts``."""
    payload = "|".join(str(part) for part in parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _mcp_category_label(mcp_id: Optional[str], fallback: str) -> str:
    if mcp_id and mcp_id in _MCP_CATEGORY_NAMES:
        return _MCP_CATEGORY_NAMES[mcp_id]
    return fallback


class ComplianceSarifReporter:
    @staticmethod
    def _map_severity_to_level(severity: str) -> str:
        severity = severity.upper()
        if severity in ("CRITICAL", "HIGH"):
            return "error"
        if severity in ("MEDIUM", "WARNING"):
            return "warning"
        return "note"

    @classmethod
    def generate_compliance_sarif(
        cls,
        report: OwaspComplianceReport,
        target_path: Optional[str] = None,
        framework: str = "owasp-mcp-top-10",
    ) -> Dict[str, Any]:
        target_path = target_path or "schema.json"

        from mcp_vulnerabilities import __version__

        sarif: dict[str, Any] = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "mcp-vuln-compliance",
                            "version": __version__,
                            "informationUri": "https://github.com/JMartynov/mcp-vulnerabilities",
                            "rules": []
                        }
                    },
                    "results": []
                }
            ]
        }

        run = sarif["runs"][0]
        rules_dict: dict[str, Any] = {}
        results = []
        is_llm_2025 = framework == "owasp-llm-2025"

        for violation in report.violations:
            rule_id = violation.original_rule_id
            level = cls._map_severity_to_level(violation.severity)

            tags = ["compliance", "security"]
            owasp_id = violation.owasp_id or ""
            if owasp_id and not owasp_id.startswith("LLM00"):
                tags.append(f"owasp-llm:{owasp_id}")
            if violation.owasp_mcp_id:
                tags.append(f"owasp-mcp-top-10:{violation.owasp_mcp_id}")

            if is_llm_2025:
                category_label = violation.category_name
            else:
                category_label = _mcp_category_label(
                    violation.owasp_mcp_id, violation.category_name
                )

            if rule_id not in rules_dict:
                rules_dict[rule_id] = {
                    "id": rule_id,
                    "name": category_label.replace(" ", "").replace("/", ""),
                    "shortDescription": {"text": f"Compliance Violation: {category_label}"},
                    "fullDescription": {
                        "text": f"{violation.description}\nRemediation: {violation.remediation_guidance}"
                    },
                    "defaultConfiguration": {"level": level},
                    "help": {
                        "text": f"Remediation: {violation.remediation_guidance}",
                        "markdown": f"**Remediation:** {violation.remediation_guidance}"
                    },
                    "properties": {
                        "tags": tags
                    }
                }

            selected_id = violation.owasp_mcp_id
            if (
                is_llm_2025
                and owasp_id
                and not owasp_id.startswith("LLM00")
            ):
                selected_id = owasp_id
            location_uri = str(violation.target) or target_path
            canonical_message = (
                violation.description
                or violation.remediation_guidance
                or rule_id
            )
            compliance_ref = f" ({selected_id})" if selected_id else ""
            result = {
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": (
                        f"Target '{violation.target}' violated "
                        f"{category_label}{compliance_ref}. "
                        f"{violation.description}"
                    )
                },
                "properties": {"tags": tags},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": location_uri
                            }
                        }
                    }
                ]
            }
            fingerprint = build_fingerprint(
                rule_id, location_uri, canonical_message
            )
            result["partialFingerprints"] = {"mcp/v1": fingerprint}
            results.append(result)

        run["tool"]["driver"]["rules"] = sorted(list(rules_dict.values()), key=lambda r: r["id"])
        run["results"] = results
        return sarif
