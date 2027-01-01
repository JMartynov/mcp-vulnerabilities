import hashlib
from typing import Dict, Any, Optional
from mcp_vulnerabilities.compliance.models import OwaspComplianceReport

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

            if rule_id not in rules_dict:
                rules_dict[rule_id] = {
                    "id": rule_id,
                    "name": violation.category_name.replace(" ", "").replace("/", ""),
                    "shortDescription": {"text": f"Compliance Violation: {violation.category_name}"},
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
            result = {
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": f"Target '{violation.target}' violated {violation.category_name} ({selected_id}). {violation.description}"
                },
                "properties": {"tags": tags},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": target_path
                            }
                        }
                    }
                ]
            }
            fingerprint = hashlib.sha256(
                f"{rule_id}|{violation.target}".encode("utf-8")
            ).hexdigest()[:16]
            result["partialFingerprints"] = {"mcp/v1": fingerprint}
            results.append(result)

        run["tool"]["driver"]["rules"] = sorted(list(rules_dict.values()), key=lambda r: r["id"])
        run["results"] = results
        return sarif
