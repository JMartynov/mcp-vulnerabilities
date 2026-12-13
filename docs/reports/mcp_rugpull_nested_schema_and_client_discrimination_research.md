# Research Report: Nested `inputSchema` Threat Scanning & Client-Discrimination Probing Gaps

- **Date:** `2026-12-13`
- **Triggered By:** Reader feedback on Article #11 (*Anatomy of an MCP Rug Pull*, Dev.to)
- **Scope:** `src/mcp_vulnerabilities/{analyzers/,audit/,probe/,proxy/}`

---

## 1. Executive Summary

A deep code audit of `mcp-vulnerabilities` identified two coverage gaps for advanced MCP rug-pull and tool-poisoning variants:
1. **Shallow Schema Surface Extraction:** `ThreatEngine`, `CapabilityRiskClassifier`, `ReadinessLinter`, and `SupplyChainTamperDetector` inspect only top-level `tool.description` and direct `inputSchema.properties.<k>.description`. Nested `properties`, `enum`, `default`, `items`, `anyOf`/`oneOf`/`allOf`, and `annotations` are not scanned or hashed.
2. **No Connect-Time Baseline Enforcement or Differential Client Probing:** Probers (`McpProbeClient`, `NetworkMCPScanner`, `FingerprintVersionResolver`) use a single static `clientInfo` and query `tools/list` once; `McpStdioProxy` (`proxy/policy.py:83-102`) enforces `tool["name"]` allowlisting only and does not compare `description_hash` / schema hashes at connect time.

---

## 2. Verified Code Findings

- **`src/mcp_vulnerabilities/analyzers/threat_engine.py:104-138` (`ThreatEngine._extract_surfaces`):** Extracts `server.instructions`, `tool.description`, flat `inputSchema.properties[prop].description`, `prompts`, and `resources`. Omits nested `properties`, `enum`, `default`, `items`, `anyOf`/`oneOf`, and `annotations`.
- **`src/mcp_vulnerabilities/analyzers/capability_classifier.py:53-143,281-365`:** `analyze_tool_security` and `CapabilityRiskClassifier.classify_tool` inspect only top-level `name`, `description`, and flat `properties` keys/descriptions.
- **`src/mcp_vulnerabilities/analyzers/readiness.py:21-164` (`ReadinessLinter.lint_tool`):** Checks top-level fields and flat `properties` only; ignores `enum`, `default`, nested `properties`, and `annotations.destructiveHint`.
- **`src/mcp_vulnerabilities/audit/tamper_detector.py:106-259` (`SupplyChainTamperDetector.verify_server_integrity`):** Detects `DESCRIPTION_TAMPERING` on top-level `description_hash`, but relies on `mcp_fingerprints.canonicalizer.extract_tool_signature`, so mutations in `enum`, `default`, nested `properties`, `items`, `anyOf`/`oneOf`, or `annotations` are undetected.
- **`src/mcp_vulnerabilities/proxy/policy.py:83-102` (`ProxyPolicyEngine.inspect_response`):** Only checks `tool["name"]` against `allowed_tools` on `tools/list`; does not verify `description_hash` or schema hashes at connect time or across repeated `tools/list` calls in a session.
- **`src/mcp_vulnerabilities/probe/{client.py,network_scanner.py}` & `fingerprints/resolver.py`:** Hardcoded single `clientInfo` strings; no differential probing across client identities, headers, or sessions to detect selective poisoning.

---

## 3. Recommended Follow-Up
See [task172_nested_schema_threat_scan_and_differential_probing.md](../tasks/task172_nested_schema_threat_scan_and_differential_probing.md).
