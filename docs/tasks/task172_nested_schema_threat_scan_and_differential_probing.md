# Task 172: Nested `inputSchema` Threat Scanning & Differential Client Probing

- **Status:** `Planned`
- **Priority:** `High`
- **Related Research:** [`docs/reports/mcp_rugpull_nested_schema_and_client_discrimination_research.md`](../reports/mcp_rugpull_nested_schema_and_client_discrimination_research.md)

---

## Objective
Close the nested-schema and connect-time / selective-poisoning gaps identified in the `2026-12-13` code audit:
1. Recursively extract and scan all LLM-visible instruction surfaces inside `inputSchema` / `outputSchema` and `annotations`.
2. Enforce connect-time `description_hash` / schema verification in `McpStdioProxy` and add differential multi-identity probing for hosted MCP servers.

---

## Deliverables
1. **`src/mcp_vulnerabilities/analyzers/threat_engine.py` & `capability_classifier.py`:**
   - Recursively walk `inputSchema` and `outputSchema` to extract nested `properties.*.description`, `items`, `enum`, `default`, `examples`, `anyOf`/`oneOf`/`allOf`, and `annotations` into labeled scan surfaces.
2. **`src/mcp_vulnerabilities/proxy/policy.py` & `interceptor.py`:**
   - Enforce baseline `description_hash` and instruction-surface verification on `tools/list` responses in `McpStdioProxy` before allowing `tools/call` (blocking runtime/session rug pulls).
3. **`src/mcp_vulnerabilities/probe/client.py` & `network_scanner.py`:**
   - Add an optional differential probing mode that compares `tools/list` hashes across multiple `clientInfo` profiles / sessions to flag selective poisoning.
4. **Tests (`tests/`):**
   - Add tests for nested parameter/enum/default prompt injection in `ThreatEngine`, `annotations` spoofing, proxy `tools/list` drift blocking, and differential `clientInfo` probing.
