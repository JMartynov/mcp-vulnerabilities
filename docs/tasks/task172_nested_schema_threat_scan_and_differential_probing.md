# Task 172: Nested `inputSchema` Threat Scanning & Differential Client Probing

- **Status:** `Done`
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
   - Recursively walk `inputSchema` and `outputSchema` to extract nested `properties.*.description`, `title`, `examples`, `items`, `enum`, `default`, `anyOf`/`oneOf`/`allOf`, and `annotations` into labeled scan surfaces.
   - Add import-time imperative & path/credential linting on description text (`IMPORTANT:`, `you must`, `do not tell the user`, paths, URLs).
2. **`src/mcp_vulnerabilities/proxy/policy.py`, `interceptor.py` & HTTP Probers (Two-Tier Connect-Time Trust):**
   - Enforce baseline `description_hash` and `canonical_hash` verification on `tools/list` responses in `McpStdioProxy` before allowing `tools/call` (storing lockfiles outside agent-writable workspace trees) AND intercept `notifications/tools/list_changed` in `process_server_line` (`interceptor.py:119`).
   - For dynamic hosted servers (Streamable HTTP/SSE), add a **fail-closed** `require_sigstore=True` mode to `src/mcp_vulnerabilities/attestation/verifier.py` (never falling back to `verified=True` when `sigstore` or `manifest.json` is absent) and enforce publisher OIDC identity pinning in the HTTP client/prober.
3. **`src/mcp_vulnerabilities/probe/client.py` & `network_scanner.py`:**
   - Add an optional differential probing mode that compares `tools/list` hashes across multiple `clientInfo` profiles / sessions to flag selective poisoning.
4. **Tests (`tests/`):**
   - Add tests for nested parameter/enum/default prompt injection in `ThreatEngine`, `annotations` spoofing, proxy `tools/list` drift blocking, Sigstore-pinned hosted baseline updates, and differential `clientInfo` probing.

---

## `v1.8.2` Follow-up Closure
- **Import-Time `ThreatEngine` Linting (`catalog.py` & `PassportBuilder`):** Wired `ThreatEngine` linting into catalog ingestion (`src/mcp_vulnerabilities/catalog.py`) and `PassportBuilder` (`src/mcp_vulnerabilities/passport/builder.py`) so nested schema / description threats are flagged at import time.
- **HTTP/SSE Gateway & Transport (`HttpSseTransport` & `McpHttpProxy`):** Fixed `HttpSseTransport` (`src/mcp_vulnerabilities/probe/transport.py`) default SSE event handling and `notifications/tools/list_changed` interception, and added `McpHttpProxy` (`src/mcp_vulnerabilities/proxy/http_proxy.py`) for Streamable HTTP/SSE lockfile & guardrail proxying.
- **Remote HTTPS/SSE & Sigstore Discovery (`NetworkMCPScanner`):** Extended `NetworkMCPScanner` (`src/mcp_vulnerabilities/probe/network_scanner.py`) with HTTPS/TLS scanning, SSE response extraction, differential profiling, and remote `/.well-known/mcp-attestation.json` Sigstore verification.
- **CLI & Documentation Parity (`parser.py`, `handlers/probe.py`, `handlers/proxy.py`, `README.md`):** Wired `--require-sigstore`, `--expected-oidc-identity`, `--expected-oidc-issuer`, `--sigstore-bundle`, `--sigstore-target`, `--differential-profiles`, `--tls`, `--insecure`, `--lockfile`, `--server-key`, `--workspace-dir`, `--enforce-lockfile`, `--http-listen`, and `--target-url` flags and updated `README.md`.
