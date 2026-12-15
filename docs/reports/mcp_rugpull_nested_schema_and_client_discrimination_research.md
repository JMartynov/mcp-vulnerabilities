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
See [task172_nested_schema_threat_scan_and_differential_probing.md](../tasks/task172_nested_schema_threat_scan_and_differential_probing.md) (implemented in `v1.8.2`) and [task173_strict_lint_truncation_receipts_and_outside_tree_lockfiles.md](../tasks/task173_strict_lint_truncation_receipts_and_outside_tree_lockfiles.md) (next hardening pass).

---

## 4. Addendum (2026-12-15): Qingfeng (`#1814319`) Post-v1.8.2 Gap Analysis & Agreed Design

Following the `v1.8.2` release (`ea7e7269`, Task 172) and Dev.to comment `#1814319` (replied in `#1818819`), a DeepSeek-assisted code audit + 6-turn architectural review identified five remaining hardening items in `mcp-vulnerabilities`:

1. **Stealth-Unicode Coverage (`analyzers/regex_matcher.py`):**
   - *Gap:* `R_PROMPT_INJ_003` only matches `[\u200B-\u200D\uFEFF]`, missing Bidi embeddings/isolates (`U+202A..U+202E`, `U+2066..U+2069`), soft hyphens (`U+00AD`), Variation Selectors (`U+FE00..U+FE0F`, `U+E0100..U+E01EF`), and Unicode Tag smuggling (`U+E0000..U+E007F`).
   - *Decision:* Expand `R_PROMPT_INJ_003` to full stealth-Unicode coverage, assigning `HIGH` severity for Unicode Tags and Bidi overrides/isolates.
2. **Proxy Truncation Enforcement & Rendered-Fragment Receipts (`proxy/policy.py`):**
   - *Gap:* `ProxyPolicyEngine._verify_against_external_contract` calls `verify_tools_against_lockfile(...)` and ignores `truncation_warnings` / upper length bounds, and `AuditEvent` records no rendered fragment.
   - *Decision:* Gate `vr.truncation_violations` (`TRUNCATION_BOUND_EXCEEDED`, session locked) and attach `rendered_fragments` to `AuditEvent` metadata.
3. **Outside-Tree Lockfile Enforcement & Rich Diffs (`proxy/policy.py`):**
   - *Gap:* `ProxyPolicyEngine._load_lockfile` ignores `tier == "workspace_unprotected"` and does not reject lockfiles inside `workspace_dir`; drift `AuditEvent`s only carry hash strings (`drift_details`) rather than a human-auditable `unified_diff`.
   - *Decision:* Reject `workspace_unprotected` and `Path.resolve()`-contained workspace lockfiles when `enforce_lockfile=True` (`WORKSPACE_LOCKFILE_REJECTED` / `UNTRUSTED_LOCKFILE_LOCATION`), emit `WORKSPACE_LOCKFILE_UNPROTECTED` warning when non-enforced, and attach `unified_diff` + `diff_digest` to drift `AuditEvent`s.
4. **Expanded Import-Time Description Lint & Reject Gate (`regex_matcher.py`, `passport/builder.py`, `proxy/policy.py`, `cli/handlers/probe.py`):**
   - *Gap:* `R_CRED_EXFIL_001/002` only match 4 hardcoded credential names and 6 hardcoded paths; `R_PROMPT_INJ_004` misses broader imperatives; `PassportBuilder.build_from_source` stores `__threat_findings__` without rejecting; `ProxyPolicyEngine` and `handle_probe` do not run description lint at connect time.
   - *Decision:* Expand rules for generic POSIX/Windows absolute paths, credential token shapes (`ghp_`, `sk-`, `AKIA...`, PEM headers, `Bearer ...`), and broader imperatives (with example/code-block context tagging and doc-URL false-positive guards). Reject un-allowlisted `HIGH`/`CRITICAL` findings in `PassportBuilder` (`fail_on_lint_error=True`), `handle_probe`, and `ProxyPolicyEngine` (`IMPORT_LINT_REJECTED`) unless `--allow-lint-warnings` or a matching `lint_allowlist` is provided.
5. **Pure Move Policy Handling (`proxy/policy.py`):**
   - *Gap:* `ProxyPolicyEngine` treats all `description_hash` mismatches as `DESCRIPTION_TAMPERING`.
   - *Decision:* Add `allow_pure_moves: bool = False` (wired from CLI `--allow-pure-moves`): when only `PURE_RELOCATION` is reported and `allow_pure_moves=True`, emit `PURE_RELOCATION_ALLOWED` without locking the session; otherwise lock with `DESCRIPTION_TAMPERING` and attach relocation details.
