# Changelog

All notable changes to the `mcp-vulnerabilities` project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.9.18] - 2026-12-31

### Added
- **DNS Rebinding & MCP Protocol Compliance DAST Checks (TASK-129)**:
  - Added `MCP-HTTP-DNS-REBINDING-*` checks for `Host` and `Origin` header validation on HTTP MCP servers.
  - Added `--protocol-checks` flag to `mcp-vuln probe` to detect `MCP-HTTP-UNADVERTISED-HANG` (unadvertised SSE/streamable hangs) and `MCP-PROTO-LEGACY-STATEFUL` (legacy stateful HTTP+SSE transport fallback).

## [1.9.15] - 2026-12-31

### Added
- **Affected Tools in `mcp-vuln probe` JSON & SARIF Output (TASK-128)**:
  - Populated `affected_tools` on `probe` JSON findings and SARIF `properties.affected_tools` when tool-level issues are detected.

### Fixed
- **Exporter Version Parity**:
  - Aligned `sarif.py`, `audit/reporters.py`, and `sbom/cyclonedx.py` to dynamically read `mcp_vulnerabilities.__version__` instead of hardcoded version strings.

## [1.9.1] - 2026-12-30

### Added
- **Online Vulnerability Checking in `mcp-vuln proxy` (Issue #114)**:
  - Resolves the target server package/version on `initialize`, `tools/list`, and `notifications/tools/list_changed` against the vulnerability database.
  - Added `--min-severity [LOW|MEDIUM|HIGH|CRITICAL]` (default `None`) and `--min-epss <float>` (default `0.0`) thresholds.
  - Unconditionally blocks `MAL-*` (OpenSSF malicious package) advisories.
  - Returns JSON-RPC `-32001` errors with `VULNERABLE_SERVER_BLOCKED` / `MALICIOUS_SERVER_BLOCKED` and emits structured `AuditEvent` records.
  - Falls back offline to the bundled `vulnerabilities.json.gz` when the online feed is unreachable.

## [1.8.40] - 2026-12-30

### Changed
- Maintenance release preceding `1.9.0`.

## [1.8.39] - 2026-12-30

### Changed
- Maintenance release preceding `1.8.40`.

---

## [1.8.38] - 2026-12-29

### Fixed
- **Multi-Source Fusion Range Union (`dedup/fusion.py`)**:
  - Preserved `[0, X) ∪ [X, Y) = [0, Y)` union semantics instead of collapsing the earliest `0`-anchored interval into a touching interval's start.
  - Guarded `parse_version` for non-PEP-440 `last_affected` / `limit` bounds in range union to avoid `InvalidVersion` crashes.
  - Added `||` branch guard in `converters/ghsa.py` so a shared `first_patched_version` only closes the branch whose lower bound lies below it.
- **Task Board Sync (`TASK_BOARD.md`)**: Updated to `953` canonical advisories, `v1.8.38`, and marked follow-ups `#10` (CLI parser ordering) and `#20` (live-API sync verification) as Done.

---

## [1.8.34] - 2026-12-29

### Fixed
- **P0 — Same-ID Advisory Fusion & Superseded Cleanup (`ingestion/`)**: Merged same-ID advisories across sources instead of overwriting, and removed superseded `GHSA-*.json` records to prevent duplicate/stale entries.
- **P1 — Multi-Source Extraction & Pagination Hardening (`ingestion/`)**:
  - **NVD**: Added `cpeMatch` version-range extraction and `lastModStartDate` incremental querying.
  - **GHSA/GitLab**: Fixed strict `>` patch-bump version boundary handling.
  - **GHSA**: Added multi-package handling and `updated_at` pagination.
  - **cvelist_delta**: Added commit pagination.
- **P2 — Delta & Updates Pipeline (`ingestion/`)**: Added `DeltaDetector` field-level checks for `versions`, `withdrawn`, `aliases`, `cwe_ids`, and KEV status; `updates_builder` now tracks real `updated_advisories`.
- **P3 — Backfill & Deduplication**: Backfilled and deduplicated to **948** canonical advisories.

## [1.8.30] - 2026-12-25

### Changed
- Automated MCP security advisory sync and release bump (`#94`, `638685be`; total advisories: `1,045`, +1 new: `CVE-2026-159313` for `ai-workflow-automation-ai-agent-hub`), followed by advisory sync (`#95`, `b581f6b5`).

## [1.8.29] - 2026-12-25

### Changed
- Automated MCP security advisory sync and release bump (`#93`, `d9c0dab8`; total advisories: `1,044`, +1 new: `CVE-2026-157950` for `quarkus-mcp-server-http`, +1 fixed: `CVE-2026-59726` / `GHSA-c4hm-4h84-2cf3` in `ruflo` `3.16.3`).

### Fixed
- **Windows VS Code Path Handling (`audit/parsers.py`)**: Improved Windows VS Code config discovery (`07ad9440`, `c00d7ab1`).

## [1.8.28] - 2026-12-24

### Changed
- **Comment-Preserving YAML/TOML Fixer (`audit/fixer.py`, `uv.lock`)**: Upgraded `fixer.py` to use `ruamel.yaml` and `tomlkit` for comment-preserving config remediation and synced `uv.lock` (`8ac414dd`).

### Fixed
- **Client-Count Parity & Bridge Metadata (`daemon/bridge.py`, `cli/parser.py`, `docs/IMPLEMENTATION.md`, `tests/test_documentation_parity.py`)**: Replaced hardcoded bridge fields with `_supported_client_count()`, `__version__`, and `sys.platform`; clarified bare `audit` (15 core clients) vs `--all-clients` (24 clients) and `fix --client`; updated `IMPLEMENTATION.md` §9.1 (removed phantom Amazon Q, fixed `client_parser.py` -> `parsers.py`, clarified L234 Task 60); added 4 documentation parity guards (`b1fe7c54`, `cbe509ff`).
- **`--client` Validation & Core Client Paths (`cli/handlers/audit.py`, `audit/parsers.py`)**: Added `--client` validation/normalization in `handle_audit` and `handle_fix`, and added 4 missing secondary paths to `ClientConfigParser.get_standard_config_paths()` while keeping strictly 15 core clients (`f108d71a`, `dd5d6087`).

## [1.8.27] - 2026-12-24

### Changed
- Automated MCP security advisory sync and release bump (`#91`, `52fc4da5`).

## [1.8.26] - 2026-12-24

### Fixed
- **Test Stub Cleanup & Deprecation Warnings (`tests/`)**: Removed the 6 remaining `sys.modules['mcp_fingerprints']` stubs and replaced both `datetime.utcnow()` calls in `tests/test_epss_integration.py` with `datetime.now(timezone.utc)` (`0` warnings) (`db1cbe40`).
- **TOML Config Parsing & Quarantine (`audit/parsers.py`, `audit/fixer.py`, `pyproject.toml`)**: Added `tomli-w>=1.0.0` and `tomli>=2.0.0; python_version < "3.11"`, implemented `.toml` parsing in `parsers.py`, and enabled TOML config quarantine in `fixer.py` (`19710b24`, `40529938`, `154bb511`).
- **Unpinned YAML/JSON Version-Bump Regex (`audit/fixer.py`)**: Broadened version-bump regex matching for unpinned YAML/JSON dependencies (`19710b24`, `40529938`, `154bb511`).

## [1.8.25] - 2026-12-24

### Changed
- Automated MCP security advisory sync and release bump (`#90`, `61997289`), followed by advisory sync (`#92`, `f55a4ffb`).

## [1.8.24] - 2026-12-24

### Fixed
- **Q1 — Safe YAML Quarantine & `.toml` Warning (`fixer.py`)**: Switched YAML config quarantine to `yaml.safe_load`/`yaml.safe_dump` and emitted an explicit warning for `.toml` configs (`05e2ccfe`, ATDD `aba99460`).
- **Q4 — TUI Fixer Crash & Attribute Drift (`audit/tui.py`, Task 167)**: Fixed `ClientConfigFixer(self.matcher).fix_config(...)` crash, `DiscoveredClientServer` attribute drift, and stale comment at line 136 (`6b671e65`, ATDD `7801e4d1`).
- **Q2 — Bridge Test Isolation (`tests/test_bridge.py`)**: Removed module-level `sys.modules['mcp_fingerprints']` stub so `test_bridge.py` and `test_bridge_cli_cors.py` collect cleanly together (`f861e653`).
- **Q5 — Sync Workflow Rebase Abort (Task 170)**: Replaced `git pull --rebase origin main || true` with rebase-abort error handling in `cross_repo_sync.yml` and `daily_sync.yml` (`f861e653`).

### Changed
- **Q3/Q6 — Documentation & Changelog Parity**: Updated `README.md` client-count note and banner (`14/17` -> `14/24`) and backfilled `CHANGELOG.md` entries for `v1.8.7`–`v1.8.22` (`f861e653`).

## [1.8.23] - 2026-12-24

### Changed
- Automated MCP security advisory sync and release bump (`#89`, `dce61263`).

## [1.8.22] - 2026-12-23

### Changed
- **Dynamic AI Client Counts & Documentation Parity**: Replaced hardcoded client counts with dynamic counts derived from `ClientConfigParser.get_standard_config_paths()` and `UniversalClientConfigScanner.SUPPORTED_CLIENTS`, backed by documentation parity tests (`cf535bf0`, `66df14ac`, `b397eade`).

## [1.8.21] - 2026-12-23

### Fixed
- **Bridge Origin Allowlist Hardening**: Added `--allowed-origin` / `--cors-origins` CLI flags, enforced strict `BridgeDaemon._is_valid_origin` allowlist checks, and updated `resolve_bridge_origins` to return `None` when origin arguments are absent (`052cfc30`..`80fc822e`).

### Changed
- Automated MCP security advisory sync and release bump (`#88`, `b4911953`).

## [1.8.7] - [1.8.20] - 2026-12-16 to 2026-12-23

### Summary
- **CI & Workflow Improvements**: Correlator CI performance fix (`5203968f`, `08b0bdcd`), workflow optimizations (`d89527f8`), and added `TASK_BOARD.md` with `docs/tasks/README.md` synced through `v1.8.20` (`d66b6978`).
- **Automated Advisory Syncs**: Periodic advisory database updates, snapshot refreshes, and automated patch releases (`#65`–`#87`, `v1.8.7`–`v1.8.20`).

---

## [1.8.6] - 2026-12-15

### 🛡️ Strict Import/Connect Lint, Truncation Receipts, Outside-Tree Lockfiles & Pure-Move Policy (Task 173)

#### Added
- **Expanded Stealth-Unicode & Description Lint Rules (`RegexThreatMatcher`)**: Extended `R_PROMPT_INJ_003` across invisible format characters, variation selectors, Unicode Tags (`U+E0000..U+E007F`, `U+E0100..U+E01EF`), and Bidi overrides/isolates, and expanded `R_PROMPT_INJ_004`, `R_CRED_EXFIL_001`, `R_CRED_EXFIL_002`, and `R_CRED_EXFIL_003` with generic path/secret detection and benign documentation URL guards.
- **Reject-on-Import & Connect-Time Lint Gates (`PassportBuilder`, `ProxyPolicyEngine`, `handle_probe`)**: Enforced rejection of un-allowlisted `HIGH`/`CRITICAL` description lint findings (`IMPORT_LINT_REJECTED`) with `--allow-lint-warnings` and `--lint-allowlist` overrides across `proxy` and `probe`.
- **Outside-Tree Lockfile Enforcement (`ProxyPolicyEngine`)**: Rejected `workspace_unprotected` or workspace-contained lockfiles when `enforce_lockfile=True` (`WORKSPACE_LOCKFILE_REJECTED` / `UNTRUSTED_LOCKFILE_LOCATION`), emitting `WORKSPACE_LOCKFILE_UNPROTECTED` warnings otherwise.
- **Truncation Receipts, Diff Digests & Pure-Move Policy (`ProxyPolicyEngine`, `proxy` CLI)**: Gated `truncation_violations` with `TRUNCATION_BOUND_EXCEEDED` and `rendered_fragments` audit metadata, attached `unified_diff` and `diff_digest` to drift events, and added `--allow-pure-moves` (`PURE_RELOCATION_ALLOWED` vs. `DESCRIPTION_TAMPERING`).

## [1.8.5] - 2026-12-15

### Changed
- Bumped minimum `mcp-fingerprints` dependency to `>=1.6.0`.

## [1.8.0] - 2026-12-14

### 🛡️ Nested Schema Threat Scanning, Proxy Connect-Time Lockfile & Differential Client Probing (Task 172)

This release closes nested-schema, connect-time verification, and selective-poisoning gaps across static analyzers, the inline runtime proxy, Sigstore attestation verification, and network/stdio MCP probers.

#### Added
- **Recursive Nested Schema & Annotation Scanning (`ThreatEngine`, `CapabilityRiskClassifier`, `ReadinessLinter`)**: Recursively walks `inputSchema` and `outputSchema` (`properties`, `items`, `additionalProperties`, `anyOf`/`oneOf`/`allOf`, `$defs`/`definitions`, `title`, `default`, `enum`, `examples`) plus `annotations` (`destructiveHint`, `openWorldHint`, `readOnlyHint`).
- **Imperative Override & Path/URL Linting (`RegexThreatMatcher`)**: Added rules `R_PROMPT_INJ_004` (imperative override/concealment), `R_CRED_EXFIL_002` (sensitive credential/system paths), and `R_CRED_EXFIL_003` (external URL references).
- **Proxy Connect-Time Lockfile Enforcement & Quarantine (`ProxyPolicyEngine`, `McpStdioProxy`)**: Enforces `mcp-fingerprints` `description_hash` / `canonical_hash` contracts on `tools/list` before permitting `tools/call`, pins session baselines when no lockfile is configured, and quarantines `tools/call` on `notifications/tools/list_changed` (including JSON-RPC batch frames) until `tools/list` is re-verified.
- **Fail-Closed Sigstore Verification (`verify_sigstore_bundle`)**: Added `require_sigstore=True` fail-closed mode that rejects missing `sigstore` library, missing bundles, or signature errors without falling back to unsigned/manifest checks.
- **Differential `clientInfo` Probing (`McpProbeClient.probe_differential`, `NetworkMCPScanner.probe_endpoint`)**: Compares `tools/list` hashes across multiple `clientInfo` profiles to flag selective client-targeted poisoning, with optional OIDC-pinned Sigstore verification.

## [1.5.0] - 2026-11-02

### 🚀 Wave 22 & 23: Live Workstation Scanner Bridge, Sandboxed Prober, Split-Pane TUI & CI Hardening

This release introduces the local workstation bridge daemon, multi-server configuration basket, pre-execution sandboxed network prober, and comprehensive CI pipeline resilience.

#### Added
- **Multi-Server Configuration Basket (Task 143)**: Batch select MCP servers and export configuration JSON for all 6 supported AI clients (Claude Desktop, Cursor, Windsurf, Cline, Continue.dev, Zed) with cross-server tool collision detection.
- **Web Portal Live Workstation Bridge (Task 119)**: Secure loopback bridge server (`/api/v1/scan`, `/api/v1/drift`, `/api/v1/fix`) for live local scans and 1-click client remediation directly from the Audit tab.
- **Pre-Execution Sandboxed Network Prober (Task 117)**: Isolated container and subprocess probing of untrusted MCP servers before local execution.
- **Interactive Terminal Split-Pane TUI Explorer (Task 118)**: Curses-based split-pane terminal UI for browsing servers, tools, and vulnerability matrices.
- **Live Port & Network Daemon Mode (Task 116)**: Continuous monitoring of MCP ports and drift detection with real-time alerts and native OS notifications.
- **Universal Clickable CVE Provenance**: Direct links to CVE.org, NIST NVD, GitHub GHSA, and OSV.dev across modal cards.
- **CI Pipeline Hardening (Task 144)**: Added `rich>=13.0.0` dependency, graceful fallback console, synchronized web card severity calculation, and optimized in-memory shard caching.

## [1.4.0] - 2026-10-31

### 🚀 Wave 20 & Wave 21: Enterprise Web Experience, Network Inspection, Stateful Security Pictures & Interactive CLI Hub

This major release adopts core `mcp-fingerprints` web capabilities (Wave 20) and expands the platform into full local & network MCP discovery, stateful posture snapshotting, baseline drift tracking, and a visual interactive terminal command hub (Wave 21).

#### Added
- **🚀 Wave 20: Capability Adoption from mcp-fingerprints**
  - **Directory Infinite Scroll & DOM Virtualization** (Task 100): Sentinel-based `IntersectionObserver` progressive batching (48 cards/batch) providing smooth 60 FPS scrolling across 6,280+ indexed MCP servers without DOM bloat or memory leaks.
  - **Multi-Server Safe Config Basket & Floating Bottom Drawer** (Task 101): Persistent selection basket across navigation and filtering with a slide-up floating drawer supporting 6-client unified JSON export (Claude, Cursor, Zed, Windsurf, Cline, Continue).
  - **Web Cross-Server Tool Collision Warning Banner** (Task 102): Real-time analysis of selected basket servers detecting identical tool names (`tools/list` collision) to protect against runtime tool shadowing and prompt hijacking.
  - **PWA Offline Service Worker & Cache-First Strategy** (Task 103): Service worker (`docs/sw.js`) and Web App Manifest (`docs/manifest.json`) delivering instant offline search and cached advisory navigation.
  - **In-Card Tool Drawer with Real-Time Microsearch** (Task 104): Expandable tools drawer embedded within directory cards with instant client-side keyword filtering and live match counter.
  - **AST Protocol Behavior Annotations & Safety Badges** (Task 105): Surfaced static tool behavior hints (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) extracted directly from server passports as visual safety badges.
  - **Card Footer 1-Click Client Copy & In-Modal Search** (Task 106): Quick copy shortcuts for Claude, Cursor, and Zed in card footers, plus an interactive in-modal search input for servers with 40+ tools.
  - **Automated Daily Web Card & Advisory Parity Auditor** (Task 107): CI/CD quality assurance script (`scripts/audit_web_cards.py`) and workflow (`.github/workflows/daily_web_audit.yml`) asserting consistency between catalog cards, individual shard files, and OSV security advisories.
  - **Workstation Baseline Drift Tracking & CI Enforcement** (Task 108): Integrated `--save-baseline` and `--diff / --fail-on-drift` flags into `mcp-vuln audit` via `mcp_vulnerabilities.audit.drift` to prevent stealth tool mutations on developer workstations.

- **🚀 Wave 21: Local & Network MCP Inspection, Stateful Security Picture & Interactive CLI GUI Hub**
  - **Concurrent Network & Port MCP Scanner (`mcp-vuln network-scan`)** (Task 109): Asynchronous TCP pre-check and JSON-RPC 2.0 handshake (`initialize`, `tools/list`, `prompts/list`, `resources/list`) across candidate paths (`/`, `/sse`, `/mcp`, `/v1/mcp`) supporting targets, port ranges (e.g. `3000-8800`), and CIDR blocks (`192.168.1.0/24`).
  - **Universal 17-Client Local AI Discovery Parity** (Task 110): Comprehensive discovery and permissive JSONC parsing across 17 AI clients (Claude Desktop, Claude Code CLI, Cursor, Windsurf, Zed, Cline, Roo Code, Goose, Continue, JetBrains Junie, VS Code / Copilot, Antigravity, OpenHands, Trae, LM Studio, LibreChat, OpenWebUI) + global npm/npx cache with automatic secret token redaction (`***REDACTED***`).
  - **Stateful Security Picture Baseline Engine** (Task 111): Persistent point-in-time security posture records (`~/.mcp-vuln/state/security_picture.json`) capturing confirmed CVEs, CVSS scores, tamper status, canonical toolset hashes, and safe upgrade recommendations.
  - **Comparative Security Drift Engine** (Task 112): Differential posture analyzer (`SecurityPictureDiffer`) categorizing drift into newly introduced vulnerabilities, resolved CVEs, supply chain tamper incidents, new high-risk tools, added/removed shadow servers, and tool schema mutations.
  - **Interactive Terminal CLI GUI Hub (`mcp-vuln` zero-arg or `mcp-vuln hub`)** (Task 113): Visual terminal hub featuring system status header telemetry (OS, clients detected, ports active, posture status), 6-category emoji-anchored interactive menus, and ANSI-safe fallback.
  - **Headless CLI Flags & CI/CD Pipeline Integration** (Task 114): Non-interactive scriptable arguments (`--save-picture <path>`, `--compare-picture <path>`, `--fail-on-drift`, `--network`, `--cidr`, `--ports`) with standardized exit codes (0: clean, 1: vulns, 2: drift, 3: tamper).
  - **Testing Suite & Documentation Sync** (Task 115): Comprehensive automated test suites (`test_network_scanner.py`, `test_security_picture_diff.py`, `test_drift_tracker.py`, `test_audit_web_cards.py`) expanding test suite coverage to 400+ tests and full documentation synchronization.

## [1.3.0] - 2026-10-26

### 🚀 Wave 18 & Wave 19: Web Portal Intelligence & Supply Chain Attestation

This release brings substantial user-facing web portal enhancements (Wave 18) and comprehensive supply chain integrity defenses including Sigstore Keyless Attestation, Typosquatting detection, and an automated GitHub PR Remediation bot (Wave 19).

#### Added
- **Sigstore Keyless Attestation (`mcp-vuln verify-feed`)** (Task 96):
  - Implemented OIDC keyless signing of daily vulnerability feeds (`docs/data/vulnerabilities.json.gz`), wheels, and manifest via Sigstore Cosign in `.github/workflows/sign_release.yml`.
  - Added CLI command for cryptographically verifying data feed integrity using offline certificate bundles.
- **Typosquatting & LLM Hallucinated Package Detector (`mcp-vuln audit-typosquat`)** (Task 97):
  - Added Damerau-Levenshtein distance, permutation, and Unicode homoglyph analysis to detect hallucinated or typosquatted MCP packages.
  - Implemented risk tier classification (`CRITICAL`, `HIGH`, `SUSPICIOUS`, `CLEAN`) and in-place auto-remediation via the `--fix` flag.
- **Automated GitHub PR Remediation Bot (`mcp-vuln remediate-pr`)** (Task 98):
  - Added repository scanner to discover client configurations (ignoring `.git`, `node_modules`).
  - Added automated PR generation computing safe version pins with side-by-side diff previews and CVE markdown tables.
  - Integrated GitHub Action workflow `.github/workflows/remediate_action.yml`.
- **Directory Multi-Criteria Sorting & URL Deep-Linking** (Task 90):
  - Added sorting dropdown (Risk, Advisories, Tools, A-Z) to `docs/index.html`.
  - Added bidirectional URL query state synchronization (`?q=`, `?server=`, `?tab=`, `?sort=`) for pre-initializing search and filter states.
- **Server Modal Remote Endpoints & Config Schema Panel** (Task 91):
  - Added 4th sub-tab "🌐 Endpoints & Schema" in `#server-modal` to render live deployment URLs, transport connections, and configuration schemas with plaintext HTTP warnings.
- **In-Browser Config Auditor Exporters & Presets** (Task 92):
  - Added 1-click sample vulnerable and clean preset buttons.
  - Added "Download Fixed Config (.json)" and "Export Markdown Audit Report (.md)" buttons to the auditor panel.
- **Interactive Arbitrary Two-Version Diff Comparator** (Task 94):
  - Added a baseline version selector within `#server-modal` to dynamically compute cumulative tool additions/removals, parameter mutations, and resolved/introduced CVEs.
- **Interactive Click-to-Filter Drilldowns** (Task 93):
  - Made tools, OWASP categories, shadowed tools, and Zero-Day gap cards in `docs/analytics.html` clickable to navigate to `index.html` with active search and filter parameters.

#### Fixed & Enhanced
- **Passports Pipeline & Static Data Recompilation** (Task 89): Defaulted extraction logic to `passports.json.gz`, properly surfacing connection schemas (`x-api-key`, `client_secret`) and recompiled `mcp_catalog_index.json` (6,298 servers).
- **Release History Delta Calculation & Semantic Version Ordering** (Task 95): Fixed release-over-release delta calculations for the updates feed and implemented client-side numerical SemVer sorting for the historical dropdown.
- **Documentation & Metrics Sync** (Task 99): Synchronized specifications, implementations, and expanded automated test metrics to 390 passing tests.

## [1.2.0] - 2026-10-25

### 🚀 Wave 15, 16 & 17: Runtime Firewall, AST Reachability & Web Analytics Remediation

This release introduces the v1.2 architectural enhancements including the runtime reverse proxy firewall, interprocedural AST call-graph reachability engine, and complete Wave 15 web portal remediations.

#### Added
- **v1.2 Inline MCP Reverse Proxy Interceptor (`mcp-vuln proxy`)** (Task 84):
  - Added bidirectional `stdio` JSON-RPC 2.0 firewall intercepting `tools/list` and `tools/call`.
  - Added JSON-RPC `-32001` error code responses for blocking OSV `vulnerable_tools` and shadow tool injection payloads.
  - Added `--redact-secrets` flag to prevent credential leakage in responses.
  - Added `--audit-log` structured JSONL telemetry tracking.
- **v1.2 AST Interprocedural Call-Graph Reachability Engine** (Task 85):
  - Added Python (`.py`) and JS/TS (`.js`/`.ts`) AST call-graph tracing from `@mcp.tool()` / `server.tool()` entrypoints.
  - Added dependency reachability classification (`REACHABLE_FROM_TOOL`, `IMPORTED_ONLY`, `UNREACHABLE`).
  - Integrated into `mcp-vuln audit-transitive` via the `--source-dir` and `--reachable-only` flags.


#### Documentation & Audits (Wave 17)
- **Full Code Review & Audit** (Task 86): Conducted line-by-line code review and empirical verification across Tasks 78-85.
- **v1.2.0 Documentation Sync** (Task 87): Synchronized CLI examples, specification schemas, architectural implementations, and task completion trackers to reflect v1.2.0.
- **Release Pipeline Tracking** (Task 88): Version bumped to `1.2.0`, backfilled `composite_risk_tier` in `mcp_catalog_index.json`, and triggered GitHub Actions CI.

#### Fixed & Enhanced (Wave 15 Web Portal Remediation)
- **Precomputed Composite Risk** (Task 79): Precomputed `highest_cve_severity` and `composite_risk_tier` inside `mcp_catalog_index.json` to prevent frontend default "LOW" risk evaluation.
- **Latest-Version Analytics** (Task 81): Fixed a bug where `versions[0]` was used instead of `versions[-1]`, accurately aggregating latest-version capability surfaces, secrets perimeters, and tools.
- **Config Auditor Enrichment** (Task 80): Upgraded the In-Browser Config Auditor to display CVE/GHSA IDs, severity badges, CVSS scores, and safe-version pin detection.
- **Filter ReferenceError Fix** (Task 78): Resolved a `ReferenceError` during advisory filtering by replacing undefined `server.tools_count` with `advisoryHasVulnerableTools()`.
- **CSS Hygiene & Sub-Tab Resets** (Task 82): Added complete `:root` CSS tokens, added accessible keyboard controls to `.fp-badge`, reset sub-tabs upon version selection, and normalized SVG sparkline `viewBox` coordinates.
- **Automated Test Coverage** (Task 83): Authored invariant testing suite (`tests/test_wave14_portal.py` and `tests/test_analytics.py`) to guard DOM structures and analytics pipelines.


## [1.1.4] - 2026-10-24

### 🌐 Wave 14: Web Security Intelligence, Fingerprint Synergy & Enhanced Analytics

This release delivers the comprehensive web portal styling reconciliation, cryptographic toolset passport integration, multi-dimensional analytics engine, and in-browser client configuration security auditor.

#### Added
- **Interactive In-Browser Config Auditor (`index.html`)**:
  - Embedded zero-install, 100% in-browser memory dropzone supporting Claude Desktop, Cline, Cursor, Zed, and Windsurf configurations.
  - Permissive JSONC comment stripping and regex-free parsing with zero telemetry.
  - In-memory matching against `mcp_catalog_index.json` and `vulnerabilities.json` to compute vulnerable tool mappings and output 1-click copyable remediation diffs.
- **Cryptographic Fingerprints & Complete MCP Primitives UI (`index.html` & `updates.html`)**:
  - Surfaced SHA-256 canonical toolset hashes (`toolset_canonical_hash`) and individual tool hashes with one-click clipboard copy.
  - Full MCP primitives integration: `🔧 Tools`, `📄 Prompts`, and `📦 Resources` counters on directory cards and dedicated sub-tabs in `#server-modal`.
  - Transport protocol indicators (`🖥️ Local Stdio` vs `🌐 Remote SSE Gateway`), required environment variables (`modal-env-vars-container`), and supply chain health flags (`⚠️ Repo 404 / Archived`).
- **Multi-Dimensional Analytics Engine (`analytics.html`)**:
  - **Zero-Day & Remediation Gap**: Quantifies patched vs. unpatched vulnerable servers (32.0% safe patches vs. 68.0% active zero-days with no upstream fix) with actionable containment guidance.
  - **Static Capability Surface**: Analyzes catalog-wide permissions: Filesystem (524), Shell/Exec (322), Network (392), Mutating (890), and Read-Only (1,516).
  - **Tool Shadowing Risk**: Detects collision-prone generic tool names (e.g. `search`, `raw_request`, `send_message`) with multiple divergent canonical implementations.
  - **Secrets Perimeter & Transport Topology**: Visualizes required environment variables and transport protocol distribution.
- **Updates Portal Polish & Historical Velocity (`updates.html`)**:
  - Dual-series SVG historical velocity sparkline tracking server growth and advisory volume across the past 10 releases.
  - Dynamic change-type filter chips (*All Updates*, *🟢 Patched Versions Available*, *🔴 New Security Vulnerabilities*, *🆕 Newly Tracked Servers*) with live count indicators.
  - Toolset evolution diff modal highlighting added (`+`) and removed (`-`) tools and SHA-256 fingerprint transitions.
  - Direct Atom (`data/feed.atom`) and JSON Feed (`data/feed.json`) syndication endpoints.
- **Comprehensive Code Review & Verification Report**:
  - Documented line-by-line verification in `docs/reports/code_review_wave14_portal_and_analytics.md` and registered defects for continuous remediation.

#### Fixed
- **Portal Visual Styling & Badges (`docs/style.css`)**:
  - Resolved missing `.risk-*` and `.advisory-*` CSS class definitions ensuring risk tiers render with proper themed backgrounds and borders.
  - Eliminated redundant `display_name === package_name` duplicated headers across 100% of directory cards.
  - Suppressed empty `.server-tools-row` spacing via CSS `:empty`.
  - Suppressed duplicate `🔴 Vulnerable` badge on updates cards when `🔴 New Security Vulnerability` badge is present.
- **Runtime Async Execution (`docs/updates.js`)**:
  - Converted `init()` to `async` and cleaned up conflict syntax, resolving browser script parse failures.

---

## [1.1.3] - 2026-10-24

### 📦 Automated Catalog & Advisory Sync
- Automated daily sync and security advisory updates.

---

## [1.1.2] - 2026-10-24

### 📦 Release Engineering & Comprehensive Documentation Integration

- **Version Bump**: Bumped package version to `1.1.2`.
- **Master Audit Integration**: Linked `docs/audit/CUMULATIVE_TECHNICAL_AUDIT_REPORT.md` and `docs/audit/CUMULATIVE_COMPETITIVE_GAP_ANALYSIS_AND_ROADMAP.md` into repository documentation, index, and release notes.
- **Specification & Implementation Architecture**: Updated `docs/SPECIFICATION.md` and `docs/IMPLEMENTATION.md` with sections detailing universal multi-client parsing/redaction, runtime supply-chain tamper probers, empirical invariant test suites, and DAG workflow pipelines.
- **Version-Separated Correlation Guide**: Authored `docs/version_correlation.md` specifying SemVer range matching algorithms and per-version advisory isolation.
- **Verification Guarantee**: Validated 100% test pass rate across all 346 tests.

---

## [1.1.1] - 2026-10-24

### 🛡️ Waves 11–13: Full-System Empirical Audit, Competitive Benchmarking & Cumulative Syntheses

This release publishes the comprehensive empirical live-run audit across all 8 core subsystems, completes competitive benchmarking against 10 industry solutions, and delivers the 2 master cumulative synthesis reports.

#### Added
- **Full Empirical Audit Test Suite** (`tests/audit/`):
  - 28 dedicated empirical invariant tests (`test_audit_task59.py` through `test_audit_task66.py`) evaluating 26 core invariants across live environments.
  - Overall test suite expanded to **346 passed, 5 skipped (100% pass rate)**.
- **Cumulative Master Deliverables**:
  - `docs/audit/CUMULATIVE_TECHNICAL_AUDIT_REPORT.md`: Comprehensive synthesis of all 8 empirical subsystem audits; 26 invariants matrix; 15 resolved defects (8 HIGH, 5 MEDIUM, 2 LOW); subsystem scorecards (100% post-patch).
  - `docs/audit/CUMULATIVE_COMPETITIVE_GAP_ANALYSIS_AND_ROADMAP.md`: Grand Unified Competitive Feature Matrix across 10 industry solutions (Verity, Anthropic, Cursor, Smithery, Glama, Snyk, Semgrep, Trivy, OSV, Sigstore); strategic gap register; v1.2–v2.0 architecture blueprints.
- **Competitive Benchmark Reports**:
  - `docs/audit/competitive_verity_anthropic_runtime.md`: Runtime tool interception, AST database query guarding, and inline MCP reverse proxy architecture.
  - `docs/audit/competitive_smithery_glama_registries.md`: Cloud container sandboxing, uptime health telemetry, and composite Server Trust Score formula (`mcp_trust_score`).
  - `docs/audit/competitive_snyk_semgrep_trivy_osv.md`: Interprocedural call-graph reachability analysis, typosquatting & LLM hallucinated package detection, automated PR bot blueprint.
  - `docs/audit/competitive_supply_chain_sbom.md`: Sigstore keyless Cosign signing, SLSA Level 3 build provenance, CycloneDX v1.6 AI BOM mapping, OpenSSF Scorecards API integration.
- **Interactive Terminal Hub Automation**:
  - Added `--json` and `--batch` flags to `mcp-vuln hub` for seamless non-interactive CI/CD execution.
  - Added ANSI escape sequence scrubbing (`sanitize_ansi`) preventing terminal injection (CWE-150).
  - Added SIGINT trap restoring terminal cursor visibility and alternate buffer state.

#### Fixed
- **Ingestion Deduplication**: Fixed range duplication in `OsvDeduplicator._merge_affected()` to collapse redundant open ranges when merging cross-source advisories.
- **Multi-Client Config Parsing**: Added UTF-8 BOM stripping, URL-safe comment stripping, trailing comma tolerance, Windows path normalization, and automated secret token redaction (`***REDACTED***`).
- **Supply Chain Tamper Engine**: Elevated unadvertised shadow tool injection to `CRITICAL` severity with dedicated OWASP MCP SARIF rules (`MCP002`); added description drift tracking (`MCP001`).
- **Behavioral Prober Transport**: Progressive stdout noise filtering in `StdioTransport` discarding initialization debug logs until valid JSON-RPC frames arrive; added child process zombie cleanup.
- **Auto-Fixer Atomicity**: Enforced atomic backup creation (`<config>.bak.<timestamp>`) and atomic writes via tempfile with automated rollback on write failure; enforced monotonic SemVer upgrade targets.
- **Multicore Site Builder**: Enforced `sort_keys=True` in all JSON outputs for bit-for-bit SHA-256 byte determinism across worker counts; caught `BaseException` in process pool future aggregator to isolate worker deaths and log diagnostics to `build_errors.json`.
- **Static Security Portal UI**: Added inline "Retry Fetch" button upon lazy shard network failures (404/500/offline); verified complete DOM XSS immunity via `escapeHtml()`.

---

## [1.1.0] - 2026-10-24

### 🚀 Wave 10: Next-Gen AI Runtime Security & Fingerprint Synergy

This major release introduces universal 9-client auditing, zero-day supply-chain tampering and shadow tool detection, dynamic stdio/SSE behavioral topology server identification, multi-ecosystem polyglot vulnerability correlation, an interactive security command terminal hub, and high-performance multi-core parallel site building.

#### Added
- **Universal 9-AI-Client Auditing & Global Package Discovery** (`mcp-vuln audit`):
  - Automatically audits configurations across 9 AI clients: Claude Desktop, Cursor, VS Code, Zed (`context_servers`), Cline, Windsurf, Continue, LibreChat, and OpenWebUI.
  - Automatically discovers and audits globally installed MCP tools (`npm -g` and `npx` cache).
  - New CLI flags: `--all-clients`, `--client <name>`, `--global`, `--custom-config <path>`.
- **Zero-Day Supply-Chain Tamper & Shadow Tool Drift Detection** (`mcp-vuln audit --verify-signatures`):
  - Dynamic canonical hashing (`toolset_canonical_hash`) comparing live runtime tools and parameters against baseline passport signatures.
  - Flags unadvertised/injected shadow tools (`MCP002`) and schema parameter tampering (`MCP001`) with SARIF v2.1.0 annotations.
  - Added `--strict-integrity` flag to enforce zero drift tolerance.
- **Dynamic Behavioral Topology Prober & Server Identification** (`mcp-vuln identify`):
  - Probes unlabelled, custom, or wrapped MCP server processes over stdio and SSE.
  - Calculates topological Jaccard similarity across 5,533 server passports to identify the true underlying package and unmask hidden CVEs.
- **Polyglot Vulnerability Correlation Engine**:
  - Expanded coverage across Rust (`crates.io` / `RUSTSEC`), Go (`GO-*`), Java/Kotlin (Maven / `GHSA-java`), and zero-pull Docker Hub container image CVE feeds.
  - Emits native package manager remediation upgrade commands (`cargo update`, `go get`, `mvn versions:use-latest-releases`, `docker pull`).
- **Multi-Client Config Auto-Fixer & Interactive Security Hub** (`mcp-vuln hub`, `mcp-vuln fix`):
  - `mcp-vuln hub`: Interactive emoji-driven terminal console for 1-click universal audits, supply-chain verification, interactive CVE timelines, and side-by-side config remediation diff previews.
  - `mcp-vuln fix`: Automated remediation across all 9 clients rewriting native formats with atomic timestamped backups (`<config>.bak.<timestamp>`) and `--dry-run` unified diff previews.
- **Web Security Explorer UI Parity** (`docs/`):
  - Interactive expandable tool chips (`+N more` / `Show less ▴`) with inline DOM expansion and keyboard accessibility (`Enter`/`Space`).
  - Styled `.no-tools-badge` for zero-tool servers eliminating visual card body voids.
  - Added `#filterToolsOnly` multi-facet filter checkbox to filter out pure gateways.
- **High-Performance Multi-Core Parallel Site Builder** (`mcp-vuln site-build`):
  - Two-tier content-addressable SHA-256 cache (`TwoTierVulnerabilityCache`): Tier 1 in-memory LRU + Tier 2 SHA-256 disk cache keyed by `(passport_canonical_hash, osv_index_hash)`.
  - Multi-process parallel batch chunking (`ProcessPoolExecutor`) across CPU cores (`--workers`) with bit-for-bit determinism and sort order parity across all 32 shard files.
- **PyPI Release Publishing & Upstream Cross-Repo Dispatch Pipeline**:
  - Ingests `mcp-fingerprints>=1.0.17` with multi-tier snapshot loading (`~/.cache/mcp-fingerprints/passports.json.gz`).
  - Gated reactive cross-repo GitHub Actions workflow (`cross_repo_sync.yml`) triggered by `upstream_fingerprints_updated` events.

#### Changed
- Consolidated structural fingerprint models to import directly from `mcp_fingerprints.models` (`ServerPackageSpec`, `VersionFingerprint`, `ToolContractSignature`), eliminating redundant definitions.
- Optimized test runner suite to 323 test cases (318 passing, 5 skipped) with complete acceptance invariant coverage.

---

## [1.0.10] - 2026-10-24
### Changed
- Monotonic sync state preservation and periodic OSV vulnerability refresh.

## [1.0.7] - 2026-10-17
### Added
- GitHub Pages live portal feed and multi-version remediation switcher.
