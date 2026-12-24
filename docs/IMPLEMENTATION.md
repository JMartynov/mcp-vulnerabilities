# Implementation Architecture

This document describes the end-to-end architecture and implementation details for the MCP Vulnerability Advisory Database.

## 1. Multi-Registry Discovery (`mcp_vulnerabilities.discovery`)

The discovery module is responsible for identifying components and packages to monitor across various ecosystems (npm, PyPI, Go, etc.). It resolves metadata from these registries to build a comprehensive list of targets for vulnerability ingestion. The module provides the functionality to resolve package versions and track potential state changes needed by the ingestion pipeline.

## 2. Multi-Source Ingestion & Normalization Pipeline (`mcp_vulnerabilities.pipeline`)

The ingestion pipeline (`mcp_vulnerabilities.pipeline`) handles the automated extraction and parsing of security advisories from various external sources:

- **CVE List V5 (CVEListV5)**: Consumes official CVE JSON 5.0 records.
- **GitHub Security Advisories (GHSA)**: Integrates with GitHub's GraphQL/REST APIs to retrieve the latest advisories.
- **OSV.dev**: Unified database fetcher for open-source vulnerability records.
- **NVD**: Enriches base vulnerability records with metrics and CVSS scores.

Advisories from these divergent sources are standardized and normalized into the unified OSV 1.6 compliant schema defined in the [Specification](SPECIFICATION.md). The pipeline is responsible for merging overlapping ranges and partitioning records logically by ecosystem and repository.

## 3. State Machines (`SyncStateManager` and `McpCatalogState`)

To orchestrate the ingestion workflow efficiently, the system utilizes state management abstractions:

- **`SyncStateManager`**: Manages the life cycle of synchronization jobs, ensuring that the pipeline performs incremental fetches using appropriate checkpoints (e.g., `since` timestamps or Git commit SHAs).
- **`McpCatalogState`**: Persists the ongoing synchronization metadata within `data/mcp_catalog_state.json`. It tracks previously observed semvers and records the checkpoint data (like `last_sync_timestamp` and `last_commit_sha`) required to perform incremental synchronization in subsequent runs.

These components ensure idempotency, prevent redundant network calls, and maintain a historical search index.

## 4. Acceptance Test Suite Guide (`tests/test_acceptance_*.py`)

The acceptance tests are designed to validate the end-to-end functionality of the vulnerability ingestion pipeline against realistic scenarios.

### Execution

To run the full acceptance test suite, invoke pytest on the targeted pattern:

```bash
uv run pytest -v tests/test_acceptance_*.py
```

### Scope

The acceptance test suite includes:
- **Repository Processing**: Tests the ability of the pipeline to discover and pull correctly from defined real repositories (`test_acceptance_real_repositories.py`).
- **Data Integrity Validation**: Ensures that OSV 1.6 formatting is applied uniformly.
- **State Preservation**: Verifies that state parameters (checkpoint timestamps and commit SHAs) are consistently updated following a successful run.

Developers are encouraged to execute this suite prior to opening PRs to guarantee the integrity of the data processing pipelines.

---

## 5. Multi-Server Tool Conflict Detection, Automated Resolver & Client Config Exporters

To mitigate tool shadowing, parameter hijacking, and prompt injection attacks in multi-server client configurations, `mcp_vulnerabilities.audit` provides:

### 5.1 Multi-Server Conflict Detector (`mcp_vulnerabilities.audit.conflict_detector`)
- **Ingestion**: Evaluates Claude Desktop (`mcpServers`), Zed (`context_servers`), Cursor, and Cline configuration files.
- **AST Matching**: Resolves configured servers against passport tool registries to index all exposed tools by canonical hash and parameter schema.
- **Collision Flagging**: Flags when multiple servers expose identical tool names, identifying whether signatures are `IDENTICAL` (same hash) or `DIVERGENT` (parameter mismatch or conflicting descriptions).
- **Risk Assessment**: Flags `has_critical_conflicts` if any colliding tool carries `critical` or `high` capability risk (e.g., arbitrary command execution or filesystem modification).

### 5.2 Automated Conflict Resolver (`mcp_vulnerabilities.audit.conflict_resolver`)
Implements automated configuration rewriting under three distinct strategies:
- `prefix`: Namespaces conflicting tools via environment variables (`MCP_PREFIX_<TOOL>=<server>__`) and server argument prefixes (`--prefix=<server>__`).
- `priority`: Preserves the tool on the preferred primary server while adding the tool to `disabledTools` on shadowing servers.
- `report`: Audits without modifying files, generating human-readable and machine-actionable collision diagnostics.

### 5.3 Client Configuration Exporters (`mcp_vulnerabilities.audit.config_exporter`)
Provides modular client configuration generation and JSONC patching for:
- **Claude Desktop** (`ClaudeExporter`, root key `mcpServers`)
- **Cursor** (`CursorExporter`, root key `mcpServers`)
- **Cline** (`ClineExporter`, root key `mcpServers`)
- **Zed** (`ZedExporter`, root key `context_servers` with `{command: {path, args}}` schema)
- **Windsurf** (`WindsurfExporter`, root key `mcpServers`)
- **Docker** (`DockerExporter`, containerized execution with `--network none`)
- Preserves user comments in existing configuration files using delimiter-safe `patch_jsonc()`.

### 5.4 SARIF v2.1.0 Collision Rules (`SarifReporter.generate_collision_sarif`)
Emits OASIS SARIF v2.1.0 reports for GitHub Code Scanning with specialized structural rules:
- `MCP-STRUCTURAL-COLLISION-CRITICAL` (`level: error`)
- `MCP-STRUCTURAL-COLLISION-HIGH` (`level: error`)
- `MCP-STRUCTURAL-COLLISION-MEDIUM` (`level: warning`)
- `MCP-STRUCTURAL-COLLISION-LOW` (`level: note`)

## 6. Version-Separated Vulnerability Correlation Engine & Unified Security Catalog

### 6.1 Vulnerability Correlation Architecture (`mcp_vulnerabilities.fingerprints.correlator`)
`VulnerabilityCorrelator` maps upstream structural server passports against OSV vulnerability advisories:
- Normalizes package names across ecosystems (`PyPI`, `npm`, `golang`, `generic`).
- Compares discrete version strings against OSV `affected[].ranges` via `VulnerabilityMatcher._is_version_in_ranges()`.
- Produces `CorrelatedTimeline` and `VersionVulnerabilityState` capturing discrete vulnerability status per version.

### 6.2 Unified MCP Security Catalog (`mcp_vulnerabilities.catalog.build_unified_mcp_security_catalog`)
`build_unified_mcp_security_catalog(passports_path, vulnerabilities_dir)` creates a unified security catalog:
- Constructs `UnifiedMcpSecurityRecord` for every passport package and synthesizes milestones for advisory-only packages.
- Strictly separates vulnerability advisories into per-version `VersionSecurityRecord.advisories` (non-affected versions have `is_vulnerable=False`).
- Computes `recommended_safe_version` identifying the latest available release without known CVEs.
- Evaluates individual tools with capability risk classifier and security commentary into `ToolSecurityAssessment`.
- Structural models support rich schemas: `ParameterMetadata`, `ResourceSignature`, `PromptSignature`, `ToolContractSignature`, `VersionFingerprint`, and `ServerPackageSpec`.

### 6.3 CLI Tooling Extensions
- `mcp-vuln timeline <server> [--target-version <v>]`: Terminal display of release security timeline.
- `mcp-vuln correlate [--output <file>]`: Batch correlation export of all passports against advisories.
- `mcp-vuln resolve-config <file> [--strategy prefix|priority|report]`: Automated client configuration collision resolver.
- `mcp-vuln export-config <package> [--client claude|cursor|cline|zed|windsurf|docker]`: Client config exporter pinned to safe versions.

## 7. Dual Upstream Data Architecture & Automated Release Pipeline

`mcp-vulnerabilities` is dependent on two distinct upstream data sources:
1. **External OSV/NVD/CVE Security Advisories**: Stored in `data/vulnerabilities/`.
2. **Upstream MCP Server Passports**: Fingerprints and tool schemas fetched from `mcp-fingerprints` (`data/passports.json.gz`).

To maintain real-time correlation and data integrity, `mcp-vulnerabilities` triggers an immediate downstream sync via `repository_dispatch` (`upstream_fingerprints_updated`) whenever `mcp-fingerprints` publishes a new release. This cross-repo workflow pulls the updated `passports.json.gz`, runs correlation against existing CVEs, bumps the release version, and publishes to PyPI automatically.

### 7.1 Automated Delta Detection (`mcp_vulnerabilities.delta_detector.DeltaDetector`)
`DeltaDetector` inspects differences between existing and incoming security advisory collections to trigger releases only when substantive changes occur:
- Detects new CVE/GHSA advisory IDs.
- Tracks modifications in affected SemVer ranges (`type`, `introduced`, `fixed`, `limit`).
- Identifies risk assessment updates (CVSS v3/v4 score adjustments).

### 7.2 Semantic Version Bumper (`scripts/bump_version.py`)
Provides standalone CLI and importable functions to bump versions cleanly:
- Supports `--dry-run`, `--apply`, and `--part patch|minor|major`.
- Synchronizes `pyproject.toml` (`version = "X.Y.Z"`) and `src/mcp_vulnerabilities/__init__.py` (`__version__ = "X.Y.Z"`).
- Default `--dry-run` calculates and outputs the next semantic version.

### 7.3 Reusable PyPI Release Workflow (`.github/workflows/release.yaml`)
Configured with `workflow_call:` trigger and `skip-existing: true` allowing invocation directly from `daily_sync.yml` upon delta confirmation:
- Standard OIDC trusted publishing to PyPI (`id-token: write`).
- Skips re-upload errors if a package version already exists.

## 8. Version-Aware Unified Static Site Builder & Sharded Datasets (`mcp_vulnerabilities.site_builder`)

### 8.1 Unified Static Data Architecture
The static site builder compiles high-performance assets for browser client consumption without requiring backend runtime servers:
- **`docs/data/mcp_catalog_index.json`**: Compact, fast-loading search index covering all 5,050+ known MCP servers. Contains server identity, ecosystem, repository links, static capability risk tier, composite risk tier, version vulnerability counts, recommended safe version, toolset canonical hash, primitive counts (`tools_count`, `prompts_count`, `resources_count`), transport type, required environment variables, security summary comments, tool preview samples, and shard references (`shard_id`, `shard_file`).
- **`docs/data/shards/shard_<00..1f>.json`**: 32 deterministic hex-partitioned JSON files (hashed by `sha256(ecosystem:package_name) % 32`). Each shard contains full deep-dive records (`UnifiedMcpSecurityRecord`) including discrete version histories (`versions[]`), isolated vulnerability advisories per version, toolset canonical hashes, prompt and resource signatures with parameter schemas, tool capability risk scores and security comments, transport protocol annotations, and required environment variables.
- **`docs/data/vulnerabilities.json`**: Complete OSV-compliant database of security advisories with database-specific MCP extensions (`vulnerable_tools`, `owasp_mcp_category`, `remediation_guidance`).
- **`docs/data/analytics.json`**: Multi-dimensional analytics payload pre-computed during site compilation:
  - **Zero-Day & Remediation Gap**: `total_vulnerable_servers`, `patched_remediable_count`, `zero_day_unpatched_count`, and percentage allocations.
  - **Static Capability Surface**: Static permission frequencies (`filesystem`, `shell_exec`, `network_egress`, `mutating`, `read_only`).
  - **Tool Shadowing Risk**: Identification of collision-prone generic tool names with divergent implementation hash counts.
  - **Secrets Perimeter & Transport Topology**: Distribution of required environment variables and server transport protocols.
  - **OWASP MCP Category & Ecosystem Distributions**: Vulnerability frequencies across OWASP MCP Top 10 categories.
- **`docs/data/feed.atom` & `docs/data/feed.json`**: Real-time syndication feeds capturing newly published security advisories and patched MCP server releases.

### 8.2 In-Browser Client Configuration Auditor (`Audit My MCP Setup`)
Embedded within `docs/index.html` (Tab 3) and executed via `docs/app.js`:
- **100% Client-Side Privacy**: Runs completely in browser memory with zero network telemetry or tracking.
- **Multi-Client Ingestion**: Drag-and-drop or clipboard paste supporting Claude Desktop (`mcpServers`), Cline (`mcpServers`), Cursor (`mcpServers`), Zed (`context_servers`), and Windsurf.
- **Permissive JSONC Normalizer**: Strips single-line (`//`) and multi-line (`/* */`) comments, BOM headers, and trailing commas.
- **Package Extraction Engine**: Normalizes package names, ecosystems, and SemVer pins across npm, uvx, and pipx command invocations.
- **In-Memory Vulnerability Matching**: Cross-matches installed servers against `catalogIndex` and advisory records, identifying vulnerable tools and generating one-click copyable remediation configurations.

### 8.3 Release Updates & Historical Velocity Sparkline (`docs/updates.html`)
Dedicated delta feed portal rendering release-by-release changes:
- **Historical Release Timeline**: Dropdown switcher across historical sync releases (v1.1.3 through v1.0.0).
- **Dual-Series SVG Sparkline**: Responsive trend chart rendering advisory volumes and server counts over the past 10 releases.
- **Dynamic Change-Type Filter Chips**: Instant client-side filtering by change category (*All Updates*, *🟢 Patched Versions Available*, *🔴 New Security Vulnerabilities*, *🆕 Newly Tracked Servers*).
- **Toolset Evolution Diff**: Side-by-side modal visualization of added (`+`) and removed (`-`) tools, parameter changes, and SHA-256 fingerprint transitions.

### 8.4 Execution and Testing
- Run module: `.venv/bin/python -m mcp_server_registry.site_builder`
- Unit and acceptance tests: `tests/test_site_builder_unified.py`

---

## 9. Universal Multi-Client Config Discovery, Parsing & Safe Migration

The `mcp_vulnerabilities.audit` subsystem provides complete coverage across modern AI coding assistants and desktop environments to detect and remediate vulnerabilities in client configurations:

### 9.1 Multi-Client Support (24 Supported Clients)
The discovery and parser engine (`UniversalClientConfigScanner.SUPPORTED_CLIENTS`) automatically detects configuration files across macOS, Linux, and Windows for **24** AI clients. Bare `mcp-vuln audit` scans the **15** standard OS-parity client config paths (`ClientConfigParser.get_standard_config_paths()`); `--all-clients` (and `mcp-vuln fix --all-clients`) covers all **24**.

**15 Core OS-Parity Clients** (scanned by default):

1. **Claude Desktop** (`claude_desktop`): `~/Library/Application Support/Claude/claude_desktop_config.json`, `~/.config/claude-desktop/config.json`, `~/.config/Claude/claude_desktop_config.json` (`%APPDATA%\Claude\claude_desktop_config.json` on Windows) (`mcpServers`)
2. **Claude Code** (`claude_code`): `~/.claude.json`, `.mcp.json` (`mcpServers`, `projects.<project>.mcpServers`)
3. **Cursor** (`cursor`): `~/.cursor/mcp.json`, `.cursor/mcp.json` (`mcpServers`)
4. **Windsurf** (`windsurf`): `~/.codeium/windsurf/mcp_config.json` (`mcpServers`)
5. **Zed** (`zed`): `~/.config/zed/settings.json`, `~/Library/Application Support/Zed/settings.json` (`%LOCALAPPDATA%\Zed\settings.json` on Windows; `context_servers` with `{command: {path, args}}` schema)
6. **Cline** (`cline`): `globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` (`mcpServers`)
7. **Roo Code** (`roo_code`): `globalStorage/rooveterinaryinc.roo-cline/settings/cline_mcp_settings.json` (`mcpServers`)
8. **Goose** (`goose`): `~/.config/goose/config.yaml` (`%LOCALAPPDATA%\goose\config.yaml` on Windows; `extensions`)
9. **Continue** (`continue`): `~/.continue/config.json` (`experimental.modelContextProtocolServers`)
10. **JetBrains Junie** (`jetbrains_junie`): `.idea/mcp.json`, `~/.idea/mcp.json`, `~/Library/Application Support/JetBrains/Junie/mcp.json`
11. **VS Code** (`vscode`): `globalStorage/github.copilot/mcp.json`, `.vscode/mcp.json`, `~/.vscode/mcp.json`
12. **Antigravity** (`antigravity`): `~/.gemini/config/mcp_config.json`, `~/.gemini/antigravity/mcp_config.json`
13. **OpenHands** (`openhands`): `~/.openhands/mcp.json` (`mcp.servers`), `~/.openhands/config.toml`
14. **Trae** (`trae`): `~/.trae/mcp.json`
15. **LM Studio** (`lm_studio`): `~/.lmstudio/mcp.json`, `~/.cache/lm-studio/mcp/config.json`

**9 Additional Clients** (included via `--all-clients` / `UniversalClientConfigScanner.SUPPORTED_CLIENTS`):

16. **LibreChat** (`librechat`): `librechat.yaml`, `~/.librechat/librechat.yaml`
17. **Open WebUI** (`openwebui`): `openwebui_mcp.json`, `~/.openwebui/config.json`
18. **Copilot CLI** (`copilot_cli`): `~/.github/copilot-cli/mcp.json`, `~/.config/github-copilot/mcp.json`
19. **TypingMind** (`typingmind`): `~/Library/Application Support/TypingMind/mcp.json`, `~/.config/typingmind/mcp.json`
20. **Chatbox** (`chatbox`): `~/Library/Application Support/chatbox/mcp.json`, `~/.config/chatbox/mcp.json`
21. **Bolt** (`bolt`): `~/.bolt/mcp.json`
22. **Jan** (`jan`): `~/Library/Application Support/jan/mcp.json`, `~/.config/jan/mcp.json`, `~/jan/mcp.json`
23. **Enso** (`enso`): `~/.enso/mcp.json`
24. **Sourcegraph Cody** (`sourcegraph_cody`): `globalStorage/sourcegraph.cody-ai/mcp.json`

### 9.2 Resilient JSONC & Encoding Engine (`parsers.py`)
- **Byte Order Mark (BOM) Stripping**: Automatically strips UTF-8, UTF-16 LE, and UTF-16 BE BOMs prior to tokenization.
- **URL-Safe Comment Stripping**: Removes `//` single-line and `/* ... */` multi-line comments without mangling URLs (e.g. `http://` or `https://`).
- **Trailing Comma & Whitespace Tolerance**: Cleans trailing commas in objects and arrays to ensure valid JSON deserialization.
- **Secret Redaction**: Masks high-entropy authorization tokens, Bearer headers, and API keys (e.g. matching `sk-`, `ghp_`, `AKIA`, or JWT patterns) when exporting configurations or printing diagnostics.

### 9.3 Safe Fixer & Atomic Migration Engine (`fixer.py`)
- **Native Schema Preservation**: Edits client configurations while retaining target-specific key structures (e.g. Zed's nested `command` map vs. standard `command`/`args` lists).
- **Atomic Backup Creation**: Automatically generates timestamped backups (`<path>.bak.<timestamp>`) prior to modifying configuration files.
- **Transactional Writes**: Writes updates to a temporary sibling file (`.<filename>.tmp`) and executes an atomic POSIX filesystem rename (`os.replace`).
- **Write Failure Rollback**: Restores original state from backup if any I/O exception occurs during the update process.
- **Monotonic SemVer Enforcement**: Prevents downgrades during automated patching, ensuring recommended versions are strictly greater than installed versions.

---

## 10. Supply Chain Tampering & Dynamic Schema Drift Prober

To defend against supply chain hijacking and dynamic prompt injection attacks, `mcp-vulnerabilities` provides runtime inspection modules:

### 10.1 Supply Chain Tamper Detector (`mcp_vulnerabilities.audit.tamper`)
- **Runtime Signature Drift**: Compares tool signatures advertised at runtime against static baseline passports in `data/passports.json.gz`.
- **Shadow Tool Injection Detection**: Flags any unadvertised tool dynamically registered by an MCP server as a `CRITICAL` severity vulnerability.
- **Parameter & Docstring Hijacking**: Detects mutated descriptions, inserted hidden system prompt injections, or added parameters that deviate from upstream passports.
- **Severity Scoring**: Computes aggregate tamper severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) with detailed structural diffs.

### 10.2 Behavioral Topology Prober (`mcp_vulnerabilities.audit.prober`)
- **STDIO Noise Filtering**: Isolates JSON-RPC messages on standard I/O by parsing only newline-delimited JSON objects, ignoring unstructured pre-initialization stderr/stdout logs from runtimes (e.g. Python warnings, Node deprecations).
- **Socket Disconnect Resilience**: Detects abrupt transport closes or socket timeouts during capability handshake and reports clean diagnostic errors without crashing.
- **Child Process Lifecycle Protection**: Wraps launched subprocesses with strict timeout guards and signal escalation (`SIGTERM` followed by `SIGKILL` and process tree cleanup), preventing orphan zombie processes.

---

## 11. Interactive Terminal Security Hub (`mcp_vulnerabilities.audit.hub`)

The Terminal Security Hub provides an interactive terminal interface (`mcp-vuln hub`) for reviewing multi-client security posture:
- **Alternate Screen Buffer**: Uses ANSI alternate screen buffer mode to preserve shell history.
- **Graceful SIGINT Handling**: Catches terminal interrupts (`Ctrl+C`) and cleanly restores cursor visibility and terminal modes.
- **Unified Diff Preview**: Displays colorized unified diff previews before applying safe version patches to configuration files.
- **CWE-150 ANSI Sanitization**: Strips escape sequences from external advisory text and repository names to prevent terminal injection attacks.
- **Headless Fallback**: Automatically degrades to non-interactive batch reporting when standard input is not a TTY (e.g. in CI/CD pipelines).

---

## 12. Empirical Invariant Testing Framework & DAG Orchestration Engine

To ensure verified reliability across all core components, the codebase includes empirical invariant test suites and DAG workflow automation:

### 12.1 26 Empirical Invariant Test Matrix (`tests/audit/`)
The suite validates system behavior across 8 critical subsystems:
- `test_audit_task59.py`: OSV 1.6 range integrity, deduplicator range collapsing, and mid-batch recovery.
- `test_audit_task60.py`: Universal client discovery (originally authored for 9 environments; client coverage now expanded to 24 supported clients in `UniversalClientConfigScanner.SUPPORTED_CLIENTS`), BOM stripping, URL-safe comment removal, trailing comma tolerance, secret masking.
- `test_audit_task61.py`: Runtime signature drift, shadow tool injection, docstring prompt injection, parameter schema tampering.
- `test_audit_task62.py`: STDIO noise filtering, socket disconnect resilience, child process zombie cleanup.
- `test_audit_task63.py`: Polyglot schema preservation, atomic backups, transactional rollback, monotonic SemVer resolution.
- `test_audit_task64.py`: Headless fallback, unified diff preview, SIGINT terminal restoration, CWE-150 ANSI sanitization.
- `test_audit_task65.py`: Bit-for-bit SHA-256 byte equality across worker counts (1, 2, 4, 8), non-fatal worker crash isolation, content-addressed caching.
- `test_audit_task66.py`: "Only Servers with Tools" filter parity, zero-tool badge rendering, DOM XSS immunity, shard network retry button.

### 12.2 DAG Workflow Orchestration (`docs/audit/audit_and_benchmark_dag.yml`)
- Encodes the 14-task audit and benchmarking pipeline as a Directed Acyclic Graph.
- Supports topological sorting, parallel wave execution, and conditional execution policies (`on_success`, `on_failure`, `always`).

---

## 13. Competitive Benchmarking & Cumulative Synthesis Pipeline

The system incorporates rigorous competitive benchmarking against 10 leading industry solutions across four functional categories:
1. **Runtime MCP Guardians**: Verity (MCP Database Guard/Oracle), Anthropic Inspector SDK, Cursor Sandbox.
2. **Registry & Ecosystem Telemetry**: Smithery.ai, Glama.ai.
3. **Vulnerability Scanners**: Snyk, Semgrep, Trivy, OSV.dev.
4. **Supply Chain Security**: Sigstore/Cosign, SLSA Level 3, CycloneDX v1.6.

### 13.1 Master Deliverables
- **`docs/audit/CUMULATIVE_TECHNICAL_AUDIT_REPORT.md`**: Synthesis of all 8 empirical audits, 26 invariant verifications, and catalog of resolved defects.
- **`docs/audit/CUMULATIVE_COMPETITIVE_GAP_ANALYSIS_AND_ROADMAP.md`**: Grand Unified Feature Matrix across 10 products, strategic gap analysis, and architectural blueprints for v1.2–v2.0 (Inline Reverse Proxy, AST Call-Graph Reachability, Sigstore Keyless Attestation, Composite Trust Scoring).



---

## 14. Inline MCP Reverse Proxy Interceptor (`src/mcp_vulnerabilities/proxy/`)

The inline proxy provides a runtime bidirectional JSON-RPC firewall over `stdio`. It intercepts `tools/list` and `tools/call` JSON-RPC messages and blocks requests matching OSV `vulnerable_tools` or shadow tool signatures.
- **`policy.py` (`ProxyPolicyEngine`, `PolicyDecision`)**: Evaluates JSON-RPC requests against active blocklists (e.g. `--block-severity HIGH`).
- **`interceptor.py` (`McpStdioProxy`)**: Transparently proxies `stdin`/`stdout` streams between the MCP host and child server, overriding blocked requests with `-32001` error codes and writing structured JSONL telemetry.
- **Data Sanitization**: Automatically redacts environment variables or leaked credentials from JSON-RPC responses when `--redact-secrets` is enabled.

---

## 15. AST Interprocedural Call-Graph Reachability Engine (`src/mcp_vulnerabilities/analyzers/reachability/`)

This engine performs static reachability analysis to reduce false positives in vulnerability scans by determining if a vulnerable dependency is actually used in the execution path of an MCP tool.
- **`call_graph.py` (`AstReachabilityAnalyzer`, `DependencyReachability`, `ReachabilityReport`)**: Parses Python (`.py`) and JS/TS (`.js`/`.ts`) source trees using AST parsing to trace execution multi-hop call graphs starting from `@mcp.tool()` or `server.tool()` decorators.
- **Classification Output**: Returns `REACHABLE_FROM_TOOL`, `IMPORTED_ONLY`, or `UNREACHABLE` which is consumed by the `TransitiveDependencyAuditor`.

---

## 16. Web Portal Analytics & Latest-Version Extraction Pipeline (Wave 15)

The Wave 15 implementation introduced advanced preprocessing steps in the high-performance site builder (`src/mcp_vulnerabilities/site_builder.py`) and client-side logic (`docs/app.js`):
- **Precomputed Risk Metrics**: The builder precomputes `highest_cve_severity` and `composite_risk_tier` and injects them into the root of each catalog item in `mcp_catalog_index.json`, reducing client-side compute overhead.
- **Latest-Version Extraction**: Capability extraction, required environment variables, and `tools` lists are dynamically extracted from the latest representative version (`versions[-1]`) to ensure the portal displays up-to-date attack surfaces.
- **In-Browser Config Auditor Enrichment**: Cross-references parsed configurations against preloaded `allAdvisories` to append CVE/GHSA IDs, severity badges, CVSS scores, and safe-version pin detection in the UI.

---

## 17. Attestation Subsystem (Wave 19)

The Attestation Subsystem (`src/mcp_vulnerabilities/attestation/`) secures the supply chain pipeline by generating and verifying cryptographic guarantees for distributed databases.
- **`manifest.py`**: Computes deterministic SHA-256 hashes of the `vulnerabilities.json.gz` catalog and builds the `CATALOG_MANIFEST.json`.
- **`verifier.py`**: Interacts with the Sigstore ecosystem, loading Cosign verification bundles to attest that the payload signature matches the GitHub Actions OIDC identity representing the authoritative repository.

---

## 18. Typosquatting Analyzer Subsystem (Wave 19)

The Typosquatting Analyzer (`src/mcp_vulnerabilities/analyzers/typosquat/`) detects active supply chain threats attempting to spoof authentic MCP servers.
- **`detector.py`**: Implements specialized string distance algorithms (Damerau-Levenshtein) and evaluates semantic affixes.
- **`corpus.py`**: Generates the authentic baseline from `mcp_catalog_index.json`, building lookup tries for rapid distance matching.
- **Remediation**: Recommends fixes and allows in-place client configuration correction when invoked with `--fix`.

---

## 19. PR Remediation Bot Subsystem (Wave 19)

The Automated PR Remediation Bot (`src/mcp_vulnerabilities/bot/`) enables continuous configuration security in GitOps workflows.
- **`scanner.py`**: Traverses project repositories while respecting `.gitignore` rules, locating `claude_desktop_config.json`, `cline_mcp_settings.json`, and other supported AI configurations.
- **`pr_builder.py`**: Orchestrates the automated creation of branches (e.g., `mcp-vuln/fix-server-postgres`), constructs side-by-side config patch diffs, and synthesizes Markdown pull request bodies summarizing the mitigated CVEs.

---

## 20. Wave 18 Web View & Portal Intelligence Implementation

The Wave 18 UI/UX and data engine architectural enhancements improved vulnerability insights and client-side remediation:
- **`site_builder.py` / `docs/data/`**: Enhanced generation of `passports.json.gz`, extracting runtime transport schemas (`streamable-http`, `sse`) and API keys directly into `mcp_catalog_index.json` and `analytics.json`.
- **`docs/index.html` / `docs/style.css`**: Upgraded UI frameworks with interactive modal panels for **Endpoints & Schema** and arbitrary two-version semantic diffs.
- **`docs/app.js`**: Introduced deep-linking via query parameters (`?q=`, `?server=`, `?tab=`), interactive drill-down filter state propagation from the analytics dashboard, and "Download Fixed Config" logic.
- **`updates_builder.py` / `docs/updates.js`**: Refined chronological semantic version array sorting and absolute release-over-release delta calculation for accurate historical sparklines.


## 21. Daemon & Bridge Architecture (`monitor.py`, `bridge.py`)

### 21.1 Double-Fork Daemonization
The `monitor` subcommand daemonizes itself using the standard POSIX double-fork mechanism:
1. Forks the parent process and exits the parent to return control to the shell.
2. Calls `setsid()` to create a new session and detach from the controlling terminal.
3. Forks a second time to ensure the daemon can never reacquire a terminal.
4. Changes the working directory to `/` and redirects `stdin`, `stdout`, and `stderr` to `/dev/null` (or a log file).
5. Implements file locking (`/var/run/mcp-vuln.pid` or `~/.mcp-vuln/monitor.pid`) to ensure singleton execution.

### 21.2 Localhost Web Bridge
The `bridge` command runs a localized HTTP/WebSocket service binding strictly to `127.0.0.1`.
- **CORS Protection**: Enforces strict origin isolation (`--cors-origins`), ensuring only the user's browser running the local UI can issue requests.
- **CSRF Tokens**: Employs short-lived session tokens generated during daemon startup to prevent cross-site request forgery.

## 22. Curses Split-Pane TUI Cockpit (`tui.py`)
The `tui` subcommand provides a non-blocking terminal user interface:
- **Split-Pane Rendering**: Uses the `curses` library to divide the terminal into an interactive directory tree (left) and an advisory detail pane (right).
- **Responsive Resize Handling**: Gracefully handles `SIGWINCH` events to recompute layout geometry without crashing or corrupting the buffer.
- **Keyboard Shortcuts**: Arrow keys for navigation, `Enter` to expand/collapse directories, `q` to quit, and `s` to trigger an on-demand scan.

## 23. Zero-Trust Sandboxed Probing Engine (`sandbox_prober.py`)
The `probe-safe` subcommand safely evaluates unknown MCP servers:
- **Container Isolation**: Dispatches probes into ephemeral Docker/Podman containers (`--network=none` for total egress blocking).
- **Canary Tokens**: Injects synthetic environment variables (e.g. fake AWS keys) to detect credential exfiltration attempts during initialization.
- **Egress Control**: When `--network=bridge` is used, runs with strict IP tables limiting outbound connections to explicitly approved package registries.

## 24. Reverse Proxy Interception Architecture (`mcp_vulnerabilities.proxy`)
The `proxy` command intercepts and inspects JSON-RPC payloads in transit:
- Parses `stdin` to validate incoming requests (`tools/call`, `prompts/get`).
- Evaluates against an active security policy before writing to the child process.
- Modifies responses on `stdout`, implementing data masking (`--redact-secrets`).
