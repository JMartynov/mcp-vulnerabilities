# Task Board — `mcp-vulnerabilities`

**Last Verified:** 2026-12-29  
**Git `HEAD`:** `e9f82b39` (`chore(release): v1.8.34 - harden vulnerability extraction, fusion, and delta detection`)  
**Latest Tag / Version:** `v1.8.38` (`pyproject.toml` & `src/mcp_vulnerabilities/__init__.py` match)  
**Detailed Task Catalog:** [docs/tasks/README.md](docs/tasks/README.md)  
**GitHub Project Board:** [Project #4](https://github.com/users/JMartynov/projects/4)

---

## Verified Snapshot & Gates

| Metric / Gate | Status | Observed Result |
| :--- | :---: | :--- |
| **Package version** (`release_bump.py --check`) | ✅ | `1.8.38` (`pyproject.toml` & `__init__.py` match) |
| **Advisories** (`data/vulnerabilities/`) | ✅ | `953` canonical advisory `.json` files (deduplicated from `1,045`) |
| **Snapshot** (`vulnerabilities.json.gz`) | ✅ | Rebuilt & published in `v1.8.38` |
| **`ruff check src/`** | ✅ | `All checks passed!` |
| **`cli validate --dir data/vulnerabilities`** | ✅ | `953 valid, 0 invalid advisories.` |
| **Full test suite** (`pytest -q tests/`) | ✅ | `1062 passed, 3 skipped` (`0` failed) |
| **`CHANGELOG.md` latest entry** | ✅ | `[1.8.38] - 2026-12-29` |

---

## Active & Recent Wave Summary

- **Waves 00–28 (Tasks 00-A–154):** `Done` (Waves 22, 24, 25, 26, and 28 updated from stale `Ready`/`In Progress` to `Done`).
- **Wave 29 (Tasks 157–173):**
  - `Done`: **157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173** *(Task 158: `atomic_save_json()` present in renamed paths `catalog.py`, `state.py`, `audit/drift.py`; Task 167: live `net_scanner.scan_target` wired in `audit/tui.py`; Task 170: guarded `data/vulnerabilities` backup copy & fail-hard release cascade in `777c9950`/`d6c8f5d4`)*
- **Wave 30 (Tasks 174–177 — Competitive Roadmap Gaps):**
  - `Done`: **174** (`MEDIUM`, Web-based Interactive Protocol Debugger & Fuzzing Harness), **175** (`LOW`, LSP Inline Editor Diagnostics), **176** (`LOW`, SPDX 3.0 Export Format — supersedes misleading `Task 33` SPDX 3.0 claim), **177** (`LOW`, One-Click Registry Package Install Recipes)
- **Wave 31 (Task 178 — `HIGH`, `Done`):** Multi-Source Vulnerability Extraction, Fusion, Converter & Delta Pipeline Hardening (P0–P3)

---

## Missed Items & Follow-Ups

1. ~~**`bridge_p` `--allowed-origin` flag (`src/mcp_vulnerabilities/cli/parser.py`):**~~ Fixed — changed to `dest="allowed_origin", action="append", default=[]` and added `resolve_bridge_origins(args)` in `src/mcp_vulnerabilities/daemon/bridge.py`. ~~`BridgeDaemon._is_valid_origin` hardcoded loopback/gh-pages allowlist follow-up:~~ Fixed — explicit `allowed_origins` (including `[]`) are now strictly enforced without falling back to the hardcoded defaults (`_explicit_origins` tracked in `__init__`), while `allowed_origins=None` preserves default behavior.
2. ~~**Conflicting AI client counts:** `cli/parser.py` says `9` (`audit --all-clients`) and `24` (`fix --all-clients`), while `task110` says `17` and `task171` says `15`.~~ **Done** (`cf535bf0`, `66df14ac`, released in `v1.8.22`; `README.md` NOTE + L126 banner `14/17` -> `14/24` in `f861e653` / `v1.8.24`).
3. ~~**Q4 — Task 167 TUI live network scan & fixer crash (`src/mcp_vulnerabilities/audit/tui.py`):**~~ **Done** (`6b671e65`, ATDD `7801e4d1`, released in `v1.8.24`) — fixed `ClientConfigFixer(self.matcher).fix_config(...)` crash, `DiscoveredClientServer` attribute drift, and stale L136 comment.
4. ~~**Q5 — Task 170 CI error swallowing (`.github/workflows/cross_repo_sync.yml`, `daily_sync.yml`):**~~ **Done** (`f861e653`, `777c9950`, `d6c8f5d4`) — `git pull --rebase origin main || true` replaced with `git rebase --abort`, `data/vulnerabilities` backup copy guarded with `if [ -d "data/vulnerabilities" ]`, and release cascade (`git push origin "v${NEW_VERSION}"` + `gh workflow run` for `release.yaml`, `docker.yml`, `sign_release.yml`) made fail-hard; only `gh pr merge` and non-release `gh workflow run` dispatches remain intentionally best-effort.
5. ~~**Q1 — `fixer.py` YAML quarantine & `.toml` warning:**~~ **Done** (`05e2ccfe`, ATDD `aba99460`, released in `v1.8.24`) — switched YAML handling to `yaml.safe_load`/`yaml.safe_dump` and added `.toml` unsupported warning.
6. ~~**Q2 — `test_bridge.py` stub isolation:**~~ **Done** (`f861e653`, released in `v1.8.24`) — removed module-level `sys.modules['mcp_fingerprints']` stub so `test_bridge.py` and `test_bridge_cli_cors.py` collect cleanly in a single `pytest` run.
7. ~~**Q3/Q6 — `README.md` client-count note & `CHANGELOG.md` backfill:**~~ **Done** (`f861e653`, released in `v1.8.24`) — updated `README.md` client-count note/banner (`14/17` -> `14/24`) and backfilled `CHANGELOG.md` (`v1.8.7`–`v1.8.22`, plus `v1.8.23` sync note and `v1.8.24`).
8. ~~**Task 154 missing contract file:**~~ **Done** (`3c41f8bf`) — `docs/tasks/task154_ci_linux_multiprocessing_and_test_guards.md` restored from git history (`8894e353`).
9. **Stale documentation counts & release notes:** `README.md` badge (`500+` -> `1,000+`), `AGENTS.md:L3` (`mcp-fingerprints>=1.3.3` -> `>=1.6.0`), and `docs/SPECIFICATION.md:L495` (phantom Amazon Q Developer entry) updated; `CHANGELOG.md` is still missing `[1.8.29]` and `[1.8.30]` release notes.
10. ~~**Open bug — CLI parser ordering (`src/mcp_vulnerabilities/cli/parser.py:L95-L109`):** `disc_p.add_argument(...)` lines (`--no-npm`, `--no-pypi`, `--prune`, etc.) appear after `enrich_p = subparsers.add_parser(...)` (`L80`). Move before `enrich_p`.~~ **Done** — argument registrations moved before `enrich_p`.
11. ~~**Test deprecation warnings:** 2 `datetime.utcnow()` warnings in `tests/test_epss_integration.py`.~~ **Done** (`db1cbe40`, released in `v1.8.26`) — replaced with `datetime.now(timezone.utc)` (`0` warnings).
12. ~~**Remaining `sys.modules['mcp_fingerprints']` test stubs (6 files):**~~ **Done** (`db1cbe40`, released in `v1.8.26`) — removed all 6 remaining stubs for clean single-call collection.
13. ~~**TOML parsing/quarantine & dependencies (`audit/parsers.py`, `audit/fixer.py`, `pyproject.toml`):**~~ **Done** (`19710b24`, `40529938`, `154bb511`, released in `v1.8.26`) — added `tomli-w>=1.0.0` + `tomli>=2.0.0; python_version < "3.11"`, `.toml` parsing, and TOML quarantine.
14. ~~**Unpinned YAML/JSON version-bump regex (`audit/fixer.py`):**~~ **Done** (`19710b24`, `40529938`, `154bb511`, released in `v1.8.26`) — broadened regex matching for unpinned YAML/JSON dependencies.
15. ~~**Comment-preserving YAML/TOML fixer (`audit/fixer.py`, `uv.lock`):**~~ **Done** (`8ac414dd`, released in `v1.8.28`) — upgraded `fixer.py` to `ruamel.yaml` + `tomlkit` and synced `uv.lock`.
16. ~~**Client-count parity across daemon, CLI & docs (`daemon/bridge.py`, `cli/parser.py`, `docs/IMPLEMENTATION.md`, `tests/test_documentation_parity.py`):**~~ **Done** (`b1fe7c54`, `cbe509ff`, released in `v1.8.28`) — switched `clients_detected` to `_supported_client_count()`, `version` to `__version__`, `os` to `sys.platform`; clarified bare `audit` (15) vs `--all-clients` (24) and `fix --client`; updated `IMPLEMENTATION.md` §9.1 (24 clients, removed phantom Amazon Q, `client_parser.py` -> `parsers.py`, clarified L234 Task 60); added 4 parity guards.
17. ~~**`--client` validation/normalization & 4 secondary core client paths (`cli/handlers/audit.py`, `audit/parsers.py`):**~~ **Done** (`f108d71a`, `dd5d6087`, released in `v1.8.28`) — validated/normalized `--client` in `handle_audit` + `handle_fix` and added 4 missing secondary paths to `ClientConfigParser.get_standard_config_paths()` (strictly 15 core clients).
18. **Local workspace artifacts (left untouched):** Untracked `.aider.input.history`, `.aider.tags.cache.v4/`, and 0-byte `mcp.json`.
19. ~~**Task 33 SPDX 3.0 discrepancy:**~~ **Done** (**Task 176**) — implemented SPDX 3.0.1 JSON-LD exporter in `src/mcp_vulnerabilities/sbom/spdx.py` alongside `cyclonedx.py` (`tests/test_spdx_exporter.py`: 23 passed).
20. ~~**Live-API sync verification & stuck `ghsa_api` checkpoint (`data/vulnerabilities/sync_state.json`):** `ghsa_api.last_updated_at` is still `2026-10-08T13:45:16Z` and `nvd_api.last_updated_at` is `null`; run a live `--live-api` smoke sync to verify P1 converter/pagination fixes end-to-end against real NVD/GHSA/`cvelist_delta` responses.~~ **Done** — live `--live-api` sync verified (`ghsa_api.last_updated_at` advanced to `2026-12-29T10:52:57Z`).
21. **Historical `MCP:unknown` & range-less advisories (`data/vulnerabilities/`):** `363` advisories still have `package.name == "unknown"` and `46` are `introduced: "0"`-only (no version ranges); awaiting upstream metadata re-sync to populate package names and version ranges.
22. **Strict `>` SemVer prerelease edge case (`converters/ghsa.py`, `gitlab.py`, `nvd.py`):** `>1.0.0` maps to `introduced="1.0.1"` (matching `PyPaAdvisoryConverter._bump_patch`), which does not match hypothetical `1.0.0-post1` tags between `1.0.0` and `1.0.1`.
