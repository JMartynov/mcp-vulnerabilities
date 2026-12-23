# Task Board — `mcp-vulnerabilities`

**Last Verified:** 2026-12-23  
**Git `HEAD`:** `1b1b0a55` (synced `--ff-only` with `origin/main`)  
**Latest Tag / Version:** `v1.8.20` (`pyproject.toml` & `src/mcp_vulnerabilities/__init__.py` match)  
**Detailed Task Catalog:** [docs/tasks/README.md](docs/tasks/README.md)  
**GitHub Project Board:** [Project #4](https://github.com/users/JMartynov/projects/4)

---

## Verified Snapshot & Gates

| Metric / Gate | Status | Observed Result |
| :--- | :---: | :--- |
| **Package version** (`release_bump.py --check`) | ✅ | `1.8.20` (`pyproject.toml` & `__init__.py` match) |
| **Advisories** (`data/vulnerabilities/`) | ✅ | `1,037` total files (`1,036` `.json`, `1,034` valid, `0` invalid) |
| **Snapshot** (`vulnerabilities.json.gz`) | ✅ | `487,488` bytes |
| **`ruff check src/`** | ✅ | `All checks passed!` |
| **`cli validate --dir data/vulnerabilities`** | ✅ | `Validation summary: 1034 valid, 0 invalid advisories.` |
| **`pytest -q tests/`** | ✅ | `851 passed, 3 skipped, 2 warnings in 238.16s (0:03:58)` |
| **`CHANGELOG.md` latest entry** | ⚠️ | `[1.8.6] - 2026-12-15` (missing `1.8.7`–`1.8.20`) |

---

## Active & Recent Wave Summary

- **Waves 00–28 (Tasks 00-A–154):** `Done` (Waves 22, 24, 25, 26, and 28 updated from stale `Ready`/`In Progress` to `Done`).
- **Wave 29 (Tasks 157–173):**
  - `Done`: **157, 159, 160, 161, 162, 163, 164, 165, 166, 168, 169, 171, 172, 173**
  - `Partially Done`:
    - **Task 158:** `asyncio_default_fixture_loop_scope = "function"` set in `pyproject.toml`; spec references non-existent paths (`catalog_state.py`, `drift/engine.py`; actual: `catalog.py`, `state.py`, `audit/drift.py`).
    - **Task 167:** Real advisory loading and `--config` wired in `audit/tui.py`; live network scan inside TUI is deferred (`tui.py:136`).
    - **Task 170:** `concurrency:` groups and `passports_backup.json.gz` cleanup added; `git pull --rebase origin main || true` still swallows errors in `cross_repo_sync.yml` / `daily_sync.yml`.

---

## Missed Items & Follow-Ups

1. ~~**`bridge_p` `--allowed-origin` flag (`src/mcp_vulnerabilities/cli/parser.py`):**~~ Fixed — changed to `dest="allowed_origin", action="append", default=[]` and added `resolve_bridge_origins(args)` in `src/mcp_vulnerabilities/daemon/bridge.py`. ~~`BridgeDaemon._is_valid_origin` hardcoded loopback/gh-pages allowlist follow-up:~~ Fixed — explicit `allowed_origins` (including `[]`) are now strictly enforced without falling back to the hardcoded defaults (`_explicit_origins` tracked in `__init__`), while `allowed_origins=None` preserves default behavior.
2. ~~**Conflicting AI client counts:** `cli/parser.py` says `9` (`audit --all-clients`) and `24` (`fix --all-clients`), while `task110` says `17` and `task171` says `15`.~~ **Done** (`cf535bf0`, `66df14ac`, released in `v1.8.22`) — replaced hardcoded counts/lists in `cli/parser.py`, `audit/hub.py`, and `daemon/bridge.py` with dynamic `len(UniversalClientConfigScanner.SUPPORTED_CLIENTS) == 24`, updated `docs/SPECIFICATION.md`, and added parity test in `tests/test_documentation_parity.py`.
3. **Task 167 TUI live network scan (`src/mcp_vulnerabilities/audit/tui.py:136`):** Network scan is skipped inside the TUI.
4. **Task 170 CI error swallowing (`.github/workflows/cross_repo_sync.yml`, `daily_sync.yml`):** `git pull --rebase origin main || true` ignores rebase conflicts.
5. **Task 154 missing contract file:** `docs/tasks/task154_ci_linux_multiprocessing_and_test_guards.md` does not exist on disk (broken link removed in `docs/tasks/README.md`).
6. **Stale documentation counts & changelog:** `CHANGELOG.md` stops at `1.8.6`; `README.md` badge says `500+` and `AGENTS.md` says `856+` vs `1,034` valid advisories.
7. **CLI parser ordering (`src/mcp_vulnerabilities/cli/parser.py`):** `disc_p.add_argument(...)` lines appear after `enrich_p` is defined.
8. **Test deprecation warnings:** 2 `datetime.utcnow()` warnings in `tests/test_epss_integration.py`.
9. **Local workspace artifacts (left untouched):** Modified `uv.lock`; untracked `.aider.input.history`, `.aider.tags.cache.v4/`, and 0-byte `mcp.json`.
