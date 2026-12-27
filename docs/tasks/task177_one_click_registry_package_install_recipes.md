# Task 177: One-Click Registry Package Install Recipes

**Status:** Done  
**Priority:** LOW  
**Source:** [`docs/audit/CUMULATIVE_COMPETITIVE_GAP_ANALYSIS_AND_ROADMAP.md`](../audit/CUMULATIVE_COMPETITIVE_GAP_ANALYSIS_AND_ROADMAP.md) (L31, L53 — missing zero-friction CLI install recipes for newly discovered safe servers, comparable to Smithery)

---

## 1. Purpose

Generate safe, copyable, one-click CLI install and client-config recipes for verified safe MCP servers in both the CLI and the static Web Security Explorer portal, so users upgrading from a vulnerable server or installing a new server get pinned, ecosystem-accurate commands (`npx`, `uvx`, `pipx`, `docker`, etc.) without manual JSON editing.

## 2. Scope / Target Files

- `src/mcp_vulnerabilities/audit/recipes.py` *(new)* — Pure deterministic generator producing pinned install commands and client-specific config snippets (`claude_desktop`, `cursor`, `vscode`, `mcp.json`) for npm, PyPI, Cargo, Go, Maven, and Docker ecosystems, strictly rejecting shell metacharacters and unpinned/untrusted inputs.
- `src/mcp_vulnerabilities/site_builder.py` — Optionally embed or compute safe install recipe metadata for non-vulnerable/latest-safe server versions in catalog shards.
- `docs/app.js` & `docs/style.css` — Render copyable install recipe tabs (CLI command + JSON config snippet) with one-click copy buttons on safe server versions in the Security Explorer.
- `tests/test_install_recipes.py` *(new)* — Unit/ATDD tests validating ecosystem recipes, version pinning, shell-injection escaping/validation, and client snippet correctness.

## 3. ATDD Acceptance Criteria Checklist

- [x] Recipe generator emits pinned, copy-paste-safe install commands for `npm` (`npx -y <pkg>@<ver>`), `PyPI` (`uvx <pkg>==<ver>` / `pipx`), and `Docker` (`docker run ... <image>@<digest_or_tag>`) plus valid JSON client config snippets. *(Verified in `tests/test_install_recipes.py`)*
- [x] Unpatched/vulnerable server versions do NOT advertise an unqualified "safe install" recipe; they warn and point to the nearest fixed version (if one exists). *(Verified in `tests/test_install_recipes.py`)*
- [x] Package names, versions, and env var placeholders are strictly validated/sanitized to prevent shell command injection in generated CLI strings and XSS in portal rendering. *(Verified in `tests/test_install_recipes.py`)*
- [x] Web Security Explorer UI displays copyable install recipes for safe server versions with accessible copy feedback and no regressions in existing portal tests. *(Verified in `tests/test_install_recipes.py`)*
- [x] `ruff check src/` and `pytest tests/test_install_recipes.py` pass with 0 errors. *(69 passed; `ruff check src/` & test file passed)*
