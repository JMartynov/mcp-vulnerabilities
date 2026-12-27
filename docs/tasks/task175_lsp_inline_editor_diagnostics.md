# Task 175: LSP Inline Editor Diagnostics

**Status:** Done  
**Priority:** LOW  
**Source:** [`docs/audit/CUMULATIVE_COMPETITIVE_GAP_ANALYSIS_AND_ROADMAP.md`](../audit/CUMULATIVE_COMPETITIVE_GAP_ANALYSIS_AND_ROADMAP.md) (L32, L51 — no real-time squiggle warnings in IDEs like VS Code/Cursor during MCP server configuration)

---

## 1. Purpose

Implement a lightweight Language Server Protocol (LSP) server mode (`mcp-vuln lsp`) that surfaces real-time inline diagnostics (squiggle warnings/errors) and optional quick-fix code actions when developers edit MCP client configuration files (`claude_desktop_config.json`, `.mcp.json`, Cursor/Windsurf configs, YAML/TOML configs) in VS Code, Cursor, Zed, or Neovim.

## 2. Scope / Target Files

- `src/mcp_vulnerabilities/lsp/` *(new package)* — Pure-stdlib JSON-RPC 2.0 stdio LSP server handling `initialize`, `textDocument/didOpen`, `textDocument/didChange`, `textDocument/didSave`, `textDocument/codeAction`, and `shutdown`/`exit`.
- `src/mcp_vulnerabilities/audit/parsers.py` & `src/mcp_vulnerabilities/audit/fixer.py` — Reuse existing config parsers, advisory matching, and version-bump/quarantine remediation logic to produce line/column diagnostic ranges and code actions.
- `src/mcp_vulnerabilities/cli/parser.py` & `src/mcp_vulnerabilities/cli/handlers/` — Register `mcp-vuln lsp --stdio` subcommand.
- `tests/test_lsp_diagnostics.py` *(new)* — Unit/ATDD tests validating LSP framing, diagnostic locations, severity mapping, and quick-fix actions.

## 3. ATDD Acceptance Criteria Checklist

- [x] `mcp-vuln lsp --stdio` completes LSP `initialize` / `initialized` / `shutdown` / `exit` handshake over stdio with `Content-Length` framing and zero stray stdout logs. *(Verified in `tests/test_lsp_diagnostics.py`)*
- [x] Opening or changing an MCP config JSON/YAML/TOML document containing a known-vulnerable server package or version publishes `textDocument/publishDiagnostics` pointing to the exact entry line/character range with CVE/GHSA ID, severity, and fixed version when known. *(Verified in `tests/test_lsp_diagnostics.py`)*
- [x] Clean configs clear previously published diagnostics (`diagnostics: []`) with zero false positives. *(Verified in `tests/test_lsp_diagnostics.py`)*
- [x] `textDocument/codeAction` offers deterministic quick-fix edits (e.g., bump to patched version or disable/quarantine server) when a safe fix is available. *(Verified in `tests/test_lsp_diagnostics.py`)*
- [x] Malformed/partial JSON/YAML/TOML while the user is typing degrades gracefully without crashing the LSP process. *(Verified in `tests/test_lsp_diagnostics.py`)*
- [x] `ruff check src/` and `pytest tests/test_lsp_diagnostics.py` pass with 0 errors. *(26 passed; `ruff check src/` & test file passed)*
