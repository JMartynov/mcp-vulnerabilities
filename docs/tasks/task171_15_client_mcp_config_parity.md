# Task 171: Align 15-Client MCP Config Discovery & `npx` Cache Scanning with `mcp-fingerprints`

## 1. Objective
Close all path, schema-parser, and `~/.npm/_npx` cache scanning gaps in `src/mcp_vulnerabilities/audit/parsers.py` (`ClientConfigParser` and `UniversalClientConfigScanner`) so `mcp-vulnerabilities` achieves full parity with the 15-client matrix and `/Users/ivan/Project/3t.tools.intellij/mcp-fingerprints/src/mcp_fingerprints/config_scanner.py`.

## 2. Background & Gaps Identified
Auditing `src/mcp_vulnerabilities/audit/parsers.py` (`L38-504`) against the 15-client MCP config matrix and `mcp-fingerprints` identified the following gaps:

1. **Claude Desktop** (`L46-48`, `L348-352`): Linux checks `~/.config/Claude/claude_desktop_config.json` instead of `~/.config/claude-desktop/config.json`; `UniversalClientConfigScanner.get_client_paths()` omits Windows `%APPDATA%\Claude\claude_desktop_config.json`.
2. **Claude Code** (`L353-357`, `L109-120`): Missing `<cwd>/.mcp.json`; `parse_dict()` does not parse `projects.<project>.mcpServers`.
3. **Cursor** (`L358-362`): Missing `<cwd>/.cursor/mcp.json`.
4. **Zed** (`L367-371`): Missing Windows `%LOCALAPPDATA%\Zed\settings.json`.
5. **Cline** (`L372-376`): Missing Windows `%APPDATA%\Code\User\globalStorage\saoudrizwan.claude-dev\settings\cline_mcp_settings.json`.
6. **Roo Code** (`L377-380`): macOS path only — missing Linux (`~/.config/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/cline_mcp_settings.json`) and Windows (`%APPDATA%\Code\...`).
7. **Goose** (`L381-384`, `L160-172`): Missing Windows `%LOCALAPPDATA%\goose\config.yaml`; parser does not map `envs` or `uri` (only reads `env` and `url`).
8. **JetBrains Junie** (`L390-393`): Checks `~/Library/Application Support/JetBrains/Junie/mcp.json` only — missing `<cwd>/.idea/mcp.json`.
9. **VS Code / Copilot** (`L394-399`): Missing `globalStorage/github.copilot/mcp.json` across macOS, Linux, and Windows (currently only checks `.vscode/mcp.json` and `Code/User/settings.json`).
10. **Antigravity** (`L400-403`): Checks `~/.gemini/antigravity/mcp_config.json` instead of `~/.gemini/config/mcp_config.json` (keep legacy path only as fallback if needed).
11. **LM Studio** (`L413-416`): Checks `~/.cache/lm-studio/mcp/config.json` instead of `~/.lmstudio/mcp.json` (keep legacy path only as fallback if needed).
12. **`~/.npm/_npx` Cache Scanning** (`L481-504`): `UniversalClientConfigScanner.scan_global()` calls only `scan_global_npm()`, omitting `scan_npx_cache()` (`~/.npm/_npx` and `%LOCALAPPDATA%\npm-cache\_npx`), even though `src/mcp_vulnerabilities/fingerprints/resolver.py:32-54` already scans both.

*(Keep existing extra clients — `librechat`, `openwebui`, `copilot_cli`, `typingmind`, `chatbox`, `bolt`, `jan`, `enso`, `sourcegraph_cody` — intact.)*

## 3. Files to Modify in `JMartynov/mcp-vulnerabilities`

| # | File Path | Required Change |
|:---:|:---|:---|
| 1 | `src/mcp_vulnerabilities/audit/parsers.py` | Update `ClientConfigParser.get_standard_config_paths()`, `parse_dict()`, and `UniversalClientConfigScanner.get_client_paths()` for full 15-client macOS/Linux/Windows path + schema parity (`projects` for Claude Code, `envs`/`uri` for Goose). Update `scan_global()` to include `scan_npx_cache()` alongside `scan_global_npm()`. |
| 2 | `tests/test_client_config_parity.py` *(new or existing audit parser tests)* | Add deterministic unit tests covering all 15 clients across macOS/Linux/Windows paths, Claude Code `projects`, Goose `envs`/`uri`, Zed `context_servers`, VS Code `servers`/`mcpServers`, and `scan_global()` including `~/.npm/_npx`. |

## 4. Acceptance Criteria & Verification Commands

- [ ] All 15 clients, OS paths (macOS/Linux/Windows), and schema keys match `mcp-fingerprints/src/mcp_fingerprints/config_scanner.py` without breaking existing extra clients.
- [ ] `UniversalClientConfigScanner.scan_global()` scans both global npm `node_modules` and `~/.npm/_npx` (`%LOCALAPPDATA%\npm-cache\_npx` on Windows).
- [ ] Verification passes cleanly:
  ```bash
  uv run pytest tests/test_client_config_parity.py -v
  uv run pytest tests/
  uv run ruff check src tests
  ```
