# Task 174: Web-based Interactive Protocol Debugger & Fuzzing Harness

**Status:** Done  
**Priority:** MEDIUM  
**Source:** [`docs/audit/CUMULATIVE_COMPETITIVE_GAP_ANALYSIS_AND_ROADMAP.md`](../audit/CUMULATIVE_COMPETITIVE_GAP_ANALYSIS_AND_ROADMAP.md) (L45, L126 — missing dynamic testing environment like Anthropic Inspector for protocol tracing, edge-case mutation, and zero-day testing)

---

## 1. Purpose

Provide a web-based interactive MCP protocol debugger and deterministic fuzzing harness (served through the local `mcp-vuln` bridge/portal or standalone local UI) so developers and security reviewers can inspect live JSON-RPC traffic, mutate tool/prompt/resource arguments against edge cases, and capture reproducible traces for zero-day testing without leaving the browser.

## 2. Scope / Target Files

- `src/mcp_vulnerabilities/daemon/bridge.py` — Add authenticated loopback endpoints (strict origin check, no arbitrary RCE exposure) for session start/stop, JSON-RPC trace streaming (SSE/WebSocket), and bounded mutation-fuzzing runs.
- `src/mcp_vulnerabilities/probe/` — Reuse existing STDIO/SSE/Streamable HTTP transports and add a deterministic mutation fuzzer (type confusion, boundary values, malformed JSON-RPC envelopes, stealth Unicode/injection payloads).
- `docs/debugger.html` / `docs/debugger.js` *(new or panel in `docs/index.html`)* — Interactive request/response timeline, raw JSON-RPC inspector, fuzzing campaign summary, and exportable reproducer JSON.
- `src/mcp_vulnerabilities/cli/parser.py` — Optional CLI flags/subcommand entry point to launch the local debugger against a target server.
- `tests/test_protocol_debugger_and_fuzzer.py` *(new)* — Unit/ATDD tests using a mock MCP server.

## 3. ATDD Acceptance Criteria Checklist

- [x] Debugger connects to a local `stdio` and mock `SSE`/Streamable HTTP MCP server through the loopback bridge and streams ordered JSON-RPC request/response frames with timestamps and latency. *(Verified in `tests/test_protocol_debugger_and_fuzzer.py`)*
- [x] Mutation fuzzer runs deterministically (seeded) against `tools/call` schemas (boundary numbers, missing/extra fields, wrong types, oversized strings, prompt-injection/Unicode test vectors) and records crashes, timeouts, and error codes without leaving orphan subprocesses. *(Verified in `tests/test_protocol_debugger_and_fuzzer.py`)*
- [x] Strict origin and CSRF/loopback protections reject non-allowlisted browser origins and require explicit opt-in flags before spawning local commands. *(Verified in `tests/test_protocol_debugger_and_fuzzer.py`)*
- [x] Reproducible fuzzing findings export as sanitized JSON (secrets redacted) suitable for bug reports or regression tests. *(Verified in `tests/test_protocol_debugger_and_fuzzer.py`)*
- [x] `ruff check src/` and `pytest tests/test_protocol_debugger_and_fuzzer.py` pass with 0 errors. *(18 passed; `ruff check src/` & test file passed)*
