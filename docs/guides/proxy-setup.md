# MCP Security Proxy Setup & Examples (`mcp-vuln proxy`)

Version: `v1.9.1` (Issue #114 — Online Vulnerability Checking)

`mcp-vuln proxy` is an inline JSON-RPC 2.0 firewall that sits between an MCP host and a child MCP server (over `stdio`, or as an HTTP/SSE reverse proxy). It blocks vulnerable tools, malicious OpenSSF packages, CISA KEV advisories, and high-EPSS findings before `tools/call` executes.

---

## Installation

```bash
pip install "mcp-vulnerabilities>=1.9.1"
```

Or as a standalone tool:

```bash
uv tool install "mcp-vulnerabilities>=1.9.1"
```

---

## IDE `mcpServers` Wrapper Examples

Wrap the real MCP server command with `mcp-vuln proxy ... -- <cmd>` so every request is inspected before it reaches the server.

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcp-vuln",
      "args": [
        "proxy",
        "--package", "@modelcontextprotocol/server-filesystem",
        "--mode", "block",
        "--min-severity", "HIGH",
        "--min-epss", "0.1",
        "--audit-log", "/Users/you/.mcp-vuln/proxy-audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"
      ]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "postgres": {
      "command": "mcp-vuln",
      "args": [
        "proxy",
        "--package", "mcp-server-postgres",
        "--server-key", "cursor-postgres",
        "--mode", "block",
        "--min-severity", "MEDIUM",
        "--audit-log", ".mcp-vuln/proxy-audit.jsonl",
        "--",
        "npx", "-y", "mcp-server-postgres@0.6.1"
      ]
    }
  }
}
```

### VS Code (`.vscode/mcp.json`)

```json
{
  "servers": {
    "fetch": {
      "type": "stdio",
      "command": "mcp-vuln",
      "args": [
        "proxy",
        "--package", "mcp-server-fetch",
        "--mode", "block",
        "--min-severity", "HIGH",
        "--min-epss", "0.05",
        "--",
        "uvx", "mcp-server-fetch==0.1.0"
      ]
    }
  }
}
```

---

## HTTP/SSE Reverse Proxy

Front an HTTP/SSE MCP endpoint with the proxy in reverse-proxy mode:

```bash
mcp-vuln proxy \
  --package mcp-neo4j-cypher \
  --mode block \
  --min-severity HIGH \
  --min-epss 0.05 \
  --http-listen 127.0.0.1:8080 \
  --target-url http://127.0.0.1:3000/sse \
  --audit-log proxy-audit.jsonl
```

Point your MCP client at `http://127.0.0.1:8080` instead of the upstream URL. The proxy intercepts `initialize`, `tools/list`, and `notifications/tools/list_changed` handshakes as well as `tools/call` invocations.

---

## Thresholds & Mode Behavior

Online vulnerability checking runs on `initialize`, `tools/list`, and `notifications/tools/list_changed` before any `tools/call` is permitted.

| Flag | Values | Default | Behavior |
| :--- | :--- | :--- | :--- |
| `--min-severity` | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` | `None` (blocks `HIGH` & `CRITICAL`) | Block findings at or above this severity. |
| `--min-epss` | `float` (`0.0`–`1.0`) | `0.0` | Block findings with an EPSS score above this threshold. |
| `--mode` | `block`, `audit` | `block` | `block` enforces policy with `-32001` errors; `audit` records findings and lets traffic through. |
| `--package` | package name | inferred | Explicit package identity used to resolve advisories. |
| `--server-key` | string | package name | Explicit server identifier used in audit log context. |

- **CISA KEV** advisories always block regardless of `--min-severity` / `--min-epss`.
- **`MAL-*` malicious packages** block unconditionally in **both** `block` and `audit` modes.
- **`--mode audit`** still records every finding to `--audit-log` and emits `AuditEvent` records, but does not terminate the session.

---

## Offline / Air-Gapped Fallback

When the online advisory feed is unreachable, the proxy falls back to the bundled `vulnerabilities.json.gz`. To use a custom local advisory directory:

```bash
mcp-vuln proxy \
  --dir ./local-advisories \
  --mode block \
  --min-severity HIGH \
  --audit-log proxy-audit.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

In offline mode the proxy skips KEV and EPSS enrichment (those signals require network access) and emits a warning `AuditEvent` noting the degraded feed.

---

## Sample JSON-RPC Error (`-32001`)

### Vulnerable Server Blocked (`VULNERABLE_SERVER_BLOCKED`)

```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "error": {
    "code": -32001,
    "message": "MCP Security Policy Violation: VULNERABLE_SERVER_BLOCKED",
    "data": {
      "rule_id": "VULNERABLE_SERVER_BLOCKED",
      "advisory_ids": ["CVE-2025-53108", "GHSA-hc55-p739-j48w"],
      "fixed_versions": ["0.6.2"],
      "remediation": "Upgrade mcp-server-postgres to >= 0.6.2"
    }
  }
}
```

### Malicious Server Blocked (`MALICIOUS_SERVER_BLOCKED`)

```json
{
  "jsonrpc": "2.0",
  "id": 5,
  "error": {
    "code": -32001,
    "message": "MCP Security Policy Violation: MALICIOUS_SERVER_BLOCKED",
    "data": {
      "rule_id": "MALICIOUS_SERVER_BLOCKED",
      "advisory_ids": ["MAL-2025-0001"],
      "fixed_versions": [],
      "remediation": "Remove the malicious package; no safe version is available."
    }
  }
}
```

---

## Sample Audit Log (`AuditEvent` JSONL)

Each intercepted event is written as a single JSON Lines record:

```jsonl
{"timestamp": "2026-12-30T10:15:42Z", "event_type": "VULNERABLE_SERVER_BLOCKED", "severity": "HIGH", "details": "Blocked mcp-server-postgres@0.6.1: matches CVE-2025-53108", "context": {"server_key": "cursor-postgres", "package": "mcp-server-postgres", "version": "0.6.1", "advisory_ids": ["CVE-2025-53108"], "fixed_versions": ["0.6.2"]}, "action_taken": "blocked"}
```

---

## Key Benefits

- **Zero-code runtime protection**: Wrap any stdio or HTTP/SSE MCP server without modifying it.
- **Real-time advisory enforcement**: Blocks vulnerable versions before `tools/call` executes.
- **Defense in depth**: Combines OSV advisories, CISA KEV, EPSS thresholds, and OpenSSF `MAL-*` malicious package detection.
- **Auditable**: Every block emits a structured `AuditEvent` JSONL line with `rule_id`, advisory IDs, and remediation advice.
- **Works offline**: Falls back to the bundled `vulnerabilities.json.gz` or local `--dir` advisories.
