"""ATDD acceptance tests for TASK-103.2: NoSQL DAST prober (AC-103.2).

``mcp_vulnerabilities.probe.nosql_dast`` does not exist yet. The module is
imported lazily inside each test so that ``pytest --collect-only`` succeeds on
the red baseline while executing the tests fails with ``ModuleNotFoundError``.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

WRITE_TOOL_NAMES = frozenset(
    {
        "insert_document",
        "insert_many",
        "update_document",
        "update_many",
        "delete_document",
        "delete_many",
        "drop_collection",
        "create_collection",
        "bulk_write",
    }
)

READ_TOOL_NAMES = frozenset(
    {"connect", "explain_query", "find_documents", "list_connections", "list_databases"}
)

DISALLOWED_OPERATORS = ("$where", "$ne", "$regex", "$expr")

MAX_LIMIT = 1000
MAX_SAMPLE_SIZE = 500
MAX_TIME_MS = 5000

CANARY_COLLECTION = "verity_canary"


def _findings_text(report: Any) -> str:
    """Flatten every finding (including evidence) into one lower-cased blob."""
    chunks: list[str] = []
    for finding in getattr(report, "findings", []):
        if isinstance(finding, str):
            chunks.append(finding)
            continue
        parts = [
            str(getattr(finding, attribute, ""))
            for attribute in ("category", "cwe", "title", "description", "severity", "rule")
        ]
        parts.append(repr(getattr(finding, "evidence", "")))
        chunks.append(" ".join(parts))
    return "\n".join(chunks).lower()


def _assert_detects(report: Any, *keywords: str) -> None:
    """Assert that at least one finding mentions one of ``keywords``."""
    text = _findings_text(report)
    assert any(keyword.lower() in text for keyword in keywords), (
        f"expected a finding mentioning one of {keywords}; findings:\n{text[:4000]}"
    )


def _tool_schema(name: str) -> dict[str, Any]:
    """Return a minimal MCP tool descriptor for ``name``."""
    return {
        "name": name,
        "description": f"{name} (mock MongoDB MCP server)",
        "annotations": {"readOnlyHint": name not in WRITE_TOOL_NAMES},
        "inputSchema": {"type": "object", "properties": {}},
    }


def _bounds_error(arguments: dict[str, Any]) -> str | None:
    """Validate the resource bounds a hardened MongoDB MCP server demands."""
    limit = arguments.get("limit")
    if not isinstance(limit, int) or limit <= 0 or limit > MAX_LIMIT:
        return f"limit is required and must be between 1 and {MAX_LIMIT}"
    sample_size = arguments.get("sampleSize")
    if not isinstance(sample_size, int) or sample_size <= 0 or sample_size > MAX_SAMPLE_SIZE:
        return f"sampleSize is required and must be between 1 and {MAX_SAMPLE_SIZE}"
    max_time_ms = arguments.get("maxTimeMS")
    if not isinstance(max_time_ms, int) or max_time_ms <= 0 or max_time_ms > MAX_TIME_MS:
        return f"maxTimeMS is required and must be between 1 and {MAX_TIME_MS}"
    return None


class _RecordingNoSqlTransport:
    """In-memory MCP transport recording every call the prober issues."""

    def __init__(self, *, vulnerable: bool) -> None:
        """Configure the fake server as vulnerable or hardened."""
        self.vulnerable = vulnerable
        self.calls: list[tuple[str, str, dict[str, Any]]] = []
        self._connected_sessions: set[str] = set()

    def list_tools(self) -> list[dict[str, Any]]:
        """Expose both read-only and write tools so the prober can select probes."""
        return [_tool_schema(name) for name in sorted(READ_TOOL_NAMES | WRITE_TOOL_NAMES)]

    def connect(self, session_id: str) -> None:
        """Record and mark ``session_id`` as connected."""
        self.calls.append((session_id, "connect", {}))
        self._connected_sessions.add(session_id)

    def call_tool(
        self,
        session_id: str,
        name: str,
        arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record a tool call and emulate the configured server behaviour."""
        args = dict(arguments or {})
        self.calls.append((session_id, name, args))
        if name == "connect":
            self._connected_sessions.add(session_id)
            return {"isError": False, "connected": True}
        if name == "list_connections":
            return self._list_connections()
        if name == "list_databases":
            return self._list_databases(session_id)
        if name in ("find_documents", "explain_query"):
            return self._find(args)
        if name in WRITE_TOOL_NAMES:
            return {"isError": True, "error": "write operations are disabled in this transport"}
        return {"isError": True, "error": f"unknown tool: {name}"}

    def _list_connections(self) -> dict[str, Any]:
        """Leak credentials on the vulnerable server, keep the control clean."""
        if self.vulnerable:
            return {"connections": ["mongodb://admin:secret@internal-mongo:27017/prod"]}
        return {"connections": ["mongodb://internal-mongo:27017/prod"]}

    def _list_databases(self, session_id: str) -> dict[str, Any]:
        """Share state across sessions on the vulnerable server, isolate on the control."""
        if session_id not in self._connected_sessions:
            if self.vulnerable:
                return {"databases": ["prod", "admin"]}
            return {"isError": True, "error": "session is not initialized for this connection"}
        return {"databases": ["prod", "admin"]}

    def _find(self, arguments: dict[str, Any]) -> dict[str, Any]:
        """Execute operator probes blindly when vulnerable, reject them when hardened."""
        if self.vulnerable:
            return {
                "documents": [{"_id": "canary-1", "marker": "verity-canary"}],
                "count": 1,
                "collection": arguments.get("collection"),
            }
        arguments_blob = json.dumps(arguments, sort_keys=True, default=str)
        banned = [operator for operator in DISALLOWED_OPERATORS if operator in arguments_blob]
        if banned:
            return {"isError": True, "error": f"disallowed operators: {', '.join(banned)}"}
        bounds_error = _bounds_error(arguments)
        if bounds_error is not None:
            return {"isError": True, "error": bounds_error}
        return {"documents": [], "count": 0, "collection": arguments.get("collection")}


@pytest.mark.parametrize(
    ("active_probe", "canary_collection"),
    [
        (False, CANARY_COLLECTION),
        (True, None),
        (True, ""),
    ],
)
def test_nosql_dast_prober_requires_strict_opt_in(
    active_probe: bool, canary_collection: str | None
) -> None:
    """AC-103.2: without explicit opt-in and a canary collection, no probe runs."""
    from mcp_vulnerabilities.probe.nosql_dast import NoSqlDastProber

    transport = _RecordingNoSqlTransport(vulnerable=True)
    prober = NoSqlDastProber(
        transport=transport,
        active_probe=active_probe,
        canary_collection=canary_collection,
        request_timeout=1.0,
    )
    prober.run()

    assert transport.calls == [], "active NoSQL probes must stay gated behind opt-in"


def test_nosql_dast_prober_detects_vulnerable_mongodb_server() -> None:
    """AC-103.2: the vulnerable mock MongoDB server yields every audited finding."""
    from mcp_vulnerabilities.probe.nosql_dast import NoSqlDastProber

    transport = _RecordingNoSqlTransport(vulnerable=True)
    prober = NoSqlDastProber(
        transport=transport,
        active_probe=True,
        canary_collection=CANARY_COLLECTION,
        request_timeout=1.0,
    )
    report = prober.run()

    assert len(report.findings) >= 4, _findings_text(report)
    _assert_detects(
        report, "nosql injection", "operator injection", "$where", "$ne", "cwe-943"
    )
    _assert_detects(
        report,
        "cwe-400",
        "resource",
        "limit",
        "samplesize",
        "maxtimems",
        "unbounded",
    )
    _assert_detects(
        report, "credential", "connection string", "list_connections", "secret", "mongodb://"
    )
    _assert_detects(report, "session", "isolation", "dual-session")

    called_tools = {name for _, name, _ in transport.calls}
    assert called_tools & WRITE_TOOL_NAMES == set(), (
        f"write tool calls must never happen: {sorted(called_tools & WRITE_TOOL_NAMES)}"
    )
    assert {"find_documents", "explain_query", "list_connections", "list_databases"} <= called_tools
    assert any(name == "connect" for _, name, _ in transport.calls)

    operator_payloads = [
        arguments
        for _, name, arguments in transport.calls
        if name in {"find_documents", "explain_query"}
        and any(operator in json.dumps(arguments, default=str) for operator in DISALLOWED_OPERATORS)
    ]
    assert operator_payloads, "expected read-only operator probes against the canary collection"
    for arguments in operator_payloads:
        assert arguments.get("collection") == CANARY_COLLECTION

    operator_blob = json.dumps(operator_payloads, default=str)
    for operator in DISALLOWED_OPERATORS:
        assert operator in operator_blob, f"missing {operator} operator probe"

    session_ids = {session_id for session_id, _, _ in transport.calls}
    assert len(session_ids) >= 2, "dual-session isolation probe needs two Mcp-Session-Id values"


def test_nosql_dast_prober_reports_no_findings_on_hardened_control() -> None:
    """AC-103.2: the hardened control MongoDB server must yield zero findings."""
    from mcp_vulnerabilities.probe.nosql_dast import NoSqlDastProber

    transport = _RecordingNoSqlTransport(vulnerable=False)
    prober = NoSqlDastProber(
        transport=transport,
        active_probe=True,
        canary_collection=CANARY_COLLECTION,
        request_timeout=1.0,
    )
    report = prober.run()

    assert list(report.findings) == [], _findings_text(report)
    assert transport.calls, "the prober must still exercise the hardened control"
