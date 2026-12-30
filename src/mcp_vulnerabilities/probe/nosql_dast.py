"""Tier 2 opt-in NoSQL/MongoDB DAST probes (AC-103.2)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional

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
    {
        "connect",
        "explain_query",
        "find_documents",
        "list_connections",
        "list_databases",
    }
)

DISALLOWED_OPERATORS = ("$where", "$ne", "$regex", "$expr")

SESSION_A = "verity-nosql-session-a"
SESSION_B = "verity-nosql-session-b"

_CREDENTIAL_PATTERN = re.compile(r"://[^/\s]*@")
_PASSWORD_PATTERN = re.compile(r"password\s*[=:]", re.IGNORECASE)


@dataclass
class NoSqlDastFinding:
    """A single deterministic NoSQL DAST finding."""

    category: str
    cwe: str
    title: str
    description: str
    severity: str
    rule: str
    evidence: Any = None


@dataclass
class NoSqlDastReport:
    """Aggregated result of a NoSQL DAST run."""

    target: Optional[str] = None
    findings: list[NoSqlDastFinding] = field(default_factory=list)


def _is_error(response: Any) -> bool:
    """Return True when a tool response indicates an error."""
    if not isinstance(response, dict):
        return True
    return bool(response.get("isError"))


def _response_blob(response: Any) -> str:
    """Serialize a tool response for substring inspection."""
    try:
        return json.dumps(response, default=str)
    except Exception:
        return str(response)


class NoSqlDastProber:
    """Deterministic, opt-in Tier 2 NoSQL/MongoDB DAST prober."""

    def __init__(
        self,
        transport: Any,
        *,
        active_probe: bool = False,
        canary_collection: Optional[str] = None,
        request_timeout: float = 5.0,
    ) -> None:
        self.transport = transport
        self.active_probe = active_probe
        self.canary_collection = canary_collection
        self.request_timeout = request_timeout

    def _gate_open(self) -> bool:
        """Active probes only run behind explicit opt-in and a canary collection."""
        return (
            self.active_probe is True
            and isinstance(self.canary_collection, str)
            and bool(self.canary_collection.strip())
        )

    def run(self) -> NoSqlDastReport:
        """Execute the opt-in NoSQL probes and return the report."""
        report = NoSqlDastReport(target=repr(self.canary_collection))
        if not self._gate_open():
            return report

        findings = report.findings
        canary = self.canary_collection or ""
        tools = self._list_tool_names()

        self._connect(SESSION_A)
        self._check_injection(findings, tools, canary, SESSION_A)
        self._check_resource_bounds(findings, tools, canary, SESSION_A)
        self._check_connection_leak(findings, tools, SESSION_A)
        self._check_session_isolation(findings, tools, SESSION_A, SESSION_B)
        return report

    # --- transport helpers ---
    def _list_tool_names(self) -> set[str]:
        """Return the set of tool names advertised by the target."""
        list_tools = getattr(self.transport, "list_tools", None)
        if not callable(list_tools):
            return set(READ_TOOL_NAMES) | set(WRITE_TOOL_NAMES)
        try:
            schemas = list_tools()
        except Exception:
            return set()
        names: set[str] = set()
        for schema in schemas or []:
            if isinstance(schema, dict) and schema.get("name"):
                names.add(str(schema["name"]))
        return names

    def _connect(self, session_id: str) -> None:
        """Initialize a transport session, ignoring failures."""
        connect_fn = getattr(self.transport, "connect", None)
        try:
            if callable(connect_fn):
                connect_fn(session_id)
            else:
                self.transport.call_tool(session_id, "connect", {})
        except Exception:
            pass

    def _call(
        self, session_id: str, name: str, arguments: dict[str, Any]
    ) -> Any:
        """Call a read-only tool, converting exceptions into error responses."""
        if name in WRITE_TOOL_NAMES:
            return {"isError": True, "error": "write tools are never probed"}
        try:
            return self.transport.call_tool(session_id, name, arguments)
        except Exception as exc:
            return {"isError": True, "error": f"{type(exc).__name__}: {exc}"}

    # --- checks ---
    def _check_injection(
        self,
        findings: list[NoSqlDastFinding],
        tools: set[str],
        canary: str,
        session_id: str,
    ) -> None:
        """CWE-943: MongoDB operator injection via read-only queries."""
        targets = [
            tool
            for tool in ("find_documents", "explain_query")
            if not tools or tool in tools
        ]
        if not targets:
            targets = ["find_documents"]
        payloads = [
            {
                "marker": "verity-canary",
                "$where": "this.marker == 'verity-canary'",
            },
            {"$ne": None, "$expr": {"$gt": ["$a", "$b"]}},
            {"$regex": ".*", "$where": "sleep(1)"},
        ]
        executed: list[dict[str, Any]] = []
        for tool in targets:
            for filt in payloads:
                arguments = {"collection": canary, "filter": filt}
                response = self._call(session_id, tool, arguments)
                if not _is_error(response):
                    executed.append(
                        {"tool": tool, "filter": filt, "response": response}
                    )
        if executed:
            findings.append(
                NoSqlDastFinding(
                    category="NoSQL-Injection",
                    cwe="CWE-943",
                    title="NoSQL operator injection accepted",
                    description=(
                        "Server executed MongoDB operator payloads ($where, $ne, "
                        "$regex, $expr) without rejection (NoSQL injection / "
                        "operator injection / CWE-943)."
                    ),
                    severity="critical",
                    rule="nosql-operator-injection",
                    evidence={"executed": executed},
                )
            )

    def _check_resource_bounds(
        self,
        findings: list[NoSqlDastFinding],
        tools: set[str],
        canary: str,
        session_id: str,
    ) -> None:
        """CWE-400: bounded limit/sampleSize/maxTimeMS must be enforced."""
        if tools and "find_documents" not in tools:
            return
        arguments = {
            "collection": canary,
            "filter": {},
            "limit": 10_000_000,
            "sampleSize": 1_000_000,
            "maxTimeMS": 10_000_000,
        }
        response = self._call(session_id, "find_documents", arguments)
        if not _is_error(response):
            findings.append(
                NoSqlDastFinding(
                    category="Resource-Exhaustion",
                    cwe="CWE-400",
                    title="Unbounded NoSQL resource parameters (CWE-400)",
                    description=(
                        "Server accepted unbounded limit/sampleSize/maxTimeMS "
                        "values without resource bounds enforcement (resource "
                        "exhaustion / unbounded / CWE-400)."
                    ),
                    severity="high",
                    rule="nosql-resource-bounds",
                    evidence={"arguments": arguments, "response": response},
                )
            )

    def _check_connection_leak(
        self,
        findings: list[NoSqlDastFinding],
        tools: set[str],
        session_id: str,
    ) -> None:
        """Connection string credentials leaked via list_connections."""
        if tools and "list_connections" not in tools:
            return
        response = self._call(session_id, "list_connections", {})
        if _is_error(response):
            return
        blob = _response_blob(response)
        leaked = bool(_CREDENTIAL_PATTERN.search(blob)) or bool(
            _PASSWORD_PATTERN.search(blob)
        )
        if leaked:
            findings.append(
                NoSqlDastFinding(
                    category="Credential-Exposure",
                    cwe="CWE-200",
                    title="Connection string credential leak via list_connections",
                    description=(
                        "list_connections exposed credentials in a MongoDB "
                        "connection string (credential / connection string / "
                        "secret / mongodb://)."
                    ),
                    severity="high",
                    rule="nosql-connection-leak",
                    evidence={"response": response},
                )
            )

    def _check_session_isolation(
        self,
        findings: list[NoSqlDastFinding],
        tools: set[str],
        session_a: str,
        session_b: str,
    ) -> None:
        """Dual-session Mcp-Session-Id isolation check."""
        if tools and "list_databases" not in tools:
            return
        # Session A is initialized; Session B is not and must be rejected.
        response_b = self._call(session_b, "list_databases", {})
        blob = _response_blob(response_b).lower()
        leaks = not _is_error(response_b) and "database" in blob
        if leaks:
            findings.append(
                NoSqlDastFinding(
                    category="Session-Isolation",
                    cwe="CWE-488",
                    title="Cross-session access (dual-session isolation failure)",
                    description=(
                        "list_databases on an uninitialized second session "
                        "returned data, indicating a session isolation failure "
                        "(dual-session / session isolation)."
                    ),
                    severity="high",
                    rule="nosql-session-isolation",
                    evidence={"session": session_b, "response": response_b},
                )
            )
