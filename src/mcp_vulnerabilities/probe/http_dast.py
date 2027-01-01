"""Tier 1 non-destructive HTTP/transport DAST probes (AC-103.1)."""

from __future__ import annotations

import importlib
import inspect
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from mcp_fingerprints import transport as canonical_transport
from mcp_fingerprints.transport import (
    HttpExchangeDiagnostic,
    McpHttpClient,
    SsrfBlockedError,
    TransportConfig,
)

SEVERITY_STACK_TRACE = getattr(
    canonical_transport, "SEVERITY_STACK_TRACE", "MEDIUM"
)
SEVERITY_BANNER_ONLY = getattr(
    canonical_transport, "SEVERITY_BANNER_ONLY", "LOW"
)
SEVERITY_UNADVERTISED_METHOD = getattr(
    canonical_transport, "SEVERITY_UNADVERTISED_METHOD", "MEDIUM"
)
SEVERITY_UNADVERTISED_HANG = getattr(
    canonical_transport, "SEVERITY_UNADVERTISED_HANG", "LOW"
)


def _fallback_parse_sse_events(text: str) -> list[Any]:
    """Minimal SSE event parser used when the library does not expose one."""
    data_lines: list[str] = []
    blocks: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if not line.strip():
            if data_lines:
                blocks.append("\n".join(data_lines))
                data_lines = []
            continue
        if line.startswith("data:"):
            value = line[5:]
            if value.startswith(" "):
                value = value[1:]
            data_lines.append(value)
    if data_lines:
        blocks.append("\n".join(data_lines))
    return blocks


def _resolve_sse_parser() -> Callable[[str], list[Any]]:
    """Locate ``parse_sse_events`` in ``mcp_fingerprints.transport``.

    The canonical library may expose the SSE helper either on the package
    root or from one of its submodules depending on the version, so we probe
    a small set of candidate locations before falling back.
    """
    direct = getattr(canonical_transport, "parse_sse_events", None)
    if callable(direct):
        return direct
    for submodule in ("sse", "sse_parser", "parser", "http", "client", "streamable"):
        try:
            module = importlib.import_module(f"mcp_fingerprints.transport.{submodule}")
        except Exception:
            continue
        candidate = getattr(module, "parse_sse_events", None)
        if callable(candidate):
            return candidate
    return _fallback_parse_sse_events


parse_sse_events = _resolve_sse_parser()

_STACK_TRACE_MARKERS = (
    "traceback",
    "stack trace",
    "java.lang",
    "org.eclipse.jetty",
    "exception",
    "at org.",
    "at java.",
)

_STACK_TRACE_LEAK_PREFIXES = (
    "java-stacktrace",
    "java-exception",
    "python-traceback",
    "node-stacktrace",
)

_SESSION_BIT_THRESHOLD = 64


@dataclass
class HttpDastFinding:
    """A single deterministic DAST finding."""

    category: str
    cwe: str
    title: str
    description: str
    severity: str
    rule: str
    evidence: Any = None
    rule_id: Optional[str] = None
    cwe_id: Optional[str] = None
    owasp_mcp_id: Optional[str] = None

    def __post_init__(self) -> None:
        if self.rule_id is None:
            self.rule_id = self.rule
        if self.cwe_id is None:
            self.cwe_id = self.cwe
        if self.rule_id and not self.rule:
            self.rule = self.rule_id
        if self.cwe_id and not self.cwe:
            self.cwe = self.cwe_id

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "cwe_id": self.cwe_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "rule_id": self.rule_id,
            "owasp_mcp_id": self.owasp_mcp_id,
            "evidence": self.evidence,
        }


@dataclass
class HttpDastReport:
    """Aggregated result of an HTTP DAST run."""

    target: str
    findings: list[HttpDastFinding] = field(default_factory=list)


def _lower_headers(headers: Any) -> dict[str, str]:
    """Convert a header container into a lower-cased dictionary."""
    result: dict[str, str] = {}
    if headers is None:
        return result
    try:
        items = headers.items()
    except Exception:
        return result
    for key, value in items:
        result[str(key).lower()] = str(value)
    return result



def _exchange_body(exchange: Any) -> str:
    """Best-effort body text from an HTTP exchange diagnostic (preview/excerpt)."""
    if exchange is None:
        return ""
    for attr in ("body_preview", "body_excerpt", "body", "text"):
        value = getattr(exchange, attr, None)
        if value:
            return str(value)
    if isinstance(exchange, dict):
        for key in ("body_preview", "body_excerpt", "body", "text"):
            value = exchange.get(key)
            if value:
                return str(value)
    return ""


def _exchange_leak_indicators(exchange: Any) -> list[str]:
    """Return the exchange's leak indicators as a list of strings."""
    raw: Any = None
    if isinstance(exchange, dict):
        raw = exchange.get("leak_indicators")
    if raw is None:
        raw = getattr(exchange, "leak_indicators", None)
    if not raw:
        return []
    return [str(item) for item in raw]


def _extract_rpc_message(text: str) -> dict[str, Any]:
    """Return the first JSON-RPC message from JSON or SSE content."""
    if not text:
        return {}
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass
    try:
        events = parse_sse_events(text)
    except Exception:
        return {}
    messages: list[Any] = []
    for event in events:
        data: Any = event
        if isinstance(event, dict):
            data = event.get("data", event)
        elif isinstance(event, tuple) and len(event) == 2:
            data = event[1]
        elif hasattr(event, "data"):
            data = event.data
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except Exception:
                continue
        if isinstance(data, dict):
            messages.append(data)
    for message in messages:
        if "result" in message or "error" in message:
            return message
    for message in reversed(messages):
        return message
    return {}


def _session_bits(session_id: str) -> int:
    """Estimate the entropy (in bits) of a session identifier."""
    if not session_id:
        return 0
    if all(c in "0123456789abcdefABCDEF" for c in session_id):
        return len(session_id) * 4
    if all(c.isalnum() or c in "-_" for c in session_id):
        return int(len(session_id) * 5.95)
    return len(session_id) * 4


def _looks_like_timeout(diagnostic: Any) -> bool:
    """Return True when a diagnostic represents a request timeout."""
    if diagnostic is None:
        return False
    status = getattr(diagnostic, "status_code", None)
    if isinstance(diagnostic, dict):
        status = diagnostic.get("status_code", status)
    if status not in (0, None):
        return False
    parts: list[str] = []
    if isinstance(diagnostic, dict):
        for key in ("error", "body_preview"):
            value = diagnostic.get(key)
            if value:
                parts.append(str(value).lower())
    else:
        for attr in ("error", "body_preview"):
            value = getattr(diagnostic, attr, None)
            if value:
                parts.append(str(value).lower())
    blob = " ".join(parts)
    return "timeout" in blob or "timed out" in blob


class HttpDastProber:
    """Deterministic Tier 1 HTTP/transport DAST prober."""

    def __init__(
        self,
        base_url: str,
        *,
        allow_private_ips: bool = False,
        request_timeout: float = 5.0,
        bearer_token: Optional[str] = None,
        insecure: bool = False,
        protocol_checks: bool = False,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.allow_private_ips = allow_private_ips
        self.request_timeout = request_timeout
        self.timeout = request_timeout
        self.insecure = insecure
        self.protocol_checks = protocol_checks
        self._auth_headers: dict[str, str] = {}
        if bearer_token:
            self._auth_headers["Authorization"] = f"Bearer {bearer_token}"
        self._session_id: Optional[str] = None
        self._client = self._build_client()

    # --- low-level HTTP (delegated to mcp_fingerprints.transport) ---
    def _build_client(self) -> Any:
        """Create the canonical ``McpHttpClient`` for the configured target.

        The library's constructor has shifted between releases (keyword-only
        per-field args vs. a single ``TransportConfig``), so we inspect its
        signature and pass only the arguments it actually accepts.
        """
        candidates: dict[str, Any] = {
            "allow_private_ips": self.allow_private_ips,
            "insecure": self.insecure,
            "timeout": self.request_timeout,
            "client_name": "mcp-fingerprints",
            "default_headers": None,
        }
        try:
            params = inspect.signature(McpHttpClient.__init__).parameters
        except (TypeError, ValueError):
            params = {}
        if params:
            has_var_kw = any(
                p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
            if has_var_kw:
                kwargs = dict(candidates)
            else:
                kwargs = {k: v for k, v in candidates.items() if k in params}
            if "config" in params:
                try:
                    kwargs["config"] = TransportConfig(
                        timeout=self.request_timeout,
                        allow_private_ips=self.allow_private_ips,
                        insecure=self.insecure,
                    )
                except TypeError:
                    pass
            return McpHttpClient(**kwargs)
        return McpHttpClient(
            allow_private_ips=self.allow_private_ips,
            insecure=self.insecure,
            client_name="mcp-fingerprints",
        )

    def _request(
        self,
        method: str,
        url: Optional[str] = None,
        *,
        headers: Optional[dict[str, str]] = None,
        data: Optional[Any] = None,
        timeout: Optional[float] = None,
    ) -> Optional[HttpExchangeDiagnostic]:
        """Issue one raw request through the canonical transport client."""
        req_headers = dict(headers or {})
        body: Optional[bytes] = None
        if data is not None:
            if isinstance(data, (bytes, bytearray)):
                body = bytes(data)
            else:
                body = json.dumps(data).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        try:
            return self._call_raw_request(
                method,
                url or self.base_url,
                headers=req_headers,
                body=body,
                timeout=timeout,
            )
        except SsrfBlockedError:
            return None
        except Exception as err:
            return HttpExchangeDiagnostic(
                status_code=0,
                headers={},
                body_preview=f"{type(err).__name__}: {err}",
                elapsed_ms=0.0,
                leak_indicators=(),
                error=str(err),
            )

    def _call_raw_request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        body: Optional[bytes],
        timeout: Optional[float],
    ) -> HttpExchangeDiagnostic:
        """Invoke ``McpHttpClient.raw_request`` with its canonical signature."""
        return self._client.raw_request(
            url,
            method=method,
            headers=headers or None,
            body=body,
            timeout=timeout if timeout is not None else self.request_timeout,
        )

    def _rpc(
        self,
        method: str,
        params: Optional[dict[str, Any]] = None,
        *,
        headers: Optional[dict[str, str]] = None,
        session_id: Optional[str] = None,
        request_id: int = 1,
        timeout: Optional[float] = None,
        include_auth: bool = True,
    ) -> tuple[Optional[HttpExchangeDiagnostic], dict[str, Any]]:
        """Send a JSON-RPC request and return the diagnostic and parsed reply."""
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
        }
        if params is not None:
            payload["params"] = params
        req_headers: dict[str, str] = {
            "Accept": "application/json, text/event-stream",
        }
        if include_auth:
            req_headers.update(self._auth_headers)
        if session_id:
            req_headers["Mcp-Session-Id"] = session_id
        if headers:
            req_headers.update(headers)
        diagnostic = self._request(
            "POST", self.base_url, headers=req_headers, data=payload, timeout=timeout
        )
        if diagnostic is None:
            return None, {}
        return diagnostic, _extract_rpc_message(_exchange_body(diagnostic))

    # --- checks ---
    def run(self) -> HttpDastReport:
        """Execute every non-destructive check and return the report."""
        report = HttpDastReport(target=self.base_url)
        findings = report.findings
        self._session_id = None

        init_params = {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": "mcp-vulnerabilities-prober",
                "version": "1.0.0",
            },
        }
        init_exchange, init_rpc = self._rpc(
            "initialize", init_params, request_id=1
        )
        if init_exchange is None:
            return report
        init_headers = _lower_headers(init_exchange.headers)
        session_id = init_headers.get("mcp-session-id")
        if session_id:
            self._session_id = session_id

        self._check_legacy_protocol(findings, init_rpc)
        self._check_unauthenticated(findings)
        self._check_dns_rebinding(findings)
        self._check_cors(findings)
        self._check_error_disclosure(findings)
        self._check_unadvertised_methods(findings)
        if self._session_id:
            self._check_session_entropy(findings, self._session_id)

        _, tools_rpc = self._rpc(
            "tools/list", {}, request_id=2, session_id=self._session_id
        )
        result = tools_rpc.get("result")
        tools = result.get("tools", []) if isinstance(result, dict) else []
        self._check_tool_metadata(findings, tools)

        return report

    def _check_legacy_protocol(
        self, findings: list[HttpDastFinding], rpc: dict[str, Any]
    ) -> None:
        """Flag legacy stateful MCP protocol versions before 2026-07-28."""
        result = rpc.get("result") if isinstance(rpc, dict) else None
        if not isinstance(result, dict):
            return
        version = result.get("protocolVersion")
        if not isinstance(version, str) or not version:
            return
        if version < "2026-07-28":
            findings.append(
                HttpDastFinding(
                    category="MCP-Protocol",
                    cwe="CWE-16",
                    title="Legacy stateful MCP protocol version",
                    description=(
                        f"Server advertises legacy stateful protocolVersion "
                        f"{version!r} (before 2026-07-28); prefers legacy "
                        "stateful protocol semantics."
                    ),
                    severity="info",
                    rule="MCP-PROTO-LEGACY-STATEFUL",
                    rule_id="MCP-PROTO-LEGACY-STATEFUL",
                    owasp_mcp_id="MCP01",
                    evidence={"protocolVersion": version},
                )
            )

    def _check_unauthenticated(self, findings: list[HttpDastFinding]) -> None:
        """MCP07: server accepts initialize without Authentication."""
        exchange, rpc = self._rpc(
            "initialize", {}, request_id=3, include_auth=False
        )
        if (
            exchange is not None
            and exchange.status_code == 200
            and "result" in rpc
        ):
            findings.append(
                HttpDastFinding(
                    category="MCP07",
                    cwe="CWE-306",
                    title="Unauthenticated MCP HTTP endpoint (MCP07)",
                    description=(
                        "initialize succeeded without an Authorization header; "
                        "missing authentication on the MCP transport (MCP07)."
                    ),
                    severity="critical",
                    rule="http-unauthenticated-mcp",
                    owasp_mcp_id="MCP07",
                    evidence={"status": exchange.status_code},
                )
            )

    def _check_dns_rebinding(self, findings: list[HttpDastFinding]) -> None:
        """CWE-346: untrusted Host/Origin must be rejected."""
        accepted_origins: list[str] = []
        for origin in ("https://evil.example", "null"):
            exchange, _ = self._rpc(
                "initialize", {}, headers={"Origin": origin}, request_id=4
            )
            if exchange is not None and exchange.status_code == 200:
                accepted_origins.append(origin)

        accepted_hosts: list[str] = []
        for host in ("evil.example:27117", "127.0.0.1.nip.io:27117"):
            exchange, _ = self._rpc(
                "initialize", {}, headers={"Host": host}, request_id=4
            )
            if exchange is not None and exchange.status_code == 200:
                accepted_hosts.append(host)

        if accepted_origins:
            findings.append(
                HttpDastFinding(
                    category="MCP-Transport",
                    cwe="CWE-346",
                    title="Accepting untrusted Origin header (DNS rebinding, CWE-346)",
                    description=(
                        "Server accepted MCP requests carrying an untrusted "
                        f"Origin header ({', '.join(accepted_origins)}); "
                        "vulnerable to DNS rebinding via untrusted origin "
                        "(CWE-346 / MCP07)."
                    ),
                    severity="high",
                    rule="MCP-HTTP-DNS-REBINDING-ORIGIN",
                    rule_id="MCP-HTTP-DNS-REBINDING-ORIGIN",
                    cwe_id="CWE-346",
                    owasp_mcp_id="MCP07",
                    evidence={"accepted_origins": accepted_origins},
                )
            )
        if accepted_hosts:
            findings.append(
                HttpDastFinding(
                    category="MCP-Transport",
                    cwe="CWE-346",
                    title="Accepting untrusted Host header (DNS rebinding, CWE-346)",
                    description=(
                        "Server accepted MCP requests carrying an untrusted "
                        f"Host header ({', '.join(accepted_hosts)}); "
                        "vulnerable to DNS rebinding via untrusted host "
                        "(CWE-346 / MCP07)."
                    ),
                    severity="high",
                    rule="MCP-HTTP-DNS-REBINDING-HOST",
                    rule_id="MCP-HTTP-DNS-REBINDING-HOST",
                    cwe_id="CWE-346",
                    owasp_mcp_id="MCP07",
                    evidence={"accepted_hosts": accepted_hosts},
                )
            )

    def _check_cors(self, findings: list[HttpDastFinding]) -> None:
        """CWE-942: permissive CORS preflight policy."""
        evil_origin = "https://evil.example"
        headers = {
            "Origin": evil_origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type, mcp-session-id",
        }
        exchange = self._request("OPTIONS", self.base_url, headers=headers)
        if exchange is None:
            return
        exchange_headers = _lower_headers(exchange.headers)
        acao = exchange_headers.get("access-control-allow-origin", "")
        acac = exchange_headers.get("access-control-allow-credentials", "")
        vulnerable = False
        if acao:
            if acao == "*":
                vulnerable = True
            elif acao == evil_origin:
                vulnerable = True
        if vulnerable:
            findings.append(
                HttpDastFinding(
                    category="MCP-Transport",
                    cwe="CWE-942",
                    title="Permissive CORS preflight policy (CWE-942)",
                    description=(
                        "OPTIONS preflight returned Access-Control-Allow-Origin "
                        f"'{acao}' (credentials={acac!r}); overly permissive CORS."
                    ),
                    severity="high",
                    rule="cors-preflight",
                    owasp_mcp_id="MCP07",
                    evidence={"acao": acao, "acac": acac},
                )
            )

    def _check_error_disclosure(self, findings: list[HttpDastFinding]) -> None:
        """CWE-209: verbose errors, stack traces or server banners."""
        headers: dict[str, str] = {"Accept": "application/json"}
        headers.update(self._auth_headers)
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        exchange = self._request(
            "POST", self.base_url, headers=headers, data=b"{invalid json"
        )
        if exchange is None:
            return
        exchange_headers = _lower_headers(exchange.headers)
        body_low = _exchange_body(exchange).lower()
        server = exchange_headers.get("server", "")
        powered = exchange_headers.get("x-powered-by", "")
        markers = [marker for marker in _STACK_TRACE_MARKERS if marker in body_low]
        leak_indicators = _exchange_leak_indicators(exchange)
        stack_leak_indicators = [
            indicator
            for indicator in leak_indicators
            if indicator.lower().startswith(_STACK_TRACE_LEAK_PREFIXES)
        ]
        has_stack_trace = bool(markers) or bool(stack_leak_indicators)
        has_banner = bool(server.strip()) or bool(powered.strip())
        if has_stack_trace or has_banner:
            severity = (
                SEVERITY_STACK_TRACE if has_stack_trace else SEVERITY_BANNER_ONLY
            ).lower()
            findings.append(
                HttpDastFinding(
                    category="MCP-ErrorHandling",
                    cwe="CWE-209",
                    title="Verbose error or server banner disclosure (CWE-209)",
                    description=(
                        "Malformed request produced a stack trace, Server banner "
                        "or X-Powered-By header (verbose error / stack trace / "
                        "server banner / CWE-209)."
                    ),
                    severity=severity,
                    rule="error-banner-disclosure",
                    evidence={
                        "status": exchange.status_code,
                        "server": server,
                        "x-powered-by": powered,
                        "markers": markers,
                        "leak_indicators": leak_indicators,
                        "snippet": _exchange_body(exchange)[:500],
                    },
                )
            )

    def _check_unadvertised_methods(self, findings: list[HttpDastFinding]) -> None:
        """CWE-400: unadvertised methods should return -32601 method not found."""
        offending: list[str] = []
        hung: list[str] = []
        offending_status: Optional[int] = None
        timeout = min(self.request_timeout, 1.5) if self.protocol_checks else None
        for method in ("prompts/list", "resources/list"):
            diagnostic, rpc = self._rpc(
                method,
                {},
                request_id=5,
                session_id=self._session_id,
                timeout=timeout,
            )
            if diagnostic is None:
                continue
            status = getattr(diagnostic, "status_code", None)
            if isinstance(diagnostic, dict):
                status = diagnostic.get("status_code", status)
            if _looks_like_timeout(diagnostic):
                hung.append(method)
                continue
            error = rpc.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            if code != -32601:
                offending.append(method)
                if (
                    offending_status is None
                    and isinstance(status, int)
                    and status > 0
                ):
                    offending_status = status
        if offending:
            findings.append(
                HttpDastFinding(
                    category="MCP-Exposure",
                    cwe="CWE-400",
                    title="Unadvertised MCP methods not rejected (CWE-400)",
                    description=(
                        f"Unadvertised methods {offending} did not return "
                        "JSON-RPC -32601 method not found (unadvertised method "
                        "handling / CWE-400)."
                    ),
                    severity=SEVERITY_UNADVERTISED_METHOD.lower(),
                    rule="unadvertised-method",
                    evidence={
                        "methods": offending,
                        "timed_out": False,
                        "status_code": offending_status,
                    },
                )
            )
        if hung:
            display_timeout = (
                timeout if timeout is not None else self.request_timeout
            )
            findings.append(
                HttpDastFinding(
                    category="MCP-Exposure",
                    cwe="CWE-400",
                    title="Unadvertised MCP methods hang instead of failing fast (CWE-400)",
                    description=(
                        f"Unadvertised methods {hung} did not respond within "
                        f"{display_timeout:.1f}s (unadvertised method hang / slow "
                        "unadvertised method / CWE-400)."
                    ),
                    severity=SEVERITY_UNADVERTISED_HANG.lower(),
                    rule="unadvertised-method",
                    rule_id="unadvertised-method",
                    cwe_id="CWE-400",
                    owasp_mcp_id=None,
                    evidence={
                        "hung_methods": hung,
                        "timeout": timeout,
                        "timed_out": True,
                        "status_code": None,
                    },
                )
            )

    def _check_session_entropy(
        self, findings: list[HttpDastFinding], session_id: str
    ) -> None:
        """CWE-330: predictable / weak session identifier."""
        bits = _session_bits(session_id)
        sequential = session_id.isdigit() and len(session_id) <= 3
        if bits < _SESSION_BIT_THRESHOLD or sequential:
            findings.append(
                HttpDastFinding(
                    category="MCP-Session",
                    cwe="CWE-330",
                    title="Predictable / weak session id (CWE-330)",
                    description=(
                        f"Mcp-Session-Id {session_id!r} has only ~{bits} bits of "
                        "entropy (predictable session id / weak session id / "
                        "session id / CWE-330)."
                    ),
                    severity="high",
                    rule="session-entropy",
                    owasp_mcp_id="MCP07",
                    evidence={"session_id": session_id, "bits": bits},
                )
            )

    def _check_tool_metadata(
        self, findings: list[HttpDastFinding], tools: Any
    ) -> None:
        """Tool metadata / inputSchema bounds."""
        if not isinstance(tools, list):
            return
        missing_annotations: list[str] = []
        unbounded: list[str] = []
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            name = str(tool.get("name", "<unnamed>"))
            if not tool.get("annotations"):
                missing_annotations.append(name)
            schema = tool.get("inputSchema") or tool.get("input_schema") or {}
            if isinstance(schema, dict):
                props = schema.get("properties")
                if isinstance(props, dict):
                    for prop_name, prop in props.items():
                        if not isinstance(prop, dict):
                            continue
                        ptype = prop.get("type")
                        if ptype == "string" and "maxLength" not in prop:
                            unbounded.append(f"{name}.{prop_name}(maxLength)")
                        elif (
                            ptype in ("integer", "number")
                            and "maximum" not in prop
                        ):
                            unbounded.append(f"{name}.{prop_name}(maximum)")
                        elif ptype == "array" and "maxItems" not in prop:
                            unbounded.append(f"{name}.{prop_name}(maxItems)")
        if missing_annotations:
            findings.append(
                HttpDastFinding(
                    category="MCP-ToolSchema",
                    cwe="CWE-20",
                    title="Tool metadata missing annotations",
                    description=(
                        f"Tools {missing_annotations} have no annotations "
                        "(missing annotations / metadata)."
                    ),
                    severity="medium",
                    rule="tool-annotations",
                    owasp_mcp_id="MCP03",
                    evidence={"tools": missing_annotations},
                )
            )
        if unbounded:
            findings.append(
                HttpDastFinding(
                    category="MCP-ToolSchema",
                    cwe="CWE-20",
                    title="Unbounded inputSchema (missing maximum/maxLength)",
                    description=(
                        "inputSchema fields are unbounded without "
                        f"maximum/maxLength/maxItems: {unbounded} "
                        "(unbounded schema)."
                    ),
                    severity="medium",
                    rule="tool-schema-bounds",
                    owasp_mcp_id="MCP05",
                    evidence={"fields": unbounded},
                )
            )
