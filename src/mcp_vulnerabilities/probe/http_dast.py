"""Tier 1 non-destructive HTTP/transport DAST probes (AC-103.1)."""

from __future__ import annotations

import ipaddress
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Optional

from mcp_vulnerabilities.ssl_utils import get_ssl_context

_MAX_RESPONSE_BYTES = 2 * 1024 * 1024

_STACK_TRACE_MARKERS = (
    "traceback",
    "stack trace",
    "java.lang",
    "org.eclipse.jetty",
    "exception",
    "at org.",
    "at java.",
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


@dataclass
class HttpDastReport:
    """Aggregated result of an HTTP DAST run."""

    target: str
    findings: list[HttpDastFinding] = field(default_factory=list)


@dataclass
class _Exchange:
    """Minimal captured HTTP response used by the prober."""

    status: int
    headers: dict[str, str]
    body: str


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


def _parse_rpc_body(text: str) -> dict[str, Any]:
    """Parse a JSON-RPC body that may be plain JSON or an SSE stream."""
    if not text:
        return {}
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass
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
    messages: list[Any] = []
    for block in blocks:
        try:
            messages.append(json.loads(block))
        except Exception:
            continue
    for msg in messages:
        if isinstance(msg, dict) and ("result" in msg or "error" in msg):
            return msg
    for msg in reversed(messages):
        if isinstance(msg, dict):
            return msg
    return {}


def _is_private_host(host: str) -> bool:
    """Return True when ``host`` resolves to a private or reserved address."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return True
    for info in infos:
        raw_ip = info[4][0]
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_reserved
        ):
            return True
    return False


def _session_bits(session_id: str) -> int:
    """Estimate the entropy (in bits) of a session identifier."""
    if not session_id:
        return 0
    if all(c in "0123456789abcdefABCDEF" for c in session_id):
        return len(session_id) * 4
    if all(c.isalnum() or c in "-_" for c in session_id):
        return int(len(session_id) * 5.95)
    return len(session_id) * 4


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
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.allow_private_ips = allow_private_ips
        self.request_timeout = request_timeout
        self.insecure = insecure
        self._auth_headers: dict[str, str] = {}
        if bearer_token:
            self._auth_headers["Authorization"] = f"Bearer {bearer_token}"
        self._session_id: Optional[str] = None

    # --- low-level HTTP ---
    def _http_request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[dict[str, str]] = None,
        data: Optional[Any] = None,
        timeout: Optional[float] = None,
    ) -> _Exchange:
        """Perform a single bounded HTTP exchange, never raising on I/O errors."""
        req_headers = dict(headers or {})
        body: Optional[bytes] = None
        if data is not None:
            if isinstance(data, (bytes, bytearray)):
                body = bytes(data)
            else:
                body = json.dumps(data).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        request = urllib.request.Request(
            url, data=body, headers=req_headers, method=method
        )
        context = get_ssl_context(insecure=self.insecure)
        effective_timeout = self.request_timeout if timeout is None else timeout
        try:
            with urllib.request.urlopen(
                request, timeout=effective_timeout, context=context
            ) as response:
                raw = response.read(_MAX_RESPONSE_BYTES)
                return _Exchange(
                    response.status,
                    _lower_headers(response.headers),
                    raw.decode("utf-8", "replace"),
                )
        except urllib.error.HTTPError as err:
            err_headers = _lower_headers(err.headers)
            try:
                raw = err.read(_MAX_RESPONSE_BYTES)
            except Exception:
                raw = b""
            finally:
                try:
                    err.close()
                except Exception:
                    pass
            return _Exchange(
                err.code,
                err_headers,
                raw.decode("utf-8", "replace"),
            )
        except Exception as err:
            return _Exchange(0, {}, f"{type(err).__name__}: {err}")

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
    ) -> tuple[_Exchange, dict[str, Any]]:
        """Send a JSON-RPC request and return the exchange and parsed body."""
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
        exchange = self._http_request(
            "POST", self.base_url, headers=req_headers, data=payload, timeout=timeout
        )
        return exchange, _parse_rpc_body(exchange.body)

    # --- checks ---
    def run(self) -> HttpDastReport:
        """Execute every non-destructive check and return the report."""
        report = HttpDastReport(target=self.base_url)
        parsed = urllib.parse.urlparse(self.base_url)
        host = parsed.hostname or ""
        if not self.allow_private_ips and _is_private_host(host):
            return report

        findings = report.findings
        self._session_id = None

        init_exchange, _ = self._rpc("initialize", {}, request_id=1)
        session_id = init_exchange.headers.get("mcp-session-id")
        if session_id:
            self._session_id = session_id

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

    def _check_unauthenticated(self, findings: list[HttpDastFinding]) -> None:
        """MCP07: server accepts initialize without Authentication."""
        exchange, rpc = self._rpc(
            "initialize", {}, request_id=3, include_auth=False
        )
        if exchange.status == 200 and "result" in rpc:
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
                    evidence={"status": exchange.status},
                )
            )

    def _check_dns_rebinding(self, findings: list[HttpDastFinding]) -> None:
        """CWE-346: untrusted Host/Origin must be rejected."""
        probes = [
            {"origin": "https://evil.example"},
            {"origin": "null"},
            {"host": "127.0.0.1.nip.io"},
        ]
        accepted: list[str] = []
        for probe in probes:
            headers: dict[str, str] = {"Accept": "application/json"}
            label = ""
            if "origin" in probe:
                headers["Origin"] = probe["origin"]
                label = f"Origin: {probe['origin']}"
            if "host" in probe:
                headers["Host"] = probe["host"]
                label = f"Host: {probe['host']}"
            exchange, _ = self._rpc(
                "initialize", {}, headers=headers, request_id=4
            )
            if exchange.status == 200:
                accepted.append(label)
        if accepted:
            findings.append(
                HttpDastFinding(
                    category="MCP-Transport",
                    cwe="CWE-346",
                    title="Trusted untrusted Host/Origin (DNS rebinding, CWE-346)",
                    description=(
                        "Server accepted requests with untrusted Host/Origin "
                        "headers; vulnerable to DNS rebinding (untrusted host / "
                        "untrusted origin / CWE-346)."
                    ),
                    severity="high",
                    rule="dns-rebinding",
                    evidence={"accepted": accepted},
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
        exchange = self._http_request("OPTIONS", self.base_url, headers=headers)
        acao = exchange.headers.get("access-control-allow-origin", "")
        acac = exchange.headers.get("access-control-allow-credentials", "")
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
                    evidence={"acao": acao, "acac": acac},
                )
            )

    def _check_error_disclosure(self, findings: list[HttpDastFinding]) -> None:
        """CWE-209: verbose errors, stack traces or server banners."""
        headers: dict[str, str] = {"Accept": "application/json"}
        headers.update(self._auth_headers)
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        exchange = self._http_request(
            "POST", self.base_url, headers=headers, data=b"{invalid json"
        )
        body_low = exchange.body.lower()
        server = exchange.headers.get("server", "")
        powered = exchange.headers.get("x-powered-by", "")
        markers = [marker for marker in _STACK_TRACE_MARKERS if marker in body_low]
        has_banner = bool(server.strip()) or bool(powered.strip())
        if markers or has_banner:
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
                    severity="low",
                    rule="error-banner-disclosure",
                    evidence={
                        "status": exchange.status,
                        "server": server,
                        "x-powered-by": powered,
                        "markers": markers,
                        "snippet": exchange.body[:500],
                    },
                )
            )

    def _check_unadvertised_methods(self, findings: list[HttpDastFinding]) -> None:
        """CWE-400: unadvertised methods should return -32601 method not found."""
        offending: list[str] = []
        for method in ("prompts/list", "resources/list"):
            _, rpc = self._rpc(
                method, {}, request_id=5, session_id=self._session_id
            )
            error = rpc.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            if code != -32601:
                offending.append(method)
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
                    severity="medium",
                    rule="unadvertised-method",
                    evidence={"methods": offending},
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
                    evidence={"fields": unbounded},
                )
            )
