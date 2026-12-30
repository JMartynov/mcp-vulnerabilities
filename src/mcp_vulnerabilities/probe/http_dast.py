"""Tier 1 non-destructive HTTP/transport DAST probes (AC-103.1)."""

from __future__ import annotations

import importlib
import inspect
import json
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from mcp_fingerprints import transport as canonical_transport
from mcp_fingerprints.transport import (
    HttpExchangeDiagnostic,
    McpHttpClient,
    SsrfBlockedError,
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


def _supported_kwargs(target: Any, values: dict[str, Any]) -> dict[str, Any]:
    """Filter ``values`` to keyword arguments accepted by ``target``."""
    try:
        params = inspect.signature(target).parameters
    except (TypeError, ValueError):
        return dict(values)
    if any(param.kind is inspect.Parameter.VAR_KEYWORD for param in params.values()):
        return dict(values)
    return {key: value for key, value in values.items() if key in params}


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
        self.timeout = request_timeout
        self.insecure = insecure
        self._auth_headers: dict[str, str] = {}
        if bearer_token:
            self._auth_headers["Authorization"] = f"Bearer {bearer_token}"
        self._session_id: Optional[str] = None
        self._client = self._build_client()

    # --- low-level HTTP (delegated to mcp_fingerprints.transport) ---
    def _resolve_config_cls(self) -> Any:
        """Locate the canonical transport config class if one is exposed."""
        direct = getattr(canonical_transport, "TransportConfig", None)
        if isinstance(direct, type):
            return direct
        names = (
            "TransportConfig",
            "HttpTransportConfig",
            "TransportSettings",
            "ClientConfig",
        )
        for submodule in ("config", "settings", "http", "client", "types"):
            try:
                module = importlib.import_module(
                    f"mcp_fingerprints.transport.{submodule}"
                )
            except Exception:
                continue
            for name in names:
                candidate = getattr(module, name, None)
                if isinstance(candidate, type):
                    return candidate
        return None

    def _build_client(self) -> Any:
        """Create the canonical ``McpHttpClient`` for the configured target."""
        config_cls = self._resolve_config_cls()
        config: Any = None
        if config_cls is not None:
            config_values: dict[str, Any] = {
                "base_url": self.base_url,
                "url": self.base_url,
                "target": self.base_url,
                "endpoint": self.base_url,
                "timeout": self.request_timeout,
                "allow_private_ips": self.allow_private_ips,
                "insecure": self.insecure,
                "verify_tls": not self.insecure,
            }
            config = config_cls(**_supported_kwargs(config_cls, config_values))

        params = inspect.signature(McpHttpClient).parameters
        has_var_keyword = any(
            param.kind is inspect.Parameter.VAR_KEYWORD
            for param in params.values()
        )
        kwargs: dict[str, Any] = {}
        if config is not None:
            for name, param in params.items():
                if name == "self":
                    continue
                lower = name.lower()
                if (
                    "config" in lower
                    or "setting" in lower
                    or "option" in lower
                    or "config" in str(param.annotation).lower()
                ):
                    kwargs[name] = config
        for name, param in params.items():
            if name == "self":
                continue
            lower = name.lower()
            if any(
                token in lower
                for token in (
                    "base_url",
                    "url",
                    "endpoint",
                    "target",
                    "address",
                    "origin",
                )
            ):
                kwargs.setdefault(name, self.base_url)
            elif lower in ("timeout", "request_timeout"):
                kwargs.setdefault(name, self.request_timeout)
            elif lower == "allow_private_ips":
                kwargs.setdefault(name, self.allow_private_ips)
            elif lower == "insecure":
                kwargs.setdefault(name, self.insecure)
            elif lower == "verify_tls":
                kwargs.setdefault(name, not self.insecure)
        if (
            has_var_keyword
            and config is not None
            and not any("config" in key.lower() for key in kwargs)
        ):
            kwargs["config"] = config
        return McpHttpClient(**kwargs)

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
        """Invoke ``raw_request`` using the canonical client's parameter names."""
        fn = self._client.raw_request
        params = inspect.signature(fn).parameters
        has_var_keyword = any(
            param.kind is inspect.Parameter.VAR_KEYWORD
            for param in params.values()
        )
        kwargs: dict[str, Any] = {}
        if headers and ("headers" in params or has_var_keyword):
            kwargs["headers"] = headers
        if body is not None:
            for name in ("body", "data", "content", "payload"):
                if name in params or has_var_keyword:
                    kwargs[name] = body
                    break
        if timeout is not None and ("timeout" in params or has_var_keyword):
            kwargs["timeout"] = timeout
        positional = [
            name
            for name, param in params.items()
            if param.kind
            in (param.POSITIONAL_ONLY, param.POSITIONAL_OR_KEYWORD)
        ]
        args: list[Any] = [method]
        if len(positional) >= 2:
            second = positional[1].lower()
            if "path" in second:
                parsed = urllib.parse.urlparse(url)
                path = parsed.path or "/"
                if parsed.query:
                    path = f"{path}?{parsed.query}"
                args.append(path)
            else:
                args.append(url)
        return fn(*args, **kwargs)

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
        return diagnostic, _extract_rpc_message(diagnostic.body_preview or "")

    # --- checks ---
    def run(self) -> HttpDastReport:
        """Execute every non-destructive check and return the report."""
        report = HttpDastReport(target=self.base_url)
        findings = report.findings
        self._session_id = None

        init_exchange, _ = self._rpc("initialize", {}, request_id=1)
        if init_exchange is None:
            return report
        init_headers = _lower_headers(init_exchange.headers)
        session_id = init_headers.get("mcp-session-id")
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
                    evidence={"status": exchange.status_code},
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
            if exchange is not None and exchange.status_code == 200:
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
        body_low = (exchange.body_preview or "").lower()
        server = exchange_headers.get("server", "")
        powered = exchange_headers.get("x-powered-by", "")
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
                        "status": exchange.status_code,
                        "server": server,
                        "x-powered-by": powered,
                        "markers": markers,
                        "snippet": (exchange.body_preview or "")[:500],
                    },
                )
            )

    def _check_unadvertised_methods(self, findings: list[HttpDastFinding]) -> None:
        """CWE-400: unadvertised methods should return -32601 method not found."""
        offending: list[str] = []
        for method in ("prompts/list", "resources/list"):
            diagnostic, rpc = self._rpc(
                method, {}, request_id=5, session_id=self._session_id
            )
            if diagnostic is None:
                continue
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
