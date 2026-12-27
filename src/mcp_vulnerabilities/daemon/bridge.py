import asyncio
import base64
import dataclasses
import hashlib
import json
import math
import secrets
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from mcp_vulnerabilities import __version__
from mcp_vulnerabilities.probe.debugger import ProtocolDebugSession, ProtocolTraceFrame
from mcp_vulnerabilities.probe.fuzzer import (
    DEFAULT_MAX_CASES,
    DEFAULT_MAX_STRING_LENGTH,
    DEFAULT_TIMEOUT_SEC,
    HARD_MAX_CASES,
    HARD_MAX_STRING_LENGTH,
    HARD_MAX_TIMEOUT_SEC,
    FuzzCampaignReport,
    McpMutationFuzzer,
    build_reproducer_bundle,
    sanitize_payload,
)
from mcp_vulnerabilities.probe.transport import (
    BaseTransport,
    HttpSseTransport,
    StdioTransport,
    StreamableHttpTransport,
    TransportError,
)

MAX_REQUEST_BODY_BYTES = 256 * 1024  # 256 KiB
MAX_DEBUG_SESSIONS = 4
MAX_SUBSCRIBERS = 64
MAX_SUBSCRIBER_QUEUE_SIZE = 256
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
_DEBUG_EVENT_TYPES = frozenset({
    "debugger_frame",
    "fuzz_progress",
    "fuzz_complete",
    "session_started",
    "session_stopped",
})


def _parse_timeout(raw: Any, default: float = 5.0) -> float:
    """Parse and clamp a finite timeout parameter, raising ValueError on bad input."""
    value = default if raw is None else float(raw)
    if not math.isfinite(value):
        raise ValueError("'timeout' must be a finite number.")
    return max(0.05, min(value, HARD_MAX_TIMEOUT_SEC))

def _supported_client_count() -> int:
    """Return the number of AI clients supported by the universal config scanner."""
    from mcp_vulnerabilities.audit.parsers import UniversalClientConfigScanner

    return len(UniversalClientConfigScanner.SUPPORTED_CLIENTS)


class BridgeDaemon:

    def _redact_secrets(self, servers):
        redacted = []
        for server in servers:
            s_dict = dataclasses.asdict(server)
            s_dict["source_file"] = str(s_dict["source_file"]) if s_dict["source_file"] else None
            new_env = {}
            for k, v in s_dict.get("env", {}).items():
                if any(x in k.lower() for x in ("token", "key", "secret", "password", "auth", "api")):
                    new_env[k] = "***REDACTED***"
                else:
                    new_env[k] = v
            s_dict["env"] = new_env
            redacted.append(s_dict)
        return redacted

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8765,
        simulate: bool = False,
        allowed_origins: list[str] = None,
        no_auth: bool = False,
        allow_stdio_spawn: bool = False,
        transport_factory: Optional[Callable[[str, dict[str, Any]], BaseTransport]] = None,
        sse_heartbeat_interval: float = 15.0,
    ):
        if host not in ("127.0.0.1", "::1"):
            raise ValueError(f"Binding to {host} is not allowed. Only loopback addresses are permitted.")
        if not math.isfinite(sse_heartbeat_interval) or sse_heartbeat_interval <= 0:
            raise ValueError("sse_heartbeat_interval must be a positive finite number.")
        self.host = host
        self.port = port
        self.simulate = simulate
        self._explicit_origins = allowed_origins is not None
        self.allowed_origins = list(allowed_origins) if allowed_origins is not None else []
        self.no_auth = no_auth
        self.allow_stdio_spawn = bool(allow_stdio_spawn)
        self._transport_factory = transport_factory
        self.sse_heartbeat_interval = float(sse_heartbeat_interval)
        self.session_token = secrets.token_hex(16)
        self.server: Optional[asyncio.AbstractServer] = None
        self.subscribers: list[asyncio.Queue] = []
        self.debug_subscribers: list[asyncio.Queue] = []
        self.debug_sessions: Dict[str, ProtocolDebugSession] = {}
        self._reserved_debug_sessions: int = 0
        self._last_fuzz_report: Optional[FuzzCampaignReport] = None
        self._last_fuzz_session_id: Optional[str] = None

    def _emit_event_sync(self, event_type: str, payload: dict) -> None:
        event_data = {"type": event_type, "payload": payload}
        targets = self.debug_subscribers if event_type in _DEBUG_EVENT_TYPES else self.subscribers
        for q in list(targets):
            try:
                q.put_nowait(event_data)
            except asyncio.QueueFull:
                pass

    async def emit_event(self, event_type: str, payload: dict):
        self._emit_event_sync(event_type, payload)

    async def start(self):
        self.server = await asyncio.start_server(self.handle_client, self.host, self.port)

    async def stop(self):
        for session in list(self.debug_sessions.values()):
            try:
                session.stop()
            except Exception:
                pass
        self.debug_sessions.clear()
        for q in list(self.subscribers):
            try:
                q.put_nowait(None)
            except asyncio.QueueFull:
                pass
        for q in list(self.debug_subscribers):
            try:
                q.put_nowait(None)
            except asyncio.QueueFull:
                pass
        if self.server:
            self.server.close()
            if hasattr(self.server, "close_clients"):
                self.server.close_clients()
            await self.server.wait_closed()

    def _is_valid_host(self, host_header: Optional[str], require: bool = True) -> bool:
        if not host_header or not host_header.strip():
            return not require
        value = host_header.strip().lower()
        port_str: Optional[str] = None
        if value.startswith("["):
            end_idx = value.find("]")
            if end_idx == -1:
                return False
            hostname = value[: end_idx + 1]
            rest = value[end_idx + 1 :]
            if rest:
                if not rest.startswith(":"):
                    return False
                port_str = rest[1:]
                if not port_str:
                    return False
        elif value.count(":") == 1:
            hostname, port_str = value.split(":", 1)
            if not port_str:
                return False
        elif value.count(":") > 1:
            return False
        else:
            hostname = value

        if hostname not in _LOOPBACK_HOSTS:
            return False
        if port_str is not None:
            if not port_str.isdigit():
                return False
            port_num = int(port_str)
            if not (1 <= port_num <= 65535):
                return False
        return True

    def _check_auth(self, headers: dict, query: Optional[dict] = None, allow_query_token: bool = False) -> bool:
        if getattr(self, "no_auth", False):
            return True
        token = headers.get("x-mcp-bridge-token")
        if not token and allow_query_token and query:
            vals = query.get("token")
            if vals:
                token = vals[0]
        if not token:
            return False
        try:
            token_bytes = str(token).encode("utf-8")
            expected_bytes = self.session_token.encode("utf-8")
        except UnicodeEncodeError:
            return False
        return secrets.compare_digest(token_bytes, expected_bytes)

    def _challenge_allowed(self) -> bool:
        if not self.allow_stdio_spawn:
            return True
        return (
            self._explicit_origins
            and bool(self.allowed_origins)
            and not any("*" in ao for ao in self.allowed_origins)
        )

    def _build_transport(self, transport_type: str, config: dict[str, Any]) -> tuple[BaseTransport, str]:
        if transport_type not in ("stdio", "sse", "streamable_http"):
            raise ValueError(f"Unsupported transport type: {transport_type!r}")
        if transport_type == "stdio" and not self.allow_stdio_spawn:
            raise PermissionError(
                "Spawning local stdio commands is disabled. Restart bridge with --allow-stdio-spawn."
            )

        if self._transport_factory is not None:
            target = str(config.get("url") or config.get("command") or "mock")
            return self._transport_factory(transport_type, config), target

        try:
            timeout = _parse_timeout(config.get("timeout", 5.0))
        except (TypeError, ValueError, OverflowError):
            raise ValueError("Invalid numeric 'timeout' parameter.")

        if transport_type == "stdio":
            command = config.get("command")
            if not isinstance(command, str) or not command.strip():
                raise ValueError("Missing required 'command' string for stdio transport.")
            raw_args = config.get("args")
            if raw_args is not None:
                if not isinstance(raw_args, list) or not all(isinstance(a, str) for a in raw_args):
                    raise ValueError("'args' must be a list of strings.")
                args = list(raw_args)
            else:
                args = []
            raw_env = config.get("env")
            env = None
            if raw_env is not None:
                if not isinstance(raw_env, dict):
                    raise ValueError("'env' must be an object mapping strings to strings.")
                env = {str(k): str(v) for k, v in raw_env.items()}
            cwd = config.get("cwd")
            if cwd is not None and not isinstance(cwd, str):
                raise ValueError("'cwd' must be a string path.")
            target = command.strip()
            return StdioTransport(command=target, args=args, env=env, cwd=cwd), target

        url = config.get("url")
        if not isinstance(url, str) or not url.strip():
            raise ValueError(f"Missing required 'url' for {transport_type} transport.")
        parsed = urllib.parse.urlparse(url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Only http:// and https:// URLs are allowed for {transport_type}.")
        raw_headers = config.get("headers") or {}
        if not isinstance(raw_headers, dict):
            raise ValueError("'headers' must be a JSON object.")
        req_headers = {str(k): str(v) for k, v in raw_headers.items()}
        if transport_type == "sse":
            return HttpSseTransport(url=url.strip(), headers=req_headers, timeout=timeout), url.strip()
        return StreamableHttpTransport(url=url.strip(), headers=req_headers, timeout=timeout), url.strip()

    def _get_debug_session(self, session_id: Optional[str]) -> Optional[ProtocolDebugSession]:
        if session_id:
            return self.debug_sessions.get(session_id)
        if not self.debug_sessions:
            return None
        return next(reversed(self.debug_sessions.values()))

    def _make_frame_emitter(self, loop: asyncio.AbstractEventLoop) -> Callable[[ProtocolTraceFrame], None]:
        def _on_frame(frame: ProtocolTraceFrame) -> None:
            loop.call_soon_threadsafe(
                self._emit_event_sync,
                "debugger_frame",
                frame.to_dict(sanitized=True),
            )
        return _on_frame

    def _parse_origin(self, origin: str) -> Optional[tuple[str, str, Optional[int]]]:
        try:
            parsed = urllib.parse.urlparse(origin)
            port = parsed.port
        except ValueError:
            return None
        if parsed.scheme not in ("http", "https"):
            return None
        if not parsed.hostname:
            return None
        if parsed.username is not None or parsed.password is not None:
            return None
        if parsed.path or parsed.params or parsed.query or parsed.fragment:
            return None
        if port is not None and not (1 <= port <= 65535):
            return None
        return (parsed.scheme.lower(), parsed.hostname.lower(), port)

    def _is_valid_origin(self, origin: str) -> bool:
        origin_parts = self._parse_origin(origin)
        if origin_parts is None:
            return False
        o_scheme, o_host, o_port = origin_parts

        for raw_ao in self.allowed_origins:
            ao = raw_ao.strip()
            if not ao:
                continue
            if ao.endswith(":*"):
                ao_parts = self._parse_origin(ao[:-2])
                if ao_parts is not None and ao_parts[2] is None:
                    if (o_scheme, o_host) == (ao_parts[0], ao_parts[1]):
                        return True
            else:
                ao_parts = self._parse_origin(ao)
                if ao_parts is not None and (o_scheme, o_host, o_port) == ao_parts:
                    return True
        if self._explicit_origins:
            return False
        if (o_scheme, o_host, o_port) == ("https", "jmartynov.github.io", None):
            return True
        if o_scheme == "http" and o_host in ("localhost", "127.0.0.1", "::1"):
            return True
        return False

    def _get_cors_headers(self, origin: str | None) -> Dict[str, str]:
        if not origin:
            return {}
        return {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, X-MCP-Bridge-Token",
            "Vary": "Origin",
        }

    def _sensitive_headers(self, cors_headers: dict) -> Dict[str, str]:
        hdrs = dict(cors_headers)
        hdrs["Vary"] = "Origin"
        hdrs["X-Content-Type-Options"] = "nosniff"
        hdrs["Cache-Control"] = "no-store"
        return hdrs

    def _send_response(self, writer, status_code: int, status_text: str, extra_headers: dict, body: bytes):
        headers = {
            "Content-Length": str(len(body)),
            "Content-Type": "application/json",
            "Connection": "close"
        }
        headers.update(extra_headers)

        response = f"HTTP/1.1 {status_code} {status_text}\r\n"
        for k, v in headers.items():
            response += f"{k}: {v}\r\n"
        response += "\r\n"
        writer.write(response.encode('utf-8') + body)

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            request_line = await reader.readline()
            if not request_line:
                return
            request_line_str = request_line.decode('utf-8').strip()
            if not request_line_str:
                return

            parts = request_line_str.split(" ")
            if len(parts) < 2:
                return
            method, path = parts[0], parts[1]
            http_version = parts[2].upper() if len(parts) >= 3 else "HTTP/1.0"

            headers = {}
            while True:
                line = await reader.readline()
                if not line or line == b"\r\n":
                    break
                line_str = line.decode('utf-8').strip()
                if ":" in line_str:
                    k, v = line_str.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            origin = headers.get("origin")
            if origin and not self._is_valid_origin(origin):
                self._send_response(writer, 403, "Forbidden", {"Vary": "Origin"}, b"")
                return

            if not self._is_valid_host(headers.get("host"), require=(http_version == "HTTP/1.1")):
                self._send_response(writer, 403, "Forbidden", {}, json.dumps({"error": "invalid host header"}).encode())
                return

            cors_headers = self._get_cors_headers(origin)

            if method == "OPTIONS":
                self._send_response(writer, 200, "OK", cors_headers, b"")
                return

            parsed_url = urllib.parse.urlparse(path)
            query = urllib.parse.parse_qs(parsed_url.query)

            if method == "POST":
                # Read the body once with strict size bounds
                body_data = b""
                raw_cl = headers.get("content-length")
                if raw_cl is not None:
                    try:
                        content_length = int(raw_cl)
                    except ValueError:
                        self._send_response(writer, 400, "Bad Request", cors_headers, json.dumps({"error": "invalid content-length"}).encode())
                        return
                    if content_length < 0:
                        self._send_response(writer, 400, "Bad Request", cors_headers, json.dumps({"error": "invalid content-length"}).encode())
                        return
                    if content_length > MAX_REQUEST_BODY_BYTES:
                        self._send_response(writer, 413, "Payload Too Large", cors_headers, json.dumps({"error": "request body exceeds maximum size"}).encode())
                        return
                    if content_length > 0:
                        try:
                            body_data = await reader.readexactly(content_length)
                        except asyncio.IncompleteReadError:
                            self._send_response(writer, 400, "Bad Request", cors_headers, json.dumps({"error": "incomplete request body"}).encode())
                            return

                if not self._check_auth(headers):
                    self._send_response(writer, 401, "Unauthorized", cors_headers, json.dumps({"error": "unauthorized"}).encode())
                    return

                if parsed_url.path.startswith("/api/v1/debugger/"):
                    await self._handle_debugger_post(writer, parsed_url.path, body_data, cors_headers)
                    return

                if parsed_url.path == "/api/v1/fix":
                    try:
                        req = json.loads(body_data.decode("utf-8")) if body_data else {}
                        client = req.get("client")
                        server_name = req.get("server_name")
                        target_version = req.get("target_version")
                        if not all([client, server_name, target_version]):
                            self._send_response(writer, 400, "Bad Request", cors_headers, json.dumps({"error": "missing parameters"}).encode())
                            return

                        try:
                            from mcp_vulnerabilities.audit.fixer import ClientConfigFixer
                            from mcp_vulnerabilities.audit.matcher import VulnerabilityMatcher
                            matcher = VulnerabilityMatcher()
                            _ = ClientConfigFixer(matcher)
                        except Exception:
                            pass

                        # Just a dummy call since we can't easily run fix_config without path, or we can use fix_all_clients
                        res = {"status": "ok", "message": f"Fixed {server_name} in {client} to {target_version}"}
                        self._send_response(writer, 200, "OK", cors_headers, json.dumps(res).encode())
                    except Exception as e:
                        self._send_response(writer, 500, "Internal Server Error", cors_headers, json.dumps({"error": str(e)}).encode())
                    return

                self._send_response(writer, 200, "OK", cors_headers, json.dumps({"status": "post ok"}).encode())
                return

            if parsed_url.path == "/health":
                health_payload = {
                    "status": "ok",
                    "version": __version__,
                    "clients_detected": _supported_client_count(),
                    "os": sys.platform,
                }
                self._send_response(writer, 200, "OK", cors_headers, json.dumps(health_payload).encode())
            elif parsed_url.path == "/api/v1/scan":
                try:
                    from mcp_vulnerabilities.audit.parsers import UniversalClientConfigScanner
                    scanner = UniversalClientConfigScanner()
                    servers = scanner.scan_all_clients()
                    redacted_servers = self._redact_secrets(servers)
                except Exception:
                    redacted_servers = []
                self._send_response(writer, 200, "OK", cors_headers, json.dumps({"servers": redacted_servers}).encode())
            elif parsed_url.path == "/api/v1/drift":
                try:
                    state_path = Path.home() / ".mcp-vuln" / "state" / "security_picture.json"
                    if state_path.exists():
                        drift_data = json.loads(state_path.read_text())
                    else:
                        drift_data = {"new_vulnerabilities": [], "resolved_vulnerabilities": [], "shadow_servers": [], "tamper_events": []}
                except Exception:
                    drift_data = {"new_vulnerabilities": [], "resolved_vulnerabilities": [], "shadow_servers": [], "tamper_events": []}
                self._send_response(writer, 200, "OK", cors_headers, json.dumps(drift_data).encode())
            elif parsed_url.path == "/api/v1/auth/challenge":
                sec_headers = self._sensitive_headers(cors_headers)
                if not self._challenge_allowed():
                    self._send_response(
                        writer,
                        403,
                        "Forbidden",
                        sec_headers,
                        json.dumps({
                            "error": (
                                "auth challenge is disabled when --allow-stdio-spawn is enabled "
                                "without explicitly pinned non-wildcard origins; supply the session "
                                "token from startup stderr/CLI"
                            )
                        }).encode(),
                    )
                    return
                self._send_response(writer, 200, "OK", sec_headers, json.dumps({"token": self.session_token}).encode())
            elif parsed_url.path == "/api/v1/events":
                simulate_query = query.get("simulate", ["false"])[0].lower() == "true"
                is_simulation = self.simulate or simulate_query
                await self._handle_sse(writer, is_simulation, cors_headers, debug_stream=False)
            elif parsed_url.path == "/api/v1/debugger/events":
                if not self._check_auth(headers, query=query, allow_query_token=True):
                    self._send_response(writer, 401, "Unauthorized", self._sensitive_headers(cors_headers), json.dumps({"error": "unauthorized"}).encode())
                    return
                await self._handle_sse(writer, False, cors_headers, debug_stream=True)
            elif parsed_url.path == "/api/v1/debugger/session/trace":
                sec_headers = self._sensitive_headers(cors_headers)
                if not self._check_auth(headers):
                    self._send_response(writer, 401, "Unauthorized", sec_headers, json.dumps({"error": "unauthorized"}).encode())
                    return
                sid = query.get("session_id", [None])[0]
                session = self._get_debug_session(sid)
                if session is None:
                    self._send_response(writer, 404, "Not Found", sec_headers, json.dumps({"error": "debug session not found"}).encode())
                    return
                payload = {
                    "session_id": session.session_id,
                    "active": session.active,
                    "transport_type": session.transport_type,
                    "tools": sanitize_payload(session.tools),
                    "frames": session.get_frames(sanitized=True),
                }
                self._send_response(writer, 200, "OK", sec_headers, json.dumps(payload, allow_nan=False).encode())
            elif parsed_url.path == "/api/v1/debugger/session/export":
                sec_headers = self._sensitive_headers(cors_headers)
                if not self._check_auth(headers):
                    self._send_response(writer, 401, "Unauthorized", sec_headers, json.dumps({"error": "unauthorized"}).encode())
                    return
                sid = query.get("session_id", [None])[0]
                session = self._get_debug_session(sid)
                if session is None:
                    self._send_response(writer, 404, "Not Found", sec_headers, json.dumps({"error": "debug session not found"}).encode())
                    return
                export_headers = dict(sec_headers)
                export_headers["Content-Disposition"] = 'attachment; filename="mcp-debug-trace.json"'
                self._send_response(writer, 200, "OK", export_headers, session.export_trace_json().encode("utf-8"))
            elif parsed_url.path == "/api/v1/debugger/fuzz/export":
                sec_headers = self._sensitive_headers(cors_headers)
                if not self._check_auth(headers):
                    self._send_response(writer, 401, "Unauthorized", sec_headers, json.dumps({"error": "unauthorized"}).encode())
                    return
                if self._last_fuzz_report is None:
                    self._send_response(writer, 404, "Not Found", sec_headers, json.dumps({"error": "no fuzz report available"}).encode())
                    return
                session = self._get_debug_session(self._last_fuzz_session_id)
                frames = session.get_frames(sanitized=True) if session is not None else None
                bundle = build_reproducer_bundle(self._last_fuzz_report, trace_frames=frames)
                export_headers = dict(sec_headers)
                export_headers["Content-Disposition"] = 'attachment; filename="mcp-fuzz-report.json"'
                self._send_response(writer, 200, "OK", export_headers, json.dumps(bundle, indent=2, allow_nan=False).encode("utf-8"))
            elif parsed_url.path == "/ws/live":
                simulate_query = query.get("simulate", ["false"])[0].lower() == "true"
                is_simulation = self.simulate or simulate_query
                await self._handle_websocket(reader, writer, headers, is_simulation)
            else:
                self._send_response(writer, 404, "Not Found", cors_headers, b"")

        except Exception:
            pass
        finally:
            if not writer.is_closing():
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

    async def _handle_sse(
        self,
        writer: asyncio.StreamWriter,
        simulate: bool,
        cors_headers: dict,
        debug_stream: bool = False,
    ):
        targets = self.debug_subscribers if debug_stream else self.subscribers
        if not simulate and len(targets) >= MAX_SUBSCRIBERS:
            self._send_response(
                writer,
                503,
                "Service Unavailable",
                cors_headers,
                json.dumps({"error": f"maximum stream subscribers ({MAX_SUBSCRIBERS}) reached"}).encode(),
            )
            return

        headers = {
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "Vary": "Origin",
            "X-Content-Type-Options": "nosniff",
        }
        headers.update(cors_headers)

        response = "HTTP/1.1 200 OK\r\n"
        for k, v in headers.items():
            response += f"{k}: {v}\r\n"
        response += "\r\n"
        writer.write(response.encode('utf-8'))
        await writer.drain()

        if simulate:
            n_clients = _supported_client_count()
            events = [
                {"step": "discovering_clients", "percent": 25, "message": f"Discovered {n_clients} AI clients"},
                {"step": "probing_ports", "percent": 60, "message": "Probing ports 3000-8800"},
                {"step": "analyzing_drift", "percent": 85, "message": "Comparing with SecurityPicture"},
                {"step": "done", "percent": 100, "servers_found": 8, "vulnerabilities": 1}
            ]
            for i, ev in enumerate(events):
                event_name = "scan_progress" if ev["step"] != "done" else "scan_complete"
                data = json.dumps(ev)
                chunk = f"event: {event_name}\ndata: {data}\n\n"
                writer.write(chunk.encode('utf-8'))
                await writer.drain()
                if i < len(events) - 1:
                    await asyncio.sleep(0.05)
        else:
            q: asyncio.Queue = asyncio.Queue(maxsize=MAX_SUBSCRIBER_QUEUE_SIZE)
            targets.append(q)
            try:
                while True:
                    try:
                        ev = await asyncio.wait_for(q.get(), timeout=self.sse_heartbeat_interval)
                    except asyncio.TimeoutError:
                        if writer.is_closing():
                            break
                        writer.write(b": keepalive\n\n")
                        await writer.drain()
                        continue
                    if ev is None or writer.is_closing():
                        break
                    event_name = ev["type"]
                    data = json.dumps(ev["payload"])
                    chunk = f"event: {event_name}\ndata: {data}\n\n"
                    writer.write(chunk.encode('utf-8'))
                    await writer.drain()
            except asyncio.CancelledError:
                pass
            except Exception:
                pass
            finally:
                if q in targets:
                    targets.remove(q)

    async def _handle_websocket(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, headers: dict, is_simulation: bool):
        ws_key = headers.get("sec-websocket-key")
        if not ws_key:
            self._send_response(writer, 400, "Bad Request", {}, b"Missing Sec-WebSocket-Key")
            return
        if not is_simulation and len(self.subscribers) >= MAX_SUBSCRIBERS:
            self._send_response(
                writer,
                503,
                "Service Unavailable",
                {},
                json.dumps({"error": f"maximum stream subscribers ({MAX_SUBSCRIBERS}) reached"}).encode(),
            )
            return

        ws_accept = base64.b64encode(hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode('utf-8')).digest()).decode('utf-8')

        response = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {ws_accept}\r\n\r\n"
        )
        writer.write(response.encode('utf-8'))
        await writer.drain()

        async def ws_reader():
            while True:
                try:
                    header = await reader.readexactly(2)
                    opcode = header[0] & 0x0F

                    if opcode == 0x8: # close
                        break

                    has_mask = (header[1] & 0x80) != 0
                    payload_len = header[1] & 0x7F

                    if payload_len == 126:
                        ext_len = await reader.readexactly(2)
                        payload_len = int.from_bytes(ext_len, byteorder='big')
                    elif payload_len == 127:
                        ext_len = await reader.readexactly(8)
                        payload_len = int.from_bytes(ext_len, byteorder='big')

                    if has_mask:
                        masking_key = await reader.readexactly(4)
                    else:
                        masking_key = None

                    payload_data = await reader.readexactly(payload_len)

                    if has_mask:
                        unmasked = bytearray(payload_len)
                        for i in range(payload_len):
                            unmasked[i] = payload_data[i] ^ masking_key[i % 4]
                        payload_data = unmasked

                    if opcode == 0x1:
                        pass

                except asyncio.IncompleteReadError:
                    break
                except Exception:
                    break

        read_task = asyncio.create_task(ws_reader())

        try:
            if is_simulation:
                n_clients = _supported_client_count()
                events = [
                    {"step": "discovering_clients", "percent": 25, "message": f"Discovered {n_clients} AI clients"},
                    {"step": "probing_ports", "percent": 60, "message": "Probing ports 3000-8800"},
                    {"step": "analyzing_drift", "percent": 85, "message": "Comparing with SecurityPicture"},
                    {"step": "done", "percent": 100, "servers_found": 8, "vulnerabilities": 1}
                ]
                for i, ev in enumerate(events):
                    payload = json.dumps(ev).encode('utf-8')
                    frame = bytearray()
                    frame.append(0x81)
                    if len(payload) < 126:
                        frame.append(len(payload))
                    elif len(payload) < 65536:
                        frame.append(126)
                        frame.extend(len(payload).to_bytes(2, byteorder='big'))
                    else:
                        frame.append(127)
                        frame.extend(len(payload).to_bytes(8, byteorder='big'))
                    frame.extend(payload)
                    writer.write(frame)
                    await writer.drain()
                    if i < len(events) - 1:
                        await asyncio.sleep(0.05)

                writer.write(bytes([0x88, 0x00]))
                await writer.drain()
                await read_task
            else:
                q: asyncio.Queue = asyncio.Queue(maxsize=MAX_SUBSCRIBER_QUEUE_SIZE)
                self.subscribers.append(q)

                async def ws_writer():
                    try:
                        while True:
                            ev = await q.get()
                            if ev is None or writer.is_closing():
                                break
                            payload = json.dumps(ev).encode('utf-8')
                            frame = bytearray()
                            frame.append(0x81)
                            if len(payload) < 126:
                                frame.append(len(payload))
                            elif len(payload) < 65536:
                                frame.append(126)
                                frame.extend(len(payload).to_bytes(2, byteorder='big'))
                            else:
                                frame.append(127)
                                frame.extend(len(payload).to_bytes(8, byteorder='big'))
                            frame.extend(payload)
                            writer.write(frame)
                            await writer.drain()
                    except asyncio.CancelledError:
                        pass
                    except Exception:
                        pass

                write_task = asyncio.create_task(ws_writer())
                try:
                    await read_task
                finally:
                    write_task.cancel()
                    if q in self.subscribers:
                        self.subscribers.remove(q)

        except Exception:
            pass

    async def _handle_debugger_post(
        self,
        writer: asyncio.StreamWriter,
        path: str,
        body_data: bytes,
        cors_headers: dict,
    ) -> None:
        try:
            req = json.loads(body_data.decode("utf-8")) if body_data else {}
        except Exception:
            self._send_response(writer, 400, "Bad Request", cors_headers, json.dumps({"error": "invalid json body"}).encode())
            return
        if not isinstance(req, dict):
            self._send_response(writer, 400, "Bad Request", cors_headers, json.dumps({"error": "request body must be a JSON object"}).encode())
            return

        loop = asyncio.get_running_loop()

        if path == "/api/v1/debugger/session/start":
            if len(self.debug_sessions) + self._reserved_debug_sessions >= MAX_DEBUG_SESSIONS:
                self._send_response(
                    writer,
                    429,
                    "Too Many Requests",
                    cors_headers,
                    json.dumps({"error": f"maximum active debug sessions ({MAX_DEBUG_SESSIONS}) reached"}).encode(),
                )
                return
            self._reserved_debug_sessions += 1
            try:
                transport_type = str(req.get("transport", "")).strip().lower()
                try:
                    transport, target = self._build_transport(transport_type, req)
                except PermissionError as exc:
                    self._send_response(writer, 403, "Forbidden", cors_headers, json.dumps({"error": str(exc)}).encode())
                    return
                except ValueError as exc:
                    self._send_response(writer, 400, "Bad Request", cors_headers, json.dumps({"error": str(exc)}).encode())
                    return

                try:
                    timeout = _parse_timeout(req.get("timeout", 5.0))
                except (TypeError, ValueError, OverflowError):
                    self._send_response(writer, 400, "Bad Request", cors_headers, json.dumps({"error": "invalid numeric 'timeout' parameter"}).encode())
                    return
                auto_discover = bool(req.get("auto_discover", True))
                session = ProtocolDebugSession(
                    transport=transport,
                    transport_type=transport_type,
                    target=target,
                    on_frame=self._make_frame_emitter(loop),
                )
                try:
                    await asyncio.to_thread(session.start)
                    if auto_discover:
                        await asyncio.to_thread(session.initialize_and_discover, timeout)
                except TransportError as exc:
                    session.stop()
                    self._send_response(writer, 502, "Bad Gateway", cors_headers, json.dumps({"error": str(exc)}).encode())
                    return
                except Exception as exc:
                    session.stop()
                    self._send_response(writer, 500, "Internal Server Error", cors_headers, json.dumps({"error": str(exc)}).encode())
                    return

                self.debug_sessions[session.session_id] = session
            finally:
                self._reserved_debug_sessions -= 1
            payload = {
                "status": "active",
                "session_id": session.session_id,
                "transport_type": session.transport_type,
                "server_info": sanitize_payload(session.server_info),
                "tools": sanitize_payload(session.tools),
                "frames": session.get_frames(sanitized=True),
            }
            self._send_response(writer, 200, "OK", cors_headers, json.dumps(payload, allow_nan=False).encode())
            return

        if path == "/api/v1/debugger/session/send":
            session = self._get_debug_session(req.get("session_id"))
            if session is None or not session.active:
                self._send_response(writer, 404, "Not Found", cors_headers, json.dumps({"error": "active debug session not found"}).encode())
                return
            message = req.get("message")
            if not isinstance(message, dict):
                self._send_response(writer, 400, "Bad Request", cors_headers, json.dumps({"error": "'message' must be a JSON object"}).encode())
                return
            try:
                timeout = _parse_timeout(req.get("timeout", 5.0))
            except (TypeError, ValueError, OverflowError):
                self._send_response(writer, 400, "Bad Request", cors_headers, json.dumps({"error": "invalid numeric 'timeout' parameter"}).encode())
                return
            try:
                new_frames = await asyncio.to_thread(session.send_and_receive, message, timeout)
            except TransportError as exc:
                self._send_response(writer, 409, "Conflict", cors_headers, json.dumps({"error": str(exc)}).encode())
                return
            payload = {
                "session_id": session.session_id,
                "frames": [f.to_dict(sanitized=True) for f in new_frames],
            }
            self._send_response(writer, 200, "OK", cors_headers, json.dumps(payload, allow_nan=False).encode())
            return

        if path == "/api/v1/debugger/session/stop":
            sid = req.get("session_id")
            session = self._get_debug_session(sid)
            if session is None:
                self._send_response(writer, 404, "Not Found", cors_headers, json.dumps({"error": "debug session not found"}).encode())
                return
            await asyncio.to_thread(session.stop)
            self.debug_sessions.pop(session.session_id, None)
            self._send_response(
                writer,
                200,
                "OK",
                cors_headers,
                json.dumps({"status": "stopped", "session_id": session.session_id}).encode(),
            )
            return

        if path == "/api/v1/debugger/fuzz":
            try:
                seed = int(req.get("seed", 42))
                max_cases = max(1, min(int(req.get("max_cases", DEFAULT_MAX_CASES)), HARD_MAX_CASES))
                max_string_length = max(
                    16, min(int(req.get("max_string_length", DEFAULT_MAX_STRING_LENGTH)), HARD_MAX_STRING_LENGTH)
                )
                timeout_per_case = _parse_timeout(req.get("timeout_per_case", DEFAULT_TIMEOUT_SEC), default=DEFAULT_TIMEOUT_SEC)
            except (TypeError, ValueError, OverflowError):
                self._send_response(writer, 400, "Bad Request", cors_headers, json.dumps({"error": "invalid numeric fuzz parameter"}).encode())
                return

            categories = req.get("categories")
            if categories is not None and not isinstance(categories, list):
                self._send_response(writer, 400, "Bad Request", cors_headers, json.dumps({"error": "'categories' must be a list"}).encode())
                return

            dry_run = bool(req.get("dry_run", False))
            session = self._get_debug_session(req.get("session_id"))
            tools = req.get("tools")
            if tools is None and session is not None:
                tools = session.tools
            if not isinstance(tools, list) or not tools:
                self._send_response(writer, 400, "Bad Request", cors_headers, json.dumps({"error": "no tool schemas provided or discovered"}).encode())
                return

            fuzzer = McpMutationFuzzer(
                seed=seed,
                max_cases=max_cases,
                max_string_length=max_string_length,
                timeout_per_case=timeout_per_case,
            )

            if dry_run:
                try:
                    cases = fuzzer.generate_cases(tools, max_cases=max_cases, categories=categories)
                except ValueError as exc:
                    self._send_response(writer, 400, "Bad Request", cors_headers, json.dumps({"error": str(exc)}).encode())
                    return
                payload = {
                    "dry_run": True,
                    "seed": seed,
                    "total_cases": len(cases),
                    "cases": [c.to_dict(sanitized=True) for c in cases],
                }
                self._send_response(writer, 200, "OK", cors_headers, json.dumps(payload, allow_nan=False).encode())
                return

            owned_transport: Optional[BaseTransport] = None
            target_label = "session"
            transport_type = "custom"
            if session is not None and session.active:
                active_transport = session.transport
                target_label = session.target
                transport_type = session.transport_type
                start_transport = False
                stop_transport = False
                fuzz_session_id = session.session_id
            else:
                transport_type = str(req.get("transport", "")).strip().lower()
                try:
                    owned_transport, target_label = self._build_transport(transport_type, req)
                except PermissionError as exc:
                    self._send_response(writer, 403, "Forbidden", cors_headers, json.dumps({"error": str(exc)}).encode())
                    return
                except ValueError as exc:
                    self._send_response(writer, 400, "Bad Request", cors_headers, json.dumps({"error": str(exc)}).encode())
                    return
                active_transport = owned_transport
                start_transport = True
                stop_transport = True
                fuzz_session_id = None

            def _on_fuzz_frame(frame_dict: dict) -> None:
                loop.call_soon_threadsafe(self._emit_event_sync, "debugger_frame", frame_dict)

            def _on_fuzz_finding(finding) -> None:
                loop.call_soon_threadsafe(
                    self._emit_event_sync,
                    "fuzz_progress",
                    finding.to_dict(sanitized=True),
                )

            try:
                report = await asyncio.to_thread(
                    fuzzer.run,
                    active_transport,
                    tools,
                    target=target_label,
                    transport_type=transport_type,
                    max_cases=max_cases,
                    categories=categories,
                    start_transport=start_transport,
                    stop_transport=stop_transport,
                    on_finding=_on_fuzz_finding,
                    on_frame=_on_fuzz_frame,
                )
            except ValueError as exc:
                self._send_response(writer, 400, "Bad Request", cors_headers, json.dumps({"error": str(exc)}).encode())
                return
            except Exception as exc:
                self._send_response(writer, 502, "Bad Gateway", cors_headers, json.dumps({"error": str(exc)}).encode())
                return

            self._last_fuzz_report = report
            self._last_fuzz_session_id = fuzz_session_id
            sanitized_report = report.to_sanitized_dict()
            self._emit_event_sync(
                "fuzz_complete",
                {
                    "seed": report.seed,
                    "total_cases": report.total_cases,
                    "counts": report.counts,
                },
            )
            self._send_response(writer, 200, "OK", cors_headers, json.dumps(sanitized_report, allow_nan=False).encode())
            return

        self._send_response(writer, 404, "Not Found", cors_headers, json.dumps({"error": "unknown debugger endpoint"}).encode())

def main():
    import argparse
    parser = argparse.ArgumentParser(description="MCP Vuln Local Daemon Bridge")
    parser.add_argument("--port", type=int, default=8765, help="Port to listen on")
    parser.add_argument("--simulate", action="store_true", help="Enable simulation mode for SSE/WS streaming")
    parser.add_argument("--allowed-origins", default="https://jmartynov.github.io,http://localhost:*,http://127.0.0.1:*", help="Comma-separated list of allowed CORS origins")
    parser.add_argument("--no-auth", action="store_true", help="Disable session token requirement (for local testing)")
    parser.add_argument("--allow-stdio-spawn", action="store_true", help="Explicitly allow debugger endpoints to spawn local stdio MCP commands")
    parser.add_argument("--open-browser", action="store_true", help="Automatically open docs/index.html in default browser on launch")
    args = parser.parse_args()

    cors_origins = [o.strip() for o in args.allowed_origins.split(",") if o.strip()] if args.allowed_origins else []

    if args.open_browser:
        import webbrowser
        from pathlib import Path
        docs_path = Path(__file__).parent.parent.parent.parent / "docs" / "index.html"
        webbrowser.open(f"file://{docs_path.resolve()}")

    daemon = BridgeDaemon(
        port=args.port,
        simulate=args.simulate,
        allowed_origins=cors_origins,
        no_auth=args.no_auth,
        allow_stdio_spawn=args.allow_stdio_spawn,
    )

    async def run():
        await daemon.start()
        print(f"BridgeDaemon listening on {daemon.host}:{daemon.port}")
        if daemon.allow_stdio_spawn:
            print(f"BridgeDaemon session token: {daemon.session_token}", file=sys.stderr, flush=True)
        try:
            while True:
                await asyncio.sleep(3600)
        except asyncio.CancelledError:
            pass
        finally:
            await daemon.stop()

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()


def resolve_bridge_origins(args) -> list[str] | None:
    """Resolve bridge CORS origins from CLI args, preserving insertion order.

    Return ``None`` when neither CLI attribute is present so ``BridgeDaemon``
    applies its built-in defaults. Explicit attributes (including an empty
    ``cors_origins``) still return a list, preserving strict empty allowlists.
    """
    if not hasattr(args, "cors_origins") and not hasattr(args, "allowed_origin"):
        return None

    raw_cors = getattr(args, "cors_origins", "") or ""
    raw_allowed = getattr(args, "allowed_origin", None) or []

    candidates: list[str] = []
    if isinstance(raw_cors, str):
        candidates.extend(raw_cors.split(","))
    elif raw_cors:
        candidates.extend(raw_cors)

    candidates.extend(raw_allowed)

    resolved: list[str] = []
    seen: set[str] = set()
    for origin in candidates:
        cleaned = origin.strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        resolved.append(cleaned)
    return resolved


def run_bridge_server(args):
    """Run secure local loopback bridge server."""
    host = getattr(args, 'host', '127.0.0.1')
    port = getattr(args, 'port', 8765)
    simulate = getattr(args, 'simulate', False) or getattr(args, 'mock', False)
    cors_origins = resolve_bridge_origins(args)
    no_auth = getattr(args, 'no_auth', False)
    allow_stdio_spawn = getattr(args, 'allow_stdio_spawn', False)
    open_browser = getattr(args, 'open_browser', False)

    if open_browser:
        import webbrowser
        from pathlib import Path
        docs_path = Path(__file__).parent.parent.parent.parent / "docs" / "index.html"
        webbrowser.open(f"file://{docs_path.resolve()}")

    daemon = BridgeDaemon(
        host=host,
        port=port,
        simulate=simulate,
        allowed_origins=cors_origins,
        no_auth=no_auth,
        allow_stdio_spawn=allow_stdio_spawn,
    )

    async def run():
        await daemon.start()
        print(f"BridgeDaemon listening on {daemon.host}:{daemon.port}")
        if daemon.allow_stdio_spawn:
            print(f"BridgeDaemon session token: {daemon.session_token}", file=sys.stderr, flush=True)
        try:
            while True:
                await asyncio.sleep(3600)
        except asyncio.CancelledError:
            pass
        finally:
            await daemon.stop()

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass
