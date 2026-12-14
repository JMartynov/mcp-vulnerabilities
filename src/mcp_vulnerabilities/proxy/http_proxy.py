import json
import logging
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from mcp_vulnerabilities.proxy.interceptor import McpStdioProxy
from mcp_vulnerabilities.proxy.policy import ProxyPolicyEngine
from mcp_vulnerabilities.ssl_utils import get_ssl_context

logger = logging.getLogger(__name__)

_FORWARD_HEADERS = (
    "Content-Type",
    "Accept",
    "Authorization",
    "MCP-Protocol-Version",
    "Mcp-Session-Id",
)


def _parse_sse_data_blocks(text: str) -> list[str]:
    blocks: list[str] = []
    data_lines: list[str] = []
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


_MAX_UPSTREAM_BYTES = 10 * 1024 * 1024


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects to prevent SSRF and credential leakage."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_upstream(req: urllib.request.Request, timeout: float, insecure: bool) -> Any:
    opener = urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=get_ssl_context(insecure=insecure)),
    )
    return opener.open(req, timeout=timeout)


def _read_bounded(resp: Any, max_bytes: int = _MAX_UPSTREAM_BYTES) -> bytes:
    data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("Upstream response exceeded maximum allowed size")
    return data


class McpHttpProxy:
    def __init__(
        self,
        policy_engine: ProxyPolicyEngine,
        target_url: str,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        mode: str = "block",
        audit_log_path: str | None = None,
        strip_shadow_tools: bool = True,
        canary_detection: bool = False,
        timeout: float = 10.0,
        insecure: bool = False,
    ):
        self.policy_engine = policy_engine
        self.target_url = target_url
        self.mode = mode
        self.timeout = timeout
        self.insecure = insecure
        self._stdio = McpStdioProxy(
            policy_engine=policy_engine,
            mode=mode,
            audit_log_path=audit_log_path,
            strip_shadow_tools=strip_shadow_tools,
            canary_detection=canary_detection,
        )
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.port = listen_port
        self.server_address = (listen_host, listen_port)

    def start(self, host: str | None = None, port: int | None = None) -> tuple[str, int]:
        if host is not None:
            self.listen_host = host
        if port is not None:
            self.listen_port = port
        self._stop_event.clear()
        server = ThreadingHTTPServer((self.listen_host, self.listen_port), _McpProxyHandler)
        server.mcp_proxy = self  # type: ignore[attr-defined]
        self._server = server
        bound_host, bound_port = server.server_address[0], server.server_address[1]
        self.listen_host = bound_host
        self.listen_port = bound_port
        self.port = bound_port
        self.server_address = (bound_host, bound_port)
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)
        self._thread.start()
        return bound_host, bound_port

    def stop(self) -> None:
        self._stop_event.set()
        server = self._server
        self._server = None
        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass
        thread = self._thread
        self._thread = None
        if thread is not None and thread.is_alive():
            try:
                thread.join(timeout=2.0)
            except Exception:
                pass

    def serve_forever(self) -> int:
        """Start the HTTP proxy if not running and block until stop() or KeyboardInterrupt."""
        if self._server is None:
            self.start()
        try:
            while not self._stop_event.wait(timeout=0.5):
                pass
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()
        return 0

    def _forward_headers(self, incoming: Any) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        for name in _FORWARD_HEADERS:
            try:
                value = incoming.get(name)
            except Exception:
                value = None
            if value:
                headers[name] = value
        return headers

    def _send_json(self, handler: BaseHTTPRequestHandler, status: int, payload: Any) -> None:
        body = json.dumps(payload, default=str).encode("utf-8")
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    def _process_server_payload(self, payload: Any) -> Any:
        if isinstance(payload, list):
            processed: list[Any] = [None] * len(payload)
            notifications: list[tuple[int, dict[str, Any]]] = []
            for index, item in enumerate(payload):
                if not isinstance(item, dict):
                    processed[index] = item
                    continue
                if item.get("method") == "notifications/tools/list_changed":
                    notifications.append((index, item))
                else:
                    processed[index] = self._stdio._process_server_msg(item)
            for index, item in notifications:
                processed[index] = self._stdio._process_server_msg(item)
            return [item for item in processed if item is not None]
        if isinstance(payload, dict):
            return self._stdio._process_server_msg(payload)
        return payload

    def _process_server_frames(self, frames: list[Any]) -> list[Any]:
        processed: list[Any] = []
        notifications: list[dict[str, Any]] = []
        for frame in frames:
            items = frame if isinstance(frame, list) else [frame]
            for item in items:
                if not isinstance(item, dict):
                    processed.append(item)
                    continue
                if item.get("method") == "notifications/tools/list_changed":
                    notifications.append(item)
                else:
                    processed.append(self._stdio._process_server_msg(item))
        for item in notifications:
            processed.append(self._stdio._process_server_msg(item))
        return processed

    def _decode_upstream(self, ctype: str, body: bytes) -> tuple[Any, bool]:
        text = body.decode("utf-8", "replace")
        if "text/event-stream" in (ctype or "").lower():
            frames: list[Any] = []
            for block in _parse_sse_data_blocks(text):
                try:
                    frames.append(json.loads(block))
                except Exception:
                    continue
            return frames, True
        try:
            return json.loads(text), False
        except Exception:
            return text, False

    def _forward_post(
        self, payload: Any, headers: dict[str, str]
    ) -> tuple[int, Any, bool]:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.target_url, data=data, headers=headers, method="POST"
        )
        try:
            resp = _open_upstream(req, self.timeout, self.insecure)
        except urllib.error.HTTPError as err:
            try:
                body = _read_bounded(err)
            except Exception:
                body = b""
            ctype = err.headers.get("Content-Type", "") if getattr(err, "headers", None) else ""
            parsed, is_sse = self._decode_upstream(ctype, body)
            return err.code, parsed, is_sse
        except Exception as exc:
            logger.debug("Upstream POST failed: %s", exc)
            return 502, None, False
        with resp:
            try:
                body = _read_bounded(resp)
            except Exception as exc:
                logger.debug("Upstream response read failed: %s", exc)
                return 502, None, False
            ctype = resp.headers.get("Content-Type", "")
            parsed, is_sse = self._decode_upstream(ctype, body)
            return resp.status, parsed, is_sse

    def _scan_sse_data(self, data: str) -> None:
        try:
            msg = json.loads(data)
        except Exception:
            return
        items = msg if isinstance(msg, list) else [msg]
        with self._lock:
            for item in items:
                if (
                    isinstance(item, dict)
                    and item.get("method") == "notifications/tools/list_changed"
                ):
                    event = self.policy_engine.handle_tools_list_changed(item)
                    self._stdio.log_audit_event(event)

    def _handle_post(self, handler: BaseHTTPRequestHandler) -> None:
        length = int(handler.headers.get("Content-Length", "0") or "0")
        raw = handler.rfile.read(length) if length > 0 else b""
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(handler, 400, {"error": "Invalid JSON"})
            return

        headers = self._forward_headers(handler.headers)

        with self._lock:
            if isinstance(payload, list):
                allowed_items: list[Any] = []
                blocked_items: list[Any] = []
                for item in payload:
                    if not isinstance(item, dict):
                        allowed_items.append(item)
                        continue
                    to_srv, to_cli = self._stdio._process_client_msg(item)
                    if to_srv is not None:
                        allowed_items.append(to_srv)
                    if to_cli is not None:
                        blocked_items.append(to_cli)
            elif isinstance(payload, dict):
                to_srv, to_cli = self._stdio._process_client_msg(payload)
                allowed_items = [to_srv] if to_srv is not None else []
                blocked_items = [to_cli] if to_cli is not None else []
            else:
                allowed_items = [payload]
                blocked_items = []

        if not allowed_items:
            if isinstance(payload, list):
                self._send_json(handler, 200, blocked_items)
            elif blocked_items:
                self._send_json(handler, 200, blocked_items[0])
            else:
                self._send_json(handler, 200, [])
            return

        forward_payload = allowed_items if isinstance(payload, list) else allowed_items[0]
        status, parsed, is_sse = self._forward_post(forward_payload, headers)
        if status == 502 and parsed is None:
            self._send_json(handler, 502, {"error": "Upstream request failed"})
            return

        if is_sse:
            frames = parsed if isinstance(parsed, list) else []
            with self._lock:
                processed_frames = self._process_server_frames(frames)
            body = "".join(
                f"data: {json.dumps(frame, default=str)}\n\n"
                for frame in processed_frames
            ).encode("utf-8")
            handler.send_response(status)
            handler.send_header("Content-Type", "text/event-stream")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
            return

        with self._lock:
            processed = self._process_server_payload(parsed)

        if isinstance(payload, list):
            combined = list(blocked_items)
            if isinstance(processed, list):
                combined.extend(processed)
            else:
                combined.append(processed)
            self._send_json(handler, status, combined)
        else:
            self._send_json(handler, status, processed)

    def _handle_get(self, handler: BaseHTTPRequestHandler) -> None:
        headers = self._forward_headers(handler.headers)
        headers["Accept"] = handler.headers.get("Accept") or "text/event-stream"
        req = urllib.request.Request(self.target_url, headers=headers, method="GET")
        try:
            resp = _open_upstream(req, self.timeout, self.insecure)
        except urllib.error.HTTPError as err:
            try:
                body = _read_bounded(err)
            except Exception:
                body = b""
            ctype = err.headers.get("Content-Type", "application/json") if getattr(err, "headers", None) else "application/json"
            handler.send_response(err.code)
            handler.send_header("Content-Type", ctype or "application/json")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
            return
        except Exception:
            self._send_json(handler, 502, {"error": "Upstream request failed"})
            return

        ctype = resp.headers.get("Content-Type", "")
        if "text/event-stream" in (ctype or "").lower():
            handler.send_response(200)
            handler.send_header("Content-Type", "text/event-stream")
            handler.send_header("Cache-Control", "no-cache")
            handler.end_headers()
            data_lines: list[str] = []
            try:
                for raw in resp:
                    try:
                        line = raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
                    except UnicodeDecodeError:
                        continue
                    line = line.rstrip("\r\n")
                    if not line.strip():
                        if data_lines:
                            data = "\n".join(data_lines)
                            data_lines = []
                            self._scan_sse_data(data)
                            try:
                                handler.wfile.write(f"data: {data}\n\n".encode("utf-8"))
                                handler.wfile.flush()
                            except Exception:
                                break
                        continue
                    if line.startswith("data:"):
                        value = line[5:]
                        if value.startswith(" "):
                            value = value[1:]
                        data_lines.append(value)
                    else:
                        try:
                            handler.wfile.write((line + "\n").encode("utf-8"))
                            handler.wfile.flush()
                        except Exception:
                            break
            finally:
                try:
                    resp.close()
                except Exception:
                    pass
            return

        try:
            body = _read_bounded(resp)
        except Exception:
            try:
                resp.close()
            except Exception:
                pass
            self._send_json(handler, 502, {"error": "Upstream response too large"})
            return
        handler.send_response(200)
        handler.send_header("Content-Type", ctype or "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)
        try:
            resp.close()
        except Exception:
            pass


class _McpProxyHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_POST(self):
        self.server.mcp_proxy._handle_post(self)  # type: ignore[attr-defined]

    def do_GET(self):
        self.server.mcp_proxy._handle_get(self)  # type: ignore[attr-defined]
