import collections
import json
import logging
import queue
import shlex
import socket
import subprocess
import threading
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from typing import Any, Callable, Dict, Optional

from mcp_fingerprints.transport import McpHttpClient

from mcp_vulnerabilities.ssl_utils import get_ssl_context

logger = logging.getLogger(__name__)

_SENTINEL = object()
MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB bounded read


class TransportError(Exception):
    pass


class TransportTimeoutError(TransportError):
    pass


class BaseTransport(ABC):
    @abstractmethod
    def start(self) -> None:
        pass

    @abstractmethod
    def stop(self) -> None:
        pass

    @abstractmethod
    def send(self, message: Dict[str, Any]) -> None:
        pass

    @abstractmethod
    def receive(self, timeout: float = 5.0) -> Dict[str, Any]:
        pass


class StdioTransport(BaseTransport):
    def __init__(
        self,
        command: str,
        args: Optional[list[str]] = None,
        env: Optional[Dict[str, str]] = None,
        cwd: Optional[str] = None,
    ):
        self.command = command
        self.args = args
        self.env = env
        self.cwd = cwd
        self.process: Optional[subprocess.Popen] = None
        self.stderr_buffer: collections.deque[str] = collections.deque(maxlen=100)
        self._stderr_thread: Optional[threading.Thread] = None
        self._stdout_thread: Optional[threading.Thread] = None
        self._stdout_queue: queue.Queue = queue.Queue()

    @property
    def last_stderr_lines(self) -> list[str]:
        return list(self.stderr_buffer)

    def _drain_stderr(self) -> None:
        if not self.process or not self.process.stderr:
            return
        try:
            for line in iter(self.process.stderr.readline, ""):
                if not line:
                    break
                self.stderr_buffer.append(line.rstrip())
        except Exception:
            pass

    def _drain_stdout(self) -> None:
        if not self.process or not self.process.stdout:
            return
        try:
            for line in iter(self.process.stdout.readline, ""):
                if not line:
                    break
                line_str = line.strip()
                if not line_str:
                    continue
                try:
                    parsed = json.loads(line_str)
                    self._stdout_queue.put((parsed, None))
                except Exception:
                    if hasattr(self, 'stderr_buffer'):
                        if isinstance(line_str, bytes):
                            self.stderr_buffer.append("stdout noise: " + line_str.decode('utf-8', 'ignore'))
                        else:
                            self.stderr_buffer.append("stdout noise: " + line_str)
                    continue
            self._stdout_queue.put((None, None))
        except Exception as e:
            self._stdout_queue.put((None, e))

    def start(self) -> None:
        try:
            if not isinstance(self.command, str) or not self.command.strip():
                raise ValueError("Command must be a non-empty string.")
            if self.args is not None:
                if not isinstance(self.args, list) or not all(isinstance(a, str) for a in self.args):
                    raise ValueError("'args' must be a list of strings.")
                cmd_list = [self.command] + list(self.args)
            else:
                cmd_list = shlex.split(self.command)
                if not cmd_list:
                    raise ValueError("Command must be a non-empty string.")

            self.process = subprocess.Popen(
                cmd_list,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,  # Line buffered
                env=self.env,
                cwd=self.cwd,
            )

            self._stdout_queue = queue.Queue()
            self._stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
            self._stderr_thread.start()
            self._stdout_thread = threading.Thread(target=self._drain_stdout, daemon=True)
            self._stdout_thread.start()
        except Exception as e:
            raise TransportError(f"Failed to start subprocess: {e}")

    def stop(self) -> None:
        if self.process:
            self.process.terminate()
            try:
                self.process.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self.process.kill()
                try:
                    self.process.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass

            if self.process.stderr:
                try:
                    self.process.stderr.close()
                except Exception:
                    pass
            if self.process.stdin:
                try:
                    self.process.stdin.close()
                except Exception:
                    pass
            if self.process.stdout:
                try:
                    self.process.stdout.close()
                except Exception:
                    pass

            self.process = None
        if hasattr(self, '_stdout_queue'):
            self._stdout_queue.put((None, None))

    def send(self, message: Dict[str, Any]) -> None:
        if not self.process or not self.process.stdin:
            raise TransportError("Transport is not active.")
        try:
            line = json.dumps(message) + "\n"
            self.process.stdin.write(line)
            self.process.stdin.flush()
        except Exception as e:
            raise TransportError(f"Failed to send message: {e}")

    def receive(self, timeout: float = 5.0) -> Dict[str, Any]:
        if not self.process:
            raise TransportError("Transport is not active.")

        try:
            msg, error = self._stdout_queue.get(timeout=timeout)
        except queue.Empty:
            self.stop()
            raise TransportTimeoutError(
                f"Timeout of {timeout}s exceeded while waiting for response."
            )

        if error:
            raise TransportError(f"Error reading response: {error}")

        if msg is None:
            if self.process and self.process.poll() is not None:
                raise TransportError("Subprocess exited unexpectedly.")
            raise TransportError("Empty response received.")

        return msg


class TransportAuthError(TransportError):
    pass


class TransportProtocolError(TransportError):
    pass


def _translate_library_error(exc: Exception) -> TransportError:
    if isinstance(exc, TransportError):
        return exc
    name = type(exc).__name__.lower()
    message = str(exc)
    low = message.lower()
    if (
        "auth" in name
        or "401" in message
        or "403" in message
        or "unauthorized" in low
        or "forbidden" in low
    ):
        return TransportAuthError(message)
    if "timeout" in name or "timed out" in low or "timeout" in low:
        return TransportTimeoutError(message)
    if (
        "protocol" in name
        or "sse" in low
        or "invalid json" in low
        or "unexpected" in low
    ):
        return TransportProtocolError(message)
    return TransportError(message)


def _build_mcp_client(
    *,
    headers: Optional[Dict[str, str]] = None,
    insecure: bool = False,
    allow_private_ips: bool = False,
    client_name: str = "mcp-fingerprints",
) -> Any:
    """Instantiate the canonical ``McpHttpClient`` using keyword arguments only."""
    return McpHttpClient(
        allow_private_ips=allow_private_ips,
        insecure=insecure,
        client_name=client_name,
        default_headers=dict(headers) if headers else None,
    )


def _merge_default_headers(
    headers: Optional[Dict[str, str]], defaults: Dict[str, str]
) -> Dict[str, str]:
    """Return ``headers`` with ``defaults`` filled in for missing keys (case-insensitive)."""
    merged: Dict[str, str] = dict(headers or {})
    existing = {key.lower() for key in merged}
    for key, value in defaults.items():
        if key.lower() not in existing:
            merged[key] = value
    return merged


def _finalize_diag_fields(
    fields: list[tuple[str, Any]], seen: set[str]
) -> list[tuple[str, Any]]:
    preview = None
    for key, value in fields:
        if key in ("body_preview", "body_excerpt") and value:
            preview = value
            break
    if preview is not None:
        for alias in ("body_preview", "body_excerpt"):
            if alias not in seen:
                seen.add(alias)
                fields.append((alias, preview))
    if "leak_indicators" not in seen:
        seen.add("leak_indicators")
        fields.append(("leak_indicators", []))
    return fields


def _diag_fields(diag: Any) -> list[tuple[str, Any]]:
    """Collect ``(name, value)`` pairs from a diagnostic mapping or object."""
    if diag is None:
        return []

    fields: list[tuple[str, Any]] = []
    seen: set[str] = set()

    if isinstance(diag, dict):
        for key, value in diag.items():
            fields.append((str(key), value))
            seen.add(str(key))
        return _finalize_diag_fields(fields, seen)

    def _add(name: str, value: Any) -> None:
        if name in seen:
            return
        seen.add(name)
        fields.append((name, value))

    tuple_fields = getattr(diag, "_fields", None)
    if isinstance(tuple_fields, (list, tuple)):
        for name in tuple_fields:
            try:
                _add(str(name), getattr(diag, name))
            except Exception:
                continue
    data = getattr(diag, "__dict__", None)
    if isinstance(data, dict):
        for key, value in data.items():
            _add(str(key), value)
    for cls in type(diag).__mro__:
        slots = getattr(cls, "__slots__", ())
        if isinstance(slots, str):
            slots = (slots,)
        for slot in slots:
            if slot in ("__dict__", "__weakref__"):
                continue
            try:
                value = getattr(diag, slot)
            except Exception:
                continue
            _add(str(slot), value)
    return _finalize_diag_fields(fields, seen)


def _diag_status(diag: Any) -> int:
    if diag is None:
        return 0
    fields = _diag_fields(diag)
    preferred = ("status_code", "status", "http_status", "code")
    for name in preferred:
        for key, value in fields:
            if key == name and isinstance(value, int):
                return value
    for key, value in fields:
        low = key.lower()
        if isinstance(value, int) and ("status" in low or low.endswith("code")):
            return value
    return 0


def _diag_error(diag: Any) -> Optional[str]:
    """Extract a non-empty transport-level error message from a diagnostic."""
    if diag is None:
        return None
    for key, value in _diag_fields(diag):
        if key in ("error", "err", "transport_error", "exception"):
            if value is None:
                continue
            text = str(value).strip()
            if text:
                return text
    return None


def _parse_rpc_text(text: str) -> Dict[str, Any]:
    if not text:
        return {}
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass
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
            val = line[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)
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


def _diag_rpc(diag: Any) -> Dict[str, Any]:
    if diag is None:
        return {}
    if isinstance(diag, dict) and ("result" in diag or "error" in diag):
        return diag

    def _pick_from(value: Any) -> Optional[Dict[str, Any]]:
        if isinstance(value, dict):
            if "result" in value or "error" in value:
                return value
            for nested in value.values():
                picked = _pick_from(nested)
                if picked:
                    return picked
            return None
        if isinstance(value, (list, tuple)):
            for item in value:
                if isinstance(item, dict) and ("result" in item or "error" in item):
                    return item
            for item in reversed(value):
                if isinstance(item, dict):
                    return item
            return None
        if isinstance(value, bytes):
            value = value.decode("utf-8", "replace")
        if isinstance(value, str) and value.strip():
            parsed = _parse_rpc_text(value)
            if parsed:
                return parsed
        return None

    fields = _diag_fields(diag)
    by_name: Dict[str, Any] = {}
    for key, value in fields:
        by_name.setdefault(key, value)

    preferred = (
        "messages",
        "events",
        "parsed",
        "rpc_messages",
        "data",
        "sse_events",
        "parsed_json",
        "rpc",
        "response",
        "message",
        "json",
        "json_body",
        "body_preview",
        "body_excerpt",
        "body",
        "response_body",
        "text",
        "content",
        "body_text",
        "response_text",
        "response_body_text",
        "raw_body",
        "payload",
        "response_data",
        "parsed_body",
    )
    for name in preferred:
        value = by_name.get(name)
        if value is None:
            try:
                value = getattr(diag, name)
            except Exception:
                value = None
        if value is None:
            continue
        picked = _pick_from(value)
        if picked:
            return picked

    for _key, value in fields:
        picked = _pick_from(value)
        if picked:
            return picked
    return {}


def _diag_has_body_preview(diag: Any) -> bool:
    """Return True when a diagnostic carries a non-empty body excerpt."""
    for key, value in _diag_fields(diag):
        if key in ("body_preview", "body_excerpt") and value:
            if isinstance(value, bytes):
                if value:
                    return True
            elif isinstance(value, str):
                if value.strip():
                    return True
    return False


def _extract_rpc_from_text(text: str) -> Dict[str, Any]:
    """Parse a JSON-RPC response from a plain JSON or SSE ``data:`` body."""
    return _parse_rpc_text(text)


def _diag_session_id(diag: Any) -> Optional[str]:
    if diag is None:
        return None
    fields = _diag_fields(diag)
    for key, value in fields:
        if key in ("session_id", "mcp_session_id") and value:
            return str(value)
    for _key, value in fields:
        if hasattr(value, "items"):
            pairs = list(value.items())
        elif isinstance(value, (list, tuple)):
            pairs = [
                item
                for item in value
                if isinstance(item, (list, tuple)) and len(item) == 2
            ]
        else:
            continue
        for header_key, header_value in pairs:
            if str(header_key).lower() == "mcp-session-id" and header_value:
                return str(header_value)
    for key, value in fields:
        if "session" in key.lower() and isinstance(value, str) and value:
            return value
    return None


def _set_client_session(client: Any, sid: str) -> None:
    for attr in ("session_id", "mcp_session_id"):
        if hasattr(client, attr):
            try:
                setattr(client, attr, sid)
                return
            except Exception:
                pass
    setter = getattr(client, "set_session_id", None)
    if callable(setter):
        try:
            setter(sid)
        except Exception:
            pass


def _call_raw_request(
    client: Any,
    url: str,
    payload: Dict[str, Any],
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 10.0,
) -> Any:
    raw = getattr(client, "raw_request", None)
    if not callable(raw):
        return None
    return raw(
        url,
        method="POST",
        headers=headers,
        body=payload,
        timeout=timeout,
    )


def _call_discover(
    client: Any,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 10.0,
) -> Any:
    discover = getattr(client, "discover", None)
    if not callable(discover):
        return None
    return discover(url, headers=headers, timeout=timeout)


class HttpSseTransport(BaseTransport):
    def __init__(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 5.0,
        insecure: bool = False,
        on_tools_list_changed: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.url = url
        self.headers = headers or {}
        self.timeout = timeout
        self.insecure = insecure
        self.session_id: Optional[str] = None
        self.on_tools_list_changed = on_tools_list_changed
        self.tools_list_changed_count: int = 0
        self.endpoint: Optional[str] = None
        self.sse_response: Optional[Any] = None
        self.sse_thread: Optional[threading.Thread] = None
        self.queue: queue.Queue = queue.Queue()
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._error: Optional[Exception] = None
        self._endpoint_event = threading.Event()

    def _get_ssl_context(self):
        if not self.url.lower().startswith("https://"):
            return None
        return get_ssl_context(insecure=self.insecure)

    @staticmethod
    def _response_socket(response: Any) -> Any:
        """Best-effort access to the socket backing an ``HTTPResponse``."""
        stream = getattr(response, "fp", None)
        raw = getattr(stream, "raw", None)
        sock = getattr(raw, "_sock", None)
        if sock is not None and hasattr(sock, "settimeout"):
            return sock
        return None

    def _clear_read_timeout(self, response: Any) -> None:
        """Disable the read timeout on the long-lived SSE stream socket.

        The SSE connection is expected to idle between events; the request
        timeout only bounds connection setup and POST requests.
        """
        sock = self._response_socket(response)
        if sock is None:
            return
        try:
            sock.settimeout(None)
        except OSError:
            logger.debug("Unable to clear SSE read timeout.", exc_info=True)

    def start(self) -> None:
        self._stop_event.clear()
        self._endpoint_event.clear()
        self.queue = queue.Queue()
        self._error = None

        req_headers = dict(self.headers)
        req_headers["Accept"] = "text/event-stream"
        req_headers["Cache-Control"] = "no-cache"

        req = urllib.request.Request(self.url, headers=req_headers)

        try:
            self.sse_response = urllib.request.urlopen(
                req, timeout=self.timeout, context=self._get_ssl_context()
            )
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise TransportAuthError(f"Authentication failed: HTTP {e.code}")
            raise TransportError(f"HTTP error during SSE connection: {e}")
        except urllib.error.URLError as e:
            raise TransportError(f"URL error during SSE connection: {e}")
        except Exception as e:
            raise TransportError(f"Failed to connect to SSE endpoint: {e}")

        self._clear_read_timeout(self.sse_response)

        def _read_chunk() -> bytes:
            response = self.sse_response
            if response is None:
                return b""
            read1 = getattr(response, "read1", None)
            if callable(read1):
                return read1(65536)
            return response.read(1)

        def read_sse():
            try:
                data_lines: list[str] = []
                event_name: Optional[str] = None
                buffer = b""
                while not self._stop_event.is_set():
                    while b"\n" not in buffer:
                        try:
                            chunk = _read_chunk()
                        except TimeoutError:
                            if self._stop_event.is_set():
                                return
                            raise
                        if not chunk:
                            return
                        if (
                            len(buffer) + len(chunk) > MAX_HTTP_RESPONSE_BYTES
                            and b"\n" not in chunk
                        ):
                            raise TransportProtocolError(
                                f"SSE line exceeded {MAX_HTTP_RESPONSE_BYTES} bytes."
                            )
                        buffer += chunk
                    raw_line, buffer = buffer.split(b"\n", 1)
                    try:
                        decoded = raw_line.decode("utf-8").rstrip("\r")
                    except UnicodeDecodeError:
                        continue

                    if not decoded.strip():
                        # End of event
                        effective_event = event_name or "message"
                        data = "\n".join(data_lines)
                        if effective_event == "endpoint" and data:
                            candidate = urllib.parse.urljoin(
                                self.url, data.strip()
                            )
                            parsed_base = urllib.parse.urlparse(self.url)
                            parsed_ep = urllib.parse.urlparse(candidate)
                            if (
                                parsed_ep.scheme not in ("http", "https")
                                or parsed_ep.scheme.lower() != parsed_base.scheme.lower()
                                or parsed_ep.netloc.lower() != parsed_base.netloc.lower()
                            ):
                                raise ValueError(
                                    f"Rejected cross-origin or non-HTTP SSE endpoint: {candidate!r}"
                                )
                            self.endpoint = candidate
                            self._endpoint_event.set()
                        elif effective_event == "message" and data:
                            try:
                                msg = json.loads(data)
                            except json.JSONDecodeError:
                                msg = None
                            if msg is not None:
                                if (
                                    isinstance(msg, dict)
                                    and msg.get("method") == "notifications/tools/list_changed"
                                ):
                                    self.tools_list_changed_count += 1
                                    if self.on_tools_list_changed is not None:
                                        try:
                                            self.on_tools_list_changed(msg)
                                        except Exception:
                                            logger.exception(
                                                "on_tools_list_changed callback failed"
                                            )
                                self.queue.put(msg)
                        data_lines = []
                        event_name = None
                        continue

                    if decoded.startswith("event:"):
                        event_name = decoded[6:].strip()
                    elif decoded.startswith("data:"):
                        value = decoded[5:]
                        if value.startswith(" "):
                            value = value[1:]
                        data_lines.append(value)
            except Exception as e:
                if not self._stop_event.is_set():
                    self._error = e
            finally:
                self._endpoint_event.set()
                self.stop()

        self.sse_thread = threading.Thread(target=read_sse, daemon=True)
        self.sse_thread.start()

        # Wait for endpoint event
        if not self._endpoint_event.wait(timeout=self.timeout):
            self.stop()
            raise TransportProtocolError("Timeout waiting for 'endpoint' SSE event.")
        if self._error is not None:
            err = self._error
            self.stop()
            if isinstance(err, ValueError):
                raise err
            raise TransportProtocolError(f"Failed during SSE endpoint negotiation: {err}")
        if not self.endpoint:
            self.stop()
            raise TransportProtocolError("SSE stream closed before receiving 'endpoint' event.")

    def stop(self) -> None:
        """Stop the SSE reader, unblocking any pending socket read."""
        self._stop_event.set()
        response = self.sse_response
        self.sse_response = None
        if response is not None:
            sock = self._response_socket(response)
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            try:
                response.close()
            except Exception:
                pass
        if hasattr(self, 'queue'):
            self.queue.put(_SENTINEL)

    def send(self, message: Dict[str, Any]) -> None:
        if not self.endpoint:
            raise TransportError("Transport is not fully initialized (no endpoint).")

        req_headers = dict(self.headers)
        req_headers["Content-Type"] = "application/json"
        data = json.dumps(message).encode("utf-8")

        req = urllib.request.Request(
            self.endpoint, data=data, headers=req_headers, method="POST"
        )
        try:
            with urllib.request.urlopen(
                req, timeout=self.timeout, context=self._get_ssl_context()
            ) as response:
                try:
                    session_header = response.headers.get("Mcp-Session-Id")
                except Exception:
                    session_header = None
                if session_header:
                    self.session_id = session_header
                total = 0
                while True:
                    chunk = response.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_HTTP_RESPONSE_BYTES:
                        raise TransportProtocolError(
                            f"SSE POST response exceeded {MAX_HTTP_RESPONSE_BYTES} bytes."
                        )
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise TransportAuthError(f"Authentication failed: HTTP {e.code}")
            raise TransportError(f"HTTP error during POST: {e}")
        except TransportError:
            raise
        except Exception as e:
            raise TransportError(f"Failed to send message: {e}")

    def receive(self, timeout: Optional[float] = None) -> Dict[str, Any]:
        if timeout is None:
            timeout = self.timeout

        if self._error:
            raise TransportError(f"Error in SSE stream: {self._error}")

        try:
            item = self.queue.get(timeout=timeout)
        except queue.Empty:
            if self._error:
                raise TransportError(f"Error in SSE stream: {self._error}")
            if self._stop_event.is_set():
                raise TransportError("SSE stream closed unexpectedly.")
            raise TransportTimeoutError(
                f"Timeout of {timeout}s exceeded while waiting for response."
            )

        if item is _SENTINEL:
            self.queue.put(_SENTINEL)
            if self._error:
                raise TransportError(f"Error in SSE stream: {self._error}")
            raise TransportError("SSE stream closed unexpectedly.")

        return item


class StreamableHttpTransport(BaseTransport):
    """Streamable HTTP transport backed by ``mcp_fingerprints.transport``."""

    def __init__(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 5.0,
        insecure: bool = False,
        max_response_bytes: int = MAX_HTTP_RESPONSE_BYTES,
    ):
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise TransportError(f"Unsupported Streamable HTTP URL: {url!r}")
        self.url = url
        self.headers = dict(headers or {})
        self.timeout = timeout
        self.insecure = insecure
        self.max_response_bytes = max_response_bytes
        self.session_id: Optional[str] = None
        self._active = False
        self._client: Optional[Any] = None
        self._pending: queue.Queue = queue.Queue()
        self._raw_mode = False

    def _get_ssl_context(self):
        return get_ssl_context(insecure=self.insecure)

    def _build_client(self) -> Any:
        return _build_mcp_client(
            insecure=self.insecure,
            allow_private_ips=True,
        )

    def start(self) -> None:
        self._active = True
        self.session_id = None
        self._pending = queue.Queue()
        self._client = self._build_client()
        self._raw_mode = callable(getattr(self._client, "raw_request", None))

    def stop(self) -> None:
        self._active = False
        client = self._client
        self._client = None
        if client is not None:
            stop_fn = getattr(client, "stop", None)
            if callable(stop_fn):
                try:
                    stop_fn()
                except Exception:
                    pass

    def _sync_session(self) -> None:
        if self._client is not None:
            sid = getattr(self._client, "session_id", None)
            if sid:
                self.session_id = sid

    def send(self, message: Dict[str, Any]) -> None:
        if not self._active or self._client is None:
            raise TransportError("Transport is not active.")
        if self._raw_mode:
            headers = _merge_default_headers(
                self.headers,
                {
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                },
            )
            if self.session_id:
                headers["Mcp-Session-Id"] = self.session_id
            try:
                diag = _call_raw_request(
                    self._client,
                    self.url,
                    message,
                    headers=headers or None,
                    timeout=self.timeout,
                )
            except TransportError:
                raise
            except Exception as e:
                raise _translate_library_error(e) from e
            diag_error = _diag_error(diag)
            if diag_error:
                raise _translate_library_error(Exception(diag_error))
            status = _diag_status(diag)
            if status in (401, 403):
                raise TransportAuthError(f"Authentication failed: HTTP {status}")
            if status in (404, 405):
                raise TransportProtocolError(
                    f"Endpoint returned HTTP {status}; not a Streamable HTTP endpoint."
                )
            sid = _diag_session_id(diag)
            if sid:
                self.session_id = sid
                _set_client_session(self._client, sid)
            rpc = _diag_rpc(diag)
            if status == 400:
                if rpc:
                    self._pending.put(rpc)
                    return
                if message.get("method") == "server/discover":
                    self._pending.put(
                        {
                            "jsonrpc": "2.0",
                            "id": message.get("id"),
                            "error": {
                                "code": -32601,
                                "message": "HTTP 400 on server/discover",
                            },
                        }
                    )
                    return
                raise TransportProtocolError(f"Endpoint returned HTTP {status}.")
            if 400 <= status <= 599 and not rpc:
                raise TransportProtocolError(f"Endpoint returned HTTP {status}.")
            if (
                not rpc
                and status == 200
                and message.get("id") is not None
                and _diag_has_body_preview(diag)
            ):
                rpc = self._refetch_full_response(message, headers)
            if rpc:
                self._pending.put(rpc)
            return
        send_fn = getattr(self._client, "send", None)
        if not callable(send_fn):
            raise TransportError("Underlying transport does not support send().")
        try:
            send_fn(message)
        except TransportError:
            raise
        except Exception as e:
            raise _translate_library_error(e) from e
        finally:
            self._sync_session()

    def _refetch_full_response(
        self, message: Dict[str, Any], headers: Optional[Dict[str, str]]
    ) -> Dict[str, Any]:
        """Re-issue a POST and parse the full body when a diagnostic was truncated."""
        req_headers = _merge_default_headers(
            headers,
            {
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
        )
        if self.session_id and not any(
            key.lower() == "mcp-session-id" for key in req_headers
        ):
            req_headers["Mcp-Session-Id"] = self.session_id
        data = json.dumps(message).encode("utf-8")
        req = urllib.request.Request(
            self.url, data=data, headers=req_headers, method="POST"
        )
        chunks: list[bytes] = []
        rpc: Dict[str, Any] = {}
        try:
            with urllib.request.urlopen(
                req, timeout=self.timeout, context=self._get_ssl_context()
            ) as response:
                try:
                    session_header = response.headers.get("Mcp-Session-Id")
                except Exception:
                    session_header = None
                if session_header:
                    self.session_id = session_header
                    _set_client_session(self._client, session_header)
                read1 = getattr(response, "read1", None)
                total = 0
                while True:
                    if callable(read1):
                        chunk = read1(65536)
                    else:
                        chunk = response.read(1)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > self.max_response_bytes:
                        raise TransportProtocolError(
                            f"Response exceeded {self.max_response_bytes} bytes."
                        )
                    chunks.append(chunk)
                    candidate = _extract_rpc_from_text(
                        b"".join(chunks).decode("utf-8", "replace")
                    )
                    if candidate and candidate.get("id") == message.get("id"):
                        rpc = candidate
                        break
        except TransportError:
            raise
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise TransportAuthError(
                    f"Authentication failed: HTTP {exc.code}"
                ) from exc
            raise TransportProtocolError(
                f"Endpoint returned HTTP {exc.code}."
            ) from exc
        except Exception:
            logger.debug(
                "Full-body Streamable HTTP refetch failed.", exc_info=True
            )
            return {}

        if rpc:
            return rpc
        body_text = b"".join(chunks).decode("utf-8", "replace")
        return _extract_rpc_from_text(body_text)

    def receive(self, timeout: Optional[float] = None) -> Dict[str, Any]:
        if not self._active or self._client is None:
            raise TransportError("Transport is not active.")
        effective_timeout = self.timeout if timeout is None else timeout
        if self._raw_mode:
            try:
                return self._pending.get(timeout=effective_timeout)
            except queue.Empty:
                raise TransportTimeoutError(
                    f"Timeout of {effective_timeout}s exceeded while waiting for response."
                )
        try:
            return self._client.receive(timeout=effective_timeout)
        except TransportError:
            raise
        except Exception as e:
            raise _translate_library_error(e) from e
        finally:
            self._sync_session()


def connect_http_client(
    client_cls: Any,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 5.0,
    surfaces: Any = None,
    transport_mode: str = "auto",
) -> Any:
    """Connect a probe client over HTTP, auto-detecting Streamable vs legacy SSE."""
    mode = (transport_mode or "auto").lower()
    factories: list[Callable[[], BaseTransport]] = []
    if mode in ("auto", "streamable", "streamable-http", "streamable_http"):
        factories.append(
            lambda: StreamableHttpTransport(url, headers=headers, timeout=timeout)
        )
    if mode in ("auto", "sse", "legacy-sse", "legacy_sse", "http-sse"):
        factories.append(
            lambda: HttpSseTransport(url, headers=headers, timeout=timeout)
        )
    if not factories:
        factories.append(
            lambda: StreamableHttpTransport(url, headers=headers, timeout=timeout)
        )

    last_error: Optional[Exception] = None
    for factory in factories:
        transport: Optional[BaseTransport] = None
        try:
            transport = factory()
            client = client_cls(transport)
            if surfaces is not None:
                try:
                    client.connect_and_discover(timeout=timeout, surfaces=surfaces)
                except TypeError:
                    client.connect_and_discover(timeout=timeout)
            else:
                client.connect_and_discover(timeout=timeout)
            return client
        except Exception as exc:
            last_error = exc
            if transport is not None:
                try:
                    transport.stop()
                except Exception:
                    pass
    if last_error is not None:
        raise last_error
    raise TransportError(f"Unable to connect to {url} using transport mode {mode!r}.")
