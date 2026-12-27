import collections
import json
import logging
import queue
import shlex
import subprocess
import threading
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from typing import Any, Callable, Dict, Optional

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
        return get_ssl_context(insecure=self.insecure)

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

        def read_sse():
            try:
                data_lines: list[str] = []
                event_name: Optional[str] = None
                while not self._stop_event.is_set():
                    try:
                        line = self.sse_response.readline(MAX_HTTP_RESPONSE_BYTES)
                    except TimeoutError:
                        continue
                    if not line:
                        break
                    if len(line) >= MAX_HTTP_RESPONSE_BYTES and not line.endswith(b"\n"):
                        raise TransportProtocolError(
                            f"SSE line exceeded {MAX_HTTP_RESPONSE_BYTES} bytes."
                        )
                    try:
                        decoded = line.decode("utf-8").rstrip("\r\n")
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
        self._stop_event.set()
        if self.sse_response:
            try:
                self.sse_response.close()
            except Exception:
                pass
            self.sse_response = None
        if hasattr(self, 'queue'):
            self.queue.put(_SENTINEL)
        if self.sse_thread and self.sse_thread.is_alive():
            try:
                # We can't interrupt readline directly safely, but closing the socket usually does it
                pass
            except Exception:
                pass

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
    """MCP Streamable HTTP transport (single-endpoint POST JSON / SSE responses)."""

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
        self._queue: queue.Queue = queue.Queue()
        self._lock = threading.Lock()

    def _get_ssl_context(self):
        return get_ssl_context(insecure=self.insecure)

    def start(self) -> None:
        self._active = True
        self.session_id = None
        self._queue = queue.Queue()

    def stop(self) -> None:
        self._active = False
        self._queue.put(_SENTINEL)

    def _read_bounded(self, response: Any) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = response.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > self.max_response_bytes:
                raise TransportProtocolError(
                    f"Streamable HTTP response exceeded {self.max_response_bytes} bytes."
                )
            chunks.append(chunk)
        return b"".join(chunks)

    def _parse_sse_messages(self, raw_text: str) -> list[Dict[str, Any]]:
        messages: list[Dict[str, Any]] = []
        data_lines: list[str] = []
        for line in raw_text.splitlines():
            if not line.strip():
                if data_lines:
                    payload = "\n".join(data_lines)
                    try:
                        parsed = json.loads(payload)
                        if isinstance(parsed, dict):
                            messages.append(parsed)
                        elif isinstance(parsed, list):
                            messages.extend(item for item in parsed if isinstance(item, dict))
                    except json.JSONDecodeError:
                        pass
                    data_lines = []
                continue
            if line.startswith("data:"):
                val = line[5:]
                if val.startswith(" "):
                    val = val[1:]
                data_lines.append(val)
        if data_lines:
            payload = "\n".join(data_lines)
            try:
                parsed = json.loads(payload)
                if isinstance(parsed, dict):
                    messages.append(parsed)
                elif isinstance(parsed, list):
                    messages.extend(item for item in parsed if isinstance(item, dict))
            except json.JSONDecodeError:
                pass
        return messages

    def send(self, message: Dict[str, Any]) -> None:
        if not self._active:
            raise TransportError("Transport is not active.")

        req_headers = dict(self.headers)
        req_headers["Content-Type"] = "application/json"
        req_headers["Accept"] = "application/json, text/event-stream"
        if self.session_id:
            req_headers["Mcp-Session-Id"] = self.session_id

        data = json.dumps(message, allow_nan=False).encode("utf-8")
        req = urllib.request.Request(
            self.url, data=data, headers=req_headers, method="POST"
        )
        try:
            with urllib.request.urlopen(
                req, timeout=self.timeout, context=self._get_ssl_context()
            ) as response:
                sid = response.headers.get("Mcp-Session-Id") or response.headers.get("mcp-session-id")
                if sid:
                    self.session_id = sid
                content_type = (response.headers.get("Content-Type") or "").lower()
                raw = self._read_bounded(response)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise TransportAuthError(f"Authentication failed: HTTP {e.code}")
            raise TransportError(f"HTTP error during Streamable HTTP POST: {e}")
        except TimeoutError:
            raise TransportTimeoutError(
                f"Timeout of {self.timeout}s exceeded during Streamable HTTP POST."
            )
        except TransportError:
            raise
        except Exception as e:
            raise TransportError(f"Failed to send Streamable HTTP message: {e}")

        if not raw.strip():
            return

        raw_text = raw.decode("utf-8", errors="replace")
        if "text/event-stream" in content_type:
            for msg in self._parse_sse_messages(raw_text):
                self._queue.put(msg)
            return

        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as e:
            raise TransportProtocolError(f"Invalid JSON in Streamable HTTP response: {e}")

        if isinstance(parsed, dict):
            self._queue.put(parsed)
        elif isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, dict):
                    self._queue.put(item)
        else:
            raise TransportProtocolError("Streamable HTTP response must be a JSON object or array.")

    def receive(self, timeout: Optional[float] = None) -> Dict[str, Any]:
        if not self._active and self._queue.empty():
            raise TransportError("Transport is not active.")
        effective_timeout = self.timeout if timeout is None else timeout
        try:
            item = self._queue.get(timeout=effective_timeout)
        except queue.Empty:
            raise TransportTimeoutError(
                f"Timeout of {effective_timeout}s exceeded while waiting for response."
            )
        if item is _SENTINEL:
            self._queue.put(_SENTINEL)
            raise TransportError("Streamable HTTP transport closed.")
        return item
