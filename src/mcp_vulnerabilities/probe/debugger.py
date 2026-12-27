"""Ordered JSON-RPC protocol trace session wrapper for MCP transports."""

from __future__ import annotations

import collections
import json
import logging
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from mcp_vulnerabilities.probe.client import LEGACY_PROTOCOL_VERSION
from mcp_vulnerabilities.probe.fuzzer import sanitize_payload, sanitize_string, utc_now_iso
from mcp_vulnerabilities.probe.transport import (
    BaseTransport,
    TransportError,
    TransportTimeoutError,
)

logger = logging.getLogger(__name__)


def _rpc_ids_equal(expected: Any, actual: Any) -> bool:
    """Compare JSON-RPC ids strictly so bools do not match ints."""
    if type(expected) is not type(actual):
        return False
    return expected == actual


@dataclass
class ProtocolTraceFrame:
    """Single ordered frame recorded during an interactive debug session."""

    seq: int
    session_id: str
    direction: str  # "outbound" | "inbound" | "event" | "error"
    timestamp: str
    payload: Dict[str, Any]
    latency_ms: Optional[float] = None
    correlation: Optional[str] = None  # "unsolicited" | "stale"
    expected_id: Any = None

    def to_dict(self, sanitized: bool = True) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "seq": self.seq,
            "session_id": self.session_id,
            "direction": self.direction,
            "timestamp": self.timestamp,
            "latency_ms": round(self.latency_ms, 3) if self.latency_ms is not None else None,
            "payload": sanitize_payload(self.payload) if sanitized else self.payload,
        }
        if self.correlation is not None:
            data["correlation"] = self.correlation
        if self.correlation in ("unsolicited", "stale") or self.expected_id is not None:
            data["expected_id"] = (
                sanitize_payload(self.expected_id) if sanitized else self.expected_id
            )
        return data


class ProtocolDebugSession:
    """Stateful wrapper around any MCP ``BaseTransport`` with ordered tracing."""

    def __init__(
        self,
        transport: BaseTransport,
        *,
        transport_type: str = "custom",
        target: str = "unknown",
        session_id: Optional[str] = None,
        max_frames: int = 1000,
        on_frame: Optional[Callable[[ProtocolTraceFrame], None]] = None,
    ):
        self.transport = transport
        self.transport_type = transport_type
        self.target = target
        self.session_id = session_id or uuid.uuid4().hex[:12]
        self.max_frames = max(10, min(int(max_frames), 5000))
        self.on_frame = on_frame
        self._frames: collections.deque[ProtocolTraceFrame] = collections.deque(
            maxlen=self.max_frames
        )
        self._lock = threading.Lock()
        self._seq = 0
        self._next_id = 1
        self.active = False
        self.tools: List[Dict[str, Any]] = []
        self.server_info: Dict[str, Any] = {}
        self.capabilities: Dict[str, Any] = {}

    def _record(
        self,
        direction: str,
        payload: Dict[str, Any],
        latency_ms: Optional[float] = None,
        correlation: Optional[str] = None,
        expected_id: Any = None,
    ) -> ProtocolTraceFrame:
        with self._lock:
            self._seq += 1
            frame = ProtocolTraceFrame(
                seq=self._seq,
                session_id=self.session_id,
                direction=direction,
                timestamp=utc_now_iso(),
                latency_ms=latency_ms,
                payload=payload,
                correlation=correlation,
                expected_id=expected_id,
            )
            self._frames.append(frame)
        if self.on_frame is not None:
            try:
                self.on_frame(frame)
            except Exception:
                pass
        return frame

    def start(self) -> None:
        if self.active:
            return
        self.transport.start()
        self.active = True
        self._record(
            "event",
            {
                "event": "session_started",
                "transport_type": self.transport_type,
                "target": sanitize_string(self.target),
            },
        )

    def stop(self) -> None:
        try:
            self.transport.stop()
        except Exception:
            pass
        if self.active:
            self.active = False
            self._record(
                "event",
                {"event": "session_stopped", "transport_type": self.transport_type},
            )

    def next_request_id(self) -> int:
        with self._lock:
            rid = self._next_id
            self._next_id += 1
            return rid

    def send_and_receive(
        self,
        message: Dict[str, Any],
        timeout: float = 5.0,
    ) -> List[ProtocolTraceFrame]:
        """Send a JSON-RPC message and record ordered request/response frames."""
        if not self.active:
            raise TransportError("Debug session is not active.")
        if not isinstance(message, dict):
            raise TransportError("JSON-RPC message must be a JSON object.")

        recorded: List[ProtocolTraceFrame] = []
        t0 = time.monotonic()
        recorded.append(self._record("outbound", message))

        try:
            self.transport.send(message)
        except Exception as exc:
            latency_ms = (time.monotonic() - t0) * 1000.0
            recorded.append(
                self._record(
                    "error",
                    {"error": str(exc), "phase": "send"},
                    latency_ms=latency_ms,
                )
            )
            return recorded

        # Notifications omit "id" and do not expect a response frame.
        if "id" not in message:
            return recorded

        expected_id = message["id"]
        deadline = t0 + max(0.0, float(timeout))
        attempts = 0

        try:
            while True:
                remaining = deadline - time.monotonic()
                if attempts > 0 and remaining <= 0.0:
                    raise TransportTimeoutError(
                        f"Timeout of {timeout}s exceeded while waiting for response id={expected_id!r}."
                    )
                attempts += 1
                response = self.transport.receive(timeout=max(0.0, remaining))
                latency_ms = (time.monotonic() - t0) * 1000.0

                if not isinstance(response, dict):
                    logger.debug(
                        "Session %s discarded non-object frame while waiting for id=%r",
                        self.session_id,
                        expected_id,
                    )
                    recorded.append(
                        self._record(
                            "event",
                            {"raw": response},
                            latency_ms=latency_ms,
                            correlation="unsolicited",
                            expected_id=expected_id,
                        )
                    )
                    continue

                if "id" not in response or (
                    "method" in response
                    and "result" not in response
                    and "error" not in response
                ):
                    logger.debug(
                        "Session %s recorded unsolicited frame while waiting for id=%r: %s",
                        self.session_id,
                        expected_id,
                        response.get("method"),
                    )
                    recorded.append(
                        self._record(
                            "event",
                            response,
                            latency_ms=latency_ms,
                            correlation="unsolicited",
                            expected_id=expected_id,
                        )
                    )
                    continue

                if not _rpc_ids_equal(expected_id, response["id"]):
                    logger.debug(
                        "Session %s recorded stale/mismatched response id=%r while waiting for id=%r",
                        self.session_id,
                        response.get("id"),
                        expected_id,
                    )
                    recorded.append(
                        self._record(
                            "event",
                            response,
                            latency_ms=latency_ms,
                            correlation="stale",
                            expected_id=expected_id,
                        )
                    )
                    continue

                recorded.append(
                    self._record("inbound", response, latency_ms=latency_ms)
                )
                break
        except Exception as exc:
            latency_ms = (time.monotonic() - t0) * 1000.0
            recorded.append(
                self._record(
                    "error",
                    {"error": str(exc), "phase": "receive"},
                    latency_ms=latency_ms,
                )
            )
        return recorded

    def initialize_and_discover(self, timeout: float = 5.0) -> List[ProtocolTraceFrame]:
        """Run standard MCP initialize + tools/list handshake with tracing."""
        frames: List[ProtocolTraceFrame] = []
        init_req = {
            "jsonrpc": "2.0",
            "id": self.next_request_id(),
            "method": "initialize",
            "params": {
                "protocolVersion": LEGACY_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "mcp-vuln-debugger", "version": "1.0.0"},
            },
        }
        init_frames = self.send_and_receive(init_req, timeout=timeout)
        frames.extend(init_frames)
        for frame in init_frames:
            if frame.direction == "inbound" and isinstance(frame.payload.get("result"), dict):
                result = frame.payload["result"]
                self.server_info = result.get("serverInfo", {})
                self.capabilities = result.get("capabilities", {})

        frames.extend(
            self.send_and_receive(
                {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                timeout=timeout,
            )
        )

        tools_req = {
            "jsonrpc": "2.0",
            "id": self.next_request_id(),
            "method": "tools/list",
            "params": {},
        }
        tools_frames = self.send_and_receive(tools_req, timeout=timeout)
        frames.extend(tools_frames)
        for frame in tools_frames:
            if frame.direction == "inbound" and isinstance(frame.payload.get("result"), dict):
                tools = frame.payload["result"].get("tools", [])
                if isinstance(tools, list):
                    self.tools = tools
        return frames

    def get_frames(self, sanitized: bool = True) -> List[Dict[str, Any]]:
        with self._lock:
            snapshot = list(self._frames)
        return [frame.to_dict(sanitized=sanitized) for frame in snapshot]

    def export_trace_dict(self) -> Dict[str, Any]:
        return {
            "schema": "mcp-vulnerabilities/protocol-trace/v1",
            "session_id": self.session_id,
            "transport_type": self.transport_type,
            "target": sanitize_string(self.target),
            "active": self.active,
            "server_info": sanitize_payload(self.server_info),
            "tools": sanitize_payload(self.tools),
            "frames": self.get_frames(sanitized=True),
        }

    def export_trace_json(self, indent: int = 2) -> str:
        return json.dumps(self.export_trace_dict(), indent=indent, allow_nan=False)
