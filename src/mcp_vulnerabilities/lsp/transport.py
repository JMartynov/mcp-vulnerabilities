"""Pure-stdlib JSON-RPC 2.0 Content-Length framing over binary stdio streams."""

from __future__ import annotations

import json
from typing import Any, BinaryIO

MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MiB


class InvalidRequestError(ValueError):
    """Raised when a framed JSON message is valid JSON but not a JSON-RPC object."""


def read_message(stream: BinaryIO) -> dict[str, Any] | None:
    """Reads a single Content-Length framed JSON-RPC message from a binary stream.

    Returns ``None`` on clean EOF before any headers are read.
    Raises ``ValueError`` if headers are malformed, Content-Length is missing/invalid/
    duplicate/oversized, the stream ends mid-payload, or the payload is not valid JSON.
    Raises ``InvalidRequestError`` (a ``ValueError`` subclass) when the decoded JSON
    payload is not a JSON object.
    """
    headers: dict[str, str] = {}
    while True:
        raw_line = stream.readline()
        if not raw_line:
            if not headers:
                return None
            raise ValueError("Unexpected EOF while reading LSP headers")

        if raw_line in (b"\r\n", b"\n"):
            break

        try:
            line = raw_line.decode("ascii").rstrip("\r\n")
        except UnicodeDecodeError as exc:
            raise ValueError("Invalid non-ASCII LSP header line") from exc

        if ":" not in line:
            raise ValueError(f"Malformed LSP header line: {line!r}")

        name, value = line.split(":", 1)
        header_name = name.strip().lower()
        header_value = value.strip()
        if header_name == "content-length" and "content-length" in headers:
            raise ValueError("Duplicate Content-Length header in LSP message")
        headers[header_name] = header_value

    raw_length = headers.get("content-length")
    if raw_length is None:
        raise ValueError("Missing Content-Length header in LSP message")

    try:
        content_length = int(raw_length)
    except ValueError as exc:
        raise ValueError(f"Invalid Content-Length value: {raw_length!r}") from exc

    if content_length < 0:
        raise ValueError(f"Negative Content-Length value: {content_length}")

    if content_length > MAX_CONTENT_LENGTH:
        raise ValueError(
            f"Content-Length {content_length} exceeds maximum allowed {MAX_CONTENT_LENGTH}"
        )

    body = _read_exact(stream, content_length)
    if len(body) < content_length:
        raise ValueError(
            f"Unexpected EOF: expected {content_length} bytes, got {len(body)}"
        )

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid JSON payload in LSP message: {exc}") from exc

    if not isinstance(payload, dict):
        raise InvalidRequestError("LSP JSON-RPC payload must be a JSON object")

    return payload


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    """Reads up to ``size`` bytes from ``stream``, handling short reads."""
    if size == 0:
        return b""
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def write_message(stream: BinaryIO, payload: dict[str, Any]) -> None:
    """Serializes and writes a JSON-RPC message with LSP Content-Length framing."""
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
    stream.write(header)
    stream.write(body)
    stream.flush()
