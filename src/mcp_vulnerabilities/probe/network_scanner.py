"""
Network and Port MCP Scanner.
Performs fast concurrent TCP port pre-check and JSON-RPC 2.0 handshake across candidate paths.
"""

import asyncio
import hashlib
import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import List, Dict, Any, Optional

from mcp_fingerprints.transport import McpHttpClient

from mcp_vulnerabilities.probe.transport import (
    MAX_HTTP_RESPONSE_BYTES,
    _call_raw_request,
    _diag_has_body_preview,
    _diag_rpc,
    _diag_session_id,
    _diag_status,
    _merge_default_headers,
    _set_client_session,
)
from mcp_vulnerabilities.ssl_utils import get_ssl_context

logger = logging.getLogger(__name__)

DEFAULT_CANDIDATE_PATHS = ["/", "/sse", "/mcp", "/v1/mcp"]
DEFAULT_PORTS = [3000, 3001, 8000, 8080, 5000, 8765]
DEFAULT_SIGSTORE_IDENTITY = (
    "https://github.com/JMartynov/mcp-vulnerabilities/"
    ".github/workflows/sign_release.yml@refs/heads/main"
)
COMMON_PORTS = [80, 443, 3000, 3001, 5000, 8000, 8080, 8443, 8765]

_MAX_ATTESTATION_BYTES = 1024 * 1024


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects to prevent SSRF and credential leakage."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_url_no_redirect(
    req: urllib.request.Request, timeout: float, insecure: bool
) -> Any:
    opener = urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=get_ssl_context(insecure=insecure)),
    )
    return opener.open(req, timeout=timeout)


def _read_bounded(resp: Any, max_bytes: int = _MAX_ATTESTATION_BYTES) -> bytes:
    data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("Response exceeded maximum allowed size")
    return data


def _parse_sse_data_blocks(text: str) -> List[str]:
    blocks: List[str] = []
    data_lines: List[str] = []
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


def _extract_rpc_response(text: str) -> Dict[str, Any]:
    if not text:
        return {}
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass
    messages: List[Any] = []
    for block in _parse_sse_data_blocks(text):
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


def _post_json_via_urllib(
    url: str,
    payload: Dict[str, Any],
    *,
    headers: Optional[Dict[str, str]] = None,
    insecure: bool = False,
    timeout: Optional[float] = None,
) -> tuple[int, Dict[str, Any], Optional[str]]:
    """POST JSON via stdlib urllib, preserving no-redirect SSRF posture."""
    timeout_val = float(timeout) if timeout is not None else 10.0
    request_headers = _merge_default_headers(
        headers,
        {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        },
    )
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=request_headers,
        method="POST",
    )

    resp_headers: Any = None
    raw = b""
    status = 0
    try:
        with _open_url_no_redirect(
            req, timeout=timeout_val, insecure=insecure
        ) as resp:
            status = getattr(resp, "status", None)
            if status is None:
                try:
                    status = resp.getcode()
                except Exception:
                    status = 0
            resp_headers = getattr(resp, "headers", None)
            try:
                raw = _read_bounded(resp, max_bytes=MAX_HTTP_RESPONSE_BYTES)
            except Exception:
                raw = b""
    except urllib.error.HTTPError as err:
        status = err.code
        resp_headers = getattr(err, "headers", None)
        try:
            raw = _read_bounded(err, max_bytes=MAX_HTTP_RESPONSE_BYTES)
        except Exception:
            raw = b""
    except Exception:
        return 0, {}, None

    text = raw.decode("utf-8", "replace") if raw else ""
    rpc = _extract_rpc_response(text)
    sid: Optional[str] = None
    if hasattr(resp_headers, "get"):
        try:
            value = resp_headers.get("Mcp-Session-Id") or resp_headers.get(
                "mcp-session-id"
            )
        except Exception:
            value = None
        if isinstance(value, str) and value:
            sid = value
    return int(status or 0), rpc, sid


def _normalize_profiles(profiles: Any) -> Optional[List[Dict[str, Any]]]:
    """Coerce ``differential_profiles`` (str/JSON/list) into profile dicts."""
    if not profiles:
        return None
    if isinstance(profiles, str):
        text = profiles.strip()
        if not text:
            return None
        if text.startswith(("[", "{")):
            try:
                parsed = json.loads(text)
            except Exception:
                return None
            if isinstance(parsed, dict):
                return [parsed] if parsed else None
            if isinstance(parsed, list):
                return [p for p in parsed if isinstance(p, dict)] or None
            return None
        return [
            {"name": token.strip()}
            for token in text.split(",")
            if token.strip()
        ] or None
    if isinstance(profiles, dict):
        return [profiles] if profiles else None
    if isinstance(profiles, (list, tuple, set)):
        normalized = [p for p in profiles if isinstance(p, dict)]
        return normalized or None
    return None


def _get_field(obj: Any, *names: str, default: Any = None) -> Any:
    for name in names:
        if isinstance(obj, dict):
            if name in obj:
                return obj[name]
        elif hasattr(obj, name):
            return getattr(obj, name)
    return default


def _normalize_discovery(obj: Any) -> Dict[str, Any]:
    if obj is None:
        return {}
    if isinstance(obj, dict):
        if not obj:
            return {}
    elif not any(
        hasattr(obj, attr)
        for attr in ("protocolVersion", "protocol_version", "capabilities", "tools")
    ):
        return {}
    normalized: Dict[str, Any] = {
        "protocolVersion": _get_field(obj, "protocolVersion", "protocol_version"),
        "capabilities": _get_field(obj, "capabilities", default={}) or {},
        "tools": _get_field(obj, "tools", default=[]) or [],
        "prompts": _get_field(obj, "prompts", default=[]) or [],
        "resources": _get_field(obj, "resources", default=[]) or [],
    }
    reachable = _get_field(obj, "reachable", "is_reachable")
    if reachable is not None:
        normalized["reachable"] = bool(reachable)
    mcp_handshake = _get_field(obj, "mcp_handshake", "mcpHandshake", "handshake")
    if mcp_handshake is not None:
        normalized["mcp_handshake"] = bool(mcp_handshake)
    return normalized


def _client_receive(client: Any, timeout: float) -> Any:
    receive = getattr(client, "receive", None)
    if not callable(receive):
        return {}
    try:
        return receive(timeout=timeout)
    except TypeError:
        try:
            return receive(timeout)
        except TypeError:
            return receive()


def _raw_discover(
    client: Any,
    url: str,
    info: Dict[str, Any],
    headers: Optional[Dict[str, str]],
    timeout: float,
) -> Dict[str, Any]:
    protocol_version = "2025-03-26"
    init_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": protocol_version,
            "capabilities": {},
            "clientInfo": info,
        },
    }
    try:
        diag = _call_raw_request(
            client, url, init_payload, headers=headers, timeout=timeout
        )
    except Exception:
        return {}
    if _diag_status(diag) in (401, 403):
        return {}
    rpc = _diagnostic_rpc(diag)
    result = rpc.get("result") if isinstance(rpc, dict) else None
    if not isinstance(result, dict):
        return {}

    capabilities = result.get("capabilities")
    if not isinstance(capabilities, dict):
        capabilities = {}

    out: Dict[str, Any] = {
        "reachable": True,
        "mcp_handshake": True,
        "protocolVersion": result.get("protocolVersion", protocol_version),
        "capabilities": capabilities,
        "tools": [],
        "prompts": [],
        "resources": [],
    }

    base_headers: Dict[str, str] = dict(headers or {})
    sid = _diag_session_id(diag) or getattr(client, "session_id", None)
    if sid:
        _set_client_session(client, str(sid))
        base_headers["Mcp-Session-Id"] = str(sid)

    try:
        _call_raw_request(
            client,
            url,
            {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
            headers=base_headers or None,
            timeout=timeout,
        )
    except Exception:
        pass

    request_id = 2
    for cap_key, method in (
        ("tools", "tools/list"),
        ("prompts", "prompts/list"),
        ("resources", "resources/list"),
    ):
        if not capabilities.get(cap_key):
            continue
        try:
            resp_diag = _call_raw_request(
                client,
                url,
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "method": method,
                    "params": {},
                },
                headers=base_headers or None,
                timeout=timeout,
            )
            request_id += 1
        except Exception:
            continue
        resp_rpc = _diagnostic_rpc(resp_diag)
        payload = resp_rpc.get("result") if isinstance(resp_rpc, dict) else None
        if isinstance(payload, dict):
            items = payload.get(cap_key)
            if isinstance(items, list):
                out[cap_key] = items
    return out


def _manual_discover(
    client: Any,
    url: str,
    info: Dict[str, Any],
    headers: Optional[Dict[str, str]],
    timeout: float,
) -> Dict[str, Any]:
    if callable(getattr(client, "raw_request", None)):
        discovered = _raw_discover(client, url, info, headers, timeout)
        if discovered:
            return discovered

    send = getattr(client, "send", None)
    if not callable(send):
        return {}

    protocol_version = "2025-03-26"
    try:
        send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": protocol_version,
                    "capabilities": {},
                    "clientInfo": info,
                },
            }
        )
        init_resp = _client_receive(client, timeout)
    except Exception:
        return {}

    if not isinstance(init_resp, dict):
        return {}
    result = init_resp.get("result")
    if not isinstance(result, dict):
        return {}

    capabilities = result.get("capabilities")
    if not isinstance(capabilities, dict):
        capabilities = {}

    out: Dict[str, Any] = {
        "reachable": True,
        "mcp_handshake": True,
        "protocolVersion": result.get("protocolVersion", protocol_version),
        "capabilities": capabilities,
        "tools": [],
        "prompts": [],
        "resources": [],
    }

    request_id = 2
    for cap_key, method in (
        ("tools", "tools/list"),
        ("prompts", "prompts/list"),
        ("resources", "resources/list"),
    ):
        if not capabilities.get(cap_key):
            continue
        try:
            send(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "method": method,
                    "params": {},
                }
            )
            response = _client_receive(client, timeout)
            request_id += 1
        except Exception:
            continue
        if not isinstance(response, dict):
            continue
        payload = response.get("result")
        if isinstance(payload, dict):
            items = payload.get(cap_key)
            if isinstance(items, list):
                out[cap_key] = items
    return out


def _diagnostic_status(diag: Any) -> int:
    return _diag_status(diag)


def _diagnostic_messages(diag: Any) -> List[Dict[str, Any]]:
    messages: List[Any] = []
    for attr in ("messages", "events", "parsed", "data"):
        value = getattr(diag, attr, None)
        if isinstance(value, list):
            messages.extend(value)
        elif isinstance(value, dict):
            messages.append(value)
    body = getattr(diag, "body", None)
    if body is None:
        body = getattr(diag, "text", None)
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    if isinstance(body, str) and body:
        extracted = _extract_rpc_response(body)
        if extracted:
            messages.append(extracted)
    return [m for m in messages if isinstance(m, dict)]


def _diagnostic_rpc(diag: Any) -> Dict[str, Any]:
    return _diag_rpc(diag)


def _canonical_tool_hashes(tools: List[Dict[str, Any]]) -> tuple[str, Dict[str, str]]:
    toolset_hash: Optional[str] = None
    try:
        from mcp_fingerprints.canonicalizer import (
            compute_toolset_canonical_hash,
            compute_toolset_description_hash,
        )

        canonical_hash = compute_toolset_canonical_hash(tools)
        description_hash = compute_toolset_description_hash(tools)
        toolset_hash = f"{canonical_hash}:{description_hash}"
    except Exception:
        toolset_hash = None

    per_tool: Dict[str, str] = {}
    for tool in tools:
        name = str(tool.get("name", ""))
        tool_payload = json.dumps(tool, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        per_tool[name] = hashlib.sha256(tool_payload.encode("utf-8")).hexdigest()

    if toolset_hash is None:
        payload = json.dumps(tools, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        toolset_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return toolset_hash, per_tool


def _diff_tool_profiles(profile_tools: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    discrepancies: List[Dict[str, Any]] = []
    keys = [key for key in profile_tools.keys() if key]
    if len(keys) < 2:
        return discrepancies
    baseline_key = keys[0]
    baseline_hash, baseline_per_tool = _canonical_tool_hashes(profile_tools[baseline_key])
    for other_key in keys[1:]:
        other_hash, other_per_tool = _canonical_tool_hashes(profile_tools[other_key])
        for tool_name, base_tool_hash in baseline_per_tool.items():
            if tool_name not in other_per_tool:
                discrepancies.append({
                    "profile": other_key,
                    "baseline_profile": baseline_key,
                    "tool": tool_name,
                    "kind": "removed",
                })
            elif other_per_tool[tool_name] != base_tool_hash:
                discrepancies.append({
                    "profile": other_key,
                    "baseline_profile": baseline_key,
                    "tool": tool_name,
                    "kind": "modified",
                })
        for tool_name in other_per_tool:
            if tool_name not in baseline_per_tool:
                discrepancies.append({
                    "profile": other_key,
                    "baseline_profile": baseline_key,
                    "tool": tool_name,
                    "kind": "added",
                })
        if other_per_tool == baseline_per_tool and other_hash != baseline_hash:
            discrepancies.append({
                "profile": other_key,
                "baseline_profile": baseline_key,
                "tool": None,
                "kind": "toolset_hash_mismatch",
            })
    return discrepancies


def _check_sigstore(
    target_path: Optional[str | Path],
    bundle_path: Optional[str | Path],
    expected_identity: str,
    expected_issuer: str,
    require_sigstore: bool,
) -> bool:
    if not target_path or not bundle_path:
        return False
    try:
        from mcp_vulnerabilities.attestation.verifier import verify_sigstore_bundle

        res = verify_sigstore_bundle(
            Path(target_path),
            Path(bundle_path),
            expected_identity=expected_identity,
            expected_issuer=expected_issuer,
            require_sigstore=require_sigstore,
        )
        return bool(res.get("verified") if isinstance(res, dict) else res.verified)
    except Exception:
        return False


class NetworkMCPScanner:
    def __init__(self, timeout_ms: int = 200, candidate_paths: Optional[List[str]] = None, max_concurrency: int = 64):
        self.timeout = timeout_ms / 1000.0
        self.candidate_paths = candidate_paths or DEFAULT_CANDIDATE_PATHS
        self.semaphore = asyncio.Semaphore(max_concurrency)

    async def check_tcp_port(self, host: str, port: int) -> bool:
        """Fast concurrent TCP port pre-check with bounded concurrency."""
        async with self.semaphore:
            try:
                fut = asyncio.open_connection(host, port)
                _, writer = await asyncio.wait_for(fut, timeout=self.timeout)
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass
                return True
            except Exception:
                return False

    async def _post_json(
        self,
        url: str,
        payload: Dict[str, Any],
        headers: Optional[Dict[str, str]] = None,
        insecure: bool = False,
        *,
        allow_private_ips: bool = True,
        timeout: Optional[float] = None,
        session_holder: Optional[Dict[str, str]] = None,
    ) -> tuple[int, Dict[str, Any]]:
        timeout_val = self.timeout if timeout is None else timeout
        request_headers = _merge_default_headers(
            headers,
            {
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
        )

        def _sync() -> tuple[int, Dict[str, Any], Optional[str], bool]:
            try:
                client = McpHttpClient(
                    allow_private_ips=allow_private_ips,
                    insecure=insecure,
                )
                diag = _call_raw_request(
                    client,
                    url,
                    payload,
                    headers=request_headers or None,
                    timeout=timeout_val,
                )
            except Exception:
                return 0, {}, None, False
            return (
                _diagnostic_status(diag),
                _diagnostic_rpc(diag),
                _diag_session_id(diag),
                _diag_has_body_preview(diag),
            )

        try:
            status, rpc, sid, had_body_preview = await asyncio.to_thread(_sync)
        except Exception:
            status, rpc, sid, had_body_preview = 0, {}, None, False

        truncated_response = status == 200 and not rpc and had_body_preview
        if (status == 0 and not rpc) or truncated_response:
            fallback_headers = dict(request_headers)
            if session_holder and session_holder.get("session_id"):
                if not any(
                    key.lower() == "mcp-session-id" for key in fallback_headers
                ):
                    fallback_headers["Mcp-Session-Id"] = session_holder[
                        "session_id"
                    ]
            fallback_status, fallback_rpc, fallback_sid = (
                await self._post_json_via_httpx(
                    url,
                    payload,
                    headers=fallback_headers,
                    insecure=insecure,
                    timeout=timeout_val,
                )
            )
            if fallback_status or fallback_rpc:
                status = fallback_status or status
                rpc = fallback_rpc or rpc
                if fallback_sid:
                    sid = fallback_sid

        if sid and session_holder is not None:
            session_holder["session_id"] = sid
        return status, rpc

    async def _post_json_via_httpx(
        self,
        url: str,
        payload: Dict[str, Any],
        *,
        headers: Optional[Dict[str, str]] = None,
        insecure: bool = False,
        timeout: Optional[float] = None,
    ) -> tuple[int, Dict[str, Any], Optional[str]]:
        timeout_val = self.timeout if timeout is None else timeout
        request_headers = _merge_default_headers(
            headers,
            {
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
        )

        try:
            import httpx  # type: ignore
        except Exception:
            return await asyncio.to_thread(
                _post_json_via_urllib,
                url,
                payload,
                headers=request_headers,
                insecure=insecure,
                timeout=timeout_val,
            )
        try:
            async with httpx.AsyncClient(
                verify=not insecure,
                timeout=timeout_val,
            ) as client:
                response = await client.post(
                    url,
                    json=payload,
                    headers=request_headers or None,
                )
        except Exception:
            return 0, {}, None

        try:
            status = int(getattr(response, "status_code", 0) or 0)
        except Exception:
            status = 0
        resp_headers = getattr(response, "headers", None)
        content_type = ""
        if hasattr(resp_headers, "get"):
            try:
                content_type = str(resp_headers.get("content-type", "") or "")
            except Exception:
                content_type = ""
        data: Dict[str, Any] = {}
        if "text/event-stream" in content_type.lower():
            text = getattr(response, "text", None)
            if isinstance(text, str) and text.strip():
                data = _extract_rpc_response(text)
        else:
            try:
                parsed = response.json()
            except Exception:
                parsed = {}
            if isinstance(parsed, dict):
                data = parsed
        if not data:
            text = getattr(response, "text", None)
            if isinstance(text, str) and text.strip():
                data = _extract_rpc_response(text)

        sid: Optional[str] = None
        if hasattr(resp_headers, "get"):
            try:
                value = resp_headers.get("Mcp-Session-Id") or resp_headers.get(
                    "mcp-session-id"
                )
            except Exception:
                value = None
            if isinstance(value, str) and value:
                sid = value
        return status, data, sid

    async def _collect_surface_lists(
        self,
        url: str,
        capabilities: Dict[str, Any],
        *,
        headers: Dict[str, str],
        insecure: bool,
        allow_private_ips: bool,
        protocol_version: Optional[str],
        session_holder: Dict[str, str],
        out: Dict[str, Any],
        start_id: int = 2,
    ) -> None:
        request_id = start_id
        for cap_key in ("tools", "prompts", "resources"):
            if cap_key != "tools" and cap_key not in capabilities:
                continue
            method = f"{cap_key}/list"
            req_headers = dict(headers)
            if session_holder.get("session_id"):
                req_headers["Mcp-Session-Id"] = session_holder["session_id"]
            if protocol_version:
                req_headers["MCP-Protocol-Version"] = str(protocol_version)
            status, rpc = await self._post_json(
                url,
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "method": method,
                    "params": {},
                },
                headers=req_headers,
                insecure=insecure,
                allow_private_ips=allow_private_ips,
                session_holder=session_holder,
            )
            request_id += 1
            if status in (401, 403):
                continue
            result = rpc.get("result") if isinstance(rpc, dict) else None
            if isinstance(result, dict):
                items = result.get(cap_key)
                if isinstance(items, list):
                    out[cap_key] = items

    async def _handshake(
        self,
        url: str,
        client_info: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        insecure: bool = False,
        allow_private_ips: bool = False,
    ) -> Dict[str, Any]:
        info = (
            dict(client_info)
            if isinstance(client_info, dict)
            else {"name": "mcp-vuln-scanner", "version": "1.2.0"}
        )
        out: Dict[str, Any] = {
            "protocolVersion": None,
            "capabilities": {},
            "tools": [],
            "prompts": [],
            "resources": [],
            "reachable": False,
            "mcp_handshake": False,
        }

        base_headers: Dict[str, str] = dict(headers or {})
        if "User-Agent" not in base_headers:
            name = info.get("name")
            version = info.get("version")
            if name:
                base_headers["User-Agent"] = (
                    f"{name}/{version}" if version else str(name)
                )

        session_holder: Dict[str, str] = {}
        try:
            discover_headers = dict(base_headers)
            discover_headers["MCP-Protocol-Version"] = "2026-07-28"
            discover_payload = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "server/discover",
                "params": {"clientInfo": info},
            }
            status, rpc = await self._post_json(
                url,
                discover_payload,
                headers=discover_headers,
                insecure=insecure,
                allow_private_ips=allow_private_ips,
                session_holder=session_holder,
            )
            if status in (401, 403):
                return out

            result = rpc.get("result") if isinstance(rpc, dict) else None
            is_mcp2 = isinstance(result, dict) and (
                "protocolVersion" in result
                or "capabilities" in result
                or "serverInfo" in result
            )
            if is_mcp2:
                protocol_version = (
                    result.get("protocolVersion") or "2026-07-28"
                )
                raw_caps = result.get("capabilities")
                capabilities = (
                    raw_caps if isinstance(raw_caps, dict) else {}
                )
                out["reachable"] = True
                out["mcp_handshake"] = True
                out["protocolVersion"] = protocol_version
                out["capabilities"] = capabilities

                if session_holder.get("session_id"):
                    notif_headers = dict(base_headers)
                    notif_headers["Mcp-Session-Id"] = session_holder[
                        "session_id"
                    ]
                    notif_headers["MCP-Protocol-Version"] = str(
                        protocol_version
                    )
                    await self._post_json(
                        url,
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/initialized",
                            "params": {},
                        },
                        headers=notif_headers,
                        insecure=insecure,
                        allow_private_ips=allow_private_ips,
                        session_holder=session_holder,
                    )

                await self._collect_surface_lists(
                    url,
                    capabilities,
                    headers=base_headers,
                    insecure=insecure,
                    allow_private_ips=allow_private_ips,
                    protocol_version=str(protocol_version),
                    session_holder=session_holder,
                    out=out,
                )
                return out

            legacy_version = "2024-11-05"
            init_payload = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": legacy_version,
                    "capabilities": {},
                    "clientInfo": info,
                },
            }
            init_status, init_rpc = await self._post_json(
                url,
                init_payload,
                headers=dict(base_headers),
                insecure=insecure,
                allow_private_ips=allow_private_ips,
                session_holder=session_holder,
            )
            if init_status in (401, 403):
                return out
            init_result = (
                init_rpc.get("result")
                if isinstance(init_rpc, dict)
                else None
            )
            if not isinstance(init_result, dict):
                if init_status:
                    out["reachable"] = True
                return out

            protocol_version = (
                init_result.get("protocolVersion") or legacy_version
            )
            raw_caps = init_result.get("capabilities")
            capabilities = raw_caps if isinstance(raw_caps, dict) else {}
            out["reachable"] = True
            out["mcp_handshake"] = True
            out["protocolVersion"] = protocol_version
            out["capabilities"] = capabilities

            if session_holder.get("session_id"):
                notif_headers = dict(base_headers)
                notif_headers["Mcp-Session-Id"] = session_holder["session_id"]
                notif_headers["MCP-Protocol-Version"] = str(protocol_version)
                await self._post_json(
                    url,
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/initialized",
                        "params": {},
                    },
                    headers=notif_headers,
                    insecure=insecure,
                    allow_private_ips=allow_private_ips,
                    session_holder=session_holder,
                )

            await self._collect_surface_lists(
                url,
                capabilities,
                headers=base_headers,
                insecure=insecure,
                allow_private_ips=allow_private_ips,
                protocol_version=str(protocol_version),
                session_holder=session_holder,
                out=out,
            )
            return out
        except Exception as e:
            logger.debug(f"Handshake error on {url}: {e}")
            return out

    async def probe_endpoint(
        self,
        host: str,
        port: int,
        path: str,
        differential_profiles: Optional[List[Dict[str, Any]]] = None,
        require_sigstore: bool = False,
        expected_oidc_identity: Optional[str] = None,
        expected_oidc_issuer: str = "https://token.actions.githubusercontent.com",
        sigstore_bundle_path: Optional[str | Path] = None,
        sigstore_target_path: Optional[str | Path] = None,
        client_info: Optional[Dict[str, Any]] = None,
        scheme: str = "http",
        use_tls: bool = False,
        insecure: bool = False,
    ) -> Dict[str, Any]:
        """Perform JSON-RPC 2.0 handshake across candidate paths."""
        async with self.semaphore:
            effective_scheme = "https" if (use_tls or scheme == "https") else (scheme or "http")
            url = f"{effective_scheme}://{host}:{port}{path}"
            result = {
                "url": url,
                "host": host,
                "port": port,
                "path": path,
                "reachable": False,
                "mcp_handshake": False,
                "capabilities": {},
                "tools": [],
                "prompts": [],
                "resources": [],
                "selective_poisoning_detected": False,
                "differential_discrepancies": [],
                "sigstore_verified": False,
            }

            profiles = _normalize_profiles(differential_profiles)
            try:
                base = await self._handshake(
                    url,
                    client_info=client_info,
                    insecure=insecure,
                    allow_private_ips=True,
                )
                result["reachable"] = base["reachable"]
                result["mcp_handshake"] = base["mcp_handshake"]
                result["capabilities"] = base["capabilities"]
                result["tools"] = base["tools"]
                result["prompts"] = base["prompts"]
                result["resources"] = base["resources"]
                result["protocolVersion"] = base.get("protocolVersion")

                if profiles:
                    profile_tools: Dict[str, List[Dict[str, Any]]] = {}
                    for index, profile in enumerate(profiles):
                        raw_key = str(profile.get("name", "")) if isinstance(profile, dict) else ""
                        profile_key = raw_key.strip()
                        if not profile_key:
                            profile_key = f"profile-{index}"
                        if profile_key in profile_tools:
                            suffix = 2
                            while f"{profile_key}#{suffix}" in profile_tools:
                                suffix += 1
                            profile_key = f"{profile_key}#{suffix}"
                        profile_result = await self._handshake(
                            url,
                            client_info=profile,
                            insecure=insecure,
                            allow_private_ips=True,
                        )
                        profile_tools[profile_key] = profile_result.get("tools", []) or []
                    discrepancies = _diff_tool_profiles(profile_tools)
                    result["selective_poisoning_detected"] = bool(discrepancies)
                    result["differential_discrepancies"] = discrepancies

                if require_sigstore or (sigstore_target_path and sigstore_bundle_path):
                    if sigstore_target_path and sigstore_bundle_path:
                        result["sigstore_verified"] = _check_sigstore(
                            target_path=sigstore_target_path,
                            bundle_path=sigstore_bundle_path,
                            expected_identity=expected_oidc_identity
                            or DEFAULT_SIGSTORE_IDENTITY,
                            expected_issuer=expected_oidc_issuer,
                            require_sigstore=require_sigstore,
                        )
                    elif require_sigstore:
                        result["sigstore_verified"] = await self._verify_well_known_sigstore(
                            host=host,
                            port=port,
                            scheme=effective_scheme,
                            expected_identity=expected_oidc_identity
                            or DEFAULT_SIGSTORE_IDENTITY,
                            expected_issuer=expected_oidc_issuer,
                            insecure=insecure,
                        )
                    if require_sigstore and not result["sigstore_verified"]:
                        result["sigstore_status"] = "sigstore-required"
            except Exception as e:
                logger.debug(f"Probe error on {url}: {e}")

            return result

    def _http_get_sync(
        self, url: str, insecure: bool = False
    ) -> tuple[int, bytes, str]:
        req = urllib.request.Request(
            url, headers={"Accept": "application/json"}, method="GET"
        )
        try:
            with _open_url_no_redirect(req, self.timeout, insecure) as resp:
                body = _read_bounded(resp)
                return resp.status, body, resp.headers.get("Content-Type", "")
        except urllib.error.HTTPError as err:
            try:
                body = _read_bounded(err)
            except Exception:
                body = b""
            ctype = err.headers.get("Content-Type", "") if getattr(err, "headers", None) else ""
            return err.code, body, ctype
        except Exception:
            return 0, b"", ""

    async def _verify_well_known_sigstore(
        self,
        host: str,
        port: int,
        scheme: str,
        expected_identity: str,
        expected_issuer: str,
        insecure: bool = False,
    ) -> bool:
        url = f"{scheme}://{host}:{port}/.well-known/mcp-attestation.json"
        status, body, _ctype = await asyncio.to_thread(
            self._http_get_sync, url, insecure
        )
        if status != 200 or not body:
            return False
        try:
            doc = json.loads(body.decode("utf-8"))
        except Exception:
            return False
        if not isinstance(doc, dict):
            return False

        bundle_ref = (
            doc.get("bundle_url")
            or doc.get("sigstore_bundle_url")
            or doc.get("bundle")
            or doc.get("sigstore_bundle")
        )
        target_ref = (
            doc.get("target_url")
            or doc.get("artifact_url")
            or doc.get("manifest_url")
            or doc.get("target")
        )
        if not bundle_ref or not target_ref:
            return False

        base_url = f"{scheme}://{host}:{port}/"
        bundle_url = urllib.parse.urljoin(base_url, str(bundle_ref))
        target_url = urllib.parse.urljoin(base_url, str(target_ref))

        base_parsed = urllib.parse.urlparse(base_url)
        for candidate in (bundle_url, target_url):
            parsed_candidate = urllib.parse.urlparse(candidate)
            if (
                parsed_candidate.scheme != base_parsed.scheme
                or parsed_candidate.netloc != base_parsed.netloc
            ):
                return False

        bundle_status, bundle_bytes, _ = await asyncio.to_thread(
            self._http_get_sync, bundle_url, insecure
        )
        target_status, target_bytes, _ = await asyncio.to_thread(
            self._http_get_sync, target_url, insecure
        )
        if (
            bundle_status != 200
            or not bundle_bytes
            or target_status != 200
            or not target_bytes
        ):
            return False

        try:
            import tempfile
            from mcp_vulnerabilities.attestation.verifier import verify_sigstore_bundle

            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                bundle_path = tmp_path / "bundle.json"
                target_path = tmp_path / "target.json"
                bundle_path.write_bytes(bundle_bytes)
                target_path.write_bytes(target_bytes)
                res = verify_sigstore_bundle(
                    target_path,
                    bundle_path,
                    expected_identity=expected_identity,
                    expected_issuer=expected_issuer,
                    require_sigstore=True,
                )
                return bool(res.get("verified") if isinstance(res, dict) else res.verified)
        except Exception:
            return False

    async def scan_target(
        self,
        host: str,
        ports: Optional[List[int]] = None,
        scheme: str = "http",
        use_tls: bool = False,
        insecure: bool = False,
        require_sigstore: bool = False,
        differential_profiles: Optional[List[Dict[str, Any]]] = None,
        expected_oidc_identity: Optional[str] = None,
        expected_oidc_issuer: str = "https://token.actions.githubusercontent.com",
    ) -> List[Dict[str, Any]]:
        ports = ports or DEFAULT_PORTS
        tasks = []
        for port in ports:
            if await self.check_tcp_port(host, port):
                for path in self.candidate_paths:
                    tasks.append(
                        self.probe_endpoint(
                            host,
                            port,
                            path,
                            scheme=scheme,
                            use_tls=use_tls,
                            insecure=insecure,
                            require_sigstore=require_sigstore,
                            differential_profiles=differential_profiles,
                            expected_oidc_identity=expected_oidc_identity,
                            expected_oidc_issuer=expected_oidc_issuer,
                        )
                    )
        if tasks:
            return await asyncio.gather(*tasks)
        return []

def _parse_ports(ports_arg: Any) -> List[int]:
    if ports_arg is None:
        return list(DEFAULT_PORTS)
    if isinstance(ports_arg, (list, tuple, set)):
        parsed = []
        for item in ports_arg:
            try:
                parsed.append(int(item))
            except Exception:
                continue
        return parsed or list(DEFAULT_PORTS)
    text = str(ports_arg).strip()
    if not text or text.lower() == "common":
        return list(COMMON_PORTS)
    result: List[int] = []
    for token in text.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            start_text, end_text = token.split("-", 1)
            try:
                start = int(start_text.strip())
                end = int(end_text.strip())
            except Exception:
                continue
            if start > end:
                start, end = end, start
            result.extend(range(start, end + 1))
        else:
            try:
                result.append(int(token))
            except Exception:
                continue
    return result or list(DEFAULT_PORTS)


def _resolve_hosts(args: Any) -> List[str]:
    cidr = getattr(args, "cidr", None)
    if cidr:
        import ipaddress
        try:
            network = ipaddress.ip_network(str(cidr), strict=False)
            return [str(ip) for ip in network.hosts()]
        except Exception:
            return [str(cidr)]
    target = getattr(args, "target", None) or "127.0.0.1"
    return [str(target)]


def _format_scan_results(results: List[Dict[str, Any]], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(results, indent=2, default=str)
    lines = [
        "URL | Reachable | MCP Handshake | Tools | Selective Poisoning | Sigstore Verified",
        "--- | --- | --- | --- | --- | ---",
    ]
    for item in results:
        tools = item.get("tools") or []
        tool_names = ", ".join(
            str(tool.get("name", ""))
            for tool in tools
            if isinstance(tool, dict)
        )
        lines.append(
            f"{item.get('url', '')} | {item.get('reachable', False)} | "
            f"{item.get('mcp_handshake', False)} | {tool_names} | "
            f"{item.get('selective_poisoning_detected', False)} | "
            f"{item.get('sigstore_verified', False)}"
        )
    return "\n".join(lines)


def run_network_scan(args: Any) -> List[Dict[str, Any]]:
    """Run the network scan and return the per-endpoint probe results."""
    ports = _parse_ports(getattr(args, "ports", None))
    hosts = _resolve_hosts(args)
    timeout = float(getattr(args, "timeout", 1.0) or 1.0)
    concurrency = int(getattr(args, "concurrency", 64) or 64)
    scanner = NetworkMCPScanner(
        timeout_ms=int(timeout * 1000),
        max_concurrency=concurrency,
    )

    use_tls = bool(getattr(args, "tls", False))
    insecure = bool(getattr(args, "insecure", False))
    require_sigstore = bool(getattr(args, "require_sigstore", False))
    differential_profiles = getattr(args, "differential_profiles", None)

    async def _run() -> List[Dict[str, Any]]:
        all_results: List[Dict[str, Any]] = []
        for host in hosts:
            host_results = await scanner.scan_target(
                host,
                ports=ports,
                use_tls=use_tls,
                insecure=insecure,
                require_sigstore=require_sigstore,
                differential_profiles=differential_profiles,
            )
            if host_results:
                all_results.extend(host_results)
        return all_results

    results = asyncio.run(_run())
    fmt = str(getattr(args, "format", "table") or "table")
    output_text = _format_scan_results(results, fmt)
    print(output_text)
    output_path = getattr(args, "output", None)
    if output_path:
        Path(output_path).write_text(output_text, encoding="utf-8")
    return results
