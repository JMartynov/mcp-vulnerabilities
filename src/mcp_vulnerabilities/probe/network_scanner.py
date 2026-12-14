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
    ) -> tuple[int, Dict[str, Any]]:
        hdrs: Dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if headers:
            hdrs.update(headers)

        try:
            import httpx
        except ImportError:
            httpx = None

        if httpx is not None:
            try:
                verify = (
                    get_ssl_context(insecure=insecure)
                    if url.lower().startswith("https")
                    else True
                )
                async with httpx.AsyncClient(
                    timeout=self.timeout, verify=verify
                ) as client:
                    resp = await client.post(url, json=payload, headers=hdrs)
                    status = resp.status_code
                    raw_text = getattr(resp, "text", None)
                    data = _extract_rpc_response(raw_text) if isinstance(raw_text, str) else {}
                    if not data and callable(getattr(resp, "json", None)):
                        try:
                            candidate = resp.json()
                            if isinstance(candidate, dict):
                                data = candidate
                        except Exception:
                            pass
                    if isinstance(status, int) and isinstance(data, dict):
                        return status, data
            except Exception:
                return 0, {}

        try:
            import aiohttp
        except ImportError:
            aiohttp = None

        if aiohttp is not None:
            try:
                timeout = aiohttp.ClientTimeout(total=self.timeout)
                connector = None
                if url.lower().startswith("https"):
                    connector = aiohttp.TCPConnector(
                        ssl=get_ssl_context(insecure=insecure)
                    )
                async with aiohttp.ClientSession(
                    timeout=timeout, connector=connector
                ) as session:
                    async with session.post(url, json=payload, headers=hdrs) as resp:
                        status = resp.status
                        text = await resp.text()
                        data = _extract_rpc_response(text)
                        if isinstance(status, int) and isinstance(data, dict):
                            return status, data
            except Exception:
                return 0, {}

        def _sync_post() -> tuple[int, Dict[str, Any]]:
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers=hdrs,
                method="POST",
            )
            try:
                with urllib.request.urlopen(
                    req,
                    timeout=self.timeout,
                    context=get_ssl_context(insecure=insecure),
                ) as resp:
                    body = resp.read().decode("utf-8", "replace")
                    data = _extract_rpc_response(body)
                    return resp.status, data
            except urllib.error.HTTPError as err:
                body = ""
                try:
                    body = err.read().decode("utf-8", "replace")
                except Exception:
                    pass
                data = _extract_rpc_response(body)
                return err.code, data
            except Exception:
                return 0, {}

        try:
            return await asyncio.to_thread(_sync_post)
        except Exception:
            return 0, {}

    async def _handshake(
        self,
        url: str,
        client_info: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        insecure: bool = False,
    ) -> Dict[str, Any]:
        info = client_info or {"name": "mcp-vuln-scanner", "version": "1.2.0"}
        hdrs: Dict[str, str] = {"MCP-Protocol-Version": "2026-07-28"}
        if headers:
            hdrs.update(headers)

        out: Dict[str, Any] = {
            "protocolVersion": None,
            "capabilities": {},
            "tools": [],
            "prompts": [],
            "resources": [],
            "reachable": False,
            "mcp_handshake": False,
        }

        discover_payload = {
            "jsonrpc": "2.0",
            "method": "server/discover",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": info,
            },
            "id": 1,
        }
        status, data = await self._post_json(
            url, discover_payload, hdrs, insecure=insecure
        )

        is_legacy = False
        if 0 < status < 500:
            out["reachable"] = True
            if isinstance(data, dict) and isinstance(data.get("error"), dict):
                code = data["error"].get("code")
                if code in (-32601, -32602):
                    is_legacy = True

        if not is_legacy and 0 < status < 500 and isinstance(data, dict) and "result" in data:
            result = data.get("result", {}) or {}
            out["protocolVersion"] = result.get("protocolVersion", "2026-07-28")
            out["capabilities"] = result.get("capabilities", {}) or {}

        if is_legacy:
            init_payload = {
                "jsonrpc": "2.0",
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": info,
                },
                "id": 1,
            }
            status, data = await self._post_json(
                url, init_payload, hdrs, insecure=insecure
            )
            if 0 < status < 500:
                out["reachable"] = True
                if isinstance(data, dict) and "result" in data:
                    result = data.get("result", {}) or {}
                    out["protocolVersion"] = "2024-11-05"
                    out["capabilities"] = result.get("capabilities", {}) or {}

        if 0 < status < 500 and isinstance(data, dict) and ("result" in data or "jsonrpc" in data):
            out["mcp_handshake"] = True
            for method_name, key in (
                ("tools/list", "tools"),
                ("prompts/list", "prompts"),
                ("resources/list", "resources"),
            ):
                try:
                    list_status, list_data = await self._post_json(
                        url,
                        {"jsonrpc": "2.0", "method": method_name, "params": {}, "id": 2},
                        hdrs,
                        insecure=insecure,
                    )
                    if list_status == 200 and isinstance(list_data, dict):
                        list_result = list_data.get("result", {}) or {}
                        out[key] = list_result.get(key, []) or []
                except Exception:
                    pass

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

            try:
                base = await self._handshake(
                    url, client_info=client_info, insecure=insecure
                )
                result["reachable"] = base["reachable"]
                result["mcp_handshake"] = base["mcp_handshake"]
                result["capabilities"] = base["capabilities"]
                result["tools"] = base["tools"]
                result["prompts"] = base["prompts"]
                result["resources"] = base["resources"]
                if base.get("protocolVersion"):
                    result["protocolVersion"] = base["protocolVersion"]

                if differential_profiles:
                    profile_tools: Dict[str, List[Dict[str, Any]]] = {}
                    for index, profile in enumerate(differential_profiles):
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
                            url, client_info=profile, insecure=insecure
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


def run_network_scan(args):
    """Run network scanner."""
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
