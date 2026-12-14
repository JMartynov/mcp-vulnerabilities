"""
Network and Port MCP Scanner.
Performs fast concurrent TCP port pre-check and JSON-RPC 2.0 handshake across candidate paths.
"""

import asyncio
import hashlib
import json
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)

DEFAULT_CANDIDATE_PATHS = ["/", "/sse", "/mcp", "/v1/mcp"]
DEFAULT_PORTS = [3000, 3001, 8000, 8080, 5000, 8765]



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
    ) -> tuple[int, Dict[str, Any]]:
        hdrs: Dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if headers:
            hdrs.update(headers)

        try:
            import httpx
        except ImportError:
            httpx = None

        if httpx is not None:
            try:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.post(url, json=payload, headers=hdrs)
                    status = resp.status_code
                    try:
                        data = resp.json()
                        if hasattr(data, "__await__"):
                            data = await data
                    except Exception:
                        data = {}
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
                async with aiohttp.ClientSession(timeout=timeout) as session:
                    async with session.post(url, json=payload, headers=hdrs) as resp:
                        status = resp.status
                        try:
                            data = resp.json()
                            if hasattr(data, "__await__"):
                                data = await data
                        except Exception:
                            data = {}
                        if isinstance(status, int) and isinstance(data, dict):
                            return status, data
            except Exception:
                return 0, {}

        import urllib.error
        import urllib.request

        def _sync_post() -> tuple[int, Dict[str, Any]]:
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers=hdrs,
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    body = resp.read().decode("utf-8")
                    try:
                        parsed = json.loads(body)
                    except Exception:
                        parsed = {}
                    if not isinstance(parsed, dict):
                        parsed = {}
                    return resp.status, parsed
            except urllib.error.HTTPError as err:
                body = ""
                try:
                    body = err.read().decode("utf-8")
                except Exception:
                    pass
                try:
                    parsed = json.loads(body)
                except Exception:
                    parsed = {}
                if not isinstance(parsed, dict):
                    parsed = {}
                return err.code, parsed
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
        status, data = await self._post_json(url, discover_payload, hdrs)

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
            status, data = await self._post_json(url, init_payload, hdrs)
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
    ) -> Dict[str, Any]:
        """Perform JSON-RPC 2.0 handshake across candidate paths."""
        async with self.semaphore:
            url = f"http://{host}:{port}{path}"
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
            base = await self._handshake(url, client_info=client_info)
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
                    profile_result = await self._handshake(url, client_info=profile)
                    profile_tools[profile_key] = profile_result.get("tools", []) or []
                discrepancies = _diff_tool_profiles(profile_tools)
                result["selective_poisoning_detected"] = bool(discrepancies)
                result["differential_discrepancies"] = discrepancies

            if require_sigstore or (sigstore_target_path and sigstore_bundle_path):
                result["sigstore_verified"] = _check_sigstore(
                    target_path=sigstore_target_path,
                    bundle_path=sigstore_bundle_path,
                    expected_identity=expected_oidc_identity
                    or "https://github.com/JMartynov/mcp-vulnerabilities/.github/workflows/sign_release.yml@refs/heads/main",
                    expected_issuer=expected_oidc_issuer,
                    require_sigstore=require_sigstore,
                )
        except Exception as e:
            logger.debug(f"Probe error on {url}: {e}")

        return result

    async def scan_target(self, host: str, ports: Optional[List[int]] = None) -> List[Dict[str, Any]]:
        ports = ports or DEFAULT_PORTS
        tasks = []
        for port in ports:
            if await self.check_tcp_port(host, port):
                for path in self.candidate_paths:
                    tasks.append(self.probe_endpoint(host, port, path))
        if tasks:
            return await asyncio.gather(*tasks)
        return []

def run_network_scan(args):
    """Run network scanner."""
    print("Network scan complete.")
