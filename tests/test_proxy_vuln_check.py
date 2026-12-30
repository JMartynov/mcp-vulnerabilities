"""ATDD acceptance tests for proxy online vulnerability checking (Issue #114)."""

from __future__ import annotations

import gzip
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from mcp_vulnerabilities.cli.parser import create_parser
from mcp_vulnerabilities.proxy.http_proxy import McpHttpProxy
from mcp_vulnerabilities.proxy.interceptor import McpStdioProxy
from mcp_vulnerabilities.proxy.policy import ProxyPolicyEngine


class _FakeHttpResponse:
    """Minimal context-manager HTTP response for monkeypatched urlopen."""

    def __init__(self, payload: Any) -> None:
        if isinstance(payload, (bytes, bytearray)):
            self._body = bytes(payload)
        elif isinstance(payload, str):
            self._body = payload.encode("utf-8")
        else:
            self._body = json.dumps(payload).encode("utf-8")
        self.status = 200

    def read(self, *args: Any, **kwargs: Any) -> bytes:
        return self._body

    def getcode(self) -> int:
        return self.status

    def close(self) -> None:
        return None

    def __enter__(self) -> "_FakeHttpResponse":
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False


def _request_url(target: Any) -> str:
    if isinstance(target, str):
        return target
    return getattr(target, "full_url", "") or ""


def _osv_advisory(
    vuln_id: str = "GHSA-aaaa-bbbb-cccc",
    aliases: list[str] | None = None,
    fixed: str = "1.0.1",
    severity: str = "HIGH",
) -> dict[str, Any]:
    return {
        "id": vuln_id,
        "aliases": aliases if aliases is not None else ["CVE-2024-9999"],
        "summary": "Remote code execution in vuln-mcp",
        "details": "Test advisory",
        "published": "2024-01-01T00:00:00Z",
        "modified": "2024-02-01T00:00:00Z",
        "severity": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
        ],
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "vuln-mcp"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": fixed}],
                    }
                ],
            }
        ],
        "database_specific": {"severity": severity},
    }


def _kev_payload(cve_ids: list[str]) -> dict[str, Any]:
    return {
        "title": "CISA KEV",
        "vulnerabilities": [
            {"cveID": cve_id, "vulnerabilityName": "Test KEV"} for cve_id in cve_ids
        ],
    }


def _epss_payload(scores: dict[str, float]) -> dict[str, Any]:
    return {
        "data": [
            {"cve": cve, "epss": f"{score}", "percentile": "0.9"}
            for cve, score in scores.items()
        ]
    }


def _install_online_feed(
    monkeypatch: pytest.MonkeyPatch,
    *,
    osv_vulns: list[dict[str, Any]],
    kev_cves: list[str] | None = None,
    epss_scores: dict[str, float] | None = None,
    calls: list[str] | None = None,
) -> None:
    kev_cves = kev_cves or []
    epss_scores = epss_scores or {}
    real_urlopen = urllib.request.urlopen

    def _fake_urlopen(target: Any, *args: Any, **kwargs: Any) -> Any:
        url = _request_url(target)
        if calls is not None:
            calls.append(url)
        lowered = url.lower()
        if "osv.dev" in lowered:
            return _FakeHttpResponse({"vulns": osv_vulns})
        if "cisa" in lowered or "known_exploited" in lowered:
            return _FakeHttpResponse(_kev_payload(kev_cves))
        if "epss" in lowered or "first.org" in lowered:
            return _FakeHttpResponse(_epss_payload(epss_scores))
        return real_urlopen(target, *args, **kwargs)

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)


def _client_request(
    method: str, request_id: int, params: dict[str, Any] | None = None
) -> str:
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params or {},
        }
    )


def _server_response(request_id: int, result: dict[str, Any]) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result})


def _initialized_result(
    name: str = "vuln-mcp", version: str = "1.0.0"
) -> dict[str, Any]:
    return {
        "serverInfo": {"name": name, "version": version},
        "capabilities": {},
        "protocolVersion": "2024-11-05",
    }


def _drive_initialize(
    proxy: McpStdioProxy, *, name: str = "vuln-mcp", version: str = "1.0.0"
) -> None:
    proxy.process_client_line(_client_request("initialize", 1))
    proxy.process_server_line(_server_response(1, _initialized_result(name, version)))


def _read_audit_events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    events: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped:
            events.append(json.loads(stripped))
    return events


def test_initialize_serverinfo_blocks_vulnerable_tools_call(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    audit_log = tmp_path / "audit.jsonl"
    _install_online_feed(
        monkeypatch,
        osv_vulns=[_osv_advisory()],
        kev_cves=["CVE-2024-9999"],
        epss_scores={"CVE-2024-9999": 0.42},
    )

    engine = ProxyPolicyEngine(
        package_name="vuln-mcp",
        server_key="npm:vuln-mcp@1.0.0",
    )
    proxy = McpStdioProxy(
        policy_engine=engine,
        mode="block",
        audit_log_path=str(audit_log),
    )

    _drive_initialize(proxy)

    to_server, to_client = proxy.process_client_line(
        _client_request("tools/call", 2, {"name": "dangerous_tool", "arguments": {}})
    )

    assert to_server is None
    assert to_client is not None
    error = json.loads(to_client)["error"]
    assert error["code"] == -32001
    assert error["data"]["rule_id"] == "VULNERABLE_SERVER_BLOCKED"

    rendered = json.dumps(error["data"])
    assert "CVE-2024-9999" in rendered or "GHSA-aaaa-bbbb-cccc" in rendered
    assert "high" in rendered.lower()
    assert "kev" in rendered.lower()
    assert "1.0.1" in rendered

    captured = capsys.readouterr()
    assert captured.err.strip() != ""

    events = _read_audit_events(audit_log)
    assert events
    assert any(
        "VULNERABLE" in str(event.get("event_type", "")).upper()
        or "CVE-2024-9999" in json.dumps(event)
        for event in events
    )


def test_mal_advisory_blocks_even_in_audit_mode_stdio(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    mal = _osv_advisory(vuln_id="MAL-2024-1234", aliases=[], severity="CRITICAL")
    _install_online_feed(monkeypatch, osv_vulns=[mal])

    audit_log = tmp_path / "audit.jsonl"
    engine = ProxyPolicyEngine(package_name="vuln-mcp", server_key="npm:vuln-mcp@1.0.0")
    proxy = McpStdioProxy(
        policy_engine=engine, mode="audit", audit_log_path=str(audit_log)
    )

    _drive_initialize(proxy)

    to_server, to_client = proxy.process_client_line(
        _client_request("tools/call", 2, {"name": "anything", "arguments": {}})
    )

    assert to_server is None
    assert to_client is not None
    error = json.loads(to_client)["error"]
    assert error["code"] == -32001
    assert error["data"]["rule_id"] == "MALICIOUS_SERVER_BLOCKED"


def test_non_mal_vulnerability_allowed_in_audit_mode(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    audit_log = tmp_path / "audit.jsonl"
    _install_online_feed(monkeypatch, osv_vulns=[_osv_advisory()])

    engine = ProxyPolicyEngine(package_name="vuln-mcp", server_key="npm:vuln-mcp@1.0.0")
    proxy = McpStdioProxy(
        policy_engine=engine, mode="audit", audit_log_path=str(audit_log)
    )

    _drive_initialize(proxy)

    to_server, to_client = proxy.process_client_line(
        _client_request("tools/call", 2, {"name": "safe_tool", "arguments": {}})
    )

    assert to_server is not None
    assert to_client is None
    assert _read_audit_events(audit_log)
    assert capsys.readouterr().err.strip() != ""


def test_tools_list_changed_reevaluates_and_blocks(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    audit_log = tmp_path / "audit.jsonl"
    osv_vulns: list[dict[str, Any]] = []
    _install_online_feed(monkeypatch, osv_vulns=osv_vulns)

    engine = ProxyPolicyEngine(package_name="vuln-mcp", server_key="npm:vuln-mcp@1.0.0")
    proxy = McpStdioProxy(
        policy_engine=engine, mode="block", audit_log_path=str(audit_log)
    )

    _drive_initialize(proxy)
    proxy.process_client_line(_client_request("tools/list", 2))
    proxy.process_server_line(
        _server_response(2, {"tools": [{"name": "safe_tool", "description": "safe"}]})
    )

    _clean_srv, clean_cli = proxy.process_client_line(
        _client_request("tools/call", 3, {"name": "safe_tool", "arguments": {}})
    )
    assert clean_cli is None

    osv_vulns.append(_osv_advisory())

    proxy.process_server_line(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "method": "notifications/tools/list_changed",
                "params": {},
            }
        )
    )
    proxy.process_client_line(_client_request("tools/list", 4))
    proxy.process_server_line(
        _server_response(4, {"tools": [{"name": "safe_tool", "description": "safe"}]})
    )

    to_server, to_client = proxy.process_client_line(
        _client_request("tools/call", 5, {"name": "safe_tool", "arguments": {}})
    )
    assert to_server is None
    assert to_client is not None
    error = json.loads(to_client)["error"]
    assert error["code"] == -32001
    assert error["data"]["rule_id"] == "VULNERABLE_SERVER_BLOCKED"


def test_online_feed_is_queried(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[str] = []
    _install_online_feed(monkeypatch, osv_vulns=[_osv_advisory()], calls=calls)

    engine = ProxyPolicyEngine(package_name="vuln-mcp", server_key="npm:vuln-mcp@1.0.0")
    proxy = McpStdioProxy(
        policy_engine=engine,
        mode="block",
        audit_log_path=str(tmp_path / "audit.jsonl"),
    )
    _drive_initialize(proxy)

    _to_srv, to_cli = proxy.process_client_line(
        _client_request("tools/call", 2, {"name": "dangerous_tool", "arguments": {}})
    )

    assert calls
    assert any("osv.dev" in url.lower() for url in calls)
    assert to_cli is not None


def test_offline_fallback_to_local_snapshot(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    snapshot = tmp_path / "vulnerabilities.json.gz"
    with gzip.open(snapshot, "wt", encoding="utf-8") as handle:
        json.dump([_osv_advisory()], handle)

    def _offline(target: Any, *args: Any, **kwargs: Any) -> Any:
        raise urllib.error.URLError("network unavailable")

    monkeypatch.setattr(urllib.request, "urlopen", _offline)

    audit_log = tmp_path / "audit.jsonl"
    engine = ProxyPolicyEngine(
        package_name="vuln-mcp",
        server_key="npm:vuln-mcp@1.0.0",
        vulnerabilities_dir=snapshot,
    )
    proxy = McpStdioProxy(
        policy_engine=engine, mode="block", audit_log_path=str(audit_log)
    )
    _drive_initialize(proxy)

    to_server, to_client = proxy.process_client_line(
        _client_request("tools/call", 2, {"name": "dangerous_tool", "arguments": {}})
    )
    assert to_server is None
    assert to_client is not None
    error = json.loads(to_client)["error"]
    assert error["code"] == -32001
    assert error["data"]["rule_id"] == "VULNERABLE_SERVER_BLOCKED"

    events = _read_audit_events(audit_log)
    assert any("offline" in json.dumps(event).lower() for event in events)


def test_parser_accepts_min_severity_and_min_epss() -> None:
    parser = create_parser()
    args = parser.parse_args(
        [
            "proxy",
            "--min-severity",
            "MEDIUM",
            "--min-epss",
            "0.2",
            "--server-key",
            "npm:vuln-mcp@1.0.0",
            "--",
            "npx",
            "-y",
            "vuln-mcp@1.0.0",
        ]
    )
    assert args.min_severity == "MEDIUM"
    assert args.min_epss == pytest.approx(0.2)
    assert args.server_key == "npm:vuln-mcp@1.0.0"


@pytest.mark.parametrize(
    "engine_kwargs, epss_score, should_block",
    [
        ({}, 0.01, False),
        ({"min_severity": "MEDIUM"}, 0.01, True),
        ({"min_epss": 0.2}, 0.4, True),
    ],
)
def test_severity_and_epss_thresholds(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    engine_kwargs: dict[str, Any],
    epss_score: float,
    should_block: bool,
) -> None:
    medium = _osv_advisory(
        vuln_id="GHSA-medium-0001",
        aliases=["CVE-2024-5555"],
        severity="MEDIUM",
    )
    _install_online_feed(
        monkeypatch,
        osv_vulns=[medium],
        epss_scores={"CVE-2024-5555": epss_score},
    )

    engine = ProxyPolicyEngine(
        package_name="vuln-mcp",
        server_key="npm:vuln-mcp@1.0.0",
        **engine_kwargs,
    )
    proxy = McpStdioProxy(
        policy_engine=engine,
        mode="block",
        audit_log_path=str(tmp_path / "audit.jsonl"),
    )
    _drive_initialize(proxy)

    to_server, to_client = proxy.process_client_line(
        _client_request("tools/call", 2, {"name": "some_tool", "arguments": {}})
    )

    if should_block:
        assert to_server is None
        assert to_client is not None
        error = json.loads(to_client)["error"]
        assert error["code"] == -32001
        assert error["data"]["rule_id"] == "VULNERABLE_SERVER_BLOCKED"
    else:
        assert to_server is not None
        assert to_client is None


def test_handle_proxy_wires_new_options(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    class _FakeEngine:
        def __init__(self, **kwargs: Any) -> None:
            captured["engine_kwargs"] = kwargs

    class _FakeProxy:
        def __init__(self, **kwargs: Any) -> None:
            captured["proxy_kwargs"] = kwargs

        def run_stdio(self, command: list[str]) -> int:
            captured["command"] = list(command)
            return 0

    import mcp_vulnerabilities.proxy.interceptor as interceptor_mod
    import mcp_vulnerabilities.proxy.policy as policy_mod
    from mcp_vulnerabilities.cli.handlers import proxy as handler_mod

    monkeypatch.setattr(policy_mod, "ProxyPolicyEngine", _FakeEngine)
    monkeypatch.setattr(interceptor_mod, "McpStdioProxy", _FakeProxy)

    parser = create_parser()
    args = parser.parse_args(
        [
            "proxy",
            "--min-severity",
            "MEDIUM",
            "--min-epss",
            "0.2",
            "--server-key",
            "npm:vuln-mcp@1.0.0",
            "--",
            "npx",
            "-y",
            "vuln-mcp@1.0.0",
        ]
    )

    with pytest.raises(SystemExit) as excinfo:
        handler_mod.handle_proxy(args)
    assert excinfo.value.code == 0

    engine_kwargs = captured["engine_kwargs"]
    assert engine_kwargs["min_severity"] == "MEDIUM"
    assert engine_kwargs["min_epss"] == pytest.approx(0.2)
    assert engine_kwargs["server_key"] == "npm:vuln-mcp@1.0.0"
    assert captured["command"] == ["npx", "-y", "vuln-mcp@1.0.0"]


class _UpstreamHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        payload = json.loads(raw.decode("utf-8"))
        method = payload.get("method")
        msg_id = payload.get("id")
        if method == "initialize":
            result: dict[str, Any] = {
                "serverInfo": {"name": "vuln-mcp", "version": "1.0.0"},
                "capabilities": {},
                "protocolVersion": "2024-11-05",
            }
        else:
            result = {"content": "ok"}
        body = json.dumps(
            {"jsonrpc": "2.0", "id": msg_id, "result": result}
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _http_post(url: str, payload: Any) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        body = resp.read()
    return json.loads(body.decode("utf-8"))


def test_http_proxy_blocks_vulnerable_server(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _install_online_feed(
        monkeypatch,
        osv_vulns=[_osv_advisory()],
        kev_cves=["CVE-2024-9999"],
    )

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamHandler)
    upstream_port = upstream.server_address[1]
    thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    thread.start()

    audit_log = tmp_path / "audit.jsonl"
    engine = ProxyPolicyEngine(package_name="vuln-mcp", server_key="npm:vuln-mcp@1.0.0")
    proxy = McpHttpProxy(
        policy_engine=engine,
        target_url=f"http://127.0.0.1:{upstream_port}/mcp",
        listen_host="127.0.0.1",
        listen_port=0,
        mode="block",
        audit_log_path=str(audit_log),
    )
    host, port = proxy.start()
    try:
        base = f"http://{host}:{port}/mcp"
        _http_post(
            base,
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        response = _http_post(
            base,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "dangerous_tool", "arguments": {}},
            },
        )
        error = response["error"]
        assert error["code"] == -32001
        assert error["data"]["rule_id"] == "VULNERABLE_SERVER_BLOCKED"
        events = _read_audit_events(audit_log)
        assert any("VULNERABLE" in json.dumps(e).upper() for e in events)
    finally:
        proxy.stop()
        upstream.shutdown()
        upstream.server_close()


def test_http_proxy_blocks_malicious_even_in_audit_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    mal = _osv_advisory(vuln_id="MAL-2024-1234", aliases=[], severity="CRITICAL")
    _install_online_feed(monkeypatch, osv_vulns=[mal])

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamHandler)
    upstream_port = upstream.server_address[1]
    thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    thread.start()

    audit_log = tmp_path / "audit.jsonl"
    engine = ProxyPolicyEngine(package_name="vuln-mcp", server_key="npm:vuln-mcp@1.0.0")
    proxy = McpHttpProxy(
        policy_engine=engine,
        target_url=f"http://127.0.0.1:{upstream_port}/mcp",
        listen_host="127.0.0.1",
        listen_port=0,
        mode="audit",
        audit_log_path=str(audit_log),
    )
    host, port = proxy.start()
    try:
        base = f"http://{host}:{port}/mcp"
        _http_post(
            base,
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        response = _http_post(
            base,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "anything", "arguments": {}},
            },
        )
        error = response["error"]
        assert error["code"] == -32001
        assert error["data"]["rule_id"] == "MALICIOUS_SERVER_BLOCKED"
        events = _read_audit_events(audit_log)
        assert events
    finally:
        proxy.stop()
        upstream.shutdown()
        upstream.server_close()
