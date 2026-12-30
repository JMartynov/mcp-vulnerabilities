"""Handler for reverse proxy command."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any


def _normalize_lint_allowlist(raw: Any) -> set[str] | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        raw_items = [raw]
    else:
        try:
            raw_items = [str(item) for item in raw]
        except TypeError:
            raw_items = [str(raw)]
    result: set[str] = set()
    for item in raw_items:
        for part in item.split(","):
            stripped = part.strip()
            if stripped and stripped != "--":
                result.add(stripped)
    return result


def _parse_listen_addr(listen_addr: str) -> tuple[str, int]:
    """Parse ``[host]:port``, ``host:port``, ``:port``, or ``port`` into (host, port)."""
    raw = listen_addr.strip()
    if not raw:
        raise ValueError("Empty --http-listen address")
    if raw.startswith("["):
        host, sep, port_str = raw[1:].partition("]:")
        if not sep:
            raise ValueError(f"Invalid IPv6 --http-listen address: {listen_addr!r}")
    elif ":" in raw:
        host, port_str = raw.rsplit(":", 1)
        if not host:
            host = "127.0.0.1"
    elif raw.isdigit():
        host, port_str = "127.0.0.1", raw
    else:
        raise ValueError(
            f"--http-listen must include a port (e.g. 127.0.0.1:8787): {listen_addr!r}"
        )

    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"Invalid port in --http-listen: {listen_addr!r}") from exc
    if not (0 <= port <= 65535):
        raise ValueError(f"Port out of range in --http-listen: {port}")
    return host, port


def handle_proxy(args: argparse.Namespace) -> None:
    from mcp_vulnerabilities.proxy.interceptor import McpStdioProxy
    from mcp_vulnerabilities.proxy.policy import ProxyPolicyEngine

    cmd_args = getattr(args, "command_args", None) or []
    if cmd_args and cmd_args[0] == "--":
        cmd_args = cmd_args[1:]

    policy_engine = ProxyPolicyEngine(
        package_name=args.package,
        blocked_tools=set(args.blocked_tools),
        strict_passport=args.strict_passport,
        enable_payload_guardrails=args.enable_payload_guardrails,
        vulnerabilities_dir=Path(args.dir) if args.dir else None,
        lockfile_path=getattr(args, "lockfile", None),
        server_key=getattr(args, "server_key", None),
        workspace_dir=getattr(args, "workspace_dir", None),
        enforce_lockfile=bool(getattr(args, "enforce_lockfile", False)),
        allow_lint_warnings=bool(getattr(args, "allow_lint_warnings", False)),
        lint_allowlist=_normalize_lint_allowlist(
            getattr(args, "lint_allowlist", None)
        ),
        allow_pure_moves=bool(getattr(args, "allow_pure_moves", False)),
        min_severity=getattr(args, "min_severity", None),
        min_epss=getattr(args, "min_epss", 0.0),
        command_args=cmd_args or None,
    )

    http_listen = getattr(args, "http_listen", None)
    if http_listen:
        target_url = getattr(args, "target_url", None)
        if not target_url:
            print(
                "Error: --http-listen requires --target-url",
                file=sys.stderr,
            )
            sys.exit(1)

        try:
            listen_host, listen_port = _parse_listen_addr(http_listen)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(1)

        from mcp_vulnerabilities.proxy.http_proxy import McpHttpProxy

        http_proxy = McpHttpProxy(
            policy_engine=policy_engine,
            target_url=target_url,
            listen_host=listen_host,
            listen_port=listen_port,
            mode=args.mode,
            audit_log_path=args.audit_log,
            canary_detection=args.canary_detection,
        )
        bound_host, bound_port = http_proxy.start()
        print(
            f"MCP HTTP/SSE proxy listening on http://{bound_host}:{bound_port} -> {target_url}",
            file=sys.stderr,
        )
        serve = getattr(http_proxy, "serve_forever", None)
        try:
            result = serve() if callable(serve) else 0
        finally:
            http_proxy.stop()
        sys.exit(result if isinstance(result, int) else 0)

    if not cmd_args:
        print("Error: Must specify a command to wrap", file=sys.stderr)
        sys.exit(1)

    proxy = McpStdioProxy(
        policy_engine=policy_engine,
        mode=args.mode,
        audit_log_path=args.audit_log,
        sandbox=args.sandbox,
        canary_detection=args.canary_detection,
    )

    sys.exit(proxy.run_stdio(cmd_args))
