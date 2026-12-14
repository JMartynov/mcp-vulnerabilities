"""Handler for reverse proxy command."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def handle_proxy(args: argparse.Namespace) -> None:
    from mcp_vulnerabilities.proxy.interceptor import McpStdioProxy
    from mcp_vulnerabilities.proxy.policy import ProxyPolicyEngine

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

        from mcp_vulnerabilities.proxy.http_proxy import McpHttpProxy

        http_proxy = McpHttpProxy(
            policy_engine=policy_engine,
            target_url=target_url,
            listen_addr=http_listen,
            mode=args.mode,
            audit_log_path=args.audit_log,
            canary_detection=args.canary_detection,
        )
        serve = getattr(http_proxy, "serve_forever", None) or getattr(
            http_proxy, "run", None
        )
        result = serve() if callable(serve) else 0
        sys.exit(result if isinstance(result, int) else 0)

    cmd_args = args.command_args
    if cmd_args and cmd_args[0] == "--":
        cmd_args = cmd_args[1:]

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
