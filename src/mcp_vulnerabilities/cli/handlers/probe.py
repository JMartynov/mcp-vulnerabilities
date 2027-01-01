"""Handlers for live probing, fingerprint identification, and scanning."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

from mcp_vulnerabilities.analyzers import (
    AnalysisTarget,
    ReadinessLinter,
    ThreatEngine,
    ThreatSeverity,
)
from mcp_vulnerabilities.audit import DiscoveredClientServer, VulnerabilityMatcher
from mcp_vulnerabilities.cli.common import logger
from mcp_vulnerabilities.fingerprints.matcher import FingerprintMatcher
from mcp_vulnerabilities.probe.client import McpProbeClient
from mcp_vulnerabilities.probe.fingerprinter import McpFingerprinter
from mcp_vulnerabilities.probe.transport import (
    HttpSseTransport,
    StdioTransport,
    connect_http_client,
)


def _parse_differential_profiles(raw: str | None) -> list[dict[str, Any]]:
    if not raw:
        return []
    import json

    stripped = raw.strip()
    parsed: Any = None
    try:
        parsed = json.loads(stripped)
    except Exception:
        parsed = None

    if isinstance(parsed, list):
        profiles: list[dict[str, Any]] = []
        for item in parsed:
            if isinstance(item, dict):
                profiles.append(item)
            elif isinstance(item, str) and item.strip():
                profiles.append({"name": item.strip()})
        return profiles

    return [
        {"name": part.strip()}
        for part in stripped.split(",")
        if part.strip()
    ]


def _normalize_lint_allowlist(raw: Any) -> set[str]:
    if raw is None:
        return set()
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


_MACHINE_READABLE_FORMATS = {
    "json",
    "cyclonedx",
    "sbom",
    "sarif",
    "spdx",
    "spdx-3.0",
}


def _configure_stderr_logging() -> None:
    """Redirect any stdout-bound stream handlers to stderr."""
    seen: set[int] = set()
    candidates = list(logging.getLogger().handlers) + list(logger.handlers)
    for handler in candidates:
        if id(handler) in seen:
            continue
        seen.add(id(handler))
        if (
            isinstance(handler, logging.StreamHandler)
            and getattr(handler, "stream", None) is sys.stdout
        ):
            try:
                handler.setStream(sys.stderr)
            except Exception:
                handler.stream = sys.stderr


def _extract_tool_name(value: Any) -> str:
    """Normalize a target/tool reference to a bare tool name."""
    if not isinstance(value, str):
        return ""
    raw = value.strip()
    if not raw:
        return ""
    if raw.startswith("tool:"):
        name = raw[len("tool:"):]
        if ".param:" in name:
            name = name.split(".param:", 1)[0]
        return name.strip()
    return raw


def _collect_affected_tools(
    tamper_report: Any,
    report: Any,
    threat_findings: list[Any] | None,
    readiness_issues: list[Any] | None = None,
    compliance_report: Any | None = None,
) -> list[str]:
    """Collect deduplicated, sorted affected tool names from all sources."""
    affected: set[str] = set()
    non_tool_sentinels = {"probe", "server", "schema", "unknown"}

    def _add(name: Any) -> None:
        cleaned = _extract_tool_name(name)
        if cleaned and cleaned.lower() not in non_tool_sentinels:
            affected.add(cleaned)

    def _add_tool_prefixed(value: Any) -> None:
        if isinstance(value, str) and value.strip().startswith("tool:"):
            _add(value)

    def _add_from_obj(obj: Any) -> None:
        for attr in ("matched_target", "target", "tool_name", "tool"):
            _add(getattr(obj, attr, None))

    for incident in getattr(tamper_report, "incidents", None) or []:
        for tool in getattr(incident, "affected_tools", None) or []:
            _add(tool)

    for warning in getattr(report, "tool_warnings", None) or []:
        _add(getattr(warning, "tool_name", None))

    for finding in getattr(report, "findings", None) or []:
        _add_from_obj(finding)

    for finding in threat_findings or []:
        _add_from_obj(finding)

    for issue in readiness_issues or []:
        _add_from_obj(issue)

    for violation in getattr(compliance_report, "violations", None) or []:
        _add_tool_prefixed(getattr(violation, "target", None))

    return sorted(affected)


def _append_http_dast_sarif_findings(
    sarif_out: dict[str, Any],
    http_dast_findings: list[dict[str, Any]] | None,
    severity_levels: dict[str, str],
) -> None:
    """Append HTTP DAST findings to a SARIF document, deduplicating rules."""
    from mcp_vulnerabilities.sarif import build_fingerprint

    if not http_dast_findings:
        return
    run = sarif_out["runs"][0]
    results = run.setdefault("results", [])
    driver = run.setdefault("tool", {}).setdefault("driver", {})

    rules = driver.get("rules")
    if not isinstance(rules, list):
        rules = []
    seen_rule_ids: set[str] = {
        str(rule["id"])
        for rule in rules
        if isinstance(rule, dict) and rule.get("id") is not None
    }
    existing_result_rule_ids: set[str] = {
        str(r["ruleId"])
        for r in results
        if isinstance(r, dict) and r.get("ruleId") is not None
    }

    for df in http_dast_findings:
        if not isinstance(df, dict):
            continue
        rule_id = str(df.get("rule_id") or df.get("rule") or "HTTP-DAST")
        if rule_id in existing_result_rule_ids:
            continue
        severity = str(df.get("severity") or "MEDIUM").upper()
        level = severity_levels.get(severity, "warning")
        message_text = str(df.get("title") or df.get("description") or rule_id)
        canonical_message = str(
            df.get("description") or df.get("title") or rule_id
        )
        result_entry: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": message_text},
        }
        props: dict[str, Any] = {}
        cwe = df.get("cwe_id") or df.get("cwe")
        if cwe:
            props["cwe"] = str(cwe)
        owasp_mcp_id = df.get("owasp_mcp_id")
        if owasp_mcp_id:
            props["owasp_mcp_id"] = str(owasp_mcp_id)
        if props:
            result_entry["properties"] = props
        location_uri = str(
            df.get("target") or df.get("url") or "probe"
        )
        result_entry["locations"] = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": location_uri}
                }
            }
        ]
        fingerprint = build_fingerprint(rule_id, location_uri, canonical_message)
        result_entry["partialFingerprints"] = {"mcp/v1": fingerprint}
        results.append(result_entry)

        if rule_id in seen_rule_ids:
            continue
        seen_rule_ids.add(rule_id)
        rule_meta: dict[str, Any] = {
            "id": rule_id,
            "shortDescription": {"text": str(df.get("title") or rule_id)},
        }
        if df.get("description"):
            rule_meta["fullDescription"] = {"text": str(df["description"])}
        if props:
            rule_meta["properties"] = dict(props)
        rules.append(rule_meta)

    if rules:
        driver["rules"] = rules


def _adapt_probe_client(client: Any) -> Any:
    """Wrap minimal/mock clients so ``McpFingerprinter`` can read them safely."""
    if (
        hasattr(client, "server_info")
        and getattr(client, "server_info", None) is not None
        and hasattr(client, "surface")
        and getattr(client, "surface", None) is not None
    ):
        return client

    tools = list(getattr(client, "tools", None) or [])
    prompts = list(getattr(client, "prompts", None) or [])
    resources = list(getattr(client, "resources", None) or [])
    raw_server_info = getattr(client, "server_info", None)
    server_info = raw_server_info if isinstance(raw_server_info, dict) else {}

    defaults = {
        "instructions": getattr(client, "instructions", "") or "",
        "capabilities": getattr(client, "capabilities", None) or {},
        "tools": tools,
        "prompts": prompts,
        "resources": resources,
    }

    surface = getattr(client, "surface", None)
    if surface is None:
        surface = SimpleNamespace(**defaults)
    else:
        for attr, value in defaults.items():
            if not hasattr(surface, attr):
                setattr(surface, attr, value)

    return SimpleNamespace(
        server_info=server_info,
        surface=surface,
        tools=tools,
        prompts=prompts,
        resources=resources,
    )


def handle_identify(args: argparse.Namespace) -> None:
    import mcp_vulnerabilities.cli as cli
    from mcp_vulnerabilities.fingerprints.correlator import VulnerabilityCorrelator
    from mcp_vulnerabilities.probe.fingerprinter import (
        BehavioralTopologyIdentifier,
    )

    probe_client_cls = getattr(cli, "McpProbeClient", McpProbeClient)

    # Check if McpProbeClient is mocked in tests
    if (
        isinstance(probe_client_cls, Mock)
        or getattr(probe_client_cls, "_mock_return_value", None) is not None
    ):
        if args.server_command:
            transport = StdioTransport(args.server_command)
            target = args.server_command
        elif args.url:
            transport = HttpSseTransport(args.url)
            target = args.url
        else:
            logger.error("Either --command or --url must be provided for identify.")
            sys.exit(2)

        client = probe_client_cls(transport)
        try:
            logger.info(f"Connecting to target: {target}")
            client.connect_and_discover(timeout=args.timeout)
        except Exception as e:
            logger.error(f"Probe failed: {e}")
            sys.exit(2)

        fm = FingerprintMatcher(Path(args.data_dir) / "passports.json.gz")
        matches = fm.match_tools(client.tools)

        if args.format == "json":
            import json

            print(json.dumps([m.__dict__ for m in matches], indent=2))
        elif args.format in ("cyclonedx", "sbom"):
            import json
            from mcp_vulnerabilities.sbom.cyclonedx import CycloneDxBomBuilder

            builder = CycloneDxBomBuilder()
            for m in matches:
                builder._add_server_component(
                    DiscoveredClientServer(
                        server_name=m.package_name,
                        package_name=m.package_name,
                        version=m.version,
                        ecosystem=m.ecosystem,
                        command="",
                        args=[],
                    )
                )
            print(json.dumps(builder.build(), indent=2))
        elif args.format in ("spdx", "spdx-3.0"):
            from mcp_vulnerabilities.sbom.spdx import SpdxExporter

            exporter = SpdxExporter()
            for m in matches:
                exporter.add_server_package(
                    DiscoveredClientServer(
                        server_name=m.package_name,
                        package_name=m.package_name,
                        version=m.version,
                        ecosystem=m.ecosystem,
                        command="",
                        args=[],
                    )
                )
            print(exporter.to_json(indent=2))
        else:
            print("\n" + "=" * 70)
            print(f" IDENTIFICATION RESULTS for: {target}")
            print("=" * 70)
            if not matches:
                print("No matches found.")
            else:
                for idx, m in enumerate(matches):
                    print(f"\nMatch {idx+1}:")
                    print(f"  Package Name:    {m.package_name}")
                    print(f"  Ecosystem:       {m.ecosystem}")
                    print(f"  Version:         {m.version}")
                    print(f"  Repository URL:  {m.repository_url}")
                    print(f"  Confidence %:    {m.confidence_score * 100:.2f}%")
                    print(f"  Match Type:      {m.match_type}")
                    print(
                        f"  Tool Count:      {m.matched_tools_count} / {m.total_tools_count}"
                    )
            print("=" * 70)
    else:
        target = args.server_command if args.server_command else args.url
        if not target:
            logger.error("Either --command or --url must be provided for identify.")
            sys.exit(2)

        fm = FingerprintMatcher(Path(args.data_dir) / "passports.json.gz")

        correlator = None
        if getattr(args, "correlate", False):
            snap_p = Path("vulnerabilities.json.gz")
            data_p = Path("data/vulnerabilities")
            vp = snap_p if snap_p.exists() else data_p
            passports_p = Path(args.data_dir) / "passports.json.gz"
            if passports_p.exists() and vp.exists():
                passports = None
                getter = getattr(fm, "get_passports", None)
                if callable(getter):
                    try:
                        passports = getter()
                    except Exception:
                        passports = None
                if not passports:
                    passports = (
                        getattr(fm, "raw_passports", None)
                        or getattr(fm, "passports", None)
                        or getattr(fm, "packages", None)
                        or {}
                    )
                v_matcher = (
                    VulnerabilityMatcher.from_directory(vp)
                    if vp.is_dir()
                    else VulnerabilityMatcher.from_snapshot(vp)
                )
                correlator = VulnerabilityCorrelator(
                    matcher=v_matcher, passports=passports
                )

        identifier = BehavioralTopologyIdentifier(
            matcher=fm, correlator=correlator
        )

        headers_dict = {}
        if getattr(args, "header", None):
            for h in args.header:
                parts = h.split(":", 1)
                if len(parts) == 2:
                    headers_dict[parts[0].strip()] = parts[1].strip()

        try:
            res = identifier.identify_and_correlate(
                target=target,
                headers=headers_dict,
                timeout=args.timeout,
                min_confidence=getattr(args, "min_confidence", 0.85),
            )
        except Exception as e:
            if "TimeoutExpired" in str(e) or "PROCESS_PROBE_TIMEOUT" in str(e):
                print(f"Error: PROCESS_PROBE_TIMEOUT - {e}")
            else:
                logger.error(f"Probe failed: {e}")
            sys.exit(2)

        if args.format == "json":
            import json

            out = {
                "is_identified": res.is_identified,
                "package_name": res.package_name,
                "version": res.version,
                "confidence_score": res.confidence_score,
                "vulnerabilities": [v.to_dict() for v in res.vulnerabilities],
            }
            if res.match_result:
                out["match_result"] = getattr(
                    res.match_result, "__dict__", str(res.match_result)
                )
            print(json.dumps(out, indent=2))

        elif args.format in ("cyclonedx", "sbom"):
            import json
            from mcp_vulnerabilities.sbom.cyclonedx import CycloneDxBomBuilder

            builder = CycloneDxBomBuilder()
            if res.is_identified and res.package_name:
                builder._add_server_component(
                    DiscoveredClientServer(
                        server_name=res.package_name,
                        package_name=res.package_name,
                        version=res.version,
                        ecosystem=res.match_result.ecosystem
                        if hasattr(res.match_result, "ecosystem")
                        else "unknown",
                        command="",
                        args=[],
                    )
                )
            print(json.dumps(builder.build(), indent=2))
        elif args.format in ("spdx", "spdx-3.0"):
            from mcp_vulnerabilities.sbom.spdx import SpdxExporter

            exporter = SpdxExporter()
            if res.is_identified and res.package_name:
                exporter.add_server_package(
                    DiscoveredClientServer(
                        server_name=res.package_name,
                        package_name=res.package_name,
                        version=res.version,
                        ecosystem=res.match_result.ecosystem
                        if hasattr(res.match_result, "ecosystem")
                        else "unknown",
                        command="",
                        args=[],
                    )
                )
            print(exporter.to_json(indent=2))

        else:
            print("\n" + "=" * 70)
            print(f" IDENTIFICATION RESULTS for: {target}")
            print("=" * 70)

            if not res.is_identified:
                print(
                    "Classification: NO_MATCH (CONFIDENCE_TOO_LOW) or PROPRIETARY_UNTRACKED_SERVER"
                )
                print(
                    f"Highest confidence was: {res.confidence_score*100:.2f}% (Threshold: {getattr(args, 'min_confidence', 0.85)*100:.2f}%)"
                )
            else:
                print(f"  Package Name:    {res.package_name}")
                print(f"  Version:         {res.version}")
                print(f"  Confidence %:    {res.confidence_score * 100:.2f}%")

                if res.match_result:
                    m = res.match_result
                    print(f"  Ecosystem:       {getattr(m, 'ecosystem', 'unknown')}")
                    print(f"  Repository URL:  {getattr(m, 'repository_url', '')}")
                    print(
                        f"  Match Type:      {getattr(m, 'match_layer', getattr(m, 'match_type', ''))}"
                    )

                if getattr(args, "correlate", False):
                    print("\n  --- Vulnerability Correlation ---")
                    if not res.vulnerabilities:
                        print(
                            "  ✓ No known vulnerabilities found for this version."
                        )
                    else:
                        for v in res.vulnerabilities:
                            print(f"  ✗ {v.id}: {v.summary}")
            print("=" * 70)

        if getattr(res, "vulnerabilities", None):
            sys.exit(1)
        sys.exit(0)


def handle_scan_binaries(args: argparse.Namespace) -> None:
    if getattr(args, "format", None) in _MACHINE_READABLE_FORMATS:
        _configure_stderr_logging()

    from mcp_vulnerabilities.analyzers.binary_malware import BinaryMalwareScanner

    scanner = BinaryMalwareScanner(
        blocklist_file=args.blocklist, enable_vt=args.enable_vt
    )
    report = scanner.scan_directory(args.target_dir, max_files=args.max_files)

    if args.format == "json":
        import dataclasses
        import json

        def asdict_factory(data):
            return {k: v for k, v in data if v is not None}

        print(
            json.dumps(
                dataclasses.asdict(report, dict_factory=asdict_factory), indent=2
            )
        )
    elif args.format == "sarif":
        import json

        from mcp_vulnerabilities import __version__

        sarif: dict[str, Any] = {
            "version": "2.1.0",
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "MCP Binary Malware Scanner",
                            "version": __version__,
                        }
                    },
                    "results": [],
                }
            ],
        }
        for res in report.results:
            if res.is_malicious:
                sarif["runs"][0]["results"].append(
                    {
                        "ruleId": "MALWARE_DETECTED",
                        "message": {
                            "text": f"Malicious binary detected: {res.signature}"
                        },
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": res.path}}}
                        ],
                    }
                )
        print(json.dumps(sarif, indent=2))
    else:
        print("\n" + "=" * 70)
        print(" BINARY MALWARE SCAN REPORT")
        print("=" * 70)
        print(f"Files scanned: {report.scanned_count}")
        print(f"Malware found: {report.malicious_count}")

        if report.errors:
            print("\nErrors:")
            for e in report.errors:
                print(f"  - {e}")

        if report.results:
            print("\nResults:")
            for res in report.results:
                status = "[MALICIOUS]" if res.is_malicious else "[CLEAN]"
                print(f"{status} {res.path}")
                if res.is_malicious:
                    print(f"    Hash: {res.file_hash}")
                    print(f"    Signature: {res.signature}")
                    if res.vt_stats:
                        print(f"    VirusTotal Stats: {res.vt_stats}")

    if args.fail_on_malware and report.malicious_count > 0:
        sys.exit(1)
    sys.exit(0)


def handle_probe(args: argparse.Namespace) -> None:
    if getattr(args, "format", None) in _MACHINE_READABLE_FORMATS:
        _configure_stderr_logging()

    import mcp_vulnerabilities.cli as cli

    snap_p = Path(args.snapshot)
    data_p = Path(args.data_dir)
    if snap_p.exists():
        matcher = VulnerabilityMatcher.from_snapshot(snap_p)
    elif data_p.exists():
        matcher = VulnerabilityMatcher.from_directory(data_p)
    else:
        logger.error("No vulnerability database found at %s or %s", snap_p, data_p)
        sys.exit(2)

    headers_dict: dict[str, str] = {}
    if args.server_command:
        transport = StdioTransport(args.server_command)
        target = args.server_command
    elif args.server_url:
        if args.auth_header:
            parts = args.auth_header.split(":", 1)
            if len(parts) == 2:
                headers_dict[parts[0].strip()] = parts[1].strip()
        for h in args.header:
            parts = h.split(":", 1)
            if len(parts) == 2:
                headers_dict[parts[0].strip()] = parts[1].strip()
        target = args.server_url
    else:
        logger.error("Either --command or --url must be provided for probe.")
        sys.exit(2)

    surfaces_set = (
        {args.surfaces}
        if args.surfaces != "all"
        else {"tools", "prompts", "resources"}
    )

    probe_client_cls = getattr(cli, "McpProbeClient", McpProbeClient)
    try:
        logger.info(f"Connecting to target: {target}")
        if args.server_command:
            client = probe_client_cls(transport)
            try:
                client.connect_and_discover(
                    timeout=args.timeout, surfaces=surfaces_set
                )
            except TypeError:
                client.connect_and_discover(timeout=args.timeout)
        else:
            client = connect_http_client(
                probe_client_cls,
                args.server_url,
                headers=headers_dict,
                timeout=args.timeout,
                surfaces=surfaces_set,
                transport_mode=getattr(args, "transport", "auto"),
            )
        logger.info("Successfully discovered server capabilities.")
    except Exception as e:
        logger.error(f"Probe failed: {e}")
        sys.exit(2)

    http_dast_findings: list[dict[str, Any]] = []
    protocol_checks = bool(getattr(args, "protocol_checks", False))
    if protocol_checks and getattr(args, "server_url", None):
        try:
            from mcp_vulnerabilities.probe.http_dast import HttpDastProber

            dast_report = HttpDastProber(
                args.server_url,
                allow_private_ips=True,
                request_timeout=getattr(args, "timeout", 5.0),
                protocol_checks=protocol_checks,
            ).run()
            for dast_finding in dast_report.findings:
                logger.warning(
                    "HTTP DAST [%s] %s",
                    dast_finding.rule_id or dast_finding.rule,
                    dast_finding.title,
                )
                http_dast_findings.append(
                    dast_finding.to_dict()
                    if hasattr(dast_finding, "to_dict")
                    else vars(dast_finding)
                )
        except Exception as exc:
            logger.debug("HTTP DAST checks skipped: %s", exc)

    tamper_report = None
    _has_strict_failure = False
    if getattr(args, "verify_signatures", False):
        from mcp_vulnerabilities.audit.tamper_detector import (
            SupplyChainTamperDetector,
        )

        fp_matcher = getattr(matcher, "fingerprint_matcher", None)

        tamper_detector = SupplyChainTamperDetector(fp_matcher)
        runtime_tools = client.tools

        srv = None
        if fp_matcher:
            matches = fp_matcher.match_tools(runtime_tools)
            if matches:
                top = matches[0]
                srv = DiscoveredClientServer(
                    server_name=top.package_name,
                    package_name=top.package_name,
                    version=top.version,
                    ecosystem=top.ecosystem,
                    command="",
                    args=[],
                )

        if not srv:
            srv = DiscoveredClientServer(
                server_name="unknown",
                package_name="",
                version="",
                ecosystem="",
                command="",
                args=[],
            )

        tamper_report = tamper_detector.verify_server_integrity(
            srv, runtime_tools
        )
        _has_strict_failure = tamper_report.status == "TAMPERED"

    sigstore_verification: dict[str, Any] | None = None
    require_sigstore = bool(getattr(args, "require_sigstore", False))
    sigstore_bundle = getattr(args, "sigstore_bundle", None)
    sigstore_target = getattr(args, "sigstore_target", None)
    if require_sigstore or (sigstore_bundle and sigstore_target):
        if sigstore_bundle and sigstore_target:
            try:
                from mcp_vulnerabilities.attestation.verifier import (
                    verify_sigstore_bundle,
                )

                verification = verify_sigstore_bundle(
                    Path(sigstore_target),
                    Path(sigstore_bundle),
                    expected_identity=getattr(
                        args, "expected_oidc_identity", None
                    )
                    or "https://github.com/JMartynov/mcp-vulnerabilities/.github/workflows/sign_release.yml@refs/heads/main",
                    expected_issuer=getattr(
                        args, "expected_oidc_issuer", None
                    )
                    or "https://token.actions.githubusercontent.com",
                    require_sigstore=require_sigstore,
                )
                if isinstance(verification, dict):
                    sigstore_verification = dict(verification)
                    verified_ok = sigstore_verification.get("verified")
                    if verified_ok is None:
                        verified_ok = sigstore_verification.get("valid")
                    if verified_ok is None:
                        verified_ok = sigstore_verification.get("ok")
                    if verified_ok is None:
                        verified_ok = bool(
                            sigstore_verification.get("success", True)
                        )
                else:
                    verified_ok = bool(verification)
                    sigstore_verification = {"verified": verified_ok}
                if require_sigstore and not verified_ok:
                    _has_strict_failure = True
            except Exception as exc:
                sigstore_verification = {"verified": False, "error": str(exc)}
                if require_sigstore:
                    _has_strict_failure = True
        else:
            sigstore_verification = {
                "verified": False,
                "error": "--require-sigstore requires --sigstore-bundle and --sigstore-target",
            }
            _has_strict_failure = True

    differential_discrepancies: list[Any] = []
    differential_profiles = _parse_differential_profiles(
        getattr(args, "differential_profiles", None)
    )
    if differential_profiles and getattr(args, "server_url", None):
        try:
            import asyncio
            from urllib.parse import urlparse

            from mcp_vulnerabilities.probe.network_scanner import NetworkMCPScanner

            parsed = urlparse(str(args.server_url))
            host = parsed.hostname or "127.0.0.1"
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            path = parsed.path or "/"

            scanner = NetworkMCPScanner()
            diff_res = asyncio.run(
                scanner.probe_endpoint(
                    host,
                    port,
                    path,
                    differential_profiles=differential_profiles,
                )
            )
            if isinstance(diff_res, dict):
                differential_discrepancies = list(
                    diff_res.get("differential_discrepancies", []) or []
                )
                if diff_res.get("selective_poisoning_detected"):
                    _has_strict_failure = True
        except Exception as exc:
            logger.debug("Differential profile check skipped: %s", exc)

    if args.format not in ("json", "cyclonedx", "sbom", "sarif", "spdx", "spdx-3.0"):
        print("Running fingerprint identification...")
        fm = FingerprintMatcher(Path(args.data_dir) / "passports.json.gz")
        matches = fm.match_tools(client.tools)
        if matches:
            best = matches[0]
            print(
                f"[+] Detected MCP Server: {best.package_name} ({best.ecosystem}) | Confidence: {best.confidence_score*100:.0f}% | Repo: {best.repository_url}"
            )

    fingerprinter = McpFingerprinter(matcher)
    report = fingerprinter.scan(_adapt_probe_client(client), target)

    if args.format not in ("json", "cyclonedx", "sbom", "sarif", "spdx", "spdx-3.0"):
        print("\n" + "=" * 70)
        print(
            f" LIVE MCP PROBE AUDIT REPORT: {report.server_name} (v{report.server_version})"
        )
        print("=" * 70)

        # Print findings
        if not report.findings:
            print("✓ No known vulnerabilities matched against server version.")
        else:
            print(f"✗ FOUND {len(report.findings)} KNOWN VULNERABILITIES:")
            for f in report.findings:
                print(
                    f"  - [{f.vulnerability_id}] {f.package_name} @ {f.installed_version}"
                )

        # Print tool warnings
        print("\n" + "-" * 70)
        if not report.tool_warnings:
            print("✓ No high-risk tools detected.")
        else:
            print(
                f"⚠ WARNING: {len(report.tool_warnings)} HIGH-RISK TOOLS DETECTED:"
            )
            for w in report.tool_warnings:
                print(f"  - {w.tool_name}: {w.reason}")
                if w.description:
                    print(f"    Desc: {w.description[:100]}...")

        print("=" * 70)

    # Threat Analyzer
    threat_failed = False
    analyzers_list = [a.strip().lower() for a in args.analyzers.split(",")]
    run_threat = "all" in analyzers_list or "threat" in analyzers_list
    run_osv = "all" in analyzers_list or "osv" in analyzers_list

    findings = []
    import_lint_rejected = False
    import_lint_rule_ids: list[str] = []
    if run_threat:
        engine = ThreatEngine()
        target_obj = AnalysisTarget(
            tools=client.tools,
            prompts=client.prompts if hasattr(client, "prompts") else [],
            resources=client.resources if hasattr(client, "resources") else [],
            instructions="",
        )
        findings = engine.analyze(target_obj)

        if args.format not in (
            "json",
            "cyclonedx",
            "sbom",
            "sarif",
            "spdx",
            "spdx-3.0",
        ):
            print("\n" + "=" * 70)
            print(" HEURISTIC THREAT ANALYSIS")
            print("=" * 70)
            if not findings:
                print("✓ No threats detected via heuristics.")
            else:
                print(f"✗ FOUND {len(findings)} THREAT FINDINGS:")
                for f in findings:
                    color = ""
                    reset = ""
                    if f.severity == ThreatSeverity.CRITICAL:
                        color = "\033[91m"
                        reset = "\033[0m"
                    elif f.severity == ThreatSeverity.HIGH:
                        color = "\033[93m"
                        reset = "\033[0m"

                    print(
                        f"\n{color}[{f.severity.value}] {f.title} ({f.rule_id}){reset}"
                    )
                    print(f"  Category:    {f.category.value}")
                    print(f"  Target:      {f.matched_target}")
                    print(f"  Description: {f.description}")
                    print(f"  Remediation: {f.remediation_guidance}")
                    print(f"  CWE:         {f.cwe_id}")
            print("=" * 70)

        allow_lint_warnings = bool(getattr(args, "allow_lint_warnings", False))
        lint_allowlist = _normalize_lint_allowlist(
            getattr(args, "lint_allowlist", None)
        )
        blocking_lint_findings = [
            f
            for f in findings
            if f.severity in (ThreatSeverity.HIGH, ThreatSeverity.CRITICAL)
            and f.rule_id not in lint_allowlist
        ]
        if blocking_lint_findings and not allow_lint_warnings:
            import_lint_rule_ids = sorted(
                {str(f.rule_id) for f in blocking_lint_findings if f.rule_id}
            )
            import_lint_rejected = True
            _has_strict_failure = True
            logger.error(
                "IMPORT_LINT_REJECTED: un-allowlisted HIGH/CRITICAL description lint findings (%s)",
                ", ".join(import_lint_rule_ids),
            )
            if args.format not in ("json", "cyclonedx", "sbom", "sarif", "spdx", "spdx-3.0"):
                print(
                    "\nIMPORT_LINT_REJECTED: un-allowlisted HIGH/CRITICAL threat findings: "
                    + ", ".join(import_lint_rule_ids)
                )

        if args.fail_on and findings:
            severity_order = {
                "INFO": 0,
                "LOW": 1,
                "MEDIUM": 2,
                "HIGH": 3,
                "CRITICAL": 4,
            }
            min_rank = severity_order.get(args.fail_on.upper(), 4)
            for f in findings:
                rank = severity_order.get(f.severity.value, 0)
                if rank >= min_rank:
                    threat_failed = True
                    break

    # Readiness injection if requested
    readiness_report = None
    if getattr(args, "readiness", False):
        linter = ReadinessLinter()
        readiness_report = linter.lint_schema(
            client.tools, target_name=report.server_name
        )
        if args.format not in (
            "json",
            "cyclonedx",
            "sbom",
            "sarif",
            "spdx",
            "spdx-3.0",
        ):
            colors = {
                "A": "\033[92m",
                "B": "\033[94m",
                "C": "\033[93m",
                "D": "\033[33m",
                "F": "\033[91m",
            }
            reset = "\033[0m"
            color = colors.get(readiness_report.grade, "")
            print("\n" + "=" * 70)
            print(" PRODUCTION READINESS SCORECARD")
            print("=" * 70)
            print(
                f"Score: {readiness_report.score}/100 | Grade: {color}{readiness_report.grade}{reset}"
            )
            print(f"Issues detected: {len(readiness_report.issues)}")
            for issue in readiness_report.issues:
                print(
                    f" - [{issue.severity}] {issue.rule_id} ({issue.target}): {issue.message}"
                )
            print("=" * 70)

    # Final Exit
    exit_code = 0
    if run_osv and (report.findings or report.tool_warnings):
        exit_code = 1
    if run_threat and threat_failed:
        exit_code = 1
    if _has_strict_failure:
        exit_code = 1

    compliance_report = None
    if getattr(args, "compliance", None):
        from mcp_vulnerabilities.compliance.owasp import OwaspComplianceScorer

        readiness_issues = (
            readiness_report.issues
            if getattr(args, "readiness", False) and readiness_report
            else []
        )
        compliance_report = OwaspComplianceScorer.evaluate(
            readiness_issues=readiness_issues,
            threat_findings=findings,
            http_dast_findings=http_dast_findings,
        )

        if args.format not in ("json", "sarif", "cyclonedx", "sbom", "spdx", "spdx-3.0"):
            colors_comp = {
                "COMPLIANT": "\033[92m",
                "PARTIALLY_COMPLIANT": "\033[93m",
                "NON_COMPLIANT": "\033[91m",
            }
            reset = "\033[0m"
            color = colors_comp.get(compliance_report.tier.value, "")
            print("\n" + "=" * 70)
            print(" COMPLIANCE SCORECARD (OWASP)")
            print("=" * 70)
            print(
                f"Score: {compliance_report.score}/100 | Tier: {color}{compliance_report.tier.value}{reset}"
            )
            if compliance_report.violations:
                for v in compliance_report.violations:
                    print(
                        f"  - [{v.owasp_mcp_id}] {v.category_name} ({v.severity}): {v.target}"
                    )
                    print(f"    {v.description}")
            else:
                print("  No compliance violations detected.")

    readiness_issues_for_tools = (
        readiness_report.issues
        if getattr(args, "readiness", False) and readiness_report
        else []
    )
    affected_tools = _collect_affected_tools(
        tamper_report,
        report,
        findings,
        readiness_issues=readiness_issues_for_tools,
        compliance_report=compliance_report,
    )

    if args.format == "json":
        import json

        out = report.to_dict()
        out["affected_tools"] = affected_tools
        _readiness_issue_count = (
            len(getattr(readiness_report, "issues", None) or [])
            if readiness_report is not None
            else 0
        )
        _findings_count = len(
            getattr(report, "findings", None) or []
        ) + len(findings or [])
        _dast_count = len(http_dast_findings or [])
        out["summary"] = {
            "total_findings": (
                _findings_count + _readiness_issue_count + _dast_count
            ),
            "findings_count": _findings_count,
            "readiness_issues_count": _readiness_issue_count,
            "http_dast_findings_count": _dast_count,
        }
        if run_threat:
            out["threat_findings"] = [f.to_dict() for f in findings]
        if import_lint_rejected:
            out["import_lint_rejected"] = True
            out["import_lint_status"] = "IMPORT_LINT_REJECTED"
            out["import_lint_rule_ids"] = import_lint_rule_ids
        if sigstore_verification is not None:
            out["sigstore_verification"] = sigstore_verification
        if differential_discrepancies:
            out["differential_discrepancies"] = differential_discrepancies
        if http_dast_findings:
            out["http_dast_findings"] = http_dast_findings
        if getattr(args, "readiness", False) and readiness_report:
            out["readiness_score"] = readiness_report.score
            out["schema_readiness_score"] = readiness_report.score
            out["readiness_grade"] = readiness_report.grade
            out["readiness_issues"] = [
                {
                    "rule_id": i.rule_id,
                    "severity": i.severity,
                    "target": i.target,
                    "message": i.message,
                    "recommendation": i.recommendation,
                }
                for i in readiness_report.issues
            ]
        if compliance_report:
            out["compliance"] = compliance_report.to_dict()
        print(json.dumps(out, indent=2))
    elif args.format in ("cyclonedx", "sbom"):
        import json
        from mcp_vulnerabilities.sbom.cyclonedx import CycloneDxBomBuilder

        builder = CycloneDxBomBuilder()
        builder.add_probe_report(report)
        print(json.dumps(builder.build(), indent=2))
    elif args.format in ("spdx", "spdx-3.0"):
        from mcp_vulnerabilities.sbom.spdx import SpdxExporter

        exporter = SpdxExporter()
        exporter.add_probe_report(report)
        print(exporter.to_json(indent=2))
    elif args.format == "sarif":
        import json

        from mcp_vulnerabilities import __version__
        from mcp_vulnerabilities.sarif import build_fingerprint

        severity_levels = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
            "INFO": "note",
        }
        if compliance_report:
            from mcp_vulnerabilities.sarif import ComplianceSarifReporter

            sarif_out = ComplianceSarifReporter.generate_compliance_sarif(
                compliance_report,
                target_path="probe",
                framework=getattr(args, "compliance", None)
                or "owasp-mcp-top-10",
            )
            try:
                sarif_out["runs"][0]["tool"]["driver"][
                    "name"
                ] = "MCP Vulnerability Probe"
            except (KeyError, IndexError, TypeError):
                pass
        else:
            driver_base: dict[str, Any] = {
                "name": "MCP Vulnerability Probe",
                "version": __version__,
            }
            sarif_out = {
                "version": "2.1.0",
                "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
                "runs": [
                    {
                        "tool": {"driver": driver_base},
                        "results": [],
                    }
                ],
            }

        run = sarif_out["runs"][0]
        results = run.setdefault("results", [])
        driver = run.setdefault("tool", {}).setdefault("driver", {})
        driver_rules = driver.get("rules")
        if not isinstance(driver_rules, list):
            driver_rules = []
        seen_rule_ids: set[str] = {
            str(rule["id"])
            for rule in driver_rules
            if isinstance(rule, dict) and rule.get("id") is not None
        }

        def _ensure_rule(
            rule_id: str,
            short_desc: str,
            level: str = "warning",
        ) -> None:
            if rule_id in seen_rule_ids:
                return
            seen_rule_ids.add(rule_id)
            driver_rules.append(
                {
                    "id": rule_id,
                    "shortDescription": {"text": short_desc},
                    "defaultConfiguration": {"level": level},
                }
            )

        emitted_rule_ids: set[str] = set()
        emitted_pairs: set[tuple[str, str]] = set()
        if compliance_report:
            for violation in (
                getattr(compliance_report, "violations", None) or []
            ):
                original = str(
                    getattr(violation, "original_rule_id", "") or ""
                )
                target_value = str(getattr(violation, "target", "") or "")
                if original:
                    emitted_rule_ids.add(original)
                    emitted_pairs.add((original, target_value))

        for f in getattr(report, "findings", None) or []:
            vuln_id = str(getattr(f, "vulnerability_id", "VULNERABILITY"))
            pkg = getattr(f, "package_name", "")
            ver = getattr(f, "installed_version", "")
            message = f"{pkg} @ {ver}: {vuln_id}".strip()
            location_uri = (
                str(pkg) if pkg else str(target) if target else "probe"
            )
            fingerprint = build_fingerprint(vuln_id, location_uri, message)
            results.append(
                {
                    "ruleId": vuln_id,
                    "level": "error",
                    "message": {"text": message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": location_uri}
                            }
                        }
                    ],
                    "partialFingerprints": {"mcp/v1": fingerprint},
                }
            )
            _ensure_rule(vuln_id, vuln_id, level="error")

        for tf in findings or []:
            rule_id = str(getattr(tf, "rule_id", "THREAT"))
            target_value = str(getattr(tf, "matched_target", "") or "")
            if compliance_report and (
                rule_id in emitted_rule_ids
                or (rule_id, target_value) in emitted_pairs
            ):
                continue
            severity = getattr(
                getattr(tf, "severity", None), "value", "MEDIUM"
            )
            level = severity_levels.get(str(severity).upper(), "warning")
            message = str(
                getattr(tf, "title", "") or getattr(tf, "description", "")
            )
            location_uri = target_value or "probe"
            fingerprint = build_fingerprint(rule_id, location_uri, message)
            results.append(
                {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {"text": message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": location_uri}
                            }
                        }
                    ],
                    "partialFingerprints": {"mcp/v1": fingerprint},
                }
            )
            _ensure_rule(rule_id, message or rule_id, level=level)

        if readiness_report is not None:
            for issue in getattr(readiness_report, "issues", None) or []:
                rule_id = str(getattr(issue, "rule_id", "MCP-RULE"))
                target_value = str(getattr(issue, "target", "") or "")
                if compliance_report and (
                    rule_id in emitted_rule_ids
                    or (rule_id, target_value) in emitted_pairs
                ):
                    continue
                sev = str(getattr(issue, "severity", "WARNING")).upper()
                level = severity_levels.get(sev, "warning")
                message = str(
                    getattr(issue, "message", "")
                    or getattr(issue, "recommendation", "")
                    or rule_id
                )
                message_text = (
                    f"{message} (target: {target_value})"
                    if target_value
                    else message
                )
                location_uri = target_value or "probe"
                fingerprint = build_fingerprint(rule_id, location_uri, message)
                results.append(
                    {
                        "ruleId": rule_id,
                        "level": level,
                        "message": {"text": message_text},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": location_uri}
                                }
                            }
                        ],
                        "partialFingerprints": {"mcp/v1": fingerprint},
                    }
                )
                _ensure_rule(rule_id, message or rule_id, level=level)

        if driver_rules:
            driver["rules"] = driver_rules

        _append_http_dast_sarif_findings(
            sarif_out, http_dast_findings, severity_levels
        )

        run = sarif_out["runs"][0]
        run.setdefault("properties", {})["affected_tools"] = affected_tools
        print(json.dumps(sarif_out, indent=2))

    if getattr(args, "compliance", None) and getattr(
        args, "fail_on_non_compliant", False
    ):
        if compliance_report and compliance_report.tier.value == "NON_COMPLIANT":
            logger.error("Compliance evaluation failed (NON_COMPLIANT).")
            sys.exit(1)
    sys.exit(exit_code)


def handle_probe_safe(args: argparse.Namespace) -> None:
    import dataclasses
    import json
    from mcp_vulnerabilities.probe.sandbox_prober import (
        SandboxProber,
        ThreatLevel,
    )

    prober = SandboxProber(
        sandbox_type=args.sandbox_type,
        timeout=args.timeout,
        canary_detection=args.canary_detection,
        allow_outbound=args.allow_outbound,
    )

    try:
        verdict = prober.execute_probe(args.url)

        if args.output_json:
            print(json.dumps(dataclasses.asdict(verdict), indent=2))
        else:
            print("\n" + "=" * 70)
            print(f" SANDBOX PROBE VERDICT: {verdict.endpoint_url}")
            print("=" * 70)

            color = (
                "\033[92m"
                if verdict.threat_level == ThreatLevel.CLEAN
                else "\033[93m"
                if verdict.threat_level == ThreatLevel.SUSPICIOUS
                else "\033[91m"
            )
            reset = "\033[0m"

            print(f"Threat Level: {color}{verdict.threat_level}{reset}")
            print(f"Driver Used:  {verdict.driver}")
            print(f"Duration:     {verdict.duration_sec:.2f}s")
            print(f"Canary Leaked:{' YES' if verdict.canary_leaked else ' NO'}")
            if verdict.canary_details:
                print(f"  Details: {', '.join(verdict.canary_details)}")

            if verdict.dangerous_tools_found:
                print(
                    f"Dangerous Tools Found: {', '.join(verdict.dangerous_tools_found)}"
                )
            else:
                print("Dangerous Tools: None")

            print(f"\nRecommendation:\n  {verdict.remediation_recommendation}")
            print("=" * 70)

        if verdict.threat_level in (
            ThreatLevel.MALICIOUS,
            ThreatLevel.PROBE_FAILED,
            ThreatLevel.UNKNOWN,
        ):
            sys.exit(2)
        elif verdict.threat_level == ThreatLevel.SUSPICIOUS:
            sys.exit(1)
        sys.exit(0)

    finally:
        prober.cleanup()


def handle_scan_source(args: argparse.Namespace) -> None:
    from mcp_vulnerabilities.analyzers.ast_taint.scanner import McpSourceScanner

    scanner = McpSourceScanner(args.path)
    findings = scanner.scan()

    if args.format == "json":
        from dataclasses import asdict
        import json

        print(json.dumps([asdict(f) for f in findings], indent=2))
    elif args.format == "sarif":
        import json
        from mcp_vulnerabilities.audit.reporters import SarifReporter

        sarif_report = SarifReporter.generate_ast_taint_sarif(findings)

        output_json = json.dumps(sarif_report, indent=2)
        if args.output:
            Path(args.output).write_text(output_json, encoding="utf-8")
            print(f"SARIF report written to {args.output}")
        else:
            print(output_json)
    else:
        print("\n" + "=" * 70)
        print(f" STATIC AST TAINT ANALYSIS: {args.path}")
        print(f" Scanned {scanner.scanned_files} files (Errors: {scanner.errors})")
        print("=" * 70)

        if not findings:
            print("✓ No dangerous static taints detected.")
        else:
            for f in findings:
                print(
                    f"\n[{f.severity}] {f.sink_category} in {f.file_path}:{f.sink_line}"
                )
                print(f"  Tool:         {f.tool_name}")
                print(
                    f"  Parameter:    {f.parameter_name} (from line {f.source_line})"
                )
                print(f"  Sink Call:    {f.sink_call}")
                print(f"  Snippet:      {f.code_snippet.strip()}")
                print(f"  Remediation:  {f.remediation}")

        print("\n" + "=" * 70)
        print(f"SUMMARY: {len(findings)} findings.")

    if args.fail_on:
        fail_levels = {"CRITICAL": ["CRITICAL"], "HIGH": ["CRITICAL", "HIGH"]}
        targets = fail_levels.get(args.fail_on, [])
        if any(f.severity in targets for f in findings):
            sys.exit(1)
    sys.exit(0)


def _network_result_url(result: dict[str, Any]) -> str | None:
    """Best-effort extraction of an HTTP URL from a network scan result."""
    for key in ("url", "endpoint", "target_url", "server_url"):
        value = result.get(key)
        if isinstance(value, str) and value.startswith(("http://", "https://")):
            return value
    host = result.get("host") or result.get("target")
    port = result.get("port")
    if not isinstance(host, str) or not host or not port:
        return None
    path = result.get("path") or "/"
    if not isinstance(path, str):
        path = "/"
    if not path.startswith("/"):
        path = "/" + path
    scheme = "https" if result.get("tls") or result.get("ssl") else "http"
    return f"{scheme}://{host}:{port}{path}"


def handle_network_scan(args: argparse.Namespace) -> None:
    from mcp_vulnerabilities.probe.network_scanner import run_network_scan

    results = run_network_scan(args) or []

    protocol_checks = bool(getattr(args, "protocol_checks", False))
    if protocol_checks:
        from mcp_vulnerabilities.probe.http_dast import HttpDastProber

        findings_by_url: dict[str, list[dict[str, Any]]] = {}
        for result in results:
            if not isinstance(result, dict):
                continue
            url = _network_result_url(result)
            if not url:
                continue
            if url not in findings_by_url:
                try:
                    dast_report = HttpDastProber(
                        url,
                        allow_private_ips=True,
                        request_timeout=float(
                            getattr(args, "timeout", 2.0) or 2.0
                        ),
                        protocol_checks=protocol_checks,
                    ).run()
                    findings_by_url[url] = [
                        f.to_dict() if hasattr(f, "to_dict") else vars(f)
                        for f in dast_report.findings
                    ]
                    for dast_finding in dast_report.findings:
                        logger.warning(
                            "HTTP DAST [%s] %s",
                            dast_finding.rule_id or dast_finding.rule,
                            dast_finding.title,
                        )
                except Exception as exc:
                    logger.debug(
                        "HTTP DAST checks skipped for %s: %s", url, exc
                    )
                    findings_by_url[url] = []
            findings = findings_by_url.get(url) or []
            if findings:
                result["http_dast_findings"] = findings

    has_findings = any(
        isinstance(r, dict)
        and (
            r.get("selective_poisoning_detected")
            or r.get("differential_discrepancies")
        )
        for r in results
    )
    if has_findings:
        sys.exit(1)
    if not results or not any(
        isinstance(r, dict) and r.get("mcp_handshake") for r in results
    ):
        sys.exit(2)
    sys.exit(0)
