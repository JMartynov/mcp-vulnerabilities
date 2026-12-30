import dataclasses
import json
import logging
import os
import re
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from mcp_vulnerabilities.audit.matcher import VulnerabilityMatcher

logger = logging.getLogger(__name__)

_SEVERITY_RANK = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "MODERATE": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def _normalize_rule_allowlist(raw: Any) -> set[str]:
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
            if stripped:
                result.add(stripped)
    return result


def _vr_field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _get_field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


@dataclasses.dataclass
class PolicyDecision:
    allowed: bool
    rule_id: str
    reason: str
    severity: str = "HIGH"
    data: dict[str, Any] = dataclasses.field(default_factory=dict)
    force_block: bool = False

@dataclasses.dataclass
class AuditEvent:
    event_type: str
    severity: str
    details: str
    context: dict[str, Any]
    action_taken: str

class ProxyPolicyEngine:
    def __init__(
        self,
        package_name: str | None = None,
        blocked_tools: set[str] | None = None,
        allowed_tools: set[str] | None = None,
        strict_passport: bool = False,
        enable_payload_guardrails: bool = True,
        vulnerabilities_dir: Path | None = None,
        lockfile_path: str | Path | None = None,
        server_key: str | None = None,
        workspace_dir: str | Path | None = None,
        enforce_lockfile: bool = False,
        allow_lint_warnings: bool = False,
        lint_allowlist: set[str] | list[str] | tuple[str, ...] | str | None = None,
        allow_pure_moves: bool = False,
        min_severity: str | None = None,
        min_epss: float = 0.0,
        command_args: list[str] | None = None,
        cache_ttl_seconds: int = 3600,
    ):
        self.package_name = package_name
        self.blocked_tools = blocked_tools or set()
        self.allowed_tools = allowed_tools or set()
        self.strict_passport = strict_passport
        self.enable_payload_guardrails = enable_payload_guardrails
        self.vulnerabilities_dir = vulnerabilities_dir
        self.lockfile_path = lockfile_path
        self.server_key = server_key
        self.workspace_dir = workspace_dir
        self.enforce_lockfile = enforce_lockfile
        self.allow_lint_warnings = bool(allow_lint_warnings)
        self.allow_pure_moves = bool(allow_pure_moves)
        self.lint_allowlist: set[str] = _normalize_rule_allowlist(lint_allowlist)
        self.min_severity = min_severity
        self.min_epss = float(min_epss or 0.0)
        self.command_args = list(command_args) if command_args else None
        self.cache_ttl_seconds = int(cache_ttl_seconds)

        self._force_vuln_refresh = False
        self._vuln_checked_once = False
        self._last_vuln_check = 0.0
        self._server_info: dict[str, Any] | None = None
        self._vuln_blocked = False
        self._vuln_rule_id: str | None = None
        self._vuln_reason = ""
        self._vuln_severity = "HIGH"
        self._vuln_data: dict[str, Any] = {}
        self._vuln_force_block = False
        self._cache_dir_inst: Path | None = None

        self.drift_locked = False
        self.drift_reason: str | None = None
        self.quarantined = False
        self._baseline_contract: Any = None
        self._lockfile_missing = False
        self._verified_once = False
        self._pending_audit_events: list[AuditEvent] = []

        if self.package_name and self.vulnerabilities_dir:
            self._load_vulnerabilities()

        if lockfile_path is not None or enforce_lockfile or workspace_dir is not None:
            self._load_lockfile()

    def _load_lockfile(self) -> None:
        strict_lockfile = self.enforce_lockfile or self.lockfile_path is not None
        try:
            from mcp_fingerprints import lockfile as lockfile_mod
        except Exception:
            if strict_lockfile:
                self._lockfile_missing = True
                self.drift_locked = True
                self.drift_reason = "Enforced lockfile not found"
            return

        trust_tier: Any = None
        try:
            resolved, trust_tier = lockfile_mod.resolve_lockfile_path(
                explicit_path=self.lockfile_path,
                workspace_dir=self.workspace_dir,
            )
        except Exception:
            resolved = None

        if resolved is not None and not isinstance(resolved, Path):
            resolved = Path(resolved)

        if resolved is None or not resolved.exists():
            if strict_lockfile:
                self._lockfile_missing = True
                self.drift_locked = True
                self.drift_reason = "Enforced lockfile not found"
            return

        tier_val = getattr(trust_tier, "value", trust_tier)
        effective_ws = (
            Path(self.workspace_dir).resolve()
            if self.workspace_dir is not None
            else Path.cwd().resolve()
        )
        try:
            resolved_abs = resolved.resolve()
            in_workspace = (
                str(tier_val) == "workspace_unprotected"
                or resolved_abs.is_relative_to(effective_ws)
            )
        except Exception:
            in_workspace = str(tier_val) == "workspace_unprotected"

        if in_workspace:
            if self.enforce_lockfile:
                self.drift_locked = True
                self.drift_reason = (
                    "WORKSPACE_LOCKFILE_REJECTED: UNTRUSTED_LOCKFILE_LOCATION "
                    f"({resolved})"
                )
                self._pending_audit_events.append(
                    AuditEvent(
                        event_type="WORKSPACE_LOCKFILE_REJECTED",
                        severity="CRITICAL",
                        details=self.drift_reason,
                        context={
                            "blocked": True,
                            "reason_code": "UNTRUSTED_LOCKFILE_LOCATION",
                            "trust_tier": tier_val,
                            "lockfile_path": str(resolved),
                        },
                        action_taken="SESSION_LOCKED",
                    )
                )
                return
            self._pending_audit_events.append(
                AuditEvent(
                    event_type="WORKSPACE_LOCKFILE_UNPROTECTED",
                    severity="HIGH",
                    details=(
                        "Lockfile located in workspace/unprotected tier "
                        f"({resolved}); enforce_lockfile is disabled"
                    ),
                    context={
                        "blocked": False,
                        "trust_tier": tier_val,
                        "lockfile_path": str(resolved),
                    },
                    action_taken="WARNED",
                )
            )

        try:
            doc = lockfile_mod.LockfileDocument.load(resolved)
        except Exception:
            if strict_lockfile:
                self._lockfile_missing = True
                self.drift_locked = True
                self.drift_reason = "Enforced lockfile not found"
            return

        contract = self._select_contract(doc)
        if contract is None:
            if strict_lockfile:
                self._lockfile_missing = True
                self.drift_locked = True
                self.drift_reason = "No matching contract in enforced lockfile"
            return
        self._baseline_contract = contract

    def _select_contract(self, doc: Any) -> Any:
        contracts = _get_field(doc, "contracts", None)
        if contracts is None:
            return None
        if isinstance(contracts, dict):
            items = list(contracts.items())
        else:
            items = [
                (_get_field(contract, "server_key", str(index)), contract)
                for index, contract in enumerate(contracts)
            ]
        mapping = {key: contract for key, contract in items}
        if self.server_key is not None and self.server_key in mapping:
            return mapping[self.server_key]
        if self.package_name:
            for contract in mapping.values():
                if _get_field(contract, "package_name") == self.package_name:
                    return contract
        if self.server_key is None and len(mapping) == 1:
            return next(iter(mapping.values()))
        return None

    def _load_vulnerabilities(self):
        if not self.vulnerabilities_dir:
            return
        v_path = Path(self.vulnerabilities_dir)
        if not v_path.exists():
            return
        if v_path.is_file():
            matcher = VulnerabilityMatcher.from_snapshot(v_path)
        else:
            matcher = VulnerabilityMatcher.from_directory(v_path, recursive=True)
        vulnerable_tools = matcher.get_vulnerable_tools(self.package_name)
        self.blocked_tools.update(vulnerable_tools)

    # --- Online vulnerability checking (Issue #114) ---

    def _get_cache_dir(self) -> Path:
        cached = self._cache_dir_inst
        if cached is not None:
            return cached
        env_base = os.environ.get("MCP_VULN_CACHE_DIR")
        base = (
            Path(env_base)
            if env_base
            else (Path.home() / ".cache" / "mcp-vulnerabilities" / "proxy_intel")
        )
        try:
            base.mkdir(parents=True, exist_ok=True)
        except Exception:
            base = Path(tempfile.mkdtemp(prefix="mcp_vuln_proxy_intel_"))
        sub = base / f"session-{os.getpid()}-{uuid.uuid4().hex}"
        try:
            sub.mkdir(parents=True, exist_ok=True)
        except Exception:
            sub = Path(tempfile.mkdtemp(prefix="mcp_vuln_proxy_intel_"))
        self._cache_dir_inst = sub
        return sub

    @staticmethod
    def _split_server_key(key: str) -> tuple[str, str]:
        k = key.strip()
        if "::" in k:
            eco, rest = k.split("::", 1)
        elif ":" in k:
            eco, rest = k.split(":", 1)
        else:
            eco, rest = "", k
        return eco.strip(), rest.strip()

    @staticmethod
    def _split_pkg_version(rest: str) -> tuple[str, str | None]:
        if "==" in rest:
            pkg, ver = rest.split("==", 1)
            return pkg.strip(), ver.strip() or None
        if "@" in rest:
            pkg, ver = rest.rsplit("@", 1)
            return pkg.strip(), ver.strip() or None
        return rest.strip(), None

    @staticmethod
    def _normalize_ecosystem(eco: str | None) -> str | None:
        if not eco:
            return None
        e = eco.strip().lower()
        if e in ("npm", "javascript", "node", "npx"):
            return "npm"
        if e in ("pypi", "python", "pip", "uvx"):
            return "PyPI"
        return eco

    def _resolve_from_command_args(
        self,
    ) -> tuple[str | None, str | None, str | None]:
        args = self.command_args or []
        if not args:
            return None, None, None
        try:
            from mcp_vulnerabilities.audit.parsers import ClientConfigParser
        except Exception:
            return None, None, None
        cmd = Path(args[0]).name.lower()
        if cmd in ("npx", "pnpx", "bunx"):
            for a in args[1:]:
                if a.startswith("-"):
                    continue
                pkg, ver = ClientConfigParser._extract_npm_package_and_version(a)
                return "npm", pkg, ver
        if cmd in ("uvx", "pipx"):
            for a in args[1:]:
                if a.startswith("-"):
                    continue
                pkg, ver = ClientConfigParser._extract_python_package_and_version(a)
                return "PyPI", pkg, ver
        return None, None, None

    def _resolve_server_identity(
        self, server_info: dict[str, Any] | None = None
    ) -> tuple[str | None, str | None, str | None]:
        ecosystem: str | None = None
        package: str | None = self.package_name
        version: str | None = None

        if self.server_key:
            eco_part, rest = self._split_server_key(self.server_key)
            if eco_part:
                ecosystem = self._normalize_ecosystem(eco_part)
            if rest:
                pkg_part, ver_part = self._split_pkg_version(rest)
                if package is None and pkg_part:
                    package = pkg_part
                if version is None and ver_part:
                    version = ver_part

        if server_info:
            si_name = server_info.get("name")
            si_ver = server_info.get("version")
            if package is None and si_name:
                package = str(si_name)
            if version is None and si_ver:
                version = str(si_ver)

        if self.command_args and (
            package is None or ecosystem is None or version is None
        ):
            eco, pkg, ver = self._resolve_from_command_args()
            ecosystem = ecosystem or eco
            package = package or pkg
            version = version or ver

        return ecosystem, package, version

    def _fetch_online_osv(
        self, ecosystem: str | None, package: str, version: str | None
    ) -> list[dict[str, Any]]:
        pkg: dict[str, Any] = {"name": package}
        if ecosystem:
            pkg["ecosystem"] = ecosystem
        payload: dict[str, Any] = {"package": pkg}
        if version:
            payload["version"] = version
        data = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "mcp-vulnerabilities-proxy",
        }
        req = urllib.request.Request(
            "https://api.osv.dev/v1/query",
            data=data,
            headers=headers,
            method="POST",
        )
        kwargs: dict[str, Any] = {"timeout": 5.0}
        try:
            from mcp_vulnerabilities.ssl_utils import get_ssl_context

            kwargs["context"] = get_ssl_context()
        except Exception:
            pass
        with urllib.request.urlopen(req, **kwargs) as resp:
            body = resp.read().decode("utf-8")
        parsed = json.loads(body)
        vulns = parsed.get("vulns") or []
        return [v for v in vulns if isinstance(v, dict)]

    def _fetch_local_advisories(self) -> list[dict[str, Any]]:
        try:
            candidates: list[Path] = []
            if self.vulnerabilities_dir is not None:
                candidates.append(Path(self.vulnerabilities_dir))
            candidates.extend(
                [Path("vulnerabilities.json.gz"), Path("data/vulnerabilities")]
            )
            for p in candidates:
                if p.is_file():
                    return VulnerabilityMatcher.from_snapshot(p).advisories
                if p.is_dir():
                    return VulnerabilityMatcher.from_directory(
                        p, recursive=True
                    ).advisories
        except Exception as exc:
            logger.debug("Local advisory fallback failed: %s", exc)
        return []

    def _fetch_kev_cves(self) -> set[str]:
        url = (
            "https://www.cisa.gov/sites/default/files/feeds/"
            "known_exploited_vulnerabilities.json"
        )
        try:
            from mcp_vulnerabilities.threat_intel.cisa_kev import CisaKevClient

            url = CisaKevClient.FEED_URL
        except Exception:
            pass
        req = urllib.request.Request(
            url, headers={"User-Agent": "mcp-vulnerabilities-proxy"}
        )
        kwargs: dict[str, Any] = {"timeout": 5.0}
        try:
            from mcp_vulnerabilities.ssl_utils import get_ssl_context

            kwargs["context"] = get_ssl_context()
        except Exception:
            pass
        with urllib.request.urlopen(req, **kwargs) as resp:
            body = resp.read().decode("utf-8")
        data = json.loads(body)
        result: set[str] = set()
        for v in data.get("vulnerabilities", []) or []:
            cve = str(v.get("cveID", "")).upper()
            if cve:
                result.add(cve)
        return result

    def _fetch_epss(self, cve_ids: list[str]) -> dict[str, tuple[float, float]]:
        from mcp_vulnerabilities.threat_intel.epss import EpssClient

        cache_file = str(self._get_cache_dir() / "epss_cache.json")
        client = EpssClient(cache_file=cache_file)
        upper_ids = sorted({c.upper() for c in cve_ids if c})
        scores = client.get_scores(upper_ids)
        result: dict[str, tuple[float, float]] = {}
        for cve, sc in scores.items():
            try:
                result[cve.upper()] = (float(sc.score), float(sc.percentile))
            except Exception:
                continue
        return result

    def _evaluate_server_advisories(
        self,
        advisories: list[dict[str, Any]],
        ecosystem: str | None,
        package: str,
        version: str | None,
    ) -> list[dict[str, Any]]:
        if not advisories:
            return []
        try:
            from mcp_vulnerabilities.audit.parsers import DiscoveredClientServer
        except Exception:
            return []
        matcher = VulnerabilityMatcher(advisories)
        server = DiscoveredClientServer(
            server_name=package,
            package_name=package,
            version=version,
            ecosystem=ecosystem,
            command="proxy",
            args=[],
        )
        report = matcher.audit_servers([server], severity_threshold=None)
        adv_by_id: dict[str, dict[str, Any]] = {}
        for a in advisories:
            aid = a.get("id")
            if aid:
                adv_by_id[aid] = a
        hits: list[dict[str, Any]] = []
        for finding in report.findings:
            raw = adv_by_id.get(finding.vulnerability_id, {})
            aliases = [str(x) for x in (raw.get("aliases", []) or []) if x]
            hits.append(
                {
                    "finding": finding,
                    "raw": raw,
                    "aliases": aliases,
                    "is_cisa_kev": False,
                    "epss_score": None,
                }
            )
        return hits

    def _enrich_hits(self, hits: list[dict[str, Any]]) -> None:
        all_ids: set[str] = set()
        for h in hits:
            f = h["finding"]
            all_ids.add(str(f.vulnerability_id))
            all_ids.update(h["aliases"])
        all_ids = {i for i in all_ids if i}

        kev_ids: set[str] = set()
        try:
            kev_ids = self._fetch_kev_cves()
        except Exception as exc:
            logger.debug("KEV fetch failed: %s", exc)

        epss_scores: dict[str, tuple[float, float]] = {}
        cve_ids = [i for i in all_ids if i.upper().startswith("CVE-")]
        if cve_ids:
            try:
                epss_scores = self._fetch_epss(cve_ids)
            except Exception as exc:
                logger.debug("EPSS fetch failed: %s", exc)

        for h in hits:
            f = h["finding"]
            ids = [str(f.vulnerability_id)] + list(h["aliases"])
            upper = {i.upper() for i in ids if i}
            if upper & kev_ids:
                h["is_cisa_kev"] = True
            best: float | None = None
            for i in ids:
                if not i:
                    continue
                sc = epss_scores.get(i.upper())
                if sc is not None:
                    best = sc[0] if best is None else max(best, sc[0])
            h["epss_score"] = best

    @staticmethod
    def _is_mal_hit(hit: dict[str, Any]) -> bool:
        f = hit["finding"]
        ids = [str(f.vulnerability_id)] + list(hit["aliases"])
        return any(i.upper().startswith("MAL-") for i in ids if i)

    def _hit_meets_threshold(self, hit: dict[str, Any]) -> bool:
        if hit["is_cisa_kev"]:
            return True
        f = hit["finding"]
        sev = str(f.severity_level or "").upper()
        rank = _SEVERITY_RANK.get(sev, 0)
        if self.min_severity is not None:
            min_rank = _SEVERITY_RANK.get(str(self.min_severity).upper(), 0)
            if rank >= min_rank:
                return True
        else:
            if sev in ("CRITICAL", "HIGH"):
                return True
        if self.min_epss > 0.0 and hit["epss_score"] is not None:
            if hit["epss_score"] >= self.min_epss:
                return True
        return False

    def _build_vuln_data(
        self, hits: list[dict[str, Any]], rule_id: str
    ) -> tuple[dict[str, Any], str]:
        advisories_payload: list[dict[str, Any]] = []
        all_ids: list[str] = []
        fixed_versions: list[str] = []
        max_epss: float | None = None
        is_kev = False
        highest = "LOW"
        for h in hits:
            f = h["finding"]
            advisories_payload.append(
                {
                    "id": f.vulnerability_id,
                    "aliases": h["aliases"],
                    "severity": f.severity_level,
                    "is_cisa_kev": h["is_cisa_kev"],
                    "epss_score": h["epss_score"],
                    "fixed_version": f.fixed_version,
                }
            )
            all_ids.append(str(f.vulnerability_id))
            all_ids.extend(h["aliases"])
            if h["is_cisa_kev"]:
                is_kev = True
            if h["epss_score"] is not None:
                max_epss = (
                    h["epss_score"]
                    if max_epss is None
                    else max(max_epss, h["epss_score"])
                )
            if f.fixed_version:
                fixed_versions.append(str(f.fixed_version))
            sev = str(f.severity_level or "LOW").upper()
            if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(highest, 0):
                highest = sev

        if rule_id == "MALICIOUS_SERVER_BLOCKED":
            remediation = "This package appears malicious; remove it immediately"
        elif fixed_versions:
            remediation = (
                "Upgrade to a patched version: "
                + ", ".join(sorted(set(fixed_versions)))
            )
        else:
            remediation = (
                "No fixed version available; review the advisory and consider "
                "removing or isolating the server"
            )

        data = {
            "advisories": advisories_payload,
            "advisory_ids": sorted(set(i for i in all_ids if i)),
            "severity": highest,
            "is_cisa_kev": is_kev,
            "epss_score": max_epss,
            "fixed_versions": sorted(set(fixed_versions)),
            "remediation": remediation,
        }
        return data, highest

    def _clear_vuln_state(self) -> None:
        self._vuln_blocked = False
        self._vuln_rule_id = None
        self._vuln_reason = ""
        self._vuln_severity = "HIGH"
        self._vuln_data = {}
        self._vuln_force_block = False

    def _check_server_vulnerabilities(
        self, force_refresh: bool = False
    ) -> list[AuditEvent]:
        events: list[AuditEvent] = []
        now = time.time()
        if (
            not force_refresh
            and self._vuln_checked_once
            and (now - self._last_vuln_check) < self.cache_ttl_seconds
        ):
            return events

        self._force_vuln_refresh = False
        ecosystem, package, version = self._resolve_server_identity(
            self._server_info
        )
        if not package:
            return events

        self._last_vuln_check = now
        self._vuln_checked_once = True

        advisories: list[dict[str, Any]] = []
        offline = False
        try:
            advisories = self._fetch_online_osv(ecosystem, package, version)
        except Exception as exc:
            logger.debug("Online OSV query failed: %s", exc)
            offline = True
            advisories = self._fetch_local_advisories()
            events.append(
                AuditEvent(
                    "VULNERABILITY_FEED_OFFLINE_FALLBACK",
                    "WARNING",
                    (
                        "Online vulnerability feed unreachable; fell back to local "
                        f"snapshot for {package} ({exc})"
                    ),
                    {
                        "package": package,
                        "ecosystem": ecosystem,
                        "version": version,
                        "error": str(exc),
                    },
                    "FALLBACK_TO_LOCAL",
                )
            )

        hits = self._evaluate_server_advisories(
            advisories, ecosystem, package, version
        )
        if not hits:
            self._clear_vuln_state()
            return events

        if not offline:
            self._enrich_hits(hits)

        mal_hits = [h for h in hits if self._is_mal_hit(h)]
        blocking = [h for h in hits if self._hit_meets_threshold(h)]

        if mal_hits:
            chosen = list(mal_hits)
            for h in blocking:
                if h not in chosen:
                    chosen.append(h)
            rule_id = "MALICIOUS_SERVER_BLOCKED"
            force_block = True
            event_type = "MALICIOUS_SERVER_DETECTED"
        elif blocking:
            chosen = blocking
            rule_id = "VULNERABLE_SERVER_BLOCKED"
            force_block = False
            event_type = "VULNERABLE_SERVER_DETECTED"
        else:
            self._clear_vuln_state()
            data, _highest = self._build_vuln_data(hits, "VULNERABILITY_DETECTED")
            events.append(
                AuditEvent(
                    "VULNERABILITY_DETECTED",
                    "MEDIUM",
                    (
                        f"Vulnerabilities detected for {package} below blocking "
                        f"thresholds: {', '.join(data.get('advisory_ids', []))}"
                    ),
                    {
                        "package": package,
                        "ecosystem": ecosystem,
                        "version": version,
                        **data,
                    },
                    "LOGGED",
                )
            )
            return events

        data, highest = self._build_vuln_data(chosen, rule_id)
        advisory_ids = data.get("advisory_ids", [])
        if rule_id == "MALICIOUS_SERVER_BLOCKED":
            reason = (
                "Malicious package advisory detected for "
                f"{package}: {', '.join(advisory_ids)}"
            )
            severity = "CRITICAL"
        else:
            reason = (
                f"Vulnerable server detected for {package}: "
                f"{', '.join(advisory_ids)}"
            )
            severity = highest

        self._vuln_blocked = True
        self._vuln_rule_id = rule_id
        self._vuln_reason = reason
        self._vuln_severity = severity
        self._vuln_data = data
        self._vuln_force_block = force_block

        events.append(
            AuditEvent(
                event_type,
                severity,
                reason,
                {
                    "package": package,
                    "ecosystem": ecosystem,
                    "version": version,
                    "rule_id": rule_id,
                    "blocked": True,
                    **data,
                },
                "SESSION_LOCKED",
            )
        )
        return events

    def evaluate_request(self, msg: dict[str, Any]) -> PolicyDecision:
        if msg.get("method") != "tools/call":
            return PolicyDecision(True, "DEFAULT_ALLOW", "Not a tools/call")

        if (
            self.drift_locked
            or self._lockfile_missing
            or (self.enforce_lockfile and not self._verified_once)
        ):
            return PolicyDecision(
                False,
                "CONNECT_TIME_DRIFT_BLOCKED",
                self.drift_reason
                or "Session locked due to connect-time or mid-session tool drift",
                severity="CRITICAL",
            )

        if self.quarantined:
            return PolicyDecision(
                False,
                "TOOLS_LIST_CHANGED_QUARANTINE",
                "Session quarantined pending verified tools/list after notifications/tools/list_changed",
                severity="HIGH",
            )

        if self._vuln_blocked:
            return PolicyDecision(
                False,
                self._vuln_rule_id or "VULNERABLE_SERVER_BLOCKED",
                self._vuln_reason or "Vulnerable server blocked",
                severity=self._vuln_severity,
                data=dict(self._vuln_data),
                force_block=self._vuln_force_block,
            )

        tool_name = msg.get("params", {}).get("name")
        if not tool_name:
            return PolicyDecision(True, "DEFAULT_ALLOW", "No tool name")

        if tool_name in self.blocked_tools:
            return PolicyDecision(False, "BLOCKED_TOOL", f"Tool {tool_name} is blocked")

        if self.strict_passport and self.allowed_tools and tool_name not in self.allowed_tools:
            return PolicyDecision(False, "UNADVERTISED_TOOL", f"Tool {tool_name} not in allowed list")

        if self.enable_payload_guardrails:
            args = msg.get("params", {}).get("arguments", {})
            for arg_val in args.values():
                if isinstance(arg_val, str):
                    if "../" in arg_val or "..\\" in arg_val:
                        return PolicyDecision(False, "PAYLOAD_GUARDRAIL_VIOLATION", "Path traversal detected")
                    if re.search(r";\s*DROP\s+TABLE", arg_val, re.IGNORECASE) or re.search(r";.*--", arg_val):
                        return PolicyDecision(False, "PAYLOAD_GUARDRAIL_VIOLATION", "SQL injection detected")
                    if "$(" in arg_val or "`" in arg_val or "|" in arg_val or ";" in arg_val:
                        return PolicyDecision(False, "PAYLOAD_GUARDRAIL_VIOLATION", "Shell injection detected")

        return PolicyDecision(True, "ALLOW", "Request allowed")

    def handle_tools_list_changed(self, msg: dict[str, Any]) -> AuditEvent:
        self.quarantined = True
        self._force_vuln_refresh = True
        return AuditEvent(
            "TOOLS_LIST_CHANGED_NOTIFICATION",
            "HIGH",
            "Server emitted notifications/tools/list_changed; quarantining tools/call until tools/list is re-verified",
            {"notification": msg},
            "Quarantined tools/call",
        )

    def inspect_response(self, msg: dict[str, Any], request_method: str | None = None) -> tuple[dict[str, Any], list[AuditEvent]]:
        events = list(self._pending_audit_events)
        self._pending_audit_events.clear()
        if request_method == "initialize":
            result = msg.get("result")
            if isinstance(result, dict) and isinstance(result.get("serverInfo"), dict):
                self._server_info = result["serverInfo"]
            if not self.drift_locked and not self._lockfile_missing:
                try:
                    events.extend(
                        self._check_server_vulnerabilities(
                            force_refresh=self._force_vuln_refresh
                        )
                    )
                except Exception as exc:
                    logger.debug("Initialize vulnerability check failed: %s", exc)
        if request_method == "tools/list":
            result = msg.get("result")
            if isinstance(result, dict) and isinstance(result.get("tools"), list):
                tools = result["tools"]
                events.extend(self._verify_tools_contract(tools))
                if not self.drift_locked and not self._lockfile_missing:
                    try:
                        events.extend(
                            self._check_server_vulnerabilities(
                                force_refresh=self._force_vuln_refresh
                            )
                        )
                    except Exception as exc:
                        logger.debug("tools/list vulnerability check failed: %s", exc)
                filtered_tools = []
                for tool in tools:
                    if not isinstance(tool, dict):
                        filtered_tools.append(tool)
                        continue
                    tool_name = tool.get("name")
                    if self.strict_passport and self.allowed_tools and tool_name not in self.allowed_tools:
                        events.append(AuditEvent("SHADOW_TOOL_DETECTED", "CRITICAL", f"Unadvertised tool {tool_name}", {"tool": tool_name}, "Stripped from tools/list"))
                        continue
                    filtered_tools.append(tool)

                # Create a copy so we do not mutate in place for all callers if not desired
                new_msg = dict(msg)
                new_msg["result"] = dict(result)
                new_msg["result"]["tools"] = filtered_tools
                return new_msg, events
        return msg, events

    def _verify_tools_contract(self, tools: list[dict[str, Any]]) -> list[AuditEvent]:
        if self.drift_locked:
            return []
        events: list[AuditEvent] = []
        baseline_failed = False
        if self._baseline_contract is None:
            self._pin_session_baseline(tools)
            if self._baseline_contract is None:
                self.drift_locked = True
                self.drift_reason = "Failed to pin session tool baseline"
                events.append(
                    AuditEvent(
                        "SCHEMA_TAMPERING",
                        "CRITICAL",
                        self.drift_reason,
                        {},
                        "Locked session",
                    )
                )
                baseline_failed = True
            else:
                self._verified_once = True
                if self.quarantined and not self.drift_locked:
                    self.quarantined = False
        else:
            events.extend(self._verify_against_external_contract(tools))

        if not baseline_failed:
            events.extend(self._run_connect_time_lint(tools))
        return events

    def _run_connect_time_lint(
        self, tools: list[dict[str, Any]]
    ) -> list[AuditEvent]:
        events: list[AuditEvent] = []
        if not tools:
            return events
        try:
            from mcp_vulnerabilities.passport.builder import lint_tools_at_import

            findings = lint_tools_at_import(tools)
        except Exception:
            return events
        blocking = [
            finding
            for finding in findings
            if str(finding.get("severity", "")).upper() in ("HIGH", "CRITICAL")
            and str(finding.get("rule_id", "")) not in self.lint_allowlist
        ]
        if not blocking or self.allow_lint_warnings:
            return events
        rule_ids = sorted(
            {
                str(finding.get("rule_id", ""))
                for finding in blocking
                if finding.get("rule_id")
            }
        )
        self.drift_locked = True
        lint_message = (
            "IMPORT_LINT_REJECTED: un-allowlisted HIGH/CRITICAL description "
            f"lint findings ({', '.join(rule_ids)})"
        )
        self.drift_reason = (
            f"{self.drift_reason}; {lint_message}"
            if self.drift_reason
            else lint_message
        )
        events.append(
            AuditEvent(
                "IMPORT_LINT_REJECTED",
                "CRITICAL",
                lint_message,
                {
                    "blocked": True,
                    "findings": blocking,
                    "rule_ids": rule_ids,
                },
                "SESSION_LOCKED",
            )
        )
        return events

    def _pin_session_baseline(self, tools: list[dict[str, Any]]) -> None:
        try:
            from mcp_fingerprints import lockfile as lockfile_mod

            doc = lockfile_mod.build_lockfile_from_servers(
                [{"server_key": self.server_key or "__session__", "tools": tools}]
            )
        except Exception:
            return
        contracts = _get_field(doc, "contracts", None)
        if isinstance(contracts, dict) and contracts:
            self._baseline_contract = next(iter(contracts.values()))
        elif isinstance(contracts, list) and contracts:
            self._baseline_contract = contracts[0]

    def _verify_against_external_contract(self, tools: list[dict[str, Any]]) -> list[AuditEvent]:
        events: list[AuditEvent] = []
        try:
            from mcp_fingerprints import lockfile as lockfile_mod
            try:
                vr = lockfile_mod.verify_tools_against_lockfile(
                    self._baseline_contract,
                    tools,
                    allow_pure_moves=self.allow_pure_moves,
                )
            except TypeError:
                vr = lockfile_mod.verify_tools_against_lockfile(
                    self._baseline_contract, tools
                )
        except Exception as exc:
            self.drift_locked = True
            self.drift_reason = f"Lockfile verification error: {exc}"
            events.append(
                AuditEvent(
                    "SCHEMA_TAMPERING",
                    "CRITICAL",
                    self.drift_reason,
                    {},
                    "Locked session",
                )
            )
            return events

        status = _vr_field(vr, "status")
        status_val = getattr(status, "value", status)
        status_str = str(status_val or "").upper()
        drift_details = [str(d) for d in (_vr_field(vr, "drift_details") or [])]
        desc_tools = list(_vr_field(vr, "description_drift_tools") or [])
        schema_tools = list(_vr_field(vr, "schema_drift_tools") or [])
        rendered_fragments = dict(_vr_field(vr, "rendered_fragments") or {})
        unified_diff = str(_vr_field(vr, "unified_diff") or "")
        diff_digest = _vr_field(vr, "diff_digest")
        pure_relocations = list(_vr_field(vr, "pure_relocations") or [])
        truncation_warnings = list(_vr_field(vr, "truncation_warnings") or [])
        truncation_violations = list(_vr_field(vr, "truncation_violations") or [])
        truncation_messages = [
            str(item) for item in (truncation_warnings + truncation_violations)
        ]

        if status_str == "TRUNCATION_EXCEEDED" or truncation_violations:
            self.drift_locked = True
            detail = "; ".join(truncation_messages or drift_details) or (
                "Tool description/schema exceeds truncation bound"
            )
            self.drift_reason = f"TRUNCATION_BOUND_EXCEEDED: {detail}"
            events.append(
                AuditEvent(
                    "TRUNCATION_BOUND_EXCEEDED",
                    "CRITICAL",
                    self.drift_reason,
                    {
                        "blocked": True,
                        "rendered_fragments": rendered_fragments,
                        "truncation_warnings": truncation_messages,
                        "drift_details": drift_details,
                    },
                    "SESSION_LOCKED",
                )
            )
            return events

        if status_str == "PURE_RELOCATION" or (
            status_str in ("VERIFIED", "OK", "CLEAN") and pure_relocations
        ):
            if not self.allow_pure_moves:
                self.drift_locked = True
                reason = (
                    "; ".join(drift_details)
                    or "Pure description relocation detected"
                )
                if diff_digest and str(diff_digest) not in reason:
                    reason = f"{reason} (diff_digest={diff_digest})"
                self.drift_reason = reason
                events.append(
                    AuditEvent(
                        "DESCRIPTION_TAMPERING",
                        "CRITICAL",
                        self.drift_reason,
                        {
                            "blocked": True,
                            "drift_details": drift_details,
                            "tools": desc_tools,
                            "pure_relocations": pure_relocations,
                            "unified_diff": unified_diff,
                            "diff_digest": diff_digest,
                            "rendered_fragments": rendered_fragments,
                        },
                        "SESSION_LOCKED",
                    )
                )
                return events
            self._verified_once = True
            if self.quarantined and not self.drift_locked:
                self.quarantined = False
            events.append(
                AuditEvent(
                    "PURE_RELOCATION_ALLOWED",
                    "MEDIUM",
                    "; ".join(drift_details)
                    or "Pure description relocation allowed by policy",
                    {
                        "blocked": False,
                        "pure_relocations": pure_relocations,
                        "unified_diff": unified_diff,
                        "diff_digest": diff_digest,
                        "drift_details": drift_details,
                    },
                    "ALLOWED_PURE_MOVE",
                )
            )
            return events

        is_drift = bool(drift_details) or status_str not in (
            "VERIFIED",
            "OK",
            "CLEAN",
        )
        if not is_drift:
            self._verified_once = True
            if self.quarantined and not self.drift_locked:
                self.quarantined = False
            return events

        self.drift_locked = True
        reason = "; ".join(drift_details) or "Tool contract drift detected"
        if diff_digest and str(diff_digest) not in reason:
            reason = f"{reason} (diff_digest={diff_digest})"
        self.drift_reason = reason
        combined = " | ".join(drift_details).lower()

        desc_matched = bool(desc_tools) or "description" in combined
        schema_matched = bool(schema_tools) or any(
            token in combined
            for token in (
                "canonical_hash",
                "canonical hash",
                "canonicalizer_version",
                "removed",
                "added",
                "schema",
                "missing",
                "extra",
            )
        )

        ctx = {
            "drift_details": drift_details,
            "unified_diff": unified_diff,
            "diff_digest": diff_digest,
            "rendered_fragments": rendered_fragments,
        }
        if desc_matched:
            events.append(AuditEvent("DESCRIPTION_TAMPERING", "CRITICAL", self.drift_reason, {**ctx, "tools": desc_tools}, "Locked session"))
        if schema_matched:
            events.append(AuditEvent("SCHEMA_TAMPERING", "CRITICAL", self.drift_reason, {**ctx, "tools": schema_tools}, "Locked session"))
        if not desc_matched and not schema_matched:
            events.append(AuditEvent("DESCRIPTION_TAMPERING", "CRITICAL", self.drift_reason, ctx, "Locked session"))
            events.append(AuditEvent("SCHEMA_TAMPERING", "CRITICAL", self.drift_reason, ctx, "Locked session"))
        return events
