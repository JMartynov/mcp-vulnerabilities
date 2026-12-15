import dataclasses
import re
from pathlib import Path
from typing import Any

from mcp_vulnerabilities.audit.matcher import VulnerabilityMatcher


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
        if request_method == "tools/list":
            result = msg.get("result")
            if isinstance(result, dict) and isinstance(result.get("tools"), list):
                tools = result["tools"]
                events.extend(self._verify_tools_contract(tools))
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
