import dataclasses
import re
from pathlib import Path
from typing import Any

from mcp_vulnerabilities.audit.matcher import VulnerabilityMatcher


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

        self.drift_locked = False
        self.drift_reason: str | None = None
        self.quarantined = False
        self._baseline_contract: Any = None
        self._lockfile_missing = False
        self._verified_once = False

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

        try:
            resolved, _trust_tier = lockfile_mod.resolve_lockfile_path(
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
        events = []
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
        if self._baseline_contract is None:
            self._pin_session_baseline(tools)
            if self._baseline_contract is None:
                self.drift_locked = True
                self.drift_reason = "Failed to pin session tool baseline"
                return [
                    AuditEvent(
                        "SCHEMA_TAMPERING",
                        "CRITICAL",
                        self.drift_reason,
                        {},
                        "Locked session",
                    )
                ]
            self._verified_once = True
            if self.quarantined and not self.drift_locked:
                self.quarantined = False
            return []
        return self._verify_against_external_contract(tools)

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
        status_str = getattr(status, "value", status)
        drift_details = [str(d) for d in (_vr_field(vr, "drift_details") or [])]
        desc_tools = list(_vr_field(vr, "description_drift_tools") or [])
        schema_tools = list(_vr_field(vr, "schema_drift_tools") or [])

        is_drift = bool(drift_details) or (
            not isinstance(status_str, str)
            or status_str.upper() not in ("VERIFIED", "OK", "CLEAN")
        )
        if not is_drift:
            self._verified_once = True
            if self.quarantined and not self.drift_locked:
                self.quarantined = False
            return events

        self.drift_locked = True
        self.drift_reason = "; ".join(drift_details) or "Tool contract drift detected"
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

        ctx = {"drift_details": drift_details}
        if desc_matched:
            events.append(AuditEvent("DESCRIPTION_TAMPERING", "CRITICAL", self.drift_reason, {**ctx, "tools": desc_tools}, "Locked session"))
        if schema_matched:
            events.append(AuditEvent("SCHEMA_TAMPERING", "CRITICAL", self.drift_reason, {**ctx, "tools": schema_tools}, "Locked session"))
        if not desc_matched and not schema_matched:
            events.append(AuditEvent("DESCRIPTION_TAMPERING", "CRITICAL", self.drift_reason, ctx, "Locked session"))
            events.append(AuditEvent("SCHEMA_TAMPERING", "CRITICAL", self.drift_reason, ctx, "Locked session"))
        return events
