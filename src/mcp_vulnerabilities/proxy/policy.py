import dataclasses
import json
import re
from pathlib import Path
from typing import Any

from mcp_vulnerabilities.audit.matcher import VulnerabilityMatcher


def _strip_descriptions(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _strip_descriptions(val)
            for key, val in value.items()
            if key != "description"
        }
    if isinstance(value, list):
        return [_strip_descriptions(item) for item in value]
    return value


def _vr_field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _get_field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _normalize_hash(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value)
    if text.startswith("sha256:"):
        return text[len("sha256:"):]
    return text


def _canonicalizer_functions() -> tuple[list[Any], list[Any]]:
    try:
        from mcp_fingerprints import canonicalizer as canon
    except Exception:
        return [], []

    canonical_candidates: list[Any] = []
    description_candidates: list[Any] = []
    for name, obj in vars(canon).items():
        if not callable(obj):
            continue
        lname = name.lower()
        if "toolset" in lname or "tools" in lname:
            continue
        if "description" in lname and "hash" in lname:
            description_candidates.append(obj)
        elif ("canonical" in lname or "schema" in lname) and "hash" in lname:
            canonical_candidates.append(obj)
    return canonical_candidates, description_candidates


def _try_hash(functions: list[Any], tool: dict[str, Any]) -> str | None:
    for fn in functions:
        try:
            value = fn(tool)
        except Exception:
            continue
        if isinstance(value, str) and len(value) >= 16:
            return _normalize_hash(value)
        for attr in (
            "canonical_hash",
            "description_hash",
            "hexdigest",
            "digest",
            "hash",
            "value",
        ):
            val = getattr(value, attr, None)
            if isinstance(val, str) and len(val) >= 16:
                return _normalize_hash(val)
    return None


def _manual_verify_tools(contract: Any, tools: list[dict[str, Any]]) -> dict[str, Any]:
    locked_tools_raw = _get_field(contract, "tools", {}) or {}
    locked_map: dict[str, Any] = {}
    if isinstance(locked_tools_raw, dict):
        locked_map = {str(key): val for key, val in locked_tools_raw.items()}
    elif isinstance(locked_tools_raw, list):
        for entry in locked_tools_raw:
            name = _get_field(entry, "name")
            if name is not None:
                locked_map[str(name)] = entry

    actual_map = {str(tool.get("name", "")): tool for tool in tools}
    canonical_fns, description_fns = _canonicalizer_functions()

    drift_details: list[str] = []
    description_drift: list[str] = []
    schema_drift: list[str] = []

    for name in sorted(locked_map):
        if name not in actual_map:
            schema_drift.append(name)
            drift_details.append(f"{name}: removed")

    for name in sorted(actual_map):
        if name not in locked_map:
            schema_drift.append(name)
            drift_details.append(f"{name}: added")

    for name in sorted(set(locked_map) & set(actual_map)):
        locked_entry = locked_map[name]
        tool = actual_map[name]
        locked_canonical = _normalize_hash(_get_field(locked_entry, "canonical_hash"))
        locked_description = _normalize_hash(_get_field(locked_entry, "description_hash"))

        actual_canonical = _try_hash(canonical_fns, tool)
        actual_description = _try_hash(description_fns, tool)

        canonical_match: bool | None = None
        if locked_canonical and actual_canonical:
            canonical_match = locked_canonical == actual_canonical

        description_match: bool | None = None
        if locked_description and actual_description:
            description_match = locked_description == actual_description

        if canonical_match is False:
            schema_drift.append(name)
            drift_details.append(f"{name}: canonical_hash mismatch")
        elif description_match is False:
            description_drift.append(name)
            drift_details.append(f"{name}: description hash mismatch")

    status = "DRIFT_DETECTED" if drift_details else "VERIFIED"
    return {
        "status": status,
        "drift_details": drift_details,
        "description_drift_tools": description_drift,
        "schema_drift_tools": schema_drift,
    }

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
        self._session_baseline: dict[str, dict[str, Any]] | None = None

        if self.package_name and self.vulnerabilities_dir:
            self._load_vulnerabilities()

        if lockfile_path is not None or enforce_lockfile or workspace_dir is not None:
            self._load_lockfile()

    def _load_lockfile(self) -> None:
        lockfile_mod = None
        try:
            from mcp_fingerprints import lockfile as lockfile_mod
        except Exception:
            lockfile_mod = None

        resolved: Path | None = None
        if lockfile_mod is not None:
            resolve_fn = getattr(lockfile_mod, "resolve_lockfile_path", None)
            if callable(resolve_fn):
                try:
                    candidate = resolve_fn(
                        explicit_path=self.lockfile_path,
                        workspace_dir=self.workspace_dir,
                    )
                except Exception:
                    candidate = None
                if isinstance(candidate, (str, Path)) and str(candidate):
                    resolved = Path(candidate)

        if resolved is None or not resolved.exists():
            if self.lockfile_path is not None:
                candidate_path = Path(self.lockfile_path)
                if candidate_path.exists():
                    resolved = candidate_path

        if resolved is None or not resolved.exists():
            if self.enforce_lockfile:
                self._lockfile_missing = True
                self.drift_locked = True
                self.drift_reason = "Enforced lockfile not found"
            return

        raw_text: str | None = None
        raw_doc: Any = None
        try:
            raw_text = resolved.read_text(encoding="utf-8")
            raw_doc = json.loads(raw_text)
        except Exception:
            raw_doc = None

        doc: Any = None
        if lockfile_mod is not None:
            loader_cls = getattr(lockfile_mod, "LockfileDocument", None)
            if loader_cls is not None:
                attempts: list[Any] = []
                for method_name in ("load", "from_file", "parse_file"):
                    method = getattr(loader_cls, method_name, None)
                    if callable(method):
                        attempts.append(lambda m=method: m(str(resolved)))
                        attempts.append(lambda m=method: m(resolved))
                        attempts.append(lambda m=method: m(path=str(resolved)))
                        attempts.append(lambda m=method: m(file=str(resolved)))
                if raw_text is not None:
                    loads = getattr(loader_cls, "loads", None)
                    if callable(loads):
                        attempts.append(lambda: loads(raw_text))
                    parse_raw = getattr(loader_cls, "parse_raw", None)
                    if callable(parse_raw):
                        attempts.append(lambda: parse_raw(raw_text))
                if raw_doc is not None:
                    for method_name in ("model_validate", "from_dict", "parse_obj"):
                        method = getattr(loader_cls, method_name, None)
                        if callable(method):
                            attempts.append(lambda m=method: m(raw_doc))
                    attempts.append(lambda: loader_cls(**raw_doc))
                for attempt in attempts:
                    try:
                        candidate_doc = attempt()
                    except Exception:
                        continue
                    if candidate_doc is not None:
                        doc = candidate_doc
                        break

        contract: Any = None
        if doc is not None:
            contract = self._select_contract(doc)
        if contract is None and raw_doc is not None:
            contract = self._contract_from_raw(raw_doc, lockfile_mod)

        if contract is None:
            if self.enforce_lockfile:
                self._lockfile_missing = True
                self.drift_locked = True
                self.drift_reason = "No matching contract in enforced lockfile"
            return
        self._baseline_contract = contract

    def _contract_from_raw(self, raw_doc: Any, lockfile_mod: Any) -> Any:
        if not isinstance(raw_doc, dict):
            return None
        contracts_raw = raw_doc.get("contracts")
        mapping: dict[str, Any] = {}
        if isinstance(contracts_raw, dict):
            mapping = {str(key): val for key, val in contracts_raw.items()}
        elif isinstance(contracts_raw, list):
            for index, entry in enumerate(contracts_raw):
                if isinstance(entry, dict):
                    mapping[str(entry.get("server_key", index))] = entry

        selected_raw = None
        if self.server_key is not None and self.server_key in mapping:
            selected_raw = mapping[self.server_key]
        elif self.package_name:
            for entry in mapping.values():
                if isinstance(entry, dict) and entry.get("package_name") == self.package_name:
                    selected_raw = entry
                    break
        elif self.server_key is None and len(mapping) == 1:
            selected_raw = next(iter(mapping.values()))

        if selected_raw is None:
            return None

        contract_cls = getattr(lockfile_mod, "LockedServerContract", None) if lockfile_mod else None
        if contract_cls is not None:
            for method_name in ("model_validate", "from_dict", "parse_obj"):
                method = getattr(contract_cls, method_name, None)
                if callable(method):
                    try:
                        built = method(selected_raw)
                    except Exception:
                        continue
                    if built is not None:
                        return built
            try:
                return contract_cls(**selected_raw)
            except Exception:
                pass
        return selected_raw

    def _select_contract(self, doc: Any) -> Any:
        contracts = _get_field(doc, "contracts", None)
        if contracts is None:
            return None
        if isinstance(contracts, dict):
            items = list(contracts.items())
        else:
            items = [
                (getattr(contract, "server_key", str(index)), contract)
                for index, contract in enumerate(contracts)
            ]
        mapping = {key: contract for key, contract in items}
        if self.server_key is not None and self.server_key in mapping:
            return mapping[self.server_key]
        if self.package_name:
            for contract in mapping.values():
                if getattr(contract, "package_name", None) == self.package_name:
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

        if self.drift_locked or self._lockfile_missing:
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
            result = msg.get("result", {})
            if "tools" in result:
                tools = result["tools"]
                events.extend(self._verify_tools_contract(tools))
                filtered_tools = []
                for tool in tools:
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
        if self._baseline_contract is not None:
            return self._verify_against_external_contract(tools)
        return self._verify_against_session_baseline(tools)

    def _verify_against_session_baseline(self, tools: list[dict[str, Any]]) -> list[AuditEvent]:
        events: list[AuditEvent] = []
        current = {str(t.get("name", "")): t for t in tools}
        if self._session_baseline is None:
            self._session_baseline = current
            if self.quarantined and not self.drift_locked:
                self.quarantined = False
            return events

        baseline = self._session_baseline
        added = [name for name in current if name not in baseline]
        removed = [name for name in baseline if name not in current]
        changed = [
            name
            for name in current
            if name in baseline and current[name] != baseline[name]
        ]

        if not added and not removed and not changed:
            if self.quarantined and not self.drift_locked:
                self.quarantined = False
            return events

        drift_details: list[str] = []
        description_changed: list[str] = []
        schema_changed: list[str] = []
        for name in added:
            drift_details.append(f"tool added: {name}")
        for name in removed:
            drift_details.append(f"tool removed: {name}")
        for name in changed:
            if _strip_descriptions(baseline[name]) == _strip_descriptions(current[name]):
                description_changed.append(name)
                drift_details.append(f"{name}: description hash mismatch")
            else:
                schema_changed.append(name)
                drift_details.append(f"{name}: canonical_hash mismatch")

        self.drift_locked = True
        self.drift_reason = "; ".join(drift_details) or "Tool contract drift detected"
        ctx = {"drift_details": drift_details}

        if description_changed:
            events.append(AuditEvent("DESCRIPTION_TAMPERING", "CRITICAL", self.drift_reason, {**ctx, "tools": description_changed}, "Locked session"))
        if schema_changed or added or removed:
            events.append(AuditEvent("SCHEMA_TAMPERING", "CRITICAL", self.drift_reason, {**ctx, "tools": schema_changed + added + removed}, "Locked session"))
        if not events:
            events.append(AuditEvent("SCHEMA_TAMPERING", "CRITICAL", self.drift_reason, ctx, "Locked session"))
        return events

    def _verify_against_external_contract(self, tools: list[dict[str, Any]]) -> list[AuditEvent]:
        events: list[AuditEvent] = []
        verify_fn = None
        try:
            from mcp_fingerprints import lockfile as lockfile_mod
            verify_fn = getattr(lockfile_mod, "verify_tools_against_lockfile", None)
        except Exception:
            verify_fn = None

        vr: Any = None
        if callable(verify_fn):
            for args in (
                (self._baseline_contract, tools),
                (tools, self._baseline_contract),
            ):
                try:
                    candidate = verify_fn(*args)
                except Exception:
                    continue
                if candidate is None:
                    continue
                if (
                    _vr_field(candidate, "status") is not None
                    or _vr_field(candidate, "drift_details") is not None
                    or _vr_field(candidate, "description_drift_tools") is not None
                    or _vr_field(candidate, "schema_drift_tools") is not None
                ):
                    vr = candidate
                    break

        if vr is None:
            vr = _manual_verify_tools(self._baseline_contract, tools)

        status = _vr_field(vr, "status")
        status_str = getattr(status, "value", status)
        drift_details = [str(d) for d in (_vr_field(vr, "drift_details") or [])]
        desc_tools = list(_vr_field(vr, "description_drift_tools") or [])
        schema_tools = list(_vr_field(vr, "schema_drift_tools") or [])

        is_drift = bool(drift_details) or (
            isinstance(status_str, str) and status_str.upper() == "DRIFT_DETECTED"
        )
        if not is_drift:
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
