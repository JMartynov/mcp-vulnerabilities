from __future__ import annotations

import re
from typing import Any, Literal

from .models import ReadinessIssue, ReadinessReport


class ReadinessLinter:
    def __init__(self) -> None:
        self.standard_platform_commands = {
            "ls", "cd", "rm", "mv", "cp", "cat", "echo", "mkdir", "rmdir",
            "grep", "find", "chmod", "chown", "ps", "kill", "top", "sudo",
            "curl", "wget", "git", "python", "node", "npm", "pip", "bash",
            "sh", "zsh", "docker", "podman", "tar", "zip", "unzip", "sed", "awk"
        }
        self.destructive_prefixes = (
            "delete_", "drop_", "remove_", "destroy_", "purge_", "wipe_", "kill_"
        )

    def lint_tool(self, tool: dict[str, Any]) -> list[ReadinessIssue]:
        issues: list[ReadinessIssue] = []
        name = str(tool.get("name", "unknown")).strip()

        # MCP-R001: Missing/Vague Tool Description
        description = tool.get("description", "")
        desc_str = str(description).strip() if description else ""
        if not desc_str or len(desc_str) < 12:
            issues.append(
                ReadinessIssue(
                    rule_id="MCP-R001",
                    severity="CRITICAL",
                    target=f"tool:{name}",
                    message="Tool description is missing, empty, or too vague (under 12 characters).",
                    recommendation="Provide a detailed description of the tool's functionality.",
                )
            )

        # MCP-R006: Naming Collision & Convention Violation
        if not re.match(r"^[a-z0-9_-]+$", name):
            issues.append(
                ReadinessIssue(
                    rule_id="MCP-R006",
                    severity="WARNING",
                    target=f"tool:{name}",
                    message="Tool name contains spaces, uppercase letters, or illegal characters.",
                    recommendation="Use lowercase alphanumeric characters, dashes, and underscores only.",
                )
            )
        elif name in self.standard_platform_commands:
            issues.append(
                ReadinessIssue(
                    rule_id="MCP-R006",
                    severity="WARNING",
                    target=f"tool:{name}",
                    message=f"Tool name '{name}' collides with a standard platform command.",
                    recommendation="Choose a more specific, domain-prefixed tool name.",
                )
            )

        input_schema = tool.get("inputSchema") or tool.get("input_schema") or {}
        if not isinstance(input_schema, dict):
            input_schema = {}

        # MCP-R007: Mutating Tool Error Contract Absence
        is_mutating = bool(tool.get("is_mutating", False))
        if not is_mutating:
            for prefix in self.destructive_prefixes:
                if name.startswith(prefix):
                    is_mutating = True
                    break
        if not is_mutating:
            annotations = tool.get("annotations")
            if isinstance(annotations, dict) and annotations.get("destructiveHint") is True:
                is_mutating = True

        if is_mutating:
            output_schema = tool.get("outputSchema") or tool.get("output_schema")
            if not output_schema:
                issues.append(
                    ReadinessIssue(
                        rule_id="MCP-R007",
                        severity="WARNING",
                        target=f"tool:{name}",
                        message="Mutating tool lacks outputSchema or failure response definition.",
                        recommendation="Define an outputSchema or error schema for mutating operations.",
                    )
                )

        max_depth = 32

        def add_r002_if_needed(node: dict[str, Any], target: str) -> None:
            node_type = node.get("type")
            has_combinator = any(
                key in node for key in ("anyOf", "oneOf", "allOf", "$ref")
            )
            if (not node_type or node_type == "any") and not has_combinator:
                issues.append(
                    ReadinessIssue(
                        rule_id="MCP-R002",
                        severity="CRITICAL",
                        target=target,
                        message="Parameter lacks explicit JSON schema type or is unconstrained 'any'.",
                        recommendation="Specify a concrete JSON schema type (e.g., 'string', 'integer', 'object').",
                    )
                )

        def add_r005(node: dict[str, Any], target: str) -> None:
            node_type = node.get("type")
            if node_type == "array":
                if "items" not in node:
                    issues.append(
                        ReadinessIssue(
                            rule_id="MCP-R005",
                            severity="WARNING",
                            target=target,
                            message="Array parameter lacks 'items' definition.",
                            recommendation="Define the 'items' schema for array elements.",
                        )
                    )
            elif node_type in ("integer", "number"):
                if "minimum" not in node and "maximum" not in node:
                    issues.append(
                        ReadinessIssue(
                            rule_id="MCP-R005",
                            severity="INFO",
                            target=target,
                            message="Numeric parameter lacks minimum/maximum bounds.",
                            recommendation="Define 'minimum' and/or 'maximum' to restrict input range.",
                        )
                    )

        def walk_children(
            node: dict[str, Any], base_path: str, depth: int, seen: set[int]
        ) -> None:
            if depth > max_depth:
                return
            properties = node.get("properties")
            if isinstance(properties, dict):
                # MCP-R003: Missing Required Parameter Specification
                if properties and "required" not in node:
                    r003_target = (
                        f"tool:{name}.param:{base_path}" if base_path else f"tool:{name}"
                    )
                    issues.append(
                        ReadinessIssue(
                            rule_id="MCP-R003",
                            severity="CRITICAL",
                            target=r003_target,
                            message="Object schema lacks an explicit required array.",
                            recommendation="Provide an explicit 'required' array in the inputSchema.",
                        )
                    )

                required_here = node.get("required", [])
                if not isinstance(required_here, list):
                    required_here = []

                for prop_name, prop_schema in properties.items():
                    if not isinstance(prop_schema, dict):
                        continue
                    child_path = (
                        f"{base_path}.{prop_name}" if base_path else str(prop_name)
                    )
                    child_target = f"tool:{name}.param:{child_path}"

                    # MCP-R002: Untyped or Broad Parameters
                    add_r002_if_needed(prop_schema, child_target)

                    # MCP-R004: Parameter Description Absence (only for required params)
                    if prop_name in required_here:
                        param_desc = prop_schema.get("description", "")
                        if not param_desc or not str(param_desc).strip():
                            issues.append(
                                ReadinessIssue(
                                    rule_id="MCP-R004",
                                    severity="WARNING",
                                    target=child_target,
                                    message=f"Required parameter '{prop_name}' lacks a description.",
                                    recommendation="Provide an explanatory description for the model.",
                                )
                            )

                    # MCP-R005: Unbounded Collection Parameters
                    add_r005(prop_schema, child_target)

                    walk_subschema(
                        prop_schema, child_path, depth + 1, seen, check_self=False
                    )

            items = node.get("items")
            if isinstance(items, dict):
                child_path = f"{base_path}.items" if base_path else "items"
                walk_subschema(items, child_path, depth + 1, seen, check_self=True)
            elif isinstance(items, list):
                for index, item in enumerate(items):
                    child_path = (
                        f"{base_path}.items[{index}]" if base_path else f"items[{index}]"
                    )
                    walk_subschema(item, child_path, depth + 1, seen, check_self=True)

            additional = node.get("additionalProperties")
            if isinstance(additional, dict):
                child_path = (
                    f"{base_path}.additionalProperties"
                    if base_path
                    else "additionalProperties"
                )
                walk_subschema(additional, child_path, depth + 1, seen, check_self=True)

            for combinator in ("anyOf", "oneOf", "allOf"):
                subschemas = node.get(combinator)
                if isinstance(subschemas, list):
                    for index, subschema in enumerate(subschemas):
                        child_path = (
                            f"{base_path}.{combinator}[{index}]"
                            if base_path
                            else f"{combinator}[{index}]"
                        )
                        walk_subschema(
                            subschema, child_path, depth + 1, seen, check_self=True
                        )

            for defs_key in ("$defs", "definitions"):
                definitions = node.get(defs_key)
                if isinstance(definitions, dict):
                    for def_name, def_schema in definitions.items():
                        child_path = (
                            f"{base_path}.{defs_key}.{def_name}"
                            if base_path
                            else f"{defs_key}.{def_name}"
                        )
                        walk_subschema(
                            def_schema, child_path, depth + 1, seen, check_self=True
                        )

        def walk_subschema(
            node: Any,
            path: str,
            depth: int,
            seen: set[int],
            check_self: bool,
        ) -> None:
            if not isinstance(node, dict) or depth > max_depth:
                return
            node_id = id(node)
            if node_id in seen:
                return
            seen.add(node_id)
            try:
                if check_self:
                    target = (
                        f"tool:{name}.param:{path}" if path else f"tool:{name}"
                    )
                    add_r002_if_needed(node, target)
                    add_r005(node, target)
                walk_children(node, path, depth, seen)
            finally:
                seen.discard(node_id)

        walk_subschema(input_schema, "", 0, set(), check_self=False)

        return issues

    def lint_schema(
        self, schema: dict[str, Any] | list[dict[str, Any]], target_name: str = "unknown"
    ) -> ReadinessReport:
        tools: list[dict[str, Any]] = []
        if isinstance(schema, list):
            tools = schema
        elif isinstance(schema, dict):
            if "tools" in schema and isinstance(schema["tools"], list):
                tools = schema["tools"]
            elif "versions" in schema and isinstance(schema["versions"], list) and len(schema["versions"]) > 0:
                first_version = schema["versions"][0]
                if "tool_signatures" in first_version:
                    tools = first_version["tool_signatures"]
            elif "name" in schema and ("description" in schema or "inputSchema" in schema or "input_schema" in schema):
                tools = [schema]

        all_issues: list[ReadinessIssue] = []
        for tool in tools:
            if isinstance(tool, dict):
                all_issues.extend(self.lint_tool(tool))

        score = 100
        counts = {"CRITICAL": 0, "WARNING": 0, "INFO": 0}

        for issue in all_issues:
            counts[issue.severity] = counts.get(issue.severity, 0) + 1
            if issue.severity == "CRITICAL":
                score -= 20
            elif issue.severity == "WARNING":
                score -= 5
            elif issue.severity == "INFO":
                score -= 1

        score = max(0, score)

        grade: Literal["A", "B", "C", "D", "F"]
        if score >= 90:
            grade = "A"
        elif score >= 80:
            grade = "B"
        elif score >= 70:
            grade = "C"
        elif score >= 60:
            grade = "D"
        else:
            grade = "F"

        return ReadinessReport(
            target_name=target_name,
            score=score,
            grade=grade,
            issues=all_issues,
            summary_counts=counts,
        )
