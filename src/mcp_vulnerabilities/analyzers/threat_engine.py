from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .capability_classifier import (
    CapabilityRiskClassifier,
    SecurityCommentaryEngine,
)
from .models import AnalysisTarget, ThreatCategory, ThreatFinding, ThreatSeverity
from .regex_matcher import RegexThreatMatcher

try:
    import yara
    HAS_YARA = True
except ImportError:
    HAS_YARA = False

class ThreatEngine:
    def __init__(self, rules_dir: str | None = None):
        self.regex_matcher = RegexThreatMatcher()
        self.classifier = CapabilityRiskClassifier()
        self.commentary_engine = SecurityCommentaryEngine()
        self.yara_rules = None

        if HAS_YARA:
            if rules_dir is None:
                rules_dir = str(Path(__file__).parent / "rules")

            yara_files = {}
            if os.path.exists(rules_dir):
                for f in os.listdir(rules_dir):
                    if f.endswith(".yar") or f.endswith(".yara"):
                        yara_files[f] = os.path.join(rules_dir, f)

            if yara_files:
                try:
                    self.yara_rules = yara.compile(filepaths=yara_files)
                except Exception as e:
                    print(f"Warning: Failed to compile YARA rules: {e}")
                    self.yara_rules = None

    def analyze(self, target: AnalysisTarget) -> list[ThreatFinding]:
        findings_map: dict[str, ThreatFinding] = {}

        # 1. Extract strings to inspect
        surfaces = self._extract_surfaces(target)

        # 2. Run analysis
        for target_name, text in surfaces.items():
            if not text:
                continue

            # Yara match
            if self.yara_rules:
                matches = self.yara_rules.match(data=text)
                for match in matches:
                    rule_id = match.rule
                    # Default values if metadata is missing
                    meta = match.meta
                    category = ThreatCategory(meta.get("category", ThreatCategory.PROMPT_INJECTION.value))
                    severity = ThreatSeverity(meta.get("severity", ThreatSeverity.HIGH.value))

                    finding = ThreatFinding(
                        rule_id=rule_id,
                        category=category,
                        severity=severity,
                        title=meta.get("title", rule_id),
                        description=meta.get("description", "Yara rule match"),
                        matched_target=target_name,
                        matched_pattern="[YARA Match]",  # difficult to get exact string from yara easily without custom logic
                        remediation_guidance=meta.get("remediation", "Review matched string"),
                        cwe_id=meta.get("cwe", "CWE-0")
                    )

                    key = f"{rule_id}:{target_name}"
                    if key not in findings_map:
                        findings_map[key] = finding

            # Fallback regex match
            # Always run regex matcher if yara didn't catch or is disabled to ensure rules are caught.
            # In our implementation we can run regex alongside or fallback. Let's just run it as it's quick.
            regex_matches = self.regex_matcher.match(text)
            for (rule_id, matched_pattern, category, severity, title, desc, rem, cwe) in regex_matches:
                finding = ThreatFinding(
                    rule_id=rule_id,
                    category=category,
                    severity=severity,
                    title=title,
                    description=desc,
                    matched_target=target_name,
                    matched_pattern=matched_pattern,
                    remediation_guidance=rem,
                    cwe_id=cwe
                )

                key = f"{rule_id}:{target_name}"
                if key not in findings_map:
                    findings_map[key] = finding

        return list(findings_map.values())

    _MAX_SCHEMA_DEPTH = 32

    def _extract_string_values(
        self,
        value: Any,
        key_prefix: str,
        surfaces: dict[str, str],
        depth: int,
        seen: set[int],
    ) -> None:
        if depth > self._MAX_SCHEMA_DEPTH:
            return
        if isinstance(value, str):
            if value:
                surfaces.setdefault(key_prefix, value)
        elif isinstance(value, dict):
            value_id = id(value)
            if value_id in seen:
                return
            seen.add(value_id)
            try:
                for key, nested in value.items():
                    self._extract_string_values(
                        nested, f"{key_prefix}.{key}", surfaces, depth + 1, seen
                    )
            finally:
                seen.discard(value_id)
        elif isinstance(value, list):
            for index, item in enumerate(value):
                self._extract_string_values(
                    item, f"{key_prefix}[{index}]", surfaces, depth + 1, seen
                )

    def _extract_schema_surfaces(
        self,
        schema: Any,
        prefix: str,
        surfaces: dict[str, str],
        path: str = "",
        depth: int = 0,
        seen: set[int] | None = None,
    ) -> None:
        if not isinstance(schema, dict) or depth > self._MAX_SCHEMA_DEPTH:
            return
        if seen is None:
            seen = set()
        schema_id = id(schema)
        if schema_id in seen:
            return
        seen.add(schema_id)
        try:
            def make_key(suffix: str) -> str:
                relative = f"{path}.{suffix}" if path else suffix
                return f"{prefix}{relative}"

            for field in ("description", "title"):
                value = schema.get(field)
                if isinstance(value, str) and value:
                    surfaces.setdefault(make_key(field), value)

            default_value = schema.get("default")
            if default_value is not None:
                self._extract_string_values(
                    default_value, make_key("default"), surfaces, depth + 1, seen
                )

            enum_values = schema.get("enum")
            if isinstance(enum_values, list):
                for index, item in enumerate(enum_values):
                    if isinstance(item, str) and item:
                        surfaces.setdefault(make_key(f"enum[{index}]"), item)

            examples = schema.get("examples")
            if isinstance(examples, list):
                for index, item in enumerate(examples):
                    if isinstance(item, str) and item:
                        surfaces.setdefault(make_key(f"examples[{index}]"), item)
            elif isinstance(examples, str) and examples:
                surfaces.setdefault(make_key("examples[0]"), examples)

            properties = schema.get("properties")
            if isinstance(properties, dict):
                for prop_name, prop_schema in properties.items():
                    child_path = f"{path}.{prop_name}" if path else str(prop_name)
                    self._extract_schema_surfaces(
                        prop_schema, prefix, surfaces, child_path, depth + 1, seen
                    )

            items = schema.get("items")
            if isinstance(items, dict):
                child_path = f"{path}.items" if path else "items"
                self._extract_schema_surfaces(
                    items, prefix, surfaces, child_path, depth + 1, seen
                )
            elif isinstance(items, list):
                for index, item in enumerate(items):
                    child_path = (
                        f"{path}.items[{index}]" if path else f"items[{index}]"
                    )
                    self._extract_schema_surfaces(
                        item, prefix, surfaces, child_path, depth + 1, seen
                    )

            additional = schema.get("additionalProperties")
            if isinstance(additional, dict):
                child_path = (
                    f"{path}.additionalProperties" if path else "additionalProperties"
                )
                self._extract_schema_surfaces(
                    additional, prefix, surfaces, child_path, depth + 1, seen
                )

            for combinator in ("anyOf", "oneOf", "allOf"):
                subschemas = schema.get(combinator)
                if isinstance(subschemas, list):
                    for index, subschema in enumerate(subschemas):
                        child_path = (
                            f"{path}.{combinator}[{index}]"
                            if path
                            else f"{combinator}[{index}]"
                        )
                        self._extract_schema_surfaces(
                            subschema, prefix, surfaces, child_path, depth + 1, seen
                        )

            for defs_key in ("$defs", "definitions"):
                definitions = schema.get(defs_key)
                if isinstance(definitions, dict):
                    for def_name, def_schema in definitions.items():
                        child_path = (
                            f"{path}.{defs_key}.{def_name}"
                            if path
                            else f"{defs_key}.{def_name}"
                        )
                        self._extract_schema_surfaces(
                            def_schema, prefix, surfaces, child_path, depth + 1, seen
                        )
        finally:
            seen.discard(schema_id)

    def _extract_surfaces(self, target: AnalysisTarget) -> dict[str, str]:
        surfaces = {}

        if target.instructions:
            surfaces["server.instructions"] = target.instructions

        for tool in target.tools:
            name = tool.get("name", "unknown")
            if "description" in tool:
                surfaces[f"tool:{name}.description"] = tool["description"]

            input_schema = tool.get("inputSchema") or tool.get("input_schema")
            if isinstance(input_schema, dict):
                self._extract_schema_surfaces(
                    input_schema, f"tool:{name}.parameter:", surfaces
                )

            output_schema = tool.get("outputSchema") or tool.get("output_schema")
            if isinstance(output_schema, dict):
                self._extract_schema_surfaces(
                    output_schema, f"tool:{name}.output:", surfaces
                )

            annotations = tool.get("annotations")
            if isinstance(annotations, dict):
                for annotation_key, annotation_value in annotations.items():
                    if isinstance(annotation_value, str) and annotation_value:
                        surfaces[f"tool:{name}.annotations.{annotation_key}"] = annotation_value

        for prompt in target.prompts:
            name = prompt.get("name", "unknown")
            if "description" in prompt:
                surfaces[f"prompt:{name}.description"] = prompt["description"]

            args = prompt.get("arguments", [])
            for arg in args:
                if isinstance(arg, dict) and "description" in arg:
                    arg_name = arg.get("name", "unknown")
                    surfaces[f"prompt:{name}.argument:{arg_name}"] = arg["description"]

        for resource in target.resources:
            uri = resource.get("uri", "unknown")
            if "description" in resource:
                surfaces[f"resource:{uri}.description"] = resource["description"]

        return surfaces

    def analyze_capabilities(self, target: AnalysisTarget) -> dict[str, Any]:
        """Classifies capabilities and security commentary for target tools."""
        classifications = [self.classifier.classify_tool(t) for t in target.tools]
        commentary = self.commentary_engine.generate_server_commentary(
            server_name="target",
            tool_classifications=classifications,
        )
        return {
            "classifications": classifications,
            "commentary": commentary,
        }
