import ast
import json
from pathlib import Path
from typing import Any

from mcp_fingerprints.models import ServerPackageSpec, VersionFingerprint
from mcp_vulnerabilities.analyzers import AnalysisTarget, ThreatEngine
from mcp_vulnerabilities.analyzers.ast_taint.scanner import McpSourceScanner
from mcp_vulnerabilities.analyzers.reachability.call_graph import AstReachabilityAnalyzer


_SKIP_DIRS = {
    ".venv",
    "venv",
    "__pycache__",
    ".git",
    "node_modules",
    ".pytest_cache",
}
_TOOL_DECORATOR_NAMES = {"tool", "call_tool"}


def _decorator_name(node: ast.AST) -> str:
    if isinstance(node, ast.Call):
        return _decorator_name(node.func)
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def _is_tool_decorator(dec: ast.AST) -> bool:
    return _decorator_name(dec) in _TOOL_DECORATOR_NAMES


def _decorator_tool_name(dec: ast.AST) -> str | None:
    if isinstance(dec, ast.Call):
        for kw in dec.keywords:
            if (
                kw.arg == "name"
                and isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, str)
            ):
                return kw.value.value
    return None


def _discover_python_tool_definitions(repo_path: Path) -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = []
    root = Path(repo_path)
    if not root.exists():
        return tools

    for py_file in root.rglob("*.py"):
        if any(part in _SKIP_DIRS for part in py_file.parts):
            continue
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
        except (SyntaxError, OSError, UnicodeDecodeError):
            continue

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            tool_name: str | None = None
            is_tool = False
            for dec in node.decorator_list:
                if _is_tool_decorator(dec):
                    is_tool = True
                    override = _decorator_tool_name(dec)
                    if override:
                        tool_name = override
                    break
            if not is_tool:
                continue
            tools.append(
                {
                    "name": tool_name or node.name,
                    "description": ast.get_docstring(node) or "",
                }
            )
    return tools


def lint_tools_at_import(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not tools:
        return []
    engine = ThreatEngine()
    findings = engine.analyze(
        AnalysisTarget(tools=tools, prompts=[], resources=[], instructions="")
    )
    return [f.to_dict() for f in findings]


class PassportBuilder:
    def __init__(self):
        pass

    def build_from_source(
        self,
        repo_path: Path,
        package_name: str,
        ecosystem: str,
        tool_definitions: list[dict[str, Any]] | None = None,
    ) -> ServerPackageSpec:
        """Build a ServerPackageSpec from analyzing a local source directory."""

        # Run reachability analysis
        report = AstReachabilityAnalyzer.analyze_directory(repo_path)

        dependencies = {}
        for imported_pkg in report.imports.keys():
            dep_info = AstReachabilityAnalyzer.evaluate_package(imported_pkg, report)
            is_reachable = dep_info.status == "REACHABLE"

            dep_data = {
                "reachable_via_tool": is_reachable,
                "called_symbols": dep_info.called_symbols,
                "reachable_from_tools": dep_info.reachable_from_tools
            }
            dependencies[imported_pkg] = json.dumps(dep_data)

        # Utilize McpSourceScanner
        scanner = McpSourceScanner(str(repo_path))
        findings = scanner.scan()

        # Format taint findings into dependencies dictionary so they aren't lost
        # (Since VersionFingerprint doesn't natively hold taint findings directly,
        # we stash them under a special key for correlation).
        dependencies["__taint_findings__"] = json.dumps([
            {
                "tool_name": f.tool_name,
                "parameter_name": f.parameter_name,
                "sink_category": f.sink_category.value,
                "severity": f.severity,
                "file_path": f.file_path,
            }
            for f in findings
        ])

        tools_to_lint: list[dict[str, Any]] = []
        if tool_definitions:
            tools_to_lint.extend(tool_definitions)
        tools_to_lint.extend(_discover_python_tool_definitions(Path(repo_path)))
        dependencies["__threat_findings__"] = json.dumps(
            lint_tools_at_import(tools_to_lint)
        )

        vf = VersionFingerprint(
            version="0.0.0-dev",
            toolset_canonical_hash="unknown",
            dependencies=dependencies
        )

        return ServerPackageSpec(
            package_name=package_name,
            purl=f"pkg:{ecosystem}/{package_name}@0.0.0-dev",
            ecosystem=ecosystem,
            versions=(vf,)
        )
