"""Diagnostic and quick-fix code-action computation for MCP client configs."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

import yaml
from packaging.version import InvalidVersion, Version

from mcp_vulnerabilities.audit.fixer import ClientConfigFixer
from mcp_vulnerabilities.audit.matcher import AuditFinding, VulnerabilityMatcher
from mcp_vulnerabilities.audit.parsers import ClientConfigParser, DiscoveredClientServer

if sys.version_info >= (3, 11):
    import tomllib
else:
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib

LSP_SOURCE = "mcp-vulnerabilities"

# LSP DiagnosticSeverity constants
SEVERITY_ERROR = 1
SEVERITY_WARNING = 2
SEVERITY_INFO = 3

_LINE_BREAK_RE = re.compile(r"\r\n|\r|\n")
_VER_TRAIL_BOUNDARY = r"(?![A-Za-z0-9._+-])"
_SERVER_CONTAINER_KEYS = (
    "mcpServers",
    "servers",
    "mcp_servers",
    "context_servers",
    "extensions",
)
_JSON_TOKEN_RE = re.compile(r'"(?:\\.|[^"\\])*"|//[^\r\n]*|/\*[\s\S]*?\*/')
_YAML_TOKEN_RE = re.compile(
    r'"(?:\\.|[^"\\])*"|\'(?:\'\'|[^\'])*\'|(?P<ws>^|[ \t])(?P<cmt>#[^\r\n]*)',
    re.MULTILINE,
)
_TOML_TOKEN_RE = re.compile(
    r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\])*"|\'[^\']*\'|#[^\r\n]*'
)
_TOML_HEADER_RE = re.compile(r"^[ \t]*\[\[?[ \t]*([A-Za-z0-9_.\"' -]+?)[ \t]*\]\]?[ \t]*$")


def _split_lines_keepends(text: str) -> list[str]:
    """Splits ``text`` strictly on ``\\r\\n``, ``\\r``, or ``\\n`` keeping terminators."""
    if not text:
        return []
    lines: list[str] = []
    pos = 0
    for m in _LINE_BREAK_RE.finditer(text):
        lines.append(text[pos : m.end()])
        pos = m.end()
    if pos < len(text):
        lines.append(text[pos:])
    return lines


def _blank_preserving_breaks(segment: str) -> str:
    """Replaces non-line-break chars with spaces so all offsets remain 1-to-1."""
    return "".join(ch if ch in ("\r", "\n") else " " for ch in segment)


def _mask_comments(text: str, fmt: str) -> str:
    """Masks format-specific comments with spaces while preserving exact offsets."""
    if fmt == "json":
        return _JSON_TOKEN_RE.sub(
            lambda m: m.group(0) if m.group(0).startswith('"') else _blank_preserving_breaks(m.group(0)),
            text,
        )
    if fmt == "yaml":
        def _yaml_repl(m: re.Match[str]) -> str:
            cmt = m.group("cmt")
            if cmt is not None:
                return f"{m.group('ws')}{_blank_preserving_breaks(cmt)}"
            return m.group(0)

        return _YAML_TOKEN_RE.sub(_yaml_repl, text)
    if fmt == "toml":
        return _TOML_TOKEN_RE.sub(
            lambda m: _blank_preserving_breaks(m.group(0)) if m.group(0).startswith("#") else m.group(0),
            text,
        )
    return text


def map_severity(severity_level: str | None) -> int:
    """Maps advisory severity level to an LSP DiagnosticSeverity integer."""
    sev = (severity_level or "").upper()
    if sev in ("CRITICAL", "HIGH"):
        return SEVERITY_ERROR
    if sev in ("MEDIUM", "MODERATE"):
        return SEVERITY_WARNING
    if sev == "LOW":
        return SEVERITY_INFO
    return SEVERITY_WARNING


def uri_to_path(uri: str) -> Path | None:
    """Converts a ``file://`` URI to a local ``Path``, or ``None`` for other schemes."""
    if not uri:
        return None
    parsed = urlparse(uri)
    if parsed.scheme != "file":
        return None
    raw_path = unquote(parsed.path)
    # Handle Windows file:///C:/path URIs
    if sys.platform == "win32" and re.match(r"^/[A-Za-z]:/", raw_path):
        raw_path = raw_path[1:]
    return Path(raw_path)


def detect_format_from_uri(uri: str, text: str = "") -> str:
    """Detects config format (``json``, ``yaml``, or ``toml``) from URI or content."""
    path = uri_to_path(uri)
    suffix = path.suffix.lower() if path else Path(urlparse(uri).path).suffix.lower()
    if suffix in (".yaml", ".yml"):
        return "yaml"
    if suffix == ".toml":
        return "toml"
    if suffix in (".json", ".jsonc"):
        return "json"

    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return "json"
    if re.search(r"^\s*\[[A-Za-z0-9_.\"-]+\]\s*$", text, flags=re.MULTILINE):
        return "toml"
    if ":" in stripped:
        return "yaml"
    return "json"


def _strip_jsonc(text: str) -> str:
    """Strips BOM, block/line comments, and trailing commas matching ClientConfigParser."""
    clean = text[1:] if text.startswith("\ufeff") else text
    clean = re.sub(r"/\*.*?\*/", "", clean, flags=re.DOTALL)

    string_re = r'"(?:\\.|[^"\\])*"'
    sl_comment_re = r"//.*?\n|//.*?$"
    pattern = re.compile(f"({string_re})|({sl_comment_re})", re.MULTILINE)

    def _repl(match: re.Match[str]) -> str:
        if match.group(1):
            return match.group(1)
        return "\n" if match.group(0).endswith("\n") else ""

    clean = pattern.sub(_repl, clean)
    clean = re.sub(r",\s*([\]}])", r"\1", clean)
    return clean


def parse_config_text(
    text: str,
    uri: str = "",
    fmt: str | None = None,
) -> tuple[list[DiscoveredClientServer], str]:
    """Parses MCP config document text safely without raising on malformed input.

    Returns ``(servers, detected_format)``.
    """
    path = uri_to_path(uri)
    if path is not None and ClientConfigParser.is_instruction_file(path):
        return [], fmt or detect_format_from_uri(uri, text)

    detected_fmt = fmt or detect_format_from_uri(uri, text)
    if not text or not text.strip():
        return [], detected_fmt

    clean_bom = text[1:] if text.startswith("\ufeff") else text
    data: Any = None

    if detected_fmt == "toml":
        try:
            data = tomllib.loads(clean_bom)
        except Exception:
            return [], detected_fmt
    elif detected_fmt == "yaml":
        try:
            data = yaml.safe_load(clean_bom)
        except Exception:
            return [], detected_fmt
    else:
        clean_json = _strip_jsonc(clean_bom)
        try:
            data = json.loads(clean_json)
        except Exception:
            # Allow YAML only if document does not start like broken JSON
            if not clean_bom.lstrip().startswith(("{", "[")):
                try:
                    data = yaml.safe_load(clean_bom)
                    if isinstance(data, dict):
                        detected_fmt = "yaml"
                except Exception:
                    return [], detected_fmt
            else:
                return [], detected_fmt

    if not isinstance(data, dict):
        return [], detected_fmt

    try:
        servers = ClientConfigParser.parse_dict(data, source_file=path)
    except Exception:
        return [], detected_fmt

    return servers, detected_fmt


def _utf16_len(s: str) -> int:
    """Returns LSP UTF-16 code unit length of ``s``."""
    return len(s.encode("utf-16-le")) // 2


def _make_range(start_line: int, start_char: int, end_line: int, end_char: int) -> dict[str, Any]:
    return {
        "start": {"line": max(0, start_line), "character": max(0, start_char)},
        "end": {"line": max(0, end_line), "character": max(0, end_char)},
    }


def _json_skip_string(masked: str, start: int, end: int) -> int:
    i = start + 1
    while i < end:
        ch = masked[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            return i + 1
        i += 1
    return end


def _json_find_matching_delim(
    masked: str,
    open_pos: int,
    end: int,
    open_ch: str,
    close_ch: str,
) -> int:
    depth = 0
    i = open_pos
    while i < end:
        ch = masked[i]
        if ch == '"':
            i = _json_skip_string(masked, i, end)
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return end


def _json_iter_object_entries(
    masked: str,
    obj_start: int,
    obj_end: int,
) -> list[tuple[str, int, int, int, int]]:
    """Returns ``(key, key_start, key_end, val_start, val_end)`` for direct JSON members."""
    entries: list[tuple[str, int, int, int, int]] = []
    i = obj_start + 1
    limit = obj_end - 1 if obj_end <= len(masked) and obj_end > obj_start and masked[obj_end - 1] == "}" else obj_end
    while i < limit:
        while i < limit and masked[i] in " \t\r\n,":
            i += 1
        if i >= limit or masked[i] != '"':
            if i < limit:
                i += 1
            continue
        k_start = i
        k_end = _json_skip_string(masked, i, limit)
        raw_key = masked[k_start:k_end]
        try:
            key = json.loads(raw_key)
        except Exception:
            key = raw_key.strip('"')
        i = k_end
        while i < limit and masked[i] in " \t\r\n":
            i += 1
        if i >= limit or masked[i] != ":":
            continue
        i += 1
        while i < limit and masked[i] in " \t\r\n":
            i += 1
        if i >= limit:
            break
        v_start = i
        ch = masked[i]
        if ch == "{":
            v_end = _json_find_matching_delim(masked, i, obj_end, "{", "}")
        elif ch == "[":
            v_end = _json_find_matching_delim(masked, i, obj_end, "[", "]")
        elif ch == '"':
            v_end = _json_skip_string(masked, i, obj_end)
        else:
            j = i
            while j < limit and masked[j] not in ",}":
                j += 1
            v_end = j
        entries.append((str(key), k_start, k_end, v_start, v_end))
        i = v_end
    return entries


def _json_iter_array_objects(
    masked: str,
    arr_start: int,
    arr_end: int,
) -> list[tuple[int, int]]:
    objs: list[tuple[int, int]] = []
    i = arr_start + 1
    limit = arr_end - 1 if arr_end <= len(masked) and arr_end > arr_start and masked[arr_end - 1] == "]" else arr_end
    while i < limit:
        ch = masked[i]
        if ch == '"':
            i = _json_skip_string(masked, i, limit)
            continue
        if ch == "{":
            end = _json_find_matching_delim(masked, i, arr_end, "{", "}")
            objs.append((i, end))
            i = end
            continue
        i += 1
    return objs


def _json_lookup_in_container(
    masked: str,
    val_start: int,
    val_end: int,
    target_name: str,
    prefix: str = "",
) -> tuple[int, int, int, int] | None:
    if val_start >= val_end:
        return None
    if masked[val_start] == "{":
        for key, ks, ke, vs, ve in _json_iter_object_entries(masked, val_start, val_end):
            full_name = f"{prefix}{key}"
            if full_name == target_name and vs < ve and masked[vs] == "{":
                return vs, ve, ks, ke
    elif masked[val_start] == "[":
        for obj_s, obj_e in _json_iter_array_objects(masked, val_start, val_end):
            for key, ks, ke, vs, ve in _json_iter_object_entries(masked, obj_s, obj_e):
                if key in ("name", "server_name") and masked[vs:ve].startswith('"'):
                    try:
                        parsed = json.loads(masked[vs:ve])
                    except Exception:
                        parsed = masked[vs:ve].strip('"')
                    if f"{prefix}{parsed}" == target_name:
                        return obj_s, obj_e, vs, ve
    return None


def _json_find_server_span(
    masked: str,
    server_name: str,
) -> tuple[int, int, int, int] | None:
    root_start = masked.find("{")
    if root_start == -1:
        return None
    root_end = _json_find_matching_delim(masked, root_start, len(masked), "{", "}")
    root_entries = _json_iter_object_entries(masked, root_start, root_end)

    # 1. Known top-level containers
    for key, _ks, _ke, vs, ve in root_entries:
        if key in _SERVER_CONTAINER_KEYS:
            found = _json_lookup_in_container(masked, vs, ve, server_name)
            if found is not None:
                return found

    # 2. Nested mcp.servers
    for key, _ks, _ke, vs, ve in root_entries:
        if key == "mcp" and vs < ve and masked[vs] == "{":
            for mkey, _mks, _mke, mvs, mve in _json_iter_object_entries(masked, vs, ve):
                if mkey == "servers":
                    found = _json_lookup_in_container(masked, mvs, mve, server_name)
                    if found is not None:
                        return found

    # 3. Claude Code projects.<project>.mcpServers
    for key, _ks, _ke, vs, ve in root_entries:
        if key == "projects" and vs < ve and masked[vs] == "{":
            for proj, _pks, _pke, pvs, pve in _json_iter_object_entries(masked, vs, ve):
                if pvs >= pve or masked[pvs] != "{":
                    continue
                for pkey, _ppks, _ppke, ppvs, ppve in _json_iter_object_entries(masked, pvs, pve):
                    if pkey == "mcpServers":
                        found = _json_lookup_in_container(
                            masked, ppvs, ppve, server_name, prefix=f"{proj}:"
                        )
                        if found is not None:
                            return found

    # 4. Root itself mapping server names to objects
    for key, ks, ke, vs, ve in root_entries:
        if key == server_name and vs < ve and masked[vs] == "{":
            return vs, ve, ks, ke

    return None


def _line_offsets(lines: list[str]) -> list[int]:
    offsets: list[int] = []
    pos = 0
    for ln in lines:
        offsets.append(pos)
        pos += len(ln)
    return offsets


def _yaml_block_end(lines: list[str], start_idx: int, base_indent: int, limit_idx: int) -> int:
    idx = start_idx + 1
    while idx < limit_idx:
        body = lines[idx].rstrip("\r\n")
        if not body.strip():
            idx += 1
            continue
        indent = len(body) - len(body.lstrip(" \t"))
        if indent <= base_indent:
            break
        idx += 1
    return idx


def _yaml_search_slice(
    lines: list[str],
    offsets: list[int],
    start_idx: int,
    end_idx: int,
    key: str,
) -> tuple[int, int, int, int] | None:
    key_esc = re.escape(key)
    map_pat = re.compile(rf"^([ \t]*)['\"]?({key_esc})['\"]?[ \t]*:")
    list_pat = re.compile(rf"^([ \t]*)-[ \t]+(?:name|server_name)[ \t]*:[ \t]*['\"]?({key_esc})['\"]?[ \t]*$")
    for idx in range(start_idx, end_idx):
        body = lines[idx].rstrip("\r\n")
        m = map_pat.match(body)
        if m:
            base_indent = len(m.group(1))
            block_end = _yaml_block_end(lines, idx, base_indent, end_idx)
            s_off = offsets[idx]
            e_off = offsets[block_end] if block_end < len(offsets) else sum(len(ln) for ln in lines)
            return s_off, e_off, s_off + m.start(2), s_off + m.end(2)
        m = list_pat.match(body)
        if m:
            base_indent = len(m.group(1))
            block_end = _yaml_block_end(lines, idx, base_indent, end_idx)
            s_off = offsets[idx]
            e_off = offsets[block_end] if block_end < len(offsets) else sum(len(ln) for ln in lines)
            return s_off, e_off, s_off + m.start(2), s_off + m.end(2)
    return None


def _yaml_find_server_span(
    masked: str,
    server_name: str,
) -> tuple[int, int, int, int] | None:
    lines = _split_lines_keepends(masked)
    if not lines:
        return None
    offsets = _line_offsets(lines)
    n = len(lines)

    # Prefer known server containers first
    container_pat = re.compile(
        r"^([ \t]*)['\"]?(" + "|".join(_SERVER_CONTAINER_KEYS) + r")['\"]?[ \t]*:[ \t]*$"
    )
    for idx, raw_line in enumerate(lines):
        body = raw_line.rstrip("\r\n")
        m = container_pat.match(body)
        if m:
            block_end = _yaml_block_end(lines, idx, len(m.group(1)), n)
            found = _yaml_search_slice(lines, offsets, idx + 1, block_end, server_name)
            if found is not None:
                return found

    # Claude Code projects.<project>.mcpServers
    if ":" in server_name:
        proj, srv = server_name.rsplit(":", 1)
        proj_pat = re.compile(rf"^([ \t]*)['\"]?{re.escape(proj)}['\"]?[ \t]*:[ \t]*$")
        for idx, raw_line in enumerate(lines):
            m = proj_pat.match(raw_line.rstrip("\r\n"))
            if m:
                block_end = _yaml_block_end(lines, idx, len(m.group(1)), n)
                found = _yaml_search_slice(lines, offsets, idx + 1, block_end, srv)
                if found is not None:
                    return found

    return _yaml_search_slice(lines, offsets, 0, n, server_name)


def _toml_header_matches(header_inner: str, key: str) -> tuple[int, int] | None:
    pat = re.compile(rf"(?:^|\.)[ \t]*['\"]?({re.escape(key)})['\"]?[ \t]*$")
    m = pat.search(header_inner)
    if m:
        return m.start(1), m.end(1)
    return None


def _toml_find_server_span(
    masked: str,
    server_name: str,
) -> tuple[int, int, int, int] | None:
    lines = _split_lines_keepends(masked)
    if not lines:
        return None
    offsets = _line_offsets(lines)
    total_len = len(masked)
    n = len(lines)

    # Check Claude Code proj:srv table header first if ":" in server_name
    candidates: list[tuple[str | None, str]] = []
    if ":" in server_name:
        proj, srv = server_name.rsplit(":", 1)
        candidates.append((proj, srv))
    candidates.append((None, server_name))

    for proj, key in candidates:
        for idx, raw_line in enumerate(lines):
            body = raw_line.rstrip("\r\n")
            hm = _TOML_HEADER_RE.match(body)
            if not hm:
                continue
            header_inner = hm.group(1)
            if proj is not None and proj not in header_inner:
                continue
            km = _toml_header_matches(header_inner, key)
            if km is None:
                continue
            end_idx = idx + 1
            while end_idx < n:
                if _TOML_HEADER_RE.match(lines[end_idx].rstrip("\r\n")):
                    break
                end_idx += 1
            s_off = offsets[idx]
            e_off = offsets[end_idx] if end_idx < n else total_len
            inner_start = hm.start(1)
            return s_off, e_off, s_off + inner_start + km[0], s_off + inner_start + km[1]

    # Inline table/key assignment fallback: key = { ... }
    assign_pat = re.compile(rf"^[ \t]*['\"]?({re.escape(server_name)})['\"]?[ \t]*=")
    for idx, raw_line in enumerate(lines):
        m = assign_pat.match(raw_line.rstrip("\r\n"))
        if m:
            s_off = offsets[idx]
            e_off = s_off + len(raw_line)
            return s_off, e_off, s_off + m.start(1), s_off + m.end(1)

    return None


def _find_server_entry_span(
    masked: str,
    server: DiscoveredClientServer,
    fmt: str,
) -> tuple[int, int, int, int] | None:
    """Returns ``(entry_start, entry_end, key_start, key_end)`` in ``masked``."""
    if fmt == "json":
        return _json_find_server_span(masked, server.server_name)
    if fmt == "yaml":
        return _yaml_find_server_span(masked, server.server_name)
    if fmt == "toml":
        return _toml_find_server_span(masked, server.server_name)
    return None


def _spec_patterns_for_server(server: DiscoveredClientServer) -> list[re.Pattern[str]]:
    pkg_esc = re.escape(server.package_name)
    patterns: list[re.Pattern[str]] = []
    if server.version:
        ver_esc = re.escape(server.version)
        if server.ecosystem == "npm":
            patterns.append(re.compile(rf"({pkg_esc}@{ver_esc}){_VER_TRAIL_BOUNDARY}"))
        elif server.ecosystem == "PyPI":
            patterns.append(
                re.compile(rf"({pkg_esc}(?:==|>=|<=|>|<|~=|@){ver_esc}){_VER_TRAIL_BOUNDARY}")
            )
        elif server.ecosystem == "Docker":
            patterns.append(re.compile(rf"({pkg_esc}:{ver_esc}){_VER_TRAIL_BOUNDARY}"))
        patterns.append(re.compile(rf"({pkg_esc}[@:=><~]+{ver_esc}){_VER_TRAIL_BOUNDARY}"))
    patterns.append(re.compile(rf'["\']({pkg_esc})["\'](?!\s*:)'))
    patterns.append(re.compile(rf"(?m)^[ \t]*-[ \t]+({pkg_esc})(?=[ \t]*(?:\r|\n|$))"))
    patterns.append(re.compile(rf"({pkg_esc})"))
    return patterns


def find_server_range(
    text: str,
    server: DiscoveredClientServer,
    fmt: str = "json",
) -> dict[str, Any]:
    """Computes the exact 0-indexed LSP Range for a vulnerable server entry."""
    if not text:
        return _make_range(0, 0, 0, 0)

    masked = _mask_comments(text, fmt)
    spec_patterns = _spec_patterns_for_server(server)
    span = _find_server_entry_span(masked, server, fmt)

    if span is not None:
        entry_start, entry_end, key_start, key_end = span
        entry_slice = masked[entry_start:entry_end]
        for pat in spec_patterns[:-1]:  # prefer exact token/spec over bare substring
            m = pat.search(entry_slice)
            if m:
                start_pos = _offset_to_position(text, entry_start + m.start(1))
                end_pos = _offset_to_position(text, entry_start + m.end(1))
                return {"start": start_pos, "end": end_pos}
        return {
            "start": _offset_to_position(text, key_start),
            "end": _offset_to_position(text, key_end),
        }

    # Fallback: search comment-masked document for exact package specifier
    for pat in spec_patterns:
        m = pat.search(masked)
        if m:
            return {
                "start": _offset_to_position(text, m.start(1)),
                "end": _offset_to_position(text, m.end(1)),
            }

    return _make_range(0, 0, 0, 0)


def _resolve_aliases(finding: AuditFinding, matcher: VulnerabilityMatcher) -> list[str]:
    """Returns advisory aliases from ``finding`` or the matcher's loaded advisory list."""
    if finding.aliases:
        return list(finding.aliases)
    target = finding.vulnerability_id.lower()
    for adv in getattr(matcher, "advisories", ()):
        if str(adv.get("id", "")).lower() == target:
            aliases = adv.get("aliases") or []
            return [str(a) for a in aliases if a]
    return []


def _format_diagnostic_message(finding: AuditFinding, aliases: list[str]) -> str:
    ver_label = finding.installed_version or "unpinned"
    parts = [
        f"[{finding.vulnerability_id}] {finding.severity_level}: "
        f"{finding.package_name} ({ver_label})"
    ]
    if finding.summary:
        parts.append(f"— {finding.summary}")
    if finding.fixed_version:
        parts.append(f"Fixed in: {finding.fixed_version}.")
    elif not finding.is_confirmed:
        parts.append("Unpinned package; pin to a known-safe version.")

    extra_aliases = [a for a in aliases if a and a != finding.vulnerability_id]
    if extra_aliases:
        parts.append(f"Aliases: {', '.join(extra_aliases[:3])}.")
    return " ".join(parts)


def compute_diagnostics(
    text: str,
    uri: str,
    matcher: VulnerabilityMatcher,
    fmt: str | None = None,
) -> list[dict[str, Any]]:
    """Computes LSP diagnostics for an MCP client configuration document."""
    servers, detected_fmt = parse_config_text(text, uri=uri, fmt=fmt)
    if not servers:
        return []

    report = matcher.audit_servers(servers)
    if not report.findings:
        return []

    servers_by_name = {s.server_name: s for s in servers}
    diagnostics: list[dict[str, Any]] = []

    for finding in report.findings:
        server = servers_by_name.get(finding.server_name)
        if server is not None:
            diag_range = find_server_range(text, server, detected_fmt)
            ecosystem = server.ecosystem
        else:
            diag_range = _make_range(0, 0, 0, 0)
            ecosystem = None

        aliases = _resolve_aliases(finding, matcher)
        diagnostics.append(
            {
                "range": diag_range,
                "severity": map_severity(finding.severity_level),
                "code": finding.vulnerability_id,
                "source": LSP_SOURCE,
                "message": _format_diagnostic_message(finding, aliases),
                "data": {
                    "server_name": finding.server_name,
                    "package_name": finding.package_name,
                    "installed_version": finding.installed_version,
                    "vulnerability_id": finding.vulnerability_id,
                    "severity": finding.severity_level,
                    "fixed_version": finding.fixed_version,
                    "is_confirmed": finding.is_confirmed,
                    "aliases": aliases,
                    "ecosystem": ecosystem,
                },
            }
        )

    return diagnostics


def _ranges_overlap(a: dict[str, Any], b: dict[str, Any]) -> bool:
    a_start = (a["start"]["line"], a["start"]["character"])
    a_end = (a["end"]["line"], a["end"]["character"])
    b_start = (b["start"]["line"], b["start"]["character"])
    b_end = (b["end"]["line"], b["end"]["character"])
    return not (a_end < b_start or b_end < a_start)


def _offset_to_position(text: str, offset: int) -> dict[str, int]:
    prefix = text[:offset]
    breaks = list(_LINE_BREAK_RE.finditer(prefix))
    line = len(breaks)
    col_start = breaks[-1].end() if breaks else 0
    return {"line": line, "character": _utf16_len(prefix[col_start:])}


def _full_document_range(text: str) -> dict[str, Any]:
    return {
        "start": {"line": 0, "character": 0},
        "end": _offset_to_position(text, len(text)),
    }


def _compute_version_bump_edit(
    text: str,
    server: DiscoveredClientServer,
    safe_version: str,
    fmt: str = "json",
) -> dict[str, Any] | None:
    """Computes a surgical LSP TextEdit bumping or pinning ``server`` to ``safe_version``."""
    masked = _mask_comments(text, fmt)
    span = _find_server_entry_span(masked, server, fmt)
    if span is None:
        return None
    entry_start, entry_end, _key_start, _key_end = span
    entry_masked = masked[entry_start:entry_end]

    old_version = server.version
    pkg_esc = re.escape(server.package_name)

    if old_version:
        try:
            if Version(old_version) >= Version(safe_version):
                return None
        except InvalidVersion:
            pass

        old_esc = re.escape(old_version)
        if server.ecosystem == "npm":
            pattern = rf"({pkg_esc}@){old_esc}{_VER_TRAIL_BOUNDARY}"
        elif server.ecosystem == "PyPI":
            pattern = rf"({pkg_esc}(?:==|>=|<=|>|<|~=|@)){old_esc}{_VER_TRAIL_BOUNDARY}"
        elif server.ecosystem == "Docker":
            pattern = rf"({pkg_esc}:){old_esc}{_VER_TRAIL_BOUNDARY}"
        else:
            pattern = rf"({pkg_esc}[@:=><~]+){old_esc}{_VER_TRAIL_BOUNDARY}"

        match = re.search(pattern, entry_masked)
        if not match:
            return None
        new_text = f"{match.group(1)}{safe_version}"
        return {
            "range": {
                "start": _offset_to_position(text, entry_start + match.start()),
                "end": _offset_to_position(text, entry_start + match.end()),
            },
            "newText": new_text,
        }

    sep = {"npm": "@", "PyPI": "==", "Docker": ":"}.get(server.ecosystem or "")
    if not sep:
        return None

    replacement = f"{server.package_name}{sep}{safe_version}"
    for pattern, wrapper in (
        (rf'"{pkg_esc}"(?![ \t]*:)', lambda r: f'"{r}"'),
        (rf"'{pkg_esc}'(?![ \t]*:)", lambda r: f"'{r}'"),
        (rf"(?m)^([ \t]*-[ \t]+){pkg_esc}(?=[ \t]*(?:\r|\n|$))", None),
    ):
        match = re.search(pattern, entry_masked)
        if match:
            if wrapper is None:
                new_text = f"{match.group(1)}{replacement}"
            else:
                new_text = wrapper(replacement)
            return {
                "range": {
                    "start": _offset_to_position(text, entry_start + match.start()),
                    "end": _offset_to_position(text, entry_start + match.end()),
                },
                "newText": new_text,
            }
    return None


def _compute_quarantine_edit(
    text: str,
    server: DiscoveredClientServer,
    vuln_ids: list[str],
    fmt: str,
) -> dict[str, Any] | None:
    """Computes an LSP TextEdit disabling/quarantining ``server`` using ClientConfigFixer."""
    try:
        data = ClientConfigFixer._loads_for_format(text, fmt)
    except Exception:
        return None

    # Handle Claude Code projects.<project>.mcpServers names
    entry = ClientConfigFixer._find_server_entry(data, server.server_name)
    if entry is None and ":" in server.server_name:
        entry = ClientConfigFixer._find_server_entry(data, server.server_name.rsplit(":", 1)[1])
    if entry is None:
        return None

    if entry.get("disabled") is True:
        return None

    ids_label = ", ".join(sorted(set(vuln_ids))[:3])
    entry["disabled"] = True
    entry["_quarantined_reason"] = f"VULNERABLE MCP SERVER {server.package_name} ({ids_label})"

    try:
        new_text = ClientConfigFixer._dumps_for_format(data, fmt)
    except Exception:
        return None

    if new_text == text:
        return None

    return {
        "range": _full_document_range(text),
        "newText": new_text,
    }


def compute_code_actions(
    text: str,
    uri: str,
    request_range: dict[str, Any],
    context_diagnostics: list[dict[str, Any]] | None,
    matcher: VulnerabilityMatcher,
    fmt: str | None = None,
) -> list[dict[str, Any]]:
    """Computes deterministic quick-fix CodeActions for diagnostics intersecting ``request_range``."""
    servers, detected_fmt = parse_config_text(text, uri=uri, fmt=fmt)
    if not servers:
        return []

    report = matcher.audit_servers(servers)
    if not report.findings:
        return []

    fixer = ClientConfigFixer(matcher)
    servers_by_name = {s.server_name: s for s in servers}

    findings_by_server: dict[str, list[AuditFinding]] = {}
    for f in report.findings:
        findings_by_server.setdefault(f.server_name, []).append(f)

    # Filter diagnostics to those overlapping request_range
    target_diags: list[dict[str, Any]] = []
    if context_diagnostics is not None:
        for d in context_diagnostics:
            if d.get("source") == LSP_SOURCE and "range" in d:
                if _ranges_overlap(d["range"], request_range):
                    target_diags.append(d)
    if not target_diags:
        for d in compute_diagnostics(text, uri, matcher, fmt=detected_fmt):
            if _ranges_overlap(d["range"], request_range):
                target_diags.append(d)

    if not target_diags:
        return []

    affected_servers: list[str] = []
    seen_servers: set[str] = set()
    for d in target_diags:
        srv_name = (d.get("data") or {}).get("server_name")
        if srv_name and srv_name not in seen_servers and srv_name in findings_by_server:
            seen_servers.add(srv_name)
            affected_servers.append(srv_name)

    actions: list[dict[str, Any]] = []
    for srv_name in affected_servers:
        server = servers_by_name.get(srv_name)
        srv_findings = findings_by_server.get(srv_name, [])
        if server is None or not srv_findings:
            continue

        matching_diags = [
            d for d in target_diags if (d.get("data") or {}).get("server_name") == srv_name
        ]
        safe_version = fixer._calculate_minimum_safe_version(srv_findings)
        bump_edit = (
            _compute_version_bump_edit(text, server, safe_version, fmt=detected_fmt)
            if safe_version
            else None
        )

        if bump_edit is not None and safe_version is not None:
            action_verb = "Upgrade" if server.version else "Pin"
            actions.append(
                {
                    "title": f"{action_verb} {server.package_name} to {safe_version}",
                    "kind": "quickfix",
                    "diagnostics": matching_diags,
                    "isPreferred": True,
                    "edit": {"changes": {uri: [bump_edit]}},
                }
            )

        vuln_ids = [f.vulnerability_id for f in srv_findings]
        quarantine_edit = _compute_quarantine_edit(text, server, vuln_ids, detected_fmt)
        if quarantine_edit is not None:
            actions.append(
                {
                    "title": f"Disable/quarantine vulnerable server '{server.server_name}'",
                    "kind": "quickfix",
                    "diagnostics": matching_diags,
                    "isPreferred": bump_edit is None,
                    "edit": {"changes": {uri: [quarantine_edit]}},
                }
            )

    return actions
