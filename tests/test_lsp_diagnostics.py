"""Unit tests for the pure-stdlib MCP config LSP server (Task 175)."""

from __future__ import annotations

import argparse
import io
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from mcp_vulnerabilities.audit.fixer import ClientConfigFixer
from mcp_vulnerabilities.audit.matcher import VulnerabilityMatcher
from mcp_vulnerabilities.audit.parsers import DiscoveredClientServer
from mcp_vulnerabilities.cli import HANDLERS, create_parser
from mcp_vulnerabilities.cli.handlers.lsp import handle_lsp
from mcp_vulnerabilities.lsp import (
    LSP_SOURCE,
    SEVERITY_ERROR,
    SEVERITY_INFO,
    SEVERITY_WARNING,
    McpConfigLspServer,
    compute_code_actions,
    compute_diagnostics,
    map_severity,
    read_message,
    write_message,
)
from mcp_vulnerabilities.lsp.diagnostics import _compute_version_bump_edit
from mcp_vulnerabilities.lsp.server import _apply_content_changes, _position_to_offset
from mcp_vulnerabilities.lsp.transport import MAX_CONTENT_LENGTH, InvalidRequestError


def _sample_advisories() -> list[dict[str, Any]]:
    return [
        {
            "id": "GHSA-test-npm-0001",
            "aliases": ["CVE-2025-10001"],
            "summary": "Command injection in demo npm MCP server",
            "severity": [
                {
                    "type": "CVSS_V3",
                    "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                }
            ],
            "affected": [
                {
                    "package": {
                        "ecosystem": "npm",
                        "name": "@demo/vulnerable-mcp",
                    },
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [
                                {"introduced": "0"},
                                {"fixed": "1.2.0"},
                            ],
                        }
                    ],
                }
            ],
            "references": [{"type": "WEB", "url": "https://example.com/adv-1"}],
        },
        {
            "id": "GHSA-test-pypi-0002",
            "aliases": ["CVE-2025-10002"],
            "summary": "Path traversal in demo PyPI MCP server",
            "database_specific": {"severity": "MODERATE"},
            "affected": [
                {
                    "package": {
                        "ecosystem": "PyPI",
                        "name": "demo-pypi-mcp",
                    },
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [
                                {"introduced": "0"},
                                {"fixed": "2.4.1"},
                            ],
                        }
                    ],
                }
            ],
            "references": [{"type": "WEB", "url": "https://example.com/adv-2"}],
        },
        {
            "id": "GHSA-test-nofix-0003",
            "aliases": ["CVE-2025-10003"],
            "summary": "Unpatched information leak in legacy server",
            "database_specific": {"severity": "LOW"},
            "affected": [
                {
                    "package": {
                        "ecosystem": "npm",
                        "name": "legacy-unpatched-mcp",
                    },
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [
                                {"introduced": "0"},
                            ],
                        }
                    ],
                }
            ],
            "references": [],
        },
    ]


def _encode_messages(messages: list[dict[str, Any]]) -> bytes:
    buf = io.BytesIO()
    for msg in messages:
        write_message(buf, msg)
    return buf.getvalue()


def _decode_all_messages(raw: bytes) -> list[dict[str, Any]]:
    stream = io.BytesIO(raw)
    out: list[dict[str, Any]] = []
    while True:
        msg = read_message(stream)
        if msg is None:
            break
        out.append(msg)
    return out


def _run_session(
    messages: list[dict[str, Any]],
    advisories: list[dict[str, Any]] | None = None,
) -> tuple[int, list[dict[str, Any]]]:
    matcher = VulnerabilityMatcher(_sample_advisories() if advisories is None else advisories)
    in_buf = io.BytesIO(_encode_messages(messages))
    out_buf = io.BytesIO()
    server = McpConfigLspServer(matcher=matcher, in_stream=in_buf, out_stream=out_buf)
    exit_code = server.run()
    return exit_code, _decode_all_messages(out_buf.getvalue())


def _apply_text_edit(text: str, edit: dict[str, Any]) -> str:
    def _to_offset(line: int, col: int) -> int:
        lines = text.splitlines(keepends=True)
        if line >= len(lines):
            return len(text)
        return sum(len(ln) for ln in lines[:line]) + col

    start = _to_offset(edit["range"]["start"]["line"], edit["range"]["start"]["character"])
    end = _to_offset(edit["range"]["end"]["line"], edit["range"]["end"]["character"])
    return text[:start] + edit["newText"] + text[end:]


class TestTransportFraming:
    def test_roundtrip_ascii_and_utf8(self) -> None:
        buf = io.BytesIO()
        payload = {"jsonrpc": "2.0", "id": 1, "params": {"text": "héllo 🚀"}}
        write_message(buf, payload)
        raw = buf.getvalue()
        assert raw.startswith(b"Content-Length: ")
        assert b"\r\n\r\n" in raw
        buf.seek(0)
        assert read_message(buf) == payload
        assert read_message(buf) is None

    def test_invalid_framing_raises_value_error(self) -> None:
        for bad in (
            b"X-Other: 1\r\n\r\n{}",
            b"Content-Length: abc\r\n\r\n{}",
            b"Content-Length: 50\r\n\r\n{}",
            b"Content-Length: 5\r\n\r\n{bad}",
            b"NoColonHeader\r\n\r\n",
            b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            f"Content-Length: {MAX_CONTENT_LENGTH + 1}\r\n\r\n".encode("ascii"),
        ):
            with pytest.raises(ValueError):
                read_message(io.BytesIO(bad))

    def test_non_dict_json_raises_invalid_request_error(self) -> None:
        with pytest.raises(InvalidRequestError):
            read_message(io.BytesIO(b"Content-Length: 2\r\n\r\n[]"))
        with pytest.raises(InvalidRequestError):
            read_message(io.BytesIO(b'Content-Length: 4\r\n\r\n"hi"'))


class TestSeverityMapping:
    def test_maps_all_levels(self) -> None:
        assert map_severity("CRITICAL") == SEVERITY_ERROR
        assert map_severity("HIGH") == SEVERITY_ERROR
        assert map_severity("MEDIUM") == SEVERITY_WARNING
        assert map_severity("MODERATE") == SEVERITY_WARNING
        assert map_severity("LOW") == SEVERITY_INFO
        assert map_severity(None) == SEVERITY_WARNING


class TestLspLifecycle:
    def test_initialize_shutdown_exit_handshake(self) -> None:
        exit_code, responses = _run_session(
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "initialized", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "shutdown"},
                {"jsonrpc": "2.0", "method": "exit"},
            ]
        )
        assert exit_code == 0
        assert len(responses) == 2
        init_res = responses[0]["result"]
        assert responses[0]["id"] == 1
        assert init_res["capabilities"]["textDocumentSync"]["openClose"] is True
        assert init_res["capabilities"]["textDocumentSync"]["change"] == 2
        assert "quickfix" in init_res["capabilities"]["codeActionProvider"]["codeActionKinds"]
        assert init_res["serverInfo"]["name"] == "mcp-vulnerabilities-lsp"
        assert responses[1] == {"jsonrpc": "2.0", "id": 2, "result": None}

    def test_exit_without_shutdown_returns_nonzero(self) -> None:
        exit_code, responses = _run_session([{"jsonrpc": "2.0", "method": "exit"}])
        assert exit_code == 1
        assert responses == []

    def test_unknown_method_and_post_shutdown_errors(self) -> None:
        exit_code, responses = _run_session(
            [
                {"jsonrpc": "2.0", "id": 10, "method": "custom/unknown"},
                {"jsonrpc": "2.0", "id": 11, "method": "shutdown"},
                {"jsonrpc": "2.0", "id": 12, "method": "textDocument/codeAction", "params": {}},
                {"jsonrpc": "2.0", "method": "exit"},
            ]
        )
        assert exit_code == 0
        assert responses[0]["error"]["code"] == -32601
        assert responses[1]["result"] is None
        assert responses[2]["error"]["code"] == -32600

    def test_parse_error_does_not_crash_loop(self) -> None:
        matcher = VulnerabilityMatcher([])
        raw_in = b"Content-Length: 4\r\n\r\n{bad" + _encode_messages(
            [
                {"jsonrpc": "2.0", "id": 1, "method": "shutdown"},
                {"jsonrpc": "2.0", "method": "exit"},
            ]
        )
        out_buf = io.BytesIO()
        server = McpConfigLspServer(matcher=matcher, in_stream=io.BytesIO(raw_in), out_stream=out_buf)
        exit_code = server.run()
        responses = _decode_all_messages(out_buf.getvalue())
        assert exit_code == 0
        assert responses[0]["error"]["code"] == -32700
        assert responses[0]["id"] is None
        assert responses[1] == {"jsonrpc": "2.0", "id": 1, "result": None}

    def test_non_dict_json_returns_invalid_request_minus_32600(self) -> None:
        matcher = VulnerabilityMatcher([])
        raw_in = b"Content-Length: 2\r\n\r\n[]" + _encode_messages(
            [
                {"jsonrpc": "2.0", "id": 1, "method": "shutdown"},
                {"jsonrpc": "2.0", "method": "exit"},
            ]
        )
        out_buf = io.BytesIO()
        server = McpConfigLspServer(matcher=matcher, in_stream=io.BytesIO(raw_in), out_stream=out_buf)
        exit_code = server.run()
        responses = _decode_all_messages(out_buf.getvalue())
        assert exit_code == 0
        assert responses[0]["error"]["code"] == -32600
        assert responses[0]["id"] is None
        assert responses[1] == {"jsonrpc": "2.0", "id": 1, "result": None}

    def test_broken_pipe_on_stdout_exits_cleanly(self) -> None:
        class _BrokenOut(io.BytesIO):
            def write(self, b: Any) -> int:
                raise BrokenPipeError("pipe closed")

        in_buf = io.BytesIO(
            _encode_messages([{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}])
        )
        server = McpConfigLspServer(
            matcher=VulnerabilityMatcher([]),
            in_stream=in_buf,
            out_stream=_BrokenOut(),
        )
        assert server.run() == 1

    def test_position_and_incremental_change_line_break_hardening(self) -> None:
        # Unicode line separator U+2028 and vertical tab must NOT split lines
        text = "first\u2028line\r\nsecond\rthird\nfourth"
        assert _position_to_offset(text, 1, 0) == len("first\u2028line\r\n")
        assert _position_to_offset(text, 2, 0) == len("first\u2028line\r\nsecond\r")
        assert _position_to_offset(text, 3, 0) == len("first\u2028line\r\nsecond\rthird\n")
        # Inverted range (start > end) is normalized cleanly without duplicating text
        patched = _apply_content_changes(
            "abcdef",
            [
                {
                    "range": {
                        "start": {"line": 0, "character": 4},
                        "end": {"line": 0, "character": 2},
                    },
                    "text": "XY",
                }
            ],
        )
        assert patched == "abXYef"


class TestDiagnostics:
    def test_did_open_and_did_change_vulnerable_to_clean_json(self) -> None:
        uri = "file:///tmp/claude_desktop_config.json"
        vuln_doc = json.dumps(
            {
                "mcpServers": {
                    "demo": {
                        "command": "npx",
                        "args": ["-y", "@demo/vulnerable-mcp@1.0.0"],
                    }
                }
            },
            indent=2,
        )
        clean_doc = json.dumps(
            {
                "mcpServers": {
                    "demo": {
                        "command": "npx",
                        "args": ["-y", "@demo/vulnerable-mcp@1.2.0"],
                    }
                }
            },
            indent=2,
        )

        exit_code, responses = _run_session(
            [
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/didOpen",
                    "params": {
                        "textDocument": {
                            "uri": uri,
                            "languageId": "json",
                            "version": 1,
                            "text": vuln_doc,
                        }
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/didChange",
                    "params": {
                        "textDocument": {"uri": uri, "version": 2},
                        "contentChanges": [{"text": clean_doc}],
                    },
                },
                {"jsonrpc": "2.0", "id": 9, "method": "shutdown"},
                {"jsonrpc": "2.0", "method": "exit"},
            ]
        )
        assert exit_code == 0
        open_pub, change_pub = responses[0], responses[1]
        assert open_pub["method"] == "textDocument/publishDiagnostics"
        assert open_pub["params"]["version"] == 1
        diags = open_pub["params"]["diagnostics"]
        assert len(diags) == 1
        diag = diags[0]
        assert diag["source"] == LSP_SOURCE
        assert diag["code"] == "GHSA-test-npm-0001"
        assert diag["severity"] == SEVERITY_ERROR
        assert "GHSA-test-npm-0001" in diag["message"]
        assert "CVE-2025-10001" in diag["message"]
        assert "1.2.0" in diag["message"]

        # Exact line/character range points right at @demo/vulnerable-mcp@1.0.0
        lines = vuln_doc.splitlines()
        r = diag["range"]
        assert r["start"]["line"] == r["end"]["line"]
        span = lines[r["start"]["line"]][r["start"]["character"] : r["end"]["character"]]
        assert span == "@demo/vulnerable-mcp@1.0.0"

        # Clean update clears diagnostics
        assert change_pub["method"] == "textDocument/publishDiagnostics"
        assert change_pub["params"]["version"] == 2
        assert change_pub["params"]["diagnostics"] == []

    def test_yaml_and_toml_diagnostics(self) -> None:
        matcher = VulnerabilityMatcher(_sample_advisories())

        yaml_text = (
            "extensions:\n"
            "  pypi_srv:\n"
            "    cmd: uvx\n"
            "    args:\n"
            "      - demo-pypi-mcp==2.0.0\n"
        )
        yaml_diags = compute_diagnostics(
            yaml_text, "file:///tmp/config.yaml", matcher
        )
        assert len(yaml_diags) == 1
        assert yaml_diags[0]["code"] == "GHSA-test-pypi-0002"
        assert yaml_diags[0]["severity"] == SEVERITY_WARNING
        y_line = yaml_diags[0]["range"]["start"]["line"]
        assert "demo-pypi-mcp==2.0.0" in yaml_text.splitlines()[y_line]

        toml_text = (
            "[mcp_servers.pypi_srv]\n"
            'command = "uvx"\n'
            'args = ["demo-pypi-mcp==1.5.0"]\n'
        )
        toml_diags = compute_diagnostics(
            toml_text, "file:///tmp/config.toml", matcher
        )
        assert len(toml_diags) == 1
        assert toml_diags[0]["code"] == "GHSA-test-pypi-0002"
        t_line = toml_diags[0]["range"]["start"]["line"]
        assert "demo-pypi-mcp==1.5.0" in toml_text.splitlines()[t_line]

    def test_malformed_configs_degrade_gracefully_without_crash(self) -> None:
        uri = "file:///tmp/broken.json"
        exit_code, responses = _run_session(
            [
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/didOpen",
                    "params": {
                        "textDocument": {
                            "uri": uri,
                            "languageId": "json",
                            "version": 1,
                            "text": '{"mcpServers": {"demo": {"command": "npx",',
                        }
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/didChange",
                    "params": {
                        "textDocument": {
                            "uri": "file:///tmp/broken.yaml",
                            "version": 1,
                        },
                        "contentChanges": [{"text": "extensions:\n  bad: [unclosed"}],
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/didOpen",
                    "params": {
                        "textDocument": {
                            "uri": "file:///tmp/broken.toml",
                            "languageId": "toml",
                            "version": 1,
                            "text": '[mcp_servers.bad\ncommand = "uvx',
                        }
                    },
                },
                {"jsonrpc": "2.0", "id": 1, "method": "shutdown"},
                {"jsonrpc": "2.0", "method": "exit"},
            ]
        )
        assert exit_code == 0
        for idx in range(3):
            assert responses[idx]["method"] == "textDocument/publishDiagnostics"
            assert responses[idx]["params"]["diagnostics"] == []
        assert responses[3] == {"jsonrpc": "2.0", "id": 1, "result": None}

    def test_did_save_and_did_close_and_incremental_change(self) -> None:
        uri = "file:///tmp/.mcp.json"
        vuln_doc = (
            '{\n  "mcpServers": {\n    "demo": {\n'
            '      "command": "npx",\n'
            '      "args": ["-y", "@demo/vulnerable-mcp@1.0.0"]\n'
            "    }\n  }\n}\n"
        )
        exit_code, responses = _run_session(
            [
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/didOpen",
                    "params": {
                        "textDocument": {"uri": uri, "version": 1, "text": vuln_doc}
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/didChange",
                    "params": {
                        "textDocument": {"uri": uri, "version": 2},
                        "contentChanges": [
                            {
                                "range": {
                                    "start": {"line": 4, "character": 43},
                                    "end": {"line": 4, "character": 48},
                                },
                                "text": "1.2.0",
                            }
                        ],
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/didSave",
                    "params": {"textDocument": {"uri": uri}},
                },
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/didClose",
                    "params": {"textDocument": {"uri": uri}},
                },
                {"jsonrpc": "2.0", "id": 1, "method": "shutdown"},
                {"jsonrpc": "2.0", "method": "exit"},
            ]
        )
        assert exit_code == 0
        assert len(responses[0]["params"]["diagnostics"]) == 1
        assert responses[1]["params"]["diagnostics"] == []
        assert responses[2]["params"]["diagnostics"] == []
        assert responses[3]["params"]["diagnostics"] == []

    def test_instruction_file_ignored(self) -> None:
        matcher = VulnerabilityMatcher(_sample_advisories())
        diags = compute_diagnostics(
            '{"mcpServers": {"demo": {"command": "npx", "args": ["@demo/vulnerable-mcp@1.0.0"]}}}',
            "file:///tmp/CLAUDE.md",
            matcher,
        )
        assert diags == []


class TestCodeActions:
    def test_upgrade_and_quarantine_quick_fixes_via_lsp(self) -> None:
        uri = "file:///tmp/claude_desktop_config.json"
        doc = json.dumps(
            {
                "mcpServers": {
                    "demo": {
                        "command": "npx",
                        "args": ["-y", "@demo/vulnerable-mcp@1.0.0"],
                    }
                }
            },
            indent=2,
        )
        exit_code, responses = _run_session(
            [
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/didOpen",
                    "params": {"textDocument": {"uri": uri, "version": 1, "text": doc}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "textDocument/codeAction",
                    "params": {
                        "textDocument": {"uri": uri},
                        "range": {
                            "start": {"line": 0, "character": 0},
                            "end": {"line": 10, "character": 0},
                        },
                        "context": {"diagnostics": []},
                    },
                },
                {"jsonrpc": "2.0", "id": 3, "method": "shutdown"},
                {"jsonrpc": "2.0", "method": "exit"},
            ]
        )
        assert exit_code == 0
        actions = responses[1]["result"]
        assert len(actions) == 2

        upgrade_action = actions[0]
        assert upgrade_action["kind"] == "quickfix"
        assert upgrade_action["isPreferred"] is True
        assert "1.2.0" in upgrade_action["title"]
        upgrade_edit = upgrade_action["edit"]["changes"][uri][0]
        patched = _apply_text_edit(doc, upgrade_edit)
        assert "@demo/vulnerable-mcp@1.2.0" in patched
        assert json.loads(patched)["mcpServers"]["demo"]["args"] == [
            "-y",
            "@demo/vulnerable-mcp@1.2.0",
        ]

        quarantine_action = actions[1]
        assert quarantine_action["kind"] == "quickfix"
        assert quarantine_action["isPreferred"] is False
        quarantine_edit = quarantine_action["edit"]["changes"][uri][0]
        quarantined_data = json.loads(_apply_text_edit(doc, quarantine_edit))
        assert quarantined_data["mcpServers"]["demo"]["disabled"] is True
        assert "GHSA-test-npm-0001" in quarantined_data["mcpServers"]["demo"]["_quarantined_reason"]

    def test_unpatched_server_prefers_quarantine(self) -> None:
        matcher = VulnerabilityMatcher(_sample_advisories())
        uri = "file:///tmp/mcp.json"
        doc = json.dumps(
            {
                "mcpServers": {
                    "legacy": {
                        "command": "npx",
                        "args": ["-y", "legacy-unpatched-mcp@0.9.0"],
                    }
                }
            },
            indent=2,
        )
        diags = compute_diagnostics(doc, uri, matcher)
        assert len(diags) == 1
        assert diags[0]["severity"] == SEVERITY_INFO

        actions = compute_code_actions(
            doc,
            uri,
            {"start": {"line": 0, "character": 0}, "end": {"line": 10, "character": 0}},
            diags,
            matcher,
        )
        assert len(actions) == 1
        assert actions[0]["isPreferred"] is True
        assert "Disable/quarantine" in actions[0]["title"]

    def test_unpinned_server_offers_pin_quick_fix(self) -> None:
        matcher = VulnerabilityMatcher(_sample_advisories())
        uri = "file:///tmp/mcp.json"
        doc = json.dumps(
            {
                "mcpServers": {
                    "demo": {
                        "command": "npx",
                        "args": ["-y", "@demo/vulnerable-mcp"],
                    }
                }
            },
            indent=2,
        )
        diags = compute_diagnostics(doc, uri, matcher)
        assert len(diags) == 1
        actions = compute_code_actions(
            doc,
            uri,
            diags[0]["range"],
            diags,
            matcher,
        )
        assert any(a["title"] == "Pin @demo/vulnerable-mcp to 1.2.0" for a in actions)
        pin_action = next(a for a in actions if "Pin " in a["title"])
        patched = _apply_text_edit(doc, pin_action["edit"]["changes"][uri][0])
        assert "@demo/vulnerable-mcp@1.2.0" in patched

    def test_version_bump_scoped_to_entry_and_comment_safe_jsonc(self) -> None:
        doc = (
            "{\n"
            '  // "target": {"command": "npx", "args": ["-y", "@demo/vulnerable-mcp@1.0.0"]},\n'
            '  "mcpServers": {\n'
            '    "other": {\n'
            '      "command": "npx",\n'
            '      "args": ["-y", "@demo/vulnerable-mcp@1.0.0"]\n'
            "    },\n"
            '    "target": {\n'
            '      // "@demo/vulnerable-mcp@1.0.0"\n'
            '      "command": "npx",\n'
            '      "args": ["-y", "@demo/vulnerable-mcp@1.0.0"]\n'
            "    }\n"
            "  }\n"
            "}\n"
        )
        server = DiscoveredClientServer(
            server_name="target",
            command="npx",
            args=["-y", "@demo/vulnerable-mcp@1.0.0"],
            package_name="@demo/vulnerable-mcp",
            version="1.0.0",
            ecosystem="npm",
        )
        edit = _compute_version_bump_edit(doc, server, "1.2.0", fmt="json")
        assert edit is not None
        patched = _apply_text_edit(doc, edit)
        lines = patched.splitlines()
        # Commented occurrence before mcpServers is untouched
        assert "@demo/vulnerable-mcp@1.0.0" in lines[1]
        # Sibling server "other" is untouched
        assert "@demo/vulnerable-mcp@1.0.0" in lines[5]
        # Commented line inside "target" is untouched
        assert "@demo/vulnerable-mcp@1.0.0" in lines[8]
        # Only the live arg in "target" is updated
        assert "@demo/vulnerable-mcp@1.2.0" in lines[10]

    def test_version_bump_prefix_collision_1_0_vs_1_0_2(self) -> None:
        doc = (
            '{\n'
            '  "mcpServers": {\n'
            '    "srv": {\n'
            '      "command": "npx",\n'
            '      "args": ["-y", "@demo/vulnerable-mcp@1.0.2"]\n'
            '    }\n'
            '  }\n'
            '}\n'
        )
        server_prefix = DiscoveredClientServer(
            server_name="srv",
            command="npx",
            args=["-y", "@demo/vulnerable-mcp@1.0"],
            package_name="@demo/vulnerable-mcp",
            version="1.0",
            ecosystem="npm",
        )
        assert _compute_version_bump_edit(doc, server_prefix, "1.2.0", fmt="json") is None

        # When 1.0.2 precedes 1.0 in the same entry, only exact 1.0 is bumped
        doc_both = (
            '{\n'
            '  "mcpServers": {\n'
            '    "srv": {\n'
            '      "command": "npx",\n'
            '      "args": ["-y", "@demo/vulnerable-mcp@1.0.2", "@demo/vulnerable-mcp@1.0"]\n'
            '    }\n'
            '  }\n'
            '}\n'
        )
        edit = _compute_version_bump_edit(doc_both, server_prefix, "1.2.0", fmt="json")
        assert edit is not None
        patched = _apply_text_edit(doc_both, edit)
        assert "@demo/vulnerable-mcp@1.0.2" in patched
        assert '"@demo/vulnerable-mcp@1.2.0"' in patched

    def test_version_bump_scoped_yaml_and_toml(self) -> None:
        yaml_doc = (
            "extensions:\n"
            "  first:\n"
            "    cmd: uvx\n"
            "    args:\n"
            "      - demo-pypi-mcp==1.0.2\n"
            "      - demo-pypi-mcp==1.0\n"
            "  second:\n"
            "    cmd: uvx\n"
            "    args:\n"
            "      # demo-pypi-mcp==1.0\n"
            "      - demo-pypi-mcp==1.0\n"
        )
        yaml_srv = DiscoveredClientServer(
            server_name="second",
            command="uvx",
            args=["demo-pypi-mcp==1.0"],
            package_name="demo-pypi-mcp",
            version="1.0",
            ecosystem="PyPI",
        )
        y_edit = _compute_version_bump_edit(yaml_doc, yaml_srv, "2.4.1", fmt="yaml")
        assert y_edit is not None
        y_patched = _apply_text_edit(yaml_doc, y_edit)
        y_lines = y_patched.splitlines()
        assert y_lines[4].strip() == "- demo-pypi-mcp==1.0.2"
        assert y_lines[5].strip() == "- demo-pypi-mcp==1.0"
        assert y_lines[9].strip() == "# demo-pypi-mcp==1.0"
        assert y_lines[10].strip() == "- demo-pypi-mcp==2.4.1"

        toml_doc = (
            "[mcp_servers.first]\n"
            'command = "uvx"\n'
            'args = ["demo-pypi-mcp==1.0"]\n'
            "\n"
            "[mcp_servers.second]\n"
            'command = "uvx"\n'
            '# args = ["demo-pypi-mcp==1.0"]\n'
            'args = ["demo-pypi-mcp==1.0.2", "demo-pypi-mcp==1.0"]\n'
        )
        t_edit = _compute_version_bump_edit(toml_doc, yaml_srv, "2.4.1", fmt="toml")
        assert t_edit is not None
        t_patched = _apply_text_edit(toml_doc, t_edit)
        t_lines = t_patched.splitlines()
        assert t_lines[2] == 'args = ["demo-pypi-mcp==1.0"]'
        assert t_lines[6] == '# args = ["demo-pypi-mcp==1.0"]'
        assert t_lines[7] == 'args = ["demo-pypi-mcp==1.0.2", "demo-pypi-mcp==2.4.1"]'

    def test_claude_code_projects_quarantine_quick_fix_and_fixer_lookup(self) -> None:
        raw_data = {
            "projects": {
                "/repo-a": {
                    "mcpServers": {
                        "demo": {
                            "command": "npx",
                            "args": ["-y", "@demo/vulnerable-mcp@1.0.0"],
                        }
                    }
                },
                "/repo-b": {
                    "mcpServers": {
                        "demo": {
                            "command": "npx",
                            "args": ["-y", "@demo/vulnerable-mcp@1.0.0"],
                        }
                    }
                },
            }
        }
        entry_b = ClientConfigFixer._find_server_entry(raw_data, "/repo-b:demo")
        assert entry_b is raw_data["projects"]["/repo-b"]["mcpServers"]["demo"]

        doc = json.dumps(raw_data, indent=2)
        uri = "file:///tmp/.claude.json"
        matcher = VulnerabilityMatcher(_sample_advisories())
        diags = compute_diagnostics(doc, uri, matcher)
        assert len(diags) == 2
        diag_b = next(d for d in diags if d["data"]["server_name"] == "/repo-b:demo")
        actions = compute_code_actions(doc, uri, diag_b["range"], [diag_b], matcher)
        quarantine_action = next(a for a in actions if "quarantine" in a["title"].lower())
        q_patched = json.loads(_apply_text_edit(doc, quarantine_action["edit"]["changes"][uri][0]))
        assert q_patched["projects"]["/repo-b"]["mcpServers"]["demo"]["disabled"] is True
        assert "disabled" not in q_patched["projects"]["/repo-a"]["mcpServers"]["demo"]

        # Upgrade edit also only touches /repo-b:demo
        upgrade_action = next(a for a in actions if "Upgrade" in a["title"])
        u_patched = json.loads(_apply_text_edit(doc, upgrade_action["edit"]["changes"][uri][0]))
        assert u_patched["projects"]["/repo-b"]["mcpServers"]["demo"]["args"] == [
            "-y",
            "@demo/vulnerable-mcp@1.2.0",
        ]
        assert u_patched["projects"]["/repo-a"]["mcpServers"]["demo"]["args"] == [
            "-y",
            "@demo/vulnerable-mcp@1.0.0",
        ]


class TestCliHandler:
    def test_handle_lsp_stdio_clean_exit(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        in_bytes = _encode_messages(
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "shutdown"},
                {"jsonrpc": "2.0", "method": "exit"},
            ]
        )

        class _FakeTextStream:
            def __init__(self, data: bytes = b"") -> None:
                self.buffer = io.BytesIO(data)
                self.text = io.StringIO()

            def write(self, s: str) -> int:
                return self.text.write(s)

            def flush(self) -> None:
                self.text.flush()

        fake_in = _FakeTextStream(in_bytes)
        fake_out = _FakeTextStream()
        fake_err = _FakeTextStream()
        monkeypatch.setattr("sys.stdin", fake_in)
        monkeypatch.setattr("sys.stdout", fake_out)
        monkeypatch.setattr("sys.stderr", fake_err)

        def _noisy_matcher(_args: argparse.Namespace) -> VulnerabilityMatcher:
            assert sys.stdout is fake_err
            print("stray stdout noise")
            return VulnerabilityMatcher([])

        monkeypatch.setattr("mcp_vulnerabilities.cli.handlers.lsp._load_matcher", _noisy_matcher)

        args = argparse.Namespace(
            stdio=True,
            snapshot=str(tmp_path / "missing.json.gz"),
            data_dir=str(tmp_path / "missing_dir"),
        )
        with pytest.raises(SystemExit) as exc_info:
            handle_lsp(args)

        assert exc_info.value.code == 0
        assert "stray stdout noise" in fake_err.text.getvalue()
        assert fake_out.text.getvalue() == ""
        responses = _decode_all_messages(fake_out.buffer.getvalue())
        assert [r["id"] for r in responses] == [1, 2]
        assert responses[0]["result"]["serverInfo"]["name"] == "mcp-vulnerabilities-lsp"

    def test_handle_lsp_no_stdio_exits_two(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        args = argparse.Namespace(
            stdio=False,
            snapshot="vulnerabilities.json.gz",
            data_dir="data/vulnerabilities",
        )
        with pytest.raises(SystemExit) as exc_info:
            handle_lsp(args)

        assert exc_info.value.code == 2
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "Only --stdio transport is currently supported." in captured.err

    def test_cli_parser_stdio_boolean_optional(self) -> None:
        parser = create_parser()
        assert parser.parse_args(["lsp"]).stdio is True
        assert parser.parse_args(["lsp", "--stdio"]).stdio is True
        assert parser.parse_args(["lsp", "--no-stdio"]).stdio is False

    def test_cli_parser_and_dispatch_wiring(self) -> None:
        assert HANDLERS["lsp"] is handle_lsp

        parser = create_parser()
        default_args = parser.parse_args(["lsp", "--stdio"])
        assert default_args.command == "lsp"
        assert default_args.stdio is True
        assert default_args.snapshot == "vulnerabilities.json.gz"
        assert default_args.data_dir == "data/vulnerabilities"

        custom_args = parser.parse_args(
            [
                "lsp",
                "--snapshot",
                "/tmp/custom.json.gz",
                "--data-dir",
                "/tmp/custom-advisories",
            ]
        )
        assert custom_args.command == "lsp"
        assert custom_args.stdio is True
        assert custom_args.snapshot == "/tmp/custom.json.gz"
        assert custom_args.data_dir == "/tmp/custom-advisories"

    def test_cli_lsp_help_exits_zero(self) -> None:
        cli_bin = shutil.which("mcp-vulnerabilities")
        if cli_bin is None:
            candidate = Path(sys.executable).with_name("mcp-vulnerabilities")
            cli_bin = str(candidate) if candidate.is_file() else None
        cmd = (
            [cli_bin, "lsp", "--help"]
            if cli_bin is not None
            else [sys.executable, "-m", "mcp_vulnerabilities.cli", "lsp", "--help"]
        )
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        assert proc.returncode == 0
        assert "--stdio" in proc.stdout
        assert "--snapshot" in proc.stdout
        assert "--data-dir" in proc.stdout
