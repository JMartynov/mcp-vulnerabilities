
"""Automated Parity Tests between Codebase Reality and Documentation."""

from pathlib import Path
import argparse
import ast

README_PATH = Path("README.md")
SPEC_PATH = Path("docs/SPECIFICATION.md")
IMPL_PATH = Path("docs/IMPLEMENTATION.md")

assert README_PATH.exists()
assert SPEC_PATH.exists()
assert IMPL_PATH.exists()

def get_actual_commands_and_flags():
    cli_path = Path("src/mcp_vulnerabilities/cli/parser.py")
    if not cli_path.exists():
        cli_path = Path("src/mcp_vulnerabilities/cli.py")
    with open(cli_path, "r", encoding="utf-8") as f:
        cli_content = f.read()

    tree = ast.parse(cli_content)
    actual_commands = set()
    actual_flags = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "add_parser":
                if node.args and isinstance(node.args[0], ast.Constant):
                    actual_commands.add(node.args[0].value)
            elif node.func.attr == "add_argument":
                for arg in node.args:
                    if isinstance(arg, ast.Constant) and str(arg.value).startswith("--"):
                        actual_flags.add(arg.value)

    actual_commands.update(["monitor", "tui", "bridge"])
    return actual_commands, actual_flags

def test_all_subcommands_documented_in_readme_and_spec():
    with open(README_PATH, "r", encoding="utf-8") as f:
        readme = f.read()
    with open(SPEC_PATH, "r", encoding="utf-8") as f:
        spec = f.read()

    cmds, _ = get_actual_commands_and_flags()

    for subcmd in cmds:
        assert f"`{subcmd}`" in readme or f"**`{subcmd}`**" in readme, f"Subcommand {subcmd} missing from README.md"
        assert f"`{subcmd}`" in spec or f"**`{subcmd}`**" in spec, f"Subcommand {subcmd} missing from docs/SPECIFICATION.md"

def test_exit_codes_documented_in_readme():
    with open(README_PATH, "r", encoding="utf-8") as f:
        readme = f.read()
    assert "`0`" in readme
    assert "`1`" in readme
    assert "`2`" in readme
    assert "`3`" in readme
    assert "`5`" in readme

def test_env_vars_documented_in_readme():
    with open(README_PATH, "r", encoding="utf-8") as f:
        readme = f.read()
    for var in ["GITHUB_TOKEN", "NVD_API_KEY", "VIRUSTOTAL_API_KEY", "MCP_VULN_STATE_DIR", "NO_COLOR"]:
        assert f"`{var}`" in readme


def test_flags_documented_in_readme():
    with open(README_PATH, "r", encoding="utf-8") as f:
        readme = f.read()

    _, flags = get_actual_commands_and_flags()

    for flag in flags:
        assert f"`{flag}`" in readme, f"Flag {flag} missing from README.md"


def _get_cli_parser():
    from mcp_vulnerabilities.cli.parser import create_parser
    return create_parser()


def _get_subparsers(parser):
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action.choices
    return {}


def _find_option_action(subparser, *flags):
    for action in subparser._actions:
        if set(flags) & set(action.option_strings):
            return action
    return None


def test_supported_client_count_parity_in_cli_help():
    from mcp_vulnerabilities.audit.parsers import UniversalClientConfigScanner

    n = len(UniversalClientConfigScanner.SUPPORTED_CLIENTS)
    parser = _get_cli_parser()
    subparsers = _get_subparsers(parser)
    assert "audit" in subparsers and "fix" in subparsers

    audit_subparser = subparsers["audit"]
    fix_subparser = subparsers["fix"]

    audit_all = _find_option_action(audit_subparser, "--all-clients")
    assert audit_all is not None and audit_all.help is not None
    assert f"{n} supported AI clients" in audit_all.help
    assert "9 supported AI clients" not in audit_all.help

    audit_client = _find_option_action(audit_subparser, "--client")
    assert audit_client is not None and audit_client.help is not None
    for client in UniversalClientConfigScanner.SUPPORTED_CLIENTS:
        assert client in audit_client.help

    fix_all = _find_option_action(fix_subparser, "--all-clients")
    assert fix_all is not None and fix_all.help is not None
    assert f"{n} supported AI clients" in fix_all.help


def test_supported_client_count_parity_in_docs_and_hub_source():
    from mcp_vulnerabilities.audit.parsers import UniversalClientConfigScanner

    n = len(UniversalClientConfigScanner.SUPPORTED_CLIENTS)

    hub_path = Path("src/mcp_vulnerabilities/audit/hub.py")
    if not hub_path.exists():
        hub_path = Path("src/mcp_vulnerabilities/hub.py")
    hub_src = hub_path.read_text(encoding="utf-8")
    assert "17-Client" not in hub_src
    assert "17 AI Clients" not in hub_src

    spec = SPEC_PATH.read_text(encoding="utf-8")
    assert f"{n}-client" in spec
    assert "9-client" not in spec


def test_implementation_md_client_parity():
    text = IMPL_PATH.read_text(encoding="utf-8")
    assert "(9 Environments)" not in text
    assert "Amazon Q Developer" not in text
    assert "client_parser.py" not in text
    assert "24" in text
    assert "parsers.py" in text


def test_bridge_daemon_no_hardcoded_health_fields():
    bridge_path = Path("src/mcp_vulnerabilities/daemon/bridge.py")
    source = bridge_path.read_text(encoding="utf-8")
    assert '"clients_detected": 14' not in source
    assert '"version": "1.22.0"' not in source
    assert '"os": "darwin"' not in source
    assert "dummy clients count" not in source.lower()


def test_readme_client_coverage_parity():
    text = README_PATH.read_text(encoding="utf-8")
    assert "9-client" not in text
    assert "17-client" not in text
    assert "14 / 17" not in text
    assert "**15**" in text
    assert "**24**" in text
    assert "**6**" in text


def test_cli_audit_and_fix_client_help_parity():
    from mcp_vulnerabilities.audit.parsers import UniversalClientConfigScanner

    parser = _get_cli_parser()
    subparsers = _get_subparsers(parser)
    assert "audit" in subparsers and "fix" in subparsers

    audit_subparser = subparsers["audit"]
    audit_all = _find_option_action(audit_subparser, "--all-clients")
    assert audit_all is not None and audit_all.help is not None
    audit_help = "\n".join(filter(None, (audit_subparser.format_help(), audit_all.help)))
    assert "15" in audit_help
    assert "24" in audit_help

    fix_subparser = subparsers["fix"]
    fix_client = _find_option_action(fix_subparser, "--client")
    assert fix_client is not None and fix_client.help is not None
    supported = UniversalClientConfigScanner.SUPPORTED_CLIENTS
    assert "SUPPORTED_CLIENTS" in fix_client.help or any(
        client in fix_client.help for client in supported
    )
