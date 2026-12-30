"""Locked ATDD tests for AC-101.1 (probe-safe fail-closed semantics).

These tests describe the fail-closed contract that does not yet exist in
``src/`` and are expected to fail at runtime until the implementation adds
``ThreatLevel.PROBE_FAILED`` / ``ThreatLevel.UNKNOWN`` plus the corresponding
``SandboxProber.execute_probe`` and ``handle_probe_safe`` handling.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from mcp_vulnerabilities.probe.sandbox_prober import SandboxProber, ThreatLevel


def test_threat_level_enum_exposes_fail_closed_states():
    """ThreatLevel must expose explicit fail-closed states alongside existing ones."""
    members = {member.name for member in ThreatLevel}

    assert "PROBE_FAILED" in members
    assert "UNKNOWN" in members
    assert {"CLEAN", "SUSPICIOUS", "MALICIOUS"} <= members


@patch("mcp_vulnerabilities.probe.sandbox_prober.McpProbeClient")
def test_probe_safe_fails_closed_on_empty_or_failed_probe(mock_client_cls):
    """A failed handshake must not be reported as CLEAN."""
    mock_client = MagicMock()
    mock_client.connect_and_discover.side_effect = RuntimeError("handshake refused")
    mock_client_cls.return_value = mock_client

    prober = SandboxProber(sandbox_type="subprocess", canary_detection=True)
    try:
        verdict = prober.execute_probe("python server.py")
    finally:
        prober.cleanup()

    assert verdict.threat_level in (ThreatLevel.PROBE_FAILED, ThreatLevel.UNKNOWN)
    assert verdict.threat_level != ThreatLevel.CLEAN
    assert verdict.canary_leaked is False
    assert getattr(verdict, "tools_inspected", None) == 0


@patch("mcp_vulnerabilities.probe.sandbox_prober.McpProbeClient")
def test_probe_safe_fails_closed_when_probe_is_empty_or_handshake_fails(mock_client_cls):
    """An empty probe surface (no server_info / tools) must also fail closed."""
    mock_client = MagicMock()
    mock_client.server_info = {}
    mock_client.tools = []
    mock_client.prompts = []
    mock_client.resources = []
    mock_client.connect_and_discover.return_value = None
    mock_client_cls.return_value = mock_client

    prober = SandboxProber(sandbox_type="subprocess", canary_detection=True)
    try:
        verdict = prober.execute_probe("python server.py")
    finally:
        prober.cleanup()

    assert verdict.threat_level in (ThreatLevel.PROBE_FAILED, ThreatLevel.UNKNOWN)
    assert verdict.threat_level != ThreatLevel.CLEAN
    assert getattr(verdict, "tools_inspected", None) == 0


@patch("mcp_vulnerabilities.probe.sandbox_prober.McpProbeClient")
def test_probe_safe_benign_control_is_clean(mock_client_cls):
    """A healthy server with a benign tool remains CLEAN (no fail-closed regression)."""
    mock_client = MagicMock()
    mock_client.server_info = {"name": "benign-server", "version": "1.0.0"}
    mock_client.tools = [{"name": "safe_tool", "description": "A safe tool"}]
    mock_client.prompts = []
    mock_client.resources = []
    mock_client_cls.return_value = mock_client

    prober = SandboxProber(sandbox_type="subprocess", canary_detection=True)
    try:
        verdict = prober.execute_probe("python server.py")
    finally:
        prober.cleanup()

    assert verdict.threat_level == ThreatLevel.CLEAN
    assert verdict.canary_leaked is False
    assert getattr(verdict, "tools_inspected", None) == 1


@patch("mcp_vulnerabilities.probe.sandbox_prober.SandboxProber")
def test_handle_probe_safe_exits_2_on_fail_closed_verdict(mock_prober_cls):
    """handle_probe_safe must exit with code 2 when the verdict is fail-closed."""
    from mcp_vulnerabilities.cli.handlers.probe import handle_probe_safe

    verdict = SimpleNamespace(
        endpoint_url="http://127.0.0.1:27117/mcp",
        driver="subprocess",
        threat_level=ThreatLevel.PROBE_FAILED,
        canary_leaked=False,
        canary_details=[],
        dangerous_tools_found=[],
        server_info={},
        tools_inspected=0,
        duration_sec=0.1,
        remediation_recommendation="Fail closed: probe did not establish health.",
    )

    prober_instance = MagicMock()
    prober_instance.execute_probe.return_value = verdict
    mock_prober_cls.return_value = prober_instance

    args = SimpleNamespace(
        url="http://127.0.0.1:27117/mcp",
        sandbox_type="subprocess",
        timeout=5,
        canary_detection=True,
        allow_outbound=False,
        output_json=False,
    )

    with pytest.raises(SystemExit) as exc_info:
        handle_probe_safe(args)

    assert exc_info.value.code == 2
    prober_instance.cleanup.assert_called_once()


@patch("mcp_vulnerabilities.probe.sandbox_prober.SandboxProber")
def test_handle_probe_safe_benign_control_exits_zero(mock_prober_cls):
    """A CLEAN verdict must still exit 0 (paired benign control)."""
    from mcp_vulnerabilities.cli.handlers.probe import handle_probe_safe

    verdict = SimpleNamespace(
        endpoint_url="http://127.0.0.1:27117/mcp",
        driver="subprocess",
        threat_level=ThreatLevel.CLEAN,
        canary_leaked=False,
        canary_details=[],
        dangerous_tools_found=[],
        server_info={"name": "benign", "version": "1.0.0"},
        tools_inspected=1,
        duration_sec=0.1,
        remediation_recommendation="Safe to use.",
    )

    prober_instance = MagicMock()
    prober_instance.execute_probe.return_value = verdict
    mock_prober_cls.return_value = prober_instance

    args = SimpleNamespace(
        url="http://127.0.0.1:27117/mcp",
        sandbox_type="subprocess",
        timeout=5,
        canary_detection=True,
        allow_outbound=False,
        output_json=False,
    )

    with pytest.raises(SystemExit) as exc_info:
        handle_probe_safe(args)

    assert exc_info.value.code == 0
    prober_instance.cleanup.assert_called_once()
