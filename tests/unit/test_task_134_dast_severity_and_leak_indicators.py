"""ATDD unit tests for TASK-134 (TODO-4 & TODO-9).

Covers canonical ``CWE-209`` severity for ``error-banner-disclosure`` and
detection of stack-trace leak indicators when ``body_preview`` is truncated.
No sockets are opened: the prober's transport helpers are monkeypatched.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from mcp_vulnerabilities.probe.http_dast import (
    _STACK_TRACE_MARKERS,
    HttpDastFinding,
    HttpDastProber,
)

_BANNER_HEADERS = {"Server": "Jetty(12.1.10)", "X-Powered-By": "Servlet"}
_LEAK_INDICATORS = (
    "java-stacktrace",
    "java-exception",
    "python-traceback",
    "node-stacktrace",
)
_TRUNCATED_BODY = "<html>Error occurred" + " " * 1000
_STACK_TRACE_BODY = (
    "java.lang.NullPointerException\n"
    "\tat org.eclipse.jetty.server.Handler.handle"
)


def _make_exchange(
    *,
    status_code: int,
    body_preview: str = "",
    headers: dict[str, str] | None = None,
    leak_indicators: tuple[str, ...] = (),
) -> SimpleNamespace:
    """Build a synthetic ``HttpExchangeDiagnostic``-like exchange object."""
    return SimpleNamespace(
        status_code=status_code,
        headers=dict(headers or {}),
        body_preview=body_preview,
        elapsed_ms=0.0,
        leak_indicators=leak_indicators,
        error=None,
    )


@pytest.fixture(autouse=True)
def _offline_prober(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent real HTTP client construction during prober instantiation."""
    monkeypatch.setattr(
        HttpDastProber, "_build_client", lambda self: SimpleNamespace()
    )


def _prober(**kwargs: Any) -> HttpDastProber:
    """Construct an offline prober targeting the loopback MCP endpoint."""
    kwargs.setdefault("allow_private_ips", True)
    return HttpDastProber("http://127.0.0.1:27117", **kwargs)


def _patch_request(
    monkeypatch: pytest.MonkeyPatch,
    prober: HttpDastProber,
    exchange: SimpleNamespace,
) -> None:
    """Replace ``HttpDastProber._request`` with a fixed exchange."""
    monkeypatch.setattr(prober, "_request", lambda *args, **kwargs: exchange)


def _assert_single_finding(
    findings: list[HttpDastFinding],
    *,
    rule: str,
    cwe: str,
    severity: str,
) -> HttpDastFinding:
    """Assert exactly one finding matches the expected rule/CWE/severity."""
    assert len(findings) == 1, findings
    finding = findings[0]
    assert isinstance(finding, HttpDastFinding)
    assert finding.rule == rule
    assert finding.cwe == cwe
    assert finding.severity == severity
    return finding


def test_error_disclosure_raw_stack_trace_is_medium(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TODO-4: raw stack trace in the body yields canonical CWE-209 medium."""
    prober = _prober()
    _patch_request(
        monkeypatch,
        prober,
        _make_exchange(
            status_code=500,
            body_preview=_STACK_TRACE_BODY,
            leak_indicators=(),
        ),
    )

    findings: list[HttpDastFinding] = []
    prober._check_error_disclosure(findings)

    _assert_single_finding(
        findings,
        rule="error-banner-disclosure",
        cwe="CWE-209",
        severity="medium",
    )


def test_error_disclosure_banner_only_is_low(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TODO-4: banner headers alone keep the low severity tier."""
    prober = _prober()
    _patch_request(
        monkeypatch,
        prober,
        _make_exchange(
            status_code=400,
            body_preview='{"error": "bad request"}',
            headers=_BANNER_HEADERS,
            leak_indicators=(),
        ),
    )

    findings: list[HttpDastFinding] = []
    prober._check_error_disclosure(findings)

    _assert_single_finding(
        findings,
        rule="error-banner-disclosure",
        cwe="CWE-209",
        severity="low",
    )


@pytest.mark.parametrize("indicator", _LEAK_INDICATORS)
def test_error_disclosure_leak_indicator_truncated_body_is_medium(
    monkeypatch: pytest.MonkeyPatch, indicator: str
) -> None:
    """TODO-9: leak indicators mark CWE-209 medium when the body is capped."""
    body = _TRUNCATED_BODY
    assert len(body) <= 1024
    assert not [
        marker for marker in _STACK_TRACE_MARKERS if marker in body.lower()
    ]

    prober = _prober()
    _patch_request(
        monkeypatch,
        prober,
        _make_exchange(
            status_code=500,
            body_preview=body,
            headers={},
            leak_indicators=(indicator,),
        ),
    )

    findings: list[HttpDastFinding] = []
    prober._check_error_disclosure(findings)

    _assert_single_finding(
        findings,
        rule="error-banner-disclosure",
        cwe="CWE-209",
        severity="medium",
    )


def test_error_disclosure_banner_and_leak_indicator_is_medium(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TODO-9: banner plus leak indicator escalates to CWE-209 medium."""
    body = _TRUNCATED_BODY
    assert len(body) <= 1024
    assert not [
        marker for marker in _STACK_TRACE_MARKERS if marker in body.lower()
    ]

    prober = _prober()
    _patch_request(
        monkeypatch,
        prober,
        _make_exchange(
            status_code=500,
            body_preview=body,
            headers={"Server": "Jetty(12.1.10)"},
            leak_indicators=("java-stacktrace",),
        ),
    )

    findings: list[HttpDastFinding] = []
    prober._check_error_disclosure(findings)

    _assert_single_finding(
        findings,
        rule="error-banner-disclosure",
        cwe="CWE-209",
        severity="medium",
    )


def test_unadvertised_method_is_canonical_medium(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TODO-4: accepted unadvertised methods stay canonical CWE-400 medium."""
    prober = _prober()
    diagnostic = _make_exchange(status_code=200, body_preview="{}")
    rpc = {"jsonrpc": "2.0", "id": 5, "result": {}}
    monkeypatch.setattr(
        prober, "_rpc", lambda *args, **kwargs: (diagnostic, rpc)
    )

    findings: list[HttpDastFinding] = []
    prober._check_unadvertised_methods(findings)

    _assert_single_finding(
        findings,
        rule="unadvertised-method",
        cwe="CWE-400",
        severity="medium",
    )


def test_unadvertised_method_hang_is_canonical_low(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TODO-4: hanging unadvertised methods stay canonical CWE-400 low."""
    prober = _prober(protocol_checks=True, request_timeout=1.5)
    diagnostic = SimpleNamespace(
        status_code=None,
        headers={},
        body_preview="",
        error="ReadTimeout: timed out",
    )
    monkeypatch.setattr(
        prober, "_rpc", lambda *args, **kwargs: (diagnostic, {})
    )

    findings: list[HttpDastFinding] = []
    prober._check_unadvertised_methods(findings)

    _assert_single_finding(
        findings,
        rule="MCP-HTTP-UNADVERTISED-HANG",
        cwe="CWE-400",
        severity="low",
    )
