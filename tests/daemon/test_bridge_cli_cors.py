"""ATDD tests for ``bridge`` CLI ``--cors-origins`` and ``--allowed-origin`` handling."""

from __future__ import annotations

import argparse
from types import SimpleNamespace

from mcp_vulnerabilities.cli.parser import create_parser
from mcp_vulnerabilities.daemon.bridge import resolve_bridge_origins

DEFAULT_ORIGINS = [
    "https://jmartynov.github.io",
    "http://localhost:*",
    "http://127.0.0.1:*",
]


def _parse_bridge(*cli_args: str) -> argparse.Namespace:
    return create_parser().parse_args(["bridge", *cli_args])


def test_bridge_default_origins_preserved() -> None:
    args = _parse_bridge()
    assert args.allowed_origin == []
    assert resolve_bridge_origins(args) == DEFAULT_ORIGINS


def test_bridge_allowed_origin_appends_to_defaults() -> None:
    args = _parse_bridge("--allowed-origin", "https://example.com")
    assert args.allowed_origin == ["https://example.com"]
    assert resolve_bridge_origins(args) == [*DEFAULT_ORIGINS, "https://example.com"]


def test_bridge_cors_origins_then_allowed_origin_both_preserved() -> None:
    args = _parse_bridge(
        "--cors-origins",
        "https://a.com",
        "--allowed-origin",
        "https://b.com",
    )
    assert args.cors_origins == "https://a.com"
    assert args.allowed_origin == ["https://b.com"]
    assert resolve_bridge_origins(args) == ["https://a.com", "https://b.com"]


def test_bridge_allowed_origin_then_cors_origins_order_independent() -> None:
    args = _parse_bridge(
        "--allowed-origin",
        "https://b.com",
        "--cors-origins",
        "https://a.com",
    )
    assert args.cors_origins == "https://a.com"
    assert args.allowed_origin == ["https://b.com"]
    assert resolve_bridge_origins(args) == ["https://a.com", "https://b.com"]


def test_bridge_repeated_allowed_origin_appends_all() -> None:
    args = _parse_bridge(
        "--allowed-origin",
        "https://a.com",
        "--allowed-origin",
        "https://b.com",
    )
    assert args.allowed_origin == ["https://a.com", "https://b.com"]
    assert resolve_bridge_origins(args) == [
        *DEFAULT_ORIGINS,
        "https://a.com",
        "https://b.com",
    ]


def test_resolve_bridge_origins_trims_drops_empties_and_deduplicates() -> None:
    args = argparse.Namespace(
        cors_origins=" https://a.com , , https://b.com,  https://a.com , ",
        allowed_origin=[" https://b.com ", "", "   ", "https://c.com", "https://a.com"],
    )
    assert resolve_bridge_origins(args) == [
        "https://a.com",
        "https://b.com",
        "https://c.com",
    ]


def test_resolve_bridge_origins_handles_missing_attributes() -> None:
    assert resolve_bridge_origins(SimpleNamespace()) is None


def test_resolve_bridge_origins_explicit_empty_cors_returns_empty_list() -> None:
    assert resolve_bridge_origins(SimpleNamespace(cors_origins="", allowed_origin=[])) == []
