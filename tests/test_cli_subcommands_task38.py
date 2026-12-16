import argparse
import contextlib
import json
import subprocess
import sys
import time

import mcp_vulnerabilities.catalog as catalog_module
from mcp_vulnerabilities.audit.matcher import VulnerabilityMatcher
from mcp_vulnerabilities.cli.handlers import catalog as catalog_handler
from mcp_vulnerabilities.fingerprints.correlator import VulnerabilityCorrelator
from mcp_vulnerabilities.fingerprints.models import (
    ServerPackageSpec,
    VersionFingerprint,
)


def test_cli_subcommands_help():
    cmds = ["resolve-config", "export-config", "timeline", "correlate"]
    for cmd in cmds:
        res = subprocess.run(
            [sys.executable, "-m", "mcp_vulnerabilities.cli", cmd, "--help"],
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, f"{cmd} --help failed: {res.stderr}"
        assert "usage:" in res.stdout.lower()


def test_vulnerability_correlator_in_memory():
    adv = {
        "id": "CVE-2026-9999",
        "schema_version": "1.6.0",
        "summary": "Sample CVE",
        "details": "Details of the vulnerability",
        "affected": [
            {
                "package": {"name": "test-server", "ecosystem": "npm"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                    }
                ],
            }
        ],
    }
    matcher = VulnerabilityMatcher([adv])

    vf1 = VersionFingerprint(version="1.0.0", toolset_canonical_hash="h1")
    vf2 = VersionFingerprint(version="2.0.0", toolset_canonical_hash="h2")
    spec = ServerPackageSpec(
        package_name="test-server",
        purl="pkg:npm/test-server",
        ecosystem="npm",
        versions=(vf1, vf2),
    )

    correlator = VulnerabilityCorrelator(matcher=matcher, passports={"test-server": spec})
    timeline = correlator.correlate_package("test-server")

    assert timeline is not None
    assert timeline.package_name == "test-server"
    assert len(timeline.timeline) == 2
    assert timeline.timeline[0].version == "1.0.0"
    assert timeline.timeline[0].is_vulnerable is True
    assert timeline.timeline[1].version == "2.0.0"
    assert timeline.timeline[1].is_vulnerable is False


def test_correlate_all_scales_and_never_calls_to_dict(monkeypatch):
    matcher = VulnerabilityMatcher([])
    versions = (VersionFingerprint(version="1.0.0", toolset_canonical_hash=""),)
    passports = {
        f"pkg-{i}": ServerPackageSpec(
            package_name=f"pkg-{i}",
            purl=f"pkg:npm/pkg-{i}",
            ecosystem="npm",
            versions=versions,
        )
        for i in range(2000)
    }

    def _fail(_self):
        raise AssertionError("to_dict() must not be called during correlation")

    monkeypatch.setattr(ServerPackageSpec, "to_dict", _fail)

    correlator = VulnerabilityCorrelator(matcher=matcher, passports=passports)
    start = time.perf_counter()
    results = correlator.correlate_all()
    elapsed = time.perf_counter() - start

    assert len(results) == 2000
    assert elapsed < 1.0


def test_correlate_package_resolution_never_calls_to_dict(monkeypatch):
    matcher = VulnerabilityMatcher([])
    vf = VersionFingerprint(version="1.0.0", toolset_canonical_hash="")

    def _fail(_self):
        raise AssertionError("to_dict() must not be called during correlation")

    monkeypatch.setattr(ServerPackageSpec, "to_dict", _fail)

    direct = ServerPackageSpec(
        package_name="direct-pkg",
        purl="pkg:npm/direct-pkg",
        ecosystem="npm",
        versions=(vf,),
    )
    differing = ServerPackageSpec(
        package_name="actual-name",
        purl="pkg:npm/actual-name",
        ecosystem="npm",
        versions=(vf,),
    )

    class _AliasedSpec:
        package_name = "aliased-pkg"
        ecosystem = "npm"
        versions = (vf,)
        aliases = ("old-aliased-name",)

    correlator = VulnerabilityCorrelator(
        matcher=matcher,
        passports={
            "direct-pkg": direct,
            "different-key": differing,
            "aliased-key": _AliasedSpec(),
        },
    )

    assert correlator.correlate_package("direct-pkg") is not None
    assert correlator.correlate_package("actual-name") is not None
    assert correlator.correlate_package("old-aliased-name") is not None


def test_handle_correlate_prints_json_without_rich_markup_error(tmp_path, monkeypatch, capsys):
    vf = VersionFingerprint(version="1.0.0", toolset_canonical_hash="")
    spec = ServerPackageSpec(
        package_name="pkg[/\\-.]",
        purl="pkg:npm/pkg",
        ecosystem="npm",
        versions=(vf,),
    )

    monkeypatch.setattr(catalog_module, "load_passport_data", lambda _path: {"pkg": spec})

    real_matcher = VulnerabilityMatcher([])

    class _FakeMatcher:
        @classmethod
        def from_directory(cls, _path):
            return real_matcher

        @classmethod
        def from_snapshot(cls, _path):
            return real_matcher

    class _DummyConsole:
        def status(self, _msg):
            return contextlib.nullcontext()

        def print(self, *_args, **_kwargs):
            pass

    monkeypatch.setattr(catalog_handler, "VulnerabilityMatcher", _FakeMatcher)
    monkeypatch.setattr(catalog_handler, "console", _DummyConsole())

    args = argparse.Namespace(
        data_dir=str(tmp_path),
        snapshot=str(tmp_path / "missing-snapshot.json.gz"),
        output=None,
    )

    catalog_handler.handle_correlate(args)

    captured = capsys.readouterr()
    payload = json.loads(captured.out)

    def _contains_string(obj, needle):
        if isinstance(obj, str):
            return needle in obj
        if isinstance(obj, dict):
            return any(_contains_string(v, needle) for v in obj.values())
        if isinstance(obj, list):
            return any(_contains_string(v, needle) for v in obj)
        return False

    assert _contains_string(payload, "[/\\-.]")
