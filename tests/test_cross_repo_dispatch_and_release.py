import pytest
import yaml
import subprocess
import os
import sys
import json
from pathlib import Path
from dataclasses import dataclass, field

# Fix import path for running manually
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../src')))

# Mock OsvVulnerability to avoid pydantic version issues during tests
@dataclass
class OsvVulnerabilityMock:
    id: str
    affected: list = field(default_factory=list)
    severity: list = field(default_factory=list)

def test_invariant_1a_event_binding():
    with open(".github/workflows/cross_repo_sync.yml", "r") as f:
        workflow = yaml.safe_load(f)

    events = workflow.get(True, workflow.get("on", {}))
    assert "repository_dispatch" in events
    assert "upstream_fingerprints_updated" in events["repository_dispatch"]["types"]

def test_invariant_1b_payload_extraction():
    with open(".github/workflows/cross_repo_sync.yml", "r") as f:
        content = f.read()

    assert "${{ github.event.client_payload.upstream_version }}" in content
    assert "${{ github.event.client_payload.passports_count }}" in content

def test_invariant_2_delta_detector():
    try:
        from mcp_vulnerabilities.delta_detector import DeltaDetector
    except ImportError:
        pytest.skip("mcp_vulnerabilities module not available")

    detector = DeltaDetector()

    # Case A: 0 new CVEs
    old_data = [
        OsvVulnerabilityMock(id="GHSA-1234")
    ]
    new_data_case_a = [
        OsvVulnerabilityMock(id="GHSA-1234")
    ]

    has_delta = detector.evaluate_deltas(old_data, new_data_case_a)
    assert has_delta is False

    # Case B: New CVE added
    new_data_case_b = [
        OsvVulnerabilityMock(id="GHSA-1234"),
        OsvVulnerabilityMock(id="GHSA-5678")
    ]
    has_delta = detector.evaluate_deltas(old_data, new_data_case_b)
    assert has_delta is True

def test_check_deltas_script(tmp_path, monkeypatch):
    import gzip

    # Mock data directories
    monkeypatch.chdir(tmp_path)
    old_dir = tmp_path / "data" / "vulnerabilities_backup"
    new_dir = tmp_path / "data" / "vulnerabilities"
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    old_dir.mkdir(parents=True, exist_ok=True)
    new_dir.mkdir(parents=True, exist_ok=True)

    script_path = Path(__file__).parent.parent / "scripts" / "check_deltas.py"

    # Test 1: No deltas at all
    with open(old_dir / "vuln1.json", "w") as f:
        json.dump({"id": "GHSA-1234", "summary": "test", "details": "test", "modified": "2023-01-01T00:00:00Z", "affected": [], "severity": []}, f)
    with open(new_dir / "vuln1.json", "w") as f:
        json.dump({"id": "GHSA-1234", "summary": "test", "details": "test", "modified": "2023-01-01T00:00:00Z", "affected": [], "severity": []}, f)

    passports_data = json.dumps({"total_passports": 100}).encode("utf-8")
    with gzip.open(data_dir / "passports.json.gz", "wb") as f:
        f.write(passports_data)
    with gzip.open(data_dir / "passports_backup.json.gz", "wb") as f:
        f.write(passports_data)

    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).parent.parent / "src")

    result = subprocess.run([sys.executable, str(script_path)], capture_output=True, text=True, env=env)
    assert "delta_detected=false" in result.stdout

    # Test 2: Vulnerability delta
    with open(new_dir / "vuln2.json", "w") as f:
        json.dump({"id": "GHSA-5678", "summary": "test2", "details": "test2", "modified": "2023-01-01T00:00:00Z", "affected": [], "severity": []}, f)

    result = subprocess.run([sys.executable, str(script_path)], capture_output=True, text=True, env=env)
    assert "delta_detected=true" in result.stdout

    # Reset vulnerabilites to have no delta
    os.remove(new_dir / "vuln2.json")

    # Test 3: Passports delta (count changed)
    new_passports_data = json.dumps({"total_passports": 101}).encode("utf-8")
    with gzip.open(data_dir / "passports.json.gz", "wb") as f:
        f.write(new_passports_data)

    result = subprocess.run([sys.executable, str(script_path)], capture_output=True, text=True, env=env)
    assert "delta_detected=true" in result.stdout

def test_invariant_3a_fallback_rate_limit():
    try:
        from mcp_vulnerabilities.sync_manager import CrossRepoSyncManager
    except ImportError:
        pytest.skip("mcp_vulnerabilities module not available")

    import threading
    from http.server import HTTPServer, BaseHTTPRequestHandler

    class RateLimitHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if "releases/latest" in self.path:
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b'{"message": "API rate limit exceeded"}')
            elif "passports.json.gz" in self.path:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"dummy data")
            else:
                self.send_response(404)
                self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), RateLimitHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever)
    thread.daemon = True
    thread.start()

    manager = CrossRepoSyncManager(
        target_path=Path("test_passports.json.gz"),
        raw_github_url=f"http://127.0.0.1:{port}/passports.json.gz"
    )
    manager.github_api_url = f"http://127.0.0.1:{port}/repos/jmartynov/mcp-fingerprints/releases/latest"

    result = manager.fetch_latest_passports()
    assert result is True
    assert Path("test_passports.json.gz").exists()

    # Cleanup
    if Path("test_passports.json.gz").exists():
        os.remove("test_passports.json.gz")
    server.shutdown()
    server.server_close()
    thread.join(timeout=1)


def test_sync_workflows_use_automation_branches_and_no_downstream_dispatch():
    root = Path(__file__).resolve().parent.parent
    cases = (
        ("daily_sync.yml", 'SYNC_BRANCH="automation/daily-sync"'),
        ("cross_repo_sync.yml", 'SYNC_BRANCH="automation/cross-repo-sync"'),
    )
    for name, expected_branch in cases:
        text = (root / ".github" / "workflows" / name).read_text(encoding="utf-8")
        assert expected_branch in text
        assert 'git checkout -B "$SYNC_BRANCH"' in text
        assert 'git push -f -u origin "$SYNC_BRANCH"' in text
        assert "gh pr create --base main" in text
        assert 'gh pr merge --auto --squash "$PR_URL"' in text
        assert "git push origin main" not in text
        assert "JMartynov/verityredteam" not in text
        assert "event_type=upstream_vulnerabilities_updated" not in text


def test_release_workflow_dispatches_downstream_after_pypi_publish():
    root = Path(__file__).resolve().parent.parent
    text = (root / ".github" / "workflows" / "release.yaml").read_text(encoding="utf-8")

    pypi_publish_idx = text.index("pypa/gh-action-pypi-publish@release/v1")
    dispatch_idx = text.index("Dispatch downstream repository updates (post-PyPI)")
    assert pypi_publish_idx < dispatch_idx
    assert "event_type=upstream_vulnerabilities_updated" in text
    assert "JMartynov/verityredteam-free" in text
    assert "JMartynov/verityredteam" in text
