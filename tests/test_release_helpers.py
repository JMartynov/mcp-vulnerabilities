"""Tests for scripts/release_bump.py and scripts/wait_ci.sh."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUMP_SCRIPT = ROOT / "scripts" / "release_bump.py"
WAIT_CI_SCRIPT = ROOT / "scripts" / "wait_ci.sh"

PYPROJECT_TEMPLATE = """[project]
name = "mcp-vulnerabilities"
version = "{version}"
"""

INIT_TEMPLATE = '__version__ = "{version}"\n'


def make_project(tmp_path: Path, version: str = "1.7.88") -> tuple[Path, Path]:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(PYPROJECT_TEMPLATE.format(version=version), encoding="utf-8")
    init = tmp_path / "src" / "mcp_vulnerabilities" / "__init__.py"
    init.parent.mkdir(parents=True, exist_ok=True)
    init.write_text(INIT_TEMPLATE.format(version=version), encoding="utf-8")
    return pyproject, init


def run_bump(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(BUMP_SCRIPT), *args],
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_bump_updates_both_files(tmp_path: Path) -> None:
    pyproject, init = make_project(tmp_path, "1.7.88")

    result = run_bump("1.7.89", "--root", str(tmp_path))

    assert result.returncode == 0
    assert 'version = "1.7.89"' in pyproject.read_text(encoding="utf-8")
    assert '__version__ = "1.7.89"' in init.read_text(encoding="utf-8")


def test_dry_run_prints_diff_without_modifying(tmp_path: Path) -> None:
    pyproject, init = make_project(tmp_path, "1.7.88")

    result = run_bump("1.7.89", "--dry-run", "--root", str(tmp_path))

    assert result.returncode == 0
    assert 'version = "1.7.88"' in pyproject.read_text(encoding="utf-8")
    assert '__version__ = "1.7.88"' in init.read_text(encoding="utf-8")
    assert '-version = "1.7.88"' in result.stdout
    assert '+version = "1.7.89"' in result.stdout
    assert '-__version__ = "1.7.88"' in result.stdout
    assert '+__version__ = "1.7.89"' in result.stdout


def test_dry_run_reports_when_no_changes_needed(tmp_path: Path) -> None:
    make_project(tmp_path, "1.7.89")

    result = run_bump("1.7.89", "--dry-run", "--root", str(tmp_path))

    assert result.returncode == 0
    assert "No changes needed" in result.stdout


def test_bump_is_idempotent(tmp_path: Path) -> None:
    pyproject, init = make_project(tmp_path, "1.7.88")

    first = run_bump("1.7.89", "--root", str(tmp_path))
    assert first.returncode == 0

    pyproject_content = pyproject.read_text(encoding="utf-8")
    init_content = init.read_text(encoding="utf-8")
    pyproject_mtime = pyproject.stat().st_mtime_ns
    init_mtime = init.stat().st_mtime_ns

    second = run_bump("1.7.89", "--root", str(tmp_path))

    assert second.returncode == 0
    assert pyproject.read_text(encoding="utf-8") == pyproject_content
    assert init.read_text(encoding="utf-8") == init_content
    assert pyproject.stat().st_mtime_ns == pyproject_mtime
    assert init.stat().st_mtime_ns == init_mtime


def test_check_passes_when_consistent(tmp_path: Path) -> None:
    make_project(tmp_path, "1.7.89")

    result = run_bump("--check", "--root", str(tmp_path))

    assert result.returncode == 0
    assert "pyproject.toml" in result.stdout
    assert "1.7.89" in result.stdout


def test_check_compares_against_supplied_version(tmp_path: Path) -> None:
    make_project(tmp_path, "1.7.89")

    assert run_bump("1.7.89", "--check", "--root", str(tmp_path)).returncode == 0
    assert run_bump("1.7.90", "--check", "--root", str(tmp_path)).returncode == 1


def test_check_fails_on_mismatch(tmp_path: Path) -> None:
    _, init = make_project(tmp_path, "1.7.88")
    init.write_text('__version__ = "1.7.90"\n', encoding="utf-8")

    result = run_bump("--check", "--root", str(tmp_path))

    assert result.returncode == 1


def test_v_prefix_is_normalized(tmp_path: Path) -> None:
    pyproject, init = make_project(tmp_path, "1.7.88")

    result = run_bump("v1.7.89", "--root", str(tmp_path))

    assert result.returncode == 0
    assert 'version = "1.7.89"' in pyproject.read_text(encoding="utf-8")
    assert '__version__ = "1.7.89"' in init.read_text(encoding="utf-8")


def test_invalid_version_exits_1(tmp_path: Path) -> None:
    pyproject, _ = make_project(tmp_path, "1.7.88")

    result = run_bump("definitely-not-a-version", "--root", str(tmp_path))

    assert result.returncode == 1
    assert 'version = "1.7.88"' in pyproject.read_text(encoding="utf-8")


def test_missing_version_without_check_exits_1(tmp_path: Path) -> None:
    make_project(tmp_path, "1.7.88")

    result = run_bump("--root", str(tmp_path))

    assert result.returncode == 1


def write_exec(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def run_wait(args: list[str], bin_dir: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    return subprocess.run(
        ["bash", str(WAIT_CI_SCRIPT), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def test_wait_ci_with_run_id_passes(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    write_exec(bin_dir / "gh", "#!/usr/bin/env bash\nexit 0\n")

    result = run_wait(["--run-id", "123", "--timeout", "10", "--interval", "1"], bin_dir)

    assert result.returncode == 0


def test_wait_ci_discovers_run_id_from_head_sha(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    counter = tmp_path / "list_calls"

    write_exec(
        bin_dir / "git",
        "#!/usr/bin/env bash\n"
        'if [[ "$1" == "rev-parse" ]]; then\n'
        '  echo "deadbeef"\n'
        "  exit 0\n"
        "fi\n"
        "exit 0\n",
    )
    write_exec(
        bin_dir / "gh",
        "#!/usr/bin/env bash\n"
        f'counter="{counter}"\n'
        'if [[ "$1" == "run" && "$2" == "list" ]]; then\n'
        '  n=0\n'
        '  if [[ -f "$counter" ]]; then n=$(cat "$counter"); fi\n'
        '  n=$((n + 1))\n'
        '  echo "$n" > "$counter"\n'
        '  if (( n >= 2 )); then echo "98765"; fi\n'
        "  exit 0\n"
        "fi\n"
        'if [[ "$1" == "run" && "$2" == "watch" ]]; then\n'
        "  exit 0\n"
        "fi\n"
        "exit 0\n",
    )

    result = run_wait(["--timeout", "20", "--interval", "1"], bin_dir)

    assert result.returncode == 0


def test_wait_ci_watch_failure_exits_1_and_skips_pypi(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    curl_marker = tmp_path / "curl_called"

    write_exec(
        bin_dir / "gh",
        "#!/usr/bin/env bash\n"
        'if [[ "$1" == "run" && "$2" == "watch" ]]; then\n'
        "  exit 1\n"
        "fi\n"
        "exit 0\n",
    )
    write_exec(
        bin_dir / "curl",
        "#!/usr/bin/env bash\n"
        f': > "{curl_marker}"\n'
        "printf 200\n",
    )

    result = run_wait(
        ["--run-id", "42", "--pypi", "pkg", "1.2.3", "--timeout", "10", "--interval", "1"],
        bin_dir,
    )

    assert result.returncode == 1
    assert not curl_marker.exists()


def test_wait_ci_timeout_waiting_for_run_id(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    write_exec(bin_dir / "git", "#!/usr/bin/env bash\necho deadbeef\n")
    write_exec(
        bin_dir / "gh",
        "#!/usr/bin/env bash\n"
        'if [[ "$1" == "run" && "$2" == "list" ]]; then\n'
        "  exit 0\n"
        "fi\n"
        "exit 0\n",
    )

    result = run_wait(["--timeout", "1", "--interval", "1"], bin_dir)

    assert result.returncode == 2


def test_wait_ci_timeout_watching_run(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    write_exec(
        bin_dir / "gh",
        "#!/usr/bin/env bash\n"
        'if [[ "$1" == "run" && "$2" == "watch" ]]; then\n'
        "  exec sleep 30\n"
        "fi\n"
        "exit 0\n",
    )

    result = run_wait(["--run-id", "7", "--timeout", "2", "--interval", "1"], bin_dir)

    assert result.returncode == 2


def test_wait_ci_timeout_waiting_for_pypi(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    write_exec(bin_dir / "gh", "#!/usr/bin/env bash\nexit 0\n")
    write_exec(bin_dir / "curl", "#!/usr/bin/env bash\nprintf 404\n")

    result = run_wait(
        ["--run-id", "9", "--pypi", "pkg", "1.2.3", "--timeout", "2", "--interval", "1"],
        bin_dir,
    )

    assert result.returncode == 2


def test_wait_ci_pypi_404_then_200(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    counter = tmp_path / "curl_calls"

    write_exec(bin_dir / "gh", "#!/usr/bin/env bash\nexit 0\n")
    write_exec(
        bin_dir / "curl",
        "#!/usr/bin/env bash\n"
        f'counter="{counter}"\n'
        "n=0\n"
        'if [[ -f "$counter" ]]; then n=$(cat "$counter"); fi\n'
        'n=$((n + 1))\n'
        'echo "$n" > "$counter"\n'
        'if (( n >= 2 )); then printf 200; else printf 404; fi\n',
    )

    result = run_wait(
        ["--run-id", "11", "--pypi", "pkg", "1.2.3", "--timeout", "20", "--interval", "1"],
        bin_dir,
    )

    assert result.returncode == 0
