#!/usr/bin/env python3
"""Deterministic release version bump/check helper for mcp-vulnerabilities."""

from __future__ import annotations

import argparse
import difflib
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from packaging.version import InvalidVersion, Version

PYPROJECT_PATTERN = re.compile(r'^version\s*=\s*"([^"]+)"', re.MULTILINE)
INIT_PATTERN = re.compile(r'^__version__\s*=\s*"([^"]+)"', re.MULTILINE)


@dataclass(frozen=True)
class Target:
    label: str
    path: Path
    pattern: re.Pattern[str]
    replacement: str


def targets_for(root: Path) -> list[Target]:
    return [
        Target(
            label="pyproject.toml",
            path=root / "pyproject.toml",
            pattern=PYPROJECT_PATTERN,
            replacement='version = "{}"',
        ),
        Target(
            label="src/mcp_vulnerabilities/__init__.py",
            path=root / "src" / "mcp_vulnerabilities" / "__init__.py",
            pattern=INIT_PATTERN,
            replacement='__version__ = "{}"',
        ),
    ]


def normalize_version(raw: str) -> str:
    value = raw.strip()
    if value[:1] in ("v", "V"):
        value = value[1:]
    return value


def read_version(target: Target) -> str | None:
    if not target.path.exists():
        return None
    match = target.pattern.search(target.path.read_text(encoding="utf-8"))
    return match.group(1) if match else None


def with_version(target: Target, content: str, new_version: str) -> str:
    replacement = target.replacement.format(new_version)
    return target.pattern.sub(replacement, content, count=1)


def cmd_check(root: Path, new_version: str | None) -> int:
    versions: dict[str, str | None] = {}
    for target in targets_for(root):
        if not target.path.exists():
            continue
        version = read_version(target)
        versions[target.label] = version
        display = version if version is not None else "<missing version>"
        print(f"{target.label}: {display}")

    if not versions:
        print("No release files found.", file=sys.stderr)
        return 1

    baseline = versions.get("pyproject.toml")
    ok = baseline is not None
    for version in versions.values():
        if version is None:
            ok = False
        elif baseline is not None and version != baseline:
            ok = False
        if new_version is not None and version != new_version:
            ok = False

    if not ok:
        print("Version mismatch detected.", file=sys.stderr)
        return 1
    return 0


def cmd_dry_run(root: Path, new_version: str) -> int:
    changed = False
    for target in targets_for(root):
        if not target.path.exists():
            continue
        old = target.path.read_text(encoding="utf-8")
        new = with_version(target, old, new_version)
        if new == old:
            continue
        changed = True
        diff = difflib.unified_diff(
            old.splitlines(keepends=True),
            new.splitlines(keepends=True),
            fromfile=str(target.path),
            tofile=str(target.path),
        )
        sys.stdout.writelines(diff)
    if not changed:
        print(f"No changes needed (already at {new_version}).")
    return 0


def cmd_apply(root: Path, new_version: str) -> int:
    for target in targets_for(root):
        if not target.path.exists():
            continue
        old = target.path.read_text(encoding="utf-8")
        new = with_version(target, old, new_version)
        if new != old:
            target.path.write_text(new, encoding="utf-8")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_version", nargs="?", help="New version, e.g. 1.7.89 or v1.7.89.")
    parser.add_argument("--dry-run", action="store_true", help="Print diffs without writing files.")
    parser.add_argument("--check", action="store_true", help="Verify versions are consistent; never writes.")
    parser.add_argument("--root", default=".", help="Project root to inspect (default: .).")
    args = parser.parse_args(argv)

    root = Path(args.root)

    new_version: str | None = None
    if args.new_version is not None:
        candidate = normalize_version(args.new_version)
        try:
            Version(candidate)
        except InvalidVersion:
            print(f"Invalid version: {args.new_version}", file=sys.stderr)
            return 1
        new_version = candidate

    if args.check:
        return cmd_check(root, new_version)

    if new_version is None:
        print("A new version is required unless --check is used.", file=sys.stderr)
        return 1

    if args.dry_run:
        return cmd_dry_run(root, new_version)

    return cmd_apply(root, new_version)


if __name__ == "__main__":
    sys.exit(main())
