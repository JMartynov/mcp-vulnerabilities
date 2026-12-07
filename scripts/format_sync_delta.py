#!/usr/bin/env python3
"""Generate human-readable sync delta markdown, commit message and PR body."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

from mcp_vulnerabilities.provenance import (
    MAX_SYNC_DELTA_CHARS,
    extract_staged_vulnerability_delta,
    format_commit_message,
    format_pr_body,
    format_sync_delta_markdown,
    summarize_osv_directory,
)

DEFAULT_SOURCE = "https://github.com/JMartynov/mcp-fingerprints"


def _sha256_of(path: str) -> str:
    p = Path(path)
    if not p.exists():
        return "missing"
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Format MCP vulnerability sync delta.")
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--data-dir", default="data/vulnerabilities")
    parser.add_argument("--version", default=None)
    parser.add_argument("--release", action="store_true")
    parser.add_argument("--fingerprints-delta", default=None)
    parser.add_argument("--release-delta-out", default=None)
    parser.add_argument("--updates-md-out", default=None)
    parser.add_argument("--pr-body-out", default=None)
    parser.add_argument("--commit-msg-out", default=None)
    parser.add_argument(
        "--commit-subject",
        default="chore(sync): automated sync of MCP security advisories [skip ci]",
    )
    parser.add_argument("--trailer", action="append", default=[])
    parser.add_argument("--max-chars", type=int, default=MAX_SYNC_DELTA_CHARS)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    repo_root = Path(args.repo_root)
    data_dir = Path(args.data_dir)
    if not data_dir.is_absolute():
        data_dir = repo_root / data_dir

    delta = extract_staged_vulnerability_delta(
        repo_root=repo_root, data_subdir=args.data_dir
    )
    try:
        summary = summarize_osv_directory(data_dir)
    except Exception:
        summary = None

    sha256s = {
        "vulnerabilities.json.gz": _sha256_of(str(repo_root / "vulnerabilities.json.gz")),
        "dist/osv/all.zip": _sha256_of(str(repo_root / "dist/osv/all.zip")),
        "dist/osv/manifest.json": _sha256_of(str(repo_root / "dist/osv/manifest.json")),
    }

    fingerprints_delta = None
    if args.fingerprints_delta:
        fp = Path(args.fingerprints_delta)
        if fp.exists():
            fingerprints_delta = fp.read_text(encoding="utf-8")

    version = args.version or None
    full_doc_path = f"docs/data/updates/v{version}.md" if version else None

    markdown = format_sync_delta_markdown(
        delta,
        version=version,
        is_release=bool(args.release),
        summary=summary,
        sha256s=sha256s,
        fingerprints_delta=fingerprints_delta,
        source_links=[DEFAULT_SOURCE],
    )

    if args.release_delta_out:
        Path(args.release_delta_out).write_text(markdown, encoding="utf-8")
    if args.updates_md_out:
        updates_path = Path(args.updates_md_out)
        updates_path.parent.mkdir(parents=True, exist_ok=True)
        updates_path.write_text(markdown, encoding="utf-8")
    if args.pr_body_out:
        pr_body = format_pr_body(
            markdown, max_chars=args.max_chars, full_doc_path=full_doc_path
        )
        Path(args.pr_body_out).write_text(pr_body, encoding="utf-8")
    if args.commit_msg_out:
        commit_msg = format_commit_message(
            markdown,
            args.commit_subject,
            trailers=args.trailer,
            max_chars=args.max_chars,
            full_doc_path=full_doc_path,
        )
        Path(args.commit_msg_out).write_text(commit_msg, encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
