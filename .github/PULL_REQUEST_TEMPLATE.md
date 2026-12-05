## Summary

Describe the change and the advisories or tooling it touches.

## Upstream references

When this PR tracks an upstream issue or PR, document it as a plain
reference line:

```
Upstream reference: owner/repo#123
```

Do **not** use cross-repository `Fixes` / `Closes` / `Resolves` keywords
(e.g. `Fixes owner/repo#123`). They only resolve issues inside the same
repository and can trigger unintended cross-repo automation.

If this PR must ping an upstream maintainer with an `@username` mention,
add the `approved-upstream-ping` label to the pull request before merging.

## Checklist

- [ ] Updated advisories pass `python -m mcp_vulnerabilities.cli validate --dir data/vulnerabilities`
- [ ] Provenance checks pass (`.github/workflows/validate-provenance.yml`)
- [ ] Cross-reference checks pass (`.github/workflows/check-cross-refs.yml`)
- [ ] `pytest -v tests/` is green locally
- [ ] Snapshot/feeds regenerated when `data/vulnerabilities/` changed
- [ ] No cross-repo `Fixes` / `Closes` / `Resolves` keywords in the description or commits
- [ ] Any `@username` mentions are gated behind the `approved-upstream-ping` label
