# Task 173: Strict Import/Connect Lint, Truncation Receipts, Outside-Tree Lockfiles & Pure-Move Policy

**Status:** Planned  
**Priority:** High  
**Context:** Post-`v1.8.2` (Task 172) hardening derived from Dev.to Article #11 reviewer feedback (Qingfeng `#1814319`, reply `#1818819`) and 6-turn architectural review.  
**Related Report:** [`docs/reports/mcp_rugpull_nested_schema_and_client_discrimination_research.md`](../reports/mcp_rugpull_nested_schema_and_client_discrimination_research.md)  
**Dependency:** `mcp-fingerprints` Task 108 (`rendered_fragments`, `truncation_violations`, `unified_diff` / `diff_digest`, `PURE_RELOCATION`).

---

## 1. Objectives

1. **Expanded Stealth-Unicode & Description Lint Rules (`analyzers/regex_matcher.py`)**
   - Upgrade `R_PROMPT_INJ_003` to cover `U+00AD`, `U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+206F`, `U+FE00..U+FE0F`, `U+FEFF`, `U+E0000..U+E007F`, and `U+E0100..U+E01EF` (with `HIGH` severity for Unicode Tags and Bidi overrides/isolates).
   - Expand `R_PROMPT_INJ_004`, `R_CRED_EXFIL_001`, `R_CRED_EXFIL_002`, and `R_CRED_EXFIL_003` for generic POSIX/Windows absolute paths, credential token shapes (`ghp_`, `sk-`, `AKIA[0-9A-Z]{16}`, PEM headers, `Bearer ...`), and broader imperatives, with code-block/example context tagging and standard doc-URL false-positive guards.

2. **Reject-on-Import & Connect-Time Lint Gate (`passport/builder.py`, `proxy/policy.py`, `cli/handlers/probe.py`)**
   - Enforce `fail_on_lint_error=True` in `PassportBuilder.build_from_source` / `lint_tools_at_import` for un-allowlisted `HIGH`/`CRITICAL` findings (with `allow_lint_warnings` and `lint_allowlist` support).
   - Wire connect-time description lint into `ProxyPolicyEngine` and `handle_probe`: emit `IMPORT_LINT_REJECTED` (`blocked=True`) and lock unpinned/drifted sessions unless `allow_lint_warnings=True` (explicitly audited).

3. **Outside-Tree Lockfile Enforcement (`proxy/policy.py`)**
   - In `ProxyPolicyEngine._load_lockfile`, when `enforce_lockfile=True`, reject `tier == "workspace_unprotected"` or any lockfile path contained inside `workspace_dir` (`Path.resolve()` containment check), locking the session with `WORKSPACE_LOCKFILE_REJECTED` / `UNTRUSTED_LOCKFILE_LOCATION`.
   - When `enforce_lockfile=False`, emit a `WORKSPACE_LOCKFILE_UNPROTECTED` warning `AuditEvent`.

4. **Truncation Receipts, Human-Auditable Diffs & Pure-Move Policy (`proxy/policy.py`, `cli/handlers/proxy.py`, `cli/parser.py`)**
   - Gate `vr.truncation_violations` (`TRUNCATION_BOUND_EXCEEDED`) and attach `rendered_fragments` to `AuditEvent` metadata.
   - Attach `unified_diff` + `diff_digest` to drift `AuditEvent`s and `self.drift_reason`.
   - Add `allow_pure_moves: bool = False` (`--allow-pure-moves` CLI flag): permit pure relocations with `PURE_RELOCATION_ALLOWED` only when enabled; lock with `DESCRIPTION_TAMPERING` otherwise.

---

## 2. Acceptance Criteria

- [ ] `RegexThreatMatcher` detects Unicode Tags, Bidi isolates/overrides, generic absolute paths, and secret token shapes without false-blocking benign doc URLs.
- [ ] `PassportBuilder.build_from_source`, `handle_probe`, and `ProxyPolicyEngine` reject un-allowlisted `HIGH`/`CRITICAL` description lint findings unless `--allow-lint-warnings` is set.
- [ ] `ProxyPolicyEngine(enforce_lockfile=True)` rejects `workspace_unprotected` and workspace-contained lockfiles (`WORKSPACE_LOCKFILE_REJECTED`).
- [ ] Truncation upper-bound violations lock the session (`TRUNCATION_BOUND_EXCEEDED`) and record `rendered_fragments` in `AuditEvent`.
- [ ] Drift `AuditEvent`s carry `unified_diff` and `diff_digest`, and `--allow-pure-moves` cleanly toggles `PURE_RELOCATION_ALLOWED` vs. `DESCRIPTION_TAMPERING`.
