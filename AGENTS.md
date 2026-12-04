# AGENTS.md — MCP Vulnerabilities (`mcp-vulnerabilities`)

> **Scope**: Operational guide for [`mcp-vulnerabilities`](file:///Users/ivan/Project/3t.tools.intellij/mcp-vulnerabilities) (MIT, Python `>=3.10`, depends on `mcp-fingerprints>=1.3.3`). OSV 1.6.0-compliant MCP vulnerability advisory database, multi-client auditor, AST reachability analyzer, and runtime defense toolkit.

---

## 1. Repository Layout & Specs

- **Package & CLIs**: `mcp-vulnerabilities` (`mcp-vuln` / `mcp-vulnerabilities`, `src/mcp_vulnerabilities/cli.py`, `pyproject.toml`)
- **Dataset & Snapshot**: `data/vulnerabilities/`, `vulnerabilities.json.gz`, `data/mcp_catalog_state.json`
- **Specs & Tasks**: [`docs/SPECIFICATION.md`](file:///Users/ivan/Project/3t.tools.intellij/mcp-vulnerabilities/docs/SPECIFICATION.md) | [`docs/cross_repo_architecture.md`](file:///Users/ivan/Project/3t.tools.intellij/mcp-vulnerabilities/docs/cross_repo_architecture.md) | `docs/tasks/`

---

## 2. Hard Guardrails

- **Research & Doc Finalizer Rules**:
  - **Researcher → ATDD Author Signature Manifest**: Run `aider_bridge.py scope --json` synchronously *first* (do not read files in parallel while `scope` runs; never use `rg`, which is not on `PATH`). Researcher subagents MUST write a structured `<scratch>/<milestone>_manifest.md` capturing `--files`, `--read-files`, file paths, exact line ranges, function/class signatures, and explicit schema/catalog scope — then pass its **file path** (never truncated inline prose) to the ATDD Author (or DeepSeek `--mode medium`) so it does not re-read the codebase or loop on duplicate-path `read_file` calls.
  - **Scripted `TASK_BOARD.md` & Docs Portal Automation**: Docs/Release Finalizers MUST update large `TASK_BOARD.md` files and docs portal indexes with deterministic Python/portal scripts — never LLM search/replace (`edit_file` or Aider). Limit DeepSeek `--mode medium` (`<=3` files, with `--test-cmd` / `--lint-cmd`) to `README.md` and release copy; dispatch parity and version-bump edits the same way instead of manual Gemini `edit_file` loops.
  - **25-Turn Subagent Cap & Per-Repo Splitting**: Cap any single subagent at `<=25` turns; split multi-repo or multi-milestone board/doc updates into stateless per-repo batches to prevent quadratic Gemini cache-read growth.
  - **`flash_lite` Guardrails**: Restrict `flash_lite` to single-command mechanical tasks (`merge-worktree`, `pytest` verification) with an explicit `--cwd` pre-check; use `flash` for multi-step DeepSeek engineering or multi-repo work.
- **No Read-Only `--plan-align` Audits**: Never invoke `aider_bridge.py --plan-align` for read-only repo audits (use Antigravity `research` `flash` subagents or `aider_bridge.py scope`). Use `--plan-align` only when true architectural ambiguity exists.
- **Deterministic Guards & Zero Secrets**: Keep OSV matching, AST reachability, and Sigstore checks deterministic; never fabricate advisories or commit `.env` secrets.

---

## 3. Shared `.env` & DeepSeek Worktree Workflow (`aider_bridge.py`)

`DEEPSEEK_API_KEY` lives in `/Users/ivan/Project/3t.tools.intellij/verityredteam/.env`. Source it before invoking `aider_bridge.py`:

```bash
set -a && source /Users/ivan/Project/3t.tools.intellij/verityredteam/.env && set +a
```

**Delegation Modes (`--mode`)**:

- `--mode detailed`: Short, surgical edits (1–3 known files, Release Finalizer doc/parity/version-bump updates, or tasks backed by a Researcher Signature Manifest). Requires explicit `--files`; pair with `--test-cmd` / `--lint-cmd`.
- `--mode medium` *(default for researched milestones)*: Use with explicit `--files` whenever `Researcher` has already identified the target files (auto-enables `--no-questions` when `--test-cmd` is set); also covers standard feature/bugfix tasks (lightweight scope if `--files` omitted).
- `--mode max-delegate`: Reserve for unresearched/greenfield multi-file features/refactors where DeepSeek owns scoping, architecture, and verification (omit `--files` to auto-scope).
- `--mode research`: Read-only analysis or web/codebase search.

1. **Commit Test Contracts First**: Commit failing unit/acceptance tests before `--worktree` so `--read-files` passes preflight (avoids exit `14`).
2. **Pass 1 — Dispatch in Isolated Worktree**:
   ```bash
   python3 ~/.gemini/config/skills/aider-deepseek/scripts/aider_bridge.py dispatch \
     --task-id "<task_id>" --worktree --no-auto-merge --mode detailed \
     --files <explicit_editable_files> \
     --read-files <locked_tests_or_specs> \
     --message-file <contract_file> \
     --lint-cmd "UV_PROJECT_ENVIRONMENT=<main-repo>/.venv uv run --no-sync ruff check src/" \
     --test-cmd "UV_PROJECT_ENVIRONMENT=<main-repo>/.venv uv run --no-sync pytest <test_file>"
   ```
   - **Contract & Context Hygiene**:
     - Always pass `--message-file <path>` for multi-line prompts (avoid inline `MSG=$(cat <<'EOF'...)` heredocs).
     - Pass `--allow-large-context` upfront when large specs/files (`>100` KB) are in `--read-files` (`aider_bridge.py` also automatically shields `data/`, `*.json`, `uv.lock`, and unrequested files `>100` KB, and trips `--max-context-kb` before calling DeepSeek).
     - **Interactive Questions & Session Recovery**: On exit `10`, run `aider_bridge.py inspect --task-id "<task_id>" --json`, then `aider_bridge.py reply --task-id "<task_id>" --answer "..."`. Never delete `.aider-sessions/<id>` on `reply` errors; use `inspect --json` + `turn --restore --allow-large-context` to preserve prefix cache.
   - **Worktree Verification & Test/Lint Commands**:
     - Always pass `--test-cmd` and `--lint-cmd` on `dispatch` using `UV_PROJECT_ENVIRONMENT=<main-repo>/.venv uv run --no-sync ...` to avoid broken `.worktrees/*/.venv` environments.
3. **Pass 2 — Risk-Gated Self-Review (`--restore`)**: Run Pass 2 **only** for high-risk changes (security guards, AST/reachability, proxy/concurrency/locks, breaking API changes, or `>150` LOC); skip on small fixes, scaffolds, and docs when `ruff` + `pytest` pass:
   ```bash
   python3 ~/.gemini/config/skills/aider-deepseek/scripts/aider_bridge.py turn \
     --task-id "<task_id>" --restore --worktree --no-auto-merge \
     --files <explicit_editable_files> \
     --read-files <locked_tests_or_specs> \
     --message "PASS 2 CODE REVIEW: Verify scope adherence, security/AST edge cases, type hints, and zero unrelated edits."
   ```
4. **Locked Merge THEN Cleanup**: Only after all verification gates pass, run:
   ```bash
   python3 ~/.gemini/config/skills/aider-deepseek/scripts/aider_bridge.py merge-worktree --task-id "<task_id>"
   python3 ~/.gemini/config/skills/aider-deepseek/scripts/aider_bridge.py cleanup --task-id "<task_id>"
   ```

---

## 4. Verification Gates (matches `.github/workflows/ci.yml`)

```bash
ruff check src/
python -m mcp_vulnerabilities.cli validate --dir data/vulnerabilities
pytest -v tests/
```
