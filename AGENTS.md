# AGENTS.md — MCP Vulnerabilities (`mcp-vulnerabilities`)

> **Scope**: Operational guide for [`mcp-vulnerabilities`](file:///Users/ivan/Project/3t.tools.intellij/mcp-vulnerabilities) (MIT, Python `>=3.10`, depends on `mcp-fingerprints>=1.6.0`). OSV 1.6.0-compliant MCP vulnerability advisory database, multi-client auditor, AST reachability analyzer, and runtime defense toolkit.

---

## 1. Repository Layout & Specs

- **Package & CLIs**: `mcp-vulnerabilities` (`mcp-vuln` / `mcp-vulnerabilities`, `src/mcp_vulnerabilities/cli.py`, `pyproject.toml`)
- **Dataset & Snapshot**: `data/vulnerabilities/`, `vulnerabilities.json.gz`, `data/mcp_catalog_state.json`
- **Specs & Tasks**: [`docs/SPECIFICATION.md`](file:///Users/ivan/Project/3t.tools.intellij/mcp-vulnerabilities/docs/SPECIFICATION.md) | [`docs/cross_repo_architecture.md`](file:///Users/ivan/Project/3t.tools.intellij/mcp-vulnerabilities/docs/cross_repo_architecture.md) | `docs/tasks/`

---

## 2. Hard Guardrails

- **Research & Doc Finalizer Rules**:
  - **Researcher → ATDD Author Signature Manifest**: Verify target repo ownership before running `aider_bridge.py scope --json`. Run `aider_bridge.py scope --json` synchronously *first* (do not read files in parallel while `scope` runs; never use `rg`, which is not on `PATH`). Always pass `--message` to `aider_bridge.py scope --json` so scope is intent-directed. Scout (Researcher) subagents MUST write a structured `<scratch>/<milestone>_manifest.md` capturing `files`, `line_ranges`, `signatures` (including exact CLI flags/signatures), `test_cmd`, plus `--files`, `--read-files`, and explicit schema/catalog scope — then pass its **file path** (never truncated inline prose) to the ATDD Author or DeepSeek (`--mode medium`). **Manifest-only worker scoping**: `ATDD` / `Coder` / `Docs` workers MUST NOT re-explore files outside the manifest before calling `aider_bridge.py`, and workers MUST cap `read_file` to `<=3` targeted slices. Delegate ATDD test authoring to DeepSeek (`aider_bridge.py dispatch --mode medium`) rather than writing tests directly on Antigravity.
  - **Main-Thread Delegation & Scripted Docs/Releases**: Main thread delegates strictly — no direct multi-file edits, no `aider_bridge.py` invocations, and no manual `<scratch>` manifest/prompt writes (`Researcher` writes manifests; `ATDD Author`/workers write prompts). Docs/Release Finalizers MUST update version bumps, releases, large `TASK_BOARD.md` files, and docs portal indexes with deterministic scripts (e.g., `scripts/release_bump.py`, `scripts/build_docs_portal.py`) — never LLM search/replace (`edit_file` or Aider) across many files. Limit DeepSeek `--mode medium` (`<=3` files, with `--test-cmd` / `--lint-cmd`, and `--lint-cmd` restricted to `.py` targets) to bounded `README.md`/release copy and parity edits instead of manual Gemini `edit_file` loops.
  - **15-Turn Worker Cap, Turn-12 Handoff & Per-Repo Splitting**: Cap any single worker subagent at `<=15` steps (turns) and any Coordinator / Docs / Release agent at `<=10` steps (turns); split multi-repo or multi-milestone board/doc updates into stateless per-repo batches to prevent quadratic Gemini cache-read growth, and split long root sessions per repo/milestone (~60-80 root steps). If a worker reaches turn `12` without completing, write remaining state to `<scratch>/<task>_handoff.md` and return via `send_message` so the caller spawns a fresh worker.
  - **No Polling (`schedule` / `manage_task`)**: Never poll CI, PyPI, or `pytest` with `schedule` or `manage_task("status")`. Run one blocking command (`gh run watch --exit-status`, `timeout ... pytest` with `NotificationTimeoutSeconds`) and wait reactively (0 tool calls if backgrounded).
  - **Model Selection & `flash_lite` / `429` Quota Guardrails**: Use `Model="flash_lite"` for single-command checks/finalizers (`merge-worktree`, `git commit`/`push`, `PyPI`, `wait_ci.sh`, simple `pytest` verification) with an explicit `--cwd` pre-check. Use `Model="inherit"` (on Medium/Low) for multi-step engineering/research subagents. **Never use `Model="flash"` anywhere** — it silently routes to `gemini-4-hydrogen-tiered-high` and must NOT be used. On `429 RESOURCE_EXHAUSTED`, perform a single `180s` backoff then relaunch with `Model="inherit"` (no immediate retry).
  - **Browser File Uploads**: Stage upload files into `<Artifact Directory Path>/browser_sandbox/uploads/<filename>` and delegate via the built-in `browser` subagent.
  - **`GH_TOKEN` for GitHub CLI**: Before any `gh project`, `gh run`, or `gh release` call, run `GH_TOKEN="$(gh auth token --user JMartynov)"` so the token is exported for that shell/session.
- **Hard DeepSeek Gate & Read-Only Verifiers**: Any task with `>2` file edits or lint/doc cleanup MUST use `aider_bridge.py dispatch` (never Antigravity `edit_file` loops). Verifiers and Mergers are strictly read-only and MUST loop back (`TEST_OR_LINT_FAIL` / `ATDD_DEFECT`) instead of patching tests or code directly.
- **Interactive Alignment**: Never dump numbered questions as prose — always invoke `ask_question` 1-by-1, and only for genuine ambiguity (auto-proceed on unambiguous `(Recommended)` mechanical sub-items).
- **No Read-Only `--plan-align` Audits**: Never invoke `aider_bridge.py --plan-align` for read-only repo audits (use Antigravity `research` `Model: "inherit"` subagents or `aider_bridge.py scope`). Use `--plan-align` only when true architectural ambiguity exists.
- **Deterministic Guards & Zero Secrets**: Keep OSV matching, AST reachability, and Sigstore checks deterministic; never fabricate advisories or commit `.env` secrets.

### Specialized Agent Roles & Typed Loop-Back

Bounded retry edges between roles (escalate to Coordinator/human on exhaustion):

| Edge | From → To | Max Retries |
|---|---|---|
| `MANIFEST_GAP` | Coder → Scout | 1 |
| `TEST_SPEC_MISMATCH` | Coder → ATDD | 2 |
| `TEST_OR_LINT_FAIL` | Verifier → Coder | 3 |
| `ATDD_DEFECT` | Verifier → ATDD | 2 |
| `REVIEW_FINDING` | Reviewer → Coder | 2 |
| `CI_FAILURE` | CI → Coder | 2 |

---

## 3. Shared `.env` & DeepSeek Worktree Workflow (`aider_bridge.py`)

Run `aider_bridge.py` from the target repo root and ensure `.env` `DEEPSEEK_API_KEY` is present (bridge falls back to parent repo `.env`, or source `/Users/ivan/Project/3t.tools.intellij/verityredteam/.env`):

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
     - Never pass out-of-repo paths (such as `<scratch>/*.md`) in `--read-files` — use in-repo copies.
     - Always pass `--test-cmd` with `dispatch --mode medium` (auto-enables `--no-questions`). Never pipe `aider_bridge.py` through `| tail` without checking exit status (use `set -o pipefail` or `--tail`).
     - Always pass `--message-file <path>` for multi-line prompts (avoid inline `MSG=$(cat <<'EOF'...)` heredocs).
     - Pass `--allow-large-context` upfront when large specs/files (`>100` KB) are in `--read-files` (`aider_bridge.py` also automatically shields `data/`, `*.json`, `uv.lock`, and unrequested files `>100` KB, and trips `--max-context-kb` before calling DeepSeek).
     - **Interactive Questions & Session Recovery**: On exit `10`, run `aider_bridge.py inspect --task-id "<task_id>" --json`, then `aider_bridge.py reply --task-id "<task_id>" --answer "..."`. Never delete `.aider-sessions/<id>` on `reply` errors; use `inspect --json` + `turn --restore --allow-large-context` to preserve prefix cache.
     - **TTL-gated reuse & wave-packing**: Reuse a subagent via `send_message` ONLY in a tight burst (<3 min since last turn AND <60k-80k context); otherwise spawn fresh from a <=800-token handoff. Launch Specify (Scout+ATDD) -> Coder within <3 min on the same model to hit the shared ~24k system-prefix cache; collapse Scout+ATDD and Verifier+Merger where safe. Cap subagent replies at <=800 tokens (no raw diffs/logs in root). Start a fresh root session after >30-60 min idle breaks or >120k context.
     - **Deterministic CI wait & clean merge (no watcher LLMs)**: Never spawn an LLM agent to poll `gh run view` or PyPI. Run `scripts/wait_ci.sh` (or a compact non-interactive `while ...; sleep 30; done` shell wait) in one blocking command and escalate to an LLM ONLY on failure. Keep Watchers separate from Verifiers (never cap Verifier `run_command` calls during failure investigation). Run clean `merge-worktree`, `cleanup`, and `sweep-worktrees --apply` deterministically; invoke a Merger LLM only on conflict.
     - **DeepSeek `--restore` & preflight**: Cap `--restore` at max 2 turns per `task-id` (abort and re-scope a fresh `dispatch` if not converging); use `aider_bridge.py dispatch --dry-run` for preflight checks.
   - **Worktree Verification & Test/Lint Commands**:
     - Always pass `--test-cmd` and `--lint-cmd` on `dispatch` using `UV_PROJECT_ENVIRONMENT=<main-repo>/.venv uv run --no-sync ...` to avoid broken `.worktrees/*/.venv` environments; never pass non-`.py` files (`.json`, `.md`) to `ruff check --lint-cmd`.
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
   python3 ~/.gemini/config/skills/aider-deepseek/scripts/aider_bridge.py sweep-worktrees --apply
   ```
   Run `sweep-worktrees --apply` after each wave to prune merged clean worktrees; never force-delete dirty/unmerged worktrees.

---

## 4. Verification Gates (matches `.github/workflows/ci.yml`)

```bash
ruff check src/
python -m mcp_vulnerabilities.cli validate --dir data/vulnerabilities
pytest -v tests/
```

- **Release Gate**: Resolve all known in-scope gaps *before* running `release_bump.py`, tagging, or pushing; always explicitly state `git push` branch and tag status in the final summary.
- **Release Version Bump**: Run `uv run python scripts/release_bump.py <new_version>` (`--dry-run` / `--check`) to deterministically update and verify all release version locations.
- **Blocking CI/PyPI Wait**: Run `scripts/wait_ci.sh [--pypi <pkg> <version>] [--run-id ID]` as a single blocking command for HEAD CI runs and PyPI publish verification.
