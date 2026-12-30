# Agent Instructions — Agentic Cloud Assistant

This repository is developed across **two machines** (macOS MacBook and Omarchy Linux laptop) using **Antigravity** and **Codex**. Follow these rules in every session.

## 1. Two-Machine Git Sync & Branching Rules

- **Never commit directly to `main`.** Treat local `main` as a fast-forward mirror of `origin/main`.
- **Verify sync before starting new work:**
  ```bash
  git fetch --prune
  git checkout main
  git pull --ff-only origin main
  git checkout -b <feature-branch>
  ```
- **Continuing work started on the other machine:**
  ```bash
  git fetch --prune
  git checkout <feature-branch>
  git pull --ff-only
  ```
- **Before finishing a session or switching machines:** ensure all work is committed on the feature branch and pushed (`git push -u origin HEAD`). Never leave unpushed commits stranded on one laptop.
- **After merging a PR on GitHub:**
  ```bash
  git checkout main
  git pull --ff-only origin main
  git branch -d <merged-branch>
  ```
- **Remote & Git config invariants (both machines):**
  - Use the SSH remote: `git@github.com:mihirxtc/agentic-cloud-assistant.git` (avoid HTTPS URLs that prompt for password).
  - Keep `git config --global pull.ff only` and `git config --global fetch.prune true`.
  - Use the same GitHub `user.name` and `user.email` on both machines.
- **Machine-local files (never commit):** `backend/.env`, `.venv/`, `frontend/node_modules/`, `backend/data/`, `chroma_db/`, `secrets/`, `backend/runner/config.json`, `.dev/`. After pulling lockfile updates (`requirements*.txt`, `package-lock.json`), rerun `./scripts/setup.sh`.

## 2. Project Safety Guardrails

- Never bypass operator authentication, CSRF protection, approval digests, target locks, runner ledger checks, or Terraform resource policy.
- Never run live AWS mutations or Terraform `apply`/`destroy` automatically. Always use offline mocked tests first; live runs happen only in a disposable sandbox AWS account after explicit operator confirmation (see `docs/sandbox-acceptance.md`).
- Never print, log, or commit secrets, tokens, or password hashes.

## 3. Verification Before Committing

Run the relevant checks after changes:

- **Backend:** `cd backend && ../.venv/bin/python -m pytest -q` (default suite is `backend/pytest.ini`, including Phase 5.1/5.2/6.1/6.2 modules)
- **Launcher / restore scripts:** `.venv/bin/python -m unittest discover -s scripts/tests -v`
- **Frontend:** `cd frontend && npm run lint && npm test && npm run build`
- **Hygiene:** `git diff --check`
