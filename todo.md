# Agentic Cloud Assistant — Complete Development Roadmap & Prompt Guide

> **Current Baseline (from `status.md`, `to_improve.md`, `docs/operations.md` — updated 30 Dec 2026):**
> - **Implemented (Steps 1–9 + P0.1/P0.2/P0.4/P1.1/P1.2/P1.3 + Phases 0–4 + Phase 5.1–5.2 + Phase 6.1–6.2, including PR #26 / PR #27 review fixes):** Locked Python 3.11 / Node 22 dependencies (0 CVEs in `requirements-test.txt` / `requirements-runner.txt` / `frontend/package-lock.json`, `PyPDF2` migrated to `pypdf 7.3.0`, live `P0.4` verified end-to-end with `all-MiniLM-L6-v2` + `chromadb 1.5.9` + local Ollama `qwen3.5:4b`), shared FastAPI + FastMCP 3.4.13 HTTP app, SQLite schema v8 (`aws_accounts` + `scheduled_jobs` + `notification_deliveries` + `users` + `audit_events` + `oidc_states` + `finding_states` + audit/locks/jobs) + Chroma persistence, multi-user PBKDF2-SHA256 & optional OIDC/SSO (PKCE S256 + JWKS) auth + RBAC (`viewer`/`operator`/`approver`/`admin`) + optional two-person approval (`ACA_REQUIRE_DISTINCT_APPROVER`) + CSRF + sessions + role-scoped MCP bearer token, frozen STS AWS identity + cross-account `sts:AssumeRole` registry (`ExternalId`, separate read/write roles, per-request `expected_account_id` verification), opt-in lease-locked scheduled read-only scan/cost jobs & HMAC-signed webhook alerts (Slack/generic), **13 AWS read-only scanners** (EC2, S3 including encryption/versioning, IAM + password policy/root MFA/stale keys, SG, VPC, EBS, RDS instances/snapshots + Aurora cluster snapshots, CloudTrail + event selectors, KMS, Lambda including alias/version Function URLs via `lambda:ListFunctionUrlConfigs`, EKS, Secrets Manager metadata-only, GuardDuty) with **28 deterministic rules**, CIS AWS v3.0 / SOC 2 compliance mapping for all 28 rules (`S3_BUCKET_VERSIONING_DISABLED` → SOC 2 `A1.2` only; CIS `2.1.2` is MFA Delete), complete/partial/failed scan coverage, stable content-addressed finding IDs (`fnd_<sha256[:16]>`) + operator acknowledgement/suppression lifecycle, **13 deterministic policy-compliant remediation playbooks** (`sg_revoke_public_ingress`, `sg_restrict_to_admin_cidrs`, `s3_harden_bucket`, `vpc_create_private_network`, `sg_create_restricted_terraform`, `kms_enable_key_rotation`, `ebs_enable_default_encryption`, `rds_create_private_network`, `rds_make_snapshot_private`, `lambda_revoke_public_policy`, `eks_restrict_public_endpoint`, `iam_enforce_password_policy`, `iam_deactivate_stale_key`) + target-specific post-fix verification (`verify_remediation(execution_id)`), FinOps AWS Budgets + `GetCostForecast` + `SERVICE`/`REGION`/`USAGE_TYPE`/`TAG` breakdowns + deterministic idle-resource signals, transactional digest-bound approvals + idempotency + separate destroy plans, isolated non-root Docker Terraform runner with strict HCL/resource policy, persistent background jobs + separate worker + reconciliation, prefiltered RAG + lock/journaled doc replacement + unified untrusted-knowledge prompt-injection delimiting + 22-case eval + modernized RAG suites, structured LLM timeout/empty/unavailable error preservation, scoped check scoring + UTC MTD/completed-month billing, five-volume Docker Compose restore verification, centralized log redaction, bounded job-result retention, deployment config validator + `/ready/alerts` + Caddy HTTPS overlay, cross-platform macOS/Linux launcher, Vite bundle splitting + MCP timeouts, redacted before/after workflow evidence report export (`GET /reports/evidence`, `export_evidence_report`, CLI & UI), SARIF 2.1.0 / CSV / compliance audit exports with NIST SP 800-53 Rev. 5 and PCI-DSS v4.0 mappings, default pytest registration of Phase 5.1/5.2/6.1/6.2/6.3 suites in `backend/pytest.ini`, and `P1.4` release checklist/notes (`docs/release-checklist.md`).
> - **Remaining v1 release gates:** Live sandbox AWS acceptance (`P0.3`, spec in `docs/sandbox-acceptance.md`) and clean-host release rehearsal + v1.0.0 tagging (`P1.4`, checklist in `docs/release-checklist.md`).
> - **Post-v1 roadmap:** Phases 3, 4, 5.1–5.2 and 6.1–6.3 are complete. Remaining backlog: Phase 5.3 (multi-region/multi-account posture trends) and Phase 5.4 (CI/CD release automation, Playwright E2E, README/diagram refresh).

---

## How to Use This File

Each phase below contains concrete **tasks** and a ready-to-paste **Prompt** tailored to this codebase. Phases 0–4, 5.1–5.2 and 6.1–6.3 are implemented. Remaining work is the v1 release gates (`P0.3`, `P1.4`) and the unchecked Phase 5.3 / 5.4 items.

**Project Guardrails (keep in every session):**
- Never bypass authentication, approval digests, target locks, runner ledger checks, or Terraform resource policy.
- Never run live AWS mutations or Terraform applies automatically—offline mocked tests first; live runs only in an isolated sandbox account after explicit operator confirmation.
- Verify changes with backend (`python -m pytest`) and frontend (`npm run lint && npm test && npm run build`) checks after every milestone.

---

## Phase 0 — Local Setup & macOS Developer Experience (Immediate)

### 0.1 Make `scripts/dev.sh` & Local Docs Cross-Platform (macOS + Linux)
- **Why:** `scripts/dev.sh` currently requires Linux `setsid`, `flock`, and `xdg-open`, which fail on a default macOS machine, and `run_instructions.md` references Linux-only paths/commands.
- **Files:** `scripts/dev.sh`, `scripts/dev_support.py`, `scripts/tests/test_dev_scripts.py`, `run_instructions.md`, `docs/operations.md`
- **Prompt:**
  > Inspect `scripts/dev.sh`, `scripts/dev_support.py`, `scripts/tests/test_dev_scripts.py`, and `run_instructions.md`. Update `scripts/dev.sh` so it runs cleanly on both macOS and Linux without requiring Linux-only `util-linux` (`setsid`, `flock`, `xdg-open`) while preserving strict port checks, single-instance locking, owned process-group cleanup on `Ctrl+C`, private `.dev/logs/`, and existing CLI flags (`--check`, `--no-browser`, `--api-port`, `--port`). For example, move process-group launch/locking helpers into `scripts/dev_support.py` using Python stdlib (`fcntl.flock`, `os.setsid`, `webbrowser` / `open` / `xdg-open`). Add/update tests in `scripts/tests/test_dev_scripts.py`, update `run_instructions.md` for macOS + Linux, and verify with `bash -n scripts/setup.sh scripts/dev.sh` and `python -m unittest discover -s scripts/tests -v`.

### 0.2 Provision Local Environment & Verify Baseline Checks
- **Why:** Fresh checkout lacks `.venv`, `frontend/node_modules`, and `backend/.env`.
- **Files:** `backend/.env` (local, untracked), `.venv/` (local, untracked)
- **Prompt:**
  > Check whether `uv`, Node 22.12+, `.venv`, `frontend/node_modules`, and `backend/.env` are configured in this workspace. Guide me or run non-destructive preflight checks (`./scripts/dev.sh --check` if configured), and run the full offline backend (`cd backend && ../.venv/bin/python -m pytest`) and frontend (`cd frontend && npm run lint && npm test && npm run build`) suites to confirm a green baseline before making feature changes.

---

## Phase 1 — Step 10: Integration Coverage, Redaction, Retention & Sandbox Acceptance

### 1.1 Repair & Modernize Legacy RAG Tests and Benchmark Script
- **Why:** `backend/tests/test_rag_functional.py`, `backend/tests/test_rag_integration.py`, and `backend/benchmark.py` target obsolete pre-Step-2/Step-3 routes (`/rag/documents`, `/rag/query`, `/scan`, `/security`, `/cost`, `/chat`), hit the live KB singleton, and ignore authentication or HTTP error codes.
- **Files:** `backend/tests/test_rag_functional.py`, `backend/tests/test_rag_integration.py`, `backend/benchmark.py`, `backend/pytest.ini`
- **Prompt:**
  > Inspect `backend/tests/test_rag_functional.py`, `backend/tests/test_rag_integration.py`, `backend/benchmark.py`, `backend/http_app.py`, `backend/mcp_server.py`, and `backend/pytest.ini`. Update these legacy suites and benchmark script so they:
  > 1. Never touch the live operator Chroma directory (use `tmp_path` / isolated `SecurityKnowledgeBase`).
  > 2. Authenticate via `/auth/login` (session + CSRF) or bearer token, and exercise current `/mcp`, `/tools/*`, `/rag/documents/upload`, and `/jobs/{job_id}` interfaces.
  > 3. Validate HTTP status codes and response payloads in `benchmark.py` rather than counting error responses as successful timings.
  > Keep model-download tests clearly marked/optional so default offline CI stays fast and green. Verify with `pytest`.

### 1.2 Mocked End-to-End Workflow & Reconciliation Integration Suite
- **Why:** Step 10 requires exercising the full `login → AWS identity → scan job → security assessment → remediation proposal → digest-bound approval → worker/runner apply → rescan` and interrupted-job reconciliation lifecycle end to end.
- **Files:** `backend/tests/test_e2e_workflow.py` (new), `backend/services/jobs.py`, `backend/services/job_worker.py`, `backend/services/action_service.py`
- **Prompt:**
  > Read `backend/http_app.py`, `backend/mcp_server.py`, `backend/services/jobs.py`, `backend/services/job_worker.py`, `backend/services/action_service.py`, `backend/services/reconciliation.py`, and existing fixtures in `backend/tests/conftest.py`. Build a comprehensive mocked end-to-end integration test suite (`backend/tests/test_e2e_workflow.py`) running against the real FastAPI app + real SQLite database + real job worker loop (with mocked boto3 STS/EC2/S3/IAM/CE and fake runner transport) covering:
  > 1. Browser login + CSRF + AWS identity verification + full scan job + security assessment + health score.
  > 2. Agent/Terraform proposal → digest-bound approval → job claim → runner apply → follow-up rescan.
  > 3. Direct SG revocation proposal → drift detection vs. clean approval → execution.
  > 4. Separately approved destroy plan (`rollback_execution`).
  > 5. Worker crash / expired lease → `reconciliation_required` → read-only `inspect_interrupted_action` → `reconcile_action` with matching evidence digest.
  > Run outside sandbox if needed for TestClient and ensure all tests pass cleanly.

### 1.3 Structured Logging & Secret/PII Redaction
- **Why:** Step 10 explicitly calls out log redaction; currently backend modules mix `print()` and minimal `logging`, `DEBUG=true` is set in `.env.example` without structured redaction filters, and error/audit logs need guaranteed scrubbing of credentials, bearer tokens, session cookies, and API keys.
- **Files:** `backend/services/logging_config.py` (new), `backend/http_app.py`, `backend/mcp_server.py`, `backend/services/job_worker.py`, `backend/runner/broker.py`, `backend/.env.example`
- **Prompt:**
  > Inspect logging and `print()` usage across `backend/http_app.py`, `backend/mcp_server.py`, `backend/services/`, and `backend/runner/`. Design and implement centralized structured logging with a redaction filter (`backend/services/logging_config.py`) that:
  > 1. Redacts AWS access keys (`AKIA...`, `ASIA...`), secret keys, session tokens, `GROQ_API_KEY`, `ANTHROPIC_API_KEY`, bearer tokens, session/CSRF tokens, and password hashes from log records and exception traces.
  > 2. Emits consistent correlation fields (`request_id`, `job_id`, `execution_id`, `account_id`, `actor`) without logging raw sensitive HCL/inventory secrets.
  > 3. Respects `DEBUG` cleanly in `http_app.py` (default safe non-debug in production).
  > Add unit tests verifying secrets never appear in captured logs even when errors occur during AWS, LLM, auth, or runner calls.

### 1.4 Automated Job-Result Retention & SQLite Size Management
- **Why:** `status.md` and `docs/operations.md` note that completed job results can store raw AWS inventory and LLM output and currently have no automated retention/pruning.
- **Files:** `backend/services/storage.py`, `backend/services/jobs.py`, `backend/services/job_worker.py`, `backend/.env.example`, `docs/operations.md`
- **Prompt:**
  > Inspect `backend/services/storage.py`, `backend/services/jobs.py`, and `backend/services/job_worker.py`. Implement configurable retention for completed read-only job payloads (e.g., `ACA_JOB_RETENTION_DAYS`, `ACA_MAX_STORED_JOBS`) that:
  > 1. Prunes or scrubs stale `result` blobs from completed/cancelled/interrupted read jobs older than the retention window while **never** deleting active jobs, awaiting/uncertain actions, target locks, approval digests, or audit transition events.
  > 2. Runs safely and idempotently on a periodic worker maintenance hook or explicit CLI command (`python -m services.jobs prune`).
  > 3. Adds thorough tests in `backend/tests/test_jobs.py` proving locked/uncertain/audit records are preserved while expired read payloads are reclaimed.

### 1.5 Backup/Restore Drill & Controlled Sandbox Validation Runbook
- **Why:** `status.md` notes that full Compose recreation/restart, local `runner.smoke`, manual browser walkthrough, and live sandbox-account acceptance are still unverified.
- **Files:** `docs/operations.md`, `scripts/verify_backup_restore.sh` (optional helper)
- **Prompt:**
  > Review the backup, restore, volume-ownership, and runner sections of `docs/operations.md` and `docker-compose.yml`. Create a concrete, step-by-step operator acceptance checklist (and an offline Compose/volume backup-restore verification script using temporary test volumes, never deleting user data) covering:
  > 1. Building `terraform-job`, `terraform-runner`, `terraform-egress` and running `python -m runner.smoke`.
  > 2. Exercising `app_data`, `chroma_data`, `terraform_workdirs`, `runner_control`, and `runner_credentials` backup → container replacement (`docker compose down` without `-v`, or restore into fresh volumes) → post-restore `/ready` and history verification.
  > 3. Manual browser verification steps and safe single-sandbox-account test plan (read-only scan → cost → RAG → optional disposable S3/SG plan+apply+destroy in an isolated sandbox account only).

---

## Phase 2 — Technical Debt, Runtime & Supply-Chain Hardening

### 2.1 Full Runtime Embedding Stack Smoke Test & Retrieval Evaluation Expansion
- **Why:** CI currently tests HTTP/MCP startup with a stubbed KB (`requirements-test.txt`), leaving the full 173-package `requirements.txt` (PyTorch + `sentence-transformers` + `chromadb` + `PyPDF2`) unverified in automated checks; `rag/evaluate.py` only has a 7-query corpus and does not yet evaluate answer groundedness or prompt-injection resilience.
- **Files:** `.github/workflows/checks.yml`, `backend/rag/evaluation_cases.json`, `backend/rag/evaluate.py`, `backend/rag/rag_service.py`
- **Prompt:**
  > Inspect `backend/rag/rag_service.py`, `backend/rag/knowledge_base.py`, `backend/rag/evaluate.py`, `backend/rag/evaluation_cases.json`, and `.github/workflows/checks.yml`.
  > 1. Add an isolated smoke test (and optional/scheduled CI job) using `backend/requirements.txt` that ingests a real small PDF/text file, queries with resource filters, and verifies `RELEVANCE_THRESHOLD` and replacement recovery end to end.
  > 2. Expand `evaluation_cases.json` to 20+ realistic AWS/Terraform queries (including negative/out-of-scope cases and untrusted-document prompt-injection cases).
  > 3. Add explicit untrusted-context delimiting and citation checks in `rag_service.py` so uploaded document text cannot inject tool-execution instructions into chat/RAG answers.

### 2.2 Frontend Bundle Optimization, Dependency Audit & Browser E2E Tests
- **Why:** `vite build` emits a ~667 kB JS bundle warning, historical npm advisories were noted in `to_improve.md`, and frontend tests currently only cover utility/API units (`frontend/tests/*.test.js`) without real browser rendering tests.
- **Files:** `frontend/vite.config.js`, `frontend/package.json`, `frontend/src/components/Dashboard.jsx`, `frontend/tests/`
- **Prompt:**
  > Inspect `frontend/package.json`, `frontend/vite.config.js`, `frontend/src/components/Dashboard.jsx`, and `frontend/src/components/panels/`.
  > 1. Split heavy panels/charts (e.g., Recharts-based `InfrastructurePanel`, `SecurityPanel`, `CostPanel`, `TerraformPanel`, `KnowledgeBasePanel`) using `React.lazy` + `Suspense` and manual chunking in `vite.config.js` to eliminate the >500 kB bundle size warning.
  > 2. Run `npm audit` and propose/apply safe non-breaking dependency updates (re-running `npm run lint && npm test && npm run build`).
  > 3. Add headless browser E2E smoke tests (e.g., Playwright against mocked backend responses) covering login, AWS identity verification, starting a scan job, reviewing/approving an action, and viewing job recovery states.

### 2.3 Edge Proxy, SSE Streaming & Repo Hygiene
- **Why:** `frontend/nginx.conf` lacks security headers and request rate limiting; `frontend/src/api/mcpClient.js` reads full SSE responses at once without timeouts/cancellation; `backend/scipts/` has a directory typo (`scipts`).
- **Files:** `frontend/nginx.conf`, `frontend/src/api/mcpClient.js`, `backend/scipts/` → `backend/scripts/` (update references in docs)
- **Prompt:**
  > Inspect `frontend/nginx.conf`, `frontend/src/api/mcpClient.js`, and `backend/scipts/terraform_s3_backend_setup.sh`.
  > 1. Add standard security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Content-Security-Policy` compatible with Vite/React styles) and basic auth rate-limiting in `frontend/nginx.conf`.
  > 2. Add `AbortController` timeouts and clean cancellation/error recovery to `frontend/src/api/mcpClient.js`, with unit tests in `frontend/tests/`.
  > 3. Rename `backend/scipts/` to `backend/scripts/` and update any references in `README.md` or `docs/operations.md`.

---

## Phase 3 — AWS Security, Remediation & FinOps Capability Expansion

### 3.1 Expand AWS Scanners, Deterministic Rules & Finding Lifecycle *(Implemented on `phase-3-1-scanners-and-finding-lifecycle`)*
- **Status:** Completed — 8 AWS services (`ec2`, `s3`, `iam`, `security_groups`, `vpc`, `ebs`, `rds`, `cloudtrail`), 14 deterministic rules, stable content-addressed `finding_id`s (`fnd_<sha256[:16]>`), SQLite schema v6 (`finding_states`), HTTP/MCP lifecycle routes, and `SecurityPanel` + `InfrastructurePanel` UI controls.
- **Files:** `backend/services/aws_scanner.py`, `backend/services/security_analyzer.py`, `backend/services/health_score.py`, `backend/services/storage.py`, `frontend/src/components/panels/SecurityPanel.jsx`
- **Prompt:**
  > Inspect `backend/services/aws_scanner.py`, `backend/services/security_analyzer.py`, `backend/services/health_score.py`, and `backend/services/storage.py`.
  > 1. Add read-only scanners and deterministic rules for high-value AWS baselines: IAM password policy & root account MFA, old/unused access keys (>90 days using `get_access_key_last_used`), unencrypted EBS volumes, public RDS instances/snapshots, and multi-region CloudTrail status—preserving strict `complete`/`partial`/`failed` coverage and `null` for unknown permissions.
  > 2. Introduce stable content-addressed finding IDs (based on account/region/rule/resource rather than list index) and a SQLite `finding_states` table supporting operator acknowledgements/suppressions with reason and expiry.
  > 3. Add unit tests for every new rule, permission-denied fallback, and suppression persistence.

### 3.2 Deterministic Remediation Playbooks & Target-Specific Post-Fix Verification *(Implemented on `phase-3-2-remediation-playbooks-and-verification`)*
- **Status:** Completed — 5 deterministic, policy-validated playbooks (`sg_revoke_public_ingress`, `sg_restrict_to_admin_cidrs`, `s3_harden_bucket`, `vpc_create_private_network`, `sg_create_restricted_terraform`), `finding_id`/`resource_id`/`rule`/`playbook_id` linkage on proposals, `sg_restrict` digest-bound transactional execution, target-specific `verify_remediation(execution_id)` (`verified_fixed` / `still_vulnerable` / `verification_incomplete`), and UI controls across `SecurityAgentPanel`, `SecurityPanel`, and `ExecutionHistoryPanel`.
- **Files:** `backend/services/action_service.py`, `backend/services/remediation_playbooks.py` (new), `backend/runner/policy.py`, `frontend/src/components/panels/SecurityAgentPanel.jsx`
- **Prompt:**
  > Inspect `backend/services/action_service.py`, `backend/services/aws_terraform_guard.py`, `backend/runner/policy.py`, and `backend/mcp_server.py`.
  > 1. Build deterministic, parameterized remediation templates (e.g., enforce S3 Public Access Block + AES256 encryption + versioning; restrict SG rule from `0.0.0.0/0` to configured `admin_cidrs` or revoke exact port range) that generate policy-compliant HCL or direct API proposals without relying on LLM syntax generation for common fixes.
  > 2. Link remediation executions to the target `finding_id` / `resource_id`, and implement a target-specific verification step after execution (`verify_remediation(execution_id)`) that re-inspects only that resource and reports `verified_fixed`, `still_vulnerable`, or `verification_incomplete`.
  > 3. Keep all Step 6–8 approval digests, target locks, and runner ownership checks intact.

### 3.3 FinOps Enhancements (Budgets, Tag Attribution & Actionable Cost Signals) *(Implemented on `phase-3-3-finops-enhancements`)*
- **Status:** Completed — optional AWS Budgets status (`budgets:ViewBudget` / `DescribeBudgets`), Cost Explorer `GetCostForecast` (explicitly marked as AWS estimate + prediction interval), `REGION` / `USAGE_TYPE` / cost-allocation `TAG` breakdowns (with untagged spend %), deterministic idle-resource signals (`STOPPED_EC2_WITH_ATTACHED_EBS`, `UNATTACHED_EBS_VOLUME`, `UNATTACHED_SECURITY_GROUP`), MCP tools (`get_aws_budgets_status`, `get_finops_idle_signals`), and updated `CostPanel` UI.
- **Files:** `backend/services/cost_analyzer.py`, `frontend/src/components/panels/CostPanel.jsx`, `frontend/src/utils/cost.js`
- **Prompt:**
  > Inspect `backend/services/cost_analyzer.py`, `frontend/src/components/panels/CostPanel.jsx`, and `frontend/src/utils/cost.js`.
  > 1. Add optional AWS Budgets status (`budgets:ViewBudget` / `DescribeBudgets` with graceful partial/unknown handling when unpermitted) and Cost Explorer `GetCostForecast` (explicitly marked as AWS estimate/confidence interval, never conflated with invoiced spend).
  > 2. Add grouping breakdowns by `USAGE_TYPE` / `REGION` / cost-allocation tags where available, plus deterministic idle-resource signals correlated from existing scan data (stopped EC2 instances with attached EBS, unattached security groups with clear caveats).
  > 3. Update `CostPanel.jsx` and `backend/tests/test_costs.py` preserving existing currency, estimation, and missing-data safety guarantees.

---

## Phase 4 — Production & Multi-Account Evolution (Long-Term)

### 4.1 Multi-User Auth (OIDC/SSO) & Role-Based Access Control (RBAC) *(Implemented on `phase-4-1-rbac-and-oidc`)*
- **Status:** Completed — SQLite schema v7 (`users`, `audit_events`, `oidc_states`, `sessions` role/auth_source), `viewer`/`operator`/`approver`/`admin` RBAC enforced across HTTP routes, `/tools/*`, and `/mcp/` middleware, optional two-person approval (`ACA_REQUIRE_DISTINCT_APPROVER`), optional self-hosted OIDC/SSO (Authorization Code + PKCE S256 + JWKS), admin user/audit REST API & CLI, and RBAC/OIDC frontend UI.
- **Files:** `backend/services/rbac.py`, `backend/services/oidc.py`, `backend/services/auth.py`, `backend/services/storage.py`, `backend/http_app.py`, `frontend/src/contexts/AuthContext.jsx`, `frontend/src/components/UserManagementModal.jsx`
- **Prompt:**
  > Design and implement an incremental upgrade from single-operator login to multi-user RBAC (`viewer`, `operator`, `approver`, `admin`):
  > 1. Add `users` and role-scoped `audit_events` tables (with SQLite schema migration + backup).
  > 2. Enforce route/tool permissions (`viewer` = read-only scans/costs/chat/history; `operator` = create plans/proposals; `approver` = approve/apply/destroy, optionally requiring a different actor than the proposer).
  > 3. Support optional OIDC/SSO login alongside local PBKDF2 accounts for self-hosted deployments.

### 4.2 Cross-Account `AssumeRole` Onboarding & Scheduled Background Scans *(Implemented on `phase-4-2-cross-account-and-schedules`)*
- **Status:** Completed — SQLite schema v8 (`aws_accounts`, `scheduled_jobs`, `notification_deliveries`), cross-account `sts:AssumeRole` with mandatory `ExternalId` and separate `read_role_arn` vs. `write_role_arn`, opt-in lease-locked recurring read-only scans/cost checks in `job_worker.py` (`ACA_SCHEDULER_ENABLED`), HMAC-signed webhook notifications (generic/Slack) on new active HIGH findings and budget/cost anomalies, and Settings UI tabs for account onboarding & schedules.
- **Files:** `backend/services/aws_connection.py`, `backend/services/scheduler.py`, `backend/services/notifications.py`, `backend/services/storage.py`, `backend/services/job_worker.py`, `frontend/src/components/SettingsModal.jsx`
- **Prompt:**
  > Inspect `backend/services/aws_connection.py`, `backend/services/aws_cache.py`, and `backend/services/job_worker.py`.
  > 1. Add an `aws_accounts` registry supporting cross-account `sts:AssumeRole` with `ExternalId`, separate read-only vs. write Role ARNs, and explicit `expected_account_id` verification per request.
  > 2. Add opt-in scheduled read-only scan/cost jobs in `job_worker.py` (with lease locking and configurable cron/interval) and webhook notifications (Slack/email) when new HIGH findings or budget/cost anomalies appear.

---

## Phase 5 — Extended Coverage, Compliance & Multi-Region Posture

### 5.1 Extended AWS Scanners: KMS, Lambda, EKS, Aurora & CloudTrail Event Selectors *(Implemented on `phase-5-1-extended-aws-scanners`)*
- **Status:** Completed — 11 AWS services (`ec2`, `s3`, `iam`, `security_groups`, `vpc`, `ebs`, `rds`, `cloudtrail`, `kms`, `lambda`, `eks`), 20 deterministic rules (`KMS_KEY_ROTATION_DISABLED`, `LAMBDA_PUBLIC_POLICY`, `LAMBDA_RUNTIME_DEPRECATED`, `EKS_PUBLIC_ENDPOINT_UNRESTRICTED`, `RDS_CLUSTER_SNAPSHOT_PUBLIC`, `CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE`), MCP tools (`scan_kms_keys`, `scan_lambda_functions`, `scan_eks_clusters`), RBAC + job-pruning registration, targeted `verify_remediation` support, and `InfrastructurePanel` tiles.
- **Files:** `backend/services/aws_scanner.py`, `backend/services/security_analyzer.py`, `backend/services/scan_coverage.py`, `backend/services/health_score.py`, `backend/services/remediation_playbooks.py`, `backend/mcp_server.py`, `backend/services/rbac.py`, `backend/services/jobs.py`, `backend/docs_generator.py`, `frontend/src/utils/assessment.js`, `frontend/src/components/panels/InfrastructurePanel.jsx`

### 5.2 Compliance Framework Mapping (CIS AWS / SOC2) & Additional Remediation Playbooks *(Implemented on `phase-5-2-compliance-and-playbooks`)*
- **Status:** Completed — deterministic compliance mapping (`backend/services/compliance.py`) covering all 20 rules across CIS AWS Foundations Benchmark v3.0 (`CIS_AWS_3_0`) and SOC 2 Trust Services Criteria (`SOC2`) with strict incomplete-coverage (`unknown` / `not_applicable` / `pass_rate_pct=null`) guards, `get_compliance_mapping` MCP tool, compliance rollups in `scan_coverage.assessment()`, `evidence_report.py` (with dynamic 11-service / 20-rule scope statements), and `SecurityPanel.jsx`, plus 3 additional policy-validated remediation playbooks (`kms_enable_key_rotation`, `ebs_enable_default_encryption`, `rds_create_private_network` with `aws_db_subnet_group` runner policy support).
- **Files:** `backend/services/compliance.py`, `backend/services/scan_coverage.py`, `backend/services/evidence_report.py`, `backend/runner/policy.py`, `backend/services/action_service.py`, `backend/services/reconciliation.py`, `backend/services/remediation_playbooks.py`, `backend/mcp_server.py`, `backend/services/rbac.py`, `backend/docs_generator.py`, `frontend/src/utils/compliance.js`, `frontend/src/api/findings.js`, `frontend/src/components/panels/SecurityPanel.jsx`

### 5.3 Multi-Region & Multi-Account Posture Trends
- **Goal:** Aggregate scan snapshots across multiple AWS regions and onboarded `aws_accounts`, persisting historical health score and finding count trends for time-series dashboard charts.

### 5.4 CI/CD Release Automation, Playwright E2E & README/Diagram Refresh
- **Goal:** Tag-triggered container image builds with SBOMs/digests, automated Playwright browser E2E job in CI, and updated `README.md` + `aca-diagrams/`.

---

## Phase 6 — Deeper Cloud Security Coverage, Guarded Playbooks & Audit Exports

### 6.1 Deeper AWS Scanners: Lambda URLs/Roles, EKS Logging/Encryption, S3 Encryption/Versioning, Secrets Manager & GuardDuty *(Implemented on `phase-6-1-deeper-aws-scanners`)*
- **Status:** Completed — 13 AWS services (+`secrets_manager`, +`guardduty`), 28 deterministic rules (+`S3_BUCKET_UNENCRYPTED`, `S3_BUCKET_VERSIONING_DISABLED`, `LAMBDA_FUNCTION_URL_PUBLIC`, `LAMBDA_EXECUTION_ROLE_OVERPRIVILEGED`, `EKS_AUDIT_LOGGING_DISABLED`, `EKS_SECRETS_NOT_ENCRYPTED`, `SECRETS_MANAGER_ROTATION_DISABLED`, `GUARDDUTY_NOT_ENABLED`), CIS AWS v3.0 / SOC 2 compliance mappings for all 28 rules, MCP tools (`scan_secrets_manager_secrets`, `scan_guardduty_detectors`), RBAC + job-pruning registration, targeted `verify_remediation` support for all 8 new rules, `s3_harden_bucket` playbook matching, and `InfrastructurePanel` + `SecurityPanel` UI updates. Follow-up PR #27 lists Lambda Function URLs on `$LATEST` and aliases via `lambda:ListFunctionUrlConfigs`, and maps `S3_BUCKET_VERSIONING_DISABLED` to SOC 2 `A1.2` only (CIS AWS v3.0.0 `2.1.2` is MFA Delete).
- **Files:** `backend/services/aws_scanner.py`, `backend/services/security_analyzer.py`, `backend/services/scan_coverage.py`, `backend/services/health_score.py`, `backend/services/compliance.py`, `backend/services/remediation_playbooks.py`, `backend/mcp_server.py`, `backend/services/rbac.py`, `backend/services/jobs.py`, `backend/docs_generator.py`, `frontend/src/api/awsIdentity.js`, `frontend/src/utils/assessment.js`, `frontend/src/components/panels/InfrastructurePanel.jsx`, `frontend/src/components/panels/SecurityPanel.jsx`

### 6.2 Expanded Deterministic Remediation Playbooks *(Implemented on `phase-6-2-expanded-playbooks`)*
- **Status:** Completed — added 5 guarded direct-API playbooks (13 total): `rds_make_snapshot_private` (`RDS_SNAPSHOT_PUBLIC` / `RDS_CLUSTER_SNAPSHOT_PUBLIC`), `lambda_revoke_public_policy` (`LAMBDA_PUBLIC_POLICY`), `eks_restrict_public_endpoint` (`EKS_PUBLIC_ENDPOINT_UNRESTRICTED`), `iam_enforce_password_policy` (`IAM_PASSWORD_POLICY_WEAK`), and `iam_deactivate_stale_key` (`IAM_ACCESS_KEY_STALE`), all with review-bound approval digests, target locks, live drift detection, read-only reconciliation inspection, `agent_run` auto-selection, and `SecurityPanel` review buttons. Follow-up PR #26 hardens the EKS playbook for `endpointPrivateAccess` drift, asynchronous `UpdateClusterConfig` polling, and IPv4-only fallback from mixed server `admin_cidrs`.
- **Files:** `backend/services/action_service.py`, `backend/services/reconciliation.py`, `backend/services/remediation_playbooks.py`, `backend/mcp_server.py`, `frontend/src/components/panels/SecurityPanel.jsx`, `backend/tests/test_phase6_2_expanded_playbooks.py`

### 6.3 Audit & SIEM Exports (SARIF / CSV / NIST / PCI-DSS) *(Implemented on `cursor/phase-6-3-audit-exports-b637`)*
- **Status:** Completed — NIST SP 800-53 Rev. 5 and PCI-DSS v4.0 mappings for all 28 rules with documented intentional non-mappings, SARIF 2.1.0 finding export, formula-safe CSV export, structured compliance audit reports, authenticated `/reports/sarif|findings.csv|compliance` routes, MCP tools, and Security panel downloads.
- **Files:** `backend/services/compliance.py`, `backend/services/audit_export.py`, `backend/http_app.py`, `backend/mcp_server.py`, `backend/services/rbac.py`, `backend/docs_generator.py`, `frontend/src/components/panels/SecurityPanel.jsx`, `frontend/src/api/reports.js`, `backend/tests/test_phase6_3_audit_exports.py`
