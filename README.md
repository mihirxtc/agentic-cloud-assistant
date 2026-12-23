# Agentic Cloud Assistant

Security-hardened web dashboard and MCP server for AWS posture assessment, compliance tracking, FinOps visibility, RAG-backed security Q&A, and human-approved remediation.

## Capabilities

- **Scan 11 AWS services (20 deterministic rules):** EC2, S3, IAM (incl. root MFA, password policy, stale keys), Security Groups (full port-range & IPv4/IPv6 detection), VPC, EBS, RDS & Aurora (instances, DB snapshots, cluster snapshots), CloudTrail (multi-region + management event selectors), KMS (CMK rotation), Lambda (public resource policies + deprecated runtimes), and EKS (unrestricted public API endpoints), with strict `complete` / `partial` / `failed` coverage semantics.
- **Compliance & Finding Lifecycle:** Maps all 20 built-in rules to **CIS AWS Foundations Benchmark v3.0** and **SOC 2 Trust Services Criteria** with fail-closed `pass` / `fail` / `unknown` / `not_applicable` rollups, durable content-addressed `finding_id`s, and operator acknowledgement/suppression with reason & expiry.
- **Multi-Region & Multi-Account Posture Trends:** Onboard cross-account `sts:AssumeRole` targets (mandatory `ExternalId`, separate read/write roles), run opt-in lease-locked scheduled scans or on-demand multi-region posture scans, receive HMAC-signed Slack/generic webhook alerts, and track check-score & severity trajectories over time.
- **FinOps Cost Intelligence:** UTC month-to-date and completed-month billing, optional AWS Budgets and Cost Explorer forecast (explicitly marked estimated), `SERVICE`/`REGION`/`USAGE_TYPE`/`TAG` breakdowns, and deterministic idle-resource signals.
- **Guarded Remediation & Evidence Export:** 8 deterministic, policy-validated playbooks (`sg_revoke_public_ingress`, `sg_restrict_to_admin_cidrs`, `s3_harden_bucket`, `vpc_create_private_network`, `sg_create_restricted_terraform`, `kms_enable_key_rotation`, `ebs_enable_default_encryption`, `rds_create_private_network`) + isolated non-root Docker Terraform runner, transactional SHA-256 `approval_digest`, optional two-person approval, target-specific `verify_remediation(execution_id)`, and redacted Markdown/JSON evidence reports.
- **Enterprise Auth & RAG Knowledge Base:** Multi-user PBKDF2-SHA256 RBAC (`viewer` / `operator` / `approver` / `admin`) + optional self-hosted OIDC/SSO (PKCE `S256` + JWKS), plus local ChromaDB RAG (`all-MiniLM-L6-v2`, `pypdf`, prefiltered queries, atomic replacement, and prompt-injection delimiting).

## Architecture

```text
Browser (React + Vite) ──► Nginx / Caddy HTTPS ──► FastAPI + FastMCP (/mcp/)
                                                        │
                            ┌───────────────────────────┼───────────────────────────┐
                            ▼                           ▼                           ▼
                     Job Worker &                SQLite (Schema v8) +         AWS STS / Services
                     Scheduler                   ChromaDB (RAG)               & LLM Providers
                            │
                            ▼
                Isolated Terraform Runner ──► Non-Root Disposable Job Container ──► AWS
```

- **Frontend:** React + Vite 8 (lazy-loaded panels, Recharts dashboards)
- **Backend:** FastAPI, FastMCP (`/mcp/`), SQLite schema v8 (`app_data`), embedded ChromaDB (`chroma_data`)
- **Execution:** Separate background `job-worker`; Terraform plans/applies run exclusively inside locked-down, read-only, non-root Docker job containers (`runner/policy.py` allowlist + one-shot ledger).
- **LLM Providers:** Groq, Anthropic, or local Ollama.

See [docs/architecture.md](docs/architecture.md) for current Mermaid diagrams and `aca-diagrams/` for exported architecture diagrams.

## Prerequisites

- Python 3.11+ (`uv` recommended for local dev) & Node 22.12+
- Docker Engine 26+ (for containerized deployment and isolated Terraform runner)
- AWS credentials (IAM role, profile, or temporary STS session credentials)
- API key for Groq or Anthropic, or a local Ollama instance

## Quick Start

### 1. Environment Setup

```bash
cp backend/.env.example backend/.env
```

Configure AWS and LLM credentials in `backend/.env`, then generate an operator password hash:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r backend/requirements.txt
(cd backend && python -m services.auth hash-password)
```

Set `ACA_OPERATOR_USERNAME` and `ACA_OPERATOR_PASSWORD_HASH` in `backend/.env`.

### 2. Run with Docker (Recommended)

```bash
cp backend/runner/config.example.json backend/runner/config.json
# Review resource_policy in config.json (e.g., allowed_amis, admin_cidrs, authorized_targets)

docker compose --profile build build terraform-job
docker compose build terraform-runner
docker compose --profile setup run --rm runner-token-init
export ACA_JOB_IMAGE="$(docker image inspect aca-terraform-job:step7 --format '{{.Id}}')"
docker compose up --build
```

Access the dashboard at `http://localhost` (or use `docker-compose.https.example.yml` for Caddy TLS termination).

### 3. Local Development

Requires `uv` and Node 22.12+:

```bash
./scripts/setup.sh
./scripts/dev.sh
```

Starts the API, background `job-worker`, and Vite frontend at `http://localhost:5173`. Run `./scripts/dev.sh --check` for preflight validation. See [run_instructions.md](run_instructions.md) and [docs/operations.md](docs/operations.md) for local Terraform runner setup.

## MCP Integration

- **HTTP:** Connect to `http://localhost:8000/mcp` with `Authorization: Bearer <token>` (generate via `python -m services.auth generate-token`, store the digest in `ACA_MCP_TOKEN_SHA256`, and scope its RBAC role with `ACA_MCP_TOKEN_ROLE`).
- **stdio:** Run `python backend/mcp_server.py --stdio` (see `claude_desktop_config_example.json`).

## Key Configuration

See `backend/.env.example` for all options:

- **LLM:** `GROQ_API_KEY`, `GROQ_MODEL`, `ANTHROPIC_API_KEY`, `OLLAMA_BASE_URL`
- **AWS:** `AWS_DEFAULT_REGION`, `ACA_AWS_ACCOUNT_ID` (single-account pin; cross-account roles are managed via Settings / `/aws/accounts`)
- **Auth & RBAC:** `ACA_OPERATOR_USERNAME`, `ACA_OPERATOR_PASSWORD_HASH`, `ACA_REQUIRE_DISTINCT_APPROVER`, `ACA_OIDC_*`, `ACA_ALLOWED_ORIGINS`, `ACA_COOKIE_SECURE`, `ACA_MCP_TOKEN_SHA256`, `ACA_MCP_TOKEN_ROLE`
- **Automation:** `ACA_SCHEDULER_ENABLED`, `ACA_WEBHOOK_URL`, `ACA_WEBHOOK_SECRET`, `ACA_JOB_RETENTION_DAYS`
- **Terraform Remote State:** `TF_STATE_BUCKET`, `TF_STATE_REGION`

## Testing & CI/CD

```bash
(cd backend && ../.venv/bin/python -m pytest -q)
.venv/bin/python -m unittest discover -s scripts/tests -v
(cd frontend && npm run lint && npm test && npm run build)
```

All default unit tests run offline without AWS or LLM calls. GitHub Actions ([.github/workflows/checks.yml](.github/workflows/checks.yml)) runs backend, frontend, Chromium Playwright E2E, real ChromaDB, and Docker runner isolation checks on every push/PR; [.github/workflows/release.yml](.github/workflows/release.yml) builds signed/pinned GHCR images with SPDX SBOMs and `SHA256SUMS.txt` on `v*.*.*` tags.

## Project Structure

```text
backend/
  main.py, http_app.py       FastAPI entry point & RBAC-enforced REST routes
  mcp_server.py              FastMCP server (HTTP / stdio) & tool definitions
  services/                  AWS scanners, compliance, posture trends, playbooks, FinOps, auth/OIDC/RBAC, jobs, scheduler, webhooks, evidence reports
  rag/                       ChromaDB knowledge base, retrieval & evaluation
  runner/                    Isolated Terraform broker, HCL/plan policy & job container
  tests/                     Offline pytest suite & browser rehearsal runtime
frontend/
  src/                       React dashboard (lazy-loaded panels, Recharts, auth/RBAC)
  tests/ & e2e/              Node unit tests & Playwright Chromium E2E specs
docs/
  architecture.md            Up-to-date Mermaid architecture & trust boundary diagrams
  operations.md              Operations, backups, rotation & recovery reference
  sandbox-acceptance.md      Controlled disposable-sandbox AWS acceptance plan (P0.3)
  release-checklist.md       Clean-host release rehearsal & v1.0.0 checklist (P1.4)
```

## Security & Operations

- **Human-in-the-loop:** All infrastructure mutations require explicit review, SHA-256 `approval_digest`, target locks, and pre-dispatch drift verification. Failed/uncertain runs never auto-retry.
- **Data Persistence:** Back up all five Docker volumes (`app_data`, `chroma_data`, `terraform_workdirs`, `runner_control`, `runner_credentials`) while writers are stopped. Never run `docker compose down -v` in production.

Read [docs/operations.md](docs/operations.md) for backup/restore, interrupted-action reconciliation, credential rotation, and production deployment validation (`python -m services.deploy_check --mode production`).
