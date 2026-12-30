# Agentic Cloud Assistant

AI-powered web dashboard and MCP server for AWS infrastructure management.

- **Scan** 13 AWS services (EC2, S3, IAM, security groups, VPC, EBS, RDS/Aurora, CloudTrail, KMS, Lambda, EKS, Secrets Manager, GuardDuty).
- **Assess** security posture with 28 deterministic rules, a check-based health score, and CIS AWS v3.0 / SOC 2 control rollups.
- **Report** month-to-date and historical AWS costs, optional forecasts/budgets, and idle-resource signals.
- **Ask** security questions backed by a RAG knowledge base.
- **Remediate** with 13 guarded playbooks, then apply Terraform changes in isolated containers after human approval.

## Architecture

Browser (React) -> Nginx / Vite -> Backend (FastAPI + FastMCP)
                                        |
                   +--------------------+---------------------+
                   v                    v                     v
              Job Worker          SQLite + Chroma        AWS / LLMs
                   |
                   v
           Terraform Runner -> Isolated Container -> AWS

- **Frontend**: React + Vite
- **Backend**: FastAPI, FastMCP (/mcp/), SQLite (state/jobs), Chroma (RAG)
- **Execution**: Background job worker; Terraform runs exclusively inside locked-down Docker job containers.
- **Providers**: Groq, Anthropic, or Ollama.

See aca-diagrams/ for detailed diagrams.

## Prerequisites

- Python 3.11+ & Node 22+
- Docker Engine 26+
- AWS credentials (env vars, profile, or IAM role)
- API key for Groq or Anthropic, or a local Ollama instance

## Quick Start

### 1. Environment Setup

cp backend/.env.example backend/.env

Configure your AWS and LLM credentials in backend/.env, then generate an operator password hash:

python -m venv .venv && source .venv/bin/activate
pip install -r backend/requirements.txt
(cd backend && python -m services.auth hash-password)

Set ACA_OPERATOR_USERNAME and ACA_OPERATOR_PASSWORD_HASH in backend/.env.

### 2. Run with Docker (Recommended)

cp backend/runner/config.example.json backend/runner/config.json
# Review resource_policy in config.json (e.g., allowed_amis for EC2)

docker compose --profile build build terraform-job
docker compose build terraform-runner
docker compose --profile setup run --rm runner-token-init
export ACA_JOB_IMAGE="$(docker image inspect aca-terraform-job:step7 --format '{{.Id}}')"
docker compose up --build

Access the dashboard at http://localhost.

### 3. Local Development

Requires uv and Node 22.12+:

./scripts/setup.sh
./scripts/dev.sh

Starts the API, worker, and frontend at http://localhost:5173. Run ./scripts/dev.sh --check for preflight validation. See run_instructions.md and docs/operations.md for local Terraform runner setup.

## MCP Integration

- **HTTP**: Connect to http://localhost:8000/mcp with Authorization: Bearer <token> (generate via python -m services.auth generate-token and store the digest in ACA_MCP_TOKEN_SHA256).
- **stdio**: Run python mcp_server.py --stdio (see claude_desktop_config_example.json).

## Configuration

Key variables in backend/.env (see backend/.env.example for all options):

- GROQ_API_KEY, ANTHROPIC_API_KEY, OLLAMA_BASE_URL: LLM provider configuration
- AWS_DEFAULT_REGION, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY: AWS credentials (optional if using profile/role)
- ACA_AWS_ACCOUNT_ID: Restrict operations to a single AWS account ID
- ACA_OPERATOR_USERNAME, ACA_OPERATOR_PASSWORD_HASH: Dashboard authentication
- ACA_ALLOWED_ORIGINS: Allowed CORS origins
- ACA_COOKIE_SECURE: Set true behind HTTPS, false for local HTTP
- ACA_MCP_TOKEN_SHA256: SHA-256 digest for MCP HTTP bearer authentication
- TF_STATE_BUCKET, TF_STATE_REGION: Remote S3 backend for Terraform state

## Testing

(cd backend && python -m pytest)
(cd frontend && npm run lint && npm test && npm run build)

The default backend suite is registered in `backend/pytest.ini`, including the Phase 5.1 / 5.2 / 6.1 / 6.2 scanner, compliance and playbook modules. All unit tests run offline without AWS or LLM calls. For end-to-end browser and Chroma acceptance tests, see docs/operations.md.

## Project Structure

backend/
  main.py, http_app.py   FastAPI entry point
  mcp_server.py          MCP server (HTTP / stdio)
  services/              AWS scanners, security, compliance, playbooks, cost, auth, jobs, Terraform
  rag/                   Knowledge base and retrieval
  runner/                Isolated Terraform runner & job image
  tests/                 Offline test suite
frontend/src/            React dashboard
aca-diagrams/            Architecture diagrams
docs/operations.md       Operations & architecture reference

## Security & Operations

- **Human-in-the-loop**: Infrastructure changes require explicit plan approval before apply. Failed runs never auto-retry.
- **Data Persistence**: Back up Docker volumes before upgrading. Never run docker compose down -v in production.

For full operational details—including backups, AWS account binding, scan limits, and recovery—read docs/operations.md.
