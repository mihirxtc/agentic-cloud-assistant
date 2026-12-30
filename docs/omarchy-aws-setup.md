# Omarchy Linux — AWS Connection & Full Feature Setup Guide

Step-by-step commands to connect **Agentic Cloud Assistant** to AWS on Omarchy
(Arch-based Linux) and enable every feature: Infrastructure Scan, Security
Assessment, Cost Explorer, AI Chat, RAG Knowledge Base, Evidence Export, Direct
Security Group Revocation, and Isolated Docker Terraform Plan/Apply/Destroy.

> **Safety reminder:** Use a dedicated **disposable sandbox AWS account** with a
> monthly budget cap and least-privilege IAM permissions (see
> [docs/sandbox-acceptance.md](sandbox-acceptance.md)). Never commit
> `backend/.env` or print secret keys, tokens, or password hashes.

---

## 1. Install AWS CLI & Configure AWS Credentials

Run these commands one by one from the repository root
(`/home/mihirxtc/Projects/agentic-cloud-assistant`):

### 1.1 Install AWS CLI v2 on Omarchy

```bash
sudo pacman -S --needed aws-cli-v2
```

### 1.2 Configure your AWS credentials (`~/.aws/credentials`)

```bash
aws configure
```

When prompted, enter:
- **AWS Access Key ID:** your sandbox IAM user's access key (`AKIA...`)
- **AWS Secret Access Key:** your sandbox IAM user's secret key
- **Default region name:** e.g. `us-east-1` or `eu-west-1`
- **Default output format:** `json`

### 1.3 Lock down file permissions & verify STS identity

```bash
chmod 700 ~/.aws && chmod 600 ~/.aws/credentials ~/.aws/config
aws sts get-caller-identity
```

Copy the 12-digit **`Account`** number from the output—you will pin it in
`backend/.env` next so the app refuses to operate against any other account.

---

## 2. Configure `backend/.env` (Account Pin + LLM Provider)

### 2.1 Ensure local Ollama URL uses `localhost` (for `./scripts/dev.sh`)

If `backend/.env` still has `host.docker.internal` from Docker, switch it to
`localhost` so local `./scripts/dev.sh` can reach your local Ollama server:

```bash
sed -i 's|^OLLAMA_BASE_URL=http://host\.docker\.internal:11434|OLLAMA_BASE_URL=http://localhost:11434|' backend/.env
```

### 2.2 Pin your AWS account ID & region in `backend/.env`

Replace `123456789012` and `us-east-1` with your actual sandbox Account ID and
region from Step 1.3:

```bash
nvim backend/.env
```

Add or update these lines inside `backend/.env`:

```env
AWS_DEFAULT_REGION=us-east-1
ACA_AWS_ACCOUNT_ID=123456789012

# Configure at least one LLM provider:
# Option 1 (fast cloud LLM — recommended):
GROQ_API_KEY=gsk_your_key_here
# Option 2 (Anthropic Claude):
# ANTHROPIC_API_KEY=sk-ant-your_key_here
# Option 3 (local Ollama — already running on Omarchy with qwen3.5:4b):
OLLAMA_BASE_URL=http://localhost:11434
```

### 2.3 Enforce private permissions on `backend/.env`

```bash
chmod 600 backend/.env
```

---

## 3. Validate Configuration & Launch the App

### 3.1 Refresh local dependencies (first run or after pulling lockfile updates)

```bash
./scripts/setup.sh
```

### 3.2 Run pre-flight configuration check

```bash
(cd backend && ../.venv/bin/python -m services.deploy_check --mode local)
```

*(Note: `--mode local` checks auth hash, account pin, LLM provider, and origins without printing secrets.)*

### 3.3 Start the local dev stack (API + Job Worker + Vite UI)

```bash
./scripts/dev.sh
```

Open **`http://localhost:5173`** in your browser and sign in as **`admin`**.

### 3.4 Verify AWS & Model in the Web UI

1. Click **`Verify connection`** in the top banner — the top-right badge switches
   from `AWS unverified` to your verified 12-digit account ID and region.
2. Click **`MODEL CONFIG`** (top right) and pick your configured provider
   (**Groq**, **Anthropic**, or **Ollama** → `qwen3.5:4b`).

At this point these features are live:
- **Infrastructure** (`Refresh Scan`) — EC2, S3, IAM, Security Groups, VPCs, EBS, RDS/Aurora, CloudTrail, KMS, Lambda, EKS, Secrets Manager, GuardDuty
- **Security** (`Run Scan`) — 28 deterministic rules, scoped health score, CIS AWS v3.0 / SOC 2 rollups, finding acknowledgement/suppression lifecycle, LLM summary
- **Security Agent / playbooks** — 13 guarded remediation playbooks with digest-bound approval and target-specific `verify_remediation`
- **Cost** (`Load Data`) — UTC month-to-date spend & completed-month comparison
- **Chat** — Natural-language Q&A backed by live AWS context + RAG
- **Knowledge Base (RAG)** — Upload/replace PDFs & text docs, filtered semantic queries
- **Security Agent** — Propose & approve direct Security Group port revocations
- **Execution History** — Export redacted Markdown/JSON evidence reports

---

## 4. Enable Isolated Terraform Plan / Apply / Destroy (Docker Runner)

Terraform never executes directly on your host—it runs inside an isolated,
non-root Docker container (`aca-terraform-job:step7`) controlled by
`terraform-runner`.

### 4.1 Ensure Docker is running and `backend/runner/config.json` exists

```bash
docker info --format '{{.ServerVersion}}'
[ -f backend/runner/config.json ] || { cp backend/runner/config.example.json backend/runner/config.json && chmod 600 backend/runner/config.json; }
```

### 4.2 Build the pinned Terraform job, runner, and egress images

```bash
docker compose --profile build build terraform-job
docker compose build terraform-runner terraform-egress
```

### 4.3 Initialize the private runner shared token volume (once)

```bash
docker compose --profile setup run --rm runner-token-init
```

### 4.4 Start the loopback-only runner sidecar for `./scripts/dev.sh`

```bash
export ACA_JOB_IMAGE="$(docker image inspect aca-terraform-job:step7 --format '{{.Id}}')"
export ACA_DOCKER_GID="$(stat -c '%g' /var/run/docker.sock)"
docker compose -f docker-compose.yml -f docker-compose.runner-dev.yml up -d terraform-egress terraform-runner
```

### 4.5 Sync the runner token privately to `.dev/runner-token` (never prints the token)

```bash
mkdir -p .dev && chmod 700 .dev
VOLUME_NAME="$(docker volume ls --format '{{.Name}}' | grep 'runner_credentials$' | head -n 1)"
(umask 077 && docker run --rm --user 10001:10001 -v "${VOLUME_NAME}:/credentials:ro" alpine cat /credentials/token > .dev/runner-token)
chmod 600 .dev/runner-token
```

### 4.6 Point `backend/.env` at the loopback runner & restart `./scripts/dev.sh`

Add these two lines to `backend/.env` (if not already present):

```bash
grep -q '^ACA_RUNNER_URL=' backend/.env || echo 'ACA_RUNNER_URL=http://127.0.0.1:8090' >> backend/.env
grep -q '^ACA_RUNNER_TOKEN_FILE=' backend/.env || echo "ACA_RUNNER_TOKEN_FILE=$(pwd)/.dev/runner-token" >> backend/.env
```

Press `Ctrl+C` in `./scripts/dev.sh` and re-run:

```bash
./scripts/dev.sh
```

Verify runner readiness (after logging in, or via `curl` with your session):
- Open the **Terraform** tab in the UI, generate HCL, click **Run Plan**, review the saved plan & `approval_digest`, and approve/reject explicitly.

---

## 5. Alternative: Run Everything in Docker Compose

If you prefer running all services in containers (automatic shared
`runner_credentials` volume, no `.dev/runner-token` copy needed):

```bash
# Use host.docker.internal when backend runs inside Docker and Ollama runs on Omarchy host:
sed -i 's|^OLLAMA_BASE_URL=http://localhost:11434|OLLAMA_BASE_URL=http://host.docker.internal:11434|' backend/.env

export ACA_JOB_IMAGE="$(docker image inspect aca-terraform-job:step7 --format '{{.Id}}')"
export ACA_DOCKER_GID="$(stat -c '%g' /var/run/docker.sock)"
docker compose up -d --build
```

Open **`http://localhost`** (port 80).

*(Remember: if you edit `backend/.env` while using Docker Compose, always apply
changes with `docker compose up -d --force-recreate --no-deps backend job-worker`
rather than `docker compose restart`, because `restart` does not reload
`env_file`.)*

---

## 6. Quick Troubleshooting

- **Forgot `admin` password:**
  ```bash
  (cd backend && ../.venv/bin/python -m services.auth hash-password)
  ```
  Replace `ACA_OPERATOR_PASSWORD_HASH=` in `backend/.env` and restart the backend.
- **Check operational health & alerts:**
  ```bash
  (cd backend && ../.venv/bin/python -m services.alerts check)
  ```
- **Verify local Ollama is running:**
  ```bash
  ollama list
  ```
- **Export a redacted workflow evidence report after any remediation:**
  ```bash
  (cd backend && ../.venv/bin/python -m services.evidence_report --latest --format markdown --output ../evidence-report.md)
  ```
