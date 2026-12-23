# Agentic Cloud Assistant — Architecture Reference

This document provides the current system architecture, trust boundaries, remediation workflow, and persistence model (through Phase 5.4), complementing the exported diagrams in `aca-diagrams/`.

## 1. High-Level System & Trust Boundaries

```mermaid
flowchart LR
    Browser["Browser (React + Vite 8)"]
    MCPClient["External MCP Client"]
    Proxy["Nginx / Caddy HTTPS Proxy"]

    subgraph AppPlane["Application Plane (Non-Root 10001:10001, Read-Only FS)"]
        API["FastAPI + FastMCP (/mcp/, /tools/*, REST)"]
        Worker["Background Job Worker + Opt-in Scheduler"]
        SQLite[("SQLite Schema v8 (app_data)")]
        Chroma[("ChromaDB + MiniLM (chroma_data)")]
    end

    subgraph ExecPlane["Isolated Terraform Execution Plane"]
        Runner["terraform-runner Broker (Ledger + Policy)"]
        Job["Disposable Non-Root terraform-job Container"]
        Egress["terraform-egress Proxy (Allowlisted AWS APIs)"]
    end

    AWS["AWS STS + 11 Read-Only Services + Scoped Mutations"]
    LLM["LLM Provider (Groq / Anthropic / Ollama)"]
    Webhook["Signed Webhooks (Slack / Generic)"]

    Browser --> Proxy --> API
    MCPClient --> Proxy
    API --> SQLite
    API --> Chroma
    API --> AWS
    API --> LLM
    Worker --> SQLite
    Worker --> AWS
    Worker --> Webhook
    Worker -->|"Shared Token + Manifest"| Runner
    Runner -->|"Subpath Mount + Policy Override"| Job
    Job --> Egress --> AWS
```

## 2. Scan → Compliance → Remediation → Verification Pipeline

```mermaid
sequenceDiagram
    participant Op as Operator / Approver
    participant API as FastAPI + FastMCP
    participant Worker as Job Worker
    participant AWS as AWS (STS-Verified)
    participant Runner as Isolated Terraform Runner

    Op->>API: Trigger Scan / Multi-Region Posture Scan
    API->>Worker: Enqueue durable read-only job
    Worker->>AWS: STS GetCallerIdentity / AssumeRole (read_role_arn)
    Worker->>AWS: Inspect 11 AWS services (strict complete/partial/failed)
    Worker->>Worker: Run 20 deterministic rules + CIS v3.0 / SOC 2 rollups
    Worker-->>API: Persist sanitized snapshot in SQLite scans table

    Op->>API: Propose deterministic playbook (8 playbooks) or Terraform HCL
    API->>Worker: Validate against runner/policy.py + compute SHA-256 approval_digest
    Worker-->>Op: Return awaiting_approval + plan preview + digest

    Op->>API: Approve with exact approval_digest (distinct approver if enabled)
    API->>Worker: Atomically claim target lock & transition awaiting_approval -> applying
    Worker->>AWS: Re-verify STS identity (write_role_arn) & live drift check
    alt Direct API Playbook (SG / KMS / EBS)
        Worker->>AWS: Dispatch exact reviewed API call
    else Terraform Playbook / HCL
        Worker->>Runner: Dispatch one-shot apply with manifest hash
        Runner->>AWS: Run non-root terraform-job container
    end
    Worker-->>Op: Mark complete (or uncertain + locked if response lost)

    Op->>API: verify_remediation(execution_id)
    API->>AWS: Re-inspect only the remediated target resource
    API-->>Op: verified_fixed / still_vulnerable / verification_incomplete
```

## 3. Authentication, RBAC & Cross-Account Boundary

- **Authentication sources:** Local salted PBKDF2-SHA256 users (`users` table or bootstrap env operator), optional self-hosted OIDC/SSO (Authorization Code + PKCE `S256` + asymmetric-only JWKS), and optional role-scoped MCP bearer token (`ACA_MCP_TOKEN_SHA256` + `ACA_MCP_TOKEN_ROLE`).
- **RBAC hierarchy (`backend/services/rbac.py`):** `viewer` < `operator` < `approver` < `admin`, enforced uniformly across direct REST routes, `/tools/*` wrappers, and FastMCP `_RBACMiddleware` (unmapped tools fail closed to `admin`).
- **Two-person approval:** Optional `ACA_REQUIRE_DISTINCT_APPROVER=true` blocks self-approval transactionally inside `ExecutionStore.claim_action()`.
- **Cross-account STS isolation:** Onboarded accounts in `aws_accounts` require a 12-digit `account_id`, mandatory `ExternalId`, and separate `read_role_arn` vs. `write_role_arn`. Read-only accounts fail closed on any mutating operation.

## 4. Persistent Data & Five-Volume Backup Scope

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : holds
    USERS ||--o{ AUDIT_EVENTS : generates
    AWS_ACCOUNTS ||--o{ SCHEDULED_JOBS : scopes
    SCHEDULED_JOBS ||--o{ NOTIFICATION_DELIVERIES : triggers
    SCANS ||--o{ FINDING_STATES : tracks
    SCANS ||--o{ ACTION_REQUESTS : grounds
    ACTION_REQUESTS ||--o| ACTION_LOCKS : reserves
    ACTION_REQUESTS ||--o{ ACTION_EVENTS : audits
    ACTION_REQUESTS ||--o| JOBS : executes_via
```

Back up all **five** Docker volumes together while writers (`backend`, `job-worker`, `terraform-runner`) are stopped:
1. `app_data` — SQLite schema v8 (`aca.sqlite3`)
2. `chroma_data` — persistent ChromaDB vector store + replacement journal
3. `terraform_workdirs` — per-execution Terraform workspaces, saved plans, and lockfiles
4. `runner_control` — one-shot dispatch ledger and ownership metadata
5. `runner_credentials` — shared runner authentication token
