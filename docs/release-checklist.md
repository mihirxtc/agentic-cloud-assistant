# Clean-Host Release Rehearsal & Release Notes (`P1.4`)

This document defines the final `P1.4` clean-host release gate and the v1.0.0
release-notes template for **Agentic Cloud Assistant** (supporting single-operator
or multi-user RBAC + optional OIDC/SSO, and single-account or cross-account
`sts:AssumeRole` deployments).

> **Pass condition:** A second operator on a clean machine completes every
> rehearsal step below using only published instructions and tagged release
> artifacts—with zero source edits and zero undocumented commands—and records
> the dated run in `status.md` before tagging the release.

---

## 1. Exact Pinned Versions (v1.0.0 Candidate)

| Component | Pinned Version / Source |
| --- | --- |
| Python runtime | `3.11` (`backend/requirements.txt`, `backend/requirements-test.txt`) |
| Node.js runtime | `22.12+` (`frontend/package-lock.json`) |
| Web / MCP framework | `fastapi==0.165.2`, `fastmcp==3.4.13`, `uvicorn==0.55.0` |
| Vector store & embeddings | `chromadb==1.5.9`, `sentence-transformers==6.3.0`, `transformers==5.26.0`, `all-MiniLM-L6-v2` (baked offline via `HF_HUB_OFFLINE=1`) |
| PDF ingestion | `pypdf==7.3.0` |
| Terraform job container | Terraform `1.17.1`, `hashicorp/aws=5.100.0`, `hashicorp/random=3.7.2`, `hashicorp/tls=4.1.0` (`backend/runner/Dockerfile.job`) |
| HTTPS reverse proxy overlay | `caddy:2.10.2-alpine` (`docker-compose.https.example.yml`) |
| Frontend build | React + Vite 8 (`82.78 kB` main bundle, lazy-loaded panels & admin modal, 0 warnings) |

---

## 2. Clean-Host Rehearsal Procedure

Run on a clean Linux/Docker host (or fresh VM) with zero pre-existing
`agentic-cloud-assistant` containers or volumes:

### Step A — Clean Install & Pre-Flight Validation
1. Check out the exact candidate commit and export `ACA_RELEASE_VERSION`:
   ```bash
   export ACA_RELEASE_VERSION=v1.0.0-rc1
   cp backend/.env.example backend/.env && chmod 600 backend/.env
   cp backend/runner/config.example.json backend/runner/config.json && chmod 600 backend/runner/config.json
   ```
2. Generate operator password hash (`python -m services.auth hash-password`),
   configure `ACA_ALLOWED_ORIGINS=https://<domain>`, `ACA_COOKIE_SECURE=true`,
   `DEBUG=false`, `ACA_AWS_ACCOUNT_ID=<12-digit-sandbox-account>`, one LLM
   provider (`GROQ_API_KEY`, `ANTHROPIC_API_KEY`, or `OLLAMA_BASE_URL`), and
   `ACA_DOMAIN=<domain>`.
3. Build pinned images and capture immutable `ACA_JOB_IMAGE`:
   ```bash
   docker compose --profile build build terraform-job
   export ACA_JOB_IMAGE="$(docker image inspect aca-terraform-job:step7 --format '{{.Id}}')"
   docker compose build backend job-worker terraform-runner terraform-egress frontend
   docker compose --profile setup run --rm runner-token-init
   ```
4. Validate configuration before startup (must exit `0` without printing secrets):
   ```bash
   cd backend && python -m services.deploy_check --mode production
   ```
5. Start the stack with the HTTPS overlay:
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.https.example.yml up -d
   ```
6. Verify readiness endpoints return HTTP `200`:
   - `GET /health`, `GET /ready`
   - Authenticated `GET /ready/jobs`, `GET /ready/terraform`, `GET /ready/alerts`

### Step B — End-to-End Operator Workflow (Sandbox Account Only)
1. **Login & session security:** Sign in at `https://<domain>`; confirm
   `HttpOnly` + `Secure` + `SameSite=Strict` cookie and CSRF enforcement.
2. **AWS identity verification:** Verify pinned account ID and region via
   `GET /auth/aws-identity`. Confirm wrong-account and wrong-region requests fail closed.
3. **Complete & partial scan coverage:** Run a full scan (complete coverage,
   check score shown). Run a restricted-permission scan and verify partial
   coverage omits the check score and lists uninspected services.
4. **Proposal & rejection:** Generate a remediation proposal (or direct SG
   revocation) and reject it—confirm zero AWS mutations and audit event recorded.
5. **Digest-bound approval, apply & rescan:** Create a disposable sandbox
   proposal per [docs/sandbox-acceptance.md](sandbox-acceptance.md), approve
   with its exact `approval_digest`, confirm single execution and CloudTrail
   parity, then run a post-change rescan.
6. **Evidence report export (`P1.3`):** Export the workflow report in Markdown
   and JSON via **Execution History** UI and `GET /reports/evidence`; verify
   before/after coverage, approval digest, outcome, and credential/private-CIDR redaction.
7. **Knowledge base & AI resilience (`P0.4`):** Upload a PDF, replace it,
   restart `backend` + `job-worker`, and confirm filtered retrieval still returns
   the replaced document.

### Step C — Backup, Restore & Credential Rotation
1. **Five-volume backup & restore:** Stop writers (`docker compose stop backend job-worker terraform-runner`),
   back up `app_data`, `chroma_data`, `terraform_workdirs`, `runner_control`,
   and `runner_credentials` with `tar --numeric-owner`, encrypt with
   `gpg --symmetric --cipher-algo AES256`, restore into fresh volumes per
   [docs/operations.md](operations.md), and confirm `/ready`, `/auth/session`,
   Chroma queries, and execution history survive.
2. **Record backup timestamp & alert check:** Run `python -m services.alerts record-backup`
   and verify `GET /ready/alerts` reports `status: "ok"`.
3. **Credential rotation:** Rotate the operator password hash, MCP bearer token,
   and runner shared token following the rotation runbook in `docs/operations.md`;
   confirm old tokens/sessions are rejected and new credentials pass `/ready/terraform`.
4. **Clean up sandbox resources:** Run separately approved destroy for any
   sandbox Terraform resources and confirm zero residual billable resources.

### Step D — Tag & Publish
Only after `P0.3`, `P0.4`, and Steps A–C above are recorded with dated results
in `status.md`:
```bash
git checkout main
git pull --ff-only origin main
git tag -a v1.0.0 -m "Agentic Cloud Assistant v1.0.0"
git push origin v1.0.0
```

---

## 3. Release Notes Template (v1.0.0)

### Scope & Supported Resources
- **Target deployment:** Single-operator bootstrap (`ACA_OPERATOR_USERNAME`) or multi-user local PBKDF2 RBAC (`viewer`/`operator`/`approver`/`admin`) + optional self-hosted OIDC/SSO (PKCE `S256` + asymmetric JWKS) + optional two-person approval (`ACA_REQUIRE_DISTINCT_APPROVER=true`); single pinned AWS account (`ACA_AWS_ACCOUNT_ID`) or cross-account `sts:AssumeRole` registry (`aws_accounts` with mandatory `ExternalId` and separate read/write role ARNs).
- **Opt-in scheduled monitoring & alerts:** Recurring read-only `full_aws_scan` and `estimate_costs` schedules in `job_worker.py` (`ACA_SCHEDULER_ENABLED=true`) with lease-locked claiming and optional HMAC-signed webhook notifications (`generic` / `slack`) on new active `HIGH` findings, AWS Budget alerts, and completed-month cost anomalies.
- **Read-only AWS scanners (13 services, 28 deterministic rules, stable finding IDs & lifecycle states):**
  - EC2 instances, Security Groups & EBS volumes (`SSH_PORT_OPEN`, `RDP_PORT_OPEN`, `UNRESTRICTED_ALL_TRAFFIC` across port ranges, protocols, IPv4 `0.0.0.0/0`, IPv6 `::/0`; `EBS_VOLUME_UNENCRYPTED`)
  - S3 buckets (`S3_BUCKET_PUBLIC` inspecting bucket/account Public Access Block, ACL, and policy status; `S3_BUCKET_UNENCRYPTED` inspecting `GetBucketEncryption`; `S3_BUCKET_VERSIONING_DISABLED` inspecting `GetBucketVersioning`; does not perform anonymous object reads)
  - IAM users & account baseline (`IAM_USER_NO_MFA`, `IAM_USER_INACTIVE` for 90+ day console inactivity, `IAM_ACCESS_KEY_STALE` for active keys >90 days unused/unrotated, `IAM_ROOT_NO_MFA`, `IAM_PASSWORD_POLICY_WEAK`)
  - VPCs (`DEFAULT_VPC_IN_USE`)
  - RDS & Aurora (`RDS_INSTANCE_PUBLIC`, `RDS_SNAPSHOT_PUBLIC` for manual DB snapshots, `RDS_CLUSTER_SNAPSHOT_PUBLIC` for manual Aurora DB cluster snapshots)
  - CloudTrail (`CLOUDTRAIL_NOT_MULTI_REGION` inspecting active multi-region trails, `CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE` inspecting legacy and advanced management event selectors)
  - KMS (`KMS_KEY_ROTATION_DISABLED` on enabled customer-managed symmetric `AWS_KMS` keys)
  - Lambda (`LAMBDA_PUBLIC_POLICY` inspecting wildcard resource policies without tenant/network conditions, `LAMBDA_FUNCTION_URL_PUBLIC` inspecting `AuthType=NONE` Function URLs on `$LATEST` and aliases, `LAMBDA_EXECUTION_ROLE_OVERPRIVILEGED` inspecting attached/inline `*:*` administrative execution role policies, `LAMBDA_RUNTIME_DEPRECATED` for EOL managed runtimes)
  - EKS (`EKS_PUBLIC_ENDPOINT_UNRESTRICTED` inspecting `endpointPublicAccess` + `0.0.0.0/0` or `::/0` `publicAccessCidrs`, `EKS_AUDIT_LOGGING_DISABLED` inspecting control-plane `audit` logging, `EKS_SECRETS_NOT_ENCRYPTED` inspecting KMS `encryptionConfig` for `secrets`)
  - Secrets Manager (`SECRETS_MANAGER_ROTATION_DISABLED` inspecting secret metadata rotation status only; never calls `GetSecretValue`)
  - GuardDuty (`GUARDDUTY_NOT_ENABLED` inspecting active enabled detectors in the selected region)
  - Cost Explorer & FinOps (`GetCostAndUsage` UTC month-to-date and completed-month comparison; optional `GetCostForecast` explicitly marked as AWS estimate + prediction interval; optional AWS Budgets via `budgets:ViewBudget`; `SERVICE`/`REGION`/`USAGE_TYPE`/cost-allocation `TAG` breakdowns; deterministic idle-resource signals correlated from EC2/EBS/SG scans with explicit caveats)
  - Durable content-addressed `finding_id`s (`fnd_<sha256[:16]>`) and SQLite `finding_states` supporting operator acknowledgement/suppression with reason and optional expiry.
  - Deterministic compliance framework mapping (`backend/services/compliance.py`, `get_compliance_mapping`) across all 28 rules for **CIS AWS Foundations Benchmark v3.0** (`CIS_AWS_3_0`, 17 controls), **SOC 2 Trust Services Criteria** (`SOC2`: `CC6.1`, `CC6.2`, `CC6.3`, `CC6.6`, `CC6.7`, `CC7.1`, `CC7.2`, `A1.2`), **NIST SP 800-53 Rev. 5** (`NIST_800_53`), and **PCI-DSS v4.0** (`PCI_DSS_4_0`), with strict fail-closed `pass`/`fail`/`unknown`/`not_applicable` control rollups in assessments, UI, and evidence reports. `S3_BUCKET_VERSIONING_DISABLED` maps to SOC 2 `A1.2` and NIST `CP-9`; CIS AWS v3.0.0 `2.1.2` is MFA Delete, not bucket versioning. Intentional PCI-DSS non-mappings are documented in `INTENTIONAL_NON_MAPPINGS`.
- **Guarded remediation, deterministic playbooks & Terraform runner:**
  - 13 deterministic, policy-validated remediation playbooks (`sg_revoke_public_ingress`, `sg_restrict_to_admin_cidrs`, `s3_harden_bucket`, `vpc_create_private_network`, `sg_create_restricted_terraform`, `kms_enable_key_rotation`, `ebs_enable_default_encryption`, `rds_create_private_network`, `rds_make_snapshot_private`, `lambda_revoke_public_policy`, `eks_restrict_public_endpoint`, `iam_enforce_password_policy`, `iam_deactivate_stale_key`) exposed via `list_remediation_playbooks` / `propose_remediation_playbook` and preferred by `agent_run` before LLM fallback.
  - Direct AWS API remediation for EC2 public ingress revocation (`revoke_open_ingress_rule`), admin-CIDR restriction (`sg_restrict`), customer-managed KMS annual key rotation (`kms_enable_rotation`), regional EBS encryption by default (`ebs_default_encryption`), RDS/Aurora public snapshot removal (`rds_snapshot_private`), Lambda public policy statement removal (`lambda_revoke_public`), EKS public endpoint CIDR restriction (`eks_restrict_endpoint`, including `endpointPrivateAccess` drift checks and asynchronous `UpdateClusterConfig` polling), CIS IAM password policy enforcement (`iam_password_policy`), and reversible stale IAM access key deactivation (`iam_deactivate_key`), all with exact drift detection before mutation.
  - Target-specific post-fix verification (`verify_remediation(execution_id)`) re-inspecting only the remediated resource (`verified_fixed` / `still_vulnerable` / `verification_incomplete`), refusing to mark uncertain/failed/unlinked executions as fixed.
  - Isolated non-root Docker Terraform runner (`runner/policy.py` allowlist): private S3 buckets (with mandatory Public Access Block, versioning, AES256 encryption), VPCs, private subnets, private `aws_db_subnet_group`, security groups, bounded EC2 instances, key pairs, `random_id`, and RSA-4096 `tls_private_key.ssh`.
  - All mutations require explicit human review, SHA-256 `approval_digest`, target locks, one-shot runner ledger enforcement, and separate destroy plans.
- **Knowledge Base & Evidence Export:**
  - Local persistent ChromaDB (`1.5.9`) with `all-MiniLM-L6-v2` embeddings, `pypdf` (`7.3.0`) ingestion, journaled atomic replacement, and `<retrieved_knowledge>` prompt-injection delimiting.
  - Redacted before/after workflow evidence reports (`GET /reports/evidence`, MCP tool, CLI, and UI download).
  - SARIF 2.1.0, formula-safe CSV, and compliance audit exports (`GET /reports/sarif`, `GET /reports/findings.csv`, `GET /reports/compliance`, matching MCP tools, and Security panel downloads).

### Explicit Gaps & Non-Goals (Deferred Post-v1)
- Does not scan EKS node groups / Kubernetes RBAC / pod security, GuardDuty individual threat findings, or AWS Organizations-level SCPs.
- No automated/unattended infrastructure remediation without explicit human review and digest-bound approval (scheduled jobs are strictly read-only).
- Upstream `chromadb 1.5.9` carries 5 OSV advisories (`PYSEC-2026-311`, `3813..3815`) with no published fix yet; mitigated by local embedded `PersistentClient` (no network server exposed) and authenticated `operator+` upload.

### Persistent Data & Backup Requirements
- Back up all **five** Docker volumes together while writers are stopped:
  `app_data` (SQLite schema v8 + users + audit events + locks + finding lifecycle states + cross-account registry + schedules), `chroma_data`, `terraform_workdirs`,
  `runner_control` (one-shot execution ledger), and `runner_credentials`.
- Read-only job results are automatically pruned per `ACA_JOB_RETENTION_DAYS`
  (default `7`) and `ACA_MAX_STORED_JOBS` (default `200`); active jobs, locks,
  approvals, runner evidence, and audit transitions are preserved permanently.
- Recovery, interrupted-action reconciliation (`inspect_interrupted_action` →
  `reconcile_action`), and five-secret rotation procedures are documented in
  [docs/operations.md](operations.md).
