# Operations and Design Reference

Detailed setup, security, storage, upgrade and recovery notes for the Agentic
Cloud Assistant. For a quick overview, see the [README](../README.md).
Implementation priorities and progress are tracked in [to_improve.md](../to_improve.md).

## Quick local start (macOS and Linux)

Install `uv`, Node 22.12+ (CI uses Node 22), and npm, then run from the project root:

```bash
./scripts/setup.sh
./scripts/dev.sh
```

Setup creates `.venv` using Python 3.11 through `uv` (no `python3.11` shell command
is needed), installs the locked backend/frontend dependencies and prepares
`backend/.env`. On first interactive setup it prompts for your operator username
and a password of at least 12 characters, saving only a salted hash. Existing
configuration and configured passwords are preserved. Newly created host-development
configuration uses local Ollama and clears the example cloud-model placeholder keys.
Set real server-side AWS/model access in that file before using the relevant tools.
Full dependency installation includes PyTorch and can be a substantial download.

The launcher checks configuration/ports and starts the API, worker and frontend,
waits for readiness, prints **http://localhost:5173**, and opens it if a graphical
browser is available. It runs from any working directory and does not require
activating the virtual environment. First API startup may download/seed the embedding
model. The API and worker run the same code revision without hot reload; restart
the launcher after backend edits. Frontend Vite hot reload remains available.

```bash
./scripts/dev.sh --check              # Validate setup without starting services
./scripts/dev.sh --no-browser         # Run without opening the browser
./scripts/dev.sh --api-port 8001      # Alternate API port; Vite proxy follows it
./scripts/dev.sh --port 5174          # Also add http://localhost:5174 to allowed origins
./scripts/setup.sh --non-interactive  # Install/prepare config without password prompts
```

Dependencies are installed only during setup. The noninteractive mode leaves an
unconfigured password blank; configure login before starting the browser app.
The launcher serves localhost HTTP and requires `ACA_COOKIE_SECURE=false` plus
its exact browser origin in `ACA_ALLOWED_ORIGINS`; it reports mismatches instead
of overwriting your settings. Ports are strict: an occupied port is an error,
not permission to stop another process or silently change the browser origin.
The scripts never execute `.env` as shell code or print saved secrets.

**Ctrl+C stops this run's three services and their child processes.** Active jobs
get up to ten minutes to finish; a second Ctrl+C forces shutdown. An interrupted
mutation may require the existing reconciliation workflow. Logs are retained under
`.dev/logs/run-*/` with private permissions, and `.dev/` is ignored by git.
Set `ACA_DEV_STARTUP_TIMEOUT` or `ACA_DEV_SHUTDOWN_TIMEOUT` (seconds, default 600)
when necessary. Startup failure or an unexpected service exit stops the rest of
this run. A project lock prevents two launcher runs from owning the same checkout.
Bash, `curl`, `tail`, and either Linux `util-linux` (`setsid`, `flock`) or `python3` are required.

The shell launcher covers host development; Terraform still requires the separate
Docker runner bootstrap in this reference. It does not create runner tokens or grant approvals.
The worker processes existing queued jobs, including actions already approved. To validate the launcher itself with temporary fake services:

```bash
source .venv/bin/activate
python -m unittest discover -s scripts/tests -v
```

## Development setup

Use Python 3.11 (matching the backend image) and Node 22. The frontend Docker
image uses Node 22 too. Run commands from the project root unless stated otherwise.

```bash
uv venv --python 3.11 .venv
source .venv/bin/activate
uv pip install -r backend/requirements.txt -r backend/requirements-test.txt
uv pip check
cd frontend
npm ci
```

`backend/requirements.in` lists direct runtime requirements. The generated
`backend/requirements.txt` pins the resolved dependency graph and is consumed
by Docker. `requirements-test.in` and `requirements-test.txt` define a smaller,
runtime-compatible environment for offline unit checks; install that file alone
when you only need the default tests. Locks target Python 3.11 on Linux.

To intentionally update dependencies, use uv 0.12.5 and review both lock diffs:

```bash
uv pip compile backend/requirements.in --python-version 3.11 --output-file backend/requirements.txt
uv pip compile backend/requirements-test.in --constraint backend/requirements.txt --python-version 3.11 --output-file backend/requirements-test.txt
uv pip compile backend/requirements-runner.in --constraint backend/requirements-test.txt --python-version 3.11 --generate-hashes --output-file backend/requirements-runner.txt
```

Do not edit generated pins by hand. Full runtime installation includes the
embedding stack and PyTorch and may require substantial download/disk space.
Dependency resolution does not prove runtime compatibility; the lightweight
CI suite exercises HTTP/MCP startup with a stubbed knowledge base; the real
embedding stack and full runtime environment are not yet smoke-tested.

## Checks

```bash
cd backend
python -m pytest
uv pip check
```

The default suite is selected by `backend/pytest.ini`. It tests security rules,
scan coverage, Phase 3.1–6.3 scanners/playbooks/compliance/RBAC/audit exports, mocked Ollama
interactions, SQLite migration/recovery/concurrency, real HTTP/MCP routing with a
stubbed knowledge base, filtered retrieval, replacement rollback, scoring and
billing periods without an embedding download. Optional pinned-Chroma acceptance
tests skip when Chroma is not installed. It makes no AWS or model-service calls.
The RAG functional and integration suites now run against isolated temporary
knowledge bases and current authenticated routes; they remain part of default
discovery. Do not run these suites against production data.

```bash
cd frontend
npm run lint
npm test
npm run build
```

GitHub Actions runs these offline tests and frontend checks on pushes and pull
requests without cloud credentials. No live infrastructure mutations are tested.

## Running the application

Copy `backend/.env.example` to `backend/.env` and configure server-side AWS and
model access. Never commit the resulting file. With the development environment
activated, run `uvicorn main:app --reload` from `backend`, and `npm run dev` from
`frontend`. For containers, complete the isolated-runner bootstrap below before using
`docker compose up --build` from the project root. The web API can serve scans
without a runner, but Terraform execution never falls back to the host.

Before starting HTTP mode, configure authentication as described below. There is
no default password and the former demo login no longer works.

`python main.py` and `python mcp_server.py` expose the same HTTP application.
`python mcp_server.py --stdio` retains the MCP-only local transport. Automatic
startup workdir deletion has been removed: remote-state executions may not have
a local state file, so absence of that file is insufficient evidence for deletion.

## Persistent storage and upgrades

Docker mounts `app_data` at `/app/data` and `chroma_data` at `/app/chroma_db`
in the non-root web API. Only the trusted runner mounts `terraform_workdirs` at
`/workspaces` and its separate `runner_control` ledger at `/control`. Each job
receives one workspace subpath. A private `runner_credentials` volume is mounted
read-only in the API/background worker/runner; it is absent from Terraform job containers. Outside Docker, API defaults
remain `backend/data` and `backend/chroma_db`; Terraform still requires the runner.
`ACA_DATA_DIR` and `CHROMA_DB_PATH` configure API storage. SQLite uses schema version 8, including
server sessions (with role and auth source), RBAC `users`, role-scoped `audit_events`,
short-lived `oidc_states`, cross-account `aws_accounts` (`AssumeRole` + `ExternalId`),
`scheduled_jobs`, `notification_deliveries`, login throttling, scan provenance, idempotency
requests, target locks, execution transition events, durable jobs, and operator finding
lifecycle states (`finding_states`). Upgrading a version-1 through version-7 database first
creates a SQLite snapshot under `data/backups/schema-vN-*.sqlite3`, preserving
execution history, sessions, and existing records.
Durable jobs, worker claims and progress are persisted in this database. See Background jobs below.
Existing execution dictionaries and history response shapes remain supported.
Updating an unknown execution now raises an error rather than silently succeeding.

**Before upgrading an existing deployment, stop its writers and export its data
before rebuilding or recreating the old backend container.** The former image
stored execution history at `/app/execution_log.json` and may have stored Chroma
at `/chroma_db`, outside the mounted volumes. Container replacement cannot recover
those files once the old container is removed. Use `docker compose cp` to export
those paths if present, plus back up existing named volumes. Retain that host
backup until migration and post-upgrade checks succeed. Do not use `down -v`.

For Docker legacy import, stage the exports into `app_data` under
`/app/data/legacy/execution_log.json` and `/app/data/legacy/chroma_db`, then set
`ACA_LEGACY_EXECUTION_LOG` and `ACA_LEGACY_CHROMA_PATH` to those paths in
`backend/.env` before starting the new backend. For example, after building the
new image, stage exports from a host directory named `migration-backup`:

```bash
docker compose run --rm --no-deps \
  -v "$PWD/migration-backup:/legacy:ro" --entrypoint sh backend \
  -c 'mkdir -p /app/data/legacy; cp -a /legacy/. /app/data/legacy/'
```

That host directory should contain `execution_log.json` and/or `chroma_db/`.
Keep all previous writers stopped during export, staging, and migration. For
local development the default legacy sources are `backend/execution_log.json`
and the project-root `chroma_db/`; they can also be overridden by the two legacy
environment variables. Source files are never deleted by migration.

On first database initialization, JSON history is copied to a hash-named backup
under `data/backups` and imported in one transaction, preserving execution IDs,
ordering, and payloads. The import marker prevents old history from overwriting
subsequent updates. Malformed records, duplicate IDs, or a corrupt database fail
loudly. Correct the legacy input and restart after a failed import; do not delete
the database to hide an error. Legacy history added after initialization is not
automatically imported; stage it **before the first startup**.

Before Chroma opens, a legacy collection is copied to `data/backups`, copied to
a staging directory, then renamed into its destination. An already populated
destination is authoritative and is never overwritten or merged. Choose the
intended source before startup if two different collections already exist.

For ongoing backups, stop writers and back up all five named volumes together.
Runner ownership/dispatch metadata must be backed up consistently with state and
SQLite. Store the credential-volume backup as a secret. To
restore, stop the stack and restore those volumes from a matching backup before
restarting. Retaining SQLite alone does not preserve vector documents, Terraform
state, private key files, or plans. Test restore in an isolated deployment.

## Health endpoints

- `GET /health`: process liveness; remains HTTP 200 when a local dependency fails.
- `GET /ready`: API readiness only: SQLite, knowledge-base storage and configured
  authentication. It does not need Terraform or a running job container.
- Authenticated `GET /ready/terraform`: separately checks the private runner,
  immutable job image and internal job network. HTTP 503 means execution is
  unavailable; scans and other API operations can remain usable.
Only `/health` and `/ready` are public probes.

API readiness makes no network calls or embedding loads. Runner readiness checks
local engine/image/network metadata, without AWS, model or Terraform execution.
It does not verify cloud permissions, model availability, or Terraform provider
compatibility. Compose waits on `/ready` before starting the frontend. Nginx and
the Vite development proxy expose both health paths and the Ollama HTTP routes.

## Authentication and server credentials

Generate the operator password hash interactively in the activated Python
environment; the password is not passed through command-line arguments:

```bash
cd backend
python -m services.auth hash-password
```

Copy the resulting hash to `ACA_OPERATOR_PASSWORD_HASH` in `backend/.env` and set
`ACA_OPERATOR_USERNAME`. Passwords must contain 12–1024 characters; stored hashes
use a random salt and PBKDF2-HMAC-SHA256 with 600,000 iterations. There is no
plaintext password setting or credential fallback. Never commit this configuration.
For local HTTP development, set `ACA_COOKIE_SECURE=false`; the code defaults to
`true`. For deployment, use HTTPS, `ACA_COOKIE_SECURE=true`, and configure
`ACA_ALLOWED_ORIGINS` with exact browser origins, including scheme and port,
without paths, wildcards, or a trailing slash. Restart the backend after changes.

The browser and API use the same origin through Nginx or Vite's development
proxy. Both proxies forward `/auth/`. The MCP URL must also be same-origin; its
default is `/mcp/`. Cross-origin API URLs are intentionally rejected by the
browser client so credentials and CSRF headers cannot leak to another host.

Login creates a random session token in an HttpOnly, SameSite=Strict, host-only
cookie. HTTPS mode uses the `__Host-aca_session` cookie name and the Secure flag;
local HTTP uses `aca_session`. Only a SHA-256 digest of the session token is stored
in SQLite. Absolute expiry defaults to eight hours (`ACA_SESSION_SECONDS`, range
60–86400). Sessions survive backend restarts, expire server-side, rotate on login,
and are revoked on logout. Changing the configured password hash or username and
restarting invalidates existing browser sessions. To revoke all sessions manually,
stop the backend and delete rows from the `sessions` table, then restart; preserve
execution history and the database itself.

Endpoints:

- `POST /auth/login`: JSON `{ "username": "...", "password": "..." }`; requires
  an allowed Origin and `X-ACA-Client: browser`. It sets the cookie and returns
  username, expiry, and a per-session CSRF token, never the cookie token.
- `GET /auth/session`: restores authenticated session information; otherwise 401.
- `POST /auth/logout`: revokes the browser session and clears its cookie.
- `GET /auth/config`: authenticated, non-secret provider configuration flags and
  server credential-source information. Configured does not mean verified/online.
- `GET /auth/aws-identity?region=eu-west-1`: authenticated, fresh STS verification
  of the server credential set for the selected region. This returns `aws_identity`
  with account ID, region, principal ARN, partition and verification time. Missing
  or unverifiable credentials return 503, without returning SDK credential details.

Cookie-authenticated state-changing requests, including MCP POSTs and uploads,
must carry `X-CSRF-Token`. The token stays in frontend memory and is restored
through `/auth/session`. Supplied Origin headers must match the allowlist.
Successful and failed private responses use `Cache-Control: no-store`. Invalid
login messages do not distinguish unknown usernames from incorrect passwords;
validation responses omit rejected input so passwords are not echoed.

Login is limited transactionally to 10 attempts per source and 60 total per
five-minute window. Forwarded IP headers do not affect throttling. With the
provided Nginx proxy, sources share the proxy's backend address and therefore
share the source limit; this is a conservative default for the single operator.
The server returns HTTP 429 and `Retry-After: 300` when throttled.

For external HTTP MCP clients or automation, generate an independent token:

```bash
python -m services.auth generate-token
```

Save the raw token once in the client secret store and put only its printed
`ACA_MCP_TOKEN_SHA256` digest in `backend/.env`. Clients send
`Authorization: Bearer <raw-token>`. This grants full operator access to protected
HTTP endpoints, including MCP and REST wrappers. Bearer requests do not use
cookies or CSRF tokens. Rotate the configured digest and restart to revoke the
old token; browser logout does not revoke machine tokens. MCP stdio remains a
local-process interface governed by access to the backend environment/files.

All HTTP tools, resources, docs, uploads and private-key downloads require a
session or bearer token. Unconfigured HTTP authentication fails closed with 503;
invalid credentials return 401, and invalid CSRF/origin checks return 403.

AWS credentials and Groq/Anthropic keys now belong in server configuration or the
server credential chain; `OLLAMA_BASE_URL` selects the server's local inference
endpoint. The settings UI exposes configuration status, model choice and region,
not secret fields. On upgrade, the frontend removes `aca_auth` and
`agentic_cloud_api_keys`, migrating only supported model/region values to
`aca_preferences`. Server sessions and CSRF tokens are never stored in localStorage.

Password and CSRF choices are informed by the primary
[OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
and [CSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
guidance.

### Multi-user RBAC, two-person approval, and optional OIDC/SSO (Phase 4.1)

The single-operator env credentials (`ACA_OPERATOR_USERNAME` / `ACA_OPERATOR_PASSWORD_HASH`)
remain supported as a bootstrap `admin` account, and can be paired with or replaced by
SQLite-backed local PBKDF2 accounts and optional self-hosted OIDC/SSO login:

- **Roles (`viewer` < `operator` < `approver` < `admin`):**
  - `viewer`: read-only scans, findings, costs/budgets/idle signals, history, evidence reports, SARIF/CSV/compliance audit exports, jobs, chat, and RAG queries.
  - `operator`: everything in `viewer`, plus creating remediation proposals and Terraform plans, managing finding states (`acknowledged`/`suppressed`), uploading/deleting Knowledge Base documents, verifying remediations, inspecting interrupted actions, and cancelling non-approved queued jobs.
  - `approver`: everything in `operator`, plus approving/rejecting mutations (`run_terraform_apply_mcp`, `agent_approve`), cancelling queued approved jobs before claim, reconciling interrupted actions (`reconcile_action`), and downloading generated `.pem` private keys.
  - `admin`: everything in `approver`, plus user/role management (`/auth/users`) and viewing role-scoped authentication/RBAC `audit_events` (`/auth/audit-events`).
- **Defense-in-depth enforcement:** RBAC is checked on direct HTTP routes (`http_app.py`), REST tool wrappers (`/tools/{name}` → HTTP `403`), and FastMCP tool middleware (`/mcp/` JSON-RPC → `ToolError("Forbidden: ...")`). Any unmapped tool fails closed to `admin`. Machine bearer tokens can be scoped via `ACA_MCP_TOKEN_ROLE` (default `admin`).
- **Two-person approval (`ACA_REQUIRE_DISTINCT_APPROVER=true`):** Enforced transactionally inside `ExecutionStore.claim_action` so the user who proposed an execution (`proposed_by`) cannot approve (`approved=true`) their own proposal; a second `approver`/`admin` must approve it with the exact `approval_digest`. Denials are recorded as `distinct_approver_denied` in `audit_events`.
- **CLI user management:**
  ```bash
  cd backend
  python -m services.auth create-user --username alice --role viewer
  python -m services.auth list-users
  python -m services.auth set-role --username alice --role operator
  python -m services.auth disable-user --username alice
  python -m services.auth reset-password --username alice
  ```
  Role changes, password resets, disabling, or deleting a user immediately rotate their `credential_tag` and revoke active sessions. Admins cannot demote/disable/delete themselves or remove the last active admin account.
- **Optional OIDC/SSO (`ACA_OIDC_ENABLED=true`):** Uses Authorization Code + PKCE (`S256`), single-use server-side `oidc_states`, an `HttpOnly` `SameSite=Lax` login-CSRF binding cookie, discovery issuer verification, and asymmetric-only JWKS ID-token verification (`RS256`/`ES256`/`PS256`/`EdDSA`, rejecting `none`/`HS256`). Roles are resolved from `ACA_OIDC_ROLE_CLAIM` + `ACA_OIDC_ROLE_MAPPING` (or `ACA_OIDC_DEFAULT_ROLE`; unset fails closed). Configure `ACA_OIDC_ISSUER`, `ACA_OIDC_CLIENT_ID`, `ACA_OIDC_REDIRECT_URI` (origin must be in `ACA_ALLOWED_ORIGINS`), and optional `ACA_OIDC_CLIENT_SECRET`. Use `python -m services.deploy_check --mode production` to validate OIDC/RBAC settings without printing secrets.

## AWS account and region binding

Every AWS-facing MCP tool/resource verifies server credentials through STS before
using service clients. A frozen credential snapshot (including temporary session
tokens) is reused throughout that operation, including work delegated to a thread.
Credentials resolve through the server's Boto3 chain: environment, profiles,
roles and supported server credential sources. Browser/MCP arguments can no longer
override AWS keys. Optional `ACA_AWS_ACCOUNT_ID` pins the server to one account.
Explicit tool regions take precedence; otherwise the server uses `AWS_REGION`,
then `AWS_DEFAULT_REGION`, then `us-east-1`.

### Cross-account `AssumeRole` registry, scheduled scans & webhook alerts (Phase 4.2)

Admins can onboard additional AWS accounts via `POST /aws/accounts` (or **Settings → AWS Accounts**)
using least-privilege `sts:AssumeRole` with a mandatory `ExternalId` (auto-generated and revealed once
on registration, redacted in logs, never returned by `GET /aws/accounts`):

- **Separate read-only vs. write roles:** Read operations (`full_aws_scan`, `estimate_costs`, chat,
  `/auth/aws-identity`) assume `read_role_arn` (15-minute temporary session, `DurationSeconds=900`).
  Approved mutations (`run_terraform_apply_mcp`, `agent_approve`, worker `_approved_action`) assume
  `write_role_arn`. Accounts registered without `write_role_arn` are strictly read-only and refuse
  mutations fail-closed.
- **Per-request `expected_account_id` verification:** Assumed credentials are verified with
  `sts:GetCallerIdentity` against the registered 12-digit `account_id` and partition before any
  service call, and `aws_cache` keys include `(partition, account_id, region, arn)`.
- **Opt-in scheduled background scans (`ACA_SCHEDULER_ENABLED=true`):** Operators (`operator+`) can
  schedule recurring read-only `full_aws_scan` or `estimate_costs` jobs (`POST /schedules`, interval
  5–10080 minutes). `job_worker.py` atomically claims due schedules inside a SQLite write lock so
  multiple workers never enqueue duplicates. Mutating operations cannot be scheduled.
- **Webhook notifications (`ACA_WEBHOOK_URL`, `ACA_WEBHOOK_FORMAT=generic|slack`, optional `ACA_WEBHOOK_SECRET`):**
  Completed scheduled scans alert only on **new active** (non-suppressed) `HIGH` findings, and cost
  schedules alert on AWS Budget alerts (`exceeded`/`forecast_exceeded`/`warning`) and completed-month
  cost anomalies (`cost_anomaly_pct`). Payloads are secret-redacted, optionally signed with
  `X-ACA-Signature: sha256=<hmac>`, and recorded in `notification_deliveries` (`GET /notifications`).

The browser verifies identity on login, region changes and explicit re-verification.
It displays account ID/region and clears old views when the identity scope changes.
AWS controls remain disabled until verification succeeds; history and document
retrieval stay available. Requests carry `expected_account_id` and the selected
region, preventing an unnoticed server credential switch between UI verification
and operation start. Verification proves the credential identity, not service
permissions or the success of an inventory/cost scan.

Tool responses include `aws_identity`. Inventory workflows also return a `scan_id`;
SQLite retains scan ID, verified identity and service statuses, not raw inventory
or credentials. Findings link to that scan. Plans and agent actions retain their
verified identity in execution records; history displays it. Apply/destroy and
agent approval re-verify and compare account, partition and region before mutation.
If the caller omits the region for a recorded action, its recorded region is used.
Rejecting a proposal remains available without AWS connectivity.

The direct security-group tool now requires a `scan_id` from a successful
security-group scan, and rejects an account/region mismatch. Existing records
without verified identity remain visible but are not automatically trusted for
apply/destroy. Retain their state and recover manually in the original account,
or prepare a new reviewed plan with any necessary resource imports. Do not edit
identity metadata to bypass a blocked action.

Terraform receives the verified access key, secret key, temporary token and region
in its subprocess environment. Stale profile/role/token selectors are removed;
shared credential/config-file fallback is disabled for that process. The default
AWS provider gets an `aca_identity_override.tf.json` guard containing its region
and `allowed_account_ids`, without credentials; `TF_VAR_region` is also set to the
selected region. The guard is checked again before apply/destroy, and generated S3
state configuration includes the allowed account. The S3 bucket's endpoint region
can still differ through server `TF_STATE_REGION`; it is not the resource region.

Supported plans use root resources and the standard HashiCorp `aws`, `random`,
`tls` providers (the runner rejects `local`). A pinned HCL parser rejects unknown providers,
AWS credential/profile overrides, aliases, role assumptions, custom endpoints,
skipped identity checks, modules, embedded state/cloud configuration and
provisioners before Terraform execution. Explicit AWS resource/provider regions
must match the selected region or use `var.region`. Submitted configurations that
need a broader provider model are intentionally unsupported for now.

Chat context caches are keyed by verified partition, account, region and principal;
mutation attempts invalidate every regional cache entry for the affected account,
including failed attempts that might have changed infrastructure. S3/IAM are
account-global, and Cost Explorer uses its standard `us-east-1` endpoint: the selected
region labels connection scope and does not filter account-wide spend.

Compatibility: AWS tools no longer accept `aws_access_key_id` or
`aws_secret_access_key`; REST wrappers reject unknown fields. Use the server
credential chain. `aws_connection_identity` provides the identity through MCP;
pass its account ID as `expected_account_id` to guard a subsequent request.
The public health/readiness probes still make no AWS calls.

These checks establish caller-account consistency for the supported workflow.
They do not sandbox Terraform or validate every resource's ownership/policy.
Transactional approvals are enforced by the separate reviewed-action workflow below. Terraform now runs in isolated job containers with the restricted resource policy
below; container-engine and host trust remain part of the deployment boundary. Frozen
temporary credentials can expire during long operations; those failures are not
automatically retried as mutations.

Implementation references: [Boto3 credential configuration](https://docs.aws.amazon.com/boto3/latest/guide/credentials.html),
[STS caller identity](https://docs.aws.amazon.com/boto3/latest/reference/services/sts/client/get_caller_identity.html),
and [AWS Terraform provider configuration](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/html).

## Scan coverage and assessment limits

Full scans, security assessments and findings resources return `status` as
`complete`, `partial`, or `failed`, plus `coverage.services`, `coverage.rules`,
`scan_id`, verified identity, and start/completion timestamps. `complete` means
that the implemented inspections completed within their stated scope, not that
all AWS security controls were audited. Individual service responses retain
`status: ok|partial|error` for compatibility and add `coverage` with the three
assessment states.

Successful observations and confirmed findings survive failures elsewhere.
`inventory_complete: false` means observed counts are lower bounds. Resource
detail failures carry operation/error codes and use `null` for unknown values,
including MFA, key-last-used dates, public access and subnet counts. Unknowns
must not be interpreted as private, disabled, empty or zero. SQLite retains
coverage metadata with scan provenance; it does not retain raw inventory.
The dashboard displays coverage/errors and hides its health score for incomplete
assessments. Agent remediation stops before generation/planning when coverage is
incomplete. Re-scan feedback does not claim an individual fix is confirmed solely
because the total finding count is zero.

Full scans cover 13 services: EC2, S3, IAM, security groups, VPCs, EBS, RDS/Aurora,
CloudTrail, KMS, Lambda, EKS, Secrets Manager and GuardDuty. Assessment then
evaluates 28 deterministic rules and, when coverage is complete, CIS AWS v3.0 /
SOC 2 control rollups. `S3_BUCKET_VERSIONING_DISABLED` maps to SOC 2 `A1.2` only;
CIS AWS v3.0.0 `2.1.2` is MFA Delete and is not used for bucket versioning.

S3 inspects paginated bucket inventory, bucket ACLs, policy public status,
bucket/account public-access blocks, default encryption and versioning. It checks
both AllUsers and AuthenticatedUsers grants. It does not enumerate object ACLs,
access points or organization controls, or test anonymous object reads. A finding
identifies public configuration within that scope, rather than asserting every
object is readable. Account block checks require `s3:GetAccountPublicAccessBlock`;
bucket details require `s3:GetBucketPublicAccessBlock`, `s3:GetBucketAcl`,
`s3:GetBucketPolicyStatus`, `s3:GetEncryptionConfiguration` and
`s3:GetBucketVersioning`. Denied calls produce partial coverage rather than an
assumed private, encrypted or versioned bucket.
[AWS public-access block semantics](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
explain why `BlockPublicPolicy` alone does not suppress an existing public policy.

Security-group results retain both port endpoints, protocol, IPv4/IPv6 CIDRs,
prefix-list IDs, and source-group references. World-open findings keep their
source CIDRs; SSH matches TCP and RDP matches TCP/UDP ranges or all-protocol
rules. ICMP types/codes are not TCP/UDP ports. ENI usage scans describe only
observed ENI associations; no association does not prove deletion is safe.
See [AWS security-group rule semantics](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html).
IAM console inactivity uses an observed old login or a never-used user created
more than 90 days ago; it does not establish inactivity of programmatic access.

Lambda Function URL inspection paginates `lambda:ListFunctionUrlConfigs` so public
(`AuthType=NONE`) URLs on `$LATEST`, aliases and versions are all visible.
`GetFunctionUrlConfig` without a qualifier inspects only `$LATEST`. Secrets Manager
scans read rotation metadata only and never call `GetSecretValue`. GuardDuty
inspection reports whether the selected region has an enabled detector; it does
not ingest individual threat findings.

Reviewed remediation uses 13 deterministic playbooks (`list_remediation_playbooks`
/ `propose_remediation_playbook`). Direct-API playbooks cover public SG ingress,
KMS key rotation, regional EBS default encryption, RDS/Aurora public snapshot
sharing, public Lambda resource-policy statements, EKS public endpoint CIDRs, IAM
password policy, and stale IAM access-key deactivation. Terraform playbooks cover
S3 hardening, private VPC creation, restricted replacement security groups, and
private RDS networking. EKS endpoint restriction waits for asynchronous
`UpdateClusterConfig` and invalidates the proposal if `endpointPrivateAccess` or
`publicAccessCidrs` drifted after review.


## Reviewed actions, retries and destroy plans

All exposed mutation tools now use a shared transactional executor. New actions
move through `planning` → `awaiting_approval` → `applying` → `complete`, `failed`,
`uncertain`, or `invalidated`; awaiting proposals can instead become `rejected`.
Planning failures use `plan_failed`. SQLite atomically claims an awaiting action
before dispatch and records transition time, authenticated operator/transport and
approval digest. In-process/stdio calls are labelled `local-process`/`stdio`.
History exposes transition events and permits resuming pending reviews in the UI.

The approval digest binds action type, account/region identity, review output,
and either the saved Terraform plan/configuration manifest or exact public
security-group permissions. Missing or changed artifacts invalidate the action
before dispatch. Runner manifests bind fixed root HCL/JSON artifacts, the required provider
lockfile, saved plan, job image ID, resource policy and ownership-ledger digest.
Additional configuration/variable files are rejected. Reviewed plan/provider artifacts are retained;
manage their storage as sensitive execution evidence. The runner rechecks those artifacts and structured plan policy inside the job
before dispatch. The trusted runner/engine/host remain outside the job sandbox.

`run_terraform_apply_mcp` and `agent_approve` require `approval_digest` from the
proposal and an `idempotency_key` for approval. The key must contain 8–128 ASCII
letters/digits/hyphens/underscores. Repeat the **same key and request contents** to
retrieve the recorded action without dispatching it again. Reusing a key for
other content, approving an already-claimed action with a new key, or approving
without the digest fails. Proposal tools also accept optional idempotency keys.
Rejection remains available offline, including for legacy pending proposals;
legacy proposals without a digest cannot execute and require a new proposal.

Compatibility changes:

- `revoke_open_ingress_rule` now **prepares a proposal**. Inspect `plan_output`
  for exact protocol, range and public IPv4/IPv6 sources, then approve its
  `execution_id`/digest via the shared approval tool. It does not revoke on proposal.
  Private CIDRs are excluded, and changed matching public rules require a new review.
- `rollback_execution` now **prepares a separate destroy proposal** for a completed
  reviewed Terraform apply. It does not destroy on proposal. Review and approve
  the returned destroy execution independently. Destruction uses `terraform plan
  -destroy -out=...`, followed only after approval by `terraform apply <saved-plan>`;
  the original workspace and state backend are retained. This is destruction,
  not restoration of the previous infrastructure configuration.
- Failed/uncertain actions cannot automatically execute again. A repeated request
  returns their current state; a new request key cannot bypass that state.

A target lock serializes pending Terraform actions sharing a workspace and active
SG mutations targeting the same account/region/group. Failed and uncertain
mutations keep their locks because remote changes may be partial. A process crash
can leave `planning`/`applying` persisted and locked; this never authorizes retry.
Check history and actual remote state. Do not clear database locks to force another
mutation. Expired worker claims are recovered without replay; see Background jobs below.
The UI labels uncertain results and no longer reports an immediate rollback.

Saved-plan semantics follow [HashiCorp's plan reference](https://developer.hashicorp.com/terraform/cli/commands/plan)
and [apply reference](https://developer.hashicorp.com/terraform/cli/commands/apply).
No live infrastructure operation is part of the automated offline test suite.


## Isolated Terraform runner

Step 7 removes Terraform and provider execution from the web image entirely.
The API calls an authenticated fixed-operation runner; no request can choose a
command, image, mount or privilege. Only the trusted runner has container-engine
access. Prefer an operator-managed rootless engine; the application does not
install/reconfigure a daemon. Engine access makes the runner trusted infrastructure,
not an untrusted job. Do not mount its engine socket in the web API or jobs.

Each job uses a locally built immutable image ID, UID/GID 10001, a read-only root,
one writable workspace subpath, scratch tmpfs, no added capabilities, no new
privileges, and CPU/memory/PID/output/deadline bounds. Jobs join an internal Docker
network; direct external routing/DNS is disabled. A CONNECT-only proxy permits
public AWS HTTPS endpoints and refuses private/reserved address routing. Providers
come from the image's read-only filesystem mirror, with no direct registry fallback.
PrivateLink/custom endpoints and arbitrary non-AWS network destinations are outside
this policy. Containers do not protect against a compromised host/engine/kernel.

Frozen credentials arrive over stdin and are reverified through STS inside the job.
They are not stored in container environment configuration, broker metadata or job
request files. Child processes receive an explicit allowlist, excluding model/login
secrets, profiles, arbitrary TF_VAR/TF_CLI_ARGS and library injection settings.
State/plans/private key artifacts themselves remain sensitive and need protected
volume backups. No secure-memory-erasure guarantee is made for trusted processes.

### Initial runner setup

These are **operator commands**, not actions performed during implementation:

```bash
cp backend/runner/config.example.json backend/runner/config.json
# Review resource_policy and optional state_backend in that file first.
docker compose --profile build build terraform-job
docker compose build terraform-runner
docker compose --profile setup run --rm runner-token-init
export ACA_JOB_IMAGE="$(docker image inspect aca-terraform-job:step7 --format '{{.Id}}')"
# Set these for the deployment-managed engine; do not change host permissions blindly.
# export ACA_DOCKER_SOCKET=/run/user/<uid>/docker.sock
# export ACA_DOCKER_GID=<socket-group-as-seen-in-runner>
docker compose up --build
```

Initialize the token volume **before** first startup so its UID 10001 ownership
comes from the bootstrap image. The token is created exclusively with mode 0400;
repeating initialization retains it without printing it. Rotate only after stopping
API/runner clients, using the explicit `runner-token-init --rotate` command. Back up
and provision credentials separately for a runner on another host; use HTTPS there.
Set `ACA_JOB_IMAGE` again after rebuilding; an image/policy change invalidates old
runner proposals and requires reviewed recovery/replanning, not a new digest for
old artifacts. Existing `.env` files and AWS IAM resources are never edited here.

[Docker Engine 26+](https://docs.docker.com/engine/release-notes/26.0/) is required for `volume-subpath` mounts; this is checked before
every job. The runner copies the pinned 29.9.3 CLI from the official Docker image
instead of relying on a potentially older distribution package. Use
`python -m runner.smoke --image <sha256-image-id>` from `backend` in the lightweight
Python environment to test the dummy non-root job. It creates/deletes only random
smoke-test volumes/networks, makes no AWS calls and supplies no AWS credentials.
The GitHub Actions isolation job builds the checked image and runs this smoke test.
Local Docker runtime/build verification was blocked by socket permissions in this
session. The published Step 7 images and dummy isolation smoke check subsequently passed in [GitHub Actions](https://github.com/mihirxtc/agentic-cloud-assistant/actions/runs/41772479505). Local deployment and live AWS execution remain unverified.

For a host-based API, use the optional loopback override:
`docker compose -f docker-compose.yml -f docker-compose.runner-dev.yml up terraform-runner terraform-egress`.
Set `ACA_RUNNER_URL=http://localhost:8090` and `ACA_RUNNER_TOKEN_FILE` to a private
local copy of the same token. Export it only to an ignored mode-0600 file, never
chat/logs or a shell argument. The Compose stack itself uses the private credential
volume and does not need a host token file. A missing/unreachable runner refuses
execution; installing host Terraform does not enable a fallback.

### Supported resource policy

Terraform 1.17.1; providers `aws` 5.100.0, `random` 3.7.2 and `tls` 4.1.0 are pinned
in `backend/runner/versions.json`, including published Linux amd64/arm64 archive
SHA-256 values. The installer verifies archives before extraction. The build creates
a canonical lockfile from that checked mirror. Runtime initialization uses
`-lockfile=readonly`; checksum mismatches fail instead of deleting locks/caches.
Plans remain tied to the same image and architecture. See [HashiCorp releases](https://releases.hashicorp.com/terraform/1.17.1/)
and [readonly lockfile behavior](https://developer.hashicorp.com/terraform/cli/commands/init).

The first supported policy deliberately limits configuration to:

- Private S3 buckets with `force_destroy=false`, owned public-access-block,
  enabled versioning and AES256 encryption companions.
- Bounded RFC1918 VPCs/private subnets, explicit TCP/CIDR security groups, small
  private EC2 instances, AWS key pairs, random suffixes and one RSA-4096 SSH key.
- EC2 requires an AMI in `resource_policy.allowed_amis`, IMDSv2, encrypted 8–30 GiB
  root storage and an approved nano/micro/small t3/t4g type. The default AMI list
  is empty, so EC2 proposals are denied until explicitly configured.
- Existing target IDs must appear in the server's `authorized_targets` mapping
  for their resource type, or be direct references to resources owned by this
  workspace. Inventory alone grants no authorization. SSH/RDP ingress requires
  `admin_cidrs`; world-open rules are limited to individual TCP ports 80/443.

IAM, RDS, modules, imports, data sources, local-file providers, provisioners,
user-data programs, filesystem-reading functions, aliases and unsupported arguments
are rejected before initialization. The structured saved plan is checked before
approval and again before apply. Critical unknowns fail closed. Updates/deletes
require matching resource IDs in the runner ownership ledger, and ownership tags
where supported. Replacements are outside this first policy. The runner exports
SSH material only to `ssh-key.pem`; that is the only downloadable key filename.
Static HCL validation no longer claims provider validation—it explicitly requires
an isolated plan before approval.

### Existing data and state backend

Stop writers and export/back up existing data before upgrading. New services run
as UID/GID 10001; existing root-owned volumes need a deliberate, backed-up ownership
migration for that UID. Use a narrowly scoped operator-owned migration container,
not a running API/job or a recursive host-directory ownership change. Do not remove
volumes to solve permissions. The workspace volume defaults to the original project
name `agentic-cloud-assistant_terraform_workdirs`; set `ACA_WORKSPACE_VOLUME` to the
actual old volume name if the original Compose project name differed. The API no
longer mounts it. Back up the new runner control ledger with every state snapshot.

Legacy state/plans/keys remain in their volume, but are not automatically adopted
into the runner ledger. Legacy pending approvals cannot execute; legacy destroys
and key downloads require manual recovery from a stopped backup or a separately
validated migration. Do not fabricate ownership or dispatch evidence. Read-only
history and AWS scanning remain available.

To use remote state, set the same existing bucket/region in backend `TF_STATE_*`
and runner `state_backend`. Native `use_lockfile=true` is supported by the pinned
engine. IAM needs ListBucket for permitted workspace prefixes, GetObject/PutObject
on `<workspace>/terraform.tfstate`, and GetObject/PutObject/DeleteObject on the
matching `.tflock` object. A DynamoDB lock table is not used. Version/encrypt the
bucket through your explicit infrastructure process. The old setup helper now
prints these instructions and performs no AWS calls or private-config writes.
[HashiCorp S3 locking and IAM reference](https://developer.hashicorp.com/terraform/language/backend/s3).

Dispatch evidence is persisted by both API and runner before mutation. Failed,
uncertain or interrupted executions stay blocked; one-shot plans cannot be replayed
after a lost response. Durable job scheduling and reviewed reconciliation are
handled conservatively by the background job workflow below. Do not clear locks/ledger entries to force execution.


## Background jobs, progress and recovery (Step 8)

Long AWS scans, security/cost assessments, Terraform generation/planning, agent
runs, ingress proposal preparation and destroy planning now return a persisted job
instead of keeping the original request open. Approving a change atomically claims
the reviewed action and queues its execution. Rejection stays local. Existing tool
names and arguments remain, but clients must follow the returned `job_id` to its
result. Bundled browser clients do this automatically. Chat, RAG, local validation,
identity checks and short history/status operations retain their current interfaces.

**Start the worker as well as the API.** Compose includes `job-worker`, built from
the backend image with the same server configuration, data/Chroma volumes and private
runner API credential. It has no Terraform binary, workspace mount or engine socket.
For host development, use another terminal with the same virtual environment and
server configuration:

```bash
cd backend
python -m services.job_worker
```

Run the worker from `backend` just like the API. It loads `backend/.env` through the
shared tool registry. It resolves fresh server credentials and verifies the saved
AWS account/partition/region before executing each job. Job inputs never store the
server AWS credentials, model API keys or session tokens. Nonempty caller `api_key`
arguments are rejected for queued tools; configure models on the server instead.
Treat requests/HCL and saved results as sensitive application data. Unlike the scan
provenance table, completed job results can contain raw inventory and model output.
There is currently no automated job-result retention cleanup; include the database
in protected backups and size monitoring.

Authenticated interfaces (browser session/CSRF or configured bearer token):

- `GET /jobs?limit=50`: recent job summaries, bounded to at most 100.
- `GET /jobs/{job_id}`: stage events, timestamps, identity, linked execution and result.
- `POST /jobs/{job_id}/cancel`: cancel only while queued. If this is an approved
  action, cancellation and rejection/lock release commit together before any worker
  can claim it. A running mutation cannot be cancelled or undone through this route.
- MCP tools `list_jobs`, `get_job`, `cancel_job` expose the same lifecycle.
- `GET /ready/jobs`: authenticated worker heartbeat readiness, separate from API
  and Terraform runner readiness. With no worker, requests remain queued.

An explicit proposal `idempotency_key` also deduplicates its submission; changed
content under the same key is rejected. Approval request keys deduplicate the
approval/job transaction. Unkeyed read requests are distinct jobs. On a network
failure, inspect Background Jobs before submitting another request. The browser
polls saved stages; it never resubmits a mutation because polling failed. Reopening
the dashboard lists recent jobs and lets the operator reopen their results and
pending action reviews. Completed proposal views reflect the action's current
status, so an old job does not present a completed change as awaiting approval.

Workers use atomic claims, 10-second heartbeats and 60-second leases. A subsequent
worker identifies expired work; it never requeues it automatically. A durable
already-saved action result is restored when available. Otherwise read/planning
jobs become `interrupted`; mutations become `reconciliation_required`, with the
action marked `uncertain` and its lock retained. A stale worker cannot overwrite
that recovered job. Running reads/plans are not forcibly cancelled; create a new
request after inspecting the old operation. No claim provides exactly-once
execution of an external AWS API across arbitrary process/network failure.

Use `inspect_interrupted_action` to read runner outcome evidence or current SG
permissions without mutating infrastructure. The runner now durably records apply
dispatch and terminal results in its control ledger. A successful terminal outcome
can be reviewed and confirmed with `reconcile_action(execution_id,
evidence_digest, ...)`; the evidence is checked again and an active job cannot be
unlocked. Confirmation restores completion and releases its target lock without
replaying Terraform. These controls are available in the Background Jobs detail.

An absent result, busy/unreachable runner, partial/failed apply, legacy dispatch
without terminal evidence, or interrupted direct SG call remains unresolved and
locked. Current SG permissions alone cannot prove an older SDK call has stopped.
Stop and inspect the original worker/runner, preserve database/control/state
backups, and validate AWS state before a separately reviewed offline recovery.
There is deliberately no general-purpose force-unlock or automatic retry endpoint.
An approved execution finishing successfully still requires a rescan to establish
whether the original finding was fixed.

Before this schema upgrade, stop **all API and worker writers**, back up application
and runner/state volumes, and upgrade them together. Schema 4 gets a backup before
migration; legacy in-flight actions become review-only job records and are never
adopted for execution. Restarted queued jobs run only through the configured worker.
Compose grants the worker ten minutes for graceful shutdown; forced termination
uses the interrupted-job recovery behavior above. Local process/container restart
and live AWS acceptance still need deployment-level validation.


## Retrieval, check scores and billing periods (Step 9)

Knowledge queries apply the resource predicate inside Chroma **before** selecting
nearest neighbours. New metadata stores canonical lowercase resource types; reads
also accept the legacy UI labels such as `S3`, `IAM` and `Terraform`. Source order
follows retrieval order. The relevance threshold remains 0.3, with full-precision
cosine distance used for thresholding rather than rounded display scores.

Replacing a document with the same ID removes stale tail chunks and old metadata.
Embeddings are prepared before any vector-store change. Every application read,
write, delete and count shares a filesystem lock; a durable private
`.aca-replacement.json` snapshot journal is written before vector changes. A failed
or interrupted update restores the previous document before the next application
read. If restoration fails, accesses fail instead of exposing a mixed revision.
Blank replacement text is rejected; use explicit deletion. Deletion matches the
exact `doc_id` metadata rather than matching other documents by ID prefix.

This guarantee applies through `SecurityKnowledgeBase`, including API/worker
processes sharing the same local storage and lock. Direct collection access or an
older application version bypasses that boundary. Stop all writers before upgrading;
keep the lock/journal files with the Chroma backup and do not manually remove an
outstanding journal to force access. A response lost after a successful update may
require the operator to inspect/retry the document; this is not cross-store
transactional infrastructure execution. Pinned Chroma 1.5.7 acceptance tests cover
its actual API, restart rollback and visibility between processes.

The default offline suite includes deterministic retrieval fixtures. A separate
isolated evaluation uses a temporary database and never opens the operator's KB:

```bash
cd backend
# Requires the project's pinned chromadb dependency; no embedding download.
python -m rag.evaluate --output /tmp/aca-retrieval-fixture.json
# Real embedding evaluation with an existing local SentenceTransformer model:
python -m rag.evaluate --embedding-model /path/to/local/model --output /tmp/aca-retrieval-semantic.json
# Optional alternate CPU ONNX runtime for the same MiniLM model family.
# Explicitly downloads its checksum-verified model to this temporary cache if absent:
python -m rag.evaluate --onnx-cache /tmp/aca-minilm-onnx --output /tmp/aca-retrieval-onnx.json
# Actual vector-store acceptance without embedding downloads:
python -m pytest tests/test_knowledge.py
```

The checked-in corpus has five positive and two negative queries, including a
wrong-resource distractor. Local fixture and MiniLM ONNX runs both produced
hit@1/recall@3/MRR 1.0, negative accuracy 1.0 and zero filter violations. This is a
small regression baseline, not a broad benchmark, answer-grounding evaluation,
or proof that the production SentenceTransformer runtime performs identically.
Expand the corpus using representative operator queries before tuning thresholds.

Security assessments now return `health_score`, with the method
`weighted_applicable_rule_families_v1`. Each applicable, fully inspected built-in
rule family has one weight (SSH/RDP/S3/all-traffic 3 each; MFA 2; inactivity/default
VPC 1 each). A family fails if it has any confirmed finding; repeated affected
resources do not subtract the same weight repeatedly. Families without observed
resources are excluded from the denominator. Incomplete coverage, unknown checks,
unknown finding rules and an entirely empty scope produce `value: null`.
The dashboard uses the backend result and labels it **CHECKS**, with its limited
scope explained in the tooltip. This percentage does not rate account-wide security.
Existing saved assessments lacking this method do not receive a fabricated score;
run a new assessment to obtain one.

Billing reports separate **month to date** from **completed calendar months**.
UTC dates define the window; the end date is exclusive. On the first day there
are no completed days in the new month, so current-month cost is unavailable and
no future-ended API request is made. The percentage/anomaly compares the two latest
contiguous completed calendar months in the same currency. The frontend uses that
backend comparison, never a partial month divided by a full month.
`estimate_costs.time_period_days` remains a compatibility input for an approximate
calendar history horizon (rounded up, at least two and at most twelve months),
not an exact rolling-day invoice window.

Every Cost Explorer page must succeed before publishing an aggregate. Missing
results, invalid/incomplete months, incompatible currencies and API errors remain
unknown; an explicit successfully returned zero remains zero. Zero/negative
baselines do not yield percentage claims. Values preserve currency and estimated
flags; service credits remain visible. `comparison` carries periods and the signed
percentage; `anomaly` retains the same object for compatibility. Coverage/errors
travel with tools, chat context and the cost resource. Model failure retains the
report, and incomplete billing data is not sent to a model for a fabricated summary.

API semantics: [Chroma collection query/filter interface](https://github.com/chroma-core/chroma/blob/main/chromadb/api/models/Collection.py)
and [AWS GetCostAndUsage](https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_GetCostAndUsage.html).
No live billing request or cloud mutation was made during these tests.

## Step 10 workflow verification and worker diagnostics

The default offline backend suite now includes `tests/test_workflow.py` and
`tests/test_diagnostics.py`. Run it using the pinned test dependencies:

```bash
cd backend
python -m pytest
# Focus on the new workflow and diagnostic boundary:
python -m pytest tests/test_workflow.py tests/test_diagnostics.py
```

The workflow tests exercise HTTP browser login, CSRF, registered tool wrappers,
real AWS scanner/assessment code, persistent jobs, the worker, review digests and
the action executor. AWS credential verification and SDK responses are replaced
with in-memory fakes; Terraform uses the existing fake runner transport. The
fixture uses temporary storage and prohibits external socket connections.

Coverage includes public IPv4/IPv6 ingress within a port range while preserving
private sources; persisted session/queued work after reopening the app/store;
duplicate approval; incomplete scan refusal; changed rules after review; a saved
Terraform plan with and without artifact tampering; and lost-response uncertainty
that is not cleared by a clean rescan. These are offline workflow regressions,
not real browser, AWS, Docker isolation or process/container restart acceptance.

Worker warnings use logger `services.diagnostics`. Each warning includes
`job_id`, `execution_id` when available, `operation`, `phase` and
`failure_category` as logging fields, also included in the text message for plain
console handlers. Phases are `operation`, `heartbeat`, `record_outcome` and
`outcome`. Exception categories are `aws_identity`, `aws_api`, `timeout`,
`storage`, `validation` and `internal`. Returned failed/uncertain/invalidated
action results use `operation_failed`, `outcome_uncertain` and `review_invalidated`.

Find the matching job in Background Jobs or authenticated `GET /jobs/{job_id}`;
use its execution ID to inspect the review/history. These warnings deliberately
omit exception messages, tracebacks, SDK response bodies, actor payloads and job
arguments/results. This boundary covers the added worker warnings, not every
third-party logger in the process. Existing job results and protected backups
can still contain inventory, HCL and model output.

The API, worker and Terraform broker redact recognized credential and session
values in formatted Python logs, including exception tracebacks. Job and
execution IDs remain visible for troubleshooting. This protection applies to
the configured process log handlers. Treat raw payloads, subprocess output and
saved job results as sensitive.

An `outcome_uncertain` warning does not authorize a retry. Follow the existing
inspection/reconciliation procedure. A clear rescan alone does not establish
that the original remote operation ended; pending locks must be preserved.

### Process restart and cold-restore rehearsal

The default suite also includes `tests/test_process_recovery.py`. To run only
this acceptance boundary:

```bash
cd backend
python -m pytest tests/test_process_recovery.py -v
```

These tests need local loopback sockets and permission to start child processes.
They launch the production HTTP app under Uvicorn and the production worker loop
in separate Python interpreters, then stop and replace those processes. Every
child gets a restricted test environment, bypasses dotenv loading and refuses
non-loopback outbound connections. Test-only adapters replace AWS identity, the
knowledge-base interface and runner transport; there is no production flag that
enables these adapters. Logs and storage live under pytest's temporary directory.

The four cases cover:

1. A queued plan and browser session survive a real API restart. A replacement
   worker executes an approved action; its result and duplicate-approval identity
   survive another API restart, with one recorded fake runner dispatch.
2. After all test processes stop, copy all five storage areas together, compare
   file hashes and preserve credential-file permissions. Restore the backup into
   a separate directory and verify the original session, review digest and saved
   plan can complete there while the source database remains awaiting approval.
3. Remove a saved plan from the restored copy. The executor invalidates the review
   before dispatch; it does not regenerate or apply an unreviewed replacement.
4. Kill a worker after the fake runner durably records success but before its
   response arrives. After confirming process death, the test expires that job's
   lease in its temporary database to simulate elapsed time. A replacement worker
   preserves uncertainty and the lock. Cold-copy and restore that state, inspect
   its saved evidence, then explicitly reconcile without a second dispatch.
   Successful reconciliation clears the job's previous interruption error so
   the completed job does not continue displaying a stale failure. It appends a
   `Completion reconciled` timeline event in the same transaction.

The copied storage areas mirror `app_data`, `chroma_data`,
`terraform_workdirs`, `runner_control` and `runner_credentials`. The knowledge
area contains a sentinel rather than an actual vector index, and the runner
ledger/state use a persistent test adapter. This verifies cross-process SQLite,
session, queue, review and recovery behavior plus cold file-copy consistency;
it does not certify real Chroma recovery, Docker volumes/ownership/networking,
the production runner ledger or AWS execution. No operator storage is opened.
The file-copy helper is test code, not a production backup utility.

For deployment acceptance, follow the stopped-stack, matching-volume backup
procedure above in an isolated deployment; verify vector queries, runner identity
and artifacts before considering a separately reviewed apply. Never shorten a
production lease or edit job state as these tests do to simulate time. Full
model/runtime and actual Compose-volume restore verification remain outstanding.
Any live AWS exercise should have explicit account/region/resource scope and
reviewed changes.

### Browser and real vector-store acceptance

The frontend has two Playwright workflows in `frontend/e2e/workflow.spec.js`.
Install the locked frontend and backend test dependencies first. From the project
root, use an existing Python environment with `backend/requirements-test.txt`:

```bash
cd frontend
npx playwright install chromium
ACA_TEST_PYTHON=/absolute/path/to/test-environment/bin/python npm run test:e2e
# Alternatively, use an already installed Chromium instead of downloading one:
ACA_TEST_PYTHON=/absolute/path/to/test-environment/bin/python \
  ACA_CHROMIUM_PATH=/usr/bin/chromium npm run test:e2e
```

`ACA_TEST_PYTHON` defaults to the project's `.venv/bin/python`; it must contain
the test dependencies. The tests reserve loopback port 4173 by default, configurable
through `ACA_BROWSER_PORT`. They refuse to reuse an existing server. The test-only
Python harness creates temporary storage, launches the production HTTP app/worker
with fake AWS identity and runner transport, seeds pending/interrupted actions,
and starts Vite with its proxy pointed exclusively at that temporary API. It
does not load operator `.env` files or require AWS/model credentials. Test-only
credentials are defined in the fixtures and never provision an operator login.

The browser checks incorrect-password feedback, password clearing, session
restoration after reload, saved review and approval through the actual MCP client,
logout/revocation, interruption evidence inspection and explicit reconciliation.
The completed job must have no stale heartbeat error and must show its completion
event. Tests check for browser JavaScript exceptions and block external HTTP
requests. Screenshots and failure traces are written under the ignored
`frontend/test-results/` directory. This is Chromium acceptance of those flows,
not a complete accessibility audit or a real-cloud/LLM end-to-end test.

For actual Chroma storage acceptance without downloading an embedding model:

```bash
# From the project root, in the intended test environment:
python -m pip install -r backend/requirements-test.txt -c backend/requirements.txt chromadb==1.5.7
cd backend
python -m pytest tests/test_knowledge.py tests/test_chroma_restore.py
```

The restore test uses the real pinned Chroma implementation and deterministic
test embeddings. Separate Python processes seed a vector store, persist a
document-replacement rollback journal, delete the old chunks and terminate
abruptly. Only after all writers exit does the test copy/hash-check the storage
tree, including lock/journal files, and restore it into another directory. A new
process recovers the previous chunks, replaces the document, and another restart
verifies the replacement and resource filter. Source and backup hashes must remain
unchanged throughout restored-copy writes. External connections are prohibited;
operator data is never opened. This extends real-vector-file recovery coverage,
but does not test container volume ownership or production embedding quality.

GitHub Actions defines separate `browser` and `vector-store` jobs so the minimal
offline backend environment can remain lightweight. Browser CI installs the pinned
Playwright Chromium build; vector-store CI installs Chroma under the runtime
constraints and runs both acceptance modules. CI configuration is versioned here;
a local pass does not establish that a remote Actions run has executed.

### Five-volume Docker Compose backup, restore and runner-ledger rehearsal

For real Compose deployments, always stop every writer before copying or restoring
volumes. Never use `docker compose down -v`. Preserve numeric UID/GID (`10001:10001`)
and file permissions (`0400` on `runner_credentials/token`, `0600` on SQLite and
runner ledger JSON files) by archiving each volume with `tar --numeric-owner`:

```bash
# 1. Stop all writers (preserve volumes; never pass -v)
docker compose stop frontend backend job-worker terraform-runner terraform-egress

# 2. Identify the five volume names (adjust project prefix for app_data/chroma_data)
PROJECT="${COMPOSE_PROJECT_NAME:-$(basename "$PWD" | tr '[:upper:]' '[:lower:]')}"
BACKUP_DIR="$(mktemp -d -t aca-backup-XXXXXX)"
chmod 700 "$BACKUP_DIR"

# 3. Archive all five volumes together with numeric ownership and permissions preserved
for pair in \
  "app_data:${PROJECT}_app_data" \
  "chroma_data:${PROJECT}_chroma_data" \
  "terraform_workdirs:${ACA_WORKSPACE_VOLUME:-agentic-cloud-assistant_terraform_workdirs}" \
  "runner_control:aca_runner_control" \
  "runner_credentials:aca_runner_credentials"
do
  label="${pair%%:*}"
  vol="${pair#*:}"
  docker run --rm --network=none --user 0:0 \
    --mount "type=volume,source=${vol},target=/vol,readonly" \
    --entrypoint tar "${PROJECT}-backend:latest" \
    --numeric-owner -cpf - -C /vol . > "${BACKUP_DIR}/${label}.tar"
  chmod 600 "${BACKUP_DIR}/${label}.tar"
done
sha256sum "${BACKUP_DIR}"/*.tar > "${BACKUP_DIR}/SHA256SUMS"
chmod 600 "${BACKUP_DIR}/SHA256SUMS"
```

Store `BACKUP_DIR` as a secret (it contains `runner_credentials/token`, saved plans,
Terraform state, SSH key artifacts and SQLite job results).

To restore into five empty target volumes (for example on a replacement host or
isolated recovery stack):

```bash
# 1. Verify archive checksums before touching any volume
(cd "$BACKUP_DIR" && sha256sum -c SHA256SUMS)

# 2. Create empty target volumes owned by 10001:10001 and extract with numeric owners
for pair in \
  "app_data:${TARGET_APP_DATA}" \
  "chroma_data:${TARGET_CHROMA_DATA}" \
  "terraform_workdirs:${TARGET_WORKDIRS}" \
  "runner_control:${TARGET_RUNNER_CONTROL}" \
  "runner_credentials:${TARGET_RUNNER_CREDENTIALS}"
do
  label="${pair%%:*}"
  vol="${pair#*:}"
  docker volume create "$vol"
  docker run --rm --network=none --user 0:0 \
    --mount "type=volume,source=${vol},target=/vol" \
    --entrypoint chown "${PROJECT}-backend:latest" 10001:10001 /vol
  docker run --rm -i --network=none --user 0:0 \
    --mount "type=volume,source=${vol},target=/vol" \
    --entrypoint tar "${PROJECT}-backend:latest" \
    --numeric-owner -xpf - -C /vol < "${BACKUP_DIR}/${label}.tar"
done

# 3. Start replacement containers and verify readiness + state
docker compose up -d
# Verify:
# - GET /ready == 200
# - Existing session or POST /auth/login -> GET /ready/jobs == 200 and GET /ready/terraform == 200
# - Knowledge base documents and filtered queries return expected results
# - Awaiting reviews retain their approval digest; uncertain actions remain locked until
#   inspected (inspect_interrupted_action) and, if confirmed complete, reconciled (reconcile_action)
```

To run a self-contained disposable rehearsal against locally built images without
touching operator volumes, `backend/.env`, host ports or real AWS endpoints:

```bash
python3 scripts/verify_compose_restore.py \
  --backend-image <backend-image-tag> \
  --runner-image <runner-image-tag> \
  --job-image aca-terraform-job:step7
```

The script boots isolated `aca-restore-<id>-*` containers, networks and volumes with
a private test-only mock STS container on the internal rehearsal network, verifies
exact SHA-256/mode/UID/GID parity across all five volumes (source, tar backup and
restored volumes), and exercises:

1. Pre-backup browser session persistence, `/ready`, `/ready/jobs`, `/ready/terraform`,
   and real filtered Chroma queries after container and volume replacement.
2. Intact saved approved plan and runner `manifest` verification after restore.
3. Missing saved plan (`tfplan` removed from restored `terraform_workdirs` only):
   worker invalidates the review before dispatch with zero runner dispatches.
4. Interrupted/ambiguous runner ledger entry (`dispatched: ["tfplan"]`,
   `outcomes.tfplan.status == "running"`): `inspect_interrupted_action` reports
   `recoverable: false`, `reconcile_action` leaves the target locked, and direct
   runner `apply` replay is rejected.
5. Confirmed terminal runner ledger entry (`dispatched: ["tfplan"]`,
   `outcomes.tfplan.status == "complete"`): `inspect_interrupted_action` reports
   `recoverable: true`, `reconcile_action` marks execution and job complete, clears
   the stale interruption error, appends `Completion reconciled`, releases the lock,
   and runner replay remains blocked.
6. Concurrent fresh API and worker startup on empty volumes with `chroma-startup.lock`.

The rehearsal verifies container isolation, five-volume persistence, permissions and
production runner ledger recovery; live AWS mutations and Terraform apply against
AWS remain part of the separate sandbox-account acceptance gate (`P0.3`), detailed
in [docs/sandbox-acceptance.md](sandbox-acceptance.md).

---

## Data inventory, retention, backup security and credential rotation (P1.1)

### Data inventory

| Storage area | Location / Docker volume | Contents stored | Sensitivity | Retention rule |
| --- | --- | --- | --- | --- |
| SQLite `executions`, `action_events`, `action_locks`, `action_requests`, `scans`, `finding_states` | `app_data/aca.sqlite3` (`0600`) | Reviewed proposals, approval digests, actor/identity attribution, target locks, scan coverage records, operator finding acknowledgements/suppressions | High (audit evidence; no AWS/LLM secrets) | **Permanently retained** by automated maintenance; never pruned. |
| SQLite `jobs`, `job_requests` | `app_data/aca.sqlite3` (`0600`) | Durable job status, timeline events, idempotency hashes, and result blobs (scans, costs, LLM output) | High (read-only results may hold AWS inventory/LLM text) | Terminal read-only `result` blobs scrubbed after `ACA_JOB_RETENTION_DAYS` (default `7`) or above `ACA_MAX_STORED_JOBS` (default `200`). Action/evidence/active jobs permanently preserved. |
| SQLite `sessions`, `login_attempts` | `app_data/aca.sqlite3` (`0600`) | SHA-256 session token hashes, CSRF tokens, operator login rate-limit windows | High (auth state) | Expired rows deleted on login and during periodic retention pruning. |
| SQLite `users`, `audit_events`, `oidc_states` | `app_data/aca.sqlite3` (`0600`) | Local/OIDC identities, role-scoped auth audit events, single-use OIDC login state | High (auth state) | Users and audit events permanently retained; expired OIDC states consumed/removed on use. |
| SQLite `aws_accounts`, `scheduled_jobs`, `notification_deliveries` | `app_data/aca.sqlite3` (`0600`) | Cross-account AssumeRole registry (`ExternalId` stored, never listed), opt-in read-only schedules, webhook delivery records | High (account onboarding; webhook secrets stay in env) | Permanently retained; `ExternalId` is revealed once on create/rotate. |
| Knowledge base vector store | `chroma_data` (`0700` / `10001:10001`) | Seeded security guidelines and operator-uploaded PDF/text chunks + replacement journal | Medium (operator documents) | Operator-managed via RAG add/replace/delete tools. |
| Terraform workspaces | `terraform_workdirs` (`0700` / `10001:10001`) | Generated `main.tf`, override JSON, `.terraform.lock.hcl`, saved `tfplan` / `destroy_*.tfplan`, local state, generated `.pem` keys | Critical (Terraform state & private SSH keys) | Retained for plan/apply/destroy integrity; never auto-deleted. |
| Runner control ledger | `runner_control` (`0700` / `10001:10001`) | Per-workspace `meta.json` (`0600`): plan manifests, owned resource IDs, one-shot dispatch & outcome ledger | High (anti-replay & reconciliation evidence) | **Permanently retained**; never pruned. |
| Runner bearer token | `runner_credentials/token` (`0400`) | Shared API↔runner bearer secret | Critical (secret) | Rotated manually during maintenance window (see below). |
| Operator configuration | `backend/.env` (`0600`, untracked) | Password hash, MCP token hash, AWS account pin/region, optional LLM/AWS credentials | Critical (secrets) | Host-only private file; never committed or logged. |
| Process logs | Container stdout/stderr / `.dev/logs/` (`0700`) | Uvicorn, FastMCP, worker diagnostics (`services.diagnostics`), runner errors | Medium (redacted) | Filtered through `services.logging_config.RedactingFormatter`; rotate via host/Docker log driver (`max-size`, `max-file`). |

### Bounded job-result retention

Completed read-only background jobs (`full_aws_scan`, `scan_*`, `run_security_analysis_with_summary`,
`estimate_costs`, `get_cost_with_summary`, `generate_terraform_*`, and `agent_run` jobs
that produced no `execution_id`) can accumulate raw AWS inventory and LLM output inside
`app_data/aca.sqlite3`.

Configure retention in `backend/.env`:

- `ACA_JOB_RETENTION_DAYS` (default `7`, minimum `1`): scrub `result` blobs from eligible
  terminal read-only jobs older than this many days.
- `ACA_MAX_STORED_JOBS` (default `200`, minimum `0`): retain at most this many newest
  eligible read-only `result` blobs; older read-only results beyond the cap are scrubbed.

Scrubbing replaces only `job["result"]` with a bounded marker
(`{"pruned": true, "pruned_at": "...", "reason": "retention_policy"}`) and records
`result_pruned_at`. It **never** modifies or deletes:
- Active jobs (`queued`, `running`) or `reconciliation_required` jobs
- Any mutation/proposal job (`_approved_action`, `_legacy_action`,
  `run_terraform_plan_mcp`, `revoke_open_ingress_rule`, `rollback_execution`, or any
  `agent_run` that created an `execution_id`)
- `executions`, `action_events`, `action_locks`, `action_requests`, `scans`, `finding_states`, or `job_requests`

The worker runs retention pruning automatically at most once per hour (tracked via
`metadata.last_retention_prune_at`), and operators can invoke it explicitly at any time:

```bash
cd backend
python -m services.jobs prune --dry-run
python -m services.jobs prune --days 7 --max-jobs 200
```

### Log redaction review

All first-party and third-party Python log handlers (`root`, `uvicorn`, `uvicorn.error`,
`uvicorn.access`, and propagated `fastmcp` records) are wrapped by
`services.logging_config.RedactingFormatter` across `backend/main.py`,
`backend/mcp_server.py`, `backend/services/job_worker.py`, and `backend/runner/broker.py`.
Redacted classes include:
- Configured environment secrets (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
  `AWS_SESSION_TOKEN`, `ANTHROPIC_API_KEY`, `GROQ_API_KEY`, `ACA_OPERATOR_PASSWORD_HASH`,
  `ACA_MCP_TOKEN_SHA256`)
- AWS access key IDs (`AKIA*`, `ASIA*`), Groq/Anthropic keys (`gsk_*`, `sk-ant-*`),
  PBKDF2 hashes, `Bearer`/`Basic` auth headers, session/CSRF cookies and labeled secret
  fields
- PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----` … `-----END ... PRIVATE KEY-----`)
  and embedded URL passwords (`https://user:pass@host`)

`services.diagnostics` additionally logs only fixed failure categories and correlation IDs
(`job_id`, `execution_id`, `operation`, `phase`) without raw exception text or arguments.

### Backup encryption and access control

Because the five-volume backup bundle contains `runner_credentials/token`, Terraform state,
and any generated `.pem` keys, never store plaintext `.tar` archives on shared filesystems
or unencrypted object storage:

1. Create `BACKUP_DIR` with mode `0700` on a local encrypted disk, produce the five `.tar`
   archives (`0600`) and `SHA256SUMS` (`0600`) while all writers are stopped (as above).
2. Encrypt the bundle before moving it off-host (for example with `age` or `gpg`):
   ```bash
   tar -C "$BACKUP_DIR" -cf - app_data.tar chroma_data.tar terraform_workdirs.tar \
     runner_control.tar runner_credentials.tar SHA256SUMS \
     | gpg --symmetric --cipher-algo AES256 --output "aca-backup-$(date -u +%Y%m%dT%H%M%SZ).tar.gpg"
   chmod 600 aca-backup-*.tar.gpg
   rm -rf "$BACKUP_DIR"
   ```
3. Keep the backup passphrase/key in a separate secret store from the encrypted archives,
   restrict access to the single operator account, and verify `SHA256SUMS` after decryption
   before restoring.

### Credential rotation

Rotate every secret with minimal downtime and zero orphaned sessions:

1. **Operator password (`ACA_OPERATOR_PASSWORD_HASH`):**
   - Generate a new salted hash: `cd backend && python -m services.auth hash-password`.
   - Replace `ACA_OPERATOR_PASSWORD_HASH` in `backend/.env` and restart `backend`.
   - Changing the hash updates the server `config_tag`, immediately invalidating all prior
     browser sessions in SQLite `sessions`.
2. **External MCP bearer token (`ACA_MCP_TOKEN_SHA256`):**
   - Generate a new token/digest: `cd backend && python -m services.auth generate-token`.
   - Update `ACA_MCP_TOKEN_SHA256` in `backend/.env`, restart `backend`, and update the
     caller's secret store. Previous bearer tokens stop authenticating immediately.
3. **Internal runner token (`runner_credentials/token`):**
   - Stop `backend`, `job-worker`, and `terraform-runner` (verify zero `applying` jobs first).
   - Remove the old token inside `runner_credentials` and re-run `terraform-runner-init`
     (or `python -m runner.token`) to generate a fresh `0400` 256-bit token owned by `10001:10001`.
   - Start `terraform-runner`, `job-worker`, and `backend`, then confirm `GET /ready/terraform`
     returns HTTP `200`.
4. **AWS credentials / IAM role:**
   - Prefer short-lived IAM role / STS credentials over static IAM access keys.
   - Because every operation verifies STS identity fresh (`services.aws_connection.verify_connection`),
     replacing credentials in `backend/.env` and restarting `backend` and `job-worker`
     immediately takes effect; confirm via `GET /auth/aws-identity`.
5. **LLM provider API keys (`GROQ_API_KEY`, `ANTHROPIC_API_KEY`):**
   - Rotate at the provider, update `backend/.env`, restart `backend` and `job-worker`,
     and revoke the previous key at the provider.

### Data export (operator audit snapshot)

To export a read-only JSON snapshot of execution history, action audit events, and scan
coverage records without exporting session hashes or secrets:

```bash
python3 -c '
import json, sqlite3
conn = sqlite3.connect("backend/data/aca.sqlite3")
out = {
    "executions": [json.loads(r[0]) for r in conn.execute("SELECT payload FROM executions ORDER BY rowid")],
    "action_events": [
        {"sequence": r[0], "execution_id": r[1], **json.loads(r[2])}
        for r in conn.execute("SELECT sequence, execution_id, payload FROM action_events ORDER BY sequence")
    ],
    "scans": [json.loads(r[0]) for r in conn.execute("SELECT payload FROM scans ORDER BY rowid")],
}
print(json.dumps(out, indent=2))
' > aca-audit-export.json && chmod 600 aca-audit-export.json
```

### Dependency security audit (6 December 2026)

| Surface | Tool | Result | Owner / Action |
| --- | --- | --- | --- |
| Frontend (`frontend/package-lock.json`) | `npm audit` | **0 vulnerabilities** (15 findings — 1 critical, 11 high, 2 moderate, 1 low — resolved via non-breaking `npm audit fix`; `npm run lint`, `npm test`, `npm run build` pass) | Fixed on branch `p1-1-data-security-ops`. |
| Isolated runner (`backend/requirements-runner.txt`) | `pip-audit --no-deps --disable-pip` | **0 known vulnerabilities** | Clean. |
| Backend test lockfile (`backend/requirements-test.txt`) | `pip-audit --no-deps --disable-pip` | **0 known vulnerabilities** (upgraded `dnspython` → `2.9.2`, `fastmcp` → `3.4.13`, `filelock` → `4.3.3`, `opentelemetry-api` → `1.46.1`, `python-multipart` → `0.0.34`, and added `pypdf` `7.3.0`) | Fixed on branch `p0-4-ai-rag-lockfile-refresh`. |
| Backend full runtime (`backend/requirements.txt`) | `pip-audit --no-deps --disable-pip` | **5 advisories in 1 package (`chromadb 1.5.9`: `PYSEC-2026-311`, `3813..3815`, no upstream fix listed yet).** All 9 previously flagged fixable packages resolved (`dnspython 2.9.2`, `fastmcp 3.4.13`, `filelock 4.3.3`, `opentelemetry-api 1.46.1`, `python-multipart 0.0.34`, `oauthlib 4.0.1`, `pypdf2` replaced by `pypdf 7.3.0`, `sentence-transformers 6.3.0`, `transformers 5.26.0`, `chromadb 1.5.9`). | **Owner: maintainer.** Mitigated by embedded local `PersistentClient` only (no Chroma HTTP server exposed), authenticated single-operator upload only, and `HF_HUB_OFFLINE=1` runtime embedding mode. |

---

## Repeatable deployment, HTTPS proxy, upgrades and alerts (P1.2)

### 1. Pre-flight configuration validation

Before starting a fresh or upgraded deployment, validate `backend/.env` and
`backend/runner/config.json` without printing any secret values:

```bash
cd backend
# Strict production checks (requires HTTPS origins, ACA_COOKIE_SECURE=true, DEBUG!=true,
# 12-digit ACA_AWS_ACCOUNT_ID pin, immutable sha256: ACA_JOB_IMAGE, valid LLM provider,
# and runner/env state_backend parity):
python -m services.deploy_check --mode production

# Local HTTP development check:
python -m services.deploy_check --mode local

# Inside a running container or host with the runner token mounted:
python -m services.deploy_check --mode production --check-runtime
```

Exit code `0` confirms all required checks passed; exit code `2` lists concrete
remediation errors without echoing credentials.

### 2. Clean-host install with pinned release versions and HTTPS proxy

1. Clone the exact tagged release commit and pin `ACA_RELEASE_VERSION`:
   ```bash
   export ACA_RELEASE_VERSION=v1.0.0
   cp backend/.env.example backend/.env && chmod 600 backend/.env
   cp backend/runner/config.example.json backend/runner/config.json && chmod 600 backend/runner/config.json
   ```
2. Populate `backend/.env` (generate `ACA_OPERATOR_PASSWORD_HASH` via
   `python -m services.auth hash-password`, set `ACA_ALLOWED_ORIGINS=https://<domain>`,
   `ACA_COOKIE_SECURE=true`, `DEBUG=false`, `ACA_AWS_ACCOUNT_ID=<12-digit>`, and one LLM
   provider).
3. Build pinned images and capture the immutable Terraform job image digest:
   ```bash
   docker compose --profile build build terraform-job
   export ACA_JOB_IMAGE="$(docker image inspect aca-terraform-job:step7 --format '{{.Id}}')"
   docker compose build backend job-worker terraform-runner terraform-egress frontend
   docker compose --profile setup run --rm runner-token-init
   ```
4. Re-run `python -m services.deploy_check --mode production` with `ACA_JOB_IMAGE` exported.
5. Start behind the pinned HTTPS proxy overlay (`docker-compose.https.example.yml`, which
   terminates TLS via `caddy:2.10.2-alpine`, sets `Strict-Transport-Security`, and removes
   direct HTTP host port exposure from `frontend`):
   ```bash
   export ACA_DOMAIN=aca.example.com
   docker compose -f docker-compose.yml -f docker-compose.https.example.yml up -d
   ```
6. Confirm health and readiness:
   - `docker compose ps` shows `backend`, `job-worker`, and `terraform-runner` as `healthy`.
   - `GET https://<domain>/ready` returns HTTP `200`.
   - Authenticated `GET /ready/jobs`, `GET /ready/terraform`, and `GET /ready/alerts`
     return HTTP `200`.

### 3. Upgrade and rollback procedure

1. Confirm zero active `applying` or `reconciliation_required` actions via
   `GET /ready/alerts`.
2. Stop all writers (`docker compose stop frontend backend job-worker terraform-runner terraform-egress`)
   and create an encrypted five-volume backup with `SHA256SUMS` (see P1.1 above).
3. Checkout the new release tag, update `ACA_RELEASE_VERSION`, rebuild images, verify
   `python -m services.deploy_check --mode production`, and start the stack.
   - `ExecutionStore.initialize()` automatically takes a timestamped `schema-v<N>-*.sqlite3`
     backup under `app_data/backups/` before applying any SQLite schema migration.
4. **Rollback:** stop all writers, restore the five-volume backup into clean target
   volumes (never mixing old SQLite with new runner ledgers), set `ACA_RELEASE_VERSION`
   back to the previous tag, start the previous images, and verify `/ready` + `/ready/alerts`.

### 4. Operational alerts and diagnosing a stopped worker or runner

Query the authenticated operational alerts endpoint or run the CLI inside `backend`:

```bash
# HTTP probe (returns 200 for ok/warning, 503 for critical):
curl -sf -H "Authorization: Bearer $ACA_MCP_TOKEN" https://<domain>/ready/alerts

# CLI probe (exits 0=ok, 1=warning, 2=critical):
docker compose exec -T backend python -m services.alerts check

# Record outcome from your encrypted backup cron job:
docker compose exec -T backend python -m services.alerts record-backup --status ok
```

| Alert code | Severity | Meaning & diagnosis |
| --- | --- | --- |
| `worker_missing` | `critical` | `job-worker` heartbeat is missing or older than `60s`. Check `docker compose ps job-worker` and `docker compose logs --tail=50 job-worker`, then restart `job-worker`. |
| `runner_unavailable` | `critical` | `terraform-runner` failed authenticated readiness. Check `docker compose logs --tail=50 terraform-runner`, `ACA_JOB_IMAGE` digest, `runner_credentials/token` (`0400`), and `aca_terraform_jobs` internal network. |
| `reconciliation_required` | `critical` | One or more jobs/executions have uncertain mutation outcomes and remain target-locked. Inspect `uncertain_execution_ids` via `inspect_interrupted_action` and reconcile with `reconcile_action` after verifying AWS state; never bypass locks. |
| `backup_failed` / `backup_stale` | `critical` / `warning` | Last recorded backup failed or is older than `ACA_BACKUP_MAX_AGE_HOURS` (default `24`). Re-run the stopped-stack five-volume encrypted backup and call `python -m services.alerts record-backup --status ok`. |
| `storage_growth` | `warning` / `critical` | Local `app_data` + `chroma_data` exceeded `ACA_STORAGE_WARN_MB` (`250` MiB) or `ACA_STORAGE_CRIT_MB` (`1000` MiB). Inspect `unpruned_read_jobs` and run `python -m services.jobs prune` or expand volume capacity. |

---

## Workflow evidence report export (P1.3)

Export a readable, redacted before/after evidence report for any reviewed execution (or
scan-only audit) from persisted SQLite provenance without leaking raw AWS inventory,
credentials, private CIDRs/IPs, raw HCL, or SSH key material:

```bash
# CLI export (writes private 0600 file):
cd backend
python -m services.evidence_report --execution-id <execution_id> --format markdown --output evidence.md
python -m services.evidence_report --latest --format json --output evidence.json

# Authenticated HTTP download (requires browser session or MCP bearer token):
curl -sf -H "Authorization: Bearer $ACA_MCP_TOKEN" \
  "https://<domain>/reports/evidence?execution_id=<execution_id>&format=markdown&download=true" \
  -o evidence.md
```

The report is also available through the `export_evidence_report` MCP tool and via the
**Export Evidence (.md)** / **Export JSON** buttons inside **Execution History**.

Report guarantees:
- Includes AWS account/region/partition, UTC timestamps, before-change scan coverage,
  unknown/uninspected areas, confirmed findings, check score, reviewed action metadata,
  approval digest, proposer/approver/reconciler attribution, state transition timeline,
  execution outcome, target lock status, and post-change rescan comparison.
- Partial or failed scans omit check scores (`null`), list uninspected services and
  unknown check families explicitly, and state that absence of findings in uninspected
  areas does not confirm remediation.
- Uncertain or failed executions explicitly warn that remediation is not confirmed and
  that a post-change rescan alone does not prove termination or release the target lock.
- Raw unflagged inventory, credentials/tokens, PEM keys, private IPv4/IPv6 addresses and
  non-public CIDRs, raw HCL, IAM principal ARNs, and raw background job/LLM blobs are
  excluded or redacted while preserving public `0.0.0.0/0` and `::/0` exposure evidence.

## Audit and SIEM exports (Phase 6.3)

Export persisted scan findings for GitHub Code Scanning, SIEMs, and auditors. All routes
require authentication and `viewer` RBAC, honor exact `scan_id` / `account_id` / `region`
scoping, and send `Cache-Control: no-store`.

```bash
curl -sf -H "Authorization: Bearer $ACA_MCP_TOKEN" \
  "https://<domain>/reports/sarif?scan_id=<scan_id>&download=true" -o findings.sarif.json
curl -sf -H "Authorization: Bearer $ACA_MCP_TOKEN" \
  "https://<domain>/reports/findings.csv?scan_id=<scan_id>&download=true" -o findings.csv
curl -sf -H "Authorization: Bearer $ACA_MCP_TOKEN" \
  "https://<domain>/reports/compliance?scan_id=<scan_id>&format=markdown&download=true" -o compliance.md
```

The same exports are available through `export_findings_sarif`, `export_findings_csv`,
and `export_compliance_audit_report`, and from the Security panel download buttons.
Incomplete coverage keeps framework `pass_rate_pct` unset and never claims a clean account.
