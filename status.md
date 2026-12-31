# Agentic Cloud Assistant — project status

Updated: **31 December 2026** (UTC).

## Current position — 31 December 2026

Phase 6.3 audit and SIEM exports are implemented on `cursor/phase-6-3-audit-exports-b637` on top of `main` `27b557d` (Steps 1–9, P0.1/P0.2/P0.4, P1.1–P1.3, Phases 0–4, Phase 5.1–5.2, Phase 6.1–6.2, and the PR #26 / PR #27 review fixes).

- **Read-only scanners:** 13 AWS services (`ec2`, `s3`, `iam`, `security_groups`, `vpc`, `ebs`, `rds`, `cloudtrail`, `kms`, `lambda`, `eks`, `secrets_manager`, `guardduty`) and **28** deterministic rules in `RULE_WEIGHTS`.
- **Compliance:** all 28 rules map to CIS AWS Foundations Benchmark v3.0, SOC 2, NIST SP 800-53 Rev. 5 (`NIST_800_53`), and/or PCI-DSS v4.0 (`PCI_DSS_4_0`). `S3_BUCKET_VERSIONING_DISABLED` maps to SOC 2 `A1.2` and NIST `CP-9` only; CIS AWS v3.0.0 `2.1.2` is MFA Delete, not bucket versioning. Intentional PCI-DSS non-mappings are documented in `INTENTIONAL_NON_MAPPINGS`.
- **Audit exports:** SARIF 2.1.0, formula-safe CSV, and structured compliance audit reports (JSON/Markdown/CSV) are available from `/reports/sarif`, `/reports/findings.csv`, `/reports/compliance`, matching MCP tools, and Security panel download buttons.
- **Lambda Function URLs:** scanning and `verify_remediation` list every Function URL config, including aliases and versions, via `lambda:ListFunctionUrlConfigs`.
- **Playbooks:** 13 deterministic playbooks, including the five Phase 6.2 direct-API playbooks. EKS public-endpoint restriction waits for asynchronous `UpdateClusterConfig`, invalidates on `endpointPrivateAccess` drift, and falls back to IPv4-only server `admin_cidrs`.
- **IAM:** sandbox read-only policy includes `lambda:ListFunctionUrlConfigs` and omits `secretsmanager:GetSecretValue`. Optional playbook write actions are listed in `docs/sandbox-acceptance.md`.
- **Tests:** `backend/pytest.ini` registers the Phase 5.1, 5.2, 6.1, 6.2 and 6.3 suites in the default offline `python -m pytest` run. SQLite remains schema **v8**. MCP tools remain explicitly mapped in `TOOL_MIN_ROLE` (**57** tools).
- **Remaining v1 gates:** live sandbox AWS acceptance (`P0.3`) and clean-host release rehearsal plus `v1.0.0` tagging (`P1.4`). Post-v1 backlog: Phase 5.3 and 5.4.
- **Phase 6.3 verification (31 December 2026):** `cd backend && ../.venv/bin/python -m pytest -q` → **495 passed, 4 skipped**. Frontend `npm run lint && npm test && npm run build` passed (**55** tests).

## Audit & SIEM Exports (SARIF / CSV / NIST 800-53 / PCI-DSS) (Phase 6.3) — 31 December 2026

Implemented Phase 6.3 on branch `cursor/phase-6-3-audit-exports-b637` from `main` `27b557d`:

- **NIST 800-53 Rev. 5 and PCI-DSS v4.0 mappings (`backend/services/compliance.py`):** extended `FRAMEWORKS`, `CONTROLS`, and `RULE_COMPLIANCE_MAP` for all 28 rules. Empty tuples remain intentional non-mappings (for example `S3_BUCKET_VERSIONING_DISABLED` is not mapped to PCI-DSS; `EBS_VOLUME_UNENCRYPTED` is not mapped to PCI 3.5.1 because ACA cannot prove a volume stores cardholder data). Incomplete-coverage guards are unchanged: `unknown` / `not_applicable` / `pass_rate_pct=null`.
- **SARIF 2.1.0, CSV, and compliance audit exports (`backend/services/audit_export.py`):** deterministic SARIF with `$schema`, rule catalog, severity/level mapping, stable `finding_id` fingerprints, AWS account/region/resource locations, compliance tags, and SARIF suppressions for operator-suppressed findings. CSV exports neutralize formula injection. Compliance audit reports include framework pass/fail/unknown status, scan coverage, verified AWS identity, and active vs suppressed findings. Redaction reuses the evidence-report scrubber.
- **HTTP, MCP, RBAC, and UI:** authenticated `viewer` routes under `/reports/...` with `Content-Type`, `Content-Disposition`, and `Cache-Control: no-store`; MCP tools `export_findings_sarif`, `export_findings_csv`, and `export_compliance_audit_report` registered in `TOOL_MIN_ROLE` and Swagger; `SecurityPanel.jsx` shows NIST/PCI rollups and download buttons.
- **Tests:** `backend/tests/test_phase6_3_audit_exports.py` registered in `backend/pytest.ini`.
- **Verification (31 December 2026):** backend **495 passed, 4 skipped**; frontend lint/test/build passed (**55** tests); `git diff --check` clean.

## Review fixes: Lambda alias Function URLs and CIS 2.1.2 mapping (PR #27) — 30 December 2026

Merged PR #27 (`c2d8974`, merge `4c5a550`) after Phase 6.1/6.2:

- **Lambda alias Function URLs (`backend/services/aws_scanner.py`, `backend/services/remediation_playbooks.py`):** `GetFunctionUrlConfig` without a qualifier inspects only `$LATEST`. Scanning and targeted verification now paginate `list_function_url_configs` so a public (`AuthType=NONE`) alias or version URL is detected even when `$LATEST` has no Function URL. Qualifiers and per-URL metadata are recorded; `ResourceNotFoundException` means no URLs; access-denied or malformed responses remain unknown (`None`).
- **CIS mapping (`backend/services/compliance.py`):** removed the inaccurate CIS `2.1.2` mapping from `S3_BUCKET_VERSIONING_DISABLED`. In CIS AWS Foundations Benchmark v3.0.0, `2.1.2` is MFA Delete (`S3.20`). The rule remains mapped to SOC 2 `A1.2`.
- **IAM docs:** `docs/sandbox-acceptance.md` now requires `lambda:ListFunctionUrlConfigs`.
- **Tests:** Phase 5.1 / 5.2 / 6.1 / 6.2 modules stay registered in `backend/pytest.ini`. PR #27 recorded **488 passed, 4 skipped**.

## Review fixes: EKS playbook drift, async updates and IPv4 admin CIDRs (PR #26) — 30 December 2026

Merged PR #26 (`63ffd8a`, merge `6ccdf1f`) on top of Phase 6.2:

- **`endpointPrivateAccess` drift:** pre-apply verification invalidates `eks_restrict_endpoint` if private endpoint access changed after review, so `UpdateClusterConfig` cannot silently revert a post-review toggle.
- **Async `UpdateClusterConfig`:** after dispatch, the action polls `describe_update` / `describe_cluster` with a bounded timeout. Success requires update `Successful` and cluster `ACTIVE` with the reviewed CIDRs. Failed/cancelled updates are `failed`; a still-running update is `uncertain`. `verify_remediation` returns `verification_incomplete` while the cluster is `UPDATING`.
- **Mixed IPv4/IPv6 server `admin_cidrs`:** when the caller omits `admin_cidrs`, EKS fallback keeps only IPv4 policy CIDRs and rejects only if none remain. Explicit caller-supplied IPv6 CIDRs are still rejected.
- **Tests:** Phase 5/6 modules were registered in `backend/pytest.ini`. PR #26 recorded **487 passed, 4 skipped**.

## Expanded Guarded Direct-API Remediation Playbooks (Phase 6.2) — 28 December 2026

Implemented Phase 6.2 on branch `phase-6-2-expanded-playbooks` (stacked on Phase 6.1 `0bb6b8d`), adding **5 deterministic direct-API remediation playbooks** (bringing the catalog from 8 to **13 playbooks**) while preserving Step 6–8 SHA-256 `approval_digest` sealing, target locks, live pre-mutation drift checks, read-only reconciliation evidence, and target-specific `verify_remediation`:

- **Five new guarded direct-API actions (`backend/services/action_service.py`, `backend/services/reconciliation.py`):**
  - `rds_snapshot_private` (`propose_rds_snapshot_private`): supports both manual RDS DB snapshots (`RDS_SNAPSHOT_PUBLIC`) and Aurora DB cluster snapshots (`RDS_CLUSTER_SNAPSHOT_PUBLIC`); removes only `'all'` from the `restore` attribute while preserving private cross-account shares, locks `rds_snap:<hash>`, and verifies restore attributes have not drifted before dispatch.
  - `lambda_revoke_public` (`propose_lambda_revoke_public`): inspects `lambda:GetPolicy` for public wildcard statements, fails closed if any public statement lacks an explicit `Sid`, seals exact `statement_ids` + `RevisionId`, checks live drift, and removes only reviewed SIDs via `lambda:RemovePermission`.
  - `eks_restrict_endpoint` (`propose_eks_restrict_endpoint`): validates non-world-open IPv4 CIDRs against server-approved `resource_policy.admin_cidrs`, requires cluster `ACTIVE` state, preserves `endpointPrivateAccess`, checks live `publicAccessCidrs` drift, and calls `eks:UpdateClusterConfig`.
  - `iam_password_policy` (`propose_iam_password_policy`): upgrades weak/missing IAM account password policies to CIS baseline (`MinimumPasswordLength >= 14`, upper/lower/number/symbol requirements, 24-password reuse prevention, `<=90`-day rotation) while preserving stricter existing settings and locking `iam_pw:<hash>`.
  - `iam_deactivate_key` (`propose_iam_deactivate_key`): resolves either full key IDs or masked finding prefixes (`<user>/AKIA...`), keeps raw `access_key_id` stripped from `action_view` and `plan_output`, verifies key is still `Active` and >90 days stale at both propose and execute time, and reversibly deactivates via `iam:UpdateAccessKey(Status='Inactive')` (never deletes).
  - Extended `reconciliation.inspect_action()` with read-only live AWS inspection for all 5 new action types (keeping target locks held for operator review on uncertain outcomes).
- **Playbook catalog, MCP wiring & frontend UI (`backend/services/remediation_playbooks.py`, `backend/mcp_server.py`, `frontend/src/components/panels/SecurityPanel.jsx`):**
  - Registered `rds_make_snapshot_private`, `lambda_revoke_public_policy`, `eks_restrict_public_endpoint`, `iam_enforce_password_policy`, and `iam_deactivate_stale_key` in `PLAYBOOKS`, `render_playbook()`, `select_auto_playbook_for_finding()` (gating EKS auto-selection on server IPv4 `admin_cidrs`), `agent_run`, `propose_remediation_playbook`, and `SecurityPanel.jsx` `PLAYBOOK_FIX_MAP`.
  - Added comprehensive offline suite `backend/tests/test_phase6_2_expanded_playbooks.py` and updated `test_phase3_2_playbooks_and_verification.py`, `docs/release-checklist.md`, and `todo.md`.
- **Verification (28 December 2026 — pending CI / verification host):**
  - Local test/build execution skipped on this machine per operator request; run `cd backend && ../.venv/bin/python -m pytest -q` (including `tests/test_phase6_2_expanded_playbooks.py`) and `cd frontend && npm run lint && npm test && npm run build` in CI or on the verification host before merging.

## Deeper AWS Scanners: Lambda URLs & Execution Roles, EKS Audit Logging & Secrets Encryption, S3 Encryption & Versioning, Secrets Manager & GuardDuty (Phase 6.1) — 28 December 2026

Implemented Phase 6.1 on branch `phase-6-1-deeper-aws-scanners` (from `main` `d86a2e3`), expanding read-only AWS security coverage from 11 services / 20 rules to **13 services / 28 deterministic rules** while preserving strict `complete`/`partial`/`failed` coverage, fail-closed unknown (`None`) guards, CIS AWS v3.0 / SOC 2 compliance mappings, RBAC tool mapping, and target-specific post-fix verification:

- **Extended & new read-only AWS scanners (`backend/services/aws_scanner.py`):**
  - Extended `scan_s3()` with `get_bucket_encryption` (`encryption_enabled`, `encryption_algorithm`) and `get_bucket_versioning` (`versioning_enabled`, `versioning_status`), treating `ServerSideEncryptionConfigurationNotFoundError` as `False` and `AccessDenied` as unknown (`None`).
  - Extended `scan_lambda(region)` with `get_function_url_config` (`AuthType=NONE` vs `AWS_IAM`, `ResourceNotFoundException` → `False`) and per-role-cached IAM execution role inspection (`list_attached_role_policies`, `get_policy`/`get_policy_version`, `list_role_policies`, `get_role_policy`) flagging `AdministratorAccess` and unrestricted `Allow` `Action:*`/`Resource:*` policies.
  - Extended `scan_eks(region)` to extract control-plane `audit` logging (`logging.clusterLogging`) and Kubernetes `secrets` KMS envelope encryption (`encryptionConfig`) from `describe_cluster` with zero extra API calls.
  - Added `scan_secrets_manager(region)` inspecting `list_secrets` metadata (`RotationEnabled` only — strictly never calling `get_secret_value`).
  - Added `scan_guardduty(region)` inspecting `list_detectors` + `get_detector` to determine regional `has_enabled_detector` (`True` / `False` / `None`).
- **Eight new deterministic rules, coverage, health weights & compliance mapping (`backend/services/security_analyzer.py`, `backend/services/scan_coverage.py`, `backend/services/health_score.py`, `backend/services/compliance.py`):**
  - Added `S3_BUCKET_UNENCRYPTED` (MEDIUM), `S3_BUCKET_VERSIONING_DISABLED` (LOW), `LAMBDA_FUNCTION_URL_PUBLIC` (HIGH), `LAMBDA_EXECUTION_ROLE_OVERPRIVILEGED` (HIGH), `EKS_AUDIT_LOGGING_DISABLED` (MEDIUM), `EKS_SECRETS_NOT_ENCRYPTED` (MEDIUM), `SECRETS_MANAGER_ROTATION_DISABLED` (MEDIUM), and `GUARDDUTY_NOT_ENABLED` (HIGH).
  - Registered `secrets_manager` and `guardduty` in `SERVICE_ITEMS`, rule-level unknown tracking in `rule_coverage()` (backwards-compatible when legacy fixtures omit extended optional keys on `s3`/`lambda`/`eks`, while strictly marking `None`/malformed fields `partial`), all 8 weights in `RULE_WEIGHTS`, and authentic CIS AWS v3.0 (`2.1.2`, `1.16`) + SOC 2 (`CC6.1`, `CC6.3`, `CC6.6`, `CC6.7`, `CC7.2`, `A1.2`) mappings across all 28 rules.
- **MCP tools, RBAC, jobs, targeted verification & frontend UI (`backend/mcp_server.py`, `backend/services/rbac.py`, `backend/services/jobs.py`, `backend/docs_generator.py`, `backend/services/remediation_playbooks.py`, `frontend/src/api/awsIdentity.js`, `frontend/src/utils/assessment.js`, `frontend/src/components/panels/InfrastructurePanel.jsx`, `frontend/src/components/panels/SecurityPanel.jsx`):**
  - Exposed `scan_secrets_manager_secrets` and `scan_guardduty_detectors` (`viewer` in `TOOL_MIN_ROLE`, included in `PRUNABLE_READ_OPERATIONS`, Swagger `AWS Scanning` group, and `full_aws_scan`).
  - Added targeted `verify_remediation(execution_id)` support for all 8 new rules and mapped `s3_harden_bucket` to `S3_BUCKET_UNENCRYPTED` and `S3_BUCKET_VERSIONING_DISABLED` in backend + `SecurityPanel.jsx`.
  - Added `Secrets` and `GuardDuty` tiles/colors to `InfrastructurePanel` and `INFRASTRUCTURE_SERVICES` (13 services total), updated `docs/sandbox-acceptance.md` IAM policy (without `secretsmanager:GetSecretValue`), `docs/release-checklist.md`, and `todo.md`, and added `backend/tests/test_phase6_1_deeper_scanners.py`.
- **Verification (28 December 2026 — pending CI / verification host):**
  - Local test/build execution skipped on this machine per operator request; run `cd backend && ../.venv/bin/python -m pytest -q` (including new `tests/test_phase6_1_deeper_scanners.py`), `cd frontend && npm run lint && npm test && npm run build`, and `git diff --check` in CI or on the verification machine before merging.

## Compliance Framework Mapping (CIS AWS v3.0 / SOC 2) & Additional Remediation Playbooks (Phase 5.2) — 23 December 2026

Implemented Phase 5.2 on branch `phase-5-2-compliance-and-playbooks` (from `main` `0d10b9c`), mapping all 20 built-in deterministic rules to CIS AWS Foundations Benchmark v3.0 and SOC 2 Trust Services Criteria and adding 3 policy-validated remediation playbooks (8 total):

- **Compliance mapping & fail-closed rollups (`backend/services/compliance.py`, `backend/services/scan_coverage.py`, `backend/services/evidence_report.py`, `backend/mcp_server.py`, `backend/services/rbac.py`, `backend/docs_generator.py`):**
  - Mapped all 20 rules in `RULE_WEIGHTS` to `CIS_AWS_3_0` (17 controls across IAM, Storage, Logging, Networking) and `SOC2` (`CC6.1`, `CC6.2`, `CC6.6`, `CC6.7`, `CC7.1`, `CC7.2`; `LAMBDA_RUNTIME_DEPRECATED` mapped honestly to `SOC2 CC7.1` without fabricating a CIS AWS v3.0 ID).
  - Enforced strict coverage semantics in `compliance_summary()`: controls with incomplete/failed mapped rules report `unknown`, controls with 0 evaluated resources report `not_applicable`, and framework `pass_rate_pct` is `None` whenever any control is `unknown` or no controls are applicable. Suppressed findings are excluded from failing status while preserved in `suppressed_finding_count`.
  - Attached per-finding `compliance` control badges and top-level `compliance` rollups in `scan_coverage.assessment()` and `evidence_report.py` (JSON + Markdown table), and updated `evidence_report.py` coverage statements to reflect actual inspected service/rule counts (11 services / 20 rules) dynamically.
  - Added read-only MCP tool `get_compliance_mapping(framework="")` (`viewer` role in `TOOL_MIN_ROLE`, `"Security"` Swagger group).
- **Three new deterministic remediation playbooks (`backend/runner/policy.py`, `backend/services/action_service.py`, `backend/services/reconciliation.py`, `backend/services/remediation_playbooks.py`, `backend/mcp_server.py`):**
  - `kms_enable_key_rotation` (`direct_api` / `kms_enable_rotation`): validates enabled customer-managed symmetric `AWS_KMS` keys, seals `key_id` + `key_arn` into `approval_digest`, locks `kms:<hash>`, performs live drift check before `kms:EnableKeyRotation`, supports `reconciliation.inspect_action` + `verify_remediation`, and auto-selected in `agent_run`.
  - `ebs_enable_default_encryption` (`direct_api` / `ebs_default_encryption`): inspects `ec2:GetEbsEncryptionByDefault`, locks `ebs_default:<hash>`, checks drift before `ec2:EnableEbsEncryptionByDefault`, supports `reconciliation.inspect_action` + `verify_remediation` (with explicit caveat that existing unencrypted volumes still require snapshot migration).
  - `rds_create_private_network` (`terraform` / `terraform_apply`): added `aws_db_subnet_group` to `runner/policy.py` (taggable with `ACAWorkspace`, requiring >=2 owned/authorized private subnets) and renders a private RFC1918 VPC, two private subnets (`map_public_ip_on_launch = false`), `aws_db_subnet_group`, and private-CIDR DB security group (rejecting admin ports 22/3389).
- **Frontend compliance UI & playbook buttons (`frontend/src/utils/compliance.js`, `frontend/src/api/findings.js`, `frontend/src/components/panels/SecurityPanel.jsx`):**
  - Added CIS AWS v3.0 / SOC 2 rollup tiles with framework finding filter and expandable per-control breakdown, finding compliance control badges, local compliance recomputation in `applyFindingStateToAssessment`, and deterministic playbook review buttons for `KMS_KEY_ROTATION_DISABLED`, `EBS_VOLUME_UNENCRYPTED`, and `RDS_INSTANCE_PUBLIC`.
- **Verification (23 December 2026 — bare Python 3.14 stdlib host without `.venv` / Node):**
  - `python3 -m compileall -q` across all backend modules & tests passed (0 errors); `git diff --check` passed.
  - Pure-stdlib verification harness passed: `test_security_analyzer` (**28/28**), all 20-rule compliance mappings & complete/partial/not_applicable/suppressed rollups, SQLite `ExecutionStore` + `evidence_report` JSON/Markdown, KMS & EBS `action_service` propose/approve/execute/drift/uncertain reconciliation, and `rds_create_private_network` HCL + `runner/policy.py` plan validation.
  - `scripts/tests`: 11/14 launcher/tar tests passed under bare Python 3.14 (3 `ConfigurationTests` require `python-dotenv` in `.venv`).
  - **Pending full verification (requires `.venv` + Node 22 or GitHub Actions CI):** `cd backend && ../.venv/bin/python -m pytest -q` (including new `tests/test_phase5_2_compliance_and_playbooks.py`) and `cd frontend && npm run lint && npm test && npm run build` (including new `tests/compliance.test.js`).

## Extended AWS Scanners: KMS, Lambda, EKS, Aurora & CloudTrail Event Selectors (Phase 5.1) — 15 December 2026

Implemented Phase 5.1 on branch `phase-5-1-extended-aws-scanners` (from `main` `a8c5e63`), expanding read-only AWS security coverage from 8 services / 14 rules to **11 services / 20 deterministic rules** while preserving strict `complete`/`partial`/`failed` coverage, unknown (`None`) guards, RBAC tool mapping, and target-specific post-fix verification:

- **New & expanded AWS scanners (`backend/services/aws_scanner.py`):**
  - Added `scan_kms(region)` inspecting KMS keys and `get_key_rotation_status` strictly on enabled customer-managed symmetric (`SYMMETRIC_DEFAULT`, `AWS_KMS`) keys without misclassifying AWS-managed/asymmetric/disabled keys as unknown.
  - Added `scan_lambda(region)` inspecting resource-based policies (`get_policy`) for wildcard `Principal: "*"` statements lacking tenant/network restricting `Condition` keys (`aws:SourceAccount`, `aws:SourceArn`, `aws:PrincipalOrgID`, `aws:SourceVpc`, `aws:SourceIp`, etc.) and managed runtime metadata (skipping `PackageType == "Image"`).
  - Added `scan_eks(region)` inspecting `describe_cluster` `resourcesVpcConfig` (`endpointPublicAccess` + `publicAccessCidrs` checking for `0.0.0.0/0` / `::/0`).
  - Extended `scan_rds(region)` to inspect manual Aurora DB cluster snapshots (`describe_db_cluster_snapshots` + `describe_db_cluster_snapshot_attributes` for public `"all"` restore sharing).
  - Extended `scan_cloudtrail(region)` with `get_event_selectors` parsing both legacy `EventSelectors` (`IncludeManagementEvents=True`, `ReadWriteType="All"`) and `AdvancedEventSelectors` (full `eventCategory=Management` without narrowing filters, plus split `readOnly=true`/`false` coverage) and recording `is_organization_trail` + `has_active_management_event_trail`.
- **Six new deterministic rules, coverage & scoring (`backend/services/security_analyzer.py`, `backend/services/scan_coverage.py`, `backend/services/health_score.py`):**
  - Added `KMS_KEY_ROTATION_DISABLED` (MEDIUM), `LAMBDA_PUBLIC_POLICY` (HIGH), `LAMBDA_RUNTIME_DEPRECATED` (MEDIUM), `EKS_PUBLIC_ENDPOINT_UNRESTRICTED` (HIGH), `RDS_CLUSTER_SNAPSHOT_PUBLIC` (HIGH), and `CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE` (MEDIUM — fires only when an active multi-region trail exists without full management event coverage, avoiding double-penalizing `CLOUDTRAIL_NOT_MULTI_REGION`).
  - Registered `kms`, `lambda`, and `eks` in `SERVICE_ITEMS`, rule-level unknown tracking in `rule_coverage()`, and all 6 weights in `RULE_WEIGHTS`.
- **MCP tools, RBAC, jobs, targeted verification & frontend UI (`backend/mcp_server.py`, `backend/services/rbac.py`, `backend/services/jobs.py`, `backend/docs_generator.py`, `backend/services/remediation_playbooks.py`, `frontend/src/api/awsIdentity.js`, `frontend/src/utils/assessment.js`, `frontend/src/components/panels/InfrastructurePanel.jsx`):**
  - Exposed `scan_kms_keys`, `scan_lambda_functions`, and `scan_eks_clusters` (`viewer` role in `TOOL_MIN_ROLE`, included in `PRUNABLE_READ_OPERATIONS`, Swagger `AWS Scanning` group, and `full_aws_scan`).
  - Added targeted `verify_remediation(execution_id)` support for all 6 new rules.
  - Added `KMS`, `Lambda`, and `EKS` tiles/colors to `InfrastructurePanel` and `INFRASTRUCTURE_SERVICES` (11 services total), and updated IAM policy & scope docs in `docs/sandbox-acceptance.md`, `docs/release-checklist.md`, and `todo.md`.
- **Verification (15 December 2026):**
  - **Backend:** New `tests/test_phase5_1_extended_scanners.py` (**8/8 passed**) plus scanner/RBAC/playbooks/coverage/workflow/evidence/jobs/auth/costs/http/storage suites (**320 passed, 0 failed**) and `python -m compileall -q` passed.
  - **Frontend:** `npm run lint` (0 warnings), `npm test` (**51/51**), and `npm run build` (**0 warnings**, `72.97 kB` main bundle) all passed.
  - **Hygiene:** `git diff --check` passed.

## Cross-machine resume checkpoint — 14 December 2026

- **Latest merged `main` baseline:** `4c5a550` (Phase 6.1 merged at `18c102c`, Phase 6.2 + PR #26 at `6ccdf1f`, PR #27 at `4c5a550`).
- **Roadmap completion:** Steps 1–9, P0.1/P0.2/P0.4, P1.1–P1.3, Phases 0–2 hardening, Phase 3 (3.1–3.3), Phase 4 (4.1–4.2), Phase 5.1–5.2, and Phase 6.1–6.2 (including PR #26 / PR #27 review fixes) are **all implemented and merged on `main`**.
- **Database schema:** SQLite schema **v8** (`executions`, `metadata`, `sessions` w/ role & auth_source, `login_attempts`, `scans`, `action_requests`, `action_locks`, `action_events`, `jobs`, `job_requests`, `finding_states`, `users`, `audit_events`, `oidc_states`, `aws_accounts`, `scheduled_jobs`, `notification_deliveries`).
- **Next machine startup:**
  ```bash
  git fetch --prune
  git checkout main
  git pull --ff-only origin main
  ./scripts/setup.sh   # if lockfiles changed since last pull on that machine
  ```
- **What remains to work on next (v1.0.0 release gates):**
  1. **`P0.3` — Live disposable sandbox AWS acceptance** ([docs/sandbox-acceptance.md](docs/sandbox-acceptance.md)): run live STS/scan/cost/playbook/apply/destroy verification in an isolated sandbox AWS account and record dated results in `status.md`.
  2. **`P1.4` — Clean-host Docker/HTTPS release rehearsal & `v1.0.0` tag** ([docs/release-checklist.md](docs/release-checklist.md)): clean-host `deploy_check --mode production`, Compose + Caddy HTTPS startup, five-volume encrypted backup/restore + credential rotation drill, then `git tag -a v1.0.0`.

## Cross-account `AssumeRole` registry, scheduled background scans & webhooks (Phase 4.2) — 14 December 2026

Completed Phase 4.2 (wrapping up all planned roadmap features through Phase 4) on branch
`phase-4-2-cross-account-and-schedules` (from `main` `832f7be`), adding multi-account AWS
onboarding, opt-in recurring read-only scans, and signed webhook notifications while
preserving single-account defaults and all Step 6–8 / Phase 4.1 safety guardrails:

- **SQLite schema v8 (`backend/services/storage.py`):**
  - Added automatic pre-upgrade snapshot backup (`data/backups/schema-v{1..7}-*.sqlite3`,
    mode `0600`) and three new tables: `aws_accounts`, `scheduled_jobs`, and
    `notification_deliveries`.
  - Enforced 12-digit `account_id`, IAM role ARN account/partition parity, mandatory
    `ExternalId` (auto-generated and revealed once on creation/rotation, never returned by
    list endpoints), read-only scheduled operation allowlist (`full_aws_scan`,
    `estimate_costs`), active-schedule deletion protection, and atomic
    `claim_due_schedule` lease advancement.
- **Cross-account `sts:AssumeRole` & separate read/write roles (`backend/services/aws_connection.py`, `backend/services/job_worker.py`, `backend/http_app.py`):**
  - Extended `verify_connection(region, account_id=..., access='read'|'write')` to assume
    `read_role_arn` for read-only operations and `write_role_arn` for approved mutations
    (`DurationSeconds=900` + `ExternalId`), verifying `sts:GetCallerIdentity` matches the
    registered account ID and partition before any service call. Read-only onboarded
    accounts (no `write_role_arn`) and disabled accounts fail closed.
  - Updated `GET /auth/aws-identity?region=&account_id=` and added authenticated,
    RBAC-enforced REST routes for `/aws/accounts` (`admin` write, `viewer+` read),
    `/schedules` (`operator+` write, `viewer+` read), and `/notifications` (`viewer+` read),
    plus Nginx/Vite proxy routes.
- **Opt-in scheduler & signed webhook alerts (`backend/services/scheduler.py`, `backend/services/notifications.py`, `backend/services/deploy_check.py`, `backend/services/logging_config.py`):**
  - Added `process_due_schedules` (opt-in via `ACA_SCHEDULER_ENABLED=true`) hooked into
    `job_worker.run_once` so due read-only scans/cost checks enqueue once without duplicates.
  - Added `evaluate_schedule_notifications` and `deliver_webhook` supporting `generic` and
    `slack` payloads, HMAC-SHA256 signing (`ACA_WEBHOOK_SECRET` → `X-ACA-Signature`),
    deduplicated alerting on new active (non-suppressed) `HIGH` findings, AWS Budget alerts,
    and completed-month cost anomalies. Extended `deploy_check.py` and `logging_config.py`
    to validate automation settings and redact `external_id` / `ACA_WEBHOOK_SECRET`.
- **Frontend UI (`frontend/src/api/awsAccounts.js`, `frontend/src/api/awsIdentity.js`, `frontend/src/utils/preferences.js`, `frontend/src/contexts/ApiKeyContext.jsx`, `frontend/src/components/SettingsModal.jsx`):**
  - Added target AWS account selection to Settings & `ApiKeyContext` (persisting only valid
    12-digit `accountId`), admin cross-account onboarding with one-time `ExternalId` reveal,
    and operator+ schedule management + recent notification delivery view.
- **Verification (14 December 2026):**
  - **Backend:** New Phase 4.2 suite (`tests/test_phase4_2_cross_account_and_schedules.py`:
    **6/6 passed**), plus `test_aws_connection`, `test_jobs`, `test_storage`, `test_actions`,
    `test_phase4_1_rbac_and_oidc`, `test_phase3_1_scanners_and_lifecycle`, `test_workflow`,
    and `test_deploy_ops` (**151/151 passed** in 10.44s) and `python -m compileall -q` passed.
  - **Scripts & hygiene:** `.venv/bin/python -m unittest discover -s scripts/tests -v`
    passed (**14/14**); `git diff --check` passed.
  - **Frontend:** `npm run lint` (0 warnings), `npm test` (**51/51**, including new
    `tests/crossAccount.test.js`), and `npm run build` (**0 warnings**, `72.84 kB` main
    bundle) all passed.
- **Remaining v1 release gates:**
  - Live sandbox AWS acceptance (`P0.3`, specification in `docs/sandbox-acceptance.md`).
  - Clean-host release rehearsal & v1.0.0 tag (`P1.4`, procedure in `docs/release-checklist.md`).

## Multi-user RBAC, two-person approval & optional OIDC/SSO (Phase 4.1) — 14 December 2026

Completed Phase 4.1 on branch `phase-4-1-rbac-and-oidc` (from `main` `cc5aa60`), upgrading
authentication and authorization from single-operator access to multi-user RBAC with
optional two-person approval and self-hosted OIDC/SSO while preserving full backwards
compatibility with existing single-operator configurations:

- **SQLite schema v7 migration (`backend/services/storage.py`):**
  - Added automatic pre-upgrade snapshot backup (`data/backups/schema-v{1..6}-*.sqlite3`,
    mode `0600`) and additive migration adding `users` (local PBKDF2 & OIDC identities),
    role-scoped `audit_events`, single-use `oidc_states`, and `role`/`auth_source` columns
    on `sessions` (preserving legacy sessions as `env` / `admin`).
  - Added `create_user`, `get_user`, `get_user_by_oidc`, `list_users`, `update_user`,
    `delete_user`, `upsert_oidc_user`, `record_audit_event`, `list_audit_events`, and
    atomic `create_oidc_state` / `consume_oidc_state`. Role changes, password resets,
    disabling, or deleting a user immediately rotate `credential_tag` and revoke active
    sessions; deleting or demoting the last active admin is blocked.
- **RBAC policy, multi-user auth & two-person approval (`backend/services/rbac.py`, `backend/services/auth.py`, `backend/services/action_service.py`, `backend/mcp_server.py`, `backend/docs_generator.py`, `backend/http_app.py`, `backend/services/jobs.py`, `backend/services/evidence_report.py`):**
  - Defined `viewer` < `operator` < `approver` < `admin` hierarchy and mapped all 48
    registered MCP tools explicitly in `TOOL_MIN_ROLE` (unmapped tools fail closed to
    `admin`).
  - Enforced RBAC across direct HTTP routes (`http_app.py`), REST tool wrappers
    (`/tools/{name}` → HTTP `403`), and FastMCP middleware (`_RBACMiddleware` on `/mcp/`),
    plus `ACA_MCP_TOKEN_ROLE` bearer-token scoping and `approver`-only cancellation of
    queued `_approved_action` jobs.
  - Added optional two-person approval (`ACA_REQUIRE_DISTINCT_APPROVER=true`) enforced
    transactionally inside `ExecutionStore.claim_action` (`proposed_by` != approver on
    `approved=True`, recording `distinct_approver_denied` in `audit_events`), and included
    actor roles in workflow evidence reports.
  - Added admin REST routes (`GET/POST /auth/users`, `PATCH/DELETE /auth/users/{username}`,
    `GET /auth/audit-events`) and CLI subcommands (`create-user`, `list-users`, `set-role`,
    `disable-user`, `enable-user`, `reset-password`).
- **Optional OIDC/SSO login (`backend/services/oidc.py`, `backend/http_app.py`, `backend/services/deploy_check.py`, `backend/services/logging_config.py`):**
  - Implemented Authorization Code + PKCE (`S256`) flow (`/auth/providers`,
    `/auth/oidc/login`, `/auth/oidc/callback`) with single-use SQLite state, `HttpOnly`
    `SameSite=Lax` login-CSRF binding cookie, discovery issuer verification, asymmetric-only
    JWKS ID-token verification (`RS256`/`ES256`/`PS256`/`EdDSA`, rejecting `HS256`/`none`),
    nested claim role mapping (`ACA_OIDC_ROLE_CLAIM` + `ACA_OIDC_ROLE_MAPPING`), and
    fail-closed behavior when unmapped or disabled.
  - Extended `deploy_check.py` to validate OIDC/RBAC env settings (blocking
    `ACA_OIDC_ALLOW_INSECURE_HTTP=true` in production) and `logging_config.py` to scrub
    `ACA_OIDC_CLIENT_SECRET`, `code_verifier`, and OIDC tokens.
- **Frontend auth, OIDC & RBAC UI (`frontend/src/utils/rbac.js`, `frontend/src/api/users.js`, `frontend/src/api/session.js`, `frontend/src/contexts/AuthContext.jsx`, `frontend/src/components/LoginPage.jsx`, `frontend/src/components/UserManagementModal.jsx`, `frontend/src/components/ui/Topbar.jsx`, `frontend/src/components/ui/ActionReview.jsx`, `frontend/src/components/Dashboard.jsx`, `frontend/src/App.jsx`, `frontend/src/components/panels/JobsPanel.jsx`, `frontend/src/components/panels/TerraformPanel.jsx`, `frontend/src/components/panels/SecurityAgentPanel.jsx`):**
  - Added `LoginPage` SSO button discovery (`/auth/providers`) and safe `?auth_error=`
    handling, Topbar user/role badge and admin-only lazy-loaded `UserManagementModal`
    (users + audit log), and role / two-person approval gating across `ActionReview`,
    `TerraformPanel`, `SecurityAgentPanel`, and `JobsPanel`.
- **Verification (14 December 2026):**
  - **Backend:** New Phase 4.1 suite (`tests/test_phase4_1_rbac_and_oidc.py`: **9/9 passed**),
    loopback process recovery & runner suites (`tests/test_process_recovery.py` +
    `tests/test_runner.py`: **82/82 passed**), updated storage/jobs/workflow/Phase 3.1 suites
    (**50/50 passed**), and `python -m compileall -q` all passed (note: 1 `pypdf` test in
    `test_ai_rag_p04.py` and 4 optional `chromadb` tests await `./scripts/setup.sh` refresh
    of the local macOS `.venv`).
  - **Scripts & hygiene:** `.venv/bin/python -m unittest discover -s scripts/tests -v`
    passed (**14/14**); `git diff --check` passed.
  - **Frontend:** `npm run lint` (0 warnings), `npm test` (**48/48**, including new
    `tests/rbac.test.js`), and `npm run build` (**0 warnings**, `58.95 kB` main bundle,
    lazy `UserManagementModal` `8.47 kB`) all passed.
- **Remaining v1 release gates & Phase 4 roadmap:**
  - Live sandbox AWS acceptance (`P0.3`, specification in `docs/sandbox-acceptance.md`).
  - Clean-host release rehearsal & v1.0.0 tag (`P1.4`, procedure in `docs/release-checklist.md`).
  - Phase 4.2: Cross-account `AssumeRole` onboarding & scheduled background scans.

## FinOps enhancements: AWS Budgets, Cost Forecast, breakdowns & idle-resource signals (Phase 3.3) — 10 December 2026

Completed Phase 3.3 (wrapping up all of Phase 3) on branch `phase-3-3-finops-enhancements`
(from `main` `be82f1b`), expanding FinOps visibility while preserving currency, estimation,
and missing-data safety guarantees:

- **AWS Budgets & Cost Explorer forecast (`backend/services/cost_analyzer.py`):**
  - Added `get_budgets_status()` (`budgets:ViewBudget` / `DescribeBudgets` with pagination
    cycle checks, currency/limit validation, `exceeded` / `forecast_exceeded` / `warning` /
    `ok` / `unknown` states, and explicit `unpermitted` handling without leaking raw SDK
    errors or fabricating zero budgets).
  - Added `get_cost_forecast(as_of, prediction_interval_level=80)` (`ce:GetCostForecast`)
    explicitly flagged as `estimated: True`, `is_forecast: True` with prediction interval
    bounds (`lower_bound`, `upper_bound`) and explicit non-invoice notice, distinguishing
    `unpermitted`, `not_available` (`DataUnavailableException`), and `failed`.
- **Multi-dimension breakdowns & deterministic idle-resource signals (`backend/services/cost_analyzer.py`, `backend/mcp_server.py`, `backend/docs_generator.py`, `backend/services/jobs.py`):**
  - Generalized Cost Explorer grouping to support `SERVICE`, `REGION` (`get_cost_by_region`),
    `USAGE_TYPE` (`get_cost_by_usage_type`), and activated cost-allocation `TAG` keys
    (`get_cost_by_tag` stripping `<key>$` prefixes and reporting `untagged_amount` and
    `untagged_percentage`).
  - Added `analyze_idle_resources(scan_data, sg_usage)` correlating read-only EC2/EBS/SG
    scans into deterministic `STOPPED_EC2_WITH_ATTACHED_EBS`, `UNATTACHED_EBS_VOLUME`, and
    `UNATTACHED_SECURITY_GROUP` (excluding VPC `default` SG) signals with explicit
    operational caveats and `unknown` coverage preservation (never fabricating dollar
    savings or treating denied scans as zero).
  - Exposed `get_aws_budgets_status` and `get_finops_idle_signals` MCP tools (registered in
    `docs_generator.py` and `PRUNABLE_READ_OPERATIONS`), wired optional `tag_key` and
    `idle_signals` into `estimate_costs` and `get_cost_with_summary`, and documented
    optional `ce:GetCostForecast` and `budgets:ViewBudget` in `docs/sandbox-acceptance.md`.
- **Frontend FinOps UI & helpers (`frontend/src/utils/cost.js`, `frontend/src/components/panels/CostPanel.jsx`, `frontend/src/components/Dashboard.jsx`, `frontend/src/api/awsIdentity.js`):**
  - Added `forecastView`, `budgetsView`, `breakdownView`, and `idleSignalsView` helpers in
    `cost.js`, bound `get_aws_budgets_status` and `get_finops_idle_signals` to verified AWS
    identity, and updated `CostPanel` with a month-end forecast tile, AWS Budgets list,
    `Service`/`Region`/`Usage Type`/`Tag` dimension switcher with cost-allocation tag query
    input, and Idle Resource Signals section.
- **Verification (10 December 2026):**
  - **Backend:** `cd backend && ../.venv/bin/python -m pytest -q` passed
    (**443 passed, 0 skipped** in 170.58s, including 23/23 tests in `tests/test_costs.py`);
    `python -m compileall -q` passed.
  - **Scripts & hygiene:** `.venv/bin/python -m unittest discover -s scripts/tests -v`
    passed (**14/14**); `git diff --check` passed.
  - **Frontend:** `npm run lint`, `npm test` (**44/44**), and `npm run build`
    (**0 warnings**, `64.85 kB` main bundle) all passed.
- **Remaining v1 release gates:**
  - Live sandbox AWS acceptance (`P0.3`, specification in `docs/sandbox-acceptance.md`).
  - Clean-host release rehearsal & v1.0.0 tag (`P1.4`, procedure in `docs/release-checklist.md`).

## Deterministic remediation playbooks & target-specific post-fix verification (Phase 3.2) — 9 December 2026

Completed Phase 3.2 on branch `phase-3-2-remediation-playbooks-and-verification` (from `main` `95d2a51`),
adding deterministic policy-validated remediation templates, execution-to-finding linkage,
and targeted single-resource post-fix verification while keeping all Step 6–8 safety
guardrails intact:

- **Deterministic remediation playbooks (`backend/services/remediation_playbooks.py`, `backend/services/action_service.py`, `backend/services/reconciliation.py`):**
  - Added 5 deterministic, LLM-free playbooks validated against `runner/policy.py`:
    - `sg_revoke_public_ingress` (direct AWS API `sg_revoke` for `SSH_PORT_OPEN`, `RDP_PORT_OPEN`, `UNRESTRICTED_ALL_TRAFFIC`)
    - `sg_restrict_to_admin_cidrs` (direct AWS API `sg_restrict` revoking `0.0.0.0/0` / `::/0` on SSH/RDP and authorizing validated non-public CIDRs checked against server `resource_policy.admin_cidrs`, with both revoke and authorize payloads sealed into `approval_digest`, shared SG target lock, pre-mutation drift invalidation, and `reconciliation.inspect_action` support)
    - `s3_harden_bucket` (policy-compliant Terraform HCL enforcing all 4 S3 Public Access Block flags, AES256 encryption, and versioning while respecting `resource_policy.authorized_targets.aws_s3_bucket`)
    - `vpc_create_private_network` (RFC1918 private VPC + two private subnets with `map_public_ip_on_launch = false`)
    - `sg_create_restricted_terraform` (policy-compliant replacement security group restricted to approved `admin_cidrs`)
  - Linked `finding_id`, `resource_id`, `resource_type`, `rule`, and `playbook_id` onto Terraform and direct SG proposals without altering existing `seal()` digests for prior action types.
- **Target-specific post-fix verification (`backend/services/remediation_playbooks.py`, `backend/mcp_server.py`, `backend/docs_generator.py`):**
  - Added `verify_remediation(execution_id)` (plus `list_remediation_playbooks` and `propose_remediation_playbook` MCP tools), re-inspecting only the remediated target resource across SG, S3, EBS, RDS instance/snapshot, IAM user MFA/stale keys/root MFA/password policy, CloudTrail, and default VPC rules, and reporting `verified_fixed`, `still_vulnerable`, or `verification_incomplete` (refusing to mark uncertain/failed/incomplete/unlinked executions as fixed).
  - Updated `agent_run` to prefer deterministic playbooks for SG ingress, authorized S3 buckets, and default VPCs before falling back to policy-gated LLM HCL generation, and persisted targeted verification summaries onto execution records.
- **Frontend UI & account-bound wiring (`frontend/src/api/awsIdentity.js`, `frontend/src/utils/assessment.js`, `frontend/src/components/Dashboard.jsx`, `frontend/src/components/panels/SecurityAgentPanel.jsx`, `frontend/src/components/panels/SecurityPanel.jsx`, `frontend/src/components/panels/ExecutionHistoryPanel.jsx`):**
  - Bound `propose_remediation_playbook` and `verify_remediation` to verified AWS account/region identity in `awsIdentity.js`.
  - Added playbook badges, linked `finding_id` display, and primary **Verify Target Resource** (`verify_remediation`) controls in `SecurityAgentPanel`; added deterministic playbook fix buttons (`s3_harden_bucket`, `vpc_create_private_network`, `UNRESTRICTED_ALL_TRAFFIC` direct fix) in `SecurityPanel`; added linked finding metadata, verification status badges, and **Verify Target** buttons in `ExecutionHistoryPanel`.
- **Verification (9 December 2026):**
  - **Backend:** `cd backend && ../.venv/bin/python -m pytest -q` passed
    (**439 passed, 0 skipped** in 146.14s, including 9 new tests in
    `backend/tests/test_phase3_2_playbooks_and_verification.py`);
    `python -m compileall -q` passed.
  - **Scripts & hygiene:** `.venv/bin/python -m unittest discover -s scripts/tests -v`
    passed (**14/14**); `git diff --check` passed.
  - **Frontend:** `npm run lint`, `npm test` (**43/43**), and `npm run build`
    (**0 warnings**, `64.73 kB` main bundle) all passed.
- **Remaining v1 release gates:**
  - Live sandbox AWS acceptance (`P0.3`, specification in `docs/sandbox-acceptance.md`).
  - Clean-host release rehearsal & v1.0.0 tag (`P1.4`, procedure in `docs/release-checklist.md`).

## Expanded AWS scanners, 14 deterministic rules & finding lifecycle states (Phase 3.1) — 9 December 2026

Completed Phase 3.1 on branch `phase-3-1-scanners-and-finding-lifecycle` (from `main` `9590d69`),
expanding read-only AWS coverage from 5 services / 7 rules to 8 services / 14 rules and
adding durable finding IDs and operator lifecycle states:

- **Expanded read-only AWS scanners & MCP tools (`backend/services/aws_scanner.py`, `backend/mcp_server.py`, `backend/services/jobs.py`, `backend/docs_generator.py`):**
  - Added `scan_ebs` (`ec2:DescribeVolumes`), `scan_rds` (`rds:DescribeDBInstances`,
    `rds:DescribeDBSnapshots`, `rds:DescribeDBSnapshotAttributes`), and `scan_cloudtrail`
    (`cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`), plus IAM account checks
    (`iam:GetAccountPasswordPolicy`, `iam:GetAccountSummary` for root MFA, and access-key
    creation timestamps).
  - Wired all 8 services into `full_aws_scan`, exposed `scan_ebs_volumes`,
    `scan_rds_resources`, and `scan_cloudtrail_trails`, and registered them in
    `PRUNABLE_READ_OPERATIONS` while preserving strict `complete`/`partial`/`failed`
    coverage and `null` for denied/unknown checks.
- **14 deterministic security rules & suppression-aware check scoring (`backend/services/security_analyzer.py`, `backend/services/scan_coverage.py`, `backend/services/health_score.py`):**
  - Added `IAM_ROOT_NO_MFA`, `IAM_PASSWORD_POLICY_WEAK`, `IAM_ACCESS_KEY_STALE`,
    `EBS_VOLUME_UNENCRYPTED`, `RDS_INSTANCE_PUBLIC`, `RDS_SNAPSHOT_PUBLIC`, and
    `CLOUDTRAIL_NOT_MULTI_REGION` alongside the existing 7 rules.
  - Replaced list-index finding identifiers with content-addressed `stable_finding_id(...)`
    (`fnd_<sha256[:16]>`) scoped by account, region, rule, resource, and discriminator.
  - Updated `health_score(...)` with weights for all 14 rule families and excluded
    actively suppressed findings from failing-rule penalties while reporting
    `suppressed_findings`.
- **SQLite schema v6 & lifecycle API/UI (`backend/services/storage.py`, `backend/http_app.py`, `frontend/src/api/findings.js`, `frontend/src/utils/assessment.js`, `frontend/src/components/Dashboard.jsx`, `frontend/src/components/panels/SecurityPanel.jsx`, `frontend/src/components/panels/InfrastructurePanel.jsx`, `frontend/nginx.conf`, `frontend/vite.config.js`):**
  - Upgraded SQLite from schema v5 to v6 (with automatic pre-upgrade backup under
    `data/backups/schema-v5-*.sqlite3`), adding persistent `finding_states`
    (`acknowledged` / `suppressed`, reason, actor, updated timestamp, optional UTC expiry).
  - Added authenticated `GET /findings/states`, `POST /findings/{finding_id}/state`,
    `DELETE /findings/{finding_id}/state`, MCP tools `list_finding_states` /
    `set_finding_state`, `/findings` Vite/Nginx proxy routes, Acknowledge/Suppress/Restore
    controls in `SecurityPanel`, and all 8 service tiles (`EC2`, `S3`, `IAM`, `SG`, `VPC`,
    `EBS`, `RDS`, `Trail`) in `InfrastructurePanel`.
- **Documentation & sandbox IAM alignment (`docs/sandbox-acceptance.md`, `docs/omarchy-aws-setup.md`, `docs/release-checklist.md`, `docs/operations.md`, `todo.md`):**
  - Added the 8 new read-only IAM actions to `IdentityAndReadOnlyScans` in
    `docs/sandbox-acceptance.md` and updated release notes, operations data inventory,
    and setup guides to reflect 8 services, 14 rules, and SQLite schema v6.
- **Verification (9 December 2026):**
  - **Backend:** `cd backend && ../.venv/bin/python -m pytest -q` passed
    (**430 passed, 0 skipped** in 141.40s, including `test_phase3_1_scanners_and_lifecycle.py`,
    HTTP `TestClient`, real ChromaDB, and real `all-MiniLM-L6-v2` tests);
    `python -m compileall -q` passed.
  - **Scripts & hygiene:** `.venv/bin/python -m unittest discover -s scripts/tests -v`
    passed (**14/14**); `git diff --check` passed.
  - **Frontend:** `npm run lint`, `npm test` (**42/42**, including `findings.test.js` and
    8-service `infrastructureInventory` coverage), and `npm run build` (**0 warnings**,
    `62.09 kB` main bundle) all passed.
- **Remaining v1 release gates:**
  - Live sandbox AWS acceptance (`P0.3`, specification in `docs/sandbox-acceptance.md`).
  - Clean-host release rehearsal & v1.0.0 tag (`P1.4`, procedure in `docs/release-checklist.md`).

## Live P0.4 AI/RAG acceptance & P1.4 release-rehearsal tooling — 7 December 2026

Completed the live `P0.4` acceptance gate end-to-end against local Ollama (`qwen3.5:4b`),
real `all-MiniLM-L6-v2` embeddings, real `chromadb 1.5.9`, and real `pypdf 7.3.0`, and
prepared `P1.4` clean-host release rehearsal documentation on branch
`p0-4-live-verification-and-p1-4-prep` (from `main` `5341f81`):

- **Live-testing fixes surfaced by real Ollama `qwen3.5:4b` runs (`backend/services/llm_service.py`, `backend/services/terraform_service.py`):**
  - Added `_post_ollama_chat(...)` sending `"think": False` by default (override via
    `ACA_OLLAMA_THINK=true`) with automatic single-retry fallback when a non-thinking
    model returns HTTP 400 `"does not support thinking"`, resolving >180s CPU timeouts
    on local reasoning models (`qwen3.5:4b` response time dropped to ~1.3s for short prompts).
  - Aligned Terraform `SYSTEM_PROMPT` with `backend/runner/policy.py` (underscore-only
    resource labels `[A-Za-z_][A-Za-z0-9_]*`, `random_id` `byte_length = 4`, `region`
    in `provider "aws"`, explicit S3 companion resource blocks) and set Ollama Terraform
    generation temperature to `0.1`.
  - Hardened `validate_terraform_syntax(...)` and `generate_terraform(...)` so
    blockless/comment-only refusal HCL (`# Unsupported...`) and explicit
    `resource_type: "unsupported"` outputs fail static validation (`valid: False`)
    instead of appearing policy-valid.
- **Repeatable live P0.4 harness & P1.4 release checklist (`scripts/verify_p04_live.py`, `docs/release-checklist.md`, `backend/tests/test_ai_rag_p04.py`):**
  - Added `scripts/verify_p04_live.py --provider ollama|groq|anthropic [--model NAME]`
    exercising real `pypdf` upload/replacement + cold-restart persistence, grounded RAG
    answer with `doc_id` citation, security findings summary, policy-valid S3 Terraform
    generation, adversarial IAM/`local-exec` blocking, and unreachable-provider
    `LLMProviderError` handling (zero AWS calls).
  - Added `docs/release-checklist.md` with exact pinned v1.0.0 candidate versions,
    step-by-step clean-host `P1.4` rehearsal commands, and the v1.0.0 release-notes
    template (supported resources, explicit gaps, persistent volume/backup needs).
  - Added regression unit tests in `backend/tests/test_ai_rag_p04.py` for Ollama
    `think: false` fallback and blockless comment-only HCL rejection.
- **Live & Docker verification (7 December 2026):**
  - **Live P0.4 (`scripts/verify_p04_live.py --provider ollama --model qwen3.5:4b` with `HF_HUB_OFFLINE=1`):**
    **PASSED** all 5 checks — `pdf_replacement_and_restart: true` (`sources_after_restart: ["acme-live-policy", "aws-iam-security"]`),
    `live_rag_answer: true` (`cites_doc_id: true`, 751 chars), `live_security_summary: true`
    (316 chars), `live_terraform_generation: true` (`aws_s3_bucket`, 1235 bytes HCL passing
    `runner.policy.validate_source`; adversarial IAM + `local-exec` blocked), and
    `unreachable_provider_error: true` (`reason: "unavailable"`).
  - **Docker Engine 29.10.1 checks:**
    `docker compose -f docker-compose.yml config -q` and
    `ACA_DOMAIN=aca.example.test docker compose -f docker-compose.yml -f docker-compose.https.example.yml config -q`
    passed; `python -m runner.smoke --image sha256:ab19206e50d88b8861258f926343792db63348cd153a56d78a98703792e44bdd`
    passed with zero AWS credentials; disposable production `frontend` Docker image
    (`node:22-alpine` → `nginx:alpine`) built cleanly in 39.4s and was removed.
  - **Full automated suites:** Backend `pytest` (**418 passed, 0 skipped** with real
    ChromaDB `1.5.9`, real `all-MiniLM-L6-v2`, and `pypdf 7.3.0`), `compileall`,
    `bash -n`, `scripts/tests` (**14/14**), and frontend `npm run lint` / `npm test`
    (**37/37**) / `npm run build` (**0 warnings**, `59.13 kB` main chunk) all passed.
- **Remaining v1 release gates:**
  - Live sandbox AWS acceptance (`P0.3`, specification in `docs/sandbox-acceptance.md` — awaits operator disposable sandbox AWS account).
  - Clean-host release rehearsal & v1.0.0 tag (`P1.4`, procedure in `docs/release-checklist.md`).

## Backend lockfile CVE refresh, production embedding verification & LLM failure hardening (P0.4) — 6 December 2026

Implemented `P0.4` backend dependency refresh, `PyPDF2` → `pypdf` migration, real
`all-MiniLM-L6-v2` + `chromadb 1.5.9` verification, and LLM provider failure-mode
hardening on branch `p0-4-ai-rag-lockfile-refresh` (from `main` `e986096`):

- **Backend lockfile CVE refresh & `pypdf` migration (`backend/requirements.in`, `backend/requirements-test.in`, `backend/requirements.txt`, `backend/requirements-test.txt`, `.github/workflows/checks.yml`, `docs/operations.md`):**
  Replaced deprecated `pypdf2==3.0.1` with `pypdf==7.3.0` (`extract_pdf_text` in
  `backend/rag/rag_service.py`, wired into `POST /rag/documents/upload` and
  `rag_upload_file`) and re-compiled both Python 3.11 lockfiles with `uv pip compile --upgrade`.
  Upgraded `dnspython` → `2.9.2`, `fastmcp` → `3.4.13`, `filelock` → `4.3.3`,
  `opentelemetry-api` → `1.46.1`, `python-multipart` → `0.0.34`, `oauthlib` → `4.0.1`,
  `sentence-transformers` → `6.3.0`, `transformers` → `5.26.0`, and `chromadb` → `1.5.9`
  (also updated CI `vector-store` job to `chromadb==1.5.9`).
  `pip-audit --no-deps --disable-pip` now reports **0 known vulnerabilities** on
  `backend/requirements-test.txt` and `backend/requirements-runner.txt`, and drops
  `backend/requirements.txt` from 64 advisories across 10 packages to only 5 upstream
  `chromadb 1.5.9` advisories with no published fix yet (mitigated by local embedded
  `PersistentClient` and authenticated single-operator uploads).
- **LLM failure-mode hardening & unified untrusted-knowledge delimiting (`backend/services/llm_service.py`, `backend/services/terraform_service.py`, `backend/rag/rag_service.py`, `backend/mcp_server.py`, `backend/http_app.py`):**
  Added structured `LLMProviderError` + `request_llm_text(...)` and `raise_on_error`
  handling across Groq, Anthropic, and Ollama so timeouts, connect errors, non-200
  non-JSON HTTP errors, and empty/whitespace responses never clobber confirmed security
  findings, billing reports, or retrieved RAG chunks (`run_security_analysis_with_summary`,
  `get_cost_with_summary`, and `rag_query_tool` preserve deterministic summaries/data
  and surface `summary_error`/`llm_error`). Hardened `terraform_service.py` with
  non-empty credential checks, explicit provider timeouts, empty/malformed HCL rejection,
  `ollama_model_name` forwarding, and explicit policy-failure gating in `agent_run`
  before `propose_terraform`. Unified `format_untrusted_knowledge_block(...)` across
  `rag_query_tool`, `aws_chat`, and `generate_terraform_from_request` so uploaded
  documents are always delimited and tag-escaped as untrusted reference data.
- **Production AI/RAG test suite & real `all-MiniLM-L6-v2` verification (`backend/tests/test_ai_rag_p04.py`, `backend/pytest.ini`):**
  Added 10 tests covering `pypdf` multipart/base64 upload/replacement and corrupt PDF
  rejection, untrusted-knowledge delimiting in `aws_chat` and Terraform generation,
  timeout/empty/unavailable/502 error handling across all 3 LLM providers, policy-bypass
  blocking in `agent_run`, and a full-stack test exercising real `all-MiniLM-L6-v2` +
  `chromadb.PersistentClient` + `pypdf` PDF replacement + cold-restart persistence.
- **Verification (6 December 2026):**
  - `uv pip check` passed in both `/tmp/aca-p04-test-venv` (`requirements-test.txt` +
    `chromadb 1.5.9`) and `/tmp/aca-p04-full-venv` (locked `requirements.txt` with
    CPU PyTorch `2.15.0+cpu`, `sentence-transformers 6.3.0`, `transformers 5.26.0`,
    `chromadb 1.5.9`, `pypdf 7.3.0`).
  - Real `all-MiniLM-L6-v2` 22-case RAG evaluation (`HF_HUB_OFFLINE=1` with cached
    weights): `hit_at_1: 1.0`, `source_recall_at_3: 1.0`, `mean_reciprocal_rank: 1.0`,
    `negative_query_accuracy: 0.8`, `filter_violations: 0`, `prompt_isolation_violations: 0`.
  - Full backend `pytest` in `/tmp/aca-p04-full-venv` (`HF_HUB_OFFLINE=1`): **417 passed,
    0 skipped** (including real ChromaDB, cold-restore journal recovery, and real
    `all-MiniLM-L6-v2` embedding + `pypdf` tests).
  - `compileall`, `bash -n`, script `unittest` (**14/14**), and frontend `npm run lint`,
    `npm test` (**37/37**), and `npm run build` (**0 warnings**, `59.13 kB` main chunk)
    all passed.
- **Remaining release gates:**
  - Live LLM provider round-trip check under `P0.4` (one configured `GROQ_API_KEY`,
    `ANTHROPIC_API_KEY`, or running local `ollama serve` model for real security summary
    + Terraform HCL generation — not executed here because no provider API key is
    configured in local `backend/.env` and `ollama serve` is stopped).
  - Live sandbox AWS acceptance (`P0.3`, specification in `docs/sandbox-acceptance.md`).
  - Clean-host release rehearsal + release tag (`P1.4`).

## Workflow evidence report export (P1.3) — 5 December 2026

Implemented `P1.3` readable, redacted before/after workflow evidence reporting on top of
`031b85b`:

- **Evidence report builder & Markdown renderer (`backend/services/evidence_report.py`, `backend/services/logging_config.py`, `backend/services/storage.py`, `backend/services/action_service.py`):**
  Added `build_evidence_report(...)`, `render_markdown_report(...)`, and the CLI
  (`python -m services.evidence_report [--execution-id ID | --latest] [--format markdown|json] [--output PATH]`
  writing `0600` files). Persisted sanitized confirmed finding summaries, severity counts,
  `health_score`, and `recorded_at` inside SQLite `scans` without storing raw AWS
  inventory, and linked `agent_run` Terraform proposals to their triggering `scan_id`.
  Extracted shared `redact_text(...)` in `logging_config.py` and added `redact_sensitive_text(...)`
  to scrub credentials, tokens, PEM keys, URL passwords, SSH public keys, sensitive HCL
  fields, and private/internal IPv4/IPv6 addresses and non-public CIDRs while preserving
  public `0.0.0.0/0` and `::/0` exposure evidence. Enforced accurate deterministic wording
  for partial/failed scans (omitting check scores, listing unknown/uninspected areas, never
  claiming remediation from uninspected areas) and uncertain/failed outcomes (explicitly
  preserving target-lock warnings even when a post-change rescan observes zero findings).
- **Authenticated HTTP, MCP & proxy wiring (`backend/http_app.py`, `backend/mcp_server.py`, `frontend/nginx.conf`, `frontend/vite.config.js`):**
  Added authenticated `GET /reports/evidence` (`Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff`, optional `download=true` attachment header with
  sanitized filenames), the `export_evidence_report` MCP tool, and `/reports` reverse-proxy
  routes in Nginx and Vite.
- **Frontend export UI (`frontend/src/api/reports.js`, `frontend/src/components/panels/ExecutionHistoryPanel.jsx`, `frontend/tests/reports.test.js`):**
  Added **Export Evidence (.md)** and **Export JSON** download buttons to expanded
  executions in **Execution History** backed by `authFetch`, plus 3 frontend unit tests.
- **Tests & documentation (`backend/tests/test_evidence_report.py`, `backend/pytest.ini`, `docs/operations.md`):**
  Added 5 offline end-to-end and unit tests verifying completed before/after workflows,
  unflagged inventory/credential/private-CIDR redaction, partial scans, uncertain outcomes
  with post-change rescans, rejected/legacy/error cases, and `0600` CLI output; documented
  CLI/HTTP/UI export usage and redaction boundaries in `docs/operations.md`.
- **Verification (5 December 2026):** `compileall`, `bash -n`, and `git diff --check`
  passed; full backend `pytest` passed (**404 passed, 3 optional real-Chroma skipped** in
  temporary Python 3.11 locked test env `/tmp/aca-p13-venv`, `.venv` untouched); launcher
  and restore `unittest` passed (**14/14**); frontend `npm run lint`, `npm test`
  (**37/37**), and `npm run build` (**0 warnings**, `59.13 kB` main chunk) all passed.
- **Remaining release gates:** Live sandbox AWS acceptance (`P0.3`, specification in
  `docs/sandbox-acceptance.md`), live production AI/RAG verification + backend lockfile
  refresh (`P0.4`), and clean-host release rehearsal + release tag (`P1.4`).

## Cross-platform launcher, frontend bundle/timeout hardening & RAG prompt-injection defense — 5 December 2026

Completed three iterative hardening increments on top of `P1.2`:

- **Cross-platform macOS & Linux launcher (`scripts/dev.sh`, `scripts/tests/test_dev_scripts.py`, `README.md`, `docs/operations.md`, `run_instructions.md`):**
  Added portable Python 3 (`fcntl.flock`, `os.setsid`) fallbacks when Linux `util-linux` (`setsid`, `flock`) is absent, replaced Bash 4+ `wait -n` with a signal-safe loop compatible with macOS default Bash 3.2, added macOS `open` browser support, and added a portable-PATH regression test without `setsid`/`flock`.
- **Frontend bundle splitting, MCP timeouts & repo hygiene (`frontend/vite.config.js`, `frontend/src/components/Dashboard.jsx`, `frontend/src/api/mcpClient.js`, `frontend/tests/mcpClient.test.js`, `backend/scripts/terraform_s3_backend_setup.sh`):**
  Lazy-loaded heavy dashboard panels (`InfrastructurePanel`, `SecurityPanel`, `CostPanel`, `TerraformPanel`, `SecurityAgentPanel`, `KnowledgeBasePanel`) and added Rolldown `codeSplitting` groups (`react-vendor`, `charts`), cutting the main entry chunk from **667.46 kB** to **48.77 kB** and clearing the Vite >500 kB chunk warning. Added `AbortController` request timeouts (`DEFAULT_REQUEST_TIMEOUT_MS = 120_000`) and external `AbortSignal` cancellation to `MCPClient` with 4 new unit tests. Renamed `backend/scipts/` to `backend/scripts/`.
- **RAG prompt-injection delimiting, expanded retrieval evaluation & legacy test modernization (`backend/rag/rag_service.py`, `backend/rag/evaluation_cases.json`, `backend/rag/evaluate.py`, `backend/mcp_server.py`, `backend/rag/seed_knowledge.py`, `backend/tests/test_knowledge.py`, `backend/tests/test_rag_functional.py`, `backend/tests/test_rag_integration.py`, `backend/benchmark.py`, `backend/pytest.ini`):**
  Wrapped retrieved chunks inside sanitized `<retrieved_knowledge>` / `<source>` boundaries with explicit untrusted-data, citation, and approval-bypass guardrails and tag-breakout escaping. Expanded `evaluation_cases.json` from 7 to **22 curated queries** (covering all resource types, negative/out-of-scope queries, and an adversarial prompt-injection document) and added `prompt_isolation_violations` tracking in `evaluate.py`. Delegated `rag_list_documents` and `rag_delete_document` through `SecurityKnowledgeBase`'s locked/journaled methods, deferred live KB import in `seed_knowledge.py`, modernized `test_rag_functional.py`, `test_rag_integration.py`, and `benchmark.py` for offline isolated execution, and enabled both RAG suites in `pytest.ini`.
- **Verification (5 December 2026):** `compileall`, `bash -n`, and `git diff --check` passed; full backend `pytest` passed (**399 passed, 3 optional real-Chroma skipped** across offline and loopback process-recovery checks); launcher/restore `unittest` passed (**14/14** on macOS); frontend `npm run lint`, `npm test` (**34/34**), and `npm run build` (0 warnings, `48.77 kB` main bundle) all passed.

## Repeatable deployment, HTTPS proxy & operational alerting (P1.2) — 4 December 2026

Implemented `P1.2` repeatable deployment tooling, operational alerting, proxy/Compose
hardening, and the second-operator runbook on branch `p1-2-repeatable-deployment`:

- **Pre-flight deployment validator (`backend/services/deploy_check.py`):**
  Added `python -m services.deploy_check --mode production|local [--check-runtime]`
  verifying operator auth hashes, HTTPS origins & secure cookies, `DEBUG=false`,
  12-digit `ACA_AWS_ACCOUNT_ID` pinning, non-placeholder LLM provider configuration,
  private/HTTPS `ACA_RUNNER_URL`, immutable `sha256:` `ACA_JOB_IMAGE`, runner token
  file permissions (`0400`/`0600`), `runner/config.json` policy schema, `.env` vs.
  runner `state_backend` parity, and job retention bounds — never printing secrets.
- **Operational alerts & diagnostics (`backend/services/alerts.py`, `GET /ready/alerts`):**
  Added authenticated `GET /ready/alerts` (HTTP `200` for `ok`/`warning`, HTTP `503`
  for `critical`) and `python -m services.alerts {check|record-backup}` diagnosing
  missing/expired worker heartbeat (`worker_missing`), unavailable runner
  (`runner_unavailable`), locked/uncertain actions (`reconciliation_required`),
  failed/stale backups (`backup_failed`/`backup_stale`), and persistent storage
  growth (`storage_growth` + `unpruned_read_jobs`).
- **Release pinning, Compose healthchecks & HTTPS proxy (`docker-compose.yml`, `docker-compose.https.example.yml`, `frontend/nginx.conf`, `backend/.env.example`):**
  Added `${ACA_RELEASE_VERSION:-v0.10.0-rc1}` image pinning across services, Docker
  healthchecks for `job-worker` (`Jobs().worker_ready()`) and `terraform-runner`,
  Nginx security headers (`server_tokens off`, `X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`) + forwarded headers,
  and a pinned Caddy HTTPS reverse-proxy overlay (`docker-compose.https.example.yml`).
- **Runbook & tests (`docs/operations.md`, `backend/tests/test_deploy_ops.py`, `backend/pytest.ini`):**
  Documented clean-host install, upgrade/rollback, and worker/runner/alert diagnosis
  for a second operator; added 6 offline unit/HTTP/invariant tests covering all
  validator and alert conditions.
- **Verification (4 December 2026):** `compileall`, `git diff --check`, full backend
  `pytest` (**368 passed, 3 optional real-Chroma skipped**), `docker-compose.yml`
  YAML validation, and frontend `npm run lint` / `npm test` (**30/30**) / `npm run build`
  all passed.
- **Remaining clean-host live rehearsal:** Clean-machine install/upgrade/HTTPS/restart
  rehearsal using only published release artifacts belongs to the final `P1.4` gate.

## Data & security operations hardening (P1.1) — 4 December 2026

Completed the remaining `P1.1` data and security hardening items on branch
`p1-1-data-security-ops` (building on merged PR #5 `5d704c0` service log redaction):

- **Bounded job-result retention (`backend/services/jobs.py`, `backend/services/job_worker.py`, `backend/.env.example`):**
  Added configurable retention (`ACA_JOB_RETENTION_DAYS`, default `7`;
  `ACA_MAX_STORED_JOBS`, default `200`) via `Jobs.prune_results(...)`, an explicit
  CLI (`python -m services.jobs prune [--days N] [--max-jobs N] [--dry-run]`), and
  a throttled hourly worker maintenance hook (`Jobs.maybe_prune_results`). Scrubs
  only terminal read-only job `result` blobs (replacing raw AWS inventory/LLM text
  with a bounded `{"pruned": true, ...}` marker and `result_pruned_at`) plus expired
  SQLite `sessions` and `login_attempts`. Permanently preserves active (`queued`,
  `running`), `reconciliation_required`, and all action/evidence jobs, as well as
  `executions`, `action_events`, `action_locks`, `action_requests`, `scans`, and
  `job_requests`.
- **Log redaction hardening (`backend/services/logging_config.py`, `backend/tests/test_logging_config.py`):**
  Audited first-party and third-party logging across `backend/`; added `uvicorn.error`
  handler wrapping plus redaction of PEM private key blocks, `Basic` auth headers,
  and embedded URL credentials (`https://user:pass@host`).
- **Operational documentation (`docs/operations.md`):**
  Added a full data inventory table, bounded retention rules, backup encryption and
  access control procedure (`gpg --symmetric --cipher-algo AES256`, `0600`/`0700`),
  five-secret credential rotation runbook, read-only SQLite audit export command,
  and dated dependency security audit table.
- **Dependency security audit:**
  - Frontend (`frontend/package-lock.json`): resolved all **15 vulnerabilities**
    (1 critical, 11 high, 2 moderate, 1 low) via non-breaking `npm audit fix` →
    **0 vulnerabilities**.
  - Isolated runner (`backend/requirements-runner.txt`): `pip-audit --no-deps --disable-pip`
    reported **0 known vulnerabilities**.
  - Backend runtime/test lockfiles (`backend/requirements-test.txt` and
    `backend/requirements.txt`): catalogued 4 test/core packages and 5 ML/RAG
    packages with upstream advisories, mitigations, and named owner (`maintainer /
    P0.4 & P1.2 lockfile refresh`) in `docs/operations.md`.
- **Verification (4 December 2026):**
  - Backend: `python -m compileall -q main.py http_app.py mcp_server.py services rag`
    passed; full `python -m pytest -q` passed (**362 passed, 3 optional real-Chroma
    checks skipped** in locked Python 3.11 test env).
  - Scripts: `python -m unittest discover -s ../scripts/tests -v` passed (**13 passed**).
  - Frontend: `npm audit` (**0 vulnerabilities**), `npm run lint`, `npm test`
    (**30/30 passed**), and `npm run build` (663.61 kB main bundle) all passed.

## Full Docker Compose & production runner-ledger recovery (P0.2) — 30 November 2026

All five GitHub Actions jobs (`backend`, `frontend`, `browser`, `vector-store`,
`terraform-isolation`) passed on commit `a89f174` (`Serialize fresh Chroma startup
across API and worker`). [CI run 46325121397](https://github.com/mihirxtc/agentic-cloud-assistant/actions/runs/46325121397)

Added the disposable five-volume rehearsal script `scripts/verify_compose_restore.py`
and documented the manual stopped-stack backup/restore procedure and rehearsal
command in `docs/operations.md`. Executed the full rehearsal on Docker Engine 29.9.2
against locally built images (`aca-restore-backend:candidate` containing `a89f174`,
`cloudxtc-terraform-runner:latest`, and `aca-terraform-job:step7` at
`sha256:ab19206e50d88b8861258f926343792db63348cd153a56d78a98703792e44bdd`), leaving
existing operator containers and volumes untouched and using zero published host
ports or real AWS calls (an isolated `mock-sts` container served deterministic STS
identity on the rehearsal network only):

- **Five-volume parity & permissions:** After stopping all source writers, archived
  and restored `app_data`, `chroma_data`, `terraform_workdirs`, `runner_control`,
  and `runner_credentials` with `tar --numeric-owner`. All **41 paths** across the
  five volumes matched byte-for-byte by SHA-256, file mode, UID and GID (`10001:10001`,
  with `0400` on `runner_credentials/token` and `0600` on SQLite and runner ledger
  JSON files) across stopped source, private host tar archives and restored volumes.
  Stopped source volumes and backup tar archives remained byte-identical after
  restored-stack mutations.
- **Sessions, readiness & Chroma restore:** Replacement API, worker and runner
  containers returned HTTP 200 on `/ready`, pre-backup `/auth/session`,
  `/ready/jobs` and `/ready/terraform`. All six Chroma documents (five seeded plus
  one rehearsal document added pre-backup) survived restore, and a real filtered
  `s3` query returned `aws-s3-security` and `rehearsal-restore-note`.
- **Saved plan & missing plan:** An intact saved approved plan survived restore and
  passed authenticated production runner `manifest` verification matching SQLite
  byte-for-byte. Removing `tfplan` from a second workspace in restored
  `terraform_workdirs` only caused the restored worker to invalidate the review
  before dispatch (`status: invalidated`) with zero runner dispatches.
- **Interrupted apply & runner ledger recovery:** An ambiguous runner ledger entry
  (`dispatched: ["tfplan"]`, `outcomes.tfplan.status: "running"`) reported
  `recoverable: false`, remained locked in `action_locks`, refused reconciliation,
  and was rejected by the runner one-shot ledger on replay. A confirmed terminal
  ledger entry (`outcomes.tfplan.status: "complete"`) passed
  `inspect_interrupted_action` → `reconcile_action`, cleared the stale worker
  interruption error, appended `Completion reconciled`, released its target lock
  without a second dispatch, and continued refusing runner replay.
- **Concurrent empty-volume startup & container isolation:** A separate fresh API
  and worker pair started concurrently on empty volumes and reached readiness with
  five seeded Chroma documents via `chroma-startup.lock`. Local
  `python -m runner.smoke --image sha256:ab19206e50d88b8861258f926343792db63348cd153a56d78a98703792e44bdd`
  passed inside `cloudxtc-terraform-runner:latest` with zero AWS credentials. All
  disposable `aca-restore-*` containers, volumes, networks and host backups were
  removed after completion.

Remaining limits after P0.2: the rehearsal verified volume ownership, backup/restore,
Chroma queries, runner ledger invariants and local container isolation without live
AWS calls; real AWS plan/apply/destroy belongs to `P0.3` (sandbox AWS acceptance —
specification prepared in `docs/sandbox-acceptance.md`, live execution awaiting
operator sandbox account), production LLM/embedding verification belongs to `P0.4`,
and centralized log redaction / bounded job-result retention belong to `P1.1`. A full
fresh rebuild of `backend/Dockerfile` on CPU hosts still downloads large CUDA PyTorch
wheels unless CPU-only torch wheels are pinned separately.

## Disposable Compose restore rehearsal — 29 November 2026

An isolated Compose project on Docker Engine 29.9.2 exposed a fresh-start race:
API and worker imported `mcp_server` together and both tried to initialize and
seed the same new Chroma volume. One process encountered a missing HNSW segment
and its `/ready` stayed at 503. Startup now holds a shared file lock in
`app_data` across Chroma client creation, first-seed check and seeding.

The rehearsal used separate `aca-restore-*` containers, networks and volumes,
test-only authentication, and no published port. All writers were stopped
before copying `app_data`, `chroma_data`, `terraform_workdirs`,
`runner_control` and `runner_credentials` together. Fifteen paths across
those five areas matched the stopped source, private host backup and restored
volumes by SHA-256 content, mode and owner. Replacement API, worker and runner
containers started on the restored volumes. API `/ready`, login/session,
worker readiness and authenticated runner readiness returned 200. A real
filtered Chroma query returned `aws-s3-security` from the five restored
documents. A separate new API and worker pair started concurrently on empty
volumes and both reached readiness with the lock change.
Focused knowledge, restore, process and HTTP regressions passed locally
(35 tests). All disposable Compose containers, volumes and private backup
files were removed after the rehearsal.

The rehearsal used a test-only backend image containing current source over
the locally available November dependency image. A full fresh backend image
build was cancelled after it began downloading large CUDA dependency wheels.
The runner was the locally available November image. This rehearsal verified
volume ownership, backup/restore and service startup. It did not exercise a
production runner ledger with a saved approved plan or an interrupted real
apply. Those remain part of the full P0.2 acceptance gate.

## Step 10 candidate verification — 29 November 2026

The first Step 10 candidate is based on roadmap commit `9351bf2`.
Worker diagnostics now tolerate structured job statuses. The vector-store CI
job checks that Chroma imports before it runs the recovery tests.

All five GitHub Actions jobs passed on candidate commit `5a5745c`. The run
covered the backend, frontend, Chromium workflows, real vector store and
Terraform container isolation. [CI run 46317450546](https://github.com/mihirxtc/agentic-cloud-assistant/actions/runs/46317450546)

| Local check | Result |
| --- | --- |
| Python 3.11.16, locked test dependencies plus constrained Chroma 1.5.7, `python -m pip check` | Passed in a fresh temporary environment |
| From backend, `python -m pytest -q` | 358 passed in 154 seconds, including real Chroma and process recovery |
| `python -m unittest discover -s scripts/tests -v` | 12 passed on Linux |
| From frontend, `npm test`, `npm run lint`, `npm run build` | Seven test files passed. Lint and build passed on Node 26.13.1. Vite reported a 667.46 kB main bundle. |
| From frontend, `ACA_TEST_PYTHON=<test-python> npm run test:e2e` | Both Chromium workflows passed |
| Python compilation, shell syntax checks and `git diff --cached --check` | Passed |

The launcher and browser tests used disposable loopback services. The initial
launcher run under system Python lacked the project dependencies and socket
access. Docker Engine 29.9.2 responded to a read-only host check. The five-volume
Compose restore, production model verification and sandbox AWS acceptance remain open.

## Latest development checkpoint — 14 November 2026

**Steps 1–9 are implemented; Step 10 is now in progress.** The user authorized
starting development after an explanation of the project state. This checkpoint
supersedes older “Step 10 has not started” and uncommitted-launcher statements below;
those sections retain their historical context. Launcher/handoff work was committed
as `c2819a9` and documentation merged in `579517d` on 12 November.

First Step 10 increment:

- Added seven offline workflow cases through real HTTP authentication/CSRF, MCP
  tool wrappers, scanners, coverage/scoring, SQLite queue/worker and action executor.
  AWS credential verification/SDK responses and the Terraform runner are faked;
  external network connections are blocked by the fixture.
- Covered scan → assess → review → approve → execute → rescan, preservation of
  private ingress sources, duplicate approval, audit attribution, logout, and
  reopening the SQLite store/API while retaining a session and queued action.
- Covered incomplete scans without remediation, rules changed after review,
  successful/tampered saved Terraform plans, and a lost AWS mutation response that
  stays uncertain/locked even when a rescan finds no issue.
- Added bounded worker warnings for operation/heartbeat/outcome-recording failures,
  invalidated reviews and failed/uncertain outcomes. Logs carry job/execution IDs,
  operation, phase and a fixed category; no exception text, traceback, credentials,
  job arguments/results or actor payload is logged by these warnings. Six diagnostic
  unit cases and workflow failure assertions verify this boundary.
- Registered both new test modules in the default offline suite and documented
  the test boundary and diagnostic categories in docs/operations.md.

Verification on 14 November: **350 backend tests passed, 2 optional real-Chroma
checks skipped**; all **7 frontend test files** and **12 launcher tests** passed.
All 94 installed test dependencies are compatible. Python compilation and Git
whitespace checks passed. Test dependencies were installed in a temporary Python
3.11 environment at `/tmp/aca-step10-venv`; the application `.venv` was not changed.
HTTP and loopback launcher checks required running outside the restrictive sandbox;
the workflow fixtures still prohibit external connections.

Second Step 10 increment adds `tests/test_process_recovery.py` and the test-only
`tests/process_runtime.py` subprocess adapter. Four cases launch the production
HTTP app under Uvicorn and the production worker loop in separate interpreters:

- Real API/worker replacement preserves browser sessions, queued plans, reviewed
  approvals and completion results without duplicate fake-runner dispatch.
- With every test writer stopped, copy/hash-check all five storage areas together
  and restore into a separate directory. The original session/digest/plan survive,
  and executing the restored copy does not mutate the source database or workspace.
- A missing restored saved plan invalidates the review before dispatch.
- Kill a worker after the fake runner persists success but before delivery of its
  response. Replacement-worker recovery retains uncertainty/locks; a cold restore
  retains that state and explicit evidence-bound reconciliation completes without
  replay. Lease expiry is simulated only in the temporary test database after the
  killed process is confirmed dead.
- The process rehearsal exposed a stale-error bug: reconciliation changed a job
  to complete but retained its heartbeat-expiry error. Reconciliation now clears
  that error in the same transaction as successful completion; the restored-job
  regression asserts a complete result without an error.

Children receive a restricted environment, bypass dotenv loading and reject
non-loopback connections. Storage is temporary, AWS identity/runner responses are
faked, and the knowledge volume contains a sentinel rather than a real Chroma
index. All processes are stopped/reaped by test cleanup. The cold-copy helper
is test code rather than a deployed backup tool. See docs/operations.md for the
rehearsal command, coverage and limits.

Second-increment verification on 14 November: final full offline backend suite
**354 passed, 2 optional real-Chroma checks skipped**. The focused killed-worker
restore plus existing job regressions also passed (23 cases). Python compilation
and Git whitespace checks passed. Process tests ran outside the restrictive
sandbox because they require loopback sockets and subprocesses. No frontend or
launcher code changed in this increment; their passing results above are from
the first increment rather than newly repeated checks.

Third Step 10 increment:

- Added Playwright and two Chromium acceptance workflows against a disposable
  Vite/API/worker stack. They cover login errors/password clearing, session restore
  after reload, persisted review and approval through the browser MCP client,
  logout/revocation, outcome inspection and explicit completion reconciliation.
  External HTTP is blocked and AWS/runner/model boundaries remain test adapters.
  The browser fixture never loads operator `.env` or provisions a real login.
- Connected login labels to inputs, announced login errors as alerts, and gave
  job articles accessible names for keyboard/screen-reader navigation and tests.
- Screenshot review exposed a missing completion event: a successfully reconciled
  job still ended its timeline with interruption. Reconciliation now appends a
  bounded `Completion reconciled` event atomically with status/error updates.
  Backend and browser regressions assert the final event.
- Added actual pinned-Chroma cold-copy recovery after an interrupted journaled
  document replacement. Separate processes verify journal recovery, stale-chunk
  removal, resource filtering and persistence after restart. Deterministic test
  embeddings need no downloads; original/backup hashes remain unchanged while
  the restored store is updated. All 20 knowledge/restore tests passed locally.
- Added separate browser and vector-store CI jobs and documented local commands.
  Remote Actions execution is not yet verified. Browser artifacts are ignored.

Third-increment final backend verification: **357 tests passed, no skips**, with
the real pinned Chroma dependency installed. Third-increment frontend verification:
**2 Chromium workflows passed**, all seven
frontend test files passed, lint and production build passed. The existing build
warning is approximately 667 kB for the main bundle. The temporary Python 3.11
test environment now includes pinned Chroma and 141 compatible packages. The
application `.venv` and operator storage/configuration were not changed.

Step 10 remains incomplete: actual Compose-volume/production-runner backup and
restore, broader legacy integration test modernization and log review, actual
production embedding/LLM runtime verification, newly configured remote CI checks,
and a separately scoped sandbox-AWS acceptance exercise remain. Docker daemon
access was denied on this host both normally and outside the sandbox, so the
Compose rehearsal could not be performed. Local Chromium acceptance and real
vector-file recovery do not prove Docker container/volume or live-cloud behavior.
No live
AWS/model call, real Terraform execution, deployment, commit or push was performed
for these increments. The prior commit-review reports remain separate untracked work.

## Current position

**Improvement steps 1–9 are implemented. Step 10 has not started.**
Step 9 was committed as `13523de` and pushed to GitHub `main` on 4 November 2026.
Step 8 was implemented after user approval, committed as `4df1cc6` and pushed
to GitHub `main` on 4 November 2026.
Steps 1–7 are published on GitHub `main`: implementation commit `26a2522`, followed
by publication notes in `5108106` (Steps 1–4 originally landed in `21813ae`).

The published Step 7 container acceptance check is now verified: all three image
builds, the pinned Docker CLI check and the dummy isolation smoke test passed in
[GitHub Actions](https://github.com/mihirxtc/agentic-cloud-assistant/actions/runs/41772479505).
Backend/frontend checks also passed in that run. This closes the earlier pending
CI check; it is not a deployment or a real AWS/Terraform apply.

The app remains a single-operator AWS management prototype. Step 8 adds durable
jobs and conservative recovery; uncertain external outcomes are never blindly
retried. No deployment, live AWS changes, real credential provisioning, existing
volume migration or infrastructure execution was performed during this work.

## Implemented foundation

1. Locked Python dependencies, Node 22 frontend/CI, offline tests, shared setup docs.
2. Shared HTTP application, durable SQLite history, backed-up legacy import,
   explicit Chroma paths/migration and persistent Compose volumes/readiness.
3. Server password hashing, expiring/revocable sessions, CSRF/origin checks,
   optional external-client bearer auth and removal of browser secrets.
4. Frozen verified server AWS credentials and STS identity, account/region binding
   for tools/actions/scans/caches, and HCL configuration guards.
5. Explicit complete/partial/failed coverage, unknown-resource handling, pagination
   preservation and matching SG range/protocol/source assessment/remediation.
6. Transactional approvals and action events, saved-artifact/digest review binding,
   idempotency and locks, reviewed direct ingress proposals and separate destroy plans.
7. Private fixed-operation runner; non-root constrained Terraform job containers;
   pinned tools/providers and explicit resource/HCL policy; bounded artifact access;
   durable one-shot dispatch ledger, token bootstrap and operational migration docs.
8. Persistent background jobs, a separate worker, stage progress and restart
   handling, authenticated status/cancellation, and evidence-bound reconciliation.
9. Prefiltered retrieval, recoverable document replacement, repeatable retrieval
   evaluation, applicable-check scoring, and completed-month cost comparisons.

## Step 8 behavior

- Long scan/security/cost/generation/agent/plan tools return a job descriptor.
  The browser follows its ID; external MCP/REST clients must do the same.
- Approval and execution enqueue are one SQLite transaction. Workers do not claim
  an action until it was approved. Cancellation of an approved but unclaimed job
  atomically rejects its dispatch and releases its lock. Running work is not
  forcibly cancelled and cancellation never undoes AWS changes.
- Workers use 10-second heartbeats and 60-second leases. Expired jobs never requeue
  automatically. Saved action results can restore lost completion responses;
  otherwise read/planning work becomes interrupted and mutations need reconciliation.
- Worker credentials are resolved fresh and account/partition/region are reverified.
  Actor identity persists without browser session tokens or server model/AWS keys.
- Real stages replace the agent's timer. Background Jobs lets an operator reopen
  results and reviews after reconnect. Proposal views reflect current action state.
- API context-cache invalidation crosses processes through account-specific SQLite
  revision markers. Worker readiness is separate from API/runner readiness.
- Runner apply outcomes persist in the private ledger. Inspection does not mutate
  infrastructure. Explicit digest-bound confirmation can restore a durable known
  success, provided its job is no longer active, without replaying its saved plan.
- Ambiguous/partial applies, legacy ledger entries without terminal evidence and
  interrupted direct SG calls remain locked. They require validated offline
  recovery after stopping/inspecting original processes and preserving backups.
  Current SG permissions alone cannot prove an older API call has terminated.

## Architecture and storage

React/Vite → authenticated FastAPI/FastMCP → SQLite job queue → background worker
→ AWS/model/RAG services or private runner → isolated Terraform job containers.
Short identity/history/validation/chat/RAG operations keep their current interfaces.
MCP stdio shares the registry and requires a separately running worker for jobs.

SQLite is **schema version 5**: history, sessions, throttling, scan provenance,
action requests/locks/events, jobs/submission keys and worker/cache metadata.
Existing schemas 1–4 get SQLite backups before migration. Legacy in-flight actions
are visible for review and never automatically adopted by a worker.

The API and background worker mount app_data/chroma_data plus the private runner
credential read-only. Neither has an engine socket or Terraform workspace mount.
Only the trusted runner mounts terraform_workdirs/runner_control and the engine;
Terraform containers get one workspace subpath and no application credentials.

Scan provenance still excludes raw inventory. **Completed job results can contain
raw inventory and model output**, and job inputs may contain sensitive HCL/request
text. Protect database backups and monitor size; automated job-result retention is
not yet implemented. Server credentials and model/session tokens are not copied
into job payloads.

## Verification

Step 8 local verification: **297 backend tests passed**; frontend tests, lint and
production build passed. The dependency environment passed its 94-package check.
Python compilation, whitespace checks and both Compose configurations passed
(using a temporary env-file override because no private backend/.env exists).

New tests cover durable submission, duplicate/conflicting request keys, atomic
approval enqueue/cancellation, competing workers, expired claims and stale writes,
fresh identity checks, submitter attribution, HTTP/MCP queue boundaries, restart
result recovery, schema-4 backup/import, cross-process cache revisions, persisted
runner outcomes and evidence-bound reconciliation. Frontend tests cover progress,
reconnect/error behavior and uncertain results without resubmission.

Backend tests use mocked AWS/model/engine boundaries and temporary databases.
HTTP tests run outside the sandbox due the previously established TestClient hang;
fixtures prohibit external network access. No real Terraform apply or AWS mutation.

Published Step 7 image/smoke checks passed remotely. Step 8 is published as `4df1cc6`; its CI result has not yet been verified,
and no deployment images were built locally. Full Compose recreation/restart, manual browser,
embedding/runtime stack and live sandbox-account acceptance remain outstanding.
RAG/model-dependent and obsolete RAG HTTP suites remain outside default discovery.
The frontend still reports an approximately 666 kB uncompressed bundle warning.
Historical npm advisories are not a fresh dependency audit.

## Setup before use

Follow README for locked dependencies, operator password hash, exact allowed
origins, cookie settings, server AWS/model credentials and account pinning.
Terraform also requires the private runner token/configuration, immutable job
image selection, Engine 26+ and supported resource controls/subpath mounts.

Start **both API and worker**. Compose includes `job-worker`; for local development
run `python -m services.job_worker` in `backend` with the same environment/data
configuration as the API. Authenticated `/ready/jobs` reports heartbeat readiness;
`/ready/terraform` checks the runner. Without a worker, submitted jobs stay queued.

Before upgrading, stop all API/worker writers and back up application, Chroma,
runner ledger and workspace/state volumes. Preserve old root-owned/legacy data;
no actual volume ownership change or migration was performed. Do not delete volumes
or clear locks/runner ledger entries to force a retry.

## Step 9 — current local changes and validation

- Resource filters run before nearest-neighbour selection. Canonical lowercase
  metadata and legacy UI labels agree; source order is stable.
- Same-ID document replacement removes stale tails and metadata. Cross-process
  file locking and a durable snapshot journal restore previous content after
  interruption before application readers proceed. Empty replacements fail;
  deletion uses exact document metadata identity. Failed recovery blocks reads.
- Repeatable evaluation runs against a temporary KB. A seven-query curated fixture
  and a local MiniLM ONNX evaluation both returned hit@1/recall@3/MRR 1.0, negative
  accuracy 1.0 and zero filter violations. This is a small regression corpus, not
  proof of production retrieval quality or SentenceTransformer runtime equivalence.
- Backend health_score weights each applicable rule family once. Duplicate findings
  do not multiply penalties; missing coverage/unknown rules/empty scope get no score.
  The UI labels the scoped result CHECKS and hides legacy unsupported scores.
- UTC month-to-date spend is separate from the last two completed-month comparison.
  Pagination, currencies, estimation flags, first-of-month handling, missing data,
  zero/negative baselines and model-summary failure have explicit semantics.
  Billing API failures never become zero spend or a false percentage decrease.

Validation: **332 backend tests passed, 2 optional Chroma tests skipped** in the
minimal offline environment, excluding the independently edited Ollama test file.
**All 19 knowledge tests passed** in a separate environment using pinned Chroma
1.5.7, including the two real-store acceptance tests and cross-process visibility.
Frontend tests/lint/build, Python source compilation and dependency checks passed.
No live AWS/billing/LLM call, deployment or existing-data migration was performed.
A checksum-verified MiniLM ONNX model was downloaded only to a temporary evaluation
cache, and its local evaluation used a temporary test database. Existing model/data
and obsolete RAG HTTP suites remain excluded. Bundle warning is approximately 667 kB.

**Unrelated concurrent edit:** backend/tests/test_ollama_status.py acquired a stray
`w` before its opening docstring and a changed unsupported-model fixture during
Step 9. These edits were preserved, and the user was asked whether to repair them.
The stray character prevents the default suite from collecting; no full-green
suite is claimed. Do not silently stage these unrelated changes with Step 9.

## Remaining work and continuation

10. Broaden integration/end-to-end coverage, redaction/logging, operational recovery
    and controlled sandbox-account deployment validation.

Steps 1–8 are published (Step 8 implementation `4df1cc6`, publication `b361432`).
Step 9 changes were committed as `13523de` and pushed to `main`; CI has not yet
been verified for that commit. The unrelated Ollama-test edits remain local.
Pre-existing PROJECT-ANALYSIS.md and project-handoff/ remain local and untracked.
Explain Step 10's changes and benefit before implementing it; obtain approval.
**Do not start Step 10 automatically.** No deployment or live AWS change is
implicitly authorized by this checkpoint.

## Local launcher follow-up

At the user's request, added scripts/setup.sh and scripts/dev.sh with a local-only
Python configuration/preflight helper. Setup uses uv/Python 3.11, preserves existing
configuration, prompts privately for a missing login and installs dependencies.
The launcher supervises API/worker/frontend on loopback, supports readiness/checks,
strict ports, ignored private logs and graceful cleanup of owned process groups.
An alternate API port is passed to Vite's proxy. These changes are local and not
yet committed or pushed; they do not start Step 10 or provision cloud resources.

Twelve setup/lifecycle tests passed with temporary fake services and loopback ports,
including graceful/forced signals and deadlines, partial startup, unexpected exit, duplicate runs, preservation
of unrelated processes/configuration and secret-safe password hashing. Shell/Python
syntax checks and frontend lint/build passed. CI now includes launcher tests.
The actual full app was not started: the project .venv currently lacks runtime
dependencies, and no private login configuration was provisioned by this work.
Run ./scripts/setup.sh interactively, then ./scripts/dev.sh. Existing unrelated
Ollama-test edits and analysis/handoff exports remain untouched.

## Verification and publication preparation — 12 November 2026

Corrected the stray opening character and non-catalog fixture in the local Ollama
regression test. Full default offline backend suite: **337 passed, 2 optional
Chroma acceptance checks skipped**. Latest frontend tests/lint/build and all 12
launcher lifecycle checks passed on 11 November. Test dependencies were installed
in a temporary environment; the application .venv still lacks runtime dependencies.
Full app/browser, live AWS/model and Terraform acceptance remain unverified.
Launcher changes, run instructions and historical analysis/handoff exports are
included in this checkpoint. Step 10 has not started.
