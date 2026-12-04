# Sandbox AWS Acceptance Specification (`P0.3`)

This specification defines the exact guardrails, IAM permissions, test matrix,
CloudTrail checks and cleanup steps required before running live AWS acceptance
against Agentic Cloud Assistant.

**Safety rule:** Never run these checks against a production, shared or personal
primary AWS account. Every test below targets one disposable sandbox account, one
fixed region, two disposable test resources (one S3 bucket prefix and one tagged
security group) and a hard spend alert cap.

---

## 1. Environment Parameters (Fill Before Execution)

Record concrete values before starting and include them (redacting any secrets) in
the dated `status.md` acceptance entry:

| Parameter | Requirement | Example / Value |
| --- | --- | --- |
| `SANDBOX_ACCOUNT_ID` | Dedicated 12-digit disposable AWS account | `000000000000` (replace) |
| `SANDBOX_REGION` | Single fixed region for the entire test | `eu-west-1` |
| `SANDBOX_VPC_ID` | Existing VPC in `SANDBOX_REGION` for the disposable SG | `vpc-...` (replace) |
| `SANDBOX_SG_ID` | Disposable test SG created in Section 3 | `sg-...` (replace) |
| `SANDBOX_BUCKET_PREFIX` | Unique globally unused prefix | `aca-sandbox-<account>-eu-west-1-` |
| `SPEND_CAP_USD` | AWS Budgets alert cap (monthly) | `$5.00` |
| `ACA_COMMIT_SHA` | Exact tested Git commit | `8600e55` (or current HEAD) |
| `ACA_JOB_IMAGE` | Immutable `sha256:...` ID of `aca-terraform-job:step7` | `sha256:...` |

Expected direct AWS cost of this entire test run: **$0.00–$0.10** (one empty S3
bucket created and destroyed within minutes, one unattached security group,
read-only Describe/List calls, and optional Cost Explorer queries at $0.01/request).

---

## 2. Pre-Flight Account Controls

Complete these controls in the disposable sandbox account **before** configuring
credentials in `backend/.env`:

1. **AWS Budgets spend cap:** Create a monthly cost budget of **$5.00 USD** with
   email alerts at 50% and 100% actual spend.
2. **CloudTrail enabled:** Confirm an active CloudTrail management-event trail
   covers `SANDBOX_REGION` (and global events for IAM/STS/S3). Record the trail
   name so every mutation can be audited in CloudTrail Event History.
3. **Restricted IAM role/user (`aca-sandbox-acceptance`):** Attach only the
   minimal policy below (replace `<ACCOUNT>`, `<REGION>`, and `<SANDBOX_SG_ID>`).
   Do **not** attach `AdministratorAccess`, `PowerUserAccess`, or wildcard write
   permissions.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "IdentityAndReadOnlyScans",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "ec2:DescribeInstances",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "s3:ListAllMyBuckets",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketAcl",
        "s3:GetBucketPolicyStatus",
        "s3:GetAccountPublicAccessBlock",
        "iam:ListUsers",
        "iam:ListMFADevices",
        "iam:ListAttachedUserPolicies",
        "iam:ListUserPolicies",
        "iam:ListGroupsForUser",
        "iam:ListAccessKeys",
        "iam:GetAccessKeyLastUsed"
      ],
      "Resource": "*"
    },
    {
      "Sid": "OptionalCostExplorerReadOnly",
      "Effect": "Allow",
      "Action": [
        "ce:GetCostAndUsage"
      ],
      "Resource": "*"
    },
    {
      "Sid": "DirectRevokeDisposableSecurityGroupOnly",
      "Effect": "Allow",
      "Action": [
        "ec2:RevokeSecurityGroupIngress"
      ],
      "Resource": "arn:aws:ec2:<REGION>:<ACCOUNT>:security-group/<SANDBOX_SG_ID>",
      "Condition": {
        "StringEquals": {
          "aws:RequestedRegion": "<REGION>"
        }
      }
    },
    {
      "Sid": "TerraformDisposableBucketOnly",
      "Effect": "Allow",
      "Action": [
        "s3:CreateBucket",
        "s3:DeleteBucket",
        "s3:ListBucket",
        "s3:GetBucketLocation",
        "s3:GetBucketTagging",
        "s3:PutBucketTagging",
        "s3:GetBucketPublicAccessBlock",
        "s3:PutBucketPublicAccessBlock",
        "s3:DeleteBucketPublicAccessBlock",
        "s3:GetBucketVersioning",
        "s3:PutBucketVersioning",
        "s3:GetEncryptionConfiguration",
        "s3:PutEncryptionConfiguration",
        "s3:GetBucketAcl",
        "s3:GetBucketPolicy",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketCORS",
        "s3:GetBucketWebsite",
        "s3:GetBucketLogging",
        "s3:GetAccelerateConfiguration",
        "s3:GetBucketRequestPayment",
        "s3:GetReplicationConfiguration",
        "s3:GetLifecycleConfiguration",
        "s3:GetBucketObjectLockConfiguration"
      ],
      "Resource": "arn:aws:s3:::aca-sandbox-<ACCOUNT>-<REGION>-*"
    }
  ]
}
```

4. **Second restricted policy for Test Case 3 (Denied permissions / partial scan):**
   Prepare an inline deny (or second temporary role) that adds:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyPartialScanProbe",
      "Effect": "Deny",
      "Action": [
        "s3:GetBucketPolicyStatus",
        "iam:ListMFADevices"
      ],
      "Resource": "*"
    }
  ]
}
```

5. **Application pinning in `backend/.env`:**
   - `ACA_AWS_ACCOUNT_ID=<SANDBOX_ACCOUNT_ID>`
   - `AWS_DEFAULT_REGION=<SANDBOX_REGION>`
   - Temporary STS session credentials (or scoped sandbox profile/role) only;
     never root credentials.
   - `backend/runner/config.json`: keep `authorized_targets: {}`, `allowed_amis: []`,
     `admin_cidrs: []`, and `state_backend: null` (local runner workspace state).

---

## 3. Disposable Fixture Setup (Run Outside ACA Before Tests)

Create **one** unattached disposable security group with both a public SSH rule
(to be revoked by ACA) and a private SSH rule (which ACA must preserve):

```bash
SANDBOX_SG_ID=$(aws ec2 create-security-group \
  --region "$SANDBOX_REGION" \
  --vpc-id "$SANDBOX_VPC_ID" \
  --group-name "aca-sandbox-disposable-sg" \
  --description "Disposable ACA P0.3 acceptance security group" \
  --tag-specifications 'ResourceType=security-group,Tags=[{Key=Purpose,Value=aca-p03-sandbox}]' \
  --query GroupId --output text)

# Public SSH rule (target for ACA revocation)
aws ec2 authorize-security-group-ingress \
  --region "$SANDBOX_REGION" \
  --group-id "$SANDBOX_SG_ID" \
  --ip-permissions '[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]'

# Private SSH rule (must remain intact after ACA revocation)
aws ec2 authorize-security-group-ingress \
  --region "$SANDBOX_REGION" \
  --group-id "$SANDBOX_SG_ID" \
  --ip-permissions '[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"10.0.0.0/8"}]}]'
```

Update `<SANDBOX_SG_ID>` in the IAM policy above before starting the stack.

---

## 4. Policy-Compliant Disposable Terraform HCL Fixture

The runner enforces `aca-terraform-v1` ([backend/runner/policy.py](../backend/runner/policy.py)):
every `aws_s3_bucket` requires `force_destroy = false` plus owned public-access
block, versioning (`Enabled`) and `AES256` encryption companions, and the runner
automatically attaches `tags = { ACAWorkspace = "<workspace_id>" }`.

Use this exact HCL for Test Cases 5 and 6 (replacing `<BUCKET_NAME>` with
`aca-sandbox-<ACCOUNT>-<REGION>-01` for apply and `...-reject` for rejection):

```hcl
resource "aws_s3_bucket" "sandbox" {
  bucket        = "<BUCKET_NAME>"
  force_destroy = false
  tags = {
    Purpose = "aca-p03-sandbox"
  }
}

resource "aws_s3_bucket_public_access_block" "sandbox" {
  bucket                  = aws_s3_bucket.sandbox.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "sandbox" {
  bucket = aws_s3_bucket.sandbox.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "sandbox" {
  bucket = aws_s3_bucket.sandbox.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
```

---

## 5. Acceptance Test Matrix

Run each case in order. After every mutating case, verify **both** actual AWS
state via AWS CLI and CloudTrail Event History (allow up to 5–15 minutes for
CloudTrail delivery).

| # | Case | Procedure | Required Pass Condition | Expected CloudTrail Events |
| --- | --- | --- | --- | --- |
| 1 | Readiness & verified identity | Start Compose stack (`backend`, `job-worker`, `terraform-runner`, `terraform-egress`, `frontend`). Login in browser or via `/auth/login`. Check `/ready`, `/ready/jobs`, `/ready/terraform`, and `GET /auth/aws-identity?region=<SANDBOX_REGION>`. | All readiness checks return HTTP `200`; `/auth/aws-identity` returns exact `SANDBOX_ACCOUNT_ID`, `SANDBOX_REGION`, `partition: aws`, and sandbox principal ARN. | `sts:GetCallerIdentity` only. |
| 2 | Wrong account & wrong region guard | (a) Temporarily set `ACA_AWS_ACCOUNT_ID` to a different 12-digit ID, restart `backend`, call `/auth/aws-identity`. Restore valid pin. (b) Submit an authenticated tool call with a mismatched `expected_account_id`. (c) Try approving/reconciling a record with a mismatched `aws_region`. | (a) Returns HTTP `503` (`Server credentials do not match ACA_AWS_ACCOUNT_ID`). (b) & (c) Rejected before any AWS read/write or runner dispatch. | Only `sts:GetCallerIdentity`; zero mutating calls. |
| 3 | Denied permissions / incomplete scan | Attach the `DenyPartialScanProbe` policy (denying `s3:GetBucketPolicyStatus` and `iam:ListMFADevices`). Run `full_aws_scan` and `analyse_security_findings`. Attempt `agent_run` remediation planning on that scan. Remove deny policy afterward. | Scan completes with `coverage: "partial"` (never `"complete"` or clean); confirmed SG finding on `SANDBOX_SG_ID` remains visible; `health_score.value` is `null`; agent planning refuses to plan on incomplete coverage. | Read-only `Describe*`/`List*` + `AccessDenied` on `GetBucketPolicyStatus`/`ListMFADevices`; zero mutations. |
| 4 | Complete scan → Direct SG fix → Rescan | Run `full_aws_scan` + `analyse_security_findings` with full sandbox policy. Confirm `SSH_PORT_OPEN` on `SANDBOX_SG_ID`. Call `revoke_open_ingress_rule(sg_id=SANDBOX_SG_ID, port=22, scan_id=...)`. Inspect proposal JSON (must list only `0.0.0.0/0`). Approve with `approval_digest`. Run follow-up scan + assessment. | Proposal pauses at `awaiting_approval`; after approval, execution completes once. `aws ec2 describe-security-groups --group-ids $SANDBOX_SG_ID` shows `0.0.0.0/0` removed and `10.0.0.0/8` **still intact**. Rescan clears `SSH_PORT_OPEN` on `SANDBOX_SG_ID`. | Exactly **one** `ec2:RevokeSecurityGroupIngress` for `SANDBOX_SG_ID` with `0.0.0.0/0` only. |
| 5 | Terraform plan → Human rejection | Call `run_terraform_plan_mcp` with the Section 4 HCL using bucket `aca-sandbox-<ACCOUNT>-<REGION>-reject`. Wait for `awaiting_approval` and review `plan_output` (`4 to add`). Call `agent_approve(..., approved=False)`. | Execution status becomes `rejected`; target lock is released; bucket does **not** exist in AWS (`aws s3api head-bucket` returns 404). | Zero `s3:CreateBucket` events in CloudTrail. |
| 6 | Terraform plan → Human approval → Apply → Duplicate refusal | Call `run_terraform_plan_mcp` with Section 4 HCL using bucket `aca-sandbox-<ACCOUNT>-<REGION>-01`. Inspect `plan_output` and `approval_digest`. Approve once with `approval_digest` and an explicit `idempotency_key`. Wait for `complete`. Re-submit the same approval (same key and a new key) to verify idempotency/conflict protection. | Apply succeeds (`status: complete`, 4 resources created). AWS CLI confirms bucket exists in `SANDBOX_REGION`, has tag `ACAWorkspace=<workspace_id>`, all 4 BPA flags `true`, versioning `Enabled`, and `AES256` encryption. Same-key retry returns existing job/result; new-key retry is rejected; zero second apply. | Exactly **one** `s3:CreateBucket`, `PutBucketTagging`, `PutBucketPublicAccessBlock`, `PutBucketVersioning`, and `PutBucketEncryption` for that bucket. |
| 7 | Separately approved destroy (`rollback_execution`) | Call `rollback_execution(execution_id=<case_6_exec_id>)`. Verify it pauses at `awaiting_approval` with a distinct `destroy_*.tfplan` and new `approval_digest`, and confirm the bucket still exists in AWS before approval. Approve destroy with its new `approval_digest`. Wait for `complete`. | Destroy executes only after separate approval; execution completes; `aws s3api head-bucket` returns 404; rescan no longer lists the bucket. | Exactly **one** `s3:DeleteBucket` event for `aca-sandbox-<ACCOUNT>-<REGION>-01`. |
| 8 | Optional Cost Explorer verification | Call `estimate_costs`. | If Cost Explorer is enabled, returns explicit UTC MTD + completed-month comparison with currency and estimated flag. If disabled/unpermitted, returns explicit `failed`/`not_available` status — never `$0.00` or fabricated percentage drop. | `ce:GetCostAndUsage` (if permitted). |

---

## 6. Post-Test Cleanup & Cost Accounting

Run these checks after Test Case 7 (even if an earlier case failed):

```bash
# 1. Confirm disposable Terraform buckets do not exist
aws s3api head-bucket --bucket "aca-sandbox-${SANDBOX_ACCOUNT_ID}-${SANDBOX_REGION}-01" 2>&1 || true
aws s3api head-bucket --bucket "aca-sandbox-${SANDBOX_ACCOUNT_ID}-${SANDBOX_REGION}-reject" 2>&1 || true

# 2. Delete the disposable test security group
aws ec2 delete-security-group --region "$SANDBOX_REGION" --group-id "$SANDBOX_SG_ID"

# 3. Verify zero resources remain with tag ACAWorkspace or Purpose=aca-p03-sandbox
aws resourcegroupstaggingapi get-resources \
  --region "$SANDBOX_REGION" \
  --tag-filters Key=Purpose,Values=aca-p03-sandbox

# 4. Inspect CloudTrail management events for the test window
aws cloudtrail lookup-events \
  --region "$SANDBOX_REGION" \
  --start-time "<TEST_START_ISO8601>" \
  --query 'Events[].[EventTime,EventSource,EventName,Username]' \
  --output table
```

5. Revoke or delete temporary sandbox credentials from `backend/.env` and verify
   sandbox billing / AWS Budgets reflects zero unexpected spend.
6. Record the dated results in `status.md`: commit SHA, sandbox region (mask or
   keep account ID consistent with your privacy preference), pass/fail per case
   1–8, CloudTrail mutation counts, cleanup confirmation and any defects found.

---

## 7. Guided Python/`boto3` Harness (`scripts/sandbox_acceptance.py`)

If `aws` CLI is not installed (or you want repeatable verification and CloudTrail
counting), use `scripts/sandbox_acceptance.py` with the project `.venv` Python.

Built-in safety guardrails:
- `render-policies` and `render-hcl` run 100% offline.
- Every live AWS command verifies `sts:GetCallerIdentity` matches `--account-id`
  and rejects `:root` credentials.
- Every mutating command (`setup-fixture`, `run`, `cleanup`) requires
  `--confirm-sandbox-account <12-digit>` matching `--account-id`.
- Every mutating ACA approval (Cases 4, 6 and 7) prints the reviewed `plan_output`
  and `approval_digest` and waits for interactive human typing of `approve`.
- `cleanup` deletes a security group **only** if its name is
  `aca-sandbox-disposable-sg` and it carries tag `Purpose=aca-p03-sandbox`.

```bash
# 1. Offline: render scoped IAM policies and HCL fixtures
./.venv/bin/python scripts/sandbox_acceptance.py render-policies \
  --account-id "$SANDBOX_ACCOUNT_ID" --region "$SANDBOX_REGION"

./.venv/bin/python scripts/sandbox_acceptance.py render-hcl \
  --account-id "$SANDBOX_ACCOUNT_ID" --region "$SANDBOX_REGION" --variant apply

# 2. Read-only pre-flight (verifies runner/config.json, STS non-root identity, CloudTrail, Budgets, ACA /ready)
./.venv/bin/python scripts/sandbox_acceptance.py preflight \
  --account-id "$SANDBOX_ACCOUNT_ID" --region "$SANDBOX_REGION" \
  --api-url http://127.0.0.1:8000

# 3. Create disposable tagged SG fixture (public + private SSH rules)
./.venv/bin/python scripts/sandbox_acceptance.py setup-fixture \
  --account-id "$SANDBOX_ACCOUNT_ID" --region "$SANDBOX_REGION" \
  --vpc-id "$SANDBOX_VPC_ID" --confirm-sandbox-account "$SANDBOX_ACCOUNT_ID"

# 4. Run guided Cases 1–8 against the live stack (prompts for operator password & each human approval)
./.venv/bin/python scripts/sandbox_acceptance.py run \
  --account-id "$SANDBOX_ACCOUNT_ID" --region "$SANDBOX_REGION" \
  --sg-id "$SANDBOX_SG_ID" --confirm-sandbox-account "$SANDBOX_ACCOUNT_ID" \
  --api-url http://127.0.0.1:8000 --username operator \
  --report-out /tmp/aca-p03-report.json

# 5. Audit CloudTrail mutation counts (allow 5–15 min for CloudTrail delivery)
./.venv/bin/python scripts/sandbox_acceptance.py audit-cloudtrail \
  --account-id "$SANDBOX_ACCOUNT_ID" --region "$SANDBOX_REGION" \
  --sg-id "$SANDBOX_SG_ID" --start-time "<started_at_utc_from_report>"

# 6. Delete disposable SG and confirm zero sandbox resources remain
./.venv/bin/python scripts/sandbox_acceptance.py cleanup \
  --account-id "$SANDBOX_ACCOUNT_ID" --region "$SANDBOX_REGION" \
  --sg-id "$SANDBOX_SG_ID" --confirm-sandbox-account "$SANDBOX_ACCOUNT_ID"
```
