#!/usr/bin/env python3
"""Guided Python/boto3 harness for P0.3 live sandbox AWS acceptance.

Implements the guardrails, fixture setup, acceptance cases 1-8, CloudTrail audit,
and post-test cleanup defined in docs/sandbox-acceptance.md without requiring the
AWS CLI binary.

Safety invariants:
- Offline subcommands (`render-policies`, `render-hcl`) never touch AWS or HTTP.
- Every live AWS subcommand verifies STS caller identity == `--account-id` and
  refuses root credentials (`:root`).
- Every mutating subcommand (`setup-fixture`, `run`, `cleanup`) requires an
  explicit `--confirm-sandbox-account <12-digit>` flag matching `--account-id`.
- Every mutating ACA approval (Case 4 SG revoke, Case 6 Terraform apply,
  Case 7 Terraform destroy) prints the exact reviewed plan and approval digest
  and pauses for explicit human confirmation before calling `agent_approve`.
- `cleanup` deletes a security group ONLY if its name is `aca-sandbox-disposable-sg`
  and it carries tag `Purpose=aca-p03-sandbox`.
- Credentials, session cookies, CSRF tokens, and passwords are never printed or
  written to reports.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import getpass
import http.cookiejar
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

ACCOUNT_RE = re.compile(r'^\d{12}$')
REGION_RE = re.compile(r'^[a-z]{2}(?:-[a-z]+)+-\d+$')
SG_ID_RE = re.compile(r'^sg-[0-9a-f]{8,17}$')
VPC_ID_RE = re.compile(r'^vpc-[0-9a-f]{8,17}$')
BUCKET_RE = re.compile(r'^aca-sandbox-\d{12}-[a-z]{2}(?:-[a-z]+)+-\d+-(?:01|reject)$')

DISPOSABLE_SG_NAME = 'aca-sandbox-disposable-sg'
DISPOSABLE_SG_DESCRIPTION = 'Disposable ACA P0.3 acceptance security group'
SANDBOX_TAG_KEY = 'Purpose'
SANDBOX_TAG_VALUE = 'aca-p03-sandbox'
PRIVATE_SSH_CIDR = '10.0.0.0/8'
PUBLIC_SSH_CIDR = '0.0.0.0/0'

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RUNNER_CONFIG = REPO_ROOT / 'backend' / 'runner' / 'config.json'


class AcceptanceError(RuntimeError):
    """Raised when a safety guardrail or P0.3 pass condition fails."""


def validate_account_id(account_id: str) -> str:
    value = (account_id or '').strip()
    if not ACCOUNT_RE.fullmatch(value):
        raise AcceptanceError(f'Invalid 12-digit AWS account ID: {account_id!r}')
    return value


def validate_region(region: str) -> str:
    value = (region or '').strip()
    if not REGION_RE.fullmatch(value):
        raise AcceptanceError(f'Invalid AWS region: {region!r}')
    return value


def validate_sg_id(sg_id: str) -> str:
    value = (sg_id or '').strip()
    if not SG_ID_RE.fullmatch(value):
        raise AcceptanceError(f'Invalid AWS security group ID: {sg_id!r}')
    return value


def validate_vpc_id(vpc_id: str) -> str:
    value = (vpc_id or '').strip()
    if not VPC_ID_RE.fullmatch(value):
        raise AcceptanceError(f'Invalid AWS VPC ID: {vpc_id!r}')
    return value


def require_sandbox_confirmation(account_id: str, confirmation: str) -> str:
    expected = validate_account_id(account_id)
    provided = (confirmation or '').strip()
    if provided != expected:
        raise AcceptanceError(
            'Refusing live sandbox operation: --confirm-sandbox-account must exactly match '
            f'--account-id ({expected}). Never target a production or personal primary AWS account.'
        )
    return expected


def sandbox_bucket_name(account_id: str, region: str, variant: str = 'apply') -> str:
    account = validate_account_id(account_id)
    reg = validate_region(region)
    suffix = '01' if variant == 'apply' else 'reject' if variant == 'reject' else ''
    if not suffix:
        raise AcceptanceError(f'Unsupported bucket variant: {variant!r} (expected apply or reject)')
    name = f'aca-sandbox-{account}-{reg}-{suffix}'
    if not BUCKET_RE.fullmatch(name):
        raise AcceptanceError(f'Generated bucket name failed safety pattern: {name}')
    return name


def render_sandbox_hcl(account_id: str, region: str, variant: str = 'apply') -> str:
    bucket = sandbox_bucket_name(account_id, region, variant)
    return (
        f'resource "aws_s3_bucket" "sandbox" {{\n'
        f'  bucket        = "{bucket}"\n'
        f'  force_destroy = false\n'
        f'  tags = {{\n'
        f'    {SANDBOX_TAG_KEY} = "{SANDBOX_TAG_VALUE}"\n'
        f'  }}\n'
        f'}}\n\n'
        f'resource "aws_s3_bucket_public_access_block" "sandbox" {{\n'
        f'  bucket                  = aws_s3_bucket.sandbox.id\n'
        f'  block_public_acls       = true\n'
        f'  ignore_public_acls      = true\n'
        f'  block_public_policy     = true\n'
        f'  restrict_public_buckets = true\n'
        f'}}\n\n'
        f'resource "aws_s3_bucket_versioning" "sandbox" {{\n'
        f'  bucket = aws_s3_bucket.sandbox.id\n'
        f'  versioning_configuration {{\n'
        f'    status = "Enabled"\n'
        f'  }}\n'
        f'}}\n\n'
        f'resource "aws_s3_bucket_server_side_encryption_configuration" "sandbox" {{\n'
        f'  bucket = aws_s3_bucket.sandbox.id\n'
        f'  rule {{\n'
        f'    apply_server_side_encryption_by_default {{\n'
        f'      sse_algorithm = "AES256"\n'
        f'    }}\n'
        f'  }}\n'
        f'}}\n'
    )


def render_iam_policies(account_id: str, region: str, sg_id: str = '<SANDBOX_SG_ID>') -> dict[str, dict[str, Any]]:
    account = validate_account_id(account_id)
    reg = validate_region(region)
    if sg_id != '<SANDBOX_SG_ID>':
        sg_id = validate_sg_id(sg_id)
    sandbox_policy = {
        'Version': '2012-10-17',
        'Statement': [
            {
                'Sid': 'IdentityAndReadOnlyScans',
                'Effect': 'Allow',
                'Action': [
                    'sts:GetCallerIdentity',
                    'ec2:DescribeInstances',
                    'ec2:DescribeSecurityGroups',
                    'ec2:DescribeVpcs',
                    'ec2:DescribeSubnets',
                    's3:ListAllMyBuckets',
                    's3:GetBucketPublicAccessBlock',
                    's3:GetBucketAcl',
                    's3:GetBucketPolicyStatus',
                    's3:GetAccountPublicAccessBlock',
                    'iam:ListUsers',
                    'iam:ListMFADevices',
                    'iam:ListAttachedUserPolicies',
                    'iam:ListUserPolicies',
                    'iam:ListGroupsForUser',
                    'iam:ListAccessKeys',
                    'iam:GetAccessKeyLastUsed',
                ],
                'Resource': '*',
            },
            {
                'Sid': 'OptionalCostExplorerReadOnly',
                'Effect': 'Allow',
                'Action': ['ce:GetCostAndUsage'],
                'Resource': '*',
            },
            {
                'Sid': 'DirectRevokeDisposableSecurityGroupOnly',
                'Effect': 'Allow',
                'Action': ['ec2:RevokeSecurityGroupIngress'],
                'Resource': f'arn:aws:ec2:{reg}:{account}:security-group/{sg_id}',
                'Condition': {'StringEquals': {'aws:RequestedRegion': reg}},
            },
            {
                'Sid': 'TerraformDisposableBucketOnly',
                'Effect': 'Allow',
                'Action': [
                    's3:CreateBucket',
                    's3:DeleteBucket',
                    's3:ListBucket',
                    's3:GetBucketLocation',
                    's3:GetBucketTagging',
                    's3:PutBucketTagging',
                    's3:GetBucketPublicAccessBlock',
                    's3:PutBucketPublicAccessBlock',
                    's3:DeleteBucketPublicAccessBlock',
                    's3:GetBucketVersioning',
                    's3:PutBucketVersioning',
                    's3:GetEncryptionConfiguration',
                    's3:PutEncryptionConfiguration',
                    's3:GetBucketAcl',
                    's3:GetBucketPolicy',
                    's3:GetBucketPolicyStatus',
                    's3:GetBucketCORS',
                    's3:GetBucketWebsite',
                    's3:GetBucketLogging',
                    's3:GetAccelerateConfiguration',
                    's3:GetBucketRequestPayment',
                    's3:GetReplicationConfiguration',
                    's3:GetLifecycleConfiguration',
                    's3:GetBucketObjectLockConfiguration',
                ],
                'Resource': f'arn:aws:s3:::aca-sandbox-{account}-{reg}-*',
            },
        ],
    }
    deny_partial_policy = {
        'Version': '2012-10-17',
        'Statement': [
            {
                'Sid': 'DenyPartialScanProbe',
                'Effect': 'Deny',
                'Action': [
                    's3:GetBucketPolicyStatus',
                    'iam:ListMFADevices',
                ],
                'Resource': '*',
            }
        ],
    }
    return {
        'aca_sandbox_acceptance': sandbox_policy,
        'deny_partial_scan_probe': deny_partial_policy,
    }


def validate_runner_config(config_path: Path = DEFAULT_RUNNER_CONFIG) -> dict[str, Any]:
    if not config_path.is_file():
        raise AcceptanceError(f'Runner config not found: {config_path}')
    raw = json.loads(config_path.read_text(encoding='utf-8'))
    policy = raw.get('resource_policy') or {}
    problems = []
    if policy.get('authorized_targets') != {}:
        problems.append('resource_policy.authorized_targets must be {}')
    if policy.get('allowed_amis') != []:
        problems.append('resource_policy.allowed_amis must be []')
    if policy.get('admin_cidrs') != []:
        problems.append('resource_policy.admin_cidrs must be []')
    if raw.get('state_backend') is not None:
        problems.append('state_backend must be null for P0.3 local runner workspace state')
    if problems:
        raise AcceptanceError(f'{config_path} does not match P0.3 safe defaults: ' + '; '.join(problems))
    return raw


def _import_boto3():
    try:
        import boto3
        from botocore.exceptions import ClientError
        return boto3, ClientError
    except ImportError as exc:
        raise AcceptanceError(
            'boto3 is required for live AWS checks. Run with the project virtualenv: '
            './.venv/bin/python scripts/sandbox_acceptance.py ...'
        ) from exc


def make_aws_session(region: str, profile: str = ''):
    boto3, _ = _import_boto3()
    kwargs: dict[str, Any] = {'region_name': validate_region(region)}
    if profile:
        kwargs['profile_name'] = profile
    return boto3.Session(**kwargs)


def verify_sts_identity(session: Any, expected_account_id: str, region: str) -> dict[str, str]:
    expected = validate_account_id(expected_account_id)
    reg = validate_region(region)
    sts = session.client('sts', region_name=reg)
    caller = sts.get_caller_identity()
    account = str(caller.get('Account') or '')
    arn = str(caller.get('Arn') or '')
    if account != expected:
        raise AcceptanceError(
            f'AWS STS account {account!r} does not match --account-id {expected!r}. Aborting.'
        )
    if arn.endswith(':root') or ':root' in arn.split(':')[-1:]:
        raise AcceptanceError(
            f'Refusing to run P0.3 with AWS root credentials ({arn}). Use a scoped sandbox IAM role/user.'
        )
    return {'account_id': account, 'region': reg, 'arn': arn}


def alternate_account_id(account_id: str) -> str:
    account = validate_account_id(account_id)
    return '000000000000' if account != '000000000000' else '111111111111'


def alternate_region(region: str) -> str:
    reg = validate_region(region)
    return 'us-east-1' if reg != 'us-east-1' else 'eu-west-1'


def current_git_sha() -> str:
    try:
        out = subprocess.check_output(
            ['git', 'rev-parse', '--short', 'HEAD'],
            cwd=REPO_ROOT,
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or 'unknown'
    except Exception:
        return 'unknown'


class ACASessionClient:
    """Minimal stdlib HTTP client with browser session cookie + CSRF handling."""

    def __init__(self, base_url: str, origin: str = '', timeout: float = 30.0):
        self.base_url = base_url.rstrip('/')
        self.origin = origin or self.base_url
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf_token = ''

    def request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, Any]:
        url = f'{self.base_url}{path}'
        headers = {'Origin': self.origin, 'Accept': 'application/json'}
        data = None
        if payload is not None:
            data = json.dumps(payload).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        if self.csrf_token and method.upper() not in ('GET', 'HEAD', 'OPTIONS'):
            headers['X-CSRF-Token'] = self.csrf_token
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read().decode('utf-8', errors='replace')
                return resp.status, _parse_json_or_text(raw)
        except urllib.error.HTTPError as err:
            raw = err.read().decode('utf-8', errors='replace')
            return err.code, _parse_json_or_text(raw)

    def login(self, username: str, password: str) -> dict[str, Any]:
        status, body = self.request(
            'POST',
            '/auth/login',
            payload={'username': username, 'password': password},
            extra_headers={'X-ACA-Client': 'browser'},
        )
        if status != 200 or not isinstance(body, dict) or not body.get('csrf_token'):
            raise AcceptanceError(f'ACA login failed (HTTP {status}): {_safe_error_detail(body)}')
        self.csrf_token = str(body['csrf_token'])
        return {'authenticated': True, 'username': body.get('username')}

    def logout(self) -> None:
        self.request('POST', '/auth/logout')
        self.csrf_token = ''

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> tuple[int, Any]:
        return self.request('POST', f'/tools/{name}', payload=arguments if arguments is not None else {})

    def poll_job(self, descriptor: dict[str, Any], timeout_seconds: float = 300.0, interval: float = 2.0) -> dict[str, Any]:
        if not isinstance(descriptor, dict):
            raise AcceptanceError(f'Expected dict tool response, got {type(descriptor).__name__}')
        if 'error' in descriptor and descriptor['error']:
            raise AcceptanceError(f'Tool returned error: {descriptor["error"]}')
        if 'job_id' not in descriptor:
            return descriptor
        job_id = str(descriptor['job_id'])
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            status, job = self.request('GET', f'/jobs/{urllib.parse.quote(job_id, safe="")}')
            if status != 200 or not isinstance(job, dict):
                raise AcceptanceError(f'GET /jobs/{job_id} returned HTTP {status}: {_safe_error_detail(job)}')
            state = job.get('status')
            if state in ('complete', 'failed', 'cancelled', 'interrupted', 'reconciliation_required'):
                return job
            time.sleep(interval)
        raise AcceptanceError(f'Timed out after {timeout_seconds}s waiting for job {job_id}')


def _parse_json_or_text(raw: str) -> Any:
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {'raw': raw[:500]}


def _safe_error_detail(body: Any) -> str:
    if isinstance(body, dict):
        return str(body.get('detail') or body.get('error') or body.get('message') or list(body.keys()))
    return str(body)[:200]


def _is_rejected_response(status: int, body: Any) -> bool:
    if status >= 400:
        return True
    if isinstance(body, dict) and (body.get('error') or body.get('status') in ('failed', 'error', 'rejected')):
        return True
    return False


def _sg_has_cidr(sg: dict[str, Any], port: int, cidr: str) -> bool:
    for perm in sg.get('IpPermissions', []):
        proto = str(perm.get('IpProtocol', ''))
        from_port = perm.get('FromPort')
        to_port = perm.get('ToPort')
        matches_port = proto == '-1' or (
            proto == 'tcp' and from_port is not None and to_port is not None and from_port <= port <= to_port
        )
        if not matches_port:
            continue
        for item in perm.get('IpRanges', []):
            if item.get('CidrIp') == cidr:
                return True
    return False


def inspect_sg_rules(ec2_client: Any, sg_id: str) -> dict[str, Any]:
    resp = ec2_client.describe_security_groups(GroupIds=[sg_id])
    groups = resp.get('SecurityGroups', [])
    if len(groups) != 1:
        raise AcceptanceError(f'Expected 1 security group for {sg_id}, found {len(groups)}')
    sg = groups[0]
    tags = {t['Key']: t['Value'] for t in sg.get('Tags', []) if 'Key' in t}
    return {
        'group_id': sg['GroupId'],
        'group_name': sg.get('GroupName', ''),
        'tags': tags,
        'public_ssh_present': _sg_has_cidr(sg, 22, PUBLIC_SSH_CIDR),
        'private_ssh_present': _sg_has_cidr(sg, 22, PRIVATE_SSH_CIDR),
    }


def s3_bucket_exists(s3_client: Any, bucket: str) -> bool:
    try:
        s3_client.head_bucket(Bucket=bucket)
        return True
    except Exception as exc:
        code = ''
        response = getattr(exc, 'response', None)
        if isinstance(response, dict):
            code = str(response.get('Error', {}).get('Code', ''))
            http_status = response.get('ResponseMetadata', {}).get('HTTPStatusCode')
            if code in ('404', 'NoSuchBucket', 'NotFound') or http_status == 404:
                return False
        raise


def verify_s3_bucket_controls(s3_client: Any, bucket: str, expected_region: str, expected_workspace: str) -> dict[str, Any]:
    if not s3_bucket_exists(s3_client, bucket):
        raise AcceptanceError(f'Expected bucket {bucket} to exist in AWS, but head_bucket returned 404')
    loc = s3_client.get_bucket_location(Bucket=bucket).get('LocationConstraint') or 'us-east-1'
    if loc == 'EU':
        loc = 'eu-west-1'
    if loc != expected_region:
        raise AcceptanceError(f'Bucket {bucket} is in region {loc!r}, expected {expected_region!r}')

    bpa = s3_client.get_public_access_block(Bucket=bucket).get('PublicAccessBlockConfiguration', {})
    required_bpa = (
        'BlockPublicAcls',
        'IgnorePublicAcls',
        'BlockPublicPolicy',
        'RestrictPublicBuckets',
    )
    if not all(bpa.get(flag) is True for flag in required_bpa):
        raise AcceptanceError(f'Bucket {bucket} public access block incomplete: {bpa}')

    versioning = s3_client.get_bucket_versioning(Bucket=bucket).get('Status')
    if versioning != 'Enabled':
        raise AcceptanceError(f'Bucket {bucket} versioning is {versioning!r}, expected Enabled')

    enc = s3_client.get_bucket_encryption(Bucket=bucket).get('ServerSideEncryptionConfiguration', {})
    algos = [
        rule.get('ApplyServerSideEncryptionByDefault', {}).get('SSEAlgorithm')
        for rule in enc.get('Rules', [])
    ]
    if 'AES256' not in algos:
        raise AcceptanceError(f'Bucket {bucket} encryption algorithms {algos!r} do not include AES256')

    tag_set = s3_client.get_bucket_tagging(Bucket=bucket).get('TagSet', [])
    tags = {t['Key']: t['Value'] for t in tag_set if 'Key' in t}
    if tags.get('ACAWorkspace') != expected_workspace:
        raise AcceptanceError(
            f'Bucket {bucket} tag ACAWorkspace={tags.get("ACAWorkspace")!r}, expected {expected_workspace!r}'
        )
    if tags.get(SANDBOX_TAG_KEY) != SANDBOX_TAG_VALUE:
        raise AcceptanceError(
            f'Bucket {bucket} missing required tag {SANDBOX_TAG_KEY}={SANDBOX_TAG_VALUE} (got {tags})'
        )
    return {
        'bucket': bucket,
        'region': loc,
        'public_access_block': {flag: bpa.get(flag) for flag in required_bpa},
        'versioning': versioning,
        'encryption': algos,
        'tags': tags,
    }


def validate_cost_report(report: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(report, dict):
        raise AcceptanceError(f'Cost report must be a dict, got {type(report).__name__}')
    status = report.get('status')
    current = report.get('current_month') or {}
    comparison = report.get('comparison') or {}
    if status == 'failed':
        if current.get('amount') is not None:
            raise AcceptanceError('Failed cost report must not fabricate a numeric current_month.amount')
        if comparison.get('percentage') is not None:
            raise AcceptanceError('Failed cost report must not fabricate a comparison percentage')
        return {'mode': 'unavailable', 'status': status, 'errors': report.get('errors', {})}
    if status in ('complete', 'partial'):
        cur_status = current.get('status')
        if cur_status == 'complete':
            if current.get('amount') is None or not current.get('currency') or current.get('estimated') is None:
                raise AcceptanceError(f'Complete current_month missing amount/currency/estimated: {current}')
        elif cur_status not in ('not_available', 'failed'):
            raise AcceptanceError(f'Unexpected current_month status: {cur_status!r}')
        elif current.get('amount') is not None:
            raise AcceptanceError(f'Non-complete current_month fabricated amount: {current}')
        if comparison.get('status') != 'complete' and comparison.get('percentage') is not None:
            raise AcceptanceError(f'Non-complete comparison fabricated percentage: {comparison}')
        return {
            'mode': status,
            'current_month_status': cur_status,
            'current_month_currency': current.get('currency'),
            'current_month_estimated': current.get('estimated'),
            'comparison_status': comparison.get('status'),
            'months_fetched': report.get('months_fetched'),
        }
    raise AcceptanceError(f'Unexpected cost report status: {status!r}')


def summarize_cloudtrail_events(
    events: list[dict[str, Any]],
    *,
    sg_id: str = '',
    apply_bucket: str = '',
    reject_bucket: str = '',
) -> dict[str, Any]:
    counts: dict[str, int] = {}
    matching_sg_revokes = 0
    apply_bucket_events: dict[str, int] = {}
    reject_bucket_events: dict[str, int] = {}

    for ev in events:
        name = str(ev.get('EventName') or 'Unknown')
        counts[name] = counts.get(name, 0) + 1
        resources = [str(r.get('ResourceName') or '') for r in ev.get('Resources', [])]
        raw_blob = str(ev.get('CloudTrailEvent') or '')
        if sg_id and name == 'RevokeSecurityGroupIngress' and (sg_id in resources or sg_id in raw_blob):
            matching_sg_revokes += 1
        if apply_bucket and (apply_bucket in resources or apply_bucket in raw_blob):
            apply_bucket_events[name] = apply_bucket_events.get(name, 0) + 1
        if reject_bucket and (reject_bucket in resources or reject_bucket in raw_blob):
            reject_bucket_events[name] = reject_bucket_events.get(name, 0) + 1

    assertions: list[str] = []
    if sg_id and matching_sg_revokes != 1:
        assertions.append(f'Expected exactly 1 RevokeSecurityGroupIngress for {sg_id}, saw {matching_sg_revokes}')
    if reject_bucket and reject_bucket_events.get('CreateBucket', 0) != 0:
        assertions.append(f'Expected 0 CreateBucket events for {reject_bucket}, saw {reject_bucket_events["CreateBucket"]}')
    if apply_bucket:
        for expected_event in (
            'CreateBucket',
            'PutBucketTagging',
            'PutBucketPublicAccessBlock',
            'PutBucketVersioning',
            'PutBucketEncryption',
            'DeleteBucket',
        ):
            seen = apply_bucket_events.get(expected_event, 0)
            if seen != 1:
                assertions.append(f'Expected exactly 1 {expected_event} for {apply_bucket}, saw {seen}')

    return {
        'total_events': len(events),
        'event_counts': dict(sorted(counts.items())),
        'sg_revoke_count': matching_sg_revokes,
        'apply_bucket_events': dict(sorted(apply_bucket_events.items())),
        'reject_bucket_events': dict(sorted(reject_bucket_events.items())),
        'passed': not assertions,
        'mismatches': assertions,
    }


def setup_disposable_sg(ec2_client: Any, vpc_id: str) -> dict[str, Any]:
    vpc = validate_vpc_id(vpc_id)
    existing = ec2_client.describe_security_groups(
        Filters=[
            {'Name': 'vpc-id', 'Values': [vpc]},
            {'Name': 'group-name', 'Values': [DISPOSABLE_SG_NAME]},
            {'Name': f'tag:{SANDBOX_TAG_KEY}', 'Values': [SANDBOX_TAG_VALUE]},
        ]
    ).get('SecurityGroups', [])

    if existing:
        sg_id = existing[0]['GroupId']
        created = False
    else:
        resp = ec2_client.create_security_group(
            VpcId=vpc,
            GroupName=DISPOSABLE_SG_NAME,
            Description=DISPOSABLE_SG_DESCRIPTION,
            TagSpecifications=[
                {
                    'ResourceType': 'security-group',
                    'Tags': [{'Key': SANDBOX_TAG_KEY, 'Value': SANDBOX_TAG_VALUE}],
                }
            ],
        )
        sg_id = resp['GroupId']
        created = True

    state = inspect_sg_rules(ec2_client, sg_id)
    for cidr, present in (
        (PUBLIC_SSH_CIDR, state['public_ssh_present']),
        (PRIVATE_SSH_CIDR, state['private_ssh_present']),
    ):
        if not present:
            ec2_client.authorize_security_group_ingress(
                GroupId=sg_id,
                IpPermissions=[
                    {
                        'IpProtocol': 'tcp',
                        'FromPort': 22,
                        'ToPort': 22,
                        'IpRanges': [{'CidrIp': cidr}],
                    }
                ],
            )
    final_state = inspect_sg_rules(ec2_client, sg_id)
    return {'created': created, **final_state}


def cleanup_sandbox_resources(
    ec2_client: Any,
    s3_client: Any,
    tagging_client: Any,
    *,
    account_id: str,
    region: str,
    sg_id: str = '',
) -> dict[str, Any]:
    apply_bucket = sandbox_bucket_name(account_id, region, 'apply')
    reject_bucket = sandbox_bucket_name(account_id, region, 'reject')
    buckets_remaining = [b for b in (apply_bucket, reject_bucket) if s3_bucket_exists(s3_client, b)]

    sg_deleted = False
    sg_note = 'skipped (no --sg-id supplied)'
    if sg_id:
        sg_id = validate_sg_id(sg_id)
        try:
            info = inspect_sg_rules(ec2_client, sg_id)
        except Exception as exc:
            code = getattr(exc, 'response', {}).get('Error', {}).get('Code', '') if hasattr(exc, 'response') else ''
            if code == 'InvalidGroup.NotFound':
                sg_note = f'{sg_id} already absent'
            else:
                raise
        else:
            if info['group_name'] != DISPOSABLE_SG_NAME or info['tags'].get(SANDBOX_TAG_KEY) != SANDBOX_TAG_VALUE:
                raise AcceptanceError(
                    f'Refusing to delete {sg_id}: name={info["group_name"]!r}, tags={info["tags"]!r}. '
                    f'Expected name {DISPOSABLE_SG_NAME!r} and tag {SANDBOX_TAG_KEY}={SANDBOX_TAG_VALUE}.'
                )
            ec2_client.delete_security_group(GroupId=sg_id)
            sg_deleted = True
            sg_note = f'deleted {sg_id}'

    remaining_tagged: list[str] = []
    paginator = tagging_client.get_paginator('get_resources')
    for page in paginator.paginate(TagFilters=[{'Key': SANDBOX_TAG_KEY, 'Values': [SANDBOX_TAG_VALUE]}]):
        for mapping in page.get('ResourceTagMappingList', []):
            remaining_tagged.append(str(mapping.get('ResourceARN') or ''))

    return {
        'buckets_remaining': buckets_remaining,
        'sg_deleted': sg_deleted,
        'sg_note': sg_note,
        'remaining_tagged_resources': remaining_tagged,
        'clean': not buckets_remaining and not remaining_tagged,
    }


def _default_confirm_approval(label: str, execution_id: str, digest: str, plan_output: str) -> bool:
    print(f'\n--- HUMAN REVIEW REQUIRED: {label} ---')
    print(f'Execution ID   : {execution_id}')
    print(f'Approval Digest: {digest}')
    print('Plan Output:')
    print(plan_output)
    print('--- END REVIEW ---')
    answer = input(f"Type 'approve' to send approval digest {digest[:12]}... (anything else aborts): ").strip()
    return answer == 'approve'


def _default_prompt_continue(message: str) -> bool:
    answer = input(f'{message} [y/N]: ').strip().lower()
    return answer in ('y', 'yes')


def run_acceptance_cases(
    client: ACASessionClient,
    ec2_client: Any,
    s3_client: Any,
    *,
    account_id: str,
    region: str,
    sg_id: str,
    cases: list[int],
    confirm_approval: Callable[[str, str, str, str], bool] = _default_confirm_approval,
    prompt_continue: Callable[[str], bool] = _default_prompt_continue,
) -> dict[str, Any]:
    account = validate_account_id(account_id)
    reg = validate_region(region)
    sg = validate_sg_id(sg_id)
    apply_bucket = sandbox_bucket_name(account, reg, 'apply')
    reject_bucket = sandbox_bucket_name(account, reg, 'reject')

    started_at = datetime.now(timezone.utc).isoformat()
    results: dict[str, dict[str, Any]] = {}
    state: dict[str, Any] = {}

    if 1 in cases:
        readiness = {}
        for endpoint in ('/ready', '/ready/jobs', '/ready/terraform'):
            code, body = client.request('GET', endpoint)
            if code != 200:
                raise AcceptanceError(f'Case 1 failed: {endpoint} returned HTTP {code}: {_safe_error_detail(body)}')
            readiness[endpoint] = code
        code, id_body = client.request('GET', f'/auth/aws-identity?region={urllib.parse.quote(reg)}')
        if code != 200 or not isinstance(id_body, dict):
            raise AcceptanceError(f'Case 1 failed: /auth/aws-identity returned HTTP {code}: {_safe_error_detail(id_body)}')
        ident = id_body.get('aws_identity') or {}
        if (
            ident.get('account_id') != account
            or ident.get('region') != reg
            or ident.get('partition') != 'aws'
            or str(ident.get('arn', '')).endswith(':root')
        ):
            raise AcceptanceError(f'Case 1 failed: unexpected aws_identity {ident}')
        results['case_1'] = {'status': 'passed', 'readiness': readiness, 'aws_identity': ident}

    if 2 in cases:
        case2_notes: dict[str, Any] = {}
        wrong_account = alternate_account_id(account)
        code_b, body_b = client.call_tool(
            'full_aws_scan', {'region': reg, 'expected_account_id': wrong_account}
        )
        if not _is_rejected_response(code_b, body_b):
            raise AcceptanceError(
                f'Case 2b failed: mismatched expected_account_id={wrong_account} was not rejected (HTTP {code_b})'
            )
        case2_notes['mismatched_expected_account_rejected'] = True

        # 2c: verify wrong-region rejection on a real stored execution if one exists
        wrong_reg = alternate_region(reg)
        code_h, hist_body = client.call_tool('get_execution_history_tool', {})
        prior_exec_id = ''
        if code_h == 200 and isinstance(hist_body, dict):
            for entry in hist_body.get('executions', []):
                ident_e = entry.get('aws_identity') or {}
                if ident_e.get('account_id') == account and ident_e.get('region') == reg and entry.get('execution_id'):
                    prior_exec_id = str(entry['execution_id'])
                    break
        if prior_exec_id:
            code_c, body_c = client.call_tool(
                'inspect_interrupted_action',
                {
                    'execution_id': prior_exec_id,
                    'aws_region': wrong_reg,
                    'expected_account_id': account,
                },
            )
            if not _is_rejected_response(code_c, body_c):
                raise AcceptanceError(
                    f'Case 2c failed: mismatched aws_region={wrong_reg} on {prior_exec_id} was not rejected (HTTP {code_c})'
                )
            case2_notes['mismatched_region_rejected'] = True
            case2_notes['mismatched_region_tested_on'] = prior_exec_id
        else:
            case2_notes['mismatched_region_rejected'] = 'deferred_to_case_5'
        case2_notes['case_2a_pin_mismatch_note'] = (
            'Verify Case 2a manually by temporarily setting ACA_AWS_ACCOUNT_ID to a different 12-digit ID, '
            'restarting backend, confirming GET /auth/aws-identity returns HTTP 503, and restoring the valid pin.'
        )
        results['case_2'] = {'status': 'passed_automated_2b_2c', **case2_notes}

    if 3 in cases:
        if not prompt_continue(
            'Case 3 requires attaching DenyPartialScanProbe (denying s3:GetBucketPolicyStatus and iam:ListMFADevices) '
            'to the sandbox role. Is the deny policy attached now?'
        ):
            results['case_3'] = {'status': 'skipped', 'reason': 'Operator deferred DenyPartialScanProbe attachment'}
        else:
            code, desc = client.call_tool('full_aws_scan', {'region': reg, 'expected_account_id': account})
            if code != 200:
                raise AcceptanceError(f'Case 3 failed: full_aws_scan HTTP {code}: {_safe_error_detail(desc)}')
            scan_job = client.poll_job(desc)
            scan = scan_job.get('result') if 'result' in scan_job else scan_job
            cov_status = (scan.get('coverage') or {}).get('status') or scan.get('status')
            if cov_status != 'partial':
                raise AcceptanceError(f'Case 3 failed: expected partial scan coverage, got {cov_status!r}')
            code_a, assessed = client.call_tool('analyse_security_findings', {'scan_data': scan})
            if code_a != 200 or not isinstance(assessed, dict):
                raise AcceptanceError(f'Case 3 failed: analyse_security_findings HTTP {code_a}')
            if (assessed.get('health_score') or {}).get('value') is not None:
                raise AcceptanceError(f'Case 3 failed: health_score.value must be null on partial scan: {assessed.get("health_score")}')
            sg_findings = [
                f for f in assessed.get('findings', [])
                if f.get('resource_id') == sg and f.get('rule') == 'SSH_PORT_OPEN'
            ]
            if not sg_findings:
                raise AcceptanceError(f'Case 3 failed: confirmed SSH_PORT_OPEN on {sg} not retained in partial scan')

            code_r, agent_desc = client.call_tool('agent_run', {'region': reg, 'expected_account_id': account})
            if code_r != 200:
                raise AcceptanceError(f'Case 3 failed: agent_run HTTP {code_r}: {_safe_error_detail(agent_desc)}')
            agent_job = client.poll_job(agent_desc)
            agent_res = agent_job.get('result') if 'result' in agent_job else agent_job
            if agent_res.get('status') != 'partial' or agent_res.get('execution_id'):
                raise AcceptanceError(f'Case 3 failed: agent_run must refuse planning on partial coverage: {agent_res}')
            results['case_3'] = {
                'status': 'passed',
                'coverage': cov_status,
                'health_score_value': None,
                'retained_sg_finding': True,
                'agent_refused_planning': True,
            }
            prompt_continue('Case 3 passed. Remove DenyPartialScanProbe from the sandbox role before continuing. Ready?')

    if 4 in cases:
        code, desc = client.call_tool('full_aws_scan', {'region': reg, 'expected_account_id': account})
        if code != 200:
            raise AcceptanceError(f'Case 4 failed: full_aws_scan HTTP {code}: {_safe_error_detail(desc)}')
        scan_job = client.poll_job(desc)
        scan = scan_job.get('result') if 'result' in scan_job else scan_job
        if scan.get('status') != 'complete':
            raise AcceptanceError(f'Case 4 failed: expected complete scan, got {scan.get("status")!r}')
        code_a, assessed = client.call_tool('analyse_security_findings', {'scan_data': scan})
        if code_a != 200 or assessed.get('status') != 'complete':
            raise AcceptanceError(f'Case 4 failed: assessment not complete (HTTP {code_a})')
        sg_findings = [
            f for f in assessed.get('findings', [])
            if f.get('resource_id') == sg and f.get('rule') == 'SSH_PORT_OPEN'
        ]
        if not sg_findings:
            raise AcceptanceError(f'Case 4 failed: SSH_PORT_OPEN not found on {sg}')

        code_p, prop_desc = client.call_tool(
            'revoke_open_ingress_rule',
            {
                'sg_id': sg,
                'port': 22,
                'scan_id': scan['scan_id'],
                'region': reg,
                'expected_account_id': account,
                'idempotency_key': f'p03-c4-prop-{int(time.time())}',
            },
        )
        if code_p != 200:
            raise AcceptanceError(f'Case 4 failed: revoke_open_ingress_rule HTTP {code_p}: {_safe_error_detail(prop_desc)}')
        prop_job = client.poll_job(prop_desc)
        proposal = prop_job.get('result') if 'result' in prop_job else prop_job
        if proposal.get('status') != 'awaiting_approval':
            raise AcceptanceError(f'Case 4 failed: expected awaiting_approval, got {proposal}')
        plan_json = json.loads(proposal['plan_output'])
        perms = plan_json.get('permissions') or []
        cidrs = [r.get('CidrIp') for p in perms for r in p.get('IpRanges', [])]
        if cidrs != [PUBLIC_SSH_CIDR]:
            raise AcceptanceError(f'Case 4 failed: reviewed CIDRs must be [{PUBLIC_SSH_CIDR}], got {cidrs}')

        if not confirm_approval(
            f'Case 4 — Direct SG ingress revoke on {sg}',
            proposal['execution_id'],
            proposal['approval_digest'],
            proposal['plan_output'],
        ):
            raise AcceptanceError('Case 4 aborted by operator during human approval review')

        code_ap, app_desc = client.call_tool(
            'agent_approve',
            {
                'execution_id': proposal['execution_id'],
                'approved': True,
                'aws_region': reg,
                'expected_account_id': account,
                'approval_digest': proposal['approval_digest'],
                'idempotency_key': f'p03-c4-appr-{int(time.time())}',
            },
        )
        if code_ap != 200:
            raise AcceptanceError(f'Case 4 failed: agent_approve HTTP {code_ap}: {_safe_error_detail(app_desc)}')
        exec_job = client.poll_job(app_desc)
        exec_res = exec_job.get('result') if 'result' in exec_job else exec_job
        if exec_res.get('status') != 'complete':
            raise AcceptanceError(f'Case 4 failed: SG revocation did not complete: {exec_res}')

        live_sg = inspect_sg_rules(ec2_client, sg)
        if live_sg['public_ssh_present'] or not live_sg['private_ssh_present']:
            raise AcceptanceError(
                f'Case 4 failed: live AWS SG state wrong after revoke: {live_sg}'
            )

        code_rs, rs_desc = client.call_tool('full_aws_scan', {'region': reg, 'expected_account_id': account})
        if code_rs != 200:
            raise AcceptanceError(f'Case 4 failed: rescan HTTP {code_rs}')
        rescan = client.poll_job(rs_desc).get('result')
        _, re_assessed = client.call_tool('analyse_security_findings', {'scan_data': rescan})
        still_open = [
            f for f in re_assessed.get('findings', [])
            if f.get('resource_id') == sg and f.get('rule') == 'SSH_PORT_OPEN'
        ]
        if still_open:
            raise AcceptanceError(f'Case 4 failed: SSH_PORT_OPEN still reported on {sg} after revoke')

        results['case_4'] = {
            'status': 'passed',
            'execution_id': proposal['execution_id'],
            'public_ssh_removed': True,
            'private_ssh_preserved': True,
            'rescan_cleared': True,
        }

    if 5 in cases:
        reject_hcl = render_sandbox_hcl(account, reg, 'reject')
        code, desc = client.call_tool(
            'run_terraform_plan_mcp',
            {
                'hcl_config': reject_hcl,
                'description': 'P0.3 Case 5 rejection test',
                'aws_region': reg,
                'expected_account_id': account,
                'idempotency_key': f'p03-c5-plan-{int(time.time())}',
            },
        )
        if code != 200:
            raise AcceptanceError(f'Case 5 failed: run_terraform_plan_mcp HTTP {code}: {_safe_error_detail(desc)}')
        proposal = client.poll_job(desc).get('result')
        if not isinstance(proposal, dict) or proposal.get('status') != 'awaiting_approval':
            raise AcceptanceError(f'Case 5 failed: expected awaiting_approval, got {proposal}')

        # Case 2c check against a real awaiting_approval record before rejecting it:
        wrong_reg = alternate_region(reg)
        code_wr, body_wr = client.call_tool(
            'agent_approve',
            {
                'execution_id': proposal['execution_id'],
                'approved': True,
                'aws_region': wrong_reg,
                'expected_account_id': account,
                'approval_digest': proposal['approval_digest'],
                'idempotency_key': f'p03-c5-wrongreg-{int(time.time())}',
            },
        )
        if not _is_rejected_response(code_wr, body_wr):
            raise AcceptanceError(
                f'Case 2c/5 failed: approval with mismatched aws_region={wrong_reg} was not rejected (HTTP {code_wr})'
            )

        code_rej, rej_res = client.call_tool(
            'agent_approve',
            {
                'execution_id': proposal['execution_id'],
                'approved': False,
                'aws_region': reg,
                'expected_account_id': account,
                'approval_digest': proposal['approval_digest'],
                'idempotency_key': f'p03-c5-rej-{int(time.time())}',
            },
        )
        if code_rej != 200 or not isinstance(rej_res, dict) or rej_res.get('status') != 'rejected':
            raise AcceptanceError(f'Case 5 failed: expected rejected status, got HTTP {code_rej}: {rej_res}')
        if s3_bucket_exists(s3_client, reject_bucket):
            raise AcceptanceError(f'Case 5 failed: rejected bucket {reject_bucket} unexpectedly exists in AWS!')
        results['case_5'] = {
            'status': 'passed',
            'execution_id': proposal['execution_id'],
            'bucket': reject_bucket,
            'mismatched_region_rejected': True,
            'bucket_exists': False,
        }

    if 6 in cases:
        apply_hcl = render_sandbox_hcl(account, reg, 'apply')
        code, desc = client.call_tool(
            'run_terraform_plan_mcp',
            {
                'hcl_config': apply_hcl,
                'description': 'P0.3 Case 6 apply test',
                'aws_region': reg,
                'expected_account_id': account,
                'idempotency_key': f'p03-c6-plan-{int(time.time())}',
            },
        )
        if code != 200:
            raise AcceptanceError(f'Case 6 failed: run_terraform_plan_mcp HTTP {code}: {_safe_error_detail(desc)}')
        proposal = client.poll_job(desc).get('result')
        if not isinstance(proposal, dict) or proposal.get('status') != 'awaiting_approval':
            raise AcceptanceError(f'Case 6 failed: expected awaiting_approval, got {proposal}')

        if not confirm_approval(
            f'Case 6 — Terraform apply for disposable bucket {apply_bucket}',
            proposal['execution_id'],
            proposal['approval_digest'],
            str(proposal.get('plan_output') or ''),
        ):
            raise AcceptanceError('Case 6 aborted by operator during human approval review')

        idem_key = f'p03-c6-appr-{int(time.time())}'
        code_ap, app_desc = client.call_tool(
            'agent_approve',
            {
                'execution_id': proposal['execution_id'],
                'approved': True,
                'aws_region': reg,
                'expected_account_id': account,
                'approval_digest': proposal['approval_digest'],
                'idempotency_key': idem_key,
            },
        )
        if code_ap != 200 or not isinstance(app_desc, dict) or not app_desc.get('job_id'):
            raise AcceptanceError(f'Case 6 failed: agent_approve HTTP {code_ap}: {_safe_error_detail(app_desc)}')
        apply_job = client.poll_job(app_desc)
        apply_res = apply_job.get('result') if 'result' in apply_job else apply_job
        if not isinstance(apply_res, dict) or apply_res.get('status') != 'complete':
            raise AcceptanceError(f'Case 6 failed: Terraform apply did not complete: {apply_res}')

        workspace_id = proposal.get('workspace_id') or proposal['execution_id']
        s3_verified = verify_s3_bucket_controls(s3_client, apply_bucket, reg, workspace_id)

        # Duplicate approval with SAME idempotency_key must return same job_id
        code_same, same_desc = client.call_tool(
            'agent_approve',
            {
                'execution_id': proposal['execution_id'],
                'approved': True,
                'aws_region': reg,
                'expected_account_id': account,
                'approval_digest': proposal['approval_digest'],
                'idempotency_key': idem_key,
            },
        )
        if code_same != 200 or not isinstance(same_desc, dict) or same_desc.get('job_id') != app_desc['job_id']:
            raise AcceptanceError(
                f'Case 6 failed: same-key duplicate approval did not return existing job_id: HTTP {code_same} {same_desc}'
            )

        # Duplicate approval with NEW idempotency_key must be rejected
        code_new, new_desc = client.call_tool(
            'agent_approve',
            {
                'execution_id': proposal['execution_id'],
                'approved': True,
                'aws_region': reg,
                'expected_account_id': account,
                'approval_digest': proposal['approval_digest'],
                'idempotency_key': f'{idem_key}-retry',
            },
        )
        if not _is_rejected_response(code_new, new_desc):
            raise AcceptanceError(
                f'Case 6 failed: new-key duplicate approval was not rejected: HTTP {code_new} {new_desc}'
            )

        state['case_6_execution_id'] = proposal['execution_id']
        state['case_6_approval_digest'] = proposal['approval_digest']
        results['case_6'] = {
            'status': 'passed',
            'execution_id': proposal['execution_id'],
            'job_id': app_desc['job_id'],
            's3_verified': s3_verified,
            'same_key_idempotent': True,
            'new_key_rejected': True,
        }

    if 7 in cases:
        source_exec_id = state.get('case_6_execution_id')
        if not source_exec_id:
            raise AcceptanceError('Case 7 requires Case 6 execution_id (include Case 6 in --cases)')
        code_rb, rb_desc = client.call_tool(
            'rollback_execution',
            {
                'execution_id': source_exec_id,
                'aws_region': reg,
                'expected_account_id': account,
                'idempotency_key': f'p03-c7-plan-{int(time.time())}',
            },
        )
        if code_rb != 200:
            raise AcceptanceError(f'Case 7 failed: rollback_execution HTTP {code_rb}: {_safe_error_detail(rb_desc)}')
        destroy_prop = client.poll_job(rb_desc).get('result')
        if not isinstance(destroy_prop, dict) or destroy_prop.get('status') != 'awaiting_approval':
            raise AcceptanceError(f'Case 7 failed: expected awaiting_approval destroy plan, got {destroy_prop}')
        if not str(destroy_prop.get('plan_file', '')).startswith('destroy_'):
            raise AcceptanceError(f'Case 7 failed: expected distinct destroy_*.tfplan, got {destroy_prop.get("plan_file")!r}')
        if destroy_prop.get('approval_digest') == state.get('case_6_approval_digest'):
            raise AcceptanceError('Case 7 failed: destroy approval_digest matched apply approval_digest')
        if not s3_bucket_exists(s3_client, apply_bucket):
            raise AcceptanceError(f'Case 7 failed: bucket {apply_bucket} vanished before destroy approval!')

        if not confirm_approval(
            f'Case 7 — Separately approved Terraform destroy for {apply_bucket}',
            destroy_prop['execution_id'],
            destroy_prop['approval_digest'],
            str(destroy_prop.get('plan_output') or ''),
        ):
            raise AcceptanceError('Case 7 aborted by operator during human approval review')

        code_da, da_desc = client.call_tool(
            'agent_approve',
            {
                'execution_id': destroy_prop['execution_id'],
                'approved': True,
                'aws_region': reg,
                'expected_account_id': account,
                'approval_digest': destroy_prop['approval_digest'],
                'idempotency_key': f'p03-c7-appr-{int(time.time())}',
            },
        )
        if code_da != 200:
            raise AcceptanceError(f'Case 7 failed: destroy approval HTTP {code_da}: {_safe_error_detail(da_desc)}')
        destroy_job = client.poll_job(da_desc)
        destroy_res = destroy_job.get('result') if 'result' in destroy_job else destroy_job
        if not isinstance(destroy_res, dict) or destroy_res.get('status') != 'complete':
            raise AcceptanceError(f'Case 7 failed: Terraform destroy did not complete: {destroy_res}')
        if s3_bucket_exists(s3_client, apply_bucket):
            raise AcceptanceError(f'Case 7 failed: bucket {apply_bucket} still exists in AWS after destroy')

        code_rs, rs_desc = client.call_tool('full_aws_scan', {'region': reg, 'expected_account_id': account})
        if code_rs != 200:
            raise AcceptanceError(f'Case 7 failed: post-destroy rescan HTTP {code_rs}')
        rescan = client.poll_job(rs_desc).get('result') or {}
        s3_buckets = [b.get('name') or b.get('Name') for b in (rescan.get('s3') or {}).get('buckets', [])]
        if apply_bucket in s3_buckets:
            raise AcceptanceError(f'Case 7 failed: rescan still lists destroyed bucket {apply_bucket}')

        results['case_7'] = {
            'status': 'passed',
            'destroy_execution_id': destroy_prop['execution_id'],
            'plan_file': destroy_prop['plan_file'],
            'bucket_removed': True,
            'rescan_confirmed_absent': True,
        }

    if 8 in cases:
        code_c, cost_desc = client.call_tool('estimate_costs', {'region': reg, 'expected_account_id': account})
        if code_c != 200:
            raise AcceptanceError(f'Case 8 failed: estimate_costs HTTP {code_c}: {_safe_error_detail(cost_desc)}')
        cost_job = client.poll_job(cost_desc)
        cost_report = cost_job.get('result') if 'result' in cost_job else cost_job
        summary = validate_cost_report(cost_report)
        results['case_8'] = {'status': 'passed', **summary}

    return {
        'commit_sha': current_git_sha(),
        'account_id': account,
        'region': reg,
        'sg_id': sg,
        'started_at_utc': started_at,
        'completed_at_utc': datetime.now(timezone.utc).isoformat(),
        'cases': results,
    }


def parse_case_list(raw: str) -> list[int]:
    items = []
    for part in (raw or '').split(','):
        token = part.strip()
        if not token:
            continue
        num = int(token)
        if num < 1 or num > 8:
            raise AcceptanceError(f'Case number out of range 1..8: {num}')
        if num not in items:
            items.append(num)
    if not items:
        raise AcceptanceError('At least one case number (1..8) is required')
    return items


def cmd_render_policies(args: argparse.Namespace) -> int:
    policies = render_iam_policies(args.account_id, args.region, args.sg_id)
    print(json.dumps(policies, indent=2))
    return 0


def cmd_render_hcl(args: argparse.Namespace) -> int:
    print(render_sandbox_hcl(args.account_id, args.region, args.variant), end='')
    return 0


def cmd_preflight(args: argparse.Namespace) -> int:
    account = validate_account_id(args.account_id)
    region = validate_region(args.region)
    runner_cfg = validate_runner_config(Path(args.runner_config))
    session = make_aws_session(region, args.profile)
    identity = verify_sts_identity(session, account, region)

    trails_info: dict[str, Any]
    try:
        ct = session.client('cloudtrail', region_name=region)
        trails = ct.describe_trails(includeShadowTrails=True).get('trailList', [])
        active = []
        for trail in trails:
            status = ct.get_trail_status(Name=trail['TrailARN'])
            if status.get('IsLogging'):
                active.append(trail.get('Name'))
        trails_info = {'checked': True, 'active_trails': active}
    except Exception as exc:
        trails_info = {'checked': False, 'note': f'Unable to query CloudTrail ({type(exc).__name__}); verify manually in console'}

    budgets_info: dict[str, Any]
    try:
        budgets = session.client('budgets', region_name='us-east-1')
        resp = budgets.describe_budgets(AccountId=account)
        names = [
            f"{b.get('BudgetName')} ({b.get('BudgetLimit', {}).get('Amount')} {b.get('BudgetLimit', {}).get('Unit')})"
            for b in resp.get('Budgets', [])
        ]
        budgets_info = {'checked': True, 'budgets': names}
    except Exception as exc:
        budgets_info = {'checked': False, 'note': f'Unable to query AWS Budgets ({type(exc).__name__}); verify $5 cap manually'}

    api_checks: dict[str, Any] = {'checked': False}
    if args.api_url:
        client = ACASessionClient(args.api_url, origin=args.origin or args.api_url)
        statuses = {}
        for endpoint in ('/ready', '/ready/jobs', '/ready/terraform'):
            code, _ = client.request('GET', endpoint)
            statuses[endpoint] = code
        api_checks = {'checked': True, 'statuses': statuses}

    print(
        json.dumps(
            {
                'commit_sha': current_git_sha(),
                'sts_identity': identity,
                'runner_config_valid': bool(runner_cfg),
                'cloudtrail': trails_info,
                'budgets': budgets_info,
                'api_readiness': api_checks,
            },
            indent=2,
        )
    )
    return 0


def cmd_setup_fixture(args: argparse.Namespace) -> int:
    account = require_sandbox_confirmation(args.account_id, args.confirm_sandbox_account)
    region = validate_region(args.region)
    session = make_aws_session(region, args.profile)
    verify_sts_identity(session, account, region)
    ec2 = session.client('ec2', region_name=region)
    result = setup_disposable_sg(ec2, args.vpc_id)
    result['iam_sg_arn'] = f'arn:aws:ec2:{region}:{account}:security-group/{result["group_id"]}'
    print(json.dumps(result, indent=2))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    account = require_sandbox_confirmation(args.account_id, args.confirm_sandbox_account)
    region = validate_region(args.region)
    sg_id = validate_sg_id(args.sg_id)
    cases = parse_case_list(args.cases)
    validate_runner_config(Path(args.runner_config))

    session = make_aws_session(region, args.profile)
    verify_sts_identity(session, account, region)
    ec2 = session.client('ec2', region_name=region)
    s3 = session.client('s3', region_name=region)

    password = os.environ.get('ACA_SANDBOX_PASSWORD', '')
    if not password:
        password = getpass.getpass(f'ACA operator password for {args.username}: ')

    client = ACASessionClient(args.api_url, origin=args.origin or args.api_url)
    client.login(args.username, password)
    try:
        report = run_acceptance_cases(
            client,
            ec2,
            s3,
            account_id=account,
            region=region,
            sg_id=sg_id,
            cases=cases,
        )
    finally:
        try:
            client.logout()
        except Exception:
            pass

    rendered = json.dumps(report, indent=2)
    if args.report_out:
        out_path = Path(args.report_out)
        out_path.write_text(rendered + '\n', encoding='utf-8')
        os.chmod(out_path, 0o600)
    print(rendered)
    return 0


def cmd_audit_cloudtrail(args: argparse.Namespace) -> int:
    account = validate_account_id(args.account_id)
    region = validate_region(args.region)
    start_dt = datetime.fromisoformat(args.start_time.replace('Z', '+00:00'))
    session = make_aws_session(region, args.profile)
    verify_sts_identity(session, account, region)

    ct = session.client('cloudtrail', region_name=region)
    events: list[dict[str, Any]] = []
    paginator = ct.get_paginator('lookup_events')
    for page in paginator.paginate(StartTime=start_dt):
        events.extend(page.get('Events', []))

    summary = summarize_cloudtrail_events(
        events,
        sg_id=validate_sg_id(args.sg_id) if args.sg_id else '',
        apply_bucket=sandbox_bucket_name(account, region, 'apply'),
        reject_bucket=sandbox_bucket_name(account, region, 'reject'),
    )
    print(json.dumps(summary, indent=2))
    return 0 if summary['passed'] else 1


def cmd_cleanup(args: argparse.Namespace) -> int:
    account = require_sandbox_confirmation(args.account_id, args.confirm_sandbox_account)
    region = validate_region(args.region)
    session = make_aws_session(region, args.profile)
    verify_sts_identity(session, account, region)

    result = cleanup_sandbox_resources(
        session.client('ec2', region_name=region),
        session.client('s3', region_name=region),
        session.client('resourcegroupstaggingapi', region_name=region),
        account_id=account,
        region=region,
        sg_id=args.sg_id or '',
    )
    print(json.dumps(result, indent=2))
    return 0 if result['clean'] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description='Guided Python/boto3 harness for P0.3 live sandbox AWS acceptance (docs/sandbox-acceptance.md).'
    )
    sub = parser.add_subparsers(dest='command', required=True)

    p_pol = sub.add_parser('render-policies', help='Render scoped P0.3 IAM policy JSON offline')
    p_pol.add_argument('--account-id', required=True)
    p_pol.add_argument('--region', required=True)
    p_pol.add_argument('--sg-id', default='<SANDBOX_SG_ID>')
    p_pol.set_defaults(func=cmd_render_policies)

    p_hcl = sub.add_parser('render-hcl', help='Render policy-compliant disposable S3 HCL offline')
    p_hcl.add_argument('--account-id', required=True)
    p_hcl.add_argument('--region', required=True)
    p_hcl.add_argument('--variant', choices=('apply', 'reject'), default='apply')
    p_hcl.set_defaults(func=cmd_render_hcl)

    p_pre = sub.add_parser('preflight', help='Read-only pre-flight check of STS, runner config, CloudTrail, Budgets and ACA readiness')
    p_pre.add_argument('--account-id', required=True)
    p_pre.add_argument('--region', required=True)
    p_pre.add_argument('--profile', default='')
    p_pre.add_argument('--api-url', default='')
    p_pre.add_argument('--origin', default='')
    p_pre.add_argument('--runner-config', default=str(DEFAULT_RUNNER_CONFIG))
    p_pre.set_defaults(func=cmd_preflight)

    p_fix = sub.add_parser('setup-fixture', help='Create disposable tagged SG with public + private SSH rules')
    p_fix.add_argument('--account-id', required=True)
    p_fix.add_argument('--region', required=True)
    p_fix.add_argument('--vpc-id', required=True)
    p_fix.add_argument('--confirm-sandbox-account', required=True)
    p_fix.add_argument('--profile', default='')
    p_fix.set_defaults(func=cmd_setup_fixture)

    p_run = sub.add_parser('run', help='Execute P0.3 Cases 1-8 against a live ACA stack with interactive human approval')
    p_run.add_argument('--account-id', required=True)
    p_run.add_argument('--region', required=True)
    p_run.add_argument('--sg-id', required=True)
    p_run.add_argument('--confirm-sandbox-account', required=True)
    p_run.add_argument('--api-url', default='http://127.0.0.1:8000')
    p_run.add_argument('--origin', default='')
    p_run.add_argument('--username', default=os.environ.get('ACA_OPERATOR_USERNAME', 'operator'))
    p_run.add_argument('--cases', default='1,2,3,4,5,6,7,8')
    p_run.add_argument('--profile', default='')
    p_run.add_argument('--runner-config', default=str(DEFAULT_RUNNER_CONFIG))
    p_run.add_argument('--report-out', default='')
    p_run.set_defaults(func=cmd_run)

    p_ct = sub.add_parser('audit-cloudtrail', help='Audit CloudTrail mutation counts across the P0.3 test window')
    p_ct.add_argument('--account-id', required=True)
    p_ct.add_argument('--region', required=True)
    p_ct.add_argument('--start-time', required=True, help='ISO-8601 UTC start timestamp from the run report')
    p_ct.add_argument('--sg-id', default='')
    p_ct.add_argument('--profile', default='')
    p_ct.set_defaults(func=cmd_audit_cloudtrail)

    p_cln = sub.add_parser('cleanup', help='Delete disposable tagged SG and verify zero sandbox resources remain')
    p_cln.add_argument('--account-id', required=True)
    p_cln.add_argument('--region', required=True)
    p_cln.add_argument('--sg-id', default='')
    p_cln.add_argument('--confirm-sandbox-account', required=True)
    p_cln.add_argument('--profile', default='')
    p_cln.set_defaults(func=cmd_cleanup)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except AcceptanceError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
