"""Offline unit tests for scripts/sandbox_acceptance.py."""
from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / 'sandbox_acceptance.py'
BACKEND_DIR = Path(__file__).resolve().parents[2] / 'backend'

ACCOUNT = '123456789012'
REGION = 'eu-west-1'
SG_ID = 'sg-0123456789abcdef0'
VPC_ID = 'vpc-0123456789abcdef0'


def load_module():
    spec = importlib.util.spec_from_file_location('sandbox_acceptance', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _FakeNotFoundError(Exception):
    def __init__(self, code='404', status=404):
        super().__init__(code)
        self.response = {'Error': {'Code': code}, 'ResponseMetadata': {'HTTPStatusCode': status}}


class _FakeEC2:
    def __init__(self, groups=None):
        self.groups = dict(groups or {})
        self.deleted = []

    def describe_security_groups(self, GroupIds=None, Filters=None):
        if GroupIds:
            out = []
            for gid in GroupIds:
                if gid not in self.groups:
                    raise _FakeNotFoundError('InvalidGroup.NotFound', 400)
                out.append(self.groups[gid])
            return {'SecurityGroups': out}
        out = []
        for sg in self.groups.values():
            tags = {t['Key']: t['Value'] for t in sg.get('Tags', [])}
            matched = True
            for f in Filters or []:
                name, vals = f['Name'], f['Values']
                if name == 'vpc-id' and sg.get('VpcId') not in vals:
                    matched = False
                elif name == 'group-name' and sg.get('GroupName') not in vals:
                    matched = False
                elif name.startswith('tag:') and tags.get(name[4:]) not in vals:
                    matched = False
            if matched:
                out.append(sg)
        return {'SecurityGroups': out}

    def create_security_group(self, VpcId, GroupName, Description, TagSpecifications):
        tags = TagSpecifications[0]['Tags'] if TagSpecifications else []
        self.groups[SG_ID] = {
            'GroupId': SG_ID,
            'VpcId': VpcId,
            'GroupName': GroupName,
            'Description': Description,
            'Tags': tags,
            'IpPermissions': [],
        }
        return {'GroupId': SG_ID}

    def authorize_security_group_ingress(self, GroupId, IpPermissions):
        self.groups[GroupId]['IpPermissions'].extend(IpPermissions)
        return {}

    def delete_security_group(self, GroupId):
        self.deleted.append(GroupId)
        self.groups.pop(GroupId, None)
        return {}


class _FakeS3:
    def __init__(self):
        self.buckets: dict[str, dict] = {}

    def head_bucket(self, Bucket):
        if Bucket not in self.buckets:
            raise _FakeNotFoundError('404', 404)
        return {}

    def get_bucket_location(self, Bucket):
        return {'LocationConstraint': self.buckets[Bucket]['region']}

    def get_public_access_block(self, Bucket):
        return {'PublicAccessBlockConfiguration': self.buckets[Bucket]['bpa']}

    def get_bucket_versioning(self, Bucket):
        return {'Status': self.buckets[Bucket]['versioning']}

    def get_bucket_encryption(self, Bucket):
        return {
            'ServerSideEncryptionConfiguration': {
                'Rules': [
                    {'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': self.buckets[Bucket]['sse']}}
                ]
            }
        }

    def get_bucket_tagging(self, Bucket):
        return {'TagSet': [{'Key': k, 'Value': v} for k, v in self.buckets[Bucket]['tags'].items()]}


class _FakeTagging:
    def __init__(self, arns=None):
        self.arns = list(arns or [])

    def get_paginator(self, name):
        assert name == 'get_resources'
        arns = self.arns

        class _Paginator:
            def paginate(self, **kwargs):
                yield {'ResourceTagMappingList': [{'ResourceARN': arn} for arn in arns]}

        return _Paginator()


class GuardrailAndPolicyTests(unittest.TestCase):
    def test_confirmation_and_validators(self):
        mod = load_module()
        self.assertEqual(mod.require_sandbox_confirmation(ACCOUNT, ACCOUNT), ACCOUNT)
        with self.assertRaises(mod.AcceptanceError):
            mod.require_sandbox_confirmation(ACCOUNT, '999999999999')
        with self.assertRaises(mod.AcceptanceError):
            mod.validate_account_id('not-an-account')
        with self.assertRaises(mod.AcceptanceError):
            mod.validate_region('invalid_region')
        with self.assertRaises(mod.AcceptanceError):
            mod.validate_sg_id('sg-bad')
        with self.assertRaises(mod.AcceptanceError):
            mod.validate_vpc_id('vpc-bad')

    def test_render_iam_policies_scoped_strictly(self):
        mod = load_module()
        policies = mod.render_iam_policies(ACCOUNT, REGION, SG_ID)
        stmts = {s['Sid']: s for s in policies['aca_sandbox_acceptance']['Statement']}
        self.assertEqual(
            stmts['DirectRevokeDisposableSecurityGroupOnly']['Resource'],
            f'arn:aws:ec2:{REGION}:{ACCOUNT}:security-group/{SG_ID}',
        )
        self.assertEqual(
            stmts['DirectRevokeDisposableSecurityGroupOnly']['Condition'],
            {'StringEquals': {'aws:RequestedRegion': REGION}},
        )
        self.assertEqual(
            stmts['TerraformDisposableBucketOnly']['Resource'],
            f'arn:aws:s3:::aca-sandbox-{ACCOUNT}-{REGION}-*',
        )
        deny_stmt = policies['deny_partial_scan_probe']['Statement'][0]
        self.assertEqual(deny_stmt['Effect'], 'Deny')
        self.assertIn('s3:GetBucketPolicyStatus', deny_stmt['Action'])
        self.assertIn('iam:ListMFADevices', deny_stmt['Action'])

    def test_render_hcl_and_policy_compliance(self):
        mod = load_module()
        apply_hcl = mod.render_sandbox_hcl(ACCOUNT, REGION, 'apply')
        reject_hcl = mod.render_sandbox_hcl(ACCOUNT, REGION, 'reject')
        self.assertIn(f'aca-sandbox-{ACCOUNT}-{REGION}-01', apply_hcl)
        self.assertIn(f'aca-sandbox-{ACCOUNT}-{REGION}-reject', reject_hcl)
        self.assertIn('force_destroy = false', apply_hcl)
        self.assertIn('sse_algorithm = "AES256"', apply_hcl)

        # When backend dependencies (python-hcl2) are installed, verify real runner policy acceptance.
        try:
            sys.path.insert(0, str(BACKEND_DIR))
            from runner.policy import validate_source  # type: ignore
        except Exception:
            return
        finally:
            if str(BACKEND_DIR) in sys.path:
                sys.path.remove(str(BACKEND_DIR))
        identity = {
            'account_id': ACCOUNT,
            'region': REGION,
            'partition': 'aws',
            'arn': f'arn:aws:iam::{ACCOUNT}:role/aca-sandbox-acceptance',
        }
        parsed = validate_source(apply_hcl, identity)
        self.assertIn('resource', parsed)

    def test_runner_config_validation(self):
        mod = load_module()
        example_cfg = BACKEND_DIR / 'runner' / 'config.example.json'
        cfg = mod.validate_runner_config(example_cfg)
        self.assertIsNone(cfg['state_backend'])
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / 'missing-config.json'
            with self.assertRaises(mod.AcceptanceError):
                mod.validate_runner_config(missing)
            bad = Path(tmp) / 'config.json'
            bad.write_text(json.dumps({'resource_policy': {'authorized_targets': {'aws_s3_bucket': ['x']}, 'allowed_amis': [], 'admin_cidrs': []}, 'state_backend': None}))
            with self.assertRaises(mod.AcceptanceError):
                mod.validate_runner_config(bad)

    def test_sts_verification_blocks_wrong_account_and_root(self):
        mod = load_module()

        class _FakeSTS:
            def __init__(self, account, arn):
                self._account = account
                self._arn = arn

            def get_caller_identity(self):
                return {'Account': self._account, 'Arn': self._arn}

        class _Session:
            def __init__(self, account, arn):
                self._sts = _FakeSTS(account, arn)

            def client(self, service, **kwargs):
                assert service == 'sts'
                return self._sts

        ok = mod.verify_sts_identity(_Session(ACCOUNT, f'arn:aws:iam::{ACCOUNT}:role/sandbox'), ACCOUNT, REGION)
        self.assertEqual(ok['account_id'], ACCOUNT)

        with self.assertRaises(mod.AcceptanceError):
            mod.verify_sts_identity(_Session('999999999999', 'arn:aws:iam::999999999999:role/sandbox'), ACCOUNT, REGION)
        with self.assertRaises(mod.AcceptanceError):
            mod.verify_sts_identity(_Session(ACCOUNT, f'arn:aws:iam::{ACCOUNT}:root'), ACCOUNT, REGION)


class FixtureCleanupAndAuditTests(unittest.TestCase):
    def test_setup_fixture_and_cleanup_guardrails(self):
        mod = load_module()
        ec2 = _FakeEC2()
        created = mod.setup_disposable_sg(ec2, VPC_ID)
        self.assertTrue(created['created'])
        self.assertTrue(created['public_ssh_present'])
        self.assertTrue(created['private_ssh_present'])

        # Idempotent re-run does not create a duplicate SG.
        again = mod.setup_disposable_sg(ec2, VPC_ID)
        self.assertFalse(again['created'])
        self.assertEqual(again['group_id'], SG_ID)

        # Cleanup refuses untagged/mismatched security groups.
        ec2_other = _FakeEC2(
            {
                SG_ID: {
                    'GroupId': SG_ID,
                    'GroupName': 'production-ssh',
                    'Tags': [{'Key': 'Env', 'Value': 'prod'}],
                    'IpPermissions': [],
                }
            }
        )
        with self.assertRaises(mod.AcceptanceError):
            mod.cleanup_sandbox_resources(
                ec2_other, _FakeS3(), _FakeTagging(), account_id=ACCOUNT, region=REGION, sg_id=SG_ID
            )
        self.assertEqual(ec2_other.deleted, [])

        # Cleanup deletes properly tagged disposable SG and reports clean state.
        cleaned = mod.cleanup_sandbox_resources(
            ec2, _FakeS3(), _FakeTagging(), account_id=ACCOUNT, region=REGION, sg_id=SG_ID
        )
        self.assertTrue(cleaned['sg_deleted'])
        self.assertTrue(cleaned['clean'])
        self.assertEqual(ec2.deleted, [SG_ID])

    def test_cloudtrail_summary_detects_exact_counts_and_mismatches(self):
        mod = load_module()
        apply_bucket = mod.sandbox_bucket_name(ACCOUNT, REGION, 'apply')
        reject_bucket = mod.sandbox_bucket_name(ACCOUNT, REGION, 'reject')

        events = [
            {'EventName': 'RevokeSecurityGroupIngress', 'Resources': [{'ResourceName': SG_ID}]},
            {'EventName': 'CreateBucket', 'Resources': [{'ResourceName': apply_bucket}]},
            {'EventName': 'PutBucketTagging', 'Resources': [{'ResourceName': apply_bucket}]},
            {'EventName': 'PutBucketPublicAccessBlock', 'Resources': [{'ResourceName': apply_bucket}]},
            {'EventName': 'PutBucketVersioning', 'Resources': [{'ResourceName': apply_bucket}]},
            {'EventName': 'PutBucketEncryption', 'Resources': [{'ResourceName': apply_bucket}]},
            {'EventName': 'DeleteBucket', 'Resources': [{'ResourceName': apply_bucket}]},
        ]
        summary = mod.summarize_cloudtrail_events(
            events, sg_id=SG_ID, apply_bucket=apply_bucket, reject_bucket=reject_bucket
        )
        self.assertTrue(summary['passed'], summary)
        self.assertEqual(summary['sg_revoke_count'], 1)

        # Adding a duplicate apply or reject bucket creation fails audit.
        bad_events = events + [{'EventName': 'CreateBucket', 'Resources': [{'ResourceName': reject_bucket}]}]
        bad_summary = mod.summarize_cloudtrail_events(
            bad_events, sg_id=SG_ID, apply_bucket=apply_bucket, reject_bucket=reject_bucket
        )
        self.assertFalse(bad_summary['passed'])
        self.assertTrue(any(reject_bucket in m for m in bad_summary['mismatches']))

    def test_cost_report_validator(self):
        mod = load_module()
        valid_failed = {
            'status': 'failed',
            'current_month': {'status': 'failed', 'amount': None, 'currency': None, 'estimated': None},
            'comparison': {'status': 'not_available', 'percentage': None},
            'errors': {'current_month': 'denied'},
        }
        self.assertEqual(mod.validate_cost_report(valid_failed)['mode'], 'unavailable')

        fabricated_zero = {
            'status': 'failed',
            'current_month': {'status': 'failed', 'amount': 0.0},
            'comparison': {'status': 'not_available', 'percentage': None},
        }
        with self.assertRaises(mod.AcceptanceError):
            mod.validate_cost_report(fabricated_zero)

        valid_first_of_month = {
            'status': 'partial',
            'current_month': {'status': 'not_available', 'amount': None, 'currency': None, 'estimated': None},
            'comparison': {'status': 'complete', 'percentage': 5.0},
            'months_fetched': 2,
        }
        self.assertEqual(mod.validate_cost_report(valid_first_of_month)['mode'], 'partial')


class RunCasesWorkflowTests(unittest.TestCase):
    def _build_fakes(self, mod):
        apply_bucket = mod.sandbox_bucket_name(ACCOUNT, REGION, 'apply')
        ec2 = _FakeEC2()
        mod.setup_disposable_sg(ec2, VPC_ID)
        s3 = _FakeS3()
        state = {'partial_mode': True, 'approvals': {}, 'jobs': {}, 'counter': 0}

        class _FakeClient:
            def request(self, method, path, payload=None, extra_headers=None):
                if path in ('/ready', '/ready/jobs', '/ready/terraform'):
                    return 200, {'status': 'ready', 'ready': True}
                if path.startswith('/auth/aws-identity'):
                    return 200, {
                        'aws_identity': {
                            'account_id': ACCOUNT,
                            'region': REGION,
                            'partition': 'aws',
                            'arn': f'arn:aws:iam::{ACCOUNT}:role/aca-sandbox-acceptance',
                        }
                    }
                if path.startswith('/jobs/'):
                    jid = path.split('/jobs/', 1)[1]
                    return 200, state['jobs'][jid]
                return 404, {'detail': 'unknown path'}

            def _make_job(self, result):
                state['counter'] += 1
                jid = f'job_{state["counter"]}'
                state['jobs'][jid] = {'job_id': jid, 'status': 'complete', 'result': result}
                return {'job_id': jid, 'status': 'queued'}

            def call_tool(self, name, args=None):
                args = args or {}
                if args.get('expected_account_id') and args['expected_account_id'] != ACCOUNT:
                    return 500, {'error': 'The AWS account changed'}
                if args.get('aws_region') and args['aws_region'] != REGION:
                    return 500, {'error': 'AWS account or region differs'}

                if name == 'get_execution_history_tool':
                    return 200, {'executions': []}
                if name == 'full_aws_scan':
                    if state['partial_mode']:
                        return 200, self._make_job(
                            {'scan_id': 'scan_partial', 'status': 'partial', 'coverage': {'status': 'partial'}, 's3': {'buckets': []}}
                        )
                    buckets = [{'name': b} for b in s3.buckets]
                    return 200, self._make_job(
                        {'scan_id': 'scan_complete', 'status': 'complete', 'coverage': {'status': 'complete'}, 's3': {'buckets': buckets}}
                    )
                if name == 'analyse_security_findings':
                    scan = args['scan_data']
                    sg_state = mod.inspect_sg_rules(ec2, SG_ID)
                    findings = (
                        [{'resource_id': SG_ID, 'rule': 'SSH_PORT_OPEN'}]
                        if sg_state['public_ssh_present']
                        else []
                    )
                    if scan['status'] == 'partial':
                        return 200, {'status': 'partial', 'findings': findings, 'health_score': {'value': None}}
                    return 200, {'status': 'complete', 'findings': findings, 'health_score': {'value': 80 if findings else 100}}
                if name == 'agent_run':
                    return 200, self._make_job({'status': 'partial', 'message': 'Remediation was not started.'})
                if name == 'revoke_open_ingress_rule':
                    plan_out = json.dumps(
                        {
                            'action': 'RevokeSecurityGroupIngress',
                            'group_id': SG_ID,
                            'permissions': [{'IpProtocol': 'tcp', 'FromPort': 22, 'ToPort': 22, 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}],
                        }
                    )
                    return 200, self._make_job(
                        {'execution_id': 'exec_c4', 'status': 'awaiting_approval', 'approval_digest': 'dig_c4', 'plan_output': plan_out}
                    )
                if name == 'run_terraform_plan_mcp':
                    if 'reject' in args['hcl_config']:
                        return 200, self._make_job(
                            {'execution_id': 'exec_c5', 'workspace_id': 'exec_c5', 'status': 'awaiting_approval', 'approval_digest': 'dig_c5', 'plan_output': 'Plan: 4 to add'}
                        )
                    return 200, self._make_job(
                        {'execution_id': 'exec_c6', 'workspace_id': 'exec_c6', 'status': 'awaiting_approval', 'approval_digest': 'dig_c6', 'plan_output': 'Plan: 4 to add'}
                    )
                if name == 'rollback_execution':
                    return 200, self._make_job(
                        {
                            'execution_id': 'exec_c7',
                            'workspace_id': 'exec_c6',
                            'plan_file': 'destroy_exec_c7.tfplan',
                            'status': 'awaiting_approval',
                            'approval_digest': 'dig_c7',
                            'plan_output': 'Plan: 0 to add, 0 to change, 4 to destroy.',
                        }
                    )
                if name == 'agent_approve':
                    eid = args['execution_id']
                    if not args['approved']:
                        return 200, {'execution_id': eid, 'status': 'rejected'}
                    key = args['idempotency_key']
                    if eid in state['approvals']:
                        prev_key, prev_desc = state['approvals'][eid]
                        if key == prev_key:
                            return 200, prev_desc
                        return 500, {'error': 'Execution already claimed'}
                    if eid == 'exec_c4':
                        ec2.groups[SG_ID]['IpPermissions'] = [
                            {'IpProtocol': 'tcp', 'FromPort': 22, 'ToPort': 22, 'IpRanges': [{'CidrIp': '10.0.0.0/8'}]}
                        ]
                    elif eid == 'exec_c6':
                        s3.buckets[apply_bucket] = {
                            'region': REGION,
                            'bpa': {
                                'BlockPublicAcls': True,
                                'IgnorePublicAcls': True,
                                'BlockPublicPolicy': True,
                                'RestrictPublicBuckets': True,
                            },
                            'versioning': 'Enabled',
                            'sse': 'AES256',
                            'tags': {'ACAWorkspace': 'exec_c6', 'Purpose': 'aca-p03-sandbox'},
                        }
                    elif eid == 'exec_c7':
                        s3.buckets.pop(apply_bucket, None)
                    desc = self._make_job({'execution_id': eid, 'status': 'complete'})
                    state['approvals'][eid] = (key, desc)
                    return 200, desc
                if name == 'estimate_costs':
                    return 200, self._make_job(
                        {
                            'status': 'complete',
                            'current_month': {'status': 'complete', 'amount': 0.02, 'currency': 'USD', 'estimated': True},
                            'comparison': {'status': 'not_available', 'percentage': None},
                            'months_fetched': 2,
                        }
                    )
                return 404, {'error': f'unknown tool {name}'}

            def poll_job(self, desc):
                return state['jobs'][desc['job_id']]

        return _FakeClient(), ec2, s3, state

    def test_full_cases_1_through_8_with_human_review(self):
        mod = load_module()
        client, ec2, s3, state = self._build_fakes(mod)
        reviewed_labels = []

        def approve_cb(label, eid, digest, plan_out):
            reviewed_labels.append((label, eid, digest))
            return True

        def prompt_cb(msg):
            if 'Remove DenyPartialScanProbe' in msg:
                state['partial_mode'] = False
            return True

        report = mod.run_acceptance_cases(
            client,
            ec2,
            s3,
            account_id=ACCOUNT,
            region=REGION,
            sg_id=SG_ID,
            cases=[1, 2, 3, 4, 5, 6, 7, 8],
            confirm_approval=approve_cb,
            prompt_continue=prompt_cb,
        )
        for i in range(1, 9):
            self.assertIn(f'case_{i}', report['cases'])
            self.assertTrue(report['cases'][f'case_{i}']['status'].startswith('passed'))
        self.assertEqual([eid for _, eid, _ in reviewed_labels], ['exec_c4', 'exec_c6', 'exec_c7'])

    def test_aborting_human_review_stops_before_mutation(self):
        mod = load_module()
        client, ec2, s3, state = self._build_fakes(mod)
        state['partial_mode'] = False
        with self.assertRaises(mod.AcceptanceError):
            mod.run_acceptance_cases(
                client,
                ec2,
                s3,
                account_id=ACCOUNT,
                region=REGION,
                sg_id=SG_ID,
                cases=[4],
                confirm_approval=lambda *_: False,
            )
        # Public SSH must still be present because approval was aborted.
        self.assertTrue(mod.inspect_sg_rules(ec2, SG_ID)['public_ssh_present'])

    def test_cli_offline_subcommands(self):
        mod = load_module()
        buf = io.StringIO()
        with mock.patch.object(sys, 'stdout', buf):
            rc = mod.main(['render-policies', '--account-id', ACCOUNT, '--region', REGION, '--sg-id', SG_ID])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertIn('aca_sandbox_acceptance', parsed)

        buf2 = io.StringIO()
        with mock.patch.object(sys, 'stdout', buf2):
            rc2 = mod.main(['render-hcl', '--account-id', ACCOUNT, '--region', REGION, '--variant', 'reject'])
        self.assertEqual(rc2, 0)
        self.assertIn(f'aca-sandbox-{ACCOUNT}-{REGION}-reject', buf2.getvalue())


if __name__ == '__main__':
    unittest.main()
