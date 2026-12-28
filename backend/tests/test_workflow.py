"""Authenticated workflows through real scanners, storage, queue and executor.

Only AWS credential verification/SDK calls and the Terraform runner are faked.
The environment fixture blocks external sockets and uses temporary data stores.
"""
from contextvars import ContextVar
from copy import deepcopy
import json
import logging
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient

from services import aws_connection as aws, jobs, job_worker, storage
from services.auth import password_hash
from services.jobs import Jobs

REGION = 'eu-west-1'
PASSWORD = 'workflow-test-password'
PRIVATE_SOURCE = {'CidrIp': '10.0.0.0/8'}


@pytest.fixture(scope='module')
def workflow_password():
    return password_hash(PASSWORD)


@pytest.fixture
def workflow(environment, monkeypatch, workflow_password):
    server, factory, store, _ = environment
    monkeypatch.setattr(jobs, 'active_job', ContextVar('workflow_job', default=None))
    monkeypatch.setattr(job_worker, 'active_job', jobs.active_job)
    monkeypatch.setenv('ACA_OPERATOR_USERNAME', 'operator')
    monkeypatch.setenv('ACA_OPERATOR_PASSWORD_HASH', workflow_password)
    monkeypatch.setenv('ACA_COOKIE_SECURE', 'false')
    monkeypatch.delenv('TF_STATE_BUCKET', raising=False)
    group = {'GroupId': 'sg-workflow', 'GroupName': 'workflow', 'IpPermissions': [
        {'IpProtocol': 'tcp', 'FromPort': 20, 'ToPort': 25,
         'IpRanges': [{'CidrIp': '0.0.0.0/0'}, deepcopy(PRIVATE_SOURCE)],
         'Ipv6Ranges': [{'CidrIpv6': '::/0'}]},
    ]}
    state = {'group': group, 'denied': False, 'lose_response': False}
    sdk = Mock()

    def paginate(operation):
        def pages(**kwargs):
            if operation == 'list_buckets' and state['denied']:
                raise ClientError({'Error': {'Code': 'AccessDenied', 'Message': 'private-sdk-message'}}, operation)
            values = {
                'describe_instances': {'Reservations': []},
                'list_buckets': {'Buckets': []},
                'list_users': {'Users': []},
                'describe_security_groups': {'SecurityGroups': [deepcopy(group)]},
                'describe_vpcs': {'Vpcs': []},
                'describe_subnets': {'Subnets': []},
                'describe_volumes': {'Volumes': []},
                'describe_db_instances': {'DBInstances': []},
                'describe_db_snapshots': {'DBSnapshots': []},
                'describe_db_cluster_snapshots': {'DBClusterSnapshots': []},
                'list_keys': {'Keys': []},
                'list_functions': {'Functions': []},
                'list_clusters': {'clusters': []},
                'list_secrets': {'SecretList': []},
                'list_detectors': {'DetectorIds': ['det-workflow-1']},
            }
            return iter([values[operation]])
        return SimpleNamespace(paginate=pages)

    sdk.get_paginator.side_effect = paginate
    sdk.get_public_access_block.return_value = {'PublicAccessBlockConfiguration': {}}
    sdk.get_account_password_policy.return_value = {'PasswordPolicy': {
        'MinimumPasswordLength': 14, 'RequireSymbols': True, 'RequireNumbers': True,
        'RequireUppercaseCharacters': True, 'RequireLowercaseCharacters': True,
    }}
    sdk.get_account_summary.return_value = {'SummaryMap': {'AccountMFAEnabled': 1}}
    sdk.describe_trails.return_value = {'trailList': [{
        'Name': 'org-trail', 'TrailARN': 'arn:aws:cloudtrail:eu-west-1:111111111111:trail/org-trail',
        'IsMultiRegionTrail': True, 'LogFileValidationEnabled': True, 'HomeRegion': REGION,
    }]}
    sdk.get_trail_status.return_value = {'IsLogging': True}
    sdk.get_event_selectors.return_value = {'EventSelectors': [{
        'IncludeManagementEvents': True, 'ReadWriteType': 'All',
    }]}
    sdk.get_detector.return_value = {'Status': 'ENABLED', 'FindingPublishingFrequency': 'SIX_HOURS'}
    sdk.describe_security_groups.side_effect = lambda **_: {'SecurityGroups': [deepcopy(group)]}

    def revoke(GroupId, IpPermissions):
        assert GroupId == group['GroupId']
        # Simulate AWS applying exactly the reviewed sources, preserving private access.
        for reviewed in IpPermissions:
            for current in group['IpPermissions']:
                if all(current[k] == reviewed[k] for k in ('IpProtocol', 'FromPort', 'ToPort')):
                    for key in ('IpRanges', 'Ipv6Ranges'):
                        current[key] = [source for source in current.get(key, [])
                                        if source not in reviewed.get(key, [])]
        if state['lose_response']:
            raise TimeoutError('private-sdk-message: credentials must never be logged')
        return {}

    sdk.revoke_security_group_ingress.side_effect = revoke
    session = Mock()
    session.client.return_value = sdk
    connection = aws.AWSConnection('111111111111', REGION,
                                   'arn:aws:iam::111111111111:user/workflow', 'aws', 'now',
                                   session, 'workflow-access-secret', 'workflow-key-secret')
    monkeypatch.setattr(aws, 'verify_connection', Mock(return_value=connection))
    monkeypatch.setattr(job_worker, 'verify_connection', aws.verify_connection)
    return SimpleNamespace(server=server, factory=factory, store=store, sdk=sdk,
                           queue=Jobs(store), state=state, monkeypatch=monkeypatch)


def browser(env, cookies=None):
    return TestClient(env.factory.create_app(), headers={'Origin': 'http://testserver'}, cookies=cookies)


def login(client):
    response = client.post('/auth/login', headers={'X-ACA-Client': 'browser'},
                           json={'username': 'operator', 'password': PASSWORD})
    assert response.status_code == 200, response.text
    client.headers['X-CSRF-Token'] = response.json()['csrf_token']


def tool(client, name, **arguments):
    response = client.post('/tools/' + name, json=arguments)
    assert response.status_code == 200, response.text
    result = response.json()
    assert 'error' not in result, result
    return result


def finish(env, client, descriptor):
    assert descriptor['status'] == 'queued', descriptor
    assert job_worker.run_once(env.queue)
    response = client.get('/jobs/' + descriptor['job_id'])
    assert response.status_code == 200, response.text
    job = response.json()
    assert job['status'] in ('complete', 'reconciliation_required'), job
    return job['result']


def propose(env, client):
    descriptor = tool(client, 'agent_run', region=REGION)
    result = finish(env, client, descriptor)
    assert result['status'] == 'awaiting_approval', result
    assert result['issue']['rule'] == 'SSH_PORT_OPEN'
    env.sdk.revoke_security_group_ingress.assert_not_called()
    return result


def approve(client, proposal, digest=None):
    return tool(client, 'agent_approve', execution_id=proposal['execution_id'], approved=True,
                approval_digest=digest or proposal['approval_digest'],
                idempotency_key='workflow-approval')


def test_browser_scan_review_apply_reconnect_and_rescan(workflow):
    env = workflow
    with browser(env) as client:
        assert client.post('/tools/full_aws_scan', json={'region': REGION}).status_code == 401
        login(client)
        assert client.post('/tools/full_aws_scan', json={'region': REGION},
                           headers={'X-CSRF-Token': 'wrong'}).status_code == 403
        scan = finish(env, client, tool(client, 'full_aws_scan', region=REGION))
        assessed = tool(client, 'analyse_security_findings', scan_data=scan)
        assert assessed['status'] == 'complete'
        assert assessed['findings'][0]['scan_id'] == scan['scan_id']
        assert assessed['health_score']['value'] < 100
        finding = assessed['findings'][0]
        proposal = finish(env, client, tool(client, 'revoke_open_ingress_rule',
                          sg_id=finding['resource_id'], port=22, scan_id=scan['scan_id'], region=REGION))
        reviewed = json.loads(proposal['plan_output'])['permissions'][0]
        assert reviewed['FromPort'] == 20 and reviewed['ToPort'] == 25
        assert reviewed['IpRanges'] == [{'CidrIp': '0.0.0.0/0'}]
        assert reviewed['Ipv6Ranges'] == [{'CidrIpv6': '::/0'}]
        env.sdk.revoke_security_group_ingress.assert_not_called()
        descriptor = approve(client, proposal)
        saved_cookies = client.cookies

    # Reopen SQLite and the HTTP app; use the persisted browser session and queued job.
    restarted = storage.ExecutionStore(env.store.data_dir, env.store.legacy_log)
    env.monkeypatch.setattr(storage, '_default_store', restarted)
    env.queue = Jobs(restarted)
    with browser(env, saved_cookies) as client:
        session = client.get('/auth/session')
        assert session.status_code == 200
        client.headers['X-CSRF-Token'] = session.json()['csrf_token']
        result = finish(env, client, descriptor)
        assert result['status'] == 'complete'
        env.sdk.revoke_security_group_ingress.assert_called_once_with(
            GroupId='sg-workflow', IpPermissions=[reviewed])
        assert env.state['group']['IpPermissions'][0]['IpRanges'] == [PRIVATE_SOURCE]
        assert approve(client, proposal)['job_id'] == descriptor['job_id']
        assert not job_worker.run_once(env.queue)
        rescanned = finish(env, client, tool(client, 'full_aws_scan', region=REGION))
        after = tool(client, 'analyse_security_findings', scan_data=rescanned)
        assert rescanned['scan_id'] != scan['scan_id']
        assert after['status'] == 'complete' and after['findings'] == []
        assert after['health_score']['value'] == 100
        assert 'does not establish' in after['llm_summary']
        assert restarted.action_events(proposal['execution_id'])[0]['actor'] == {
            'operator': 'operator', 'kind': 'session', 'role': 'admin'}
        assert client.post('/auth/logout').status_code == 200
        assert client.get('/jobs/' + descriptor['job_id']).status_code == 401


def test_partial_agent_scan_retains_finding_but_never_proposes(workflow):
    env = workflow
    env.state['denied'] = True
    with browser(env) as client:
        login(client)
        result = finish(env, client, tool(client, 'agent_run', region=REGION))
        assert result['status'] == 'partial'
        assert result['findings'][0]['rule'] == 'SSH_PORT_OPEN'
        assert result['health_score']['value'] is None
        assert 'Remediation was not started' in result['message']
        assert env.store.history() == []
        env.sdk.revoke_security_group_ingress.assert_not_called()


def test_rule_drift_after_review_invalidates_without_mutation(workflow):
    env = workflow
    with browser(env) as client:
        login(client)
        proposal = propose(env, client)
        env.state['group']['IpPermissions'][0]['ToPort'] = 26
        result = finish(env, client, approve(client, proposal))
        assert result['status'] == 'invalidated'
        env.sdk.revoke_security_group_ingress.assert_not_called()
        with env.store._connection() as db:
            assert db.execute('SELECT * FROM action_locks').fetchall() == []


def test_lost_aws_response_remains_locked_even_when_rescan_is_clear(workflow, caplog):
    env = workflow
    env.state['lose_response'] = True
    caplog.set_level(logging.WARNING, logger='services.diagnostics')
    with browser(env) as client:
        login(client)
        proposal = propose(env, client)
        descriptor = approve(client, proposal)
        result = finish(env, client, descriptor)
        assert result['status'] == 'uncertain'
        assert env.queue.get(descriptor['job_id'])['status'] == 'reconciliation_required'
        # The remote side effect happened, but a clear rescan cannot prove the call ended.
        rescanned = finish(env, client, tool(client, 'agent_run', region=REGION))
        assert rescanned['status'] == 'no_issues'
        evidence = tool(client, 'inspect_interrupted_action', execution_id=proposal['execution_id'])
        assert not evidence['recoverable']
        assert env.store.get(proposal['execution_id'])['status'] == 'uncertain'
        with env.store._connection() as db:
            assert db.execute('SELECT execution_id FROM action_locks').fetchone()[0] == proposal['execution_id']
        assert approve(client, proposal)['job_id'] == descriptor['job_id']
        assert not job_worker.run_once(env.queue)
        env.sdk.revoke_security_group_ingress.assert_called_once()
        records = [record for record in caplog.records if record.name == 'services.diagnostics']
        assert any(record.job_id == descriptor['job_id'] and
                   record.execution_id == proposal['execution_id'] and
                   record.failure_category == 'outcome_uncertain' for record in records)
        assert 'private-sdk-message' not in caplog.text


def test_failed_scan_logs_category_without_sdk_message_or_credentials(workflow, caplog):
    env = workflow

    def unavailable():
        raise TimeoutError('private-sdk-message workflow-access-secret workflow-key-secret')

    env.monkeypatch.setattr(env.server, 'scan_s3', unavailable)
    caplog.set_level(logging.WARNING, logger='services.diagnostics')
    with browser(env) as client:
        login(client)
        descriptor = tool(client, 'full_aws_scan', region=REGION)
        assert job_worker.run_once(env.queue)
        result = client.get('/jobs/' + descriptor['job_id']).json()
        assert result['status'] == 'failed'
        record = next(record for record in caplog.records if record.name == 'services.diagnostics')
        assert record.job_id == descriptor['job_id']
        assert record.operation == 'full_aws_scan' and record.failure_category == 'timeout'
        assert record.exc_info is None
        for secret in ('private-sdk-message', 'workflow-access-secret', 'workflow-key-secret'):
            assert secret not in caplog.text and secret not in json.dumps(result)
            assert secret.encode() not in env.store.path.read_bytes()
        env.sdk.revoke_security_group_ingress.assert_not_called()


@pytest.mark.parametrize('tamper', [False, True])
def test_browser_saved_terraform_plan_requires_unchanged_review(workflow, tamper):
    env = workflow
    with browser(env) as client:
        login(client)
        proposal = finish(env, client, tool(client, 'run_terraform_plan_mcp',
                          hcl_config='provider "aws" {}', aws_region=REGION))
        assert proposal['status'] == 'awaiting_approval'
        env.store.test_runner.run.reset_mock()
        if tamper:
            (env.store.test_runner.root / proposal['workspace_id'] / 'tfplan').write_bytes(b'changed')
        result = finish(env, client, approve(client, proposal))
        assert result['status'] == ('invalidated' if tamper else 'complete')
        assert env.store.test_runner.run.call_count == (0 if tamper else 1)
        assert not job_worker.run_once(env.queue)
