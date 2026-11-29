"""Real loopback API/worker restarts and cold restore with offline service fakes.

Each subprocess has its own interpreter, registry, store and ContextVars. No
Docker, embeddings, AWS calls, operator files or application .env are used.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import time

import httpx
import pytest

from services.auth import password_hash

BACKEND = Path(__file__).resolve().parents[1]
VOLUMES = ('app_data', 'chroma_data', 'terraform_workdirs', 'runner_control', 'runner_credentials')
PASSWORD = 'process-recovery-test-password'


def eventually(check, processes=(), timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for process in processes:
            assert process.poll() is None, 'Acceptance subprocess exited before its expected checkpoint'
        value = check()
        if value:
            return value
        time.sleep(.05)
    raise AssertionError('Timed out waiting for process recovery checkpoint')


class Runtime:
    def __init__(self, root, encoded, browser_origin=None):
        self.root = root
        self.encoded = encoded
        self.children = []
        self.logs = []
        self.api = None
        self.client = None
        self.browser_origin = browser_origin

    def start(self, role, hold=False):
        environment = {key: os.environ[key] for key in ('PATH', 'LANG', 'SYSTEMROOT') if key in os.environ}
        environment.update(PYTHONUNBUFFERED='1', PYTHONPATH=str(BACKEND),
                           ACA_TEST_ROOT=str(self.root), ACA_OPERATOR_USERNAME='operator',
                           ACA_OPERATOR_PASSWORD_HASH=self.encoded, ACA_MCP_TOKEN_SHA256='',
                           ACA_COOKIE_SECURE='false', ACA_TEST_HOLD_RESPONSE='1' if hold else '0')
        listener = None
        args = [sys.executable, str(BACKEND / 'tests/process_runtime.py'), role]
        if role == 'api':
            listener = socket.socket()
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            url = f'http://127.0.0.1:{listener.getsockname()[1]}'
            environment['ACA_ALLOWED_ORIGINS'] = ','.join(filter(None, (url, self.browser_origin)))
            args.append(str(listener.fileno()))
        else:
            environment['ACA_ALLOWED_ORIGINS'] = 'http://127.0.0.1'
        log = self.root.parent / f'{self.root.name}-{role}-{len(self.children)}.log'
        self.logs.append(log)
        try:
            with log.open('wb') as output:
                process = subprocess.Popen(args, cwd=self.root, env=environment,
                                           pass_fds=(listener.fileno(),) if listener else (),
                                           stdout=output, stderr=subprocess.STDOUT)
            self.children.append(process)
        finally:
            if listener:
                listener.close()
        if role == 'api':
            cookies = self.client.cookies if self.client else None
            if self.client:
                self.client.close()
            self.client = httpx.Client(base_url=url, headers={'Origin': url}, cookies=cookies,
                                       trust_env=False, timeout=3)
            self.api = process

            def ready():
                try:
                    return self.client.get('/ready').status_code == 200
                except httpx.TransportError:
                    return False
            eventually(ready, [process])
        return process

    def stop(self, process, kill=False):
        if process.poll() is None:
            process.kill() if kill else process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
                raise AssertionError('Acceptance process failed to stop gracefully')

    def stop_all(self):
        failures = []
        for process in reversed(self.children):
            try:
                self.stop(process)
            except AssertionError as error:
                failures.append(error)
        if self.client:
            self.client.close()
        if failures:
            raise failures[0]

    def login(self):
        response = self.client.post('/auth/login', headers={'X-ACA-Client': 'browser'},
                                    json={'username': 'operator', 'password': PASSWORD})
        assert response.status_code == 200, response.text
        self.client.headers['X-CSRF-Token'] = response.json()['csrf_token']

    def resume(self):
        response = self.client.get('/auth/session')
        assert response.status_code == 200, response.text
        self.client.headers['X-CSRF-Token'] = response.json()['csrf_token']

    def tool(self, name, **arguments):
        response = self.client.post('/tools/' + name, json=arguments)
        assert response.status_code == 200, response.text
        result = response.json()
        assert not result.get('error'), result
        return result

    def job(self, job_id):
        response = self.client.get('/jobs/' + job_id)
        assert response.status_code == 200, response.text
        return response.json()

    def wait_job(self, job_id, status='complete'):
        return eventually(lambda: (job if (job := self.job(job_id))['status'] == status else None),
                          [self.api])

    def plan(self):
        return self.tool('run_terraform_plan_mcp', hcl_config='provider "aws" {}',
                         aws_region='eu-west-1', idempotency_key='process-plan')

    def approve(self, proposal):
        return self.tool('agent_approve', execution_id=proposal['execution_id'], approved=True,
                         approval_digest=proposal['approval_digest'], idempotency_key='process-approve')

    def dispatches(self):
        path = self.root / 'runner_control/dispatches.jsonl'
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


@pytest.fixture(scope='module')
def encoded_process_password():
    return password_hash(PASSWORD)


@pytest.fixture
def runtime(tmp_path, encoded_process_password):
    root = tmp_path / 'original'
    root.mkdir()
    (root / 'test-only').write_text('offline-rehearsal')
    for volume in VOLUMES:
        (root / volume).mkdir(mode=0o700)
    (root / 'chroma_data/fixture-document.txt').write_text('Vector volume sentinel; not a real Chroma database')
    (root / 'runner_credentials/token').write_text('test-only-runner-token')
    (root / 'runner_credentials/token').chmod(0o600)
    env = Runtime(root, encoded_process_password)
    try:
        yield env
    finally:
        env.stop_all()


def copy_stopped_volumes(env, destination):
    # A cold copy is valid only after every writer owned by this harness exited.
    assert all(process.poll() is not None for process in env.children)
    destination.mkdir(mode=0o700)
    (destination / 'test-only').write_text('offline-rehearsal')
    for volume in VOLUMES:
        shutil.copytree(env.root / volume, destination / volume)
    before = {str(path.relative_to(env.root)): hashlib.sha256(path.read_bytes()).hexdigest()
              for volume in VOLUMES for path in (env.root / volume).rglob('*') if path.is_file()}
    after = {str(path.relative_to(destination)): hashlib.sha256(path.read_bytes()).hexdigest()
             for volume in VOLUMES for path in (destination / volume).rglob('*') if path.is_file()}
    assert before == after
    assert (destination / 'runner_credentials/token').stat().st_mode & 0o777 == 0o600


def test_real_api_and_worker_restart_preserves_session_queue_review_and_result(runtime):
    env = runtime
    env.start('api')
    env.login()
    queued = env.plan()
    assert queued['status'] == 'queued' and env.dispatches() == []
    old_api = env.api
    env.stop(old_api)
    env.start('api')
    assert env.api.pid != old_api.pid
    env.resume()
    assert env.job(queued['job_id'])['status'] == 'queued'
    first_worker = env.start('worker')
    proposal = env.wait_job(queued['job_id'])['result']
    assert proposal['status'] == 'awaiting_approval'
    env.stop(first_worker)
    approved = env.approve(proposal)
    assert approved['status'] == 'queued' and env.dispatches() == []
    second_worker = env.start('worker')
    assert first_worker.pid != second_worker.pid
    assert env.wait_job(approved['job_id'])['result']['status'] == 'complete'
    env.stop(second_worker)
    env.stop(env.api)
    env.start('api')
    env.resume()
    assert env.job(approved['job_id'])['result']['status'] == 'complete'
    assert env.approve(proposal)['job_id'] == approved['job_id']
    assert len(env.dispatches()) == 1
    with sqlite3.connect(env.root / 'app_data/aca.sqlite3') as db:
        assert db.execute('SELECT * FROM action_locks').fetchall() == []


@pytest.mark.parametrize('missing_plan', [False, True])
def test_cold_backup_restores_review_session_and_saved_plan_to_new_directory(runtime, missing_plan):
    env = runtime
    env.start('api')
    env.login()
    queued = env.plan()
    worker = env.start('worker')
    proposal = env.wait_job(queued['job_id'])['result']
    env.stop(worker)
    cookies = env.client.cookies
    env.stop(env.api)
    backup = env.root.parent / 'backup'
    copy_stopped_volumes(env, backup)
    # Restore from the backup, not from the original directory.
    restored_root = env.root.parent / 'restored'
    shutil.copytree(backup, restored_root)
    if missing_plan:
        (restored_root / 'terraform_workdirs' / proposal['workspace_id'] / 'tfplan').unlink()
    restored = Runtime(restored_root, env.encoded)
    try:
        restored.start('api')
        restored.client.cookies.update(cookies)
        restored.resume()
        assert restored.job(queued['job_id'])['result']['approval_digest'] == proposal['approval_digest']
        approved = restored.approve(proposal)
        restored.start('worker')
        result = restored.wait_job(approved['job_id'])['result']
        assert result['status'] == ('invalidated' if missing_plan else 'complete')
        assert len(restored.dispatches()) == (0 if missing_plan else 1)
        assert env.dispatches() == []
        state_file = restored_root / 'terraform_workdirs' / proposal['workspace_id'] / 'terraform.tfstate'
        assert state_file.exists() == (not missing_plan)
        with sqlite3.connect(env.root / 'app_data/aca.sqlite3') as db:
            original = json.loads(db.execute('SELECT payload FROM executions').fetchone()[0])
            assert original['status'] == 'awaiting_approval'
    finally:
        restored.stop_all()


def test_killed_worker_and_restored_uncertain_action_reconcile_without_replay(runtime):
    env = runtime
    env.start('api')
    env.login()
    queued = env.plan()
    planner = env.start('worker')
    proposal = env.wait_job(queued['job_id'])['result']
    env.stop(planner)
    approved = env.approve(proposal)
    worker = env.start('worker', hold=True)
    eventually(lambda: (env.root / 'runner_control/response-held').exists(), [worker])
    assert env.job(approved['job_id'])['status'] == 'running'
    env.stop(worker, kill=True)
    # Simulate elapsed lease time only after confirming that the old worker died.
    # Production recovery waits for the real lease; it never edits this field.
    with sqlite3.connect(env.root / 'app_data/aca.sqlite3') as db:
        db.execute('UPDATE jobs SET lease_until=0 WHERE job_id=?', (approved['job_id'],))
    recovery = env.start('worker')
    env.wait_job(approved['job_id'], 'reconciliation_required')
    env.stop(recovery)
    env.stop(env.api)
    assert len(env.dispatches()) == 1
    backup = env.root.parent / 'uncertain-backup'
    copy_stopped_volumes(env, backup)
    restored_root = env.root.parent / 'uncertain-restored'
    shutil.copytree(backup, restored_root)
    restored = Runtime(restored_root, env.encoded)
    try:
        restored.start('api')
        restored.login()
        assert restored.job(approved['job_id'])['status'] == 'reconciliation_required'
        with sqlite3.connect(restored_root / 'app_data/aca.sqlite3') as db:
            assert db.execute('SELECT execution_id FROM action_locks').fetchone()[0] == proposal['execution_id']
        evidence = restored.tool('inspect_interrupted_action', execution_id=proposal['execution_id'])
        assert evidence['recoverable']
        result = restored.tool('reconcile_action', execution_id=proposal['execution_id'],
                               evidence_digest=evidence['evidence_digest'])
        assert result['status'] == 'complete'
        restored.start('worker')
        assert restored.approve(proposal)['job_id'] == approved['job_id']
        completed = restored.job(approved['job_id'])
        assert completed['status'] == 'complete' and completed.get('error') is None
        assert len(restored.dispatches()) == 1
        with sqlite3.connect(restored_root / 'app_data/aca.sqlite3') as db:
            assert db.execute('SELECT * FROM action_locks').fetchall() == []
        with sqlite3.connect(env.root / 'app_data/aca.sqlite3') as db:
            assert db.execute('SELECT execution_id FROM action_locks').fetchone()[0] == proposal['execution_id']
    finally:
        restored.stop_all()
