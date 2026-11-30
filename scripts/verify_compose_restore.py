#!/usr/bin/env python3
"""Disposable five-volume Docker Compose backup, restore and runner-ledger rehearsal.

Creates isolated `aca-restore-<id>-*` containers, networks and volumes only.
Never opens operator volumes, `backend/.env`, live AWS endpoints or host ports.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

VOLUMES = (
    'app_data',
    'chroma_data',
    'terraform_workdirs',
    'runner_control',
    'runner_credentials',
)

TEST_USERNAME = 'rehearsal-operator'
TEST_PASSWORD = 'rehearsal-compose-restore-password'
TEST_ACCOUNT = '123456789012'
TEST_REGION = 'eu-west-1'
TEST_PARTITION = 'aws'
TEST_ARN = f'arn:aws:iam::{TEST_ACCOUNT}:user/{TEST_USERNAME}'

WS_INTACT = 'exec_20261130_000001_aaaaaaaa'
WS_MISSING = 'exec_20261130_000002_bbbbbbbb'
WS_AMBIGUOUS = 'exec_20261130_000003_cccccccc'
WS_RECONCILE = 'exec_20261130_000004_dddddddd'

REHEARSAL_HCL = '''resource "aws_s3_bucket" "rehearsal" {
  bucket = "aca-rehearsal-123456789012-eu-west-1"
}
'''

MOCK_STS_SERVER = r'''
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BODY = b"""<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:iam::123456789012:user/rehearsal-operator</Arn>
    <UserId>AIDAREHEARSAL00000001</UserId>
    <Account>123456789012</Account>
  </GetCallerIdentityResult>
  <ResponseMetadata>
    <RequestId>00000000-0000-0000-0000-000000000001</RequestId>
  </ResponseMetadata>
</GetCallerIdentityResponse>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0') or '0')
        if length:
            self.rfile.read(length)
        self.send_response(200)
        self.send_header('Content-Type', 'text/xml')
        self.send_header('Content-Length', str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)


ThreadingHTTPServer(('0.0.0.0', 8099), Handler).serve_forever()
'''

SEED_STATE_SCRIPT = r'''
import json
import os
from pathlib import Path
import time
import uuid

from runner.broker import Broker
from runner.paths import workspace, write_file
from runner.policy import validate_source, server_override
from services.action_service import seal
from services.jobs import Jobs
from services.storage import get_execution_store

cfg = json.loads(os.environ['REHEARSAL_SEED_JSON'])
identity = cfg['identity']
runner_identity = {k: identity[k] for k in ('account_id', 'region', 'partition', 'arn')}
hcl = cfg['hcl']
lockfile = cfg['lockfile'].encode()
runner_config = cfg['runner_config']

broker = Broker(
    '/workspaces',
    '/control',
    cfg['job_image'],
    cfg['workspace_volume'],
    cfg['job_network'],
    runner_config,
)
parsed = validate_source(hcl, runner_identity, broker.policy)
store = get_execution_store()
store.initialize()


def seed_workspace(ws_id, plan_bytes, dispatched=None, outcomes=None):
    root = workspace(broker.root, ws_id, create=True)
    write_file(root, 'main.tf', hcl.encode())
    write_file(
        root,
        'aca_identity_override.tf.json',
        json.dumps({'provider': {'aws': [{'region': runner_identity['region'], 'allowed_account_ids': [runner_identity['account_id']]}]}}).encode(),
    )
    write_file(root, 'aca_policy_override.tf.json', json.dumps(server_override(parsed, ws_id)).encode())
    write_file(root, '.terraform.lock.hcl', lockfile)
    write_file(root, 'tfplan', plan_bytes)
    meta = {
        'identity': runner_identity,
        'owned': {},
        'plans': {},
        'policy_hash': broker.policy_hash,
        'image': broker.image,
        'dispatched': list(dispatched or []),
    }
    manifest = broker.hashes(ws_id, 'tfplan', meta)
    meta['plans']['tfplan'] = manifest
    if outcomes:
        meta['outcomes'] = outcomes
    broker.save(ws_id, meta)
    return manifest


def insert_execution_and_job(ws_id, manifest, status, job_status, lock=False, job_error=None):
    now = time.time()
    job_id = 'job_' + uuid.uuid4().hex
    entry = {
        'execution_id': ws_id,
        'workspace_id': ws_id,
        'action_type': 'terraform_apply',
        'plan_file': 'tfplan',
        'runner_contract': 1,
        'lock_key': 'tf:' + ws_id,
        'aws_identity': identity,
        'plan_output': 'Plan: 1 to add, 0 to change, 0 to destroy.',
        'description': 'Compose five-volume restore rehearsal',
        'manifest': manifest,
        'status': status,
        'job_id': job_id,
        'timestamp': '2026-11-30T00:00:00+00:00',
    }
    entry['approval_digest'] = seal(entry)
    if status == 'uncertain':
        entry['error'] = 'Mutation outcome is uncertain. Inspect state before any further action.'
    job = {
        'job_id': job_id,
        'operation': '_approved_action' if status == 'uncertain' else 'run_terraform_plan_mcp',
        'status': job_status,
        'stage': 'Interrupted during apply' if status == 'uncertain' else 'Completed',
        'created_at': now,
        'updated_at': now,
        'execution_id': ws_id,
        'aws_identity': identity,
        'actor': {'username': cfg['username'], 'kind': 'session'},
        'result': {'execution_id': ws_id, 'approval_digest': entry['approval_digest'], 'status': status} if status == 'awaiting_approval' else None,
        'error': job_error,
        'events': [{'at': now, 'stage': 'Interrupted during apply' if status == 'uncertain' else 'Completed'}],
    }
    with store._connection() as conn:
        conn.execute('BEGIN IMMEDIATE')
        conn.execute('INSERT INTO executions VALUES (?, ?)', (ws_id, json.dumps(entry)))
        if lock:
            conn.execute('INSERT INTO action_locks VALUES (?, ?)', (entry['lock_key'], ws_id))
        conn.execute('INSERT INTO jobs VALUES (?, ?, NULL, NULL, ?)', (job_id, job_status, json.dumps(job)))
        conn.commit()
    return {'execution_id': ws_id, 'job_id': job_id, 'approval_digest': entry['approval_digest'], 'manifest': manifest}


m_intact = seed_workspace(cfg['ws_intact'], b'saved-plan-bytes-intact')
m_missing = seed_workspace(cfg['ws_missing'], b'saved-plan-bytes-missing')
m_ambiguous = seed_workspace(
    cfg['ws_ambiguous'],
    b'saved-plan-bytes-ambiguous',
    dispatched=['tfplan'],
    outcomes={'tfplan': {'status': 'running'}},
)
m_reconcile = seed_workspace(
    cfg['ws_reconcile'],
    b'saved-plan-bytes-reconcile',
    dispatched=['tfplan'],
    outcomes={
        'tfplan': {
            'status': 'complete',
            'result': {
                'success': True,
                'apply_output': 'Apply complete! Resources: 1 added, 0 changed, 0 destroyed.',
                'resources_applied': ['aws_s3_bucket.rehearsal'],
                'key_files': [],
            },
        }
    },
)

out = {
    'intact': insert_execution_and_job(cfg['ws_intact'], m_intact, 'awaiting_approval', 'complete', lock=False),
    'missing': insert_execution_and_job(cfg['ws_missing'], m_missing, 'awaiting_approval', 'complete', lock=False),
    'ambiguous': insert_execution_and_job(
        cfg['ws_ambiguous'],
        m_ambiguous,
        'uncertain',
        'reconciliation_required',
        lock=True,
        job_error='Worker heartbeat expired before completion',
    ),
    'reconcile': insert_execution_and_job(
        cfg['ws_reconcile'],
        m_reconcile,
        'uncertain',
        'reconciliation_required',
        lock=True,
        job_error='Worker heartbeat expired before completion',
    ),
}
print(json.dumps(out))
'''

INVENTORY_SCRIPT = r'''
import hashlib
import json
import os
from pathlib import Path
import stat

root = Path('/vol')
entries = {}
for path in sorted(root.rglob('*')):
    rel = path.relative_to(root).as_posix()
    st = os.lstat(path)
    mode = stat.S_IMODE(st.st_mode)
    if stat.S_ISDIR(st.st_mode):
        entries[rel] = {'type': 'dir', 'mode': oct(mode), 'uid': st.st_uid, 'gid': st.st_gid}
    elif stat.S_ISREG(st.st_mode):
        entries[rel] = {
            'type': 'file',
            'mode': oct(mode),
            'uid': st.st_uid,
            'gid': st.st_gid,
            'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
        }
print(json.dumps(entries, sort_keys=True))
'''

API_PROBE_SCRIPT = r'''
import json
import os
import sqlite3
import time

import httpx

cfg = json.loads(os.environ['REHEARSAL_PROBE_JSON'])
mode = cfg['mode']
origin = cfg['origin']
base = cfg['base_url']
headers = {'Origin': origin}
cookies = cfg.get('cookies') or {}

with httpx.Client(base_url=base, headers=headers, cookies=cookies, trust_env=False, timeout=20) as client:
    if mode == 'wait_ready':
        deadline = time.monotonic() + cfg.get('timeout', 90)
        while time.monotonic() < deadline:
            try:
                r = client.get('/ready')
                if r.status_code == 200:
                    print(json.dumps({'ready': True, 'body': r.json()}))
                    raise SystemExit(0)
            except Exception:
                pass
            time.sleep(1)
        raise SystemExit('Timed out waiting for /ready == 200')

    if mode == 'source_setup':
        login = client.post(
            '/auth/login',
            headers={'X-ACA-Client': 'browser'},
            json={'username': cfg['username'], 'password': cfg['password']},
        )
        assert login.status_code == 200, (login.status_code, login.text)
        csrf = login.json()['csrf_token']
        client.headers['X-CSRF-Token'] = csrf

        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            rj = client.get('/ready/jobs')
            rt = client.get('/ready/terraform')
            if rj.status_code == 200 and rt.status_code == 200:
                break
            time.sleep(1)
        else:
            raise AssertionError(f'Worker or runner not ready: jobs={rj.status_code} runner={rt.status_code}')

        ident = client.get('/auth/aws-identity', params={'region': cfg['region']})
        assert ident.status_code == 200, (ident.status_code, ident.text)
        assert ident.json()['aws_identity']['account_id'] == cfg['account_id']

        added = client.post(
            '/tools/rag_add_text_document',
            json={
                'doc_id': 'rehearsal-restore-note',
                'text': 'S3 buckets must block all public access and enforce server-side encryption during restore verification.',
                'resource_type': 's3',
            },
        )
        assert added.status_code == 200, (added.status_code, added.text)
        docs = client.post('/tools/rag_list_documents')
        assert docs.status_code == 200, (docs.status_code, docs.text)
        doc_ids = sorted(item['doc_id'] for item in docs.json()['documents'])
        assert 'rehearsal-restore-note' in doc_ids and 'aws-s3-security' in doc_ids, doc_ids
        assert len(doc_ids) == 6, doc_ids

        # Verify runner manifest on source stack for both awaiting_approval workspaces.
        from services import runner_client
        for key in ('intact', 'missing'):
            rec = cfg['seeded'][key]
            m = runner_client.operation(
                'manifest',
                rec['execution_id'],
                aws_identity=cfg['identity'],
                plan_file='tfplan',
            )
            assert m['manifest'] == rec['manifest'], (key, m)

        print(json.dumps({
            'cookies': dict(client.cookies),
            'csrf_token': csrf,
            'doc_ids': doc_ids,
            'runner_ready': rt.json(),
        }))
        raise SystemExit(0)

    if mode == 'restored_verify':
        # 1. Pre-backup session cookie survives container + volume replacement.
        session = client.get('/auth/session')
        assert session.status_code == 200, (session.status_code, session.text)
        csrf = session.json()['csrf_token']
        client.headers['X-CSRF-Token'] = csrf

        # 2. Worker and runner readiness on restored stack.
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            rj = client.get('/ready/jobs')
            rt = client.get('/ready/terraform')
            if rj.status_code == 200 and rt.status_code == 200:
                break
            time.sleep(1)
        else:
            raise AssertionError(f'Restored worker/runner not ready: jobs={rj.status_code} runner={rt.status_code}')

        # 3. Knowledge base documents + real filtered Chroma query survive restore.
        docs = client.post('/tools/rag_list_documents')
        assert docs.status_code == 200, (docs.status_code, docs.text)
        doc_ids = sorted(item['doc_id'] for item in docs.json()['documents'])
        assert doc_ids == cfg['expected_doc_ids'], (doc_ids, cfg['expected_doc_ids'])

        from rag.knowledge_base import knowledge_base
        hits = knowledge_base.search('S3 public bucket access policy security', n_results=3, resource_filter='s3')
        hit_ids = [item['metadata'].get('doc_id') for item in hits]
        assert 'aws-s3-security' in hit_ids, hit_ids

        # 4. Case A: Intact saved approved plan & manifest survive restore.
        intact = cfg['seeded']['intact']
        plan_job = client.get('/jobs/' + intact['job_id'])
        assert plan_job.status_code == 200, (plan_job.status_code, plan_job.text)
        assert plan_job.json()['result']['approval_digest'] == intact['approval_digest']

        from services import runner_client
        m_intact = runner_client.operation(
            'manifest',
            intact['execution_id'],
            aws_identity=cfg['identity'],
            plan_file='tfplan',
        )
        assert m_intact['manifest'] == intact['manifest'], m_intact

        # 5. Case B: Missing saved plan after restore is refused (invalidated before dispatch).
        missing = cfg['seeded']['missing']
        approve_missing = client.post(
            '/tools/agent_approve',
            json={
                'execution_id': missing['execution_id'],
                'approved': True,
                'aws_region': cfg['region'],
                'expected_account_id': cfg['account_id'],
                'approval_digest': missing['approval_digest'],
                'idempotency_key': 'rehearsal-approve-missing-plan',
            },
        )
        assert approve_missing.status_code == 200, (approve_missing.status_code, approve_missing.text)
        missing_job_id = approve_missing.json()['job_id']
        deadline = time.monotonic() + 30
        missing_job = None
        while time.monotonic() < deadline:
            r = client.get('/jobs/' + missing_job_id)
            assert r.status_code == 200, (r.status_code, r.text)
            missing_job = r.json()
            if missing_job['status'] not in ('queued', 'running'):
                break
            time.sleep(0.5)
        assert missing_job and missing_job['result']['status'] == 'invalidated', missing_job
        missing_outcome = runner_client.operation(
            'outcome',
            missing['execution_id'],
            aws_identity=cfg['identity'],
            plan_file='tfplan',
        )
        assert missing_outcome['dispatched'] is False, missing_outcome

        # 6. Case C1: Interrupted/ambiguous apply stays locked and refuses reconciliation & replay.
        ambiguous = cfg['seeded']['ambiguous']
        inspect_amb = client.post(
            '/tools/inspect_interrupted_action',
            json={
                'execution_id': ambiguous['execution_id'],
                'aws_region': cfg['region'],
                'expected_account_id': cfg['account_id'],
            },
        )
        assert inspect_amb.status_code == 200, (inspect_amb.status_code, inspect_amb.text)
        amb_ev = inspect_amb.json()
        assert amb_ev['recoverable'] is False, amb_ev
        assert amb_ev['runner']['dispatched'] is True, amb_ev
        assert amb_ev['runner']['outcome']['status'] == 'running', amb_ev

        reconcile_amb = client.post(
            '/tools/reconcile_action',
            json={
                'execution_id': ambiguous['execution_id'],
                'evidence_digest': amb_ev['evidence_digest'],
                'aws_region': cfg['region'],
                'expected_account_id': cfg['account_id'],
            },
        )
        # FastMCP tool errors return 500 or JSON error; either way execution must remain locked.
        with sqlite3.connect('/app/data/aca.sqlite3') as db:
            locks = dict(db.execute('SELECT execution_id, lock_key FROM action_locks').fetchall())
            assert ambiguous['execution_id'] in locks, locks
            amb_exec = json.loads(db.execute('SELECT payload FROM executions WHERE execution_id=?', (ambiguous['execution_id'],)).fetchone()[0])
            assert amb_exec['status'] == 'uncertain', amb_exec

        # Verify runner one-shot ledger rejects re-dispatch of already dispatched saved plan.
        replay_rejected = False
        try:
            runner_client.RunnerClient().request({
                'operation': 'apply',
                'workspace_id': ambiguous['execution_id'],
                'identity': {k: cfg['identity'][k] for k in ('account_id', 'region', 'partition', 'arn')},
                'credentials': {'access_key': 'AKIA1111111111111111', 'secret_key': 'rehearsal-secret', 'token': ''},
                'plan_file': 'tfplan',
                'expected_manifest': ambiguous['manifest'],
            })
        except runner_client.RunnerUnavailable:
            replay_rejected = True
        assert replay_rejected, 'Runner allowed replay of already-dispatched plan'

        # 7. Case C2: Durable terminal success in runner ledger reconciles without replay.
        rec = cfg['seeded']['reconcile']
        inspect_rec = client.post(
            '/tools/inspect_interrupted_action',
            json={
                'execution_id': rec['execution_id'],
                'aws_region': cfg['region'],
                'expected_account_id': cfg['account_id'],
            },
        )
        assert inspect_rec.status_code == 200, (inspect_rec.status_code, inspect_rec.text)
        rec_ev = inspect_rec.json()
        assert rec_ev['recoverable'] is True, rec_ev
        assert rec_ev['runner']['dispatched'] is True, rec_ev
        assert rec_ev['runner']['outcome']['status'] == 'complete', rec_ev

        reconciled = client.post(
            '/tools/reconcile_action',
            json={
                'execution_id': rec['execution_id'],
                'evidence_digest': rec_ev['evidence_digest'],
                'aws_region': cfg['region'],
                'expected_account_id': cfg['account_id'],
            },
        )
        assert reconciled.status_code == 200, (reconciled.status_code, reconciled.text)
        rec_body = reconciled.json()
        assert rec_body['status'] == 'complete' and rec_body.get('error') is None, rec_body

        rec_job = client.get('/jobs/' + rec['job_id'])
        assert rec_job.status_code == 200, (rec_job.status_code, rec_job.text)
        rec_job_body = rec_job.json()
        assert rec_job_body['status'] == 'complete', rec_job_body
        assert rec_job_body.get('error') is None, rec_job_body
        assert rec_job_body['events'][-1]['stage'] == 'Completion reconciled', rec_job_body['events']

        with sqlite3.connect('/app/data/aca.sqlite3') as db:
            locks_after = dict(db.execute('SELECT execution_id, lock_key FROM action_locks').fetchall())
            assert rec['execution_id'] not in locks_after, locks_after
            assert ambiguous['execution_id'] in locks_after, locks_after

        # Confirm runner still refuses replay of reconciled workspace too.
        replay_reconciled_rejected = False
        try:
            runner_client.RunnerClient().request({
                'operation': 'apply',
                'workspace_id': rec['execution_id'],
                'identity': {k: cfg['identity'][k] for k in ('account_id', 'region', 'partition', 'arn')},
                'credentials': {'access_key': 'AKIA1111111111111111', 'secret_key': 'rehearsal-secret', 'token': ''},
                'plan_file': 'tfplan',
                'expected_manifest': rec['manifest'],
            })
        except runner_client.RunnerUnavailable:
            replay_reconciled_rejected = True
        assert replay_reconciled_rejected, 'Runner allowed replay of reconciled plan'

        print(json.dumps({
            'session_restored': True,
            'chroma_hits': hit_ids,
            'intact_manifest_verified': True,
            'missing_plan_status': missing_job['result']['status'],
            'ambiguous_locked': True,
            'ambiguous_replay_rejected': replay_rejected,
            'reconciled_status': rec_body['status'],
            'reconciled_final_event': rec_job_body['events'][-1]['stage'],
            'reconciled_replay_rejected': replay_reconciled_rejected,
        }))
        raise SystemExit(0)

    if mode == 'fresh_ready':
        login = client.post(
            '/auth/login',
            headers={'X-ACA-Client': 'browser'},
            json={'username': cfg['username'], 'password': cfg['password']},
        )
        assert login.status_code == 200, (login.status_code, login.text)
        client.headers['X-CSRF-Token'] = login.json()['csrf_token']
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            r = client.get('/ready')
            rj = client.get('/ready/jobs')
            if r.status_code == 200 and rj.status_code == 200:
                break
            time.sleep(1)
        else:
            raise AssertionError(f'Fresh pair not ready: api={r.status_code} worker={rj.status_code}')
        docs = client.post('/tools/rag_list_documents')
        assert docs.status_code == 200, (docs.status_code, docs.text)
        assert len(docs.json()['documents']) == 5, docs.json()
        print(json.dumps({'fresh_api_ready': True, 'fresh_worker_ready': True, 'seeded_docs': len(docs.json()['documents'])}))
        raise SystemExit(0)

raise SystemExit(f'Unknown probe mode: {mode}')
'''


def run(args, *, check=True, timeout=120, input_bytes=None):
    result = subprocess.run(args, input=input_bytes, capture_output=True, timeout=timeout)
    if check and result.returncode != 0:
        preview = ' '.join(a[:120] + ('...' if len(a) > 120 else '') for a in args)
        raise RuntimeError(
            f'Command failed ({result.returncode}): {preview}\n'
            f'stdout:\n{result.stdout.decode("utf-8", errors="replace")}\n'
            f'stderr:\n{result.stderr.decode("utf-8", errors="replace")}'
        )
    return result


def volume_inventory(image, volume):
    out = run([
        'docker', 'run', '--rm', '--network=none', '--user', '0:0',
        '--mount', f'type=volume,source={volume},target=/vol,readonly',
        '--entrypoint', 'python', image, '-c', INVENTORY_SCRIPT,
    ]).stdout.decode()
    return json.loads(out)


def backup_volume_tar(image, volume, tar_path):
    data = run([
        'docker', 'run', '--rm', '--network=none', '--user', '0:0',
        '--mount', f'type=volume,source={volume},target=/vol,readonly',
        '--entrypoint', 'tar', image, '--numeric-owner', '-cpf', '-', '-C', '/vol', '.',
    ]).stdout
    fd = os.open(tar_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def tar_inventory(tar_path):
    entries = {}
    with tarfile.open(tar_path, 'r') as archive:
        for member in archive.getmembers():
            rel = member.name.removeprefix('./').rstrip('/')
            if not rel or rel == '.':
                continue
            mode = oct(member.mode & 0o7777)
            if member.isdir():
                entries[rel] = {'type': 'dir', 'mode': mode, 'uid': member.uid, 'gid': member.gid}
            elif member.isreg():
                extracted = archive.extractfile(member)
                payload = extracted.read() if extracted is not None else b''
                entries[rel] = {
                    'type': 'file',
                    'mode': mode,
                    'uid': member.uid,
                    'gid': member.gid,
                    'sha256': hashlib.sha256(payload).hexdigest(),
                }
    return dict(sorted(entries.items()))


def restore_volume_tar(image, volume, tar_path):
    payload = Path(tar_path).read_bytes()
    run(
        [
            'docker', 'run', '--rm', '-i', '--network=none', '--user', '0:0',
            '--mount', f'type=volume,source={volume},target=/vol',
            '--entrypoint', 'tar', image, '--numeric-owner', '-xpf', '-', '-C', '/vol',
        ],
        input_bytes=payload,
    )


def init_volume_owner(image, volume):
    run([
        'docker', 'run', '--rm', '--network=none', '--user', '0:0',
        '--mount', f'type=volume,source={volume},target=/vol',
        '--entrypoint', 'chown', image, '10001:10001', '/vol',
    ])


def main():
    parser = argparse.ArgumentParser(description='Run isolated 5-volume Compose + runner-ledger restore rehearsal.')
    parser.add_argument('--backend-image', default='aca-restore-backend:candidate')
    parser.add_argument('--runner-image', default='cloudxtc-terraform-runner:latest')
    parser.add_argument('--job-image', default='aca-terraform-job:step7')
    parser.add_argument('--docker-socket', default='/var/run/docker.sock')
    parser.add_argument('--keep-on-failure', action='store_true')
    args = parser.parse_args()

    engine_version = run(['docker', 'info', '--format', '{{.ServerVersion}}']).stdout.decode().strip()
    job_image_id = run(['docker', 'image', 'inspect', args.job_image, '--format', '{{.Id}}']).stdout.decode().strip()
    docker_gid = str(os.stat(args.docker_socket).st_gid)

    # Confirm backend image contains current startup lock fix and grab canonical lockfile from job image.
    has_lock = run([
        'docker', 'run', '--rm', '--network=none', '--entrypoint', 'python',
        args.backend_image, '-c',
        "import pathlib; print('yes' if 'chroma-startup.lock' in pathlib.Path('/app/mcp_server.py').read_text() else 'no')",
    ]).stdout.decode().strip()
    if has_lock != 'yes':
        raise SystemExit(f'Backend image {args.backend_image} does not include chroma-startup.lock')

    canonical_lock = run([
        'docker', 'run', '--rm', '--network=none', '--entrypoint', 'cat',
        args.job_image, '/opt/aca/provider.lock.hcl',
    ]).stdout.decode()

    password_hash = run([
        'docker', 'run', '--rm', '--network=none', '--entrypoint', 'python',
        args.backend_image, '-c',
        f"from services.auth import password_hash; print(password_hash({TEST_PASSWORD!r}))",
    ]).stdout.decode().strip()

    run_id = uuid.uuid4().hex[:8]
    prefix = f'aca-restore-{run_id}'
    src_net = f'{prefix}-src-net'
    dst_net = f'{prefix}-dst-net'
    fresh_net = f'{prefix}-fresh-net'
    job_net = f'{prefix}-jobs'
    src_vols = {v: f'{prefix}-src-{v}' for v in VOLUMES}
    dst_vols = {v: f'{prefix}-dst-{v}' for v in VOLUMES}
    fresh_vols = {v: f'{prefix}-fresh-{v}' for v in ('app_data', 'chroma_data', 'runner_credentials')}

    created_containers = []
    created_volumes = []
    created_networks = []
    tmpdir = Path(tempfile.mkdtemp(prefix=f'{prefix}-'))
    os.chmod(tmpdir, 0o700)
    failed = False

    def start_container(name, extra_args):
        created_containers.append(name)
        run(['docker', 'run', '-d', '--name', name, *extra_args])

    def stop_remove(names):
        for name in names:
            run(['docker', 'rm', '-f', name], check=False)

    try:
        runner_config = {'resource_policy': {'authorized_targets': {}, 'allowed_amis': [], 'admin_cidrs': []}, 'state_backend': None}
        runner_config_path = tmpdir / 'runner-config.json'
        runner_config_path.write_text(json.dumps(runner_config))
        os.chmod(runner_config_path, 0o644)

        # Create isolated networks and volumes.
        for net in (src_net, dst_net, fresh_net):
            run(['docker', 'network', 'create', net])
            created_networks.append(net)
        run(['docker', 'network', 'create', '--internal', job_net])
        created_networks.append(job_net)

        for vol in (*src_vols.values(), *dst_vols.values(), *fresh_vols.values()):
            run(['docker', 'volume', 'create', vol])
            created_volumes.append(vol)
            init_volume_owner(args.backend_image, vol)

        # Start isolated mock STS server (no real AWS endpoints contacted).
        mock_sts_name = f'{prefix}-mock-sts'
        start_container(mock_sts_name, [
            '--network', src_net, '--network-alias', 'mock-sts',
            '--user', '10001:10001', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges:true',
            '--entrypoint', 'python', args.runner_image, '-c', MOCK_STS_SERVER,
        ])
        run(['docker', 'network', 'connect', '--alias', 'mock-sts', dst_net, mock_sts_name])

        # Bootstrap runner token in isolated source credentials volume.
        run([
            'docker', 'run', '--rm', '--network=none',
            '--user', '10001:10001', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges:true',
            '--mount', f"type=volume,source={src_vols['runner_credentials']},target=/credentials",
            '--entrypoint', 'python', args.runner_image, '-m', 'runner.token',
        ])

        def app_env(origin):
            return [
                '-e', 'ACA_DATA_DIR=/app/data',
                '-e', 'CHROMA_DB_PATH=/app/chroma_db',
                '-e', 'ACA_RUNNER_URL=http://terraform-runner:8090',
                '-e', 'ACA_RUNNER_TOKEN_FILE=/run/credentials/token',
                '-e', f'ACA_OPERATOR_USERNAME={TEST_USERNAME}',
                '-e', f'ACA_OPERATOR_PASSWORD_HASH={password_hash}',
                '-e', f'ACA_ALLOWED_ORIGINS={origin}',
                '-e', 'ACA_COOKIE_SECURE=false',
                '-e', 'ACA_MCP_TOKEN_SHA256=',
                '-e', f'ACA_AWS_ACCOUNT_ID={TEST_ACCOUNT}',
                '-e', f'AWS_DEFAULT_REGION={TEST_REGION}',
                '-e', 'AWS_ACCESS_KEY_ID=AKIA1111111111111111',
                '-e', 'AWS_SECRET_ACCESS_KEY=rehearsal-only-secret-key',
                '-e', 'AWS_ENDPOINT_URL_STS=http://mock-sts:8099',
                '-e', 'AWS_EC2_METADATA_DISABLED=true',
                '-e', 'GROQ_API_KEY=',
                '-e', 'ANTHROPIC_API_KEY=',
            ]

        def start_stack(tag, net, vols):
            runner_name = f'{prefix}-{tag}-runner'
            api_name = f'{prefix}-{tag}-api'
            worker_name = f'{prefix}-{tag}-worker'
            origin = f'http://{api_name}:8000'
            start_container(runner_name, [
                '--network', net, '--network-alias', 'terraform-runner',
                '--user', '10001:10001', '--group-add', docker_gid,
                '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges:true',
                '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=32m,uid=10001,gid=10001',
                '-e', 'ACA_RUNNER_CONFIG=/run/config/runner.json',
                '-e', f'ACA_JOB_IMAGE={job_image_id}',
                '-e', f"ACA_WORKSPACE_VOLUME={vols['terraform_workdirs']}",
                '-e', f'ACA_JOB_NETWORK={job_net}',
                '-e', 'DOCKER_HOST=unix:///var/run/docker.sock',
                '--mount', f"type=volume,source={vols['terraform_workdirs']},target=/workspaces",
                '--mount', f"type=volume,source={vols['runner_control']},target=/control",
                '--mount', f"type=volume,source={vols['runner_credentials']},target=/run/credentials,readonly",
                '--mount', f'type=bind,source={runner_config_path},target=/run/config/runner.json,readonly',
                '-v', f'{args.docker_socket}:/var/run/docker.sock',
                args.runner_image,
            ])
            common_mounts = [
                '--mount', f"type=volume,source={vols['app_data']},target=/app/data",
                '--mount', f"type=volume,source={vols['chroma_data']},target=/app/chroma_db",
                '--mount', f"type=volume,source={vols['runner_credentials']},target=/run/credentials,readonly",
            ]
            common_sec = [
                '--network', net,
                '--user', '10001:10001', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges:true',
                '--tmpfs', '/tmp:rw,nosuid,nodev,size=256m,uid=10001,gid=10001',
            ]
            start_container(api_name, [*common_sec, *app_env(origin), *common_mounts, args.backend_image])
            start_container(worker_name, [
                *common_sec, *app_env(origin), *common_mounts,
                args.backend_image, 'python', '-m', 'services.job_worker',
            ])
            return runner_name, api_name, worker_name, origin

        def exec_probe(container_name, payload):
            res = run([
                'docker', 'exec', '-e', f'REHEARSAL_PROBE_JSON={json.dumps(payload)}',
                container_name, 'python', '-c', API_PROBE_SCRIPT,
            ])
            return json.loads(res.stdout.decode().strip().splitlines()[-1])

        # 1. Boot source stack and wait for API readiness.
        src_runner, src_api, src_worker, src_origin = start_stack('src', src_net, src_vols)
        exec_probe(src_api, {'mode': 'wait_ready', 'base_url': 'http://127.0.0.1:8000', 'origin': src_origin})

        # 2. Seed valid production runner workspaces, ledger files, and SQLite executions/jobs/locks.
        identity = {
            'account_id': TEST_ACCOUNT,
            'region': TEST_REGION,
            'partition': TEST_PARTITION,
            'arn': TEST_ARN,
            'verified_at': '2026-11-30T00:00:00+00:00',
        }
        seed_payload = {
            'identity': identity,
            'hcl': REHEARSAL_HCL,
            'lockfile': canonical_lock,
            'runner_config': runner_config,
            'job_image': job_image_id,
            'workspace_volume': src_vols['terraform_workdirs'],
            'job_network': job_net,
            'username': TEST_USERNAME,
            'ws_intact': WS_INTACT,
            'ws_missing': WS_MISSING,
            'ws_ambiguous': WS_AMBIGUOUS,
            'ws_reconcile': WS_RECONCILE,
        }
        seeded = json.loads(run([
            'docker', 'run', '--rm', '--network=none',
            '--user', '10001:10001', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges:true',
            '--tmpfs', '/tmp:rw,nosuid,nodev,size=64m,uid=10001,gid=10001',
            '-e', 'ACA_DATA_DIR=/app/data',
            '-e', f'REHEARSAL_SEED_JSON={json.dumps(seed_payload)}',
            '--mount', f"type=volume,source={src_vols['app_data']},target=/app/data",
            '--mount', f"type=volume,source={src_vols['terraform_workdirs']},target=/workspaces",
            '--mount', f"type=volume,source={src_vols['runner_control']},target=/control",
            '--entrypoint', 'python', args.backend_image, '-c', SEED_STATE_SCRIPT,
        ]).stdout.decode().strip().splitlines()[-1])

        # 3. Exercise source stack login, readiness, RAG document addition, and runner manifest checks.
        source_info = exec_probe(src_api, {
            'mode': 'source_setup',
            'base_url': 'http://127.0.0.1:8000',
            'origin': src_origin,
            'username': TEST_USERNAME,
            'password': TEST_PASSWORD,
            'region': TEST_REGION,
            'account_id': TEST_ACCOUNT,
            'identity': identity,
            'seeded': seeded,
        })

        # 4. Stop all source writers before backup.
        stop_remove([src_worker, src_api, src_runner])

        # 5. Snapshot all 5 stopped volumes into private host tar archives and verify SHA-256/mode/uid/gid.
        backup_dir = tmpdir / 'backup'
        backup_dir.mkdir(mode=0o700)
        src_inventories = {}
        total_paths = 0
        for vol_key in VOLUMES:
            src_inv = volume_inventory(args.backend_image, src_vols[vol_key])
            tar_path = backup_dir / f'{vol_key}.tar'
            backup_volume_tar(args.backend_image, src_vols[vol_key], tar_path)
            tar_inv = tar_inventory(tar_path)
            assert src_inv == tar_inv, f'Backup mismatch for {vol_key}: {src_inv} != {tar_inv}'
            restore_volume_tar(args.backend_image, dst_vols[vol_key], tar_path)
            dst_inv = volume_inventory(args.backend_image, dst_vols[vol_key])
            assert src_inv == dst_inv, f'Restore mismatch for {vol_key}: {src_inv} != {dst_inv}'
            src_inventories[vol_key] = src_inv
            total_paths += len(src_inv)

        # Verify sensitive permissions/ownership on restored volumes.
        token_meta = src_inventories['runner_credentials']['token']
        assert token_meta['mode'] == '0o400' and token_meta['uid'] == 10001 and token_meta['gid'] == 10001, token_meta
        db_meta = src_inventories['app_data']['aca.sqlite3']
        assert db_meta['mode'] == '0o600' and db_meta['uid'] == 10001 and db_meta['gid'] == 10001, db_meta
        for ws in (WS_INTACT, WS_MISSING, WS_AMBIGUOUS, WS_RECONCILE):
            ledger_meta = src_inventories['runner_control'][f'{ws}.json']
            assert ledger_meta['mode'] == '0o600' and ledger_meta['uid'] == 10001 and ledger_meta['gid'] == 10001, ledger_meta

        # 6. Simulate missing saved plan on restored volume only (source & backup untouched).
        run([
            'docker', 'run', '--rm', '--network=none', '--user', '10001:10001',
            '--mount', f"type=volume,source={dst_vols['terraform_workdirs']},target=/workspaces",
            '--entrypoint', 'rm', args.backend_image, f'/workspaces/{WS_MISSING}/tfplan',
        ])

        # 7. Start replacement containers on the 5 restored volumes and run full verification.
        dst_runner, dst_api, dst_worker, dst_origin = start_stack('dst', dst_net, dst_vols)
        exec_probe(dst_api, {'mode': 'wait_ready', 'base_url': 'http://127.0.0.1:8000', 'origin': dst_origin})
        restored_summary = exec_probe(dst_api, {
            'mode': 'restored_verify',
            'base_url': 'http://127.0.0.1:8000',
            'origin': dst_origin,
            'cookies': source_info['cookies'],
            'region': TEST_REGION,
            'account_id': TEST_ACCOUNT,
            'identity': identity,
            'expected_doc_ids': source_info['doc_ids'],
            'seeded': seeded,
        })
        stop_remove([dst_worker, dst_api, dst_runner])

        # 8. Confirm stopped source volumes and backup tar archives remained byte-identical.
        for vol_key in VOLUMES:
            assert volume_inventory(args.backend_image, src_vols[vol_key]) == src_inventories[vol_key], f'Source mutated: {vol_key}'
            assert tar_inventory(backup_dir / f'{vol_key}.tar') == src_inventories[vol_key], f'Backup mutated: {vol_key}'

        # 9. Verify concurrent fresh API + worker startup on empty volumes with chroma-startup.lock.
        run([
            'docker', 'run', '--rm', '--network=none',
            '--user', '10001:10001', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges:true',
            '--mount', f"type=volume,source={fresh_vols['runner_credentials']},target=/credentials",
            '--entrypoint', 'python', args.runner_image, '-m', 'runner.token',
        ])
        fresh_api = f'{prefix}-fresh-api'
        fresh_worker = f'{prefix}-fresh-worker'
        fresh_origin = f'http://{fresh_api}:8000'
        fresh_mounts = [
            '--mount', f"type=volume,source={fresh_vols['app_data']},target=/app/data",
            '--mount', f"type=volume,source={fresh_vols['chroma_data']},target=/app/chroma_db",
            '--mount', f"type=volume,source={fresh_vols['runner_credentials']},target=/run/credentials,readonly",
        ]
        fresh_sec = [
            '--network', fresh_net,
            '--user', '10001:10001', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges:true',
            '--tmpfs', '/tmp:rw,nosuid,nodev,size=256m,uid=10001,gid=10001',
        ]
        start_container(fresh_api, [*fresh_sec, *app_env(fresh_origin), *fresh_mounts, args.backend_image])
        start_container(fresh_worker, [
            *fresh_sec, *app_env(fresh_origin), *fresh_mounts,
            args.backend_image, 'python', '-m', 'services.job_worker',
        ])
        exec_probe(fresh_api, {'mode': 'wait_ready', 'base_url': 'http://127.0.0.1:8000', 'origin': fresh_origin})
        fresh_summary = exec_probe(fresh_api, {
            'mode': 'fresh_ready',
            'base_url': 'http://127.0.0.1:8000',
            'origin': fresh_origin,
            'username': TEST_USERNAME,
            'password': TEST_PASSWORD,
        })
        stop_remove([fresh_worker, fresh_api])

        summary = {
            'docker_engine': engine_version,
            'job_image': job_image_id,
            'verified_paths_across_5_volumes': total_paths,
            'source_docs': source_info['doc_ids'],
            'restored': restored_summary,
            'fresh_concurrent_startup': fresh_summary,
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
    except Exception:
        failed = True
        raise
    finally:
        if not (failed and args.keep_on_failure):
            stop_remove(reversed(created_containers))
            for net in reversed(created_networks):
                run(['docker', 'network', 'rm', net], check=False)
            for vol in reversed(created_volumes):
                run(['docker', 'volume', 'rm', vol], check=False)
            shutil.rmtree(tmpdir, ignore_errors=True)
        else:
            print(f'Preserved disposable resources for debugging: prefix={prefix} tmpdir={tmpdir}', file=sys.stderr)


if __name__ == '__main__':
    main()
