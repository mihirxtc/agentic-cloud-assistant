"""Disposable browser rehearsal stack; test-only credentials and external fakes."""
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import tempfile

from services.auth import password_hash
from services.storage import ExecutionStore
from test_process_recovery import Runtime, VOLUMES, PASSWORD, eventually


def _seed_posture_snapshots(root: Path) -> None:
    """Seed deterministic offline scan snapshots for browser posture-trend E2E checks."""
    store = ExecutionStore(root / 'app_data', root / 'absent-legacy.json')
    store.initialize()

    def _services(*, ssh_open: bool = False, kms_error: bool = False) -> dict:
        return {
            'ec2': {'status': 'ok', 'instances': [], 'count': 0},
            's3': {'status': 'ok', 'buckets': [{'name': 'rehearsal-bkt', 'is_public': False}], 'count': 1},
            'iam': {
                'status': 'ok',
                'users': [{'username': 'operator', 'has_mfa': True, 'last_login': '2026-12-20T00:00:00+00:00', 'access_keys': []}],
                'user_count': 1,
                'root_mfa_enabled': True,
                'password_policy': {
                    'exists': True, 'minimum_password_length': 14,
                    'require_uppercase_characters': True, 'require_lowercase_characters': True,
                    'require_numbers': True, 'require_symbols': True,
                },
            },
            'security_groups': {
                'status': 'ok',
                'security_groups': [{
                    'id': 'sg-rehearsal',
                    'name': 'rehearsal-sg',
                    'open_to_internet': (
                        [{'port': 22, 'to_port': 22, 'protocol': 'tcp', 'sources': ['0.0.0.0/0']}]
                        if ssh_open else []
                    ),
                }],
                'count': 1,
            },
            'vpc': {'status': 'ok', 'vpcs': [{'id': 'vpc-rehearsal', 'is_default': False}], 'count': 1},
            'ebs': {'status': 'ok', 'volumes': [{'id': 'vol-rehearsal', 'encrypted': True}], 'count': 1},
            'rds': {'status': 'ok', 'instances': [{'id': 'db-rehearsal', 'publicly_accessible': False}], 'snapshots': [], 'cluster_snapshots': [], 'count': 1},
            'cloudtrail': {
                'status': 'ok', 'trails': [{'name': 'org-trail', 'is_multi_region': True, 'is_logging': True}],
                'count': 1, 'has_active_multi_region_trail': True, 'has_active_management_event_trail': True,
            },
            'kms': (
                {'status': 'error', 'error': 'AccessDenied'}
                if kms_error
                else {'status': 'ok', 'keys': [{'id': '12345678-1234-1234-1234-1234567890ab', 'rotation_applicable': True, 'key_rotation_enabled': True}], 'count': 1}
            ),
            'lambda': {'status': 'ok', 'functions': [{'name': 'fn-rehearsal', 'package_type': 'Zip', 'runtime': 'python3.12', 'has_public_policy': False}], 'count': 1},
            'eks': {'status': 'ok', 'clusters': [{'name': 'eks-rehearsal', 'public_endpoint_unrestricted': False}], 'count': 1},
        }

    def _ident(region: str) -> dict:
        return {
            'account_id': '111111111111',
            'region': region,
            'partition': 'aws',
            'arn': 'arn:aws:iam::111111111111:user/process-test',
            'verified_at': '2026-12-23T12:00:00+00:00',
        }

    store.record_scan(_ident('eu-west-1'), _services(ssh_open=True))
    store.record_scan(_ident('eu-west-1'), _services(ssh_open=False))
    store.record_scan(_ident('us-east-1'), _services(kms_error=True))


def main():
    port = int(os.environ.get('ACA_BROWSER_PORT', '4173'))
    assert 1024 <= port <= 65535
    origin = f'http://127.0.0.1:{port}'

    def stop(*_):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    frontend = None
    with tempfile.TemporaryDirectory(prefix='aca-browser-') as temporary:
        root = Path(temporary) / 'runtime'
        root.mkdir()
        (root / 'test-only').write_text('offline-rehearsal')
        for volume in VOLUMES:
            (root / volume).mkdir(mode=0o700)
        env = Runtime(root, password_hash(PASSWORD), browser_origin=origin)
        try:
            env.start('api')
            env.login()
            planned = []
            for key in ('browser-review', 'browser-recovery'):
                planned.append(env.tool('run_terraform_plan_mcp', hcl_config='provider "aws" {}',
                                        aws_region='eu-west-1', idempotency_key=key))
            planner = env.start('worker')
            proposals = [env.wait_job(job['job_id'])['result'] for job in planned]
            env.stop(planner)
            approved = env.approve(proposals[1])
            worker = env.start('worker', hold=True)
            eventually(lambda: (root / 'runner_control/response-held').exists(), [worker])
            env.stop(worker, kill=True)
            with sqlite3.connect(root / 'app_data/aca.sqlite3') as db:
                db.execute('UPDATE jobs SET lease_until=0 WHERE job_id=?', (approved['job_id'],))
            env.start('worker')
            env.wait_job(approved['job_id'], 'reconciliation_required')
            _seed_posture_snapshots(root)
            # Vite only proxies to this disposable API, never operator services.
            frontend_env = {key: os.environ[key] for key in ('PATH', 'LANG') if key in os.environ}
            frontend_env['ACA_DEV_API_PORT'] = str(env.client.base_url.port)
            frontend = subprocess.Popen(['npm', 'run', 'dev', '--', '--host', '127.0.0.1',
                                         '--port', str(port), '--strictPort'],
                                        cwd=Path(__file__).resolve().parents[2] / 'frontend',
                                        env=frontend_env, start_new_session=True)
            print('Offline browser rehearsal ready', flush=True)
            while True:
                try:
                    result = frontend.wait(timeout=1)
                    raise RuntimeError(f'Browser rehearsal frontend exited ({result})')
                except subprocess.TimeoutExpired:
                    assert env.api.poll() is None, 'Browser rehearsal API stopped'
        finally:
            if frontend and frontend.poll() is None:
                os.killpg(frontend.pid, signal.SIGTERM)
                try:
                    frontend.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(frontend.pid, signal.SIGKILL)
                    frontend.wait(timeout=5)
            env.stop_all()


if __name__ == '__main__':
    main()
