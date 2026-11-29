"""Disposable browser rehearsal stack; test-only credentials and external fakes."""
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import tempfile

from services.auth import password_hash
from test_process_recovery import Runtime, VOLUMES, PASSWORD, eventually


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
