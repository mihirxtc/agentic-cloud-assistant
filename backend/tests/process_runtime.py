"""Test-only subprocess entrypoint. Never use this adapter to serve operator data.

Runs the production HTTP app or worker with fake AWS identity, knowledge storage
and a file-backed fake runner. Refuses non-loopback outbound socket connections
and disables dotenv loading before importing application modules.
"""
import json
import os
from pathlib import Path
import socket
import sys
import time
from types import ModuleType
from unittest.mock import Mock

import dotenv

from runner.protocol import validate_request
from runner_test_support import FakeRunner


class PersistentFakeRunner(FakeRunner):
    def __init__(self, root):
        self.base = Path(root)
        self.root = self.base / 'terraform_workdirs'
        self.control = self.base / 'runner_control'
        self.ledger_path = self.control / 'fake-ledger.json'
        self.ledger = json.loads(self.ledger_path.read_text()) if self.ledger_path.exists() else {}
        self.plans = {tuple(key.split('/')): value for key, value in self.ledger.get('plans', {}).items()}
        self.calls = []
        self.run = Mock(side_effect=self.execute)

    def execute(self, command, **kwargs):
        if command[1] == 'apply':
            # Count every dispatch, including accidental replay after restart.
            with (self.control / 'dispatches.jsonl').open('a') as output:
                output.write(json.dumps({'workspace': kwargs['cwd'].name}) + '\n')
                output.flush()
                os.fsync(output.fileno())
            (kwargs['cwd'] / 'terraform.tfstate').write_text('{"fake": true}')
        return super().execute(command, **kwargs)

    def request(self, body):
        validate_request(body)
        key = body.get('workspace_id', '') + '/' + body.get('plan_file', 'tfplan')
        if body['operation'] == 'outcome':
            outcome = self.ledger.get('outcomes', {}).get(key)
            return {'dispatched': outcome is not None, 'outcome': outcome}
        result = super().request(body)
        self.ledger['plans'] = {'/'.join(key): value for key, value in self.plans.items()}
        if body['operation'] == 'apply':
            self.ledger.setdefault('outcomes', {})[key] = {'status': 'complete', 'result': result}
        temporary = self.ledger_path.with_suffix('.tmp')
        with temporary.open('w') as output:
            json.dump(self.ledger, output)
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(self.ledger_path)
        if body['operation'] == 'apply' and os.environ.get('ACA_TEST_HOLD_RESPONSE') == '1':
            # Simulate a completed remote apply whose response has not reached
            # the worker. The parent kills this worker only after this marker.
            (self.control / 'response-held').touch()
            while True:
                time.sleep(.05)
        return result


def configure():
    root = Path(os.environ['ACA_TEST_ROOT']).resolve()
    assert root.is_dir() and (root / 'test-only').read_text() == 'offline-rehearsal'
    dotenv.load_dotenv = lambda *args, **kwargs: False
    original_connect = socket.socket.connect

    def loopback_only(sock, address):
        if sock.family in (socket.AF_INET, socket.AF_INET6) and address[0] not in ('127.0.0.1', '::1'):
            raise AssertionError('Process acceptance tests prohibit external connections')
        return original_connect(sock, address)

    socket.socket.connect = loopback_only
    os.environ['ACA_DATA_DIR'] = str(root / 'app_data')
    os.environ['CHROMA_DB_PATH'] = str(root / 'chroma_data')
    os.environ['ACA_LEGACY_EXECUTION_LOG'] = str(root / 'absent-legacy.json')
    os.environ['ACA_LEGACY_CHROMA_PATH'] = str(root / 'absent-legacy-chroma')
    kb = Mock()
    kb.storage_path = root / 'chroma_data'
    kb.get_document_count.return_value = 1
    kb_module = ModuleType('rag.knowledge_base')
    kb_module.knowledge_base = kb
    rag_module = ModuleType('rag.rag_service')
    rag_module.query_knowledge_base = Mock(side_effect=AssertionError('No models in process rehearsal'))
    sys.modules['rag.knowledge_base'] = kb_module
    sys.modules['rag.rag_service'] = rag_module

    from services import aws_connection as aws, runner_client
    session = Mock()
    session.client.side_effect = AssertionError('No AWS SDK calls in process rehearsal')
    connection = aws.AWSConnection('111111111111', 'eu-west-1',
                                   'arn:aws:iam::111111111111:user/process-test', 'aws', 'now',
                                   session, 'fake-process-access', 'fake-process-secret')
    aws.verify_connection = lambda region='': connection
    runner_client.RunnerClient.request = lambda self, body: PersistentFakeRunner(root).request(body)


if __name__ == '__main__':
    configure()
    if sys.argv[1] == 'api':
        from http_app import create_app
        import uvicorn
        uvicorn.run(create_app(), fd=int(sys.argv[2]), log_level='warning', access_log=False)
    elif sys.argv[1] == 'worker':
        from services.job_worker import main
        main()
    else:
        raise SystemExit('Expected api or worker')
