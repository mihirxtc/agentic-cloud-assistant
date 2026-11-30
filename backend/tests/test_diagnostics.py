"""Worker failures are attributable without logging SDK/model secrets."""
import logging
import sqlite3

import pytest
from botocore.exceptions import ClientError

from services.aws_connection import AWSIdentityError
from services.diagnostics import worker_failure, worker_outcome


@pytest.mark.parametrize('error,category', [
    (AWSIdentityError('private-value'), 'aws_identity'),
    (ClientError({'Error': {'Code': 'private-code', 'Message': 'private-value'}}, 'private-operation'), 'aws_api'),
    (TimeoutError('private-value'), 'timeout'),
    (sqlite3.OperationalError('private-value'), 'storage'),
    (ValueError('private-value'), 'validation'),
    (RuntimeError('private-value'), 'internal'),
])
def test_diagnostics_never_format_exception_or_payload(error, category, caplog):
    job = {'job_id': 'job-test', 'execution_id': 'exec-test', 'operation': 'full_aws_scan',
           'arguments': {'api_key': 'private-value'}, 'result': 'private-value',
           'actor': {'operator': 'private-value'}}
    with caplog.at_level(logging.WARNING, logger='services.diagnostics'):
        worker_failure(job, error)
    record = caplog.records[-1]
    assert record.job_id == 'job-test' and record.execution_id == 'exec-test'
    assert record.operation == 'full_aws_scan' and record.failure_category == category
    assert 'private-' not in caplog.text
    assert 'private-' not in repr(record.__dict__)
    assert record.exc_info is None and record.stack_info is None


def test_structured_result_status_does_not_interrupt_job_completion(caplog):
    worker_outcome({'job_id': 'job-test', 'operation': 'full_aws_scan'},
                   {'status': {'detail': 'private-value'}})
    assert not caplog.records
