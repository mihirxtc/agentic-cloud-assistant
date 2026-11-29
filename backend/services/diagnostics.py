"""Bounded worker diagnostics: identifiers and categories, never exception text."""
import logging
import sqlite3

from botocore.exceptions import ClientError

from services.aws_connection import AWSIdentityError

logger = logging.getLogger(__name__)


def failure_category(error):
    if isinstance(error, AWSIdentityError):
        return 'aws_identity'
    if isinstance(error, ClientError):
        return 'aws_api'
    if isinstance(error, TimeoutError):
        return 'timeout'
    if isinstance(error, sqlite3.Error):
        return 'storage'
    if isinstance(error, ValueError):
        return 'validation'
    return 'internal'


def worker_failure(job, error, *, phase='operation'):
    _log(job, phase, failure_category(error))


def worker_outcome(job, result):
    if not isinstance(result, dict) or not isinstance(result.get('status'), str):
        return
    category = {'uncertain': 'outcome_uncertain', 'failed': 'operation_failed',
                'error': 'operation_failed', 'invalidated': 'review_invalidated'}.get(result.get('status'))
    if category:
        _log(job, 'outcome', category)


def _log(job, phase, category):
    # Do not log error.__str__, repr, traceback, SDK response, arguments, actor,
    # credentials or result. Category values come exclusively from this module.
    logger.warning(
        'worker_failure job_id=%s execution_id=%s operation=%s phase=%s category=%s',
        job['job_id'], job.get('execution_id', '-'), job['operation'], phase,
        category,
        extra={'job_id': job['job_id'], 'execution_id': job.get('execution_id'),
               'operation': job['operation'], 'phase': phase,
               'failure_category': category},
    )
