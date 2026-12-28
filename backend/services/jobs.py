"""Durable single-operator queue. Only registered operations can run; secrets stay in memory."""
import argparse
import asyncio
from contextvars import ContextVar
from datetime import datetime, timezone
from functools import wraps
import inspect
import json
import os
import time
import uuid

from services.action_identity import actor
from services.storage import get_execution_store

active_job = ContextVar('aca_active_job', default=None)
operations = {}
LEASE_SECONDS = 60
TERMINAL = {'complete', 'failed', 'interrupted', 'cancelled', 'reconciliation_required'}
DEFAULT_JOB_RETENTION_DAYS = 7
DEFAULT_MAX_STORED_JOBS = 200
RETENTION_INTERVAL_SECONDS = 3600
PRUNABLE_STATUSES = frozenset({'complete', 'failed', 'cancelled', 'interrupted'})
# Only read-only/advisory operations without an execution_id may have their result
# payloads scrubbed after retention expiry. Action proposals, approvals, applies,
# destroys, and reconciliation-required jobs are permanently preserved.
PRUNABLE_READ_OPERATIONS = frozenset({
    'full_aws_scan',
    'scan_ec2_instances',
    'scan_s3_buckets',
    'scan_iam_users',
    'scan_security_groups_detail',
    'scan_vpc_detail',
    'scan_ebs_volumes',
    'scan_rds_resources',
    'scan_cloudtrail_trails',
    'scan_kms_keys',
    'scan_lambda_functions',
    'scan_eks_clusters',
    'scan_secrets_manager_secrets',
    'scan_guardduty_detectors',
    'scan_sg_usage_tool',
    'run_security_analysis_with_summary',
    'estimate_costs',
    'get_cost_with_summary',
    'get_aws_budgets_status',
    'get_finops_idle_signals',
    'generate_terraform_hcl',
    'generate_terraform_from_request',
    'agent_run',
})


def retention_settings(retention_days=None, max_stored_jobs=None):
    raw_days = os.getenv('ACA_JOB_RETENTION_DAYS', str(DEFAULT_JOB_RETENTION_DAYS)) if retention_days is None else retention_days
    raw_max = os.getenv('ACA_MAX_STORED_JOBS', str(DEFAULT_MAX_STORED_JOBS)) if max_stored_jobs is None else max_stored_jobs
    try:
        days = int(raw_days)
        max_jobs = int(raw_max)
    except (TypeError, ValueError) as exc:
        raise ValueError('ACA_JOB_RETENTION_DAYS and ACA_MAX_STORED_JOBS must be integers') from exc
    if days < 1:
        raise ValueError('ACA_JOB_RETENTION_DAYS must be at least 1')
    if max_jobs < 0:
        raise ValueError('ACA_MAX_STORED_JOBS must be 0 or greater')
    return days, max_jobs


def _is_evidence_job(job, execution_job_ids=()):
    if job.get('status') not in PRUNABLE_STATUSES:
        return True
    if job.get('operation') not in PRUNABLE_READ_OPERATIONS:
        return True
    if job.get('execution_id'):
        return True
    result = job.get('result')
    if isinstance(result, dict) and result.get('execution_id'):
        return True
    if job.get('job_id') in execution_job_ids:
        return True
    return False


def public(job, result=True):
    keys = ('job_id', 'operation', 'status', 'stage', 'created_at', 'updated_at', 'events',
            'aws_identity', 'execution_id', 'error', 'reconciliation', 'result_pruned_at')
    value = {key: job[key] for key in keys if key in job}
    if result and 'result' in job:
        value['result'] = job['result']
        if isinstance(job['result'], dict) and job['result'].get('execution_id'):
            from services.action_service import action_view
            try:
                current = get_execution_store().get(job['result']['execution_id'])
                value['result'] = {**job['result'], **action_view(current)}
            except KeyError:
                pass
        if isinstance(value['result'], dict) and value['result'].get('execution_id') and value['result'].get('key_files'):
            entry = value['result']
            entry['key_files'] = [{**key, 'download_path': f"/terraform/keys/{entry['execution_id']}/{key['name']}"} for key in entry['key_files']]
    return value


def new_job(operation, arguments, identity):
    if arguments.get('api_key'):
        raise ValueError('Background jobs use server model configuration; caller API keys are not accepted')
    arguments = {key: value for key, value in arguments.items() if key != 'api_key'}
    if len(json.dumps(arguments).encode()) > 300 * 1024:
        raise ValueError('Job input exceeds size limit')
    now = time.time()
    return {'job_id': 'job_' + uuid.uuid4().hex, 'operation': operation, 'arguments': arguments,
            'aws_identity': identity, 'actor': dict(actor.get()), 'status': 'queued', 'stage': 'Queued',
            'created_at': now, 'updated_at': now, 'events': [{'at': now, 'stage': 'Queued'}]}


class Jobs:
    def __init__(self, store=None):
        self.store = store or get_execution_store()
        self.store.initialize()

    @staticmethod
    def insert(connection, job):
        connection.execute('INSERT INTO jobs VALUES (?, ?, NULL, NULL, ?)',
                           (job['job_id'], job['status'], json.dumps(job)))

    def worker_heartbeat(self, owner):
        with self.store._connection() as connection:
            connection.execute("INSERT OR REPLACE INTO metadata VALUES ('job_worker_heartbeat', ?)", (str(time.time()),))
            connection.commit()

    def worker_ready(self):
        with self.store._connection() as connection:
            row = connection.execute("SELECT value FROM metadata WHERE key='job_worker_heartbeat'").fetchone()
        return bool(row and 0 <= time.time() - float(row[0]) < LEASE_SECONDS)

    def submit(self, operation, arguments, identity):
        if operation not in operations:
            raise ValueError('Only registered background operations can be submitted')
        job = new_job(operation, arguments, identity)
        # An explicit operation request key provides durable submission idempotency.
        key = arguments.get('idempotency_key')
        from services.action_service import fingerprint
        digest = fingerprint({'operation': operation, 'arguments': arguments, 'identity':
                              {k: identity[k] for k in ('account_id', 'region', 'partition', 'arn')}})
        with self.store._connection() as connection:
            connection.execute('BEGIN IMMEDIATE')
            if key:
                row = connection.execute('SELECT request_hash, job_id FROM job_requests WHERE request_key = ?', ('submit:' + key,)).fetchone()
                if row:
                    if row[0] != digest:
                        raise ValueError('Job idempotency key was used for different content')
                    return public(json.loads(connection.execute('SELECT payload FROM jobs WHERE job_id = ?', (row[1],)).fetchone()[0]))
            self.insert(connection, job)
            if key:
                connection.execute('INSERT INTO job_requests VALUES (?, ?, ?)', ('submit:' + key, digest, job['job_id']))
            connection.commit()
        return public(job)

    def get(self, job_id):
        with self.store._connection() as connection:
            row = connection.execute('SELECT payload FROM jobs WHERE job_id = ?', (job_id,)).fetchone()
        if not row:
            raise KeyError('Job does not exist')
        return json.loads(row[0])

    def list(self, limit=50):
        with self.store._connection() as connection:
            rows = connection.execute('SELECT payload FROM jobs ORDER BY rowid DESC LIMIT ?', (max(1, min(limit, 100)),)).fetchall()
        return [public(json.loads(row[0]), result=False) for row in rows]

    @staticmethod
    def save(connection, job, owner=None, lease=None):
        connection.execute('UPDATE jobs SET status=?, owner=?, lease_until=?, payload=? WHERE job_id=?',
                           (job['status'], owner, lease, json.dumps(job), job['job_id']))

    def recover(self, now=None):
        now = time.time() if now is None else now
        with self.store._connection() as connection:
            connection.execute('BEGIN IMMEDIATE')
            rows = connection.execute("SELECT payload FROM jobs WHERE status='running' AND lease_until < ?", (now,)).fetchall()
            for row in rows:
                job = json.loads(row[0])
                mutation = job['operation'] == '_approved_action'
                job.update(status='reconciliation_required' if mutation else 'interrupted',
                           stage='Interrupted; review required', updated_at=now,
                           error='Worker heartbeat expired. This job will not automatically retry.')
                execution_id = job.get('execution_id')
                if execution_id:
                    row = connection.execute('SELECT payload FROM executions WHERE execution_id=?', (execution_id,)).fetchone()
                    entry = json.loads(row[0]) if row else None
                    if entry and entry['status'] in ('complete', 'invalidated', 'rejected', 'awaiting_approval', 'plan_failed'):
                        from services.action_service import action_view
                        # The action transaction committed before the worker lost its response.
                        job.update(status='complete', stage='Recovered saved action result', result=action_view(entry), error=None)
                    elif entry and mutation and entry['status'] == 'applying':
                        entry.update(status='uncertain', error='Worker interrupted; reconcile before any further action')
                        self.store._save_action(connection, entry, 'applying')
                job['events'] = (job['events'] + [{'at': now, 'stage': job['stage']}])[-100:]
                self.save(connection, job)
                # Do not release plan/action locks: the previous process or runner may still be active.
            connection.commit()

    def claim(self, owner, now=None):
        now = time.time() if now is None else now
        with self.store._connection() as connection:
            connection.execute('BEGIN IMMEDIATE')
            row = connection.execute("SELECT payload FROM jobs WHERE status='queued' ORDER BY rowid LIMIT 1").fetchone()
            if not row:
                return None
            job = json.loads(row[0])
            job.update(status='running', stage='Verifying AWS connection', updated_at=now)
            self.save(connection, job, owner, now + LEASE_SECONDS)
            connection.commit()
        return job

    def touch(self, job_id, owner, stage=None, execution_id=None):
        now = time.time()
        with self.store._connection() as connection:
            connection.execute('BEGIN IMMEDIATE')
            row = connection.execute("SELECT payload FROM jobs WHERE job_id=? AND status='running' AND owner=? AND lease_until>=?",
                                     (job_id, owner, now)).fetchone()
            if not row:
                raise RuntimeError('Job lease was lost; dispatch is blocked')
            job = json.loads(row[0])
            job['updated_at'] = now
            if execution_id:
                job['execution_id'] = execution_id
            if stage and job['stage'] != stage:
                job['stage'] = stage
                job['events'] = (job['events'] + [{'at': now, 'stage': stage}])[-100:]
            self.save(connection, job, owner, now + LEASE_SECONDS)
            connection.commit()

    def finish(self, job_id, owner, result=None, error=None):
        now = time.time()
        with self.store._connection() as connection:
            connection.execute('BEGIN IMMEDIATE')
            row = connection.execute("SELECT payload FROM jobs WHERE job_id=? AND status='running' AND owner=? AND lease_until>=?", (job_id, owner, now)).fetchone()
            if not row:
                return  # A fenced worker cannot overwrite recovery decisions.
            job = json.loads(row[0])
            action_status = (result or {}).get('status') if isinstance(result, dict) else None
            job.update(status='reconciliation_required' if action_status in ('uncertain', 'failed') and job['operation'] == '_approved_action' else 'failed' if error else 'complete',
                       stage='Finished' if not error else 'Failed', updated_at=now)
            if error:
                job['error'] = error
            else:
                job['result'] = result
                if isinstance(result, dict) and result.get('execution_id'):
                    job['execution_id'] = result['execution_id']
            job['events'] = (job['events'] + [{'at': now, 'stage': job['stage']}])[-100:]
            self.save(connection, job)
            connection.commit()

    def cancel(self, job_id):
        with self.store._connection() as connection:
            connection.execute('BEGIN IMMEDIATE')
            row = connection.execute('SELECT payload FROM jobs WHERE job_id=?', (job_id,)).fetchone()
            if not row:
                raise KeyError('Job does not exist')
            job = json.loads(row[0])
            if job['status'] != 'queued':
                raise ValueError('Only queued work can be cancelled; dispatched changes cannot be undone by cancellation')
            if job['operation'] == '_approved_action':
                from services.rbac import AuthorizationError, require_role
                try:
                    require_role('approver', resource=f'cancel_approved_job:{job_id}')
                except AuthorizationError:
                    connection.rollback()
                    require_role('approver', resource=f'cancel_approved_job:{job_id}', store=self.store)
                entry = json.loads(connection.execute('SELECT payload FROM executions WHERE execution_id=?', (job['execution_id'],)).fetchone()[0])
                if entry['status'] != 'applying' or entry.get('job_id') != job_id:
                    raise ValueError('Action no longer belongs to this queued job')
                entry.update(status='rejected', error='Approved job cancelled before worker claim; no mutation was dispatched')
                self.store._save_action(connection, entry, 'applying')
                connection.execute('DELETE FROM action_locks WHERE execution_id=?', (entry['execution_id'],))
            job.update(status='cancelled', stage='Cancelled before start', updated_at=time.time())
            self.save(connection, job)
            connection.commit()
        return public(job)

    def prune_results(self, *, retention_days=None, max_stored_jobs=None, now=None, dry_run=False):
        """Scrub expired read-only job result blobs while preserving all action evidence."""
        days, max_jobs = retention_settings(retention_days, max_stored_jobs)
        now = time.time() if now is None else float(now)
        cutoff = now - days * 86400
        pruned_iso = datetime.fromtimestamp(now, timezone.utc).isoformat()
        pruned_results = 0
        kept_read_results = 0
        preserved_evidence_jobs = 0
        already_pruned = 0

        with self.store._connection() as connection:
            connection.execute('BEGIN IMMEDIATE')
            execution_job_ids = set()
            for (exec_payload,) in connection.execute('SELECT payload FROM executions').fetchall():
                try:
                    entry = json.loads(exec_payload)
                except ValueError:
                    continue
                if isinstance(entry, dict) and entry.get('job_id'):
                    execution_job_ids.add(entry['job_id'])

            rows = connection.execute('SELECT job_id, payload FROM jobs ORDER BY rowid DESC').fetchall()
            for job_id, payload in rows:
                job = json.loads(payload)
                if _is_evidence_job(job, execution_job_ids):
                    preserved_evidence_jobs += 1
                    continue
                if job.get('result_pruned_at') or 'result' not in job:
                    already_pruned += 1
                    continue
                updated_at = float(job.get('updated_at') or job.get('created_at') or 0)
                expired = updated_at <= cutoff
                over_limit = kept_read_results >= max_jobs
                if expired or over_limit:
                    pruned_results += 1
                    if not dry_run:
                        job['result'] = {
                            'pruned': True,
                            'pruned_at': pruned_iso,
                            'reason': 'retention_policy',
                        }
                        job['result_pruned_at'] = pruned_iso
                        connection.execute('UPDATE jobs SET payload=? WHERE job_id=?', (json.dumps(job), job_id))
                else:
                    kept_read_results += 1

            if dry_run:
                expired_sessions = connection.execute(
                    'SELECT COUNT(*) FROM sessions WHERE expires <= ?', (now,)
                ).fetchone()[0]
                expired_attempts = connection.execute(
                    'SELECT COUNT(*) FROM login_attempts WHERE window_start <= ?', (now - 300,)
                ).fetchone()[0]
                connection.rollback()
            else:
                expired_sessions = connection.execute(
                    'DELETE FROM sessions WHERE expires <= ?', (now,)
                ).rowcount
                connection.execute('DELETE FROM oidc_states WHERE expires <= ?', (now,))
                expired_attempts = connection.execute(
                    'DELETE FROM login_attempts WHERE window_start <= ?', (now - 300,)
                ).rowcount
                connection.execute(
                    "INSERT OR REPLACE INTO metadata VALUES ('last_retention_prune_at', ?)",
                    (str(now),),
                )
                connection.commit()

        return {
            'pruned_results': pruned_results,
            'kept_read_results': kept_read_results,
            'preserved_evidence_jobs': preserved_evidence_jobs,
            'already_pruned': already_pruned,
            'expired_sessions_deleted': expired_sessions,
            'expired_login_attempts_deleted': expired_attempts,
            'retention_days': days,
            'max_stored_jobs': max_jobs,
            'dry_run': bool(dry_run),
        }

    def maybe_prune_results(self, now=None, interval_seconds=RETENTION_INTERVAL_SECONDS):
        now = time.time() if now is None else float(now)
        with self.store._connection() as connection:
            row = connection.execute(
                "SELECT value FROM metadata WHERE key='last_retention_prune_at'"
            ).fetchone()
        if row is not None:
            try:
                if now - float(row[0]) < interval_seconds:
                    return None
            except ValueError:
                pass
        return self.prune_results(now=now)


def progress(stage, execution_id=None):
    current = active_job.get()
    if current is not None:
        current(stage, execution_id)


def durable(function):
    """Placed inside aws_operation: submission and worker execution both verify identity."""
    operations[function.__name__] = function
    signature = inspect.signature(function)

    def submit(args, kwargs):
        from services.aws_connection import get_connection
        bound = signature.bind(*args, **kwargs)
        bound.apply_defaults()
        return Jobs().submit(function.__name__, dict(bound.arguments), get_connection().identity)

    if inspect.iscoroutinefunction(function):
        @wraps(function)
        async def asynchronous(*args, **kwargs):
            if active_job.get() is not None:
                return await function(*args, **kwargs)
            return await asyncio.to_thread(submit, args, kwargs)
        return asynchronous
    @wraps(function)
    def synchronous(*args, **kwargs):
        return function(*args, **kwargs) if active_job.get() is not None else submit(args, kwargs)
    return synchronous


def main(argv=None):
    parser = argparse.ArgumentParser(description='Durable background job maintenance')
    sub = parser.add_subparsers(dest='command', required=True)
    prune_cmd = sub.add_parser('prune', help='Scrub expired read-only job results while preserving action evidence')
    prune_cmd.add_argument('--days', type=int, default=None, help='Override ACA_JOB_RETENTION_DAYS')
    prune_cmd.add_argument('--max-jobs', type=int, default=None, help='Override ACA_MAX_STORED_JOBS')
    prune_cmd.add_argument('--dry-run', action='store_true', help='Report eligible records without modifying SQLite')
    args = parser.parse_args(argv)

    from dotenv import load_dotenv
    from services.logging_config import configure_logging

    load_dotenv()
    configure_logging()
    summary = Jobs().prune_results(
        retention_days=args.days,
        max_stored_jobs=args.max_jobs,
        dry_run=args.dry_run,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
