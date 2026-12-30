"""Read-only outcome inspection and explicit, evidence-bound completion recovery."""
import json
import time

from services.action_service import fingerprint, action_view
from services.aws_connection import require_record_connection
from services.jobs import Jobs
from services.storage import get_execution_store


def inspect_action(execution_id):
    store = get_execution_store()
    entry = store.get(execution_id)
    connection = require_record_connection(execution_id)
    if entry.get('status') not in ('uncertain', 'failed', 'applying'):
        raise ValueError('Only interrupted or unresolved mutations need reconciliation')
    evidence = {'execution_id': execution_id, 'aws_identity': entry['aws_identity'],
                'approval_digest': entry.get('approval_digest'), 'recoverable': False}
    try:
        if entry.get('action_type') in ('sg_revoke', 'sg_restrict'):
            current = connection.client('ec2', region_name=connection.region).describe_security_groups(GroupIds=[entry['sg_id']])
            # This is evidence for operator review, not proof that an old SDK call has stopped.
            extra_evidence = {'authorize_permissions': entry.get('authorize_permissions')} if entry.get('action_type') == 'sg_restrict' else {}
            evidence.update(current_permissions=current['SecurityGroups'][0]['IpPermissions'],
                            reviewed_permissions=entry['permissions'],
                            **extra_evidence,
                            message='Inspect these permissions and stop the original worker before offline recovery. An absent rule alone cannot establish the original call has terminated; the lock is retained.')
        elif entry.get('action_type') == 'kms_enable_rotation':
            rot = connection.client('kms', region_name=connection.region).get_key_rotation_status(KeyId=entry['key_id'])
            evidence.update(
                key_id=entry['key_id'],
                key_rotation_enabled=bool(rot.get('KeyRotationEnabled')),
                message='Inspect current KMS rotation state and stop the original worker before offline recovery; the lock is retained.',
            )
        elif entry.get('action_type') == 'ebs_default_encryption':
            status = connection.client('ec2', region_name=connection.region).get_ebs_encryption_by_default()
            evidence.update(
                ebs_encryption_by_default=bool(status.get('EbsEncryptionByDefault')),
                message='Inspect current regional EBS default encryption state and stop the original worker before offline recovery; the lock is retained.',
            )
        elif entry.get('action_type') == 'rds_snapshot_private':
            rds = connection.client('rds', region_name=connection.region)
            if entry.get('snapshot_type') == 'cluster':
                attrs = rds.describe_db_cluster_snapshot_attributes(DBClusterSnapshotIdentifier=entry['snapshot_id'])
                attr_list = (attrs.get('DBClusterSnapshotAttributesResult') or {}).get('DBClusterSnapshotAttributes') or []
            else:
                attrs = rds.describe_db_snapshot_attributes(DBSnapshotIdentifier=entry['snapshot_id'])
                attr_list = (attrs.get('DBSnapshotAttributesResult') or {}).get('DBSnapshotAttributes') or []
            restore_values = sorted({
                val for a in attr_list if isinstance(a, dict) and a.get('AttributeName') == 'restore'
                for val in (a.get('AttributeValues') or [])
            })
            evidence.update(
                snapshot_id=entry['snapshot_id'],
                snapshot_type=entry.get('snapshot_type', 'db'),
                current_restore_values=restore_values,
                message='Inspect current snapshot restore attributes and stop the original worker before offline recovery; the lock is retained.',
            )
        elif entry.get('action_type') == 'lambda_revoke_public':
            from services import aws_scanner as scanner
            lam = connection.client('lambda', region_name=connection.region)
            try:
                pol = lam.get_policy(FunctionName=entry['function_name'])
                pub = scanner._lambda_policy_public_statements(pol.get('Policy'))
            except Exception as err:
                from botocore.exceptions import ClientError
                if isinstance(err, ClientError) and err.response.get('Error', {}).get('Code') == 'ResourceNotFoundException':
                    pub = []
                else:
                    raise
            evidence.update(
                function_name=entry['function_name'],
                remaining_public_sids=sorted(s.get('sid', '') for s in pub if isinstance(s, dict)),
                message='Inspect current Lambda resource policy and stop the original worker before offline recovery; the lock is retained.',
            )
        elif entry.get('action_type') == 'eks_restrict_endpoint':
            cluster = connection.client('eks', region_name=connection.region).describe_cluster(name=entry['cluster_name']).get('cluster') or {}
            vpc_cfg = cluster.get('resourcesVpcConfig') or {}
            update_evidence = {}
            update_id = str(entry.get('eks_update_id') or '').strip()
            if update_id:
                try:
                    update = connection.client('eks', region_name=connection.region).describe_update(
                        name=entry['cluster_name'], updateId=update_id
                    ).get('update') or {}
                    update_evidence = {
                        'eks_update_id': update_id,
                        'eks_update_status': update.get('status'),
                    }
                except Exception:
                    update_evidence = {'eks_update_id': update_id, 'eks_update_status': None}
            evidence.update(
                cluster_name=entry['cluster_name'],
                cluster_status=cluster.get('status'),
                endpoint_public_access=vpc_cfg.get('endpointPublicAccess'),
                endpoint_private_access=vpc_cfg.get('endpointPrivateAccess'),
                current_public_access_cidrs=vpc_cfg.get('publicAccessCidrs'),
                reviewed_endpoint_private_access=entry.get('endpoint_private_access'),
                **update_evidence,
                message='Inspect current EKS cluster endpoint configuration and any in-progress UpdateClusterConfig operation; stop the original worker before offline recovery. The lock is retained.',
            )
        elif entry.get('action_type') == 'iam_password_policy':
            from services import aws_scanner as scanner
            policy_data, _ = scanner._fetch_iam_password_policy(connection.client('iam'))
            evidence.update(
                current_password_policy=policy_data,
                message='Inspect current IAM account password policy and stop the original worker before offline recovery; the lock is retained.',
            )
        elif entry.get('action_type') == 'iam_deactivate_key':
            from services import aws_scanner as scanner
            keys, _ = scanner._pages(connection.client('iam'), 'list_access_keys', 'AccessKeyMetadata', UserName=entry['username'])
            matched = next((k for k in keys if k.get('AccessKeyId') == entry.get('access_key_id')), None)
            evidence.update(
                username=entry['username'],
                masked_key_id=entry.get('masked_key_id'),
                current_key_status=matched.get('Status') if isinstance(matched, dict) else 'NotFound',
                message='Inspect current IAM access key status and stop the original worker before offline recovery; the lock is retained.',
            )
        else:
            from services import runner_client
            outcome = runner_client.operation('outcome', entry['workspace_id'], aws_identity=entry['aws_identity'], plan_file=entry['plan_file'])
            value = outcome.get('outcome') or {}
            complete = outcome.get('dispatched') is True and value.get('status') == 'complete' and value.get('result', {}).get('success') is True
            evidence.update(runner=outcome, recoverable=complete,
                            message='Runner has a durable successful outcome. Review and confirm to restore completion.' if complete else
                            'No durable successful outcome. Keep the target locked; inspect the runner and AWS state. Do not replay the saved plan.')
    except Exception:
        evidence['message'] = 'Outcome evidence unavailable or runner still active. Keep the target locked and inspect deployment state.'
    evidence['evidence_digest'] = fingerprint(evidence)
    return evidence


def reconcile(execution_id, evidence_digest):
    evidence = inspect_action(execution_id)
    if not evidence_digest or evidence['evidence_digest'] != evidence_digest:
        raise ValueError('Evidence changed; inspect and review it again')
    if not evidence['recoverable']:
        raise ValueError('Evidence cannot establish successful completion; target remains locked')
    store = get_execution_store()
    with store._connection() as connection:
        connection.execute('BEGIN IMMEDIATE')
        entry = json.loads(connection.execute('SELECT payload FROM executions WHERE execution_id=?', (execution_id,)).fetchone()[0])
        if entry['status'] not in ('uncertain', 'failed', 'applying'):
            raise ValueError('Action was already reconciled or no longer needs recovery')
        job_id = entry.get('job_id')
        job = None
        if job_id:
            job = json.loads(connection.execute('SELECT payload FROM jobs WHERE job_id=?', (job_id,)).fetchone()[0])
            if job['status'] in ('queued', 'running'):
                raise ValueError('Execution job is still active; wait for completion or expired-claim recovery')
        old_status = entry['status']
        result = {k: v for k, v in evidence['runner']['outcome']['result'].items() if k not in ('success', 'owned')}
        entry.update(result, status='complete', error=None, reconciled_at=time.time(), reconciliation_digest=evidence_digest)
        store._save_action(connection, entry, old_status)
        connection.execute('DELETE FROM action_locks WHERE execution_id=?', (execution_id,))
        if job:
            now = time.time()
            job.update(status='complete', stage='Completion reconciled', updated_at=now, error=None,
                       result=action_view(entry), reconciliation={'digest': evidence_digest})
            job['events'] = (job.get('events', []) + [{'at': now, 'stage': job['stage']}])[-100:]
            Jobs.save(connection, job)
        connection.commit()
    return action_view(entry)
