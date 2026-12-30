"""Review-bound proposals and a single claimed execution path for mutations."""
from contextvars import ContextVar
from datetime import datetime, timezone
import hashlib
import json
import re
import time

from services.aws_connection import get_connection, require_record_connection, require_scan_connection
from services.storage import get_execution_store
from services.security_analyzer import port_exposed

claimed_action = ContextVar('aca_claimed_action', default=None)
DIRECT_ACTION_TYPES = (
    'sg_revoke',
    'sg_restrict',
    'kms_enable_rotation',
    'ebs_default_encryption',
    'rds_snapshot_private',
    'lambda_revoke_public',
    'eks_restrict_endpoint',
    'iam_password_policy',
    'iam_deactivate_key',
)
# EKS UpdateClusterConfig is asynchronous and commonly stays UPDATING for several minutes.
EKS_UPDATE_TIMEOUT_SECONDS = 12 * 60
EKS_UPDATE_POLL_INTERVAL_SECONDS = 5


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _identity():
    value = get_connection().identity
    return {key: value[key] for key in ('account_id', 'region', 'partition', 'arn')}


def _key(value, prefix):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]{8,128}', value):
        raise ValueError('Supply an idempotency key of 8–128 letters, digits, hyphens or underscores')
    return prefix + value


def action_view(entry):
    return {
        key: value for key, value in entry.items()
        if key not in ('manifest', 'permissions', 'authorize_permissions', 'access_key_id', 'decision_key', 'lock_key')
    }


def manifest(entry):
    from services import runner_client
    if entry.get('runner_contract') != 1:
        raise ValueError('Legacy plan has no isolated-runner evidence; create a new proposal')
    result = runner_client.operation('manifest', entry['workspace_id'], plan_file=entry['plan_file'])
    from runner.protocol import validate_manifest
    return validate_manifest(result.get('manifest'), entry['plan_file'])



def seal(entry):
    content = {key: entry.get(key) for key in ('action_type', 'workspace_id', 'plan_file', 'manifest',
                                               'permissions', 'sg_id', 'port', 'aws_identity', 'plan_output', 'runner_contract')}
    if entry.get('action_type') == 'sg_restrict' or entry.get('authorize_permissions') is not None:
        content['authorize_permissions'] = entry.get('authorize_permissions')
    if entry.get('action_type') == 'kms_enable_rotation':
        content['key_id'] = entry.get('key_id')
        content['key_arn'] = entry.get('key_arn')
    elif entry.get('action_type') == 'rds_snapshot_private':
        content['snapshot_id'] = entry.get('snapshot_id')
        content['snapshot_type'] = entry.get('snapshot_type')
        content['restore_values'] = entry.get('restore_values')
    elif entry.get('action_type') == 'lambda_revoke_public':
        content['function_name'] = entry.get('function_name')
        content['statement_ids'] = entry.get('statement_ids')
        content['policy_revision_id'] = entry.get('policy_revision_id')
    elif entry.get('action_type') == 'eks_restrict_endpoint':
        content['cluster_name'] = entry.get('cluster_name')
        content['current_public_cidrs'] = entry.get('current_public_cidrs')
        content['admin_cidrs'] = entry.get('admin_cidrs')
        content['endpoint_private_access'] = entry.get('endpoint_private_access')
    elif entry.get('action_type') == 'iam_password_policy':
        content['current_policy'] = entry.get('current_policy')
        content['target_policy'] = entry.get('target_policy')
    elif entry.get('action_type') == 'iam_deactivate_key':
        content['username'] = entry.get('username')
        content['masked_key_id'] = entry.get('masked_key_id')
        content['access_key_id_digest'] = entry.get('access_key_id_digest')
        content['last_used'] = entry.get('last_used')
    return fingerprint(content)


def _target_fields(*, finding_id='', resource_id='', resource_type='', rule='', playbook_id=''):
    fields = {}
    for key, value in (
        ('finding_id', finding_id),
        ('resource_id', resource_id),
        ('resource_type', resource_type),
        ('rule', rule),
        ('playbook_id', playbook_id),
    ):
        clean = str(value or '').strip()
        if clean:
            fields[key] = clean
    return fields


def _begin(action_type, lock_key, request, idempotency_key='', reserve=False, **fields):
    from services.execution_service import create_execution_id
    entry = {'execution_id': fields.pop('execution_id', None) or create_execution_id(), 'status': 'planning', 'action_type': action_type,
             'lock_key': lock_key, 'aws_identity': get_connection().identity,
             'timestamp': datetime.now(timezone.utc).isoformat(), **fields}
    result = get_execution_store().create_action(entry, _key(idempotency_key, 'proposal:') if idempotency_key else '',
                                               fingerprint({'action': action_type, 'identity': _identity(), 'request': request}), reserve)
    from services.jobs import progress
    progress('Preparing action', result[0]['execution_id'])
    return result


def _prepare(entry, result):
    store = get_execution_store()
    updates = {key: value for key, value in result.items() if key != 'success'}
    if result.get('success'):
        try:
            updated = {**entry, **updates}
            if entry['action_type'] not in DIRECT_ACTION_TYPES:
                updated['manifest'] = manifest(updated)
            updated['approval_digest'] = seal(updated)
            updates.update(manifest=updated.get('manifest'), approval_digest=updated['approval_digest'], status='awaiting_approval')
        except Exception:
            updates.update(status='plan_failed', error='Saved plan could not be verified; no approval is available')
    else:
        updates.update(status='plan_failed')
    from services.jobs import progress
    progress('Saving reviewable proposal', entry['execution_id'])
    return action_view(store.prepare_action(entry['execution_id'], updates))


def propose_terraform(
    hcl,
    description='',
    idempotency_key='',
    scan_id='',
    *,
    finding_id='',
    resource_id='',
    resource_type='',
    rule='',
    playbook_id='',
):
    from services import execution_service as execution
    # Each normal proposal creates its own workspace.
    workspace = execution.create_execution_id()
    extra = {'scan_id': scan_id} if scan_id else {}
    extra.update(_target_fields(
        finding_id=finding_id,
        resource_id=resource_id,
        resource_type=resource_type,
        rule=rule,
        playbook_id=playbook_id,
    ))
    entry, created = _begin('terraform_apply', 'tf:' + workspace, {'hcl': hcl, 'description': description},
                             idempotency_key, reserve=True, execution_id=workspace, workspace_id=workspace, plan_file='tfplan', description=description, runner_contract=1, **extra)
    if not created:
        return action_view(entry)
    result = execution.run_terraform_plan(hcl, workspace)
    return _prepare(entry, result)


def _permissions(sg_id, port):
    client = get_connection().client('ec2', region_name=get_connection().region)
    response = client.describe_security_groups(GroupIds=[sg_id])
    if len(response.get('SecurityGroups', [])) != 1:
        raise ValueError('Security group was not found')
    rules = []
    for permission in response['SecurityGroups'][0].get('IpPermissions', []):
        if not port_exposed({'protocol': permission.get('IpProtocol'), 'port': permission.get('FromPort'), 'to_port': permission.get('ToPort')}, port):
            continue
        entry = {'IpProtocol': str(permission['IpProtocol'])}
        if entry['IpProtocol'] != '-1':
            entry.update(FromPort=permission['FromPort'], ToPort=permission['ToPort'])
        for key, cidr, world in (('IpRanges', 'CidrIp', '0.0.0.0/0'), ('Ipv6Ranges', 'CidrIpv6', '::/0')):
            sources = [{cidr: item[cidr]} for item in permission.get(key, []) if item.get(cidr) == world]
            if sources:
                entry[key] = sorted(sources, key=lambda item: item[cidr])
        if 'IpRanges' in entry or 'Ipv6Ranges' in entry:
            rules.append(entry)
    return sorted(rules, key=lambda item: json.dumps(item, sort_keys=True))


def _authorize_permissions_for_cidrs(sg_id, port, admin_cidrs):
    import ipaddress
    client = get_connection().client('ec2', region_name=get_connection().region)
    response = client.describe_security_groups(GroupIds=[sg_id])
    if len(response.get('SecurityGroups', [])) != 1:
        raise ValueError('Security group was not found')
    existing_v4 = set()
    existing_v6 = set()
    for perm in response['SecurityGroups'][0].get('IpPermissions', []):
        if str(perm.get('IpProtocol')) in ('tcp', '6') and perm.get('FromPort') == port and perm.get('ToPort') == port:
            existing_v4.update(item.get('CidrIp') for item in perm.get('IpRanges', []) if item.get('CidrIp'))
            existing_v6.update(item.get('CidrIpv6') for item in perm.get('Ipv6Ranges', []) if item.get('CidrIpv6'))
    v4 = [{'CidrIp': cidr} for cidr in sorted(admin_cidrs) if ipaddress.ip_network(cidr).version == 4 and cidr not in existing_v4]
    v6 = [{'CidrIpv6': cidr} for cidr in sorted(admin_cidrs) if ipaddress.ip_network(cidr).version == 6 and cidr not in existing_v6]
    if not v4 and not v6:
        return []
    entry = {'IpProtocol': 'tcp', 'FromPort': port, 'ToPort': port}
    if v4:
        entry['IpRanges'] = v4
    if v6:
        entry['Ipv6Ranges'] = v6
    return [entry]


def propose_ingress(
    sg_id,
    port,
    scan_id,
    idempotency_key='',
    *,
    finding_id='',
    resource_id='',
    resource_type='',
    rule='',
    playbook_id='',
):
    require_scan_connection(scan_id, get_connection().region)
    if port not in (22, 3389, -1):
        raise ValueError('Only SSH, RDP and all-protocol remediation is supported')
    default_rule = {22: 'SSH_PORT_OPEN', 3389: 'RDP_PORT_OPEN', -1: 'UNRESTRICTED_ALL_TRAFFIC'}[port]
    extra = _target_fields(
        finding_id=finding_id,
        resource_id=resource_id or sg_id,
        resource_type=resource_type or 'EC2_SECURITY_GROUP',
        rule=rule or default_rule,
        playbook_id=playbook_id,
    )
    entry, created = _begin('sg_revoke', 'sg:' + fingerprint([_identity()['account_id'], _identity()['region'], sg_id]),
                             {'sg_id': sg_id, 'port': port, 'scan_id': scan_id}, idempotency_key,
                             sg_id=sg_id, port=port, scan_id=scan_id, description='Review public ingress removal', **extra)
    if not created:
        return action_view(entry)
    try:
        permissions = _permissions(sg_id, port)
        if not permissions:
            raise ValueError('No matching public rules remain; rescan before proposing changes')
        return _prepare(entry, {'success': True, 'permissions': permissions,
                                'plan_output': json.dumps({'action': 'RevokeSecurityGroupIngress', 'group_id': sg_id,
                                                           'permissions': permissions}, indent=2),
                                'resources_to_add': 0, 'resources_to_change': 1, 'resources_to_destroy': 0})
    except Exception:
        return _prepare(entry, {'success': False, 'error': 'Ingress inspection failed or no matching public rule remains; rescan before retrying'})


def propose_ingress_restrict(
    sg_id,
    port,
    scan_id,
    admin_cidrs=None,
    idempotency_key='',
    *,
    finding_id='',
    resource_id='',
    resource_type='',
    rule='',
    playbook_id='sg_restrict_to_admin_cidrs',
):
    from services.remediation_playbooks import validate_admin_cidrs
    require_scan_connection(scan_id, get_connection().region)
    if port not in (22, 3389):
        raise ValueError('Restricted admin-CIDR remediation supports SSH (22) and RDP (3389) only')
    validated_cidrs = validate_admin_cidrs(admin_cidrs)
    default_rule = {22: 'SSH_PORT_OPEN', 3389: 'RDP_PORT_OPEN'}[port]
    extra = _target_fields(
        finding_id=finding_id,
        resource_id=resource_id or sg_id,
        resource_type=resource_type or 'EC2_SECURITY_GROUP',
        rule=rule or default_rule,
        playbook_id=playbook_id,
    )
    entry, created = _begin(
        'sg_restrict',
        'sg:' + fingerprint([_identity()['account_id'], _identity()['region'], sg_id]),
        {'sg_id': sg_id, 'port': port, 'scan_id': scan_id, 'admin_cidrs': validated_cidrs},
        idempotency_key,
        sg_id=sg_id,
        port=port,
        scan_id=scan_id,
        admin_cidrs=validated_cidrs,
        description=f"Review public ingress restriction on {sg_id} (port {port}) to {', '.join(validated_cidrs)}",
        **extra,
    )
    if not created:
        return action_view(entry)
    try:
        permissions = _permissions(sg_id, port)
        if not permissions:
            raise ValueError('No matching public rules remain; rescan before proposing changes')
        authorize_permissions = _authorize_permissions_for_cidrs(sg_id, port, validated_cidrs)
        return _prepare(entry, {
            'success': True,
            'permissions': permissions,
            'authorize_permissions': authorize_permissions,
            'plan_output': json.dumps({
                'actions': ['RevokeSecurityGroupIngress', 'AuthorizeSecurityGroupIngress'] if authorize_permissions else ['RevokeSecurityGroupIngress'],
                'group_id': sg_id,
                'revoke_permissions': permissions,
                'authorize_permissions': authorize_permissions,
                'admin_cidrs': validated_cidrs,
            }, indent=2),
            'resources_to_add': 0,
            'resources_to_change': 1,
            'resources_to_destroy': 0,
        })
    except Exception:
        return _prepare(entry, {'success': False, 'error': 'Ingress inspection failed or no matching public rule remains; rescan before retrying'})


def _inspect_kms_rotation_target(key_id):
    client = get_connection().client('kms', region_name=get_connection().region)
    meta = client.describe_key(KeyId=key_id).get('KeyMetadata') or {}
    resolved_id = str(meta.get('KeyId') or '')
    resolved_arn = str(meta.get('Arn') or '')
    if not resolved_id or not resolved_arn:
        raise ValueError('KMS key was not found')
    if meta.get('KeyManager') != 'CUSTOMER':
        raise ValueError('Automatic rotation can only be changed on customer-managed KMS keys')
    if meta.get('KeyState') != 'Enabled':
        raise ValueError('KMS key must be in Enabled state before enabling rotation')
    if meta.get('KeySpec', 'SYMMETRIC_DEFAULT') != 'SYMMETRIC_DEFAULT' or meta.get('Origin', 'AWS_KMS') != 'AWS_KMS':
        raise ValueError('Automatic key rotation is supported only for symmetric AWS_KMS customer-managed keys')
    rot = client.get_key_rotation_status(KeyId=resolved_id)
    if rot.get('KeyRotationEnabled') is True:
        raise ValueError('Automatic key rotation is already enabled on this KMS key')
    return {'key_id': resolved_id, 'key_arn': resolved_arn, 'key_rotation_enabled': False}


def propose_kms_key_rotation(
    key_id,
    scan_id,
    idempotency_key='',
    *,
    finding_id='',
    resource_id='',
    resource_type='',
    rule='',
    playbook_id='kms_enable_key_rotation',
):
    require_scan_connection(scan_id, get_connection().region)
    clean_key = str(key_id or '').strip()
    if not re.fullmatch(r'[A-Za-z0-9:_-]{8,128}', clean_key):
        raise ValueError('Supply a valid KMS key ID')
    extra = _target_fields(
        finding_id=finding_id,
        resource_id=resource_id or clean_key,
        resource_type=resource_type or 'KMS_KEY',
        rule=rule or 'KMS_KEY_ROTATION_DISABLED',
        playbook_id=playbook_id,
    )
    entry, created = _begin(
        'kms_enable_rotation',
        'kms:' + fingerprint([_identity()['account_id'], _identity()['region'], clean_key]),
        {'key_id': clean_key, 'scan_id': scan_id},
        idempotency_key,
        key_id=clean_key,
        scan_id=scan_id,
        description=f'Enable automatic annual key rotation on KMS key {clean_key}',
        **extra,
    )
    if not created:
        return action_view(entry)
    try:
        target = _inspect_kms_rotation_target(clean_key)
        return _prepare(entry, {
            'success': True,
            'key_id': target['key_id'],
            'key_arn': target['key_arn'],
            'plan_output': json.dumps({
                'action': 'EnableKeyRotation',
                'key_id': target['key_id'],
                'key_arn': target['key_arn'],
                'region': _identity()['region'],
                'effect': 'Enables automatic annual rotation for this symmetric customer-managed KMS key.',
            }, indent=2),
            'resources_to_add': 0,
            'resources_to_change': 1,
            'resources_to_destroy': 0,
        })
    except ValueError as error:
        return _prepare(entry, {'success': False, 'error': str(error)})
    except Exception:
        return _prepare(entry, {'success': False, 'error': 'KMS key inspection failed; verify permissions and rescan before retrying'})


def _inspect_ebs_default_encryption():
    client = get_connection().client('ec2', region_name=get_connection().region)
    response = client.get_ebs_encryption_by_default()
    value = response.get('EbsEncryptionByDefault')
    if not isinstance(value, bool):
        raise ValueError('Could not determine regional EBS default encryption status')
    return value


def propose_ebs_default_encryption(
    scan_id,
    idempotency_key='',
    *,
    finding_id='',
    resource_id='',
    resource_type='',
    rule='',
    playbook_id='ebs_enable_default_encryption',
):
    require_scan_connection(scan_id, get_connection().region)
    region = _identity()['region']
    target_resource = str(resource_id or f'ebs-default:{region}').strip()
    extra = _target_fields(
        finding_id=finding_id,
        resource_id=target_resource,
        resource_type=resource_type or 'EBS_VOLUME',
        rule=rule or 'EBS_VOLUME_UNENCRYPTED',
        playbook_id=playbook_id,
    )
    entry, created = _begin(
        'ebs_default_encryption',
        'ebs_default:' + fingerprint([_identity()['account_id'], region]),
        {'region': region, 'scan_id': scan_id},
        idempotency_key,
        scan_id=scan_id,
        description=f'Enable regional EBS encryption by default in {region}',
        **extra,
    )
    if not created:
        return action_view(entry)
    try:
        already_enabled = _inspect_ebs_default_encryption()
        if already_enabled:
            raise ValueError(f'EBS encryption by default is already enabled in {region}')
        return _prepare(entry, {
            'success': True,
            'plan_output': json.dumps({
                'action': 'EnableEbsEncryptionByDefault',
                'region': region,
                'effect': 'All newly created EBS volumes and snapshot copies in this region will be encrypted by default.',
                'caveat': 'Existing unencrypted EBS volumes remain unencrypted until migrated via encrypted snapshot copy.',
            }, indent=2),
            'resources_to_add': 0,
            'resources_to_change': 1,
            'resources_to_destroy': 0,
        })
    except ValueError as error:
        return _prepare(entry, {'success': False, 'error': str(error)})
    except Exception:
        return _prepare(entry, {'success': False, 'error': 'Regional EBS default encryption inspection failed; verify permissions before retrying'})


def _inspect_rds_snapshot_public(snapshot_id, snapshot_type):
    client = get_connection().client('rds', region_name=get_connection().region)
    if snapshot_type == 'cluster':
        resp = client.describe_db_cluster_snapshot_attributes(DBClusterSnapshotIdentifier=snapshot_id)
        result_obj = resp.get('DBClusterSnapshotAttributesResult')
        attr_list = result_obj.get('DBClusterSnapshotAttributes') if isinstance(result_obj, dict) else None
    else:
        resp = client.describe_db_snapshot_attributes(DBSnapshotIdentifier=snapshot_id)
        result_obj = resp.get('DBSnapshotAttributesResult')
        attr_list = result_obj.get('DBSnapshotAttributes') if isinstance(result_obj, dict) else None
    if not isinstance(attr_list, list):
        raise ValueError('RDS snapshot restore attributes could not be inspected')
    restore_values = sorted({
        str(val)
        for attr in attr_list
        if isinstance(attr, dict) and attr.get('AttributeName') == 'restore'
        for val in (attr.get('AttributeValues') or [])
        if isinstance(val, str) and val.strip()
    })
    if 'all' not in restore_values:
        raise ValueError('Snapshot is no longer shared publicly; rescan before proposing changes')
    return {'snapshot_id': snapshot_id, 'snapshot_type': snapshot_type, 'restore_values': restore_values}


def propose_rds_snapshot_private(
    snapshot_id,
    scan_id,
    snapshot_type='db',
    idempotency_key='',
    *,
    finding_id='',
    resource_id='',
    resource_type='',
    rule='',
    playbook_id='rds_make_snapshot_private',
):
    require_scan_connection(scan_id, get_connection().region)
    clean_id = str(snapshot_id or '').strip()
    if not re.fullmatch(r'[A-Za-z0-9:_-]{1,255}', clean_id):
        raise ValueError('Supply a valid RDS or Aurora snapshot identifier')
    resolved_type = 'cluster' if (snapshot_type == 'cluster' or rule == 'RDS_CLUSTER_SNAPSHOT_PUBLIC') else 'db'
    default_rule = 'RDS_CLUSTER_SNAPSHOT_PUBLIC' if resolved_type == 'cluster' else 'RDS_SNAPSHOT_PUBLIC'
    default_res_type = 'RDS_CLUSTER_SNAPSHOT' if resolved_type == 'cluster' else 'RDS_SNAPSHOT'
    extra = _target_fields(
        finding_id=finding_id,
        resource_id=resource_id or clean_id,
        resource_type=resource_type or default_res_type,
        rule=rule or default_rule,
        playbook_id=playbook_id,
    )
    entry, created = _begin(
        'rds_snapshot_private',
        'rds_snap:' + fingerprint([_identity()['account_id'], _identity()['region'], resolved_type, clean_id]),
        {'snapshot_id': clean_id, 'snapshot_type': resolved_type, 'scan_id': scan_id},
        idempotency_key,
        snapshot_id=clean_id,
        snapshot_type=resolved_type,
        scan_id=scan_id,
        description=f"Remove public 'all' restore permission from {'Aurora cluster' if resolved_type == 'cluster' else 'RDS'} snapshot {clean_id}",
        **extra,
    )
    if not created:
        return action_view(entry)
    try:
        target = _inspect_rds_snapshot_public(clean_id, resolved_type)
        api_action = 'ModifyDBClusterSnapshotAttribute' if resolved_type == 'cluster' else 'ModifyDBSnapshotAttribute'
        return _prepare(entry, {
            'success': True,
            'restore_values': target['restore_values'],
            'plan_output': json.dumps({
                'action': api_action,
                'snapshot_id': clean_id,
                'snapshot_type': resolved_type,
                'attribute_name': 'restore',
                'values_to_remove': ['all'],
                'preserved_private_shares': [v for v in target['restore_values'] if v != 'all'],
            }, indent=2),
            'resources_to_add': 0,
            'resources_to_change': 1,
            'resources_to_destroy': 0,
        })
    except ValueError as error:
        return _prepare(entry, {'success': False, 'error': str(error)})
    except Exception:
        return _prepare(entry, {'success': False, 'error': 'RDS snapshot inspection failed; verify permissions and rescan before retrying'})


def _inspect_lambda_public_sids(function_name):
    from services import aws_scanner as scanner
    client = get_connection().client('lambda', region_name=get_connection().region)
    resp = client.get_policy(FunctionName=function_name)
    policy_raw = resp.get('Policy') if isinstance(resp, dict) else None
    public_stmts = scanner._lambda_policy_public_statements(policy_raw)
    if not public_stmts:
        raise ValueError('No unrestricted public Lambda policy statements remain; rescan before proposing changes')
    sids = []
    for stmt in public_stmts:
        sid = str(stmt.get('sid') or '').strip()
        if not sid:
            raise ValueError('Public Lambda policy statement has no Sid and cannot be removed via lambda:RemovePermission; replace the policy manually')
        if sid not in sids:
            sids.append(sid)
    return {
        'function_name': function_name,
        'statement_ids': sorted(sids),
        'policy_revision_id': str(resp.get('RevisionId') or '') or None,
    }


def propose_lambda_revoke_public(
    function_name,
    scan_id,
    idempotency_key='',
    *,
    finding_id='',
    resource_id='',
    resource_type='',
    rule='',
    playbook_id='lambda_revoke_public_policy',
):
    require_scan_connection(scan_id, get_connection().region)
    clean_fn = str(function_name or '').strip()
    if not re.fullmatch(r'[A-Za-z0-9:_-]{1,140}', clean_fn):
        raise ValueError('Supply a valid Lambda function name')
    extra = _target_fields(
        finding_id=finding_id,
        resource_id=resource_id or clean_fn,
        resource_type=resource_type or 'LAMBDA_FUNCTION',
        rule=rule or 'LAMBDA_PUBLIC_POLICY',
        playbook_id=playbook_id,
    )
    entry, created = _begin(
        'lambda_revoke_public',
        'lambda_pol:' + fingerprint([_identity()['account_id'], _identity()['region'], clean_fn]),
        {'function_name': clean_fn, 'scan_id': scan_id},
        idempotency_key,
        function_name=clean_fn,
        scan_id=scan_id,
        description=f'Remove public wildcard resource-policy statement(s) from Lambda function {clean_fn}',
        **extra,
    )
    if not created:
        return action_view(entry)
    try:
        target = _inspect_lambda_public_sids(clean_fn)
        return _prepare(entry, {
            'success': True,
            'statement_ids': target['statement_ids'],
            'policy_revision_id': target['policy_revision_id'],
            'plan_output': json.dumps({
                'action': 'RemovePermission',
                'function_name': clean_fn,
                'statement_ids': target['statement_ids'],
                'policy_revision_id': target['policy_revision_id'],
            }, indent=2),
            'resources_to_add': 0,
            'resources_to_change': len(target['statement_ids']),
            'resources_to_destroy': 0,
        })
    except ValueError as error:
        return _prepare(entry, {'success': False, 'error': str(error)})
    except Exception:
        return _prepare(entry, {'success': False, 'error': 'Lambda policy inspection failed or no public statement remains; rescan before retrying'})


def _inspect_eks_endpoint_target(cluster_name):
    client = get_connection().client('eks', region_name=get_connection().region)
    resp = client.describe_cluster(name=cluster_name)
    cluster = resp.get('cluster') if isinstance(resp, dict) else None
    if not isinstance(cluster, dict):
        raise ValueError('EKS cluster was not found')
    status = str(cluster.get('status') or '')
    if status and status.upper() != 'ACTIVE':
        raise ValueError(f"EKS cluster '{cluster_name}' is in '{status}' state; wait until ACTIVE before updating endpoint config")
    vpc_cfg = cluster.get('resourcesVpcConfig')
    if not isinstance(vpc_cfg, dict):
        raise ValueError('EKS cluster VPC configuration is unavailable')
    if vpc_cfg.get('endpointPublicAccess') is not True:
        raise ValueError('EKS cluster public endpoint access is already disabled')
    raw_cidrs = vpc_cfg.get('publicAccessCidrs')
    if not isinstance(raw_cidrs, list) or not all(isinstance(c, str) for c in raw_cidrs):
        raise ValueError('EKS cluster publicAccessCidrs could not be inspected')
    current_cidrs = sorted({c.strip() for c in raw_cidrs if c.strip()})
    if not any(c in ('0.0.0.0/0', '::/0') for c in current_cidrs):
        raise ValueError('EKS cluster public endpoint is already restricted; rescan before proposing changes')
    return {
        'cluster_name': cluster_name,
        'endpoint_private_access': bool(vpc_cfg.get('endpointPrivateAccess', False)),
        'current_public_cidrs': current_cidrs,
        'status': status or 'ACTIVE',
    }


def _eks_update_id(response):
    update = response.get('update') if isinstance(response, dict) else None
    if not isinstance(update, dict):
        return None
    update_id = str(update.get('id') or '').strip()
    return update_id or None


def _wait_for_eks_endpoint_update(client, cluster_name, update_id, expected_cidrs, expected_private, execution_id):
    """Poll describe_update/describe_cluster until the async endpoint change finishes or times out."""
    from services.jobs import progress
    expected = sorted(expected_cidrs)
    deadline = time.monotonic() + EKS_UPDATE_TIMEOUT_SECONDS
    last_update_status = None
    last_cluster_status = None
    while True:
        progress('Waiting for EKS cluster endpoint update to finish', execution_id)
        if update_id:
            try:
                update_resp = client.describe_update(name=cluster_name, updateId=update_id)
            except Exception:
                return {
                    'success': False,
                    'uncertain': True,
                    'error': 'EKS cluster update was dispatched but describe_update failed; inspect cluster state before retrying',
                    'apply_output': 'Outcome uncertain; automatic retry is blocked',
                    'eks_update_id': update_id,
                }
            update = update_resp.get('update') if isinstance(update_resp, dict) else None
            last_update_status = str((update or {}).get('status') or '')
            if last_update_status in ('Failed', 'Cancelled'):
                return {
                    'success': False,
                    'error': f'EKS cluster config update {last_update_status.lower()}',
                    'apply_output': f'EKS UpdateClusterConfig {last_update_status.lower()} for {cluster_name}',
                    'eks_update_id': update_id,
                    'eks_update_status': last_update_status,
                }
        try:
            cluster_resp = client.describe_cluster(name=cluster_name)
        except Exception:
            return {
                'success': False,
                'uncertain': True,
                'error': 'EKS cluster update was dispatched but describe_cluster failed; inspect cluster state before retrying',
                'apply_output': 'Outcome uncertain; automatic retry is blocked',
                'eks_update_id': update_id,
            }
        cluster = cluster_resp.get('cluster') if isinstance(cluster_resp, dict) else None
        last_cluster_status = str((cluster or {}).get('status') or '') if isinstance(cluster, dict) else ''
        vpc_cfg = cluster.get('resourcesVpcConfig') if isinstance(cluster, dict) else None
        live_cidrs = []
        live_private = None
        if isinstance(vpc_cfg, dict) and isinstance(vpc_cfg.get('publicAccessCidrs'), list):
            live_cidrs = sorted({c.strip() for c in vpc_cfg['publicAccessCidrs'] if isinstance(c, str) and c.strip()})
            if isinstance(vpc_cfg.get('endpointPrivateAccess'), bool):
                live_private = vpc_cfg['endpointPrivateAccess']
        update_done = (not update_id) or last_update_status == 'Successful'
        cluster_ready = last_cluster_status.upper() == 'ACTIVE'
        cidrs_applied = live_cidrs == expected
        private_preserved = live_private is None or live_private == bool(expected_private)
        if update_done and cluster_ready and cidrs_applied and private_preserved:
            result = {
                'success': True,
                'apply_output': f"Updated EKS cluster {cluster_name} publicAccessCidrs to {', '.join(expected_cidrs)}",
                'resources_applied': [cluster_name],
            }
            if update_id:
                result['eks_update_id'] = update_id
            return result
        if time.monotonic() >= deadline:
            result = {
                'success': False,
                'uncertain': True,
                'error': (
                    f"EKS cluster '{cluster_name}' is still updating after the bounded wait; "
                    'inspect describe_update/describe_cluster before retrying'
                ),
                'apply_output': 'EKS endpoint update is still in progress; automatic retry is blocked',
                'cluster_status': last_cluster_status or None,
            }
            if update_id:
                result['eks_update_id'] = update_id
            if last_update_status:
                result['eks_update_status'] = last_update_status
            return result
        time.sleep(EKS_UPDATE_POLL_INTERVAL_SECONDS)


def propose_eks_restrict_endpoint(
    cluster_name,
    scan_id,
    admin_cidrs=None,
    idempotency_key='',
    *,
    finding_id='',
    resource_id='',
    resource_type='',
    rule='',
    playbook_id='eks_restrict_public_endpoint',
):
    from services.remediation_playbooks import resolve_eks_admin_cidrs
    require_scan_connection(scan_id, get_connection().region)
    clean_name = str(cluster_name or '').strip()
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,99}', clean_name):
        raise ValueError('Supply a valid EKS cluster name')
    ipv4_cidrs = resolve_eks_admin_cidrs(admin_cidrs)
    extra = _target_fields(
        finding_id=finding_id,
        resource_id=resource_id or clean_name,
        resource_type=resource_type or 'EKS_CLUSTER',
        rule=rule or 'EKS_PUBLIC_ENDPOINT_UNRESTRICTED',
        playbook_id=playbook_id,
    )
    entry, created = _begin(
        'eks_restrict_endpoint',
        'eks_ep:' + fingerprint([_identity()['account_id'], _identity()['region'], clean_name]),
        {'cluster_name': clean_name, 'scan_id': scan_id, 'admin_cidrs': ipv4_cidrs},
        idempotency_key,
        cluster_name=clean_name,
        admin_cidrs=ipv4_cidrs,
        scan_id=scan_id,
        description=f"Restrict EKS cluster {clean_name} public API endpoint CIDRs to {', '.join(ipv4_cidrs)}",
        **extra,
    )
    if not created:
        return action_view(entry)
    try:
        target = _inspect_eks_endpoint_target(clean_name)
        return _prepare(entry, {
            'success': True,
            'current_public_cidrs': target['current_public_cidrs'],
            'endpoint_private_access': target['endpoint_private_access'],
            'plan_output': json.dumps({
                'action': 'UpdateClusterConfig',
                'cluster_name': clean_name,
                'current_public_access_cidrs': target['current_public_cidrs'],
                'new_public_access_cidrs': ipv4_cidrs,
                'endpoint_public_access': True,
                'endpoint_private_access': target['endpoint_private_access'],
            }, indent=2),
            'resources_to_add': 0,
            'resources_to_change': 1,
            'resources_to_destroy': 0,
        })
    except ValueError as error:
        return _prepare(entry, {'success': False, 'error': str(error)})
    except Exception:
        return _prepare(entry, {'success': False, 'error': 'EKS cluster inspection failed; verify permissions and rescan before retrying'})


def _inspect_iam_password_policy_target():
    from services import aws_scanner as scanner
    from services.security_analyzer import check_iam_password_policy
    iam = get_connection().client('iam')
    policy_data, error = scanner._fetch_iam_password_policy(iam)
    if error or not isinstance(policy_data, dict):
        raise ValueError('IAM account password policy could not be inspected')
    findings = check_iam_password_policy({'status': 'ok', 'password_policy': policy_data})
    if not findings:
        raise ValueError('IAM account password policy already meets baseline requirements')
    existing_len = policy_data.get('minimum_password_length')
    min_len = max(14, existing_len) if isinstance(existing_len, int) else 14
    existing_reuse = policy_data.get('password_reuse_prevention')
    reuse = max(24, existing_reuse) if isinstance(existing_reuse, int) else 24
    existing_age = policy_data.get('max_password_age')
    max_age = min(90, existing_age) if isinstance(existing_age, int) and existing_age > 0 else 90
    allow_change = policy_data.get('allow_users_to_change_password')
    target_policy = {
        'MinimumPasswordLength': min_len,
        'RequireSymbols': True,
        'RequireNumbers': True,
        'RequireUppercaseCharacters': True,
        'RequireLowercaseCharacters': True,
        'AllowUsersToChangePassword': True if allow_change is None else bool(allow_change),
        'MaxPasswordAge': max_age,
        'PasswordReusePrevention': reuse,
        'HardExpiry': bool(policy_data.get('hard_expiry', False)),
    }
    return {'current_policy': policy_data, 'target_policy': target_policy}


def propose_iam_password_policy(
    scan_id,
    idempotency_key='',
    *,
    finding_id='',
    resource_id='',
    resource_type='',
    rule='',
    playbook_id='iam_enforce_password_policy',
):
    require_scan_connection(scan_id, get_connection().region)
    account_id = _identity()['account_id']
    target_res = str(resource_id or f'account:{account_id}').strip()
    extra = _target_fields(
        finding_id=finding_id,
        resource_id=target_res,
        resource_type=resource_type or 'IAM_ACCOUNT',
        rule=rule or 'IAM_PASSWORD_POLICY_WEAK',
        playbook_id=playbook_id,
    )
    entry, created = _begin(
        'iam_password_policy',
        'iam_pw:' + fingerprint([account_id]),
        {'account_id': account_id, 'scan_id': scan_id},
        idempotency_key,
        scan_id=scan_id,
        description=f'Enforce CIS baseline IAM account password policy on account {account_id}',
        **extra,
    )
    if not created:
        return action_view(entry)
    try:
        target = _inspect_iam_password_policy_target()
        return _prepare(entry, {
            'success': True,
            'current_policy': target['current_policy'],
            'target_policy': target['target_policy'],
            'plan_output': json.dumps({
                'action': 'UpdateAccountPasswordPolicy',
                'account_id': account_id,
                'target_policy': target['target_policy'],
            }, indent=2),
            'resources_to_add': 0,
            'resources_to_change': 1,
            'resources_to_destroy': 0,
        })
    except ValueError as error:
        return _prepare(entry, {'success': False, 'error': str(error)})
    except Exception:
        return _prepare(entry, {'success': False, 'error': 'IAM password policy inspection failed; verify permissions before retrying'})


def _inspect_stale_iam_key_target(username, key_id_or_prefix):
    from services import aws_scanner as scanner
    from services.security_analyzer import check_iam_access_keys_stale
    iam = get_connection().client('iam')
    keys, errors = scanner._pages(iam, 'list_access_keys', 'AccessKeyMetadata', UserName=username)
    if errors:
        raise ValueError('Could not list IAM access keys for user')
    clean_ref = str(key_id_or_prefix or '').strip()
    prefix_mode = clean_ref.endswith('...') and len(clean_ref) >= 15
    prefix = clean_ref[:-3] if prefix_mode else clean_ref
    matches = []
    for key in keys:
        if not isinstance(key, dict) or key.get('Status') != 'Active':
            continue
        full_id = str(key.get('AccessKeyId') or '')
        if not full_id:
            continue
        if (prefix_mode and full_id.startswith(prefix)) or (not prefix_mode and full_id == clean_ref):
            matches.append(key)
    if not matches:
        raise ValueError('Matching active IAM access key was not found or is already inactive')
    if len(matches) > 1:
        raise ValueError('Ambiguous IAM access key prefix; supply the full access key ID')
    matched = matches[0]
    full_key_id = str(matched['AccessKeyId'])
    masked_key_id = full_key_id[:12] + '...'
    last_used_resp = iam.get_access_key_last_used(AccessKeyId=full_key_id)
    last_used_date = (last_used_resp.get('AccessKeyLastUsed') or {}).get('LastUsedDate')
    last_used = str(last_used_date) if last_used_date else 'Never'
    iam_data = {
        'status': 'ok',
        'users': [{
            'username': username,
            'access_keys': [{
                'key_id': masked_key_id,
                'status': 'Active',
                'created': str(matched.get('CreateDate', 'Unknown')),
                'last_used': last_used,
                'last_used_status': 'complete',
            }],
        }],
    }
    if not check_iam_access_keys_stale(iam_data):
        raise ValueError('IAM access key is no longer stale (used within the last 90 days); rescan before proposing changes')
    return {
        'username': username,
        'access_key_id': full_key_id,
        'masked_key_id': masked_key_id,
        'access_key_id_digest': fingerprint(full_key_id),
        'last_used': last_used,
    }


def propose_iam_deactivate_key(
    resource_id,
    scan_id,
    idempotency_key='',
    *,
    finding_id='',
    resource_type='',
    rule='',
    playbook_id='iam_deactivate_stale_key',
):
    require_scan_connection(scan_id, get_connection().region)
    raw_target = str(resource_id or '').strip()
    if '/' not in raw_target:
        raise ValueError("Supply resource_id as '<username>/<key_id>' (for example, alice/AKIA...)")
    username, key_ref = raw_target.split('/', 1)
    username = username.strip()
    key_ref = key_ref.strip()
    if not re.fullmatch(r'[A-Za-z0-9_+=,.@-]{1,64}', username) or not re.fullmatch(r'[A-Za-z0-9]{12,128}(?:\.\.\.)?', key_ref):
        raise ValueError('Supply a valid IAM username and access key ID or masked prefix')
    # Inspect before locking so the target lock is bound to the exact resolved key ID.
    try:
        resolved = _inspect_stale_iam_key_target(username, key_ref)
    except ValueError:
        raise
    except Exception:
        raise ValueError('IAM access key inspection failed; verify permissions and rescan before retrying') from None
    display_resource = f"{username}/{resolved['masked_key_id']}"
    extra = _target_fields(
        finding_id=finding_id,
        resource_id=display_resource,
        resource_type=resource_type or 'IAM_ACCESS_KEY',
        rule=rule or 'IAM_ACCESS_KEY_STALE',
        playbook_id=playbook_id,
    )
    entry, created = _begin(
        'iam_deactivate_key',
        'iam_key:' + fingerprint([_identity()['account_id'], username, resolved['access_key_id']]),
        {'username': username, 'key_digest': resolved['access_key_id_digest'], 'scan_id': scan_id},
        idempotency_key,
        username=username,
        access_key_id=resolved['access_key_id'],
        masked_key_id=resolved['masked_key_id'],
        access_key_id_digest=resolved['access_key_id_digest'],
        last_used=resolved['last_used'],
        scan_id=scan_id,
        description=f"Deactivate stale IAM access key {resolved['masked_key_id']} for user {username}",
        **extra,
    )
    if not created:
        return action_view(entry)
    return _prepare(entry, {
        'success': True,
        'plan_output': json.dumps({
            'action': 'UpdateAccessKey',
            'username': username,
            'key_id_masked': resolved['masked_key_id'],
            'new_status': 'Inactive',
            'last_used': resolved['last_used'],
            'effect': 'Reversibly deactivates the stale IAM access key without deleting it.',
        }, indent=2),
        'resources_to_add': 0,
        'resources_to_change': 1,
        'resources_to_destroy': 0,
    })


def propose_destroy(execution_id, idempotency_key=''):
    from services import execution_service as execution
    source = get_execution_store().get(execution_id)
    require_record_connection(execution_id)
    if source.get('status') != 'complete' or source.get('action_type') != 'terraform_apply' or source.get('runner_contract') != 1:
        raise ValueError('Only a completed reviewed Terraform apply can have a destroy proposal')
    workspace = source['workspace_id']
    entry, created = _begin('terraform_destroy', 'tf:' + workspace, {'source': execution_id}, idempotency_key,
                             reserve=True, workspace_id=workspace, source_execution_id=execution_id,
                             description='Separately reviewed destroy plan', runner_contract=1)
    if not created:
        return action_view(entry)
    entry['plan_file'] = f"destroy_{entry['execution_id']}.tfplan"
    try:
        result = execution.plan_destroy(workspace, entry['plan_file'])
    except Exception:
        result = {'success': False, 'error': 'Destroy planning failed; no resources were destroyed'}
    return _prepare(entry, {**result, 'plan_file': entry['plan_file']})


def decide(execution_id, approved, approval_digest='', idempotency_key=''):
    store = get_execution_store()
    if not isinstance(approved, bool):
        raise ValueError('Approval decision must be true or false')
    # Rejection is local, including legacy proposals, and cannot mutate infrastructure.
    key = _key(idempotency_key or ('reject_' + execution_id if not approved else ''), 'decision:')
    request = fingerprint({'execution_id': execution_id, 'approved': approved, 'digest': approval_digest})
    from services.auth import require_distinct_approver_enabled
    from services.jobs import active_job, new_job, Jobs, public
    job = new_job('_approved_action', {}, get_connection().identity) if approved and active_job.get() is None else None
    entry, claimed = store.claim_action(
        execution_id,
        approved,
        approval_digest,
        key,
        request,
        job=job,
        require_distinct_approver=require_distinct_approver_enabled(),
    )
    if approved and entry.get('job_id') and active_job.get() is None:
        return public(Jobs(store).get(entry['job_id']))
    if not claimed or not approved:
        return action_view(entry)
    return execute_claimed(entry)


def execute_claimed(entry):
    """Worker-only execution of an already transactionally approved action."""
    from services import execution_service as execution
    from services.jobs import progress
    execution_id = entry['execution_id']
    store = get_execution_store()
    progress('Verifying reviewed action', execution_id)
    try:
        require_record_connection(execution_id)
        if seal(entry) != entry['approval_digest']:
            raise ValueError('Reviewed action metadata changed')
        if entry['action_type'] in ('sg_revoke', 'sg_restrict'):
            if _permissions(entry['sg_id'], entry['port']) != entry['permissions']:
                raise ValueError('Ingress rules changed since review; create a new proposal')
        elif entry['action_type'] == 'kms_enable_rotation':
            live = _inspect_kms_rotation_target(entry['key_id'])
            if live['key_id'] != entry['key_id'] or live['key_arn'] != entry['key_arn']:
                raise ValueError('KMS key identity changed since review; create a new proposal')
        elif entry['action_type'] == 'ebs_default_encryption':
            if _inspect_ebs_default_encryption():
                raise ValueError('Regional EBS default encryption is already enabled; create a new proposal')
        elif entry['action_type'] == 'rds_snapshot_private':
            live = _inspect_rds_snapshot_public(entry['snapshot_id'], entry['snapshot_type'])
            if live['restore_values'] != entry['restore_values']:
                raise ValueError('Snapshot sharing attributes changed since review; create a new proposal')
        elif entry['action_type'] == 'lambda_revoke_public':
            live = _inspect_lambda_public_sids(entry['function_name'])
            if live['statement_ids'] != entry['statement_ids'] or (
                entry.get('policy_revision_id') and live.get('policy_revision_id') != entry['policy_revision_id']
            ):
                raise ValueError('Lambda resource policy changed since review; create a new proposal')
        elif entry['action_type'] == 'eks_restrict_endpoint':
            live = _inspect_eks_endpoint_target(entry['cluster_name'])
            if live['current_public_cidrs'] != entry['current_public_cidrs']:
                raise ValueError('EKS cluster publicAccessCidrs changed since review; create a new proposal')
            if live['endpoint_private_access'] != bool(entry.get('endpoint_private_access', False)):
                raise ValueError('EKS cluster endpointPrivateAccess changed since review; create a new proposal')
        elif entry['action_type'] == 'iam_password_policy':
            live = _inspect_iam_password_policy_target()
            if live['current_policy'] != entry['current_policy']:
                raise ValueError('IAM account password policy changed since review; create a new proposal')
        elif entry['action_type'] == 'iam_deactivate_key':
            live = _inspect_stale_iam_key_target(entry['username'], entry['access_key_id'])
            if live['access_key_id_digest'] != entry['access_key_id_digest']:
                raise ValueError('IAM access key state changed since review; create a new proposal')
        elif manifest(entry) != entry['manifest']:
            raise ValueError('Saved plan or configuration changed; create a new proposal')
    except Exception as error:
        return action_view(store.finish_action(execution_id, 'invalidated', {'error': str(error) if isinstance(error, ValueError) else 'Action verification unavailable; create a new proposal', 'apply_output': 'Action invalidated before mutation; create a new proposal'}))
    token = claimed_action.set(entry)
    try:
        if entry['action_type'] == 'sg_revoke':
            # Submit the reviewed permissions only, never newly-discovered sources.
            client = get_connection().client('ec2', region_name=get_connection().region)
            progress('Dispatching reviewed ingress removal', execution_id)
            client.revoke_security_group_ingress(GroupId=entry['sg_id'], IpPermissions=entry['permissions'])
            result = {'success': True, 'apply_output': 'Reviewed ingress rules revoked', 'resources_applied': [entry['sg_id']]}
        elif entry['action_type'] == 'sg_restrict':
            client = get_connection().client('ec2', region_name=get_connection().region)
            progress('Dispatching reviewed ingress restriction', execution_id)
            client.revoke_security_group_ingress(GroupId=entry['sg_id'], IpPermissions=entry['permissions'])
            if entry.get('authorize_permissions'):
                client.authorize_security_group_ingress(GroupId=entry['sg_id'], IpPermissions=entry['authorize_permissions'])
            result = {
                'success': True,
                'apply_output': 'Reviewed public ingress revoked and restricted to approved admin CIDRs',
                'resources_applied': [entry['sg_id']],
            }
        elif entry['action_type'] == 'kms_enable_rotation':
            client = get_connection().client('kms', region_name=get_connection().region)
            progress('Enabling automatic KMS key rotation', execution_id)
            client.enable_key_rotation(KeyId=entry['key_id'])
            result = {
                'success': True,
                'apply_output': f"Automatic annual rotation enabled on KMS key {entry['key_id']}",
                'resources_applied': [entry['key_id']],
            }
        elif entry['action_type'] == 'ebs_default_encryption':
            client = get_connection().client('ec2', region_name=get_connection().region)
            progress('Enabling regional EBS encryption by default', execution_id)
            client.enable_ebs_encryption_by_default()
            region = get_connection().region
            result = {
                'success': True,
                'apply_output': f'Regional EBS encryption by default enabled in {region}',
                'resources_applied': [f'ebs-default:{region}'],
            }
        elif entry['action_type'] == 'rds_snapshot_private':
            client = get_connection().client('rds', region_name=get_connection().region)
            progress('Removing public restore permission from snapshot', execution_id)
            if entry['snapshot_type'] == 'cluster':
                client.modify_db_cluster_snapshot_attribute(
                    DBClusterSnapshotIdentifier=entry['snapshot_id'],
                    AttributeName='restore',
                    ValuesToRemove=['all'],
                )
            else:
                client.modify_db_snapshot_attribute(
                    DBSnapshotIdentifier=entry['snapshot_id'],
                    AttributeName='restore',
                    ValuesToRemove=['all'],
                )
            result = {
                'success': True,
                'apply_output': f"Removed public 'all' restore permission from snapshot {entry['snapshot_id']}",
                'resources_applied': [entry['snapshot_id']],
            }
        elif entry['action_type'] == 'lambda_revoke_public':
            client = get_connection().client('lambda', region_name=get_connection().region)
            progress('Removing reviewed public Lambda policy statement(s)', execution_id)
            for sid in entry['statement_ids']:
                client.remove_permission(FunctionName=entry['function_name'], StatementId=sid)
            result = {
                'success': True,
                'apply_output': f"Removed public policy statement(s) {', '.join(entry['statement_ids'])} from Lambda function {entry['function_name']}",
                'resources_applied': [entry['function_name']],
            }
        elif entry['action_type'] == 'eks_restrict_endpoint':
            client = get_connection().client('eks', region_name=get_connection().region)
            progress('Restricting EKS public API endpoint CIDRs', execution_id)
            reviewed_private = bool(entry.get('endpoint_private_access', False))
            update_resp = client.update_cluster_config(
                name=entry['cluster_name'],
                resourcesVpcConfig={
                    'endpointPublicAccess': True,
                    'endpointPrivateAccess': reviewed_private,
                    'publicAccessCidrs': list(entry['admin_cidrs']),
                },
            )
            result = _wait_for_eks_endpoint_update(
                client,
                entry['cluster_name'],
                _eks_update_id(update_resp),
                list(entry['admin_cidrs']),
                reviewed_private,
                execution_id,
            )
        elif entry['action_type'] == 'iam_password_policy':
            client = get_connection().client('iam')
            progress('Updating IAM account password policy', execution_id)
            client.update_account_password_policy(**entry['target_policy'])
            result = {
                'success': True,
                'apply_output': f"Enforced baseline IAM account password policy (min length {entry['target_policy']['MinimumPasswordLength']})",
                'resources_applied': [f"account:{entry['aws_identity']['account_id']}"],
            }
        elif entry['action_type'] == 'iam_deactivate_key':
            client = get_connection().client('iam')
            progress('Deactivating stale IAM access key', execution_id)
            client.update_access_key(
                UserName=entry['username'],
                AccessKeyId=entry['access_key_id'],
                Status='Inactive',
            )
            result = {
                'success': True,
                'apply_output': f"Deactivated stale IAM access key {entry['masked_key_id']} for user {entry['username']}",
                'resources_applied': [f"{entry['username']}/{entry['masked_key_id']}"],
            }
        else:
            progress('Applying reviewed Terraform plan', execution_id)
            result = execution.run_terraform_apply(execution_id)
        status = 'complete' if result.get('success') else 'uncertain' if result.get('uncertain') else 'failed'
        progress('Saving execution outcome', execution_id)
        return action_view(store.finish_action(execution_id, status, {key: value for key, value in result.items() if key != 'success'}))
    except BaseException as error:
        # A lost response/timeout after dispatch cannot establish whether AWS changed.
        uncertain = store.finish_action(execution_id, 'uncertain', {'error': 'Mutation outcome is uncertain. Inspect state before any further action.',
                                                       'apply_output': 'Outcome uncertain; automatic retry is blocked'})
        if isinstance(error, Exception):
            return action_view(uncertain)
        raise
    finally:
        claimed_action.reset(token)
