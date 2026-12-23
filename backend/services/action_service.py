"""Review-bound proposals and a single claimed execution path for mutations."""
from contextvars import ContextVar
from datetime import datetime, timezone
import hashlib
import json
import re

from services.aws_connection import get_connection, require_record_connection, require_scan_connection
from services.storage import get_execution_store
from services.security_analyzer import port_exposed

claimed_action = ContextVar('aca_claimed_action', default=None)
DIRECT_ACTION_TYPES = ('sg_revoke', 'sg_restrict', 'kms_enable_rotation', 'ebs_default_encryption')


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
        if key not in ('manifest', 'permissions', 'authorize_permissions', 'decision_key', 'lock_key')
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
