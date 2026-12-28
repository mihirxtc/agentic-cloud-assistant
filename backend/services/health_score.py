"""Weighted built-in check-family score, not an account-wide security rating."""
RULE_WEIGHTS = {
    'SSH_PORT_OPEN': 3,
    'RDP_PORT_OPEN': 3,
    'S3_BUCKET_PUBLIC': 3,
    'UNRESTRICTED_ALL_TRAFFIC': 3,
    'IAM_ROOT_NO_MFA': 3,
    'RDS_INSTANCE_PUBLIC': 3,
    'RDS_SNAPSHOT_PUBLIC': 3,
    'RDS_CLUSTER_SNAPSHOT_PUBLIC': 3,
    'CLOUDTRAIL_NOT_MULTI_REGION': 3,
    'LAMBDA_PUBLIC_POLICY': 3,
    'LAMBDA_FUNCTION_URL_PUBLIC': 3,
    'LAMBDA_EXECUTION_ROLE_OVERPRIVILEGED': 3,
    'EKS_PUBLIC_ENDPOINT_UNRESTRICTED': 3,
    'GUARDDUTY_NOT_ENABLED': 3,
    'IAM_USER_NO_MFA': 2,
    'IAM_PASSWORD_POLICY_WEAK': 2,
    'IAM_ACCESS_KEY_STALE': 2,
    'EBS_VOLUME_UNENCRYPTED': 2,
    'S3_BUCKET_UNENCRYPTED': 2,
    'CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE': 2,
    'KMS_KEY_ROTATION_DISABLED': 2,
    'LAMBDA_RUNTIME_DEPRECATED': 2,
    'EKS_AUDIT_LOGGING_DISABLED': 2,
    'EKS_SECRETS_NOT_ENCRYPTED': 2,
    'SECRETS_MANAGER_ROTATION_DISABLED': 2,
    'IAM_USER_INACTIVE': 1,
    'DEFAULT_VPC_IN_USE': 1,
    'S3_BUCKET_VERSIONING_DISABLED': 1,
}
METHOD = 'weighted_applicable_rule_families_v1'


def health_score(coverage, findings):
    unsuppressed = [item for item in findings if item.get('lifecycle_state') != 'suppressed']
    suppressed_count = len(findings) - len(unsuppressed)
    result = {
        'value': None,
        'method': METHOD,
        'scope': 'Built-in checks on inspected resource types',
        'applicable_rules': [],
        'failing_rules': [],
        'total_weight': 0,
        'failed_weight': 0,
        'suppressed_findings': suppressed_count,
    }
    rules = coverage.get('rules', {})
    if coverage.get('status') != 'complete' or any(rules.get(rule, {}).get('status') != 'complete' for rule in RULE_WEIGHTS):
        return {**result, 'reason': 'Incomplete assessment; unknown checks cannot be scored'}
    applicable = [rule for rule in RULE_WEIGHTS if rules[rule].get('evaluated_count', 0) > 0]
    if not applicable:
        return {**result, 'reason': 'No applicable resources were inspected'}
    all_finding_rules = {item.get('rule') for item in findings}
    if not all_finding_rules.issubset(applicable):
        return {**result, 'reason': 'Findings do not match the applicable check coverage'}
    failing = {item.get('rule') for item in unsuppressed}
    total = sum(RULE_WEIGHTS[rule] for rule in applicable)
    failed = sum(RULE_WEIGHTS[rule] for rule in failing)
    reason = 'Each applicable check family counts once, regardless of the number of affected resources'
    if suppressed_count:
        reason += f' ({suppressed_count} suppressed finding(s) excluded from failing rules)'
    return {
        **result,
        'value': round((total - failed) / total * 100),
        'applicable_rules': applicable,
        'failing_rules': sorted(failing),
        'total_weight': total,
        'failed_weight': failed,
        'reason': reason,
    }
