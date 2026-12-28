// Missing coverage is unknown, including responses from older servers.
export function isAssessmentComplete(data) {
  return data?.status === 'complete' && data?.coverage?.status === 'complete'
}

export const INFRASTRUCTURE_SERVICES = [
  { key: 'EC2', field: 'ec2', label: 'EC2 Instances' },
  { key: 'S3', field: 's3', label: 'S3 Buckets' },
  { key: 'IAM', field: 'iam', countKey: 'user_count', label: 'IAM Users' },
  { key: 'SG', field: 'security_groups', label: 'Security Groups' },
  { key: 'VPC', field: 'vpc', label: 'VPCs' },
  { key: 'EBS', field: 'ebs', label: 'EBS Volumes' },
  { key: 'RDS', field: 'rds', label: 'RDS Instances' },
  { key: 'Trail', field: 'cloudtrail', label: 'CloudTrail' },
  { key: 'KMS', field: 'kms', label: 'KMS Keys' },
  { key: 'Lambda', field: 'lambda', label: 'Lambda' },
  { key: 'EKS', field: 'eks', label: 'EKS Clusters' },
  { key: 'Secrets', field: 'secrets_manager', label: 'Secrets' },
  { key: 'GuardDuty', field: 'guardduty', label: 'GuardDuty' },
]

export function inventoryValue(service, countKey = 'count') {
  if (!service || service.coverage === 'failed' || service.status === 'error') return null
  const count = service[countKey]
  return Number.isFinite(count) ? count : null
}

export function infrastructureInventory(data) {
  if (!data) return []
  return INFRASTRUCTURE_SERVICES.map(({ key, field, countKey = 'count', label }) => ({
    key,
    field,
    label,
    value: inventoryValue(data[field], countKey),
  }))
}

export function verificationMessage(data) {
  const count = data?.total_findings ?? 0
  if (!isAssessmentComplete(data)) {
    return `Verification incomplete (${data?.status || 'unknown'}): ${count} confirmed finding(s). The fix has not been verified.`
  }
  return `Completed built-in checks: ${count} finding(s). Review whether the original issue is resolved; this scan does not prove the account is secure.`
}

export function targetedVerificationSummary(result) {
  const status = result?.verification_status
  const scope = result?.scope || 'Targeted single-resource inspection only; does not audit other AWS resources or security rules.'
  if (status === 'verified_fixed') {
    return {
      status,
      tone: 'success',
      badge: 'VERIFIED FIXED',
      text: result?.message || 'Verified fixed on the target resource.',
      scope,
    }
  }
  if (status === 'still_vulnerable') {
    return {
      status,
      tone: 'error',
      badge: 'STILL VULNERABLE',
      text: result?.message || 'Target resource still matches the security finding.',
      scope,
    }
  }
  return {
    status: 'verification_incomplete',
    tone: 'warning',
    badge: 'VERIFICATION INCOMPLETE',
    text: result?.message || 'Target-specific verification could not confirm remediation.',
    scope,
  }
}
