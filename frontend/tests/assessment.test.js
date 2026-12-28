import test from 'node:test'
import assert from 'node:assert/strict'
import {
  infrastructureInventory,
  isAssessmentComplete,
  inventoryValue,
  targetedVerificationSummary,
  verificationMessage,
} from '../src/utils/assessment.js'

test('incomplete or legacy responses cannot receive a complete assessment score', () => {
  for (const status of ['partial', 'failed', undefined]) {
    assert.equal(isAssessmentComplete({ status, findings: [] }), false)
    assert.match(verificationMessage({ status, total_findings: 0 }), /not been verified/)
  }
  assert.equal(isAssessmentComplete({ status: 'complete', coverage: { status: 'partial' } }), false)
  assert.equal(isAssessmentComplete({ status: 'complete', coverage: { status: 'complete' } }), true)
})

test('inventory distinguishes unknown from a verified empty service', () => {
  assert.equal(inventoryValue(undefined), null)
  assert.equal(inventoryValue({ status: 'error', count: 0 }), null)
  assert.equal(inventoryValue({ status: 'ok', coverage: 'complete', count: 0 }), 0)
  assert.equal(inventoryValue({ status: 'partial', count: 2 }), 2)
  assert.equal(inventoryValue({ status: 'ok', user_count: 3 }, 'user_count'), 3)
})

test('infrastructureInventory covers all 13 AWS services and preserves unknown on denied/missing services', () => {
  const tiles = infrastructureInventory({
    ec2: { status: 'ok', coverage: 'complete', count: 2 },
    s3: { status: 'ok', coverage: 'complete', count: 1 },
    iam: { status: 'ok', coverage: 'complete', user_count: 4 },
    security_groups: { status: 'ok', coverage: 'complete', count: 3 },
    vpc: { status: 'ok', coverage: 'complete', count: 1 },
    ebs: { status: 'ok', coverage: 'complete', count: 5 },
    rds: { status: 'error', coverage: 'failed', count: 0 },
    cloudtrail: { status: 'ok', coverage: 'complete', count: 0 },
    kms: { status: 'ok', coverage: 'complete', count: 2 },
    lambda: { status: 'ok', coverage: 'complete', count: 6 },
    eks: { status: 'error', coverage: 'failed', count: 0 },
    secrets_manager: { status: 'ok', coverage: 'complete', count: 4 },
    guardduty: { status: 'ok', coverage: 'complete', count: 1 },
  })
  assert.equal(tiles.length, 13)
  assert.deepEqual(
    Object.fromEntries(tiles.map((t) => [t.key, t.value])),
    {
      EC2: 2, S3: 1, IAM: 4, SG: 3, VPC: 1, EBS: 5, RDS: null,
      Trail: 0, KMS: 2, Lambda: 6, EKS: null, Secrets: 4, GuardDuty: 1,
    },
  )
  assert.deepEqual(infrastructureInventory(null), [])
})

test('complete zero-finding rescans do not claim an individual fix is confirmed', () => {
  const message = verificationMessage({ status: 'complete', coverage: { status: 'complete' }, total_findings: 0 })
  assert.match(message, /Review whether the original issue is resolved/)
  assert.doesNotMatch(message, /Fix confirmed/)
})

test('targetedVerificationSummary maps verified_fixed, still_vulnerable, and verification_incomplete safely', () => {
  const fixed = targetedVerificationSummary({
    verification_status: 'verified_fixed',
    message: 'Verified fixed: SSH_PORT_OPEN is no longer present on sg-123.',
  })
  assert.equal(fixed.tone, 'success')
  assert.equal(fixed.badge, 'VERIFIED FIXED')
  assert.match(fixed.scope, /Targeted single-resource inspection only/)

  const vuln = targetedVerificationSummary({
    verification_status: 'still_vulnerable',
    message: 'Security group sg-123 still triggers SSH_PORT_OPEN.',
  })
  assert.equal(vuln.tone, 'error')
  assert.equal(vuln.badge, 'STILL VULNERABLE')

  const inc = targetedVerificationSummary({ verification_status: 'verification_incomplete' })
  assert.equal(inc.tone, 'warning')
  assert.equal(inc.badge, 'VERIFICATION INCOMPLETE')
  assert.equal(targetedVerificationSummary(null).status, 'verification_incomplete')
})
