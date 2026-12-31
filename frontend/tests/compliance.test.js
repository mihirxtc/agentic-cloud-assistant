import assert from 'node:assert/strict'
import test from 'node:test'

import { applyFindingStateToAssessment } from '../src/api/findings.js'
import {
  complianceFrameworksView,
  complianceStatusBadge,
  filterFindingsByFramework,
  findingComplianceBadges,
} from '../src/utils/compliance.js'

test('complianceFrameworksView normalizes frameworks and handles missing compliance', () => {
  assert.deepEqual(complianceFrameworksView(null), [])
  assert.deepEqual(complianceFrameworksView({}), [])

  const view = complianceFrameworksView({
    compliance: {
      frameworks: {
        CIS_AWS_3_0: {
          framework_id: 'CIS_AWS_3_0',
          short_name: 'CIS AWS v3.0',
          name: 'CIS AWS Foundations Benchmark',
          version: '3.0',
          scope_note: 'Built-in subset only.',
          total_controls: 17,
          passed: 12,
          failed: 2,
          unknown: 0,
          not_applicable: 3,
          pass_rate_pct: 86,
          controls: [{ control_id: '3.6', status: 'fail', title: 'KMS rotation' }],
        },
        SOC2: {
          framework_id: 'SOC2',
          short_name: 'SOC 2',
          total_controls: 6,
          passed: 4,
          failed: 1,
          unknown: 1,
          not_applicable: 0,
          pass_rate_pct: null,
          controls: [],
        },
        NIST_800_53: {
          framework_id: 'NIST_800_53',
          short_name: 'NIST 800-53 Rev. 5',
          total_controls: 8,
          passed: 6,
          failed: 1,
          unknown: 1,
          not_applicable: 0,
          pass_rate_pct: null,
          controls: [],
        },
        PCI_DSS_4_0: {
          framework_id: 'PCI_DSS_4_0',
          short_name: 'PCI-DSS v4.0',
          total_controls: 7,
          passed: 5,
          failed: 2,
          unknown: 0,
          not_applicable: 0,
          pass_rate_pct: 71,
          controls: [],
        },
      },
    },
  })
  assert.equal(view.length, 4)
  assert.equal(view[0].shortName, 'CIS AWS v3.0')
  assert.equal(view[0].passRatePct, 86)
  assert.equal(view[1].passRatePct, null)
  assert.equal(view[1].unknown, 1)
  assert.equal(view[2].shortName, 'NIST 800-53 Rev. 5')
  assert.equal(view[2].passRatePct, null)
  assert.equal(view[3].shortName, 'PCI-DSS v4.0')
  assert.equal(view[3].passRatePct, 71)
})

test('findingComplianceBadges and filterFindingsByFramework format and filter accurately', () => {
  const findings = [
    {
      finding_id: 'fnd_1',
      rule: 'KMS_KEY_ROTATION_DISABLED',
      compliance: [
        { framework: 'CIS_AWS_3_0', framework_name: 'CIS AWS v3.0', control_id: '3.6', title: 'KMS rotation' },
        { framework: 'SOC2', framework_name: 'SOC 2', control_id: 'CC6.7', title: 'Encryption' },
        { framework: 'NIST_800_53', framework_name: 'NIST 800-53 Rev. 5', control_id: 'SC-12', title: 'Key management' },
        { framework: 'PCI_DSS_4_0', framework_name: 'PCI-DSS v4.0', control_id: '3.7.4', title: 'Cryptoperiod' },
      ],
    },
    {
      finding_id: 'fnd_2',
      rule: 'LAMBDA_RUNTIME_DEPRECATED',
      compliance: [
        { framework: 'SOC2', framework_name: 'SOC 2', control_id: 'CC7.1', title: 'Vulnerability management' },
      ],
    },
  ]

  const badges = findingComplianceBadges(findings[0])
  assert.deepEqual(
    badges.map((b) => b.label),
    ['CIS AWS v3.0 3.6', 'SOC 2 CC6.7', 'NIST 800-53 Rev. 5 SC-12', 'PCI-DSS v4.0 3.7.4'],
  )
  assert.equal(filterFindingsByFramework(findings, '').length, 2)
  assert.equal(filterFindingsByFramework(findings, 'CIS_AWS_3_0').length, 1)
  assert.equal(filterFindingsByFramework(findings, 'SOC2').length, 2)
  assert.equal(filterFindingsByFramework(findings, 'NIST_800_53').length, 1)
  assert.equal(filterFindingsByFramework(findings, 'PCI_DSS_4_0').length, 1)
  assert.deepEqual(complianceStatusBadge('pass'), { cls: 'success', label: 'PASS' })
  assert.deepEqual(complianceStatusBadge('fail'), { cls: 'high', label: 'FAIL' })
  assert.deepEqual(complianceStatusBadge('unknown'), { cls: 'medium', label: 'UNKNOWN' })
  assert.deepEqual(complianceStatusBadge('not_applicable'), { cls: 'low', label: 'N/A' })
})

test('applyFindingStateToAssessment recomputes compliance rollup without hiding unknown controls', () => {
  const base = {
    findings: [
      { finding_id: 'fnd_kms', rule: 'KMS_KEY_ROTATION_DISABLED', severity: 'MEDIUM', lifecycle_state: 'active', state_detail: null },
    ],
    compliance: {
      frameworks: {
        CIS_AWS_3_0: {
          framework_id: 'CIS_AWS_3_0',
          short_name: 'CIS AWS v3.0',
          total_controls: 3,
          passed: 0,
          failed: 1,
          unknown: 1,
          not_applicable: 1,
          pass_rate_pct: null,
          controls: [
            { control_id: '3.6', status: 'fail', rules: ['KMS_KEY_ROTATION_DISABLED'], evaluated_resources: 1, unknown_rules: [] },
            { control_id: '2.1.4', status: 'unknown', rules: ['S3_BUCKET_PUBLIC'], evaluated_resources: 0, unknown_rules: ['S3_BUCKET_PUBLIC'] },
            { control_id: '2.3.1', status: 'not_applicable', rules: ['RDS_SNAPSHOT_PUBLIC'], evaluated_resources: 0, unknown_rules: [] },
          ],
        },
      },
    },
  }

  const suppressed = applyFindingStateToAssessment(base, 'fnd_kms', {
    state: 'suppressed',
    reason: 'Accepted exception',
    actor: 'admin',
  })
  const fw = suppressed.compliance.frameworks.CIS_AWS_3_0
  assert.equal(fw.passed, 1)
  assert.equal(fw.failed, 0)
  assert.equal(fw.unknown, 1)
  assert.equal(fw.not_applicable, 1)
  assert.equal(fw.pass_rate_pct, null) // unknown control must keep pass_rate_pct null
  assert.equal(fw.controls[0].status, 'pass')
  assert.equal(fw.controls[0].suppressed_finding_count, 1)
  assert.equal(fw.controls[1].status, 'unknown')
})
