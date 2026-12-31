import assert from 'node:assert/strict'
import test from 'node:test'

import {
  buildComplianceAuditUrl,
  buildEvidenceReportUrl,
  buildFindingsCsvUrl,
  buildSarifReportUrl,
  fetchEvidenceReport,
} from '../src/api/reports.js'

test('buildEvidenceReportUrl builds safe query parameters for markdown and json', () => {
  assert.equal(
    buildEvidenceReportUrl({ executionId: 'exec_123', format: 'markdown', download: true }),
    '/reports/evidence?format=markdown&execution_id=exec_123&download=true',
  )
  assert.equal(
    buildEvidenceReportUrl({
      beforeScanId: 'scan_a',
      afterScanId: 'scan_b',
      format: 'json',
    }),
    '/reports/evidence?format=json&before_scan_id=scan_a&after_scan_id=scan_b',
  )
})

test('fetchEvidenceReport returns content, sanitized filename, and mime type', async () => {
  const seen = []
  const fetcher = async (url) => {
    seen.push(url)
    return new Response('# Report\n', { status: 200, headers: { 'Content-Type': 'text/markdown' } })
  }
  const result = await fetchEvidenceReport({
    executionId: 'exec/unsafe id',
    format: 'markdown',
    download: true,
    fetcher,
  })
  assert.equal(seen[0], '/reports/evidence?format=markdown&execution_id=exec%2Funsafe+id&download=true')
  assert.equal(result.content, '# Report\n')
  assert.equal(result.filename, 'aca-evidence-exec_unsafe_id.md')
  assert.equal(result.mimeType, 'text/markdown;charset=utf-8')
})

test('audit export URLs scope SARIF, CSV, and compliance reports by scan identity', () => {
  assert.equal(
    buildSarifReportUrl({ scanId: 'scan_1', accountId: '111111111111', region: 'eu-west-1', download: true }),
    '/reports/sarif?scan_id=scan_1&account_id=111111111111&region=eu-west-1&download=true',
  )
  assert.equal(
    buildFindingsCsvUrl({ scanId: 'scan_1' }),
    '/reports/findings.csv?scan_id=scan_1',
  )
  assert.equal(
    buildComplianceAuditUrl({ scanId: 'scan_1', format: 'markdown', download: true }),
    '/reports/compliance?scan_id=scan_1&download=true&format=markdown',
  )
})

test('fetchEvidenceReport requires an ID and surfaces server error detail', async () => {
  await assert.rejects(() => fetchEvidenceReport({}), /Specify an execution or scan ID/)

  const fetcher = async () =>
    new Response(JSON.stringify({ detail: 'Execution does not exist' }), {
      status: 404,
      headers: { 'Content-Type': 'application/json' },
    })
  await assert.rejects(
    () => fetchEvidenceReport({ executionId: 'missing', format: 'json', fetcher }),
    /Execution does not exist/,
  )
})
