import assert from 'node:assert/strict'
import test from 'node:test'

import { buildPostureTrendsUrl, fetchPostureTrends } from '../src/api/posture.js'
import { buildTrendChartSeries, formatDelta, postureScopeRows } from '../src/utils/posture.js'

test('buildPostureTrendsUrl builds clean query strings and fetchPostureTrends parses responses', async () => {
  assert.equal(
    buildPostureTrendsUrl({ accountId: '111111111111', region: 'eu-west-1', days: 90, limit: 100 }),
    '/reports/posture/trends?account_id=111111111111&region=eu-west-1&days=90&limit=100',
  )
  assert.equal(buildPostureTrendsUrl({ days: 7 }), '/reports/posture/trends?days=7&limit=200')

  const seen = []
  const okFetcher = async (url) => {
    seen.push(url)
    return { ok: true, status: 200, json: async () => ({ summary: { total_snapshots: 2 }, series: [] }) }
  }
  const result = await fetchPostureTrends({ accountId: '111111111111', days: 30, fetcher: okFetcher })
  assert.equal(result.summary.total_snapshots, 2)
  assert.equal(seen[0], '/reports/posture/trends?account_id=111111111111&days=30&limit=200')

  const badFetcher = async () => ({
    ok: false,
    status: 400,
    json: async () => ({ detail: 'account_id must be a 12-digit AWS account ID' }),
  })
  await assert.rejects(
    () => fetchPostureTrends({ accountId: 'bad', fetcher: badFetcher }),
    /12-digit AWS account ID/,
  )
})

test('buildTrendChartSeries preserves null healthScore for incomplete scans and formats deltas', () => {
  const series = buildTrendChartSeries({
    series: [
      {
        scan_id: 'scan_1',
        recorded_at: '2026-12-20T10:15:00+00:00',
        account_id: '111111111111',
        account_name: 'Prod',
        region: 'us-east-1',
        coverage_status: 'complete',
        health_score: 88,
        active_findings: 2,
        high_findings: 1,
        medium_findings: 1,
        low_findings: 0,
      },
      {
        scan_id: 'scan_2',
        recorded_at: '2026-12-21T10:15:00+00:00',
        account_id: '111111111111',
        account_name: 'Prod',
        region: 'us-east-1',
        coverage_status: 'partial',
        health_score: 100, // even if unexpectedly populated, partial must normalize to null
        active_findings: 1,
        high_findings: 1,
        medium_findings: 0,
        low_findings: 0,
      },
    ],
  })
  assert.equal(series.length, 2)
  assert.equal(series[0].label, '12-20 10:15')
  assert.equal(series[0].healthScore, 88)
  assert.equal(series[1].healthScore, null)

  assert.deepEqual(formatDelta(5), { text: '+5', tone: 'success' })
  assert.deepEqual(formatDelta(-5), { text: '-5', tone: 'error' })
  assert.deepEqual(formatDelta(-2, { invertGood: true }), { text: '-2', tone: 'success' })
  assert.deepEqual(formatDelta(2, { invertGood: true }), { text: '+2', tone: 'error' })
  assert.deepEqual(formatDelta(null), { text: '—', tone: 'muted' })
})

test('postureScopeRows maps latest multi-account scope summaries cleanly', () => {
  const rows = postureScopeRows({
    latest_by_scope: [
      {
        account_id: '111111111111',
        account_name: 'Sandbox',
        region: 'eu-west-1',
        coverage_status: 'complete',
        health_score: 95,
        score_delta: 10,
        active_findings: 1,
        active_findings_delta: -2,
        high_findings: 0,
        medium_findings: 1,
        low_findings: 0,
        scan_count: 4,
        recorded_at: '2026-12-23T14:00:00+00:00',
      },
    ],
  })
  assert.equal(rows.length, 1)
  assert.equal(rows[0].key, '111111111111:eu-west-1')
  assert.equal(rows[0].scoreDelta.text, '+10')
  assert.equal(rows[0].scoreDelta.tone, 'success')
  assert.equal(rows[0].findingsDelta.text, '-2')
  assert.equal(rows[0].findingsDelta.tone, 'success')
})
