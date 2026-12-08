import test from 'node:test'
import assert from 'node:assert/strict'

import {
  applyFindingStateToAssessment,
  buildExpiryTimestamp,
  clearFindingState,
  listFindingStates,
  setFindingState,
} from '../src/api/findings.js'

test('buildExpiryTimestamp returns future UTC ISO timestamp or null', () => {
  const now = new Date('2026-12-08T00:00:00.000Z')
  assert.equal(buildExpiryTimestamp('', now), null)
  assert.equal(buildExpiryTimestamp(0, now), null)
  assert.equal(buildExpiryTimestamp(30, now), '2027-01-07T00:00:00.000Z')
})

test('setFindingState posts payload and surfaces server errors', async () => {
  const calls = []
  const okFetcher = async (url, init) => {
    calls.push({ url, init })
    return {
      ok: true,
      status: 200,
      json: async () => ({
        finding_id: 'fnd_abc123',
        state: 'suppressed',
        reason: 'Sandbox test resource',
        actor: 'admin',
        expires_at: '2027-01-07T00:00:00+00:00',
      }),
    }
  }

  const res = await setFindingState({
    findingId: 'fnd_abc123',
    state: 'suppressed',
    reason: 'Sandbox test resource',
    expiresAt: '2027-01-07T00:00:00.000Z',
    accountId: '111111111111',
    region: 'eu-west-1',
    rule: 'EBS_VOLUME_UNENCRYPTED',
    resourceId: 'vol-123',
    fetcher: okFetcher,
  })
  assert.equal(res.state, 'suppressed')
  assert.equal(calls.length, 1)
  assert.equal(calls[0].url, '/findings/fnd_abc123/state')
  assert.equal(calls[0].init.method, 'POST')
  assert.equal(JSON.parse(calls[0].init.body).rule, 'EBS_VOLUME_UNENCRYPTED')

  const badFetcher = async () => ({
    ok: false,
    status: 400,
    json: async () => ({ detail: 'reason is required' }),
  })
  await assert.rejects(
    () => setFindingState({ findingId: 'fnd_abc123', state: 'suppressed', reason: '', fetcher: badFetcher }),
    /reason is required/,
  )
})

test('clearFindingState and listFindingStates call authenticated routes', async () => {
  const calls = []
  const fetcher = async (url, init) => {
    calls.push({ url, method: init?.method || 'GET' })
    return { ok: true, status: 200, json: async () => ({ states: [], count: 0, cleared: true }) }
  }
  await listFindingStates({ includeExpired: true, accountId: '111111111111', fetcher })
  await clearFindingState('fnd_abc123', { fetcher })
  assert.deepEqual(calls, [
    { url: '/findings/states?include_expired=true&account_id=111111111111', method: 'GET' },
    { url: '/findings/fnd_abc123/state', method: 'DELETE' },
  ])
})

test('applyFindingStateToAssessment updates lifecycle state and active/suppressed counts', () => {
  const base = {
    findings: [
      { finding_id: 'fnd_1', severity: 'HIGH', lifecycle_state: 'active', state_detail: null },
      { finding_id: 'fnd_2', severity: 'MEDIUM', lifecycle_state: 'active', state_detail: null },
    ],
  }
  const suppressed = applyFindingStateToAssessment(base, 'fnd_1', {
    state: 'suppressed',
    reason: 'Accepted sandbox exception',
    actor: 'admin',
    updated_at: '2026-12-08T12:00:00+00:00',
    expires_at: '2027-01-08T12:00:00+00:00',
  })
  assert.equal(suppressed.active_findings_count, 1)
  assert.equal(suppressed.suppressed_findings_count, 1)
  assert.deepEqual(suppressed.active_severity_counts, { HIGH: 0, MEDIUM: 1, LOW: 0 })
  assert.equal(suppressed.findings[0].lifecycle_state, 'suppressed')
  assert.equal(suppressed.findings[0].state_detail.reason, 'Accepted sandbox exception')

  const restored = applyFindingStateToAssessment(suppressed, 'fnd_1', { state: 'active', cleared: true })
  assert.equal(restored.active_findings_count, 2)
  assert.equal(restored.suppressed_findings_count, 0)
  assert.equal(restored.findings[0].lifecycle_state, 'active')
  assert.equal(restored.findings[0].state_detail, null)
})
