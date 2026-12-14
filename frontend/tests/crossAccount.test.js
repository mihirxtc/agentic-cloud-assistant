import test from 'node:test'
import assert from 'node:assert/strict'

import { sanitizePreferences } from '../src/utils/preferences.js'
import {
  createSchedule,
  deleteAwsAccount,
  deleteSchedule,
  listAwsAccounts,
  listNotifications,
  listSchedules,
  registerAwsAccount,
  updateAwsAccount,
  updateSchedule,
} from '../src/api/awsAccounts.js'
import { signIn } from '../src/api/session.js'

let modNum = 0
const freshIdentity = () => import(`../src/api/awsIdentity.js?p42=${modNum++}`)
const json = (body, status = 200) => new Response(JSON.stringify(body), { status })

test('preferences persist valid 12-digit accountId and omit invalid/empty values', () => {
  assert.deepEqual(sanitizePreferences({ model: 'groq', region: 'eu-west-1', accountId: '222222222222' }), {
    model: 'groq',
    region: 'eu-west-1',
    accountId: '222222222222',
  })
  assert.deepEqual(sanitizePreferences({ model: 'groq', region: 'eu-west-1', accountId: 'invalid' }), {
    model: 'groq',
    region: 'eu-west-1',
  })
})

test('refreshAwsIdentity forwards account_id and rejects account mismatch', async (t) => {
  const aws = await freshIdentity()
  const urls = []
  t.mock.method(globalThis, 'fetch', async (url) => {
    urls.push(url.toString())
    return json({
      aws_identity: {
        account_id: '222222222222',
        region: 'eu-west-1',
        partition: 'aws',
        arn: 'arn:aws:sts::222222222222:assumed-role/aca-readonly/s',
      },
    })
  })
  await aws.refreshAwsIdentity('eu-west-1', '222222222222')
  assert.equal(aws.getAwsState().identity.account_id, '222222222222')
  assert.match(urls[0], /account_id=222222222222/)

  await aws.refreshAwsIdentity('eu-west-1', '333333333333')
  assert.equal(aws.getAwsState().identity, null)
  assert.match(aws.getAwsState().error, /did not match/)
})

test('awsAccounts and schedules API helpers attach CSRF token on mutations', async (t) => {
  const calls = []
  t.mock.method(globalThis, 'fetch', async (url, options = {}) => {
    calls.push({ path: url.pathname, method: options.method || 'GET', csrf: options.headers?.get?.('X-CSRF-Token') })
    if (url.pathname === '/auth/login') {
      return json({ authenticated: true, username: 'admin', role: 'admin', csrf_token: 'csrf-p42', expires_at: 999 })
    }
    if (url.pathname === '/aws/accounts' && (options.method || 'GET') === 'GET') return json({ accounts: [], count: 0 })
    if (url.pathname === '/aws/accounts' && options.method === 'POST') return json({ account_id: '222222222222', external_id: 'ext123' }, 201)
    if (url.pathname === '/aws/accounts/222222222222' && options.method === 'PATCH') return json({ account_id: '222222222222', enabled: false })
    if (url.pathname === '/aws/accounts/222222222222' && options.method === 'DELETE') return json({ deleted: true })
    if (url.pathname === '/schedules' && (options.method || 'GET') === 'GET') return json({ scheduler_enabled: true, schedules: [] })
    if (url.pathname === '/schedules' && options.method === 'POST') return json({ schedule_id: 'sched_1' }, 201)
    if (url.pathname === '/schedules/sched_1' && options.method === 'PATCH') return json({ schedule_id: 'sched_1', enabled: false })
    if (url.pathname === '/schedules/sched_1' && options.method === 'DELETE') return json({ deleted: true })
    if (url.pathname === '/notifications') return json({ webhook_configured: true, deliveries: [] })
    return json({ detail: 'unexpected' }, 500)
  })

  await signIn('admin', 'admin-password-1234')
  await listAwsAccounts()
  const reg = await registerAwsAccount({ accountId: '222222222222', displayName: 'Sandbox', readRoleArn: 'arn:aws:iam::222222222222:role/r' })
  assert.equal(reg.external_id, 'ext123')
  await updateAwsAccount('222222222222', { enabled: false })
  await deleteAwsAccount('222222222222')
  await listSchedules()
  await createSchedule({ name: 'Hourly', operation: 'full_aws_scan', region: 'eu-west-1' })
  await updateSchedule('sched_1', { enabled: false })
  await deleteSchedule('sched_1')
  await listNotifications()

  const mutating = calls.filter((c) => ['POST', 'PATCH', 'DELETE'].includes(c.method) && c.path !== '/auth/login')
  assert.equal(mutating.length, 6)
  assert.ok(mutating.every((c) => c.csrf === 'csrf-p42'))
})
