import test from 'node:test'
import assert from 'node:assert/strict'

import {
  approvalEligibility,
  canAdmin,
  canApprove,
  canPropose,
  hasRole,
  oidcErrorMessage,
} from '../src/utils/rbac.js'
import { createUser, deleteUser, listAuditEvents, listUsers, updateUser } from '../src/api/users.js'
import { fetchAuthProviders, signIn } from '../src/api/session.js'

const json = (body, status = 200) => new Response(JSON.stringify(body), { status })

test('role hierarchy helpers enforce viewer < operator < approver < admin', () => {
  const viewer = { role: 'viewer', username: 'alice' }
  const operator = { role: 'operator', username: 'bob' }
  const approver = { role: 'approver', username: 'carol' }
  const admin = { role: 'admin', username: 'dave' }

  assert.equal(hasRole(viewer, 'viewer'), true)
  assert.equal(canPropose(viewer), false)
  assert.equal(canApprove(viewer), false)
  assert.equal(canAdmin(viewer), false)

  assert.equal(canPropose(operator), true)
  assert.equal(canApprove(operator), false)

  assert.equal(canPropose(approver), true)
  assert.equal(canApprove(approver), true)
  assert.equal(canAdmin(approver), false)

  assert.equal(canAdmin(admin), true)
  assert.equal(hasRole(null, 'viewer'), false)
  assert.equal(hasRole({ role: 'unknown' }, 'viewer'), false)
})

test('approvalEligibility enforces approver role and optional distinct-approver rule', () => {
  const proposal = { execution_id: 'exec-1', proposed_by: 'carol' }

  assert.equal(approvalEligibility({ username: 'bob', role: 'operator' }, proposal).allowed, false)
  assert.equal(
    approvalEligibility({ username: 'carol', role: 'approver', require_distinct_approver: false }, proposal).allowed,
    true,
  )
  const selfBlocked = approvalEligibility(
    { username: 'carol', role: 'approver', require_distinct_approver: true },
    proposal,
  )
  assert.equal(selfBlocked.allowed, false)
  assert.match(selfBlocked.reason, /Two-person approval/)

  const peerAllowed = approvalEligibility(
    { username: 'dave', role: 'approver', require_distinct_approver: true },
    proposal,
  )
  assert.equal(peerAllowed.allowed, true)
})

test('oidcErrorMessage maps callback error codes to user-facing copy', () => {
  assert.match(oidcErrorMessage('oidc_role_denied'), /role/i)
  assert.match(oidcErrorMessage('oidc_account_disabled'), /disabled/i)
  assert.match(oidcErrorMessage('oidc_verification_failed'), /verified/i)
  assert.equal(oidcErrorMessage(''), '')
})

test('admin users API and auth providers carry CSRF headers on mutations', async (t) => {
  const calls = []
  t.mock.method(globalThis, 'fetch', async (url, options = {}) => {
    calls.push({ path: url.pathname, search: url.search, method: options.method || 'GET', csrf: options.headers?.get?.('X-CSRF-Token') })
    if (url.pathname === '/auth/login') {
      return json({ authenticated: true, username: 'dave', role: 'admin', csrf_token: 'csrf-admin', expires_at: 999 })
    }
    if (url.pathname === '/auth/providers') {
      return json({ local: true, oidc: { enabled: true, display_name: 'Okta', login_path: '/auth/oidc/login' } })
    }
    if (url.pathname === '/auth/users' && (options.method || 'GET') === 'GET') {
      return json({ users: [{ username: 'alice', role: 'viewer' }] })
    }
    if (url.pathname === '/auth/users' && options.method === 'POST') {
      return json({ username: 'bob', role: 'operator' }, 201)
    }
    if (url.pathname === '/auth/users/bob' && options.method === 'PATCH') {
      return json({ username: 'bob', role: 'approver' })
    }
    if (url.pathname === '/auth/users/bob' && options.method === 'DELETE') {
      return json({ username: 'bob', deleted: true })
    }
    if (url.pathname === '/auth/audit-events') {
      return json({ events: [{ sequence: 1, event_type: 'user_created' }], count: 1 })
    }
    return json({ detail: 'unexpected' }, 500)
  })

  await signIn('dave', 'admin-password-1234')
  const providers = await fetchAuthProviders()
  assert.equal(providers.oidc.enabled, true)

  const listed = await listUsers()
  assert.equal(listed.users.length, 1)

  const created = await createUser({ username: 'bob', password: 'member-password-1234', role: 'operator' })
  assert.equal(created.role, 'operator')

  const updated = await updateUser('bob', { role: 'approver' })
  assert.equal(updated.role, 'approver')

  const deleted = await deleteUser('bob')
  assert.equal(deleted.deleted, true)

  const audit = await listAuditEvents({ limit: 25, eventType: 'user_created' })
  assert.equal(audit.count, 1)

  const mutating = calls.filter((c) => ['POST', 'PATCH', 'DELETE'].includes(c.method) && c.path !== '/auth/login')
  assert.equal(mutating.length, 3)
  assert.ok(mutating.every((c) => c.csrf === 'csrf-admin'))
})
