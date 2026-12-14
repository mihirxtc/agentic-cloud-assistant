import { authFetch } from './session.js'

async function parseJson(response, fallbackMessage) {
  let payload = null
  try { payload = await response.json() } catch { payload = null }
  if (!response.ok) {
    const detail = typeof payload?.detail === 'string' ? payload.detail : fallbackMessage
    throw new Error(detail)
  }
  return payload
}

export async function listUsers() {
  const response = await authFetch('/auth/users')
  return parseJson(response, 'Failed to load users')
}

export async function createUser({ username, password, role, email = '', displayName = '' }) {
  const response = await authFetch('/auth/users', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username,
      password,
      role,
      email,
      display_name: displayName,
    }),
  })
  return parseJson(response, 'Failed to create user')
}

export async function updateUser(username, updates) {
  const body = {}
  if (updates.role !== undefined) body.role = updates.role
  if (updates.password !== undefined) body.password = updates.password
  if (updates.email !== undefined) body.email = updates.email
  if (updates.displayName !== undefined) body.display_name = updates.displayName
  if (updates.disabled !== undefined) body.disabled = updates.disabled
  const response = await authFetch(`/auth/users/${encodeURIComponent(username)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  return parseJson(response, 'Failed to update user')
}

export async function deleteUser(username) {
  const response = await authFetch(`/auth/users/${encodeURIComponent(username)}`, {
    method: 'DELETE',
  })
  return parseJson(response, 'Failed to delete user')
}

export async function listAuditEvents({ limit = 50, eventType = '', actor = '' } = {}) {
  const params = new URLSearchParams({ limit: String(limit) })
  if (eventType) params.set('event_type', eventType)
  if (actor) params.set('actor', actor)
  const response = await authFetch(`/auth/audit-events?${params.toString()}`)
  return parseJson(response, 'Failed to load audit events')
}
