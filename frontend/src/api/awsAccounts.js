import { authFetch } from './session.js'

async function parseJson(response, fallback) {
  let payload = null
  try { payload = await response.json() } catch { payload = null }
  if (!response.ok) {
    const detail = typeof payload?.detail === 'string' ? payload.detail : fallback
    throw new Error(detail)
  }
  return payload
}

export async function listAwsAccounts({ enabledOnly = false } = {}) {
  const qs = enabledOnly ? '?enabled_only=true' : ''
  const response = await authFetch(`/aws/accounts${qs}`)
  return parseJson(response, 'Failed to load AWS accounts')
}

export async function registerAwsAccount({
  accountId,
  displayName,
  readRoleArn,
  writeRoleArn = '',
  externalId = '',
  defaultRegion = 'us-east-1',
  enabled = true,
}) {
  const response = await authFetch('/aws/accounts', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      account_id: accountId,
      display_name: displayName,
      read_role_arn: readRoleArn,
      write_role_arn: writeRoleArn,
      external_id: externalId,
      default_region: defaultRegion,
      enabled,
    }),
  })
  return parseJson(response, 'Failed to register AWS account')
}

export async function updateAwsAccount(accountId, updates) {
  const body = {}
  if (updates.displayName !== undefined) body.display_name = updates.displayName
  if (updates.readRoleArn !== undefined) body.read_role_arn = updates.readRoleArn
  if (updates.writeRoleArn !== undefined) body.write_role_arn = updates.writeRoleArn
  if (updates.externalId !== undefined) body.external_id = updates.externalId
  if (updates.rotateExternalId) body.rotate_external_id = true
  if (updates.defaultRegion !== undefined) body.default_region = updates.defaultRegion
  if (updates.enabled !== undefined) body.enabled = updates.enabled
  const response = await authFetch(`/aws/accounts/${encodeURIComponent(accountId)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  return parseJson(response, 'Failed to update AWS account')
}

export async function deleteAwsAccount(accountId) {
  const response = await authFetch(`/aws/accounts/${encodeURIComponent(accountId)}`, {
    method: 'DELETE',
  })
  return parseJson(response, 'Failed to delete AWS account')
}

export async function listSchedules() {
  const response = await authFetch('/schedules')
  return parseJson(response, 'Failed to load schedules')
}

export async function createSchedule({
  name,
  operation,
  accountId = '',
  region = 'us-east-1',
  intervalMinutes = 60,
  enabled = true,
  notifyOnNewHigh = true,
  notifyOnBudgetAlert = true,
  costAnomalyPct = null,
}) {
  const body = {
    name,
    operation,
    account_id: accountId,
    region,
    interval_minutes: Number(intervalMinutes),
    enabled,
    notify_on_new_high: notifyOnNewHigh,
    notify_on_budget_alert: notifyOnBudgetAlert,
  }
  if (costAnomalyPct !== null && costAnomalyPct !== '' && !Number.isNaN(Number(costAnomalyPct))) {
    body.cost_anomaly_pct = Number(costAnomalyPct)
  }
  const response = await authFetch('/schedules', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  return parseJson(response, 'Failed to create schedule')
}

export async function updateSchedule(scheduleId, updates) {
  const body = {}
  if (updates.name !== undefined) body.name = updates.name
  if (updates.intervalMinutes !== undefined) body.interval_minutes = Number(updates.intervalMinutes)
  if (updates.enabled !== undefined) body.enabled = updates.enabled
  if (updates.notifyOnNewHigh !== undefined) body.notify_on_new_high = updates.notifyOnNewHigh
  if (updates.notifyOnBudgetAlert !== undefined) body.notify_on_budget_alert = updates.notifyOnBudgetAlert
  if (updates.costAnomalyPct !== undefined) body.cost_anomaly_pct = updates.costAnomalyPct
  const response = await authFetch(`/schedules/${encodeURIComponent(scheduleId)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  return parseJson(response, 'Failed to update schedule')
}

export async function deleteSchedule(scheduleId) {
  const response = await authFetch(`/schedules/${encodeURIComponent(scheduleId)}`, {
    method: 'DELETE',
  })
  return parseJson(response, 'Failed to delete schedule')
}

export async function listNotifications({ limit = 25 } = {}) {
  const response = await authFetch(`/notifications?limit=${encodeURIComponent(String(limit))}`)
  return parseJson(response, 'Failed to load notifications')
}
