import { authFetch } from './session.js'

export function buildExpiryTimestamp(days, now = new Date()) {
  const n = Number(days)
  if (!Number.isFinite(n) || n <= 0) return null
  return new Date(now.getTime() + n * 24 * 60 * 60 * 1000).toISOString()
}

async function parseError(response, fallback) {
  let detail = `${fallback} (${response.status}).`
  try {
    const payload = await response.json()
    if (typeof payload?.detail === 'string' && payload.detail) {
      detail = payload.detail
    }
  } catch {
    // Ignore non-JSON payloads
  }
  return detail
}

export async function listFindingStates({ includeExpired = false, accountId = '', fetcher = authFetch } = {}) {
  const params = new URLSearchParams()
  if (includeExpired) params.set('include_expired', 'true')
  if (accountId) params.set('account_id', accountId)
  const qs = params.toString()
  const response = await fetcher(`/findings/states${qs ? `?${qs}` : ''}`)
  if (!response.ok) throw new Error(await parseError(response, 'Failed to load finding states'))
  return response.json()
}

export async function setFindingState({
  findingId,
  state,
  reason = '',
  expiresAt = null,
  accountId = '',
  region = '',
  rule = '',
  resourceId = '',
  fetcher = authFetch,
}) {
  if (!findingId) throw new Error('Finding ID is required.')
  const response = await fetcher(`/findings/${encodeURIComponent(findingId)}/state`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      state,
      reason,
      expires_at: expiresAt || null,
      account_id: accountId || '',
      region: region || '',
      rule: rule || '',
      resource_id: resourceId || '',
    }),
  })
  if (!response.ok) throw new Error(await parseError(response, 'Failed to update finding state'))
  return response.json()
}

export async function clearFindingState(findingId, { fetcher = authFetch } = {}) {
  if (!findingId) throw new Error('Finding ID is required.')
  const response = await fetcher(`/findings/${encodeURIComponent(findingId)}/state`, {
    method: 'DELETE',
  })
  if (!response.ok) throw new Error(await parseError(response, 'Failed to restore finding'))
  return response.json()
}

export function applyFindingStateToAssessment(assessment, findingId, updatedRecord) {
  if (!assessment || !Array.isArray(assessment.findings)) return assessment
  const isCleared = !updatedRecord || updatedRecord.state === 'active'
  const findings = assessment.findings.map((finding) => {
    if (finding.finding_id !== findingId) return finding
    if (isCleared) {
      return { ...finding, lifecycle_state: 'active', state_detail: null }
    }
    return {
      ...finding,
      lifecycle_state: updatedRecord.state,
      state_detail: {
        state: updatedRecord.state,
        reason: updatedRecord.reason || '',
        actor: updatedRecord.actor || '',
        updated_at: updatedRecord.updated_at || null,
        expires_at: updatedRecord.expires_at || null,
      },
    }
  })
  const active = findings.filter((f) => f.lifecycle_state !== 'suppressed')
  const suppressedCount = findings.length - active.length
  const acknowledgedCount = findings.filter((f) => f.lifecycle_state === 'acknowledged').length
  const activeCounts = { HIGH: 0, MEDIUM: 0, LOW: 0 }
  for (const f of active) activeCounts[f.severity] = (activeCounts[f.severity] || 0) + 1

  let compliance = assessment.compliance
  if (compliance?.frameworks && typeof compliance.frameworks === 'object') {
    const activeByRule = {}
    const suppressedByRule = {}
    for (const f of findings) {
      if (f.lifecycle_state === 'suppressed') {
        suppressedByRule[f.rule] = [...(suppressedByRule[f.rule] || []), f.finding_id]
      } else {
        activeByRule[f.rule] = [...(activeByRule[f.rule] || []), f.finding_id]
      }
    }
    const nextFrameworks = {}
    for (const [fwId, fw] of Object.entries(compliance.frameworks)) {
      if (!fw || !Array.isArray(fw.controls)) {
        nextFrameworks[fwId] = fw
        continue
      }
      const counts = { pass: 0, fail: 0, unknown: 0, not_applicable: 0 }
      const nextControls = fw.controls.map((ctrl) => {
        const rules = Array.isArray(ctrl.rules) ? ctrl.rules : []
        const activeIds = rules.flatMap((r) => activeByRule[r] || []).filter(Boolean).sort()
        const suppressedIds = rules.flatMap((r) => suppressedByRule[r] || []).filter(Boolean)
        const unknownRules = Array.isArray(ctrl.unknown_rules) ? ctrl.unknown_rules : []
        const evaluated = Number.isFinite(ctrl.evaluated_resources) ? ctrl.evaluated_resources : 0
        let status = 'pass'
        if (activeIds.length > 0) status = 'fail'
        else if (unknownRules.length > 0) status = 'unknown'
        else if (evaluated === 0) status = 'not_applicable'
        counts[status] += 1
        return {
          ...ctrl,
          status,
          active_finding_count: activeIds.length,
          active_finding_ids: activeIds,
          suppressed_finding_count: suppressedIds.length,
        }
      })
      const applicable = counts.pass + counts.fail
      nextFrameworks[fwId] = {
        ...fw,
        passed: counts.pass,
        failed: counts.fail,
        unknown: counts.unknown,
        not_applicable: counts.not_applicable,
        pass_rate_pct: counts.unknown === 0 && applicable > 0 ? Math.round((counts.pass / applicable) * 100) : null,
        controls: nextControls,
      }
    }
    compliance = { ...compliance, frameworks: nextFrameworks }
  }

  return {
    ...assessment,
    findings,
    compliance,
    active_findings_count: active.length,
    suppressed_findings_count: suppressedCount,
    acknowledged_findings_count: acknowledgedCount,
    active_severity_counts: activeCounts,
  }
}
