import { authFetch } from './session.js'

export function buildPostureTrendsUrl({ accountId = '', region = '', days = 30, limit = 200 } = {}) {
  const params = new URLSearchParams()
  if (typeof accountId === 'string' && accountId.trim()) params.set('account_id', accountId.trim())
  if (typeof region === 'string' && region.trim()) params.set('region', region.trim())
  if (Number.isFinite(Number(days)) && Number(days) > 0) params.set('days', String(Math.round(Number(days))))
  if (Number.isFinite(Number(limit)) && Number(limit) > 0) params.set('limit', String(Math.round(Number(limit))))
  const qs = params.toString()
  return `/reports/posture/trends${qs ? `?${qs}` : ''}`
}

export async function fetchPostureTrends({
  accountId = '',
  region = '',
  days = 30,
  limit = 200,
  fetcher = authFetch,
} = {}) {
  const url = buildPostureTrendsUrl({ accountId, region, days, limit })
  const response = await fetcher(url)
  if (!response.ok) {
    let detail = `Failed to load posture trends (${response.status}).`
    try {
      const payload = await response.json()
      if (typeof payload?.detail === 'string' && payload.detail) detail = payload.detail
    } catch {
      // Ignore non-JSON error payloads
    }
    throw new Error(detail)
  }
  return response.json()
}
