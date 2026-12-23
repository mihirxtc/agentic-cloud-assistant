// Pure frontend helpers for Phase 5.3 multi-region and multi-account posture trends.

export function formatShortTimestamp(iso) {
  if (typeof iso !== 'string' || !iso) return '—'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso.slice(0, 16)
  const month = String(date.getUTCMonth() + 1).padStart(2, '0')
  const day = String(date.getUTCDate()).padStart(2, '0')
  const hh = String(date.getUTCHours()).padStart(2, '0')
  const mm = String(date.getUTCMinutes()).padStart(2, '0')
  return `${month}-${day} ${hh}:${mm}`
}

export function buildTrendChartSeries(data) {
  const raw = Array.isArray(data?.series) ? data.series : []
  return raw.map((point) => ({
    scanId: point.scan_id || '',
    label: formatShortTimestamp(point.recorded_at),
    recordedAt: point.recorded_at || '',
    scope: `${point.account_name || point.account_id} · ${point.region}`,
    accountId: point.account_id || '',
    region: point.region || '',
    coverageStatus: point.coverage_status || 'failed',
    // Preserve null for incomplete/failed scans so Recharts never interpolates fake scores
    healthScore: point.coverage_status === 'complete' && typeof point.health_score === 'number'
      ? point.health_score
      : null,
    activeFindings: Number.isFinite(point.active_findings) ? point.active_findings : 0,
    high: Number.isFinite(point.high_findings) ? point.high_findings : 0,
    medium: Number.isFinite(point.medium_findings) ? point.medium_findings : 0,
    low: Number.isFinite(point.low_findings) ? point.low_findings : 0,
  }))
}

export function formatDelta(value, { invertGood = false } = {}) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return { text: '—', tone: 'muted' }
  if (value === 0) return { text: '0', tone: 'muted' }
  const sign = value > 0 ? '+' : ''
  const isGood = invertGood ? value < 0 : value > 0
  return {
    text: `${sign}${value}`,
    tone: isGood ? 'success' : 'error',
  }
}

export function postureScopeRows(data) {
  const scopes = Array.isArray(data?.latest_by_scope) ? data.latest_by_scope : []
  return scopes.map((scope) => ({
    key: `${scope.account_id}:${scope.region}`,
    accountId: scope.account_id,
    accountName: scope.account_name || scope.account_id,
    region: scope.region,
    coverageStatus: scope.coverage_status || 'failed',
    healthScore: scope.coverage_status === 'complete' && typeof scope.health_score === 'number'
      ? scope.health_score
      : null,
    scoreDelta: formatDelta(scope.score_delta, { invertGood: false }),
    activeFindings: Number.isFinite(scope.active_findings) ? scope.active_findings : 0,
    findingsDelta: formatDelta(scope.active_findings_delta, { invertGood: true }),
    highFindings: Number.isFinite(scope.high_findings) ? scope.high_findings : 0,
    mediumFindings: Number.isFinite(scope.medium_findings) ? scope.medium_findings : 0,
    lowFindings: Number.isFinite(scope.low_findings) ? scope.low_findings : 0,
    scanCount: Number.isFinite(scope.scan_count) ? scope.scan_count : 0,
    recordedAtLabel: formatShortTimestamp(scope.recorded_at),
  }))
}
