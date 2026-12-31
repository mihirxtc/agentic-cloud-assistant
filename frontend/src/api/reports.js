import { authFetch } from './session.js'

export function buildEvidenceReportUrl({
  executionId = '',
  beforeScanId = '',
  afterScanId = '',
  format = 'markdown',
  download = false,
} = {}) {
  const fmt = format === 'json' ? 'json' : 'markdown'
  const params = new URLSearchParams({ format: fmt })
  if (executionId) params.set('execution_id', executionId)
  if (beforeScanId) params.set('before_scan_id', beforeScanId)
  if (afterScanId) params.set('after_scan_id', afterScanId)
  if (download) params.set('download', 'true')
  return `/reports/evidence?${params.toString()}`
}

export async function fetchEvidenceReport({
  executionId = '',
  beforeScanId = '',
  afterScanId = '',
  format = 'markdown',
  download = false,
  fetcher = authFetch,
} = {}) {
  if (!executionId && !beforeScanId && !afterScanId) {
    throw new Error('Specify an execution or scan ID to export an evidence report.')
  }
  const fmt = format === 'json' ? 'json' : 'markdown'
  const url = buildEvidenceReportUrl({ executionId, beforeScanId, afterScanId, format: fmt, download })
  const response = await fetcher(url)
  if (!response.ok) {
    let detail = `Evidence export failed (${response.status}).`
    try {
      const payload = await response.json()
      if (payload?.detail) detail = String(payload.detail)
    } catch {
      // Ignore non-JSON error payloads
    }
    throw new Error(detail)
  }
  const content = await response.text()
  const ext = fmt === 'json' ? 'json' : 'md'
  const label = (executionId || beforeScanId || afterScanId || 'report').replace(/[^A-Za-z0-9_.-]+/g, '_')
  const mimeType = fmt === 'json' ? 'application/json;charset=utf-8' : 'text/markdown;charset=utf-8'
  return { content, filename: `aca-evidence-${label}.${ext}`, mimeType }
}

export async function downloadEvidenceReport(options) {
  const { content, filename, mimeType } = await fetchEvidenceReport({ ...options, download: true })
  const blob = new Blob([content], { type: mimeType })
  const href = URL.createObjectURL(blob)
  try {
    const link = document.createElement('a')
    link.href = href
    link.download = filename
    document.body.appendChild(link)
    link.click()
    link.remove()
  } finally {
    URL.revokeObjectURL(href)
  }
  return filename
}

function scopedReportParams({ scanId = '', accountId = '', region = '', download = false } = {}) {
  const params = new URLSearchParams()
  if (scanId) params.set('scan_id', scanId)
  if (accountId) params.set('account_id', accountId)
  if (region) params.set('region', region)
  if (download) params.set('download', 'true')
  return params
}

export function buildSarifReportUrl(options = {}) {
  const params = scopedReportParams(options)
  return `/reports/sarif?${params.toString()}`
}

export function buildFindingsCsvUrl(options = {}) {
  const params = scopedReportParams(options)
  return `/reports/findings.csv?${params.toString()}`
}

export function buildComplianceAuditUrl({
  scanId = '',
  accountId = '',
  region = '',
  format = 'json',
  download = false,
} = {}) {
  const fmt = format === 'markdown' || format === 'csv' ? format : 'json'
  const params = scopedReportParams({ scanId, accountId, region, download })
  params.set('format', fmt)
  return `/reports/compliance?${params.toString()}`
}

async function fetchScopedReport(url, { fallback, fetcher = authFetch } = {}) {
  const response = await fetcher(url)
  if (!response.ok) {
    let detail = `${fallback} (${response.status}).`
    try {
      const payload = await response.json()
      if (payload?.detail) detail = String(payload.detail)
    } catch {
      // Ignore non-JSON error payloads
    }
    throw new Error(detail)
  }
  return response
}

function triggerDownload(content, filename, mimeType) {
  const blob = new Blob([content], { type: mimeType })
  const href = URL.createObjectURL(blob)
  try {
    const link = document.createElement('a')
    link.href = href
    link.download = filename
    document.body.appendChild(link)
    link.click()
    link.remove()
  } finally {
    URL.revokeObjectURL(href)
  }
  return filename
}

function safeScanLabel(scanId) {
  return String(scanId || 'scan').replace(/[^A-Za-z0-9_.-]+/g, '_')
}

export async function downloadSarifReport({
  scanId = '',
  accountId = '',
  region = '',
  fetcher = authFetch,
} = {}) {
  if (!scanId) throw new Error('Specify a scan ID to export SARIF findings.')
  const response = await fetchScopedReport(
    buildSarifReportUrl({ scanId, accountId, region, download: true }),
    { fallback: 'SARIF export failed', fetcher },
  )
  const content = await response.text()
  return triggerDownload(content, `aca-${safeScanLabel(scanId)}.sarif.json`, 'application/sarif+json;charset=utf-8')
}

export async function downloadFindingsCsv({
  scanId = '',
  accountId = '',
  region = '',
  fetcher = authFetch,
} = {}) {
  if (!scanId) throw new Error('Specify a scan ID to export findings CSV.')
  const response = await fetchScopedReport(
    buildFindingsCsvUrl({ scanId, accountId, region, download: true }),
    { fallback: 'CSV export failed', fetcher },
  )
  const content = await response.text()
  return triggerDownload(content, `aca-${safeScanLabel(scanId)}.csv`, 'text/csv;charset=utf-8')
}

export async function downloadComplianceAuditReport({
  scanId = '',
  accountId = '',
  region = '',
  format = 'json',
  fetcher = authFetch,
} = {}) {
  if (!scanId) throw new Error('Specify a scan ID to export a compliance audit report.')
  const fmt = format === 'markdown' || format === 'csv' ? format : 'json'
  const response = await fetchScopedReport(
    buildComplianceAuditUrl({ scanId, accountId, region, format: fmt, download: true }),
    { fallback: 'Compliance audit export failed', fetcher },
  )
  const content = await response.text()
  const ext = fmt === 'json' ? 'json' : fmt === 'csv' ? 'csv' : 'md'
  const mimeType = fmt === 'json'
    ? 'application/json;charset=utf-8'
    : fmt === 'csv'
      ? 'text/csv;charset=utf-8'
      : 'text/markdown;charset=utf-8'
  return triggerDownload(content, `aca-${safeScanLabel(scanId)}-compliance.${ext}`, mimeType)
}
