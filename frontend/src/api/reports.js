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
