// Pure frontend helpers for Phase 5.2 / 6.3 compliance framework rollups and badges.

export function complianceFrameworksView(assessment) {
  const raw = assessment?.compliance?.frameworks
  if (!raw || typeof raw !== 'object') return []
  return Object.values(raw)
    .filter((fw) => fw && typeof fw === 'object' && typeof fw.framework_id === 'string')
    .map((fw) => ({
      frameworkId: fw.framework_id,
      shortName: fw.short_name || fw.framework_id,
      name: fw.name || fw.framework_id,
      version: fw.version || '',
      scopeNote: fw.scope_note || '',
      totalControls: Number.isFinite(fw.total_controls) ? fw.total_controls : 0,
      passed: Number.isFinite(fw.passed) ? fw.passed : 0,
      failed: Number.isFinite(fw.failed) ? fw.failed : 0,
      unknown: Number.isFinite(fw.unknown) ? fw.unknown : 0,
      notApplicable: Number.isFinite(fw.not_applicable) ? fw.not_applicable : 0,
      passRatePct: typeof fw.pass_rate_pct === 'number' ? fw.pass_rate_pct : null,
      controls: Array.isArray(fw.controls) ? fw.controls : [],
    }))
}

export function findingComplianceBadges(finding) {
  const list = Array.isArray(finding?.compliance) ? finding.compliance : []
  return list
    .filter((item) => item && item.framework && item.control_id)
    .map((item) => ({
      key: `${item.framework}:${item.control_id}`,
      framework: item.framework,
      controlId: item.control_id,
      label: `${item.framework_name || item.framework} ${item.control_id}`,
      title: item.title || '',
    }))
}

export function filterFindingsByFramework(findings, frameworkId) {
  const items = Array.isArray(findings) ? findings : []
  if (!frameworkId) return items
  return items.filter((finding) =>
    Array.isArray(finding?.compliance) &&
    finding.compliance.some((item) => item?.framework === frameworkId),
  )
}

export function complianceStatusBadge(status) {
  if (status === 'pass') return { cls: 'success', label: 'PASS' }
  if (status === 'fail') return { cls: 'high', label: 'FAIL' }
  if (status === 'unknown') return { cls: 'medium', label: 'UNKNOWN' }
  return { cls: 'low', label: 'N/A' }
}
