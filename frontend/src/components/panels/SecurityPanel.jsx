import { useState, useMemo, Fragment } from 'react'
import { PieChart, Pie, Cell, Tooltip, ResponsiveContainer } from 'recharts'
import { CHART_COLORS } from '../../utils/constants'
import {
  complianceFrameworksView,
  complianceStatusBadge,
  filterFindingsByFramework,
  findingComplianceBadges,
} from '../../utils/compliance'
import { buildExpiryTimestamp } from '../../api/findings'
import {
  downloadComplianceAuditReport,
  downloadFindingsCsv,
  downloadSarifReport,
} from '../../api/reports'
import DarkTooltip from '../ui/DarkTooltip'

import ActionReview from '../ui/ActionReview'
import ScanCoverage from '../ui/ScanCoverage'

const DIRECT_FIX_RULES = new Set(['SSH_PORT_OPEN', 'RDP_PORT_OPEN', 'UNRESTRICTED_ALL_TRAFFIC'])

const PLAYBOOK_FIX_MAP = {
  S3_BUCKET_PUBLIC: { id: 's3_harden_bucket', label: 'Review S3 Hardening Playbook' },
  S3_BUCKET_UNENCRYPTED: { id: 's3_harden_bucket', label: 'Review S3 Hardening Playbook' },
  S3_BUCKET_VERSIONING_DISABLED: { id: 's3_harden_bucket', label: 'Review S3 Hardening Playbook' },
  DEFAULT_VPC_IN_USE: { id: 'vpc_create_private_network', label: 'Review Private VPC Playbook' },
  KMS_KEY_ROTATION_DISABLED: { id: 'kms_enable_key_rotation', label: 'Review Enable KMS Rotation' },
  EBS_VOLUME_UNENCRYPTED: { id: 'ebs_enable_default_encryption', label: 'Review Enable EBS Default Encryption' },
  RDS_INSTANCE_PUBLIC: { id: 'rds_create_private_network', label: 'Review Private RDS Network Playbook' },
  RDS_SNAPSHOT_PUBLIC: { id: 'rds_make_snapshot_private', label: 'Review Make Snapshot Private' },
  RDS_CLUSTER_SNAPSHOT_PUBLIC: { id: 'rds_make_snapshot_private', label: 'Review Make Cluster Snapshot Private' },
  LAMBDA_PUBLIC_POLICY: { id: 'lambda_revoke_public_policy', label: 'Review Revoke Public Lambda Policy' },
  EKS_PUBLIC_ENDPOINT_UNRESTRICTED: { id: 'eks_restrict_public_endpoint', label: 'Review Restrict EKS Endpoint' },
  IAM_PASSWORD_POLICY_WEAK: { id: 'iam_enforce_password_policy', label: 'Review Enforce Password Policy' },
  IAM_ACCESS_KEY_STALE: { id: 'iam_deactivate_stale_key', label: 'Review Deactivate Stale Key' },
}

const EXPIRY_OPTIONS = [
  { label: 'No expiry', value: '' },
  { label: '7 days', value: '7' },
  { label: '30 days', value: '30' },
  { label: '90 days', value: '90' },
]

export default function SecurityPanel({ data, loading, onScan, onFix, onDirectFix, onPlaybookFix, onUpdateFindingState }) {
  const [proposal, setProposal] = useState(null)
  const [open, setOpen] = useState(null)
  const [directFixStatus, setDirectFixStatus] = useState({})
  const [showSuppressed, setShowSuppressed] = useState(false)
  const [frameworkFilter, setFrameworkFilter] = useState('')
  const [expandedFramework, setExpandedFramework] = useState('')
  const [stateForm, setStateForm] = useState(null) // { findingId, mode: 'acknowledged'|'suppressed', reason, expiryDays }
  const [stateSaving, setStateSaving] = useState({})
  const [exporting, setExporting] = useState('')
  const [exportErr, setExportErr] = useState('')

  const complianceFrameworks = useMemo(() => complianceFrameworksView(data), [data])

  const { counts, suppressedCount, activeCount } = useMemo(() => {
    if (!data) return { counts: null, suppressedCount: 0, activeCount: 0 }
    const all = data.findings || []
    const active = all.filter((f) => f.lifecycle_state !== 'suppressed')
    const c = { HIGH: 0, MEDIUM: 0, LOW: 0 }
    for (const f of active) c[f.severity] = (c[f.severity] || 0) + 1
    return { counts: c, suppressedCount: all.length - active.length, activeCount: active.length }
  }, [data])

  const handleDirectFix = async (f) => {
    setDirectFixStatus((s) => ({ ...s, [f.finding_id]: 'fixing' }))
    try {
      setProposal(await onDirectFix(f))
      setDirectFixStatus((s) => ({ ...s, [f.finding_id]: 'review' }))
    } catch (e) {
      setDirectFixStatus((s) => ({ ...s, [f.finding_id]: 'error:' + e.message }))
    }
  }

  const handlePlaybookFix = async (f, playbookId) => {
    setDirectFixStatus((s) => ({ ...s, [f.finding_id]: 'fixing' }))
    try {
      setProposal(await onPlaybookFix(f, playbookId))
      setDirectFixStatus((s) => ({ ...s, [f.finding_id]: 'review' }))
    } catch (e) {
      setDirectFixStatus((s) => ({ ...s, [f.finding_id]: 'error:' + e.message }))
    }
  }

  const handleSaveLifecycle = async (finding) => {
    if (!stateForm || !onUpdateFindingState) return
    const reason = stateForm.reason.trim()
    if (!reason) return
    setStateSaving((s) => ({ ...s, [finding.finding_id]: true }))
    try {
      const expiresAt = stateForm.expiryDays ? buildExpiryTimestamp(stateForm.expiryDays) : null
      await onUpdateFindingState(finding, {
        state: stateForm.mode,
        reason,
        expiresAt,
      })
      setStateForm(null)
    } finally {
      setStateSaving((s) => ({ ...s, [finding.finding_id]: false }))
    }
  }

  const handleExport = async (kind) => {
    const scanId = data?.scan_id
    if (!scanId) {
      setExportErr('Run a scan before exporting audit reports.')
      return
    }
    const accountId = data?.aws_identity?.account_id || ''
    const region = data?.aws_identity?.region || ''
    setExporting(kind)
    setExportErr('')
    try {
      if (kind === 'sarif') await downloadSarifReport({ scanId, accountId, region })
      else if (kind === 'csv') await downloadFindingsCsv({ scanId, accountId, region })
      else if (kind === 'compliance-json') await downloadComplianceAuditReport({ scanId, accountId, region, format: 'json' })
      else if (kind === 'compliance-md') await downloadComplianceAuditReport({ scanId, accountId, region, format: 'markdown' })
    } catch (error) {
      setExportErr(error?.message || 'Unable to export audit report.')
    } finally {
      setExporting('')
    }
  }

  const handleRestoreActive = async (finding) => {
    if (!onUpdateFindingState) return
    setStateSaving((s) => ({ ...s, [finding.finding_id]: true }))
    try {
      await onUpdateFindingState(finding, { state: 'active' })
      if (stateForm?.findingId === finding.finding_id) setStateForm(null)
    } finally {
      setStateSaving((s) => ({ ...s, [finding.finding_id]: false }))
    }
  }

  const pieData = counts ? [
    { name: 'HIGH', value: counts.HIGH, color: CHART_COLORS.error },
    { name: 'MEDIUM', value: counts.MEDIUM, color: CHART_COLORS.warning },
    { name: 'LOW', value: counts.LOW, color: CHART_COLORS.muted },
  ] : []

  const sorted = useMemo(() => {
    if (!data) return []
    const baseVisible = showSuppressed
      ? (data.findings || [])
      : (data.findings || []).filter((f) => f.lifecycle_state !== 'suppressed')
    const visible = filterFindingsByFramework(baseVisible, frameworkFilter)
    return [...visible].sort((a, b) => {
      const suppDiff = Number(a.lifecycle_state === 'suppressed') - Number(b.lifecycle_state === 'suppressed')
      if (suppDiff !== 0) return suppDiff
      return ['HIGH', 'MEDIUM', 'LOW'].indexOf(a.severity) - ['HIGH', 'MEDIUM', 'LOW'].indexOf(b.severity)
    })
  }, [data, showSuppressed, frameworkFilter])

  return (
    <section className="aca-panel" style={{ gridColumn: 'span 7' }}>
      <div className="aca-panel-hd">
        <span className="aca-panel-title">Security</span>
        <div className="aca-row" style={{ gap: 8 }}>
          {suppressedCount > 0 && (
            <button
              className="aca-btn-ghost small"
              type="button"
              onClick={() => setShowSuppressed((v) => !v)}
            >
              {showSuppressed ? `Hide suppressed (${suppressedCount})` : `Show suppressed (${suppressedCount})`}
            </button>
          )}
          {data?.scan_id && (
            <>
              <button className="aca-btn-ghost small" type="button" disabled={Boolean(exporting)} onClick={() => handleExport('sarif')}>
                {exporting === 'sarif' ? 'Exporting…' : 'SARIF'}
              </button>
              <button className="aca-btn-ghost small" type="button" disabled={Boolean(exporting)} onClick={() => handleExport('csv')}>
                {exporting === 'csv' ? 'Exporting…' : 'CSV'}
              </button>
              <button className="aca-btn-ghost small" type="button" disabled={Boolean(exporting)} onClick={() => handleExport('compliance-json')}>
                {exporting === 'compliance-json' ? 'Exporting…' : 'Audit JSON'}
              </button>
              <button className="aca-btn-ghost small" type="button" disabled={Boolean(exporting)} onClick={() => handleExport('compliance-md')}>
                {exporting === 'compliance-md' ? 'Exporting…' : 'Audit MD'}
              </button>
            </>
          )}
          <button className="aca-btn-primary" onClick={onScan} disabled={loading}>
            {loading ? 'Running…' : data ? 'Rescan' : 'Run Scan'}
          </button>
        </div>
      </div>
      <div className="aca-panel-body">
        {!data && !loading && <div className="aca-empty">Run a scan to surface security findings</div>}
        {loading && <div className="aca-skel" style={{ height: 380 }} />}
        {data && !loading && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr 160px', gap: 10, alignItems: 'stretch' }}>
              {[['HIGH', 'high', counts.HIGH], ['MEDIUM', 'medium', counts.MEDIUM], ['LOW', 'low', counts.LOW]].map(([label, cls, n]) => (
                <div key={label} className="aca-tile" style={{ padding: '12px 14px' }}>
                  <div className="aca-tile-value mono" style={{
                    fontSize: 24,
                    color: cls === 'high' ? 'var(--error)' : cls === 'medium' ? 'var(--warning)' : 'var(--text-secondary)',
                  }}>{n}</div>
                  <div className="aca-tile-label">{label}</div>
                </div>
              ))}
              <div className="aca-tile" style={{ padding: 6, position: 'relative' }}>
                <ResponsiveContainer width="100%" height={120}>
                  <PieChart>
                    <Pie data={pieData} innerRadius={30} outerRadius={52} paddingAngle={2} dataKey="value" stroke="none">
                      {pieData.map((d, i) => <Cell key={i} fill={d.color} />)}
                    </Pie>
                    <Tooltip content={<DarkTooltip />} />
                  </PieChart>
                </ResponsiveContainer>
                <div style={{
                  position: 'absolute', inset: 0, display: 'flex', flexDirection: 'column',
                  alignItems: 'center', justifyContent: 'center', pointerEvents: 'none',
                }}>
                  <div className="mono" style={{ fontSize: 20, color: 'var(--text-primary)' }}>{activeCount}</div>
                  <div style={{ fontSize: 9, letterSpacing: '0.08em', textTransform: 'uppercase', color: 'var(--text-muted)' }}>
                    {suppressedCount > 0 ? 'active' : 'findings'}
                  </div>
                </div>
              </div>
            </div>

            <ScanCoverage data={data} />
            {exportErr && <div className="aca-summary" style={{ margin: 0, color: 'var(--error)' }}>{exportErr}</div>}
            {complianceFrameworks.length > 0 && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: 10 }}>
                  {complianceFrameworks.map((fw) => {
                    const isFiltered = frameworkFilter === fw.frameworkId
                    const isExpanded = expandedFramework === fw.frameworkId
                    return (
                      <div
                        key={fw.frameworkId}
                        className="aca-tile"
                        style={{
                          padding: '10px 12px',
                          borderColor: isFiltered ? 'var(--accent)' : undefined,
                          display: 'flex',
                          flexDirection: 'column',
                          gap: 6,
                        }}
                      >
                        <div className="aca-row" style={{ justifyContent: 'space-between', gap: 6 }}>
                          <span style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-primary)' }}>
                            {fw.shortName}
                          </span>
                          <span className="mono" style={{
                            fontSize: 13,
                            color: fw.passRatePct === null
                              ? 'var(--text-muted)'
                              : fw.passRatePct >= 80
                                ? 'var(--success)'
                                : fw.passRatePct >= 50
                                  ? 'var(--warning)'
                                  : 'var(--error)',
                          }}>
                            {fw.passRatePct === null ? 'n/a' : `${fw.passRatePct}%`}
                          </span>
                        </div>
                        <div className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                          {fw.passed} pass · {fw.failed} fail · {fw.unknown} unk · {fw.notApplicable} n/a
                        </div>
                        <div className="aca-row" style={{ gap: 6 }}>
                          <button
                            type="button"
                            className="aca-btn-ghost small"
                            style={{ fontSize: 10, padding: '2px 6px' }}
                            onClick={() => setFrameworkFilter(isFiltered ? '' : fw.frameworkId)}
                          >
                            {isFiltered ? 'Clear filter' : 'Filter findings'}
                          </button>
                          <button
                            type="button"
                            className="aca-btn-ghost small"
                            style={{ fontSize: 10, padding: '2px 6px' }}
                            onClick={() => setExpandedFramework(isExpanded ? '' : fw.frameworkId)}
                          >
                            {isExpanded ? 'Hide controls' : `Controls (${fw.totalControls})`}
                          </button>
                        </div>
                      </div>
                    )
                  })}
                </div>
                {expandedFramework && (() => {
                  const selected = complianceFrameworks.find((fw) => fw.frameworkId === expandedFramework)
                  if (!selected) return null
                  return (
                    <div className="aca-summary" style={{ margin: 0, display: 'flex', flexDirection: 'column', gap: 6 }}>
                      <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{selected.scopeNote}</div>
                      {selected.controls.map((ctrl) => {
                        const badge = complianceStatusBadge(ctrl.status)
                        return (
                          <div
                            key={ctrl.control_id}
                            className="aca-row"
                            style={{ justifyContent: 'space-between', gap: 8, fontSize: 12 }}
                          >
                            <div className="aca-row" style={{ gap: 8, minWidth: 0, flex: 1 }}>
                              <span className={'aca-badge ' + badge.cls} style={{ fontSize: 9 }}>
                                {badge.label}
                              </span>
                              <span className="mono" style={{ color: 'var(--text-primary)', fontSize: 11 }}>
                                {ctrl.control_id}
                              </span>
                              <span style={{ color: 'var(--text-secondary)', fontSize: 11 }}>
                                {ctrl.title}
                              </span>
                            </div>
                            <span className="mono" style={{ fontSize: 10, color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                              {ctrl.active_finding_count > 0
                                ? `${ctrl.active_finding_count} finding(s)`
                                : `${ctrl.evaluated_resources} checked`}
                            </span>
                          </div>
                        )
                      })}
                    </div>
                  )
                })()}
              </div>
            )}
            {proposal && <ActionReview key={proposal.execution_id} proposal={proposal} onComplete={() => { setProposal(null); onScan() }} onClose={() => setProposal(null)} />}
            <div className="aca-summary">{data.llm_summary}</div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {sorted.map((f) => {
                const isOpen = open === f.finding_id
                const lifecycle = f.lifecycle_state || 'active'
                const isSuppressed = lifecycle === 'suppressed'
                const isAcknowledged = lifecycle === 'acknowledged'
                const editingThis = stateForm?.findingId === f.finding_id
                const saving = Boolean(stateSaving[f.finding_id])
                const complianceBadges = findingComplianceBadges(f)

                return (
                  <div
                    key={f.finding_id}
                    className="aca-finding"
                    data-open={isOpen}
                    style={isSuppressed ? { opacity: 0.72 } : undefined}
                  >
                    <div className="aca-row" style={{ justifyContent: 'space-between', cursor: 'pointer' }}
                      onClick={() => setOpen(isOpen ? null : f.finding_id)}>
                      <div className="aca-row" style={{ gap: 10, minWidth: 0, flex: 1 }}>
                        <span className={'aca-badge ' + f.severity.toLowerCase()}>{f.severity}</span>
                        {isAcknowledged && (
                          <span className="aca-badge low" style={{ fontSize: 10 }}>ACKNOWLEDGED</span>
                        )}
                        {isSuppressed && (
                          <span className="aca-badge low" style={{ fontSize: 10 }}>SUPPRESSED</span>
                        )}
                        <span style={{ color: 'var(--text-primary)', fontSize: 13 }}>{f.title}</span>
                        <span className="mono" style={{
                          color: 'var(--text-muted)', fontSize: 11,
                          overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                        }}>{f.resource_id}</span>
                      </div>
                      <span style={{
                        color: 'var(--text-muted)', fontSize: 12,
                        transform: isOpen ? 'rotate(90deg)' : 'none', transition: 'transform 0.15s',
                      }}>▸</span>
                    </div>
                    {isOpen && (
                      <div style={{ marginTop: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
                        {f.state_detail && (
                          <div className="aca-summary" style={{ margin: 0, fontSize: 12 }}>
                            <strong>{lifecycle === 'suppressed' ? 'Suppressed' : 'Acknowledged'}</strong>
                            {f.state_detail.actor ? ` by ${f.state_detail.actor}` : ''}
                            {f.state_detail.expires_at ? ` · expires ${f.state_detail.expires_at.slice(0, 10)}` : ' · no expiry'}
                            {f.state_detail.reason ? ` — ${f.state_detail.reason}` : ''}
                          </div>
                        )}
                        <p style={{ margin: 0, color: 'var(--text-secondary)', fontSize: 12, lineHeight: 1.55 }}>
                          {f.description}
                        </p>
                        <p style={{ margin: 0, color: 'var(--text-primary)', fontSize: 12, lineHeight: 1.55 }}>
                          <span style={{
                            color: 'var(--text-muted)', textTransform: 'uppercase',
                            fontSize: 10, letterSpacing: '0.06em', marginRight: 8,
                          }}>Fix</span>
                          {f.recommendation}
                        </p>
                        <dl className="aca-kv">
                          <dt>Finding ID</dt><dd className="mono">{f.finding_id}</dd>
                          <dt>Resource</dt><dd>{f.resource_type}</dd>
                          <dt>Rule</dt><dd>{f.rule}</dd>
                          {complianceBadges.length > 0 && (
                            <>
                              <dt>Compliance</dt>
                              <dd style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                                {complianceBadges.map((b) => (
                                  <span
                                    key={b.key}
                                    className="aca-badge low"
                                    title={b.title}
                                    style={{ fontSize: 10 }}
                                  >
                                    {b.label}
                                  </span>
                                ))}
                              </dd>
                            </>
                          )}
                          {Object.entries(f.metadata || {}).map(([k, v]) => (
                            <Fragment key={k}><dt>{k}</dt><dd>{Array.isArray(v) ? v.join(', ') : String(v)}</dd></Fragment>
                          ))}
                        </dl>
                        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                          {DIRECT_FIX_RULES.has(f.rule) && (
                            <>
                              {directFixStatus[f.finding_id] === 'done' ? (
                                <span style={{ color: 'var(--success)', fontSize: 12 }}>
                                  ✓ Open rule revoked — rescanning…
                                </span>
                              ) : directFixStatus[f.finding_id]?.startsWith('error:') ? (
                                <span style={{ color: 'var(--error)', fontSize: 12 }}>
                                  ✗ {directFixStatus[f.finding_id].slice(6)}
                                </span>
                              ) : (
                                <button
                                  className="aca-btn-primary"
                                  style={{ fontSize: 12, padding: '4px 10px' }}
                                  disabled={directFixStatus[f.finding_id] === 'fixing'}
                                  onClick={() => handleDirectFix(f)}
                                >
                                  {directFixStatus[f.finding_id] === 'fixing' ? 'Preparing…' : 'Review Direct Fix'}
                                </button>
                              )}
                            </>
                          )}
                          {onPlaybookFix && PLAYBOOK_FIX_MAP[f.rule] && (
                            <button
                              type="button"
                              className="aca-btn-primary"
                              style={{ fontSize: 12, padding: '4px 10px' }}
                              disabled={directFixStatus[f.finding_id] === 'fixing'}
                              onClick={() => handlePlaybookFix(f, PLAYBOOK_FIX_MAP[f.rule].id)}
                            >
                              {directFixStatus[f.finding_id] === 'fixing' ? 'Preparing…' : PLAYBOOK_FIX_MAP[f.rule].label}
                            </button>
                          )}
                          {!DIRECT_FIX_RULES.has(f.rule) && directFixStatus[f.finding_id]?.startsWith('error:') && (
                            <span style={{ color: 'var(--error)', fontSize: 12 }}>
                              ✗ {directFixStatus[f.finding_id].slice(6)}
                            </span>
                          )}
                          <button className="aca-btn-ghost small" onClick={() => onFix(f)}>
                            Fix with Terraform →
                          </button>
                          {onUpdateFindingState && (
                            <>
                              {lifecycle === 'active' ? (
                                <>
                                  <button
                                    type="button"
                                    className="aca-btn-ghost small"
                                    disabled={saving}
                                    onClick={() => setStateForm({ findingId: f.finding_id, mode: 'acknowledged', reason: '', expiryDays: '' })}
                                  >
                                    Acknowledge
                                  </button>
                                  <button
                                    type="button"
                                    className="aca-btn-ghost small"
                                    disabled={saving}
                                    onClick={() => setStateForm({ findingId: f.finding_id, mode: 'suppressed', reason: '', expiryDays: '30' })}
                                  >
                                    Suppress
                                  </button>
                                </>
                              ) : (
                                <button
                                  type="button"
                                  className="aca-btn-ghost small"
                                  disabled={saving}
                                  onClick={() => handleRestoreActive(f)}
                                >
                                  {saving ? 'Updating…' : 'Restore to Active'}
                                </button>
                              )}
                            </>
                          )}
                        </div>
                        {editingThis && (
                          <div style={{
                            display: 'flex', flexDirection: 'column', gap: 8,
                            padding: 10, borderRadius: 6, border: '1px solid var(--border)',
                            background: 'var(--surface-2, rgba(255,255,255,0.03))',
                          }}>
                            <div style={{ fontSize: 12, color: 'var(--text-primary)' }}>
                              {stateForm.mode === 'suppressed' ? 'Suppress finding' : 'Acknowledge finding'} (reason required)
                            </div>
                            <input
                              type="text"
                              className="aca-input"
                              placeholder="Reason (e.g., Accepted risk for sandbox bucket until migration)"
                              value={stateForm.reason}
                              maxLength={1000}
                              onChange={(e) => setStateForm((prev) => ({ ...prev, reason: e.target.value }))}
                            />
                            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                              <label style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                                Expiry:{' '}
                                <select
                                  className="aca-input"
                                  style={{ width: 'auto', display: 'inline-block', padding: '4px 8px' }}
                                  value={stateForm.expiryDays}
                                  onChange={(e) => setStateForm((prev) => ({ ...prev, expiryDays: e.target.value }))}
                                >
                                  {EXPIRY_OPTIONS.map((opt) => (
                                    <option key={opt.label} value={opt.value}>{opt.label}</option>
                                  ))}
                                </select>
                              </label>
                              <button
                                type="button"
                                className="aca-btn-primary"
                                style={{ fontSize: 12, padding: '4px 10px' }}
                                disabled={saving || !stateForm.reason.trim()}
                                onClick={() => handleSaveLifecycle(f)}
                              >
                                {saving ? 'Saving…' : 'Save'}
                              </button>
                              <button
                                type="button"
                                className="aca-btn-ghost small"
                                disabled={saving}
                                onClick={() => setStateForm(null)}
                              >
                                Cancel
                              </button>
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          </div>
        )}
      </div>
    </section>
  )
}
