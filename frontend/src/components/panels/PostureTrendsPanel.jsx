import { useState, useEffect, useCallback, useMemo } from 'react'
import {
  AreaChart, Area, LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
} from 'recharts'
import { fetchPostureTrends } from '../../api/posture'
import { callTool } from '../../api/mcpClient'
import { CHART_COLORS } from '../../utils/constants'
import { buildTrendChartSeries, postureScopeRows } from '../../utils/posture'
import DarkTooltip from '../ui/DarkTooltip'

const DAY_WINDOWS = [
  { label: '7d', value: 7 },
  { label: '30d', value: 30 },
  { label: '90d', value: 90 },
]

const COMMON_REGIONS = [
  'us-east-1',
  'us-west-2',
  'eu-west-1',
  'eu-central-1',
  'ap-southeast-1',
]

export default function PostureTrendsPanel({ awsIdentity, currentRegion = 'us-east-1', refreshSignal = 0 }) {
  const [accountFilter, setAccountFilter] = useState('')
  const [regionFilter, setRegionFilter] = useState('')
  const [days, setDays] = useState(30)
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [multiScanOpen, setMultiScanOpen] = useState(false)
  const [selectedRegions, setSelectedRegions] = useState(() => (
    COMMON_REGIONS.includes(currentRegion)
      ? [currentRegion, currentRegion === 'us-east-1' ? 'eu-west-1' : 'us-east-1']
      : [currentRegion, 'us-east-1']
  ))
  const [multiScanning, setMultiScanning] = useState(false)
  const [multiScanStage, setMultiScanStage] = useState('')

  const loadTrends = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const res = await fetchPostureTrends({
        accountId: accountFilter,
        region: regionFilter,
        days,
      })
      setData(res)
    } catch (err) {
      setError(err.message || 'Failed to load posture trends')
    } finally {
      setLoading(false)
    }
  }, [accountFilter, regionFilter, days])

  useEffect(() => {
    loadTrends()
  }, [loadTrends, refreshSignal])

  const series = useMemo(() => buildTrendChartSeries(data), [data])
  const scopeRows = useMemo(() => postureScopeRows(data), [data])
  const summary = data?.summary || null

  const toggleRegion = (reg) => {
    setSelectedRegions((prev) => (
      prev.includes(reg) ? prev.filter((item) => item !== reg) : [...prev, reg]
    ))
  }

  const runMultiRegion = async () => {
    if (!selectedRegions.length) return
    setMultiScanning(true)
    setMultiScanStage('Queued')
    setError('')
    try {
      await callTool(
        'scan_multi_region_posture',
        { regions: selectedRegions, region: currentRegion || selectedRegions[0] },
        { onJob: (job) => setMultiScanStage(job.stage || 'Scanning') },
      )
      setMultiScanOpen(false)
      await loadTrends()
    } catch (err) {
      setError(err.message || 'Multi-region scan failed')
    } finally {
      setMultiScanning(false)
      setMultiScanStage('')
    }
  }

  return (
    <section className="aca-panel" style={{ gridColumn: 'span 12' }}>
      <div className="aca-panel-hd">
        <div className="aca-row" style={{ gap: 10 }}>
          <span className="aca-panel-title">Multi-Region &amp; Multi-Account Posture Trends</span>
          {summary && (
            <span className="aca-badge muted mono">
              {summary.total_scopes} scope(s) · {summary.total_snapshots} snapshot(s)
            </span>
          )}
        </div>
        <div className="aca-row" style={{ gap: 8, flexWrap: 'wrap' }}>
          <select
            aria-label="Filter posture trends by account"
            className="aca-input"
            style={{ width: 'auto', padding: '4px 8px', fontSize: 12 }}
            value={accountFilter}
            onChange={(e) => setAccountFilter(e.target.value)}
          >
            <option value="">All accounts</option>
            {(data?.available_accounts || []).map((acct) => (
              <option key={acct.account_id} value={acct.account_id}>
                {acct.display_name !== acct.account_id
                  ? `${acct.display_name} (${acct.account_id})`
                  : acct.account_id}
              </option>
            ))}
          </select>
          <select
            aria-label="Filter posture trends by region"
            className="aca-input"
            style={{ width: 'auto', padding: '4px 8px', fontSize: 12 }}
            value={regionFilter}
            onChange={(e) => setRegionFilter(e.target.value)}
          >
            <option value="">All regions</option>
            {(data?.available_regions || []).map((reg) => (
              <option key={reg} value={reg}>{reg}</option>
            ))}
          </select>
          <div className="aca-row" style={{ gap: 4 }}>
            {DAY_WINDOWS.map((opt) => (
              <button
                key={opt.value}
                type="button"
                className={days === opt.value ? 'aca-btn-primary' : 'aca-btn-ghost small'}
                style={{ fontSize: 11, padding: '3px 8px' }}
                onClick={() => setDays(opt.value)}
              >
                {opt.label}
              </button>
            ))}
          </div>
          {awsIdentity && (
            <button
              type="button"
              className="aca-btn-ghost small"
              disabled={multiScanning}
              onClick={() => setMultiScanOpen((v) => !v)}
            >
              {multiScanning ? `Scanning (${multiScanStage})…` : 'Multi-Region Scan'}
            </button>
          )}
          <button type="button" className="aca-btn-ghost small" disabled={loading} onClick={loadTrends}>
            {loading ? 'Loading…' : 'Refresh'}
          </button>
        </div>
      </div>

      <div className="aca-panel-body">
        {multiScanOpen && (
          <div className="aca-summary" style={{ marginBottom: 14, display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div style={{ fontSize: 12, color: 'var(--text-primary)' }}>
              Run read-only posture scan across selected regions for verified account{' '}
              <span className="mono">{awsIdentity?.account_id}</span>:
            </div>
            <div className="aca-row" style={{ gap: 8, flexWrap: 'wrap' }}>
              {COMMON_REGIONS.map((reg) => (
                <label key={reg} className="aca-row" style={{ gap: 4, fontSize: 12, cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={selectedRegions.includes(reg)}
                    onChange={() => toggleRegion(reg)}
                  />
                  <span className="mono">{reg}</span>
                </label>
              ))}
            </div>
            <div className="aca-row" style={{ gap: 8 }}>
              <button
                type="button"
                className="aca-btn-primary"
                style={{ fontSize: 12, padding: '4px 10px' }}
                disabled={multiScanning || selectedRegions.length === 0}
                onClick={runMultiRegion}
              >
                {multiScanning ? `Scanning (${multiScanStage})…` : `Scan ${selectedRegions.length} region(s)`}
              </button>
              <button
                type="button"
                className="aca-btn-ghost small"
                disabled={multiScanning}
                onClick={() => setMultiScanOpen(false)}
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {error && <div role="alert" style={{ color: 'var(--error)', fontSize: 12, marginBottom: 10 }}>{error}</div>}
        {loading && !data && <div className="aca-skel" style={{ height: 220 }} />}
        {!loading && data && series.length === 0 && (
          <div className="aca-empty">
            No persisted scan snapshots match the selected account, region, and {days}-day window yet.
          </div>
        )}

        {data && series.length > 0 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 10 }}>
              <div className="aca-tile" style={{ padding: '10px 12px' }}>
                <div className="aca-tile-value mono" style={{ fontSize: 22 }}>
                  {summary?.complete_scopes_avg_score !== null && summary?.complete_scopes_avg_score !== undefined
                    ? `${summary.complete_scopes_avg_score}/100`
                    : 'n/a'}
                </div>
                <div className="aca-tile-label">Avg Complete Score</div>
              </div>
              <div className="aca-tile" style={{ padding: '10px 12px' }}>
                <div className="aca-tile-value mono" style={{ fontSize: 22, color: 'var(--error)' }}>
                  {summary?.total_high_findings ?? 0}
                </div>
                <div className="aca-tile-label">Latest Active HIGH</div>
              </div>
              <div className="aca-tile" style={{ padding: '10px 12px' }}>
                <div className="aca-tile-value mono" style={{ fontSize: 22 }}>
                  {summary?.total_active_findings ?? 0}
                </div>
                <div className="aca-tile-label">Latest Active Findings</div>
              </div>
              <div className="aca-tile" style={{ padding: '10px 12px' }}>
                <div className="aca-tile-value mono" style={{
                  fontSize: 22,
                  color: (summary?.incomplete_scopes ?? 0) > 0 ? 'var(--warning)' : 'var(--success)',
                }}>
                  {summary?.complete_scopes ?? 0}/{summary?.total_scopes ?? 0}
                </div>
                <div className="aca-tile-label">Complete Scopes</div>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 14 }}>
              <div className="aca-tile" style={{ padding: '12px 14px' }}>
                <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 8, color: 'var(--text-primary)' }}>
                  Check Score Over Time (Complete Scans Only)
                </div>
                <div style={{ height: 180 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={series} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
                      <CartesianGrid stroke="var(--border)" vertical={false} />
                      <XAxis dataKey="label" tick={{ fill: 'var(--text-secondary)', fontSize: 10 }} axisLine={{ stroke: 'var(--border)' }} tickLine={false} />
                      <YAxis domain={[0, 100]} tick={{ fill: 'var(--text-secondary)', fontSize: 10 }} axisLine={{ stroke: 'var(--border)' }} tickLine={false} width={32} />
                      <Tooltip content={<DarkTooltip />} />
                      <Line
                        type="monotone"
                        dataKey="healthScore"
                        name="Check Score"
                        stroke={CHART_COLORS.success}
                        strokeWidth={2}
                        dot={{ r: 3 }}
                        connectNulls={false}
                      />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="aca-tile" style={{ padding: '12px 14px' }}>
                <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 8, color: 'var(--text-primary)' }}>
                  Active Findings by Severity Over Time
                </div>
                <div style={{ height: 180 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={series} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
                      <CartesianGrid stroke="var(--border)" vertical={false} />
                      <XAxis dataKey="label" tick={{ fill: 'var(--text-secondary)', fontSize: 10 }} axisLine={{ stroke: 'var(--border)' }} tickLine={false} />
                      <YAxis allowDecimals={false} tick={{ fill: 'var(--text-secondary)', fontSize: 10 }} axisLine={{ stroke: 'var(--border)' }} tickLine={false} width={32} />
                      <Tooltip content={<DarkTooltip />} />
                      <Area type="monotone" dataKey="high" stackId="1" name="HIGH" stroke={CHART_COLORS.error} fill={CHART_COLORS.error} fillOpacity={0.35} />
                      <Area type="monotone" dataKey="medium" stackId="1" name="MEDIUM" stroke={CHART_COLORS.warning} fill={CHART_COLORS.warning} fillOpacity={0.3} />
                      <Area type="monotone" dataKey="low" stackId="1" name="LOW" stroke={CHART_COLORS.muted} fill={CHART_COLORS.muted} fillOpacity={0.25} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>

            {scopeRows.length > 0 && (
              <div style={{ overflowX: 'auto' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
                  <thead>
                    <tr style={{ textAlign: 'left', color: 'var(--text-muted)', borderBottom: '1px solid var(--border)' }}>
                      <th style={{ padding: '6px 8px' }}>Account</th>
                      <th style={{ padding: '6px 8px' }}>Region</th>
                      <th style={{ padding: '6px 8px' }}>Coverage</th>
                      <th style={{ padding: '6px 8px' }}>Score (Δ)</th>
                      <th style={{ padding: '6px 8px' }}>Active (Δ)</th>
                      <th style={{ padding: '6px 8px' }}>H / M / L</th>
                      <th style={{ padding: '6px 8px' }}>Scans</th>
                      <th style={{ padding: '6px 8px' }}>Last Scan (UTC)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scopeRows.map((row) => (
                      <tr key={row.key} style={{ borderBottom: '1px solid var(--border)' }}>
                        <td style={{ padding: '6px 8px' }}>
                          <span style={{ color: 'var(--text-primary)' }}>{row.accountName}</span>
                          {row.accountName !== row.accountId && (
                            <span className="mono" style={{ color: 'var(--text-muted)', fontSize: 10, marginLeft: 6 }}>
                              {row.accountId}
                            </span>
                          )}
                        </td>
                        <td className="mono" style={{ padding: '6px 8px' }}>{row.region}</td>
                        <td style={{ padding: '6px 8px' }}>
                          <span className={'aca-badge ' + (row.coverageStatus === 'complete' ? 'success' : row.coverageStatus === 'partial' ? 'medium' : 'high')} style={{ fontSize: 10 }}>
                            {row.coverageStatus.toUpperCase()}
                          </span>
                        </td>
                        <td className="mono" style={{ padding: '6px 8px' }}>
                          {row.healthScore !== null ? `${row.healthScore}/100` : 'n/a'}
                          <span style={{ marginLeft: 6, fontSize: 11, color: `var(--${row.scoreDelta.tone === 'muted' ? 'text-muted' : row.scoreDelta.tone})` }}>
                            ({row.scoreDelta.text})
                          </span>
                        </td>
                        <td className="mono" style={{ padding: '6px 8px' }}>
                          {row.activeFindings}
                          <span style={{ marginLeft: 6, fontSize: 11, color: `var(--${row.findingsDelta.tone === 'muted' ? 'text-muted' : row.findingsDelta.tone})` }}>
                            ({row.findingsDelta.text})
                          </span>
                        </td>
                        <td className="mono" style={{ padding: '6px 8px' }}>
                          <span style={{ color: 'var(--error)' }}>{row.highFindings}</span>
                          {' / '}
                          <span style={{ color: 'var(--warning)' }}>{row.mediumFindings}</span>
                          {' / '}
                          <span style={{ color: 'var(--text-secondary)' }}>{row.lowFindings}</span>
                        </td>
                        <td className="mono" style={{ padding: '6px 8px' }}>{row.scanCount}</td>
                        <td className="mono" style={{ padding: '6px 8px', color: 'var(--text-secondary)' }}>{row.recordedAtLabel}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {summary?.scope_note && (
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{summary.scope_note}</div>
            )}
          </div>
        )}
      </div>
    </section>
  )
}
