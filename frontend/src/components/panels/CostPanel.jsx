import { useState } from 'react'
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts'
import { CHART_COLORS } from '../../utils/constants'
import { breakdownView, budgetsView, costView, forecastView, idleSignalsView } from '../../utils/cost'
import DarkTooltip from '../ui/DarkTooltip'

const DIMENSIONS = [
  { id: 'service', label: 'Service' },
  { id: 'region', label: 'Region' },
  { id: 'usage_type', label: 'Usage Type' },
  { id: 'tag', label: 'Tag' },
]

function budgetBadgeClass(state) {
  if (state === 'exceeded') return 'high'
  if (state === 'forecast_exceeded' || state === 'warning') return 'warning'
  if (state === 'ok') return 'success'
  return 'muted'
}

export default function CostPanel({ data, loading, onLoad }) {
  const [dimension, setDimension] = useState('service')
  const [tagKeyInput, setTagKeyInput] = useState('')

  const { amount: current, currency, percentage: delta, comparisonLabel } = costView(data)
  const forecast = forecastView(data)
  const budgets = budgetsView(data)
  const breakdown = breakdownView(data, dimension)
  const idle = idleSignalsView(data)

  const period = data?.current_month?.period || ''
  const trend = data?.monthly_trend || []
  const deltaUp = delta != null && delta > 0
  const maxItem = breakdown.items.length > 0 ? Math.max(1, ...breakdown.items.map((s) => Math.abs(s.amount))) : 1

  const handleLoad = () => onLoad?.(tagKeyInput.trim())

  return (
    <section className="aca-panel" style={{ gridColumn: 'span 7' }}>
      <div className="aca-panel-hd">
        <span className="aca-panel-title">Cost &amp; FinOps</span>
        <button className="aca-btn-primary" onClick={handleLoad} disabled={loading}>
          {loading ? 'Loading…' : data ? 'Refresh' : 'Load Data'}
        </button>
      </div>
      <div className="aca-panel-body">
        {!data && !loading && (
          <div className="aca-empty">
            Load to view month-to-date spend, forecasts, AWS Budgets, breakdowns, and idle-resource signals
          </div>
        )}
        {loading && <div className="aca-skel" style={{ height: 340 }} />}
        {data && !loading && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 10 }}>
              <div className="aca-tile">
                <div className="aca-tile-value mono" style={{ color: 'var(--accent-blue)' }}>
                  {current == null ? 'Unavailable' : current.toFixed(2)}
                </div>
                <div className="aca-tile-label">
                  Month to date · {currency} · {period}{data.current_month?.estimated && ' · Estimated'}
                </div>
              </div>
              <div className="aca-tile">
                <div className="aca-tile-value mono" style={{ color: delta == null ? 'var(--text-muted)' : deltaUp ? 'var(--error)' : 'var(--success)' }}>
                  {delta == null ? 'Unavailable' : `${deltaUp ? '↑' : delta < 0 ? '↓' : '→'} ${Math.abs(delta).toFixed(1)}%`}
                </div>
                <div className="aca-tile-label">
                  {comparisonLabel} · completed months{data.comparison?.estimated && ' · Estimated'}
                </div>
              </div>
              <div className="aca-tile">
                <div className="aca-tile-value mono" style={{ color: forecast.available ? 'var(--warning)' : 'var(--text-muted)' }}>
                  {forecast.available ? forecast.amount.toFixed(2) : forecast.status === 'unpermitted' ? 'Unpermitted' : 'Unavailable'}
                </div>
                <div className="aca-tile-label">
                  AWS Forecast · {forecast.available ? `${forecast.currency} · Est. (${forecast.interval}% CI)` : forecast.status}
                  {forecast.lower != null && forecast.upper != null && ` · ${forecast.lower.toFixed(2)}–${forecast.upper.toFixed(2)}`}
                </div>
              </div>
            </div>

            {forecast.available && (
              <div style={{ color: 'var(--text-muted)', fontSize: 11 }}>{forecast.note}</div>
            )}

            {data.anomaly?.detected && (
              <div style={{
                background: 'var(--warning-dim)', border: '1px solid var(--warning)',
                borderRadius: 6, padding: '10px 14px', display: 'flex', gap: 10, alignItems: 'flex-start',
              }}>
                <span style={{ color: 'var(--warning)', fontSize: 14 }}>⚠</span>
                <div style={{ color: 'var(--warning)', fontSize: 12, lineHeight: 1.5 }}>
                  <strong style={{ fontWeight: 600 }}>Completed-month spend increase.</strong>{' '}
                  {data.anomaly.message}
                </div>
              </div>
            )}

            {Object.entries(data.errors || {}).map(([part, message]) => (
              <p key={part} role="status">{part.replaceAll('_', ' ')}: {message}</p>
            ))}
            {delta == null && <p role="status">{data.comparison?.message || 'No comparable completed-month data.'}</p>}

            <div className="aca-panel-title">Completed calendar months · {trend[0]?.currency || 'currency unavailable'}</div>
            <div style={{ height: 180 }}>
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trend} margin={{ top: 8, right: 8, left: 0, bottom: 0 }}>
                  <defs>
                    <linearGradient id="costFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%"   stopColor={CHART_COLORS.blue} stopOpacity={0.4} />
                      <stop offset="100%" stopColor={CHART_COLORS.blue} stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="var(--border)" vertical={false} />
                  <XAxis dataKey="month" tick={{ fill: 'var(--text-secondary)', fontSize: 11 }}
                    axisLine={{ stroke: 'var(--border)' }} tickLine={false} />
                  <YAxis tick={{ fill: 'var(--text-secondary)', fontSize: 11 }}
                    axisLine={{ stroke: 'var(--border)' }} tickLine={false}
                    tickFormatter={(v) => String(v)} width={52} />
                  <Tooltip content={<DarkTooltip />} />
                  <Area type="monotone" dataKey="amount"
                    stroke={CHART_COLORS.blue} strokeWidth={2} fill="url(#costFill)" />
                </AreaChart>
              </ResponsiveContainer>
            </div>

            {data.budgets && (
              <div>
                <div className="aca-panel-title" style={{ marginBottom: 8 }}>AWS Budgets</div>
                {budgets.status === 'complete' && budgets.items.length === 0 && (
                  <div style={{ color: 'var(--text-muted)', fontSize: 12 }}>No AWS Budgets configured in this account.</div>
                )}
                {budgets.status !== 'complete' && (
                  <div role="status" style={{ color: 'var(--text-muted)', fontSize: 12 }}>
                    {budgets.error || `AWS Budgets status: ${budgets.status}`}
                  </div>
                )}
                {budgets.items.map((b) => (
                  <div key={b.name} style={{
                    border: '1px solid var(--border)', borderRadius: 6, padding: '8px 12px',
                    marginBottom: 6, display: 'flex', flexDirection: 'column', gap: 4,
                  }}>
                    <div className="aca-row" style={{ justifyContent: 'space-between', gap: 8 }}>
                      <strong style={{ fontSize: 12, color: 'var(--text-primary)' }}>{b.name}</strong>
                      <span className={'aca-badge ' + budgetBadgeClass(b.state)}>
                        {b.state.replaceAll('_', ' ').toUpperCase()}
                      </span>
                    </div>
                    <div className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                      Actual: {b.actual_spend != null ? `${b.actual_spend.toFixed(2)} ${b.currency || ''}` : 'Unknown'}
                      {b.limit != null && ` / ${b.limit.toFixed(2)} ${b.currency || ''}`}
                      {b.actual_percentage != null && ` (${b.actual_percentage.toFixed(1)}%)`}
                      {b.forecasted_spend != null && ` · Est. forecast: ${b.forecasted_spend.toFixed(2)} ${b.currency || ''}`}
                    </div>
                  </div>
                ))}
              </div>
            )}

            <div>
              <div className="aca-row" style={{ justifyContent: 'space-between', gap: 8, marginBottom: 8, flexWrap: 'wrap' }}>
                <div className="aca-panel-title">Month-to-date breakdown</div>
                <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                  {DIMENSIONS.map((d) => (
                    <button
                      key={d.id}
                      type="button"
                      className={dimension === d.id ? 'aca-btn-primary' : 'aca-btn-ghost small'}
                      style={dimension === d.id ? { fontSize: 11, padding: '3px 8px' } : { fontSize: 11 }}
                      onClick={() => setDimension(d.id)}
                    >
                      {d.label}
                    </button>
                  ))}
                </div>
              </div>

              {dimension === 'tag' && (
                <div style={{ display: 'flex', gap: 8, marginBottom: 8, alignItems: 'center' }}>
                  <input
                    type="text"
                    className="aca-input"
                    placeholder="Cost-allocation tag key (e.g. Environment)"
                    value={tagKeyInput}
                    maxLength={128}
                    onChange={(e) => setTagKeyInput(e.target.value)}
                    style={{ maxWidth: 280 }}
                  />
                  <button
                    type="button"
                    className="aca-btn-ghost small"
                    disabled={loading || !tagKeyInput.trim()}
                    onClick={handleLoad}
                  >
                    Query Tag
                  </button>
                </div>
              )}

              {dimension === 'tag' && breakdown.untaggedPercentage != null && (
                <div style={{ color: 'var(--text-muted)', fontSize: 11, marginBottom: 6 }}>
                  Tag key <span className="mono">{breakdown.tagKey}</span> · Untagged spend:{' '}
                  <span className="mono">{breakdown.untaggedAmount?.toFixed(2)} ({breakdown.untaggedPercentage.toFixed(1)}%)</span>
                </div>
              )}

              {breakdown.items.length === 0 ? (
                <div style={{ color: 'var(--text-muted)', fontSize: 12 }}>
                  {breakdown.reason || `No ${dimension.replaceAll('_', ' ')} breakdown items available (${breakdown.status}).`}
                </div>
              ) : (
                breakdown.items.map((item) => (
                  <div key={item.label} className="aca-bar-row">
                    <div className="name">{item.label}</div>
                    <div className="track">
                      <div
                        className="fill"
                        style={{
                          width: Math.abs(item.amount) / maxItem * 100 + '%',
                          background: item.amount < 0 ? 'var(--success)' : item.untagged ? 'var(--warning)' : undefined,
                        }}
                      />
                    </div>
                    <div className="amount mono">{item.amount.toFixed(2)} {item.currency}</div>
                  </div>
                ))
              )}
            </div>

            {data.idle_signals && (
              <div>
                <div className="aca-row" style={{ justifyContent: 'space-between', marginBottom: 6 }}>
                  <div className="aca-panel-title">Idle Resource Signals</div>
                  <span className="aca-badge muted mono">{idle.status.toUpperCase()}</span>
                </div>
                {idle.signals.length === 0 ? (
                  <div style={{ color: 'var(--text-muted)', fontSize: 12 }}>
                    {idle.status === 'complete'
                      ? 'No idle-resource signals detected in the inspected region.'
                      : 'Idle-resource inspection was incomplete or unavailable; review scan permissions.'}
                  </div>
                ) : (
                  idle.signals.map((sig, idx) => (
                    <div key={`${sig.signal_type}-${sig.resource_id}-${idx}`} style={{
                      border: '1px solid var(--border)', borderRadius: 6, padding: '8px 12px',
                      marginBottom: 6, display: 'flex', flexDirection: 'column', gap: 4,
                    }}>
                      <div className="aca-row" style={{ gap: 8 }}>
                        <span className={'aca-badge ' + (sig.severity || 'low').toLowerCase()}>{sig.severity}</span>
                        <strong style={{ fontSize: 12, color: 'var(--text-primary)' }}>{sig.title}</strong>
                      </div>
                      <div className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>{sig.resource_id}</div>
                      <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{sig.caveat}</div>
                    </div>
                  ))
                )}
                {idle.caveat && <div style={{ color: 'var(--text-muted)', fontSize: 11 }}>{idle.caveat}</div>}
              </div>
            )}

            <div className="aca-summary">{data.llm_summary}</div>
          </div>
        )}
      </div>
    </section>
  )
}
