import {
  BarChart, Bar, Cell, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
} from 'recharts'
import { CHART_COLORS } from '../../utils/constants'
import ScanCoverage from '../ui/ScanCoverage'
import { infrastructureInventory } from '../../utils/assessment'
import DarkTooltip from '../ui/DarkTooltip'

const TILE_COLORS = {
  EC2: CHART_COLORS.blue,
  S3: CHART_COLORS.success,
  IAM: CHART_COLORS.warning,
  SG: CHART_COLORS.error,
  VPC: '#a78bfa',
  EBS: '#38bdf8',
  RDS: '#f472b6',
  Trail: '#fb923c',
  KMS: '#facc15',
  Lambda: '#2dd4bf',
  EKS: '#818cf8',
  Secrets: '#fb7185',
  GuardDuty: '#34d399',
}

export default function InfrastructurePanel({ data, loading, onScan, lastRefresh }) {
  const tiles = infrastructureInventory(data).map((item) => ({
    ...item,
    color: TILE_COLORS[item.key] || CHART_COLORS.blue,
  }))
  const barData = tiles.filter((t) => t.value !== null).map((t) => ({ name: t.key, value: t.value, fill: t.color }))

  return (
    <section className="aca-panel" style={{ gridColumn: 'span 5' }}>
      <div className="aca-panel-hd">
        <div className="aca-row" style={{ gap: 8 }}>
          <span className="aca-panel-title">Infrastructure</span>
          {data && (
            <span className="aca-badge muted mono">
              {tiles.reduce((sum, t) => sum + (t.value ?? 0), 0)} observed resources
            </span>
          )}
        </div>
        <div className="aca-row" style={{ gap: 10, alignItems: 'center' }}>
          {lastRefresh && !loading && (
            <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>
              {lastRefresh.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
            </span>
          )}
          <button className="aca-btn-ghost small" onClick={onScan} disabled={loading}>
            {loading ? 'Scanning…' : 'Refresh Scan'}
          </button>
        </div>
      </div>
      <div className="aca-panel-body">
        {!data && !loading && <div className="aca-empty">Run a scan to load infrastructure data</div>}
        {loading && (
          <div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(136px, 1fr))', gap: 10 }}>
              {[0,1,2,3,4,5,6,7,8,9,10,11,12].map((i) => <div key={i} className="aca-skel" style={{ height: 82 }} />)}
            </div>
            <div className="aca-skel" style={{ height: 160, marginTop: 12 }} />
          </div>
        )}
        {data && !loading && (
          <div>
            <ScanCoverage data={data} />
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(136px, 1fr))', gap: 10 }}>
              {tiles.map((t) => (
                <div key={t.key} className="aca-tile">
                  <div className="aca-tile-value mono">{t.value ?? 'Unknown'}</div>
                  <div className="aca-tile-label">
                    <span style={{ width: 6, height: 6, borderRadius: 1, background: t.color, display: 'inline-block' }} />
                    {t.label}
                  </div>
                </div>
              ))}
            </div>
            <div style={{ height: 160, marginTop: 14 }}>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={barData} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
                  <CartesianGrid stroke="var(--border)" vertical={false} />
                  <XAxis dataKey="name" tick={{ fill: 'var(--text-secondary)', fontSize: 11 }}
                    axisLine={{ stroke: 'var(--border)' }} tickLine={false} />
                  <YAxis tick={{ fill: 'var(--text-secondary)', fontSize: 11 }}
                    axisLine={{ stroke: 'var(--border)' }} tickLine={false} width={30} />
                  <Tooltip content={<DarkTooltip />} cursor={{ fill: 'var(--bg-hover)' }} />
                  <Bar dataKey="value" radius={[3, 3, 0, 0]}>
                    {barData.map((d, i) => <Cell key={i} fill={d.fill} />)}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        )}
      </div>
    </section>
  )
}
