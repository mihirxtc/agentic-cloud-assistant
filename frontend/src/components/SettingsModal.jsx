import { useCallback, useEffect, useState } from 'react'
import { useApiKeys } from '../contexts/useApiKeys'
import { useAuth } from '../contexts/useAuth'
import {
  createSchedule,
  deleteAwsAccount,
  deleteSchedule,
  listNotifications,
  listSchedules,
  registerAwsAccount,
  updateAwsAccount,
  updateSchedule,
} from '../api/awsAccounts'
import Field from './ui/Field'

const REGIONS = ['us-east-1', 'eu-west-1', 'ap-southeast-1', 'ap-southeast-2']

export default function SettingsModal({ onClose }) {
  const {
    keys,
    setAllKeys,
    clearAllKeys,
    serverConfig,
    configError,
    awsIdentity,
    awsIdentityError,
    awsAccounts,
    refreshAwsAccounts,
  } = useApiKeys()
  const { canAdmin, canPropose } = useAuth()
  const [tab, setTab] = useState('general')
  const [draft, setDraft] = useState({ ...keys, accountId: keys.accountId || '' })
  const set = (key, value) => setDraft((previous) => ({ ...previous, [key]: value }))

  // Cross-account onboarding state
  const [acctId, setAcctId] = useState('')
  const [acctName, setAcctName] = useState('')
  const [readRoleArn, setReadRoleArn] = useState('')
  const [writeRoleArn, setWriteRoleArn] = useState('')
  const [acctRegion, setAcctRegion] = useState(keys.region || 'us-east-1')
  const [revealedExtId, setRevealedExtId] = useState(null)
  const [acctError, setAcctError] = useState('')
  const [acctBusy, setAcctBusy] = useState(false)

  // Schedules & notifications state
  const [schedules, setSchedules] = useState([])
  const [schedulerEnabled, setSchedulerEnabled] = useState(false)
  const [notifications, setNotifications] = useState([])
  const [webhookInfo, setWebhookInfo] = useState({ configured: false, format: null })
  const [schedName, setSchedName] = useState('')
  const [schedOp, setSchedOp] = useState('full_aws_scan')
  const [schedAcct, setSchedAcct] = useState('')
  const [schedRegion, setSchedRegion] = useState(keys.region || 'us-east-1')
  const [schedInterval, setSchedInterval] = useState(60)
  const [schedAnomalyPct, setSchedAnomalyPct] = useState('')
  const [schedError, setSchedError] = useState('')
  const [schedBusy, setSchedBusy] = useState(false)

  const refreshSchedules = useCallback(async () => {
    try {
      const [sRes, nRes] = await Promise.all([listSchedules(), listNotifications({ limit: 20 })])
      setSchedules(sRes.schedules || [])
      setSchedulerEnabled(!!sRes.scheduler_enabled)
      setNotifications(nRes.deliveries || [])
      setWebhookInfo({ configured: !!nRes.webhook_configured, format: nRes.webhook_format || null })
    } catch (err) {
      setSchedError(err.message)
    }
  }, [])

  useEffect(() => {
    if (tab === 'schedules') refreshSchedules()
    if (tab === 'accounts') refreshAwsAccounts()
  }, [tab, refreshSchedules, refreshAwsAccounts])

  const handleRegisterAccount = async (e) => {
    e.preventDefault()
    setAcctBusy(true); setAcctError(''); setRevealedExtId(null)
    try {
      const created = await registerAwsAccount({
        accountId: acctId.trim(),
        displayName: acctName.trim(),
        readRoleArn: readRoleArn.trim(),
        writeRoleArn: writeRoleArn.trim(),
        defaultRegion: acctRegion,
      })
      setRevealedExtId({ accountId: created.account_id, externalId: created.external_id })
      setAcctId(''); setAcctName(''); setReadRoleArn(''); setWriteRoleArn('')
      await refreshAwsAccounts()
    } catch (err) {
      setAcctError(err.message)
    } finally {
      setAcctBusy(false)
    }
  }

  const handleToggleAccount = async (acct) => {
    setAcctBusy(true); setAcctError('')
    try {
      await updateAwsAccount(acct.account_id, { enabled: !acct.enabled })
      await refreshAwsAccounts()
    } catch (err) {
      setAcctError(err.message)
    } finally {
      setAcctBusy(false)
    }
  }

  const handleDeleteAccount = async (acct) => {
    setAcctBusy(true); setAcctError('')
    try {
      await deleteAwsAccount(acct.account_id)
      if (draft.accountId === acct.account_id) set('accountId', '')
      await refreshAwsAccounts()
    } catch (err) {
      setAcctError(err.message)
    } finally {
      setAcctBusy(false)
    }
  }

  const handleCreateSchedule = async (e) => {
    e.preventDefault()
    setSchedBusy(true); setSchedError('')
    try {
      await createSchedule({
        name: schedName.trim(),
        operation: schedOp,
        accountId: schedAcct,
        region: schedRegion,
        intervalMinutes: Number(schedInterval),
        costAnomalyPct: schedAnomalyPct.trim() ? Number(schedAnomalyPct) : null,
      })
      setSchedName(''); setSchedAnomalyPct('')
      await refreshSchedules()
    } catch (err) {
      setSchedError(err.message)
    } finally {
      setSchedBusy(false)
    }
  }

  const handleToggleSchedule = async (sched) => {
    setSchedBusy(true); setSchedError('')
    try {
      await updateSchedule(sched.schedule_id, { enabled: !sched.enabled })
      await refreshSchedules()
    } catch (err) {
      setSchedError(err.message)
    } finally {
      setSchedBusy(false)
    }
  }

  const handleDeleteSchedule = async (sched) => {
    setSchedBusy(true); setSchedError('')
    try {
      await deleteSchedule(sched.schedule_id)
      await refreshSchedules()
    } catch (err) {
      setSchedError(err.message)
    } finally {
      setSchedBusy(false)
    }
  }

  const enabledAccounts = (awsAccounts || []).filter((a) => a.enabled)

  return (
    <div style={{ position: 'fixed', inset: 0, zIndex: 100, background: 'rgba(0,0,0,0.7)',
      display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 20 }} onClick={onClose}>
      <div role="dialog" aria-modal="true" aria-label="Settings" onClick={(event) => event.stopPropagation()}
        style={{ width: 'min(700px, 95vw)', maxHeight: '90vh', overflowY: 'auto', background: 'var(--bg-panel)',
          border: '1px solid var(--border-bright)', borderRadius: 12 }}>
        <div className="aca-panel-hd">
          <div className="aca-row" style={{ gap: 8 }}>
            <span className="aca-panel-title">Settings</span>
            <button className={tab === 'general' ? 'aca-btn-primary small' : 'aca-btn-ghost small'} onClick={() => setTab('general')}>General</button>
            <button className={tab === 'accounts' ? 'aca-btn-primary small' : 'aca-btn-ghost small'} onClick={() => setTab('accounts')}>AWS Accounts ({awsAccounts.length})</button>
            <button className={tab === 'schedules' ? 'aca-btn-primary small' : 'aca-btn-ghost small'} onClick={() => setTab('schedules')}>Schedules &amp; Alerts</button>
          </div>
          <button className="aca-btn-ghost small" onClick={onClose} aria-label="Close settings">×</button>
        </div>

        {tab === 'general' && (
          <>
            <div style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 16 }}>
              <p style={{ margin: 0, color: 'var(--text-secondary)', fontSize: 13 }}>
                AWS and model credentials are managed on the server. This browser saves only your model, region, and target account preferences.
              </p>
              <Field label="Target AWS Account">
                <select className="aca-select" value={draft.accountId || ''} onChange={(event) => {
                  const nextId = event.target.value
                  const matched = enabledAccounts.find((a) => a.account_id === nextId)
                  setDraft((prev) => ({
                    ...prev,
                    accountId: nextId,
                    region: matched && REGIONS.includes(matched.default_region) ? matched.default_region : prev.region,
                  }))
                }}>
                  <option value="">Default server credentials</option>
                  {enabledAccounts.map((a) => (
                    <option key={a.account_id} value={a.account_id}>
                      {a.display_name} ({a.account_id}) · {a.write_enabled ? 'read/write' : 'read-only'}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="AWS region">
                <select className="aca-select" value={draft.region} onChange={(event) => set('region', event.target.value)}>
                  {REGIONS.map((region) => <option key={region}>{region}</option>)}
                </select>
              </Field>
              <Field label="Default model provider">
                <select className="aca-select" value={draft.model} onChange={(event) => set('model', event.target.value)}>
                  <option value="groq">Groq</option>
                  <option value="anthropic">Anthropic</option>
                  <option value="ollama">Ollama</option>
                </select>
              </Field>
              <div style={{ color: 'var(--text-secondary)', fontSize: 13 }}>
                {configError ? <p role="alert">{configError}</p> : !serverConfig ? <p>Loading server status…</p> : (
                  <>
                    <p>{awsIdentity ? `AWS account ${awsIdentity.account_id} · ${awsIdentity.region}` : awsIdentityError || 'AWS identity has not been verified.'}</p>
                    {Object.entries(serverConfig.providers).map(([provider, configured]) => (
                      <p key={provider}>{provider}: {provider === 'ollama' ? 'Server endpoint selected; availability checked when used' : configured ? 'Configured' : 'Not configured'}</p>
                    ))}
                  </>
                )}
              </div>
            </div>
            <div style={{ padding: '14px 20px', borderTop: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between' }}>
              <button className="aca-btn-ghost small" onClick={() => { clearAllKeys(); onClose() }}>Reset preferences</button>
              <button className="aca-btn-primary" onClick={() => { setAllKeys(draft); onClose() }}>Save preferences</button>
            </div>
          </>
        )}

        {tab === 'accounts' && (
          <div style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 14 }}>
            <p style={{ margin: 0, color: 'var(--text-secondary)', fontSize: 12 }}>
              Onboard cross-account AWS targets using <code>sts:AssumeRole</code> with an ExternalId and separate read-only vs. write role ARNs.
            </p>
            {acctError && <div role="alert" style={{ color: 'var(--error)', fontSize: 12 }}>{acctError}</div>}
            {revealedExtId && (
              <div role="status" style={{
                background: 'var(--warning-dim)', border: '1px solid var(--warning)',
                borderRadius: 6, padding: 10, fontSize: 12, color: 'var(--warning)',
              }}>
                Save this one-time ExternalId for account <strong className="mono">{revealedExtId.accountId}</strong> IAM trust policy:{' '}
                <code className="mono">{revealedExtId.externalId}</code>
              </div>
            )}

            {canAdmin && (
              <form onSubmit={handleRegisterAccount} style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: 12, border: '1px solid var(--border)', borderRadius: 8 }}>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 140px', gap: 8 }}>
                  <input className="aca-input" required pattern="\d{12}" placeholder="12-digit Account ID" value={acctId} onChange={(e) => setAcctId(e.target.value)} disabled={acctBusy} />
                  <input className="aca-input" required placeholder="Display name (e.g. Sandbox)" value={acctName} onChange={(e) => setAcctName(e.target.value)} disabled={acctBusy} />
                  <select className="aca-select" value={acctRegion} onChange={(e) => setAcctRegion(e.target.value)} disabled={acctBusy}>
                    {REGIONS.map((r) => <option key={r} value={r}>{r}</option>)}
                  </select>
                </div>
                <input className="aca-input" required placeholder="Read Role ARN (arn:aws:iam::123456789012:role/aca-read)" value={readRoleArn} onChange={(e) => setReadRoleArn(e.target.value)} disabled={acctBusy} />
                <input className="aca-input" placeholder="Optional Write Role ARN (leave blank for read-only account)" value={writeRoleArn} onChange={(e) => setWriteRoleArn(e.target.value)} disabled={acctBusy} />
                <div>
                  <button type="submit" className="aca-btn-primary small" disabled={acctBusy}>Register AWS Account</button>
                </div>
              </form>
            )}

            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {!awsAccounts.length && <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>No cross-account targets registered. Using default server credentials.</div>}
              {awsAccounts.map((acct) => (
                <div key={acct.account_id} style={{
                  display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10,
                  padding: '8px 10px', border: '1px solid var(--border)', borderRadius: 6,
                }}>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                    <div className="aca-row" style={{ gap: 6 }}>
                      <strong>{acct.display_name}</strong>
                      <span className="mono" style={{ fontSize: 11 }}>{acct.account_id}</span>
                      <span className={'aca-badge ' + (acct.write_enabled ? 'warning' : 'muted')}>
                        {acct.write_enabled ? 'READ + WRITE' : 'READ-ONLY'}
                      </span>
                      {!acct.enabled && <span className="aca-badge error">DISABLED</span>}
                    </div>
                    <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                      {acct.read_role_arn} · {acct.default_region}
                    </span>
                  </div>
                  {canAdmin && (
                    <div className="aca-row" style={{ gap: 6 }}>
                      <button className="aca-btn-ghost small" disabled={acctBusy} onClick={() => handleToggleAccount(acct)}>
                        {acct.enabled ? 'Disable' : 'Enable'}
                      </button>
                      <button className="aca-btn-ghost small danger" disabled={acctBusy} onClick={() => handleDeleteAccount(acct)}>
                        Delete
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === 'schedules' && (
          <div style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div className="aca-row" style={{ gap: 8, flexWrap: 'wrap' }}>
              <span className={'aca-badge ' + (schedulerEnabled ? 'success' : 'muted')}>
                SCHEDULER: {schedulerEnabled ? 'ENABLED' : 'OPT-IN OFF (ACA_SCHEDULER_ENABLED)'}
              </span>
              <span className={'aca-badge ' + (webhookInfo.configured ? 'success' : 'muted')}>
                WEBHOOK: {webhookInfo.configured ? `CONFIGURED (${webhookInfo.format})` : 'NOT CONFIGURED'}
              </span>
            </div>
            {schedError && <div role="alert" style={{ color: 'var(--error)', fontSize: 12 }}>{schedError}</div>}

            {canPropose && (
              <form onSubmit={handleCreateSchedule} style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: 12, border: '1px solid var(--border)', borderRadius: 8 }}>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 150px 110px', gap: 8 }}>
                  <input className="aca-input" required placeholder="Schedule name (e.g. Hourly Security Scan)" value={schedName} onChange={(e) => setSchedName(e.target.value)} disabled={schedBusy} />
                  <select className="aca-select" value={schedOp} onChange={(e) => setSchedOp(e.target.value)} disabled={schedBusy}>
                    <option value="full_aws_scan">Security Scan</option>
                    <option value="estimate_costs">Cost &amp; Budgets</option>
                  </select>
                  <input className="aca-input" type="number" min={5} max={10080} value={schedInterval} onChange={(e) => setSchedInterval(e.target.value)} disabled={schedBusy} title="Interval in minutes" />
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 140px 150px', gap: 8 }}>
                  <select className="aca-select" value={schedAcct} onChange={(e) => setSchedAcct(e.target.value)} disabled={schedBusy}>
                    <option value="">Default account</option>
                    {enabledAccounts.map((a) => (
                      <option key={a.account_id} value={a.account_id}>{a.display_name} ({a.account_id})</option>
                    ))}
                  </select>
                  <select className="aca-select" value={schedRegion} onChange={(e) => setSchedRegion(e.target.value)} disabled={schedBusy}>
                    {REGIONS.map((r) => <option key={r} value={r}>{r}</option>)}
                  </select>
                  <input className="aca-input" type="number" min={1} max={1000} placeholder="Cost anomaly %" value={schedAnomalyPct} onChange={(e) => setSchedAnomalyPct(e.target.value)} disabled={schedBusy} />
                </div>
                <div>
                  <button type="submit" className="aca-btn-primary small" disabled={schedBusy}>Add Read-Only Schedule</button>
                </div>
              </form>
            )}

            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {!schedules.length && <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>No scheduled scans configured.</div>}
              {schedules.map((s) => (
                <div key={s.schedule_id} style={{
                  display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10,
                  padding: '8px 10px', border: '1px solid var(--border)', borderRadius: 6,
                }}>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                    <div className="aca-row" style={{ gap: 6 }}>
                      <strong>{s.name}</strong>
                      <span className="aca-badge muted">{s.operation}</span>
                      <span className={'aca-badge ' + (s.enabled ? 'success' : 'error')}>{s.enabled ? 'ACTIVE' : 'PAUSED'}</span>
                    </div>
                    <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                      {s.account_id || 'default'} · {s.region} · every {s.interval_minutes}m · last: {s.last_status || 'never'}
                    </span>
                  </div>
                  {canPropose && (
                    <div className="aca-row" style={{ gap: 6 }}>
                      <button className="aca-btn-ghost small" disabled={schedBusy} onClick={() => handleToggleSchedule(s)}>
                        {s.enabled ? 'Pause' : 'Resume'}
                      </button>
                      <button className="aca-btn-ghost small danger" disabled={schedBusy} onClick={() => handleDeleteSchedule(s)}>
                        Delete
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>

            {notifications.length > 0 && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 4, borderTop: '1px solid var(--border)', paddingTop: 10 }}>
                <strong style={{ fontSize: 12 }}>Recent Notifications</strong>
                {notifications.map((n) => (
                  <div key={n.delivery_id} style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, color: 'var(--text-secondary)' }}>
                    <span className="mono">{n.event_type} · {n.account_id || 'default'} · {n.summary}</span>
                    <span className={'aca-badge ' + (n.status === 'delivered' ? 'success' : n.status === 'failed' ? 'error' : 'muted')}>
                      {n.status.toUpperCase()}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  )
}
