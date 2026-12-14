import { useCallback, useEffect, useState } from 'react'
import { createUser, deleteUser, listAuditEvents, listUsers, updateUser } from '../api/users'
import { ROLES } from '../utils/rbac'
import { useAuth } from '../contexts/useAuth'

export default function UserManagementModal({ onClose }) {
  const { username: currentUsername } = useAuth()
  const [tab, setTab] = useState('users')
  const [users, setUsers] = useState([])
  const [bootstrapAdmin, setBootstrapAdmin] = useState(null)
  const [requireDistinct, setRequireDistinct] = useState(false)
  const [events, setEvents] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)

  const [newUsername, setNewUsername] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [newRole, setNewRole] = useState('viewer')
  const [newEmail, setNewEmail] = useState('')

  const refresh = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const [uRes, aRes] = await Promise.all([listUsers(), listAuditEvents({ limit: 50 })])
      setUsers(uRes.users || [])
      setBootstrapAdmin(uRes.bootstrap_admin || null)
      setRequireDistinct(!!uRes.require_distinct_approver)
      setEvents(aRes.events || [])
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { refresh() }, [refresh])

  const handleCreate = async (e) => {
    e.preventDefault()
    setBusy(true); setError(''); setNotice('')
    try {
      await createUser({ username: newUsername.trim(), password: newPassword, role: newRole, email: newEmail.trim() })
      setNewUsername(''); setNewPassword(''); setNewEmail(''); setNewRole('viewer')
      setNotice('User created')
      await refresh()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const handleRoleChange = async (user, role) => {
    setBusy(true); setError(''); setNotice('')
    try {
      await updateUser(user.username, { role })
      setNotice(`Updated ${user.username} to ${role}`)
      await refresh()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const handleToggleDisabled = async (user) => {
    setBusy(true); setError(''); setNotice('')
    try {
      await updateUser(user.username, { disabled: !user.disabled })
      setNotice(`${user.username} ${user.disabled ? 'enabled' : 'disabled'}`)
      await refresh()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const handleDelete = async (user) => {
    setBusy(true); setError(''); setNotice('')
    try {
      await deleteUser(user.username)
      setNotice(`Deleted ${user.username}`)
      await refresh()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="User and RBAC Administration"
      style={{
        position: 'fixed', inset: 0, zIndex: 100,
        background: 'rgba(0,0,0,0.75)', display: 'flex',
        alignItems: 'center', justifyContent: 'center', padding: 20,
      }}
      onClick={(e) => { if (e.target === e.currentTarget) onClose() }}
    >
      <div className="aca-panel" style={{
        width: 'min(820px, 95vw)', maxHeight: '88vh', display: 'flex', flexDirection: 'column',
      }}>
        <div className="aca-panel-hd">
          <div className="aca-row" style={{ gap: 10 }}>
            <span className="aca-panel-title">Users &amp; RBAC</span>
            <span className={'aca-badge ' + (requireDistinct ? 'success' : 'muted')}>
              {requireDistinct ? 'TWO-PERSON APPROVAL ON' : 'SINGLE APPROVER'}
            </span>
          </div>
          <div className="aca-row" style={{ gap: 8 }}>
            <button className={tab === 'users' ? 'aca-btn-primary small' : 'aca-btn-ghost small'} onClick={() => setTab('users')}>Users ({users.length})</button>
            <button className={tab === 'audit' ? 'aca-btn-primary small' : 'aca-btn-ghost small'} onClick={() => setTab('audit')}>Audit Log ({events.length})</button>
            <button className="aca-btn-ghost small" onClick={onClose}>Close</button>
          </div>
        </div>
        <div className="aca-panel-body" style={{ overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 16 }}>
          {error && <div role="alert" style={{ color: 'var(--error)', fontSize: 12 }}>{error}</div>}
          {notice && <div role="status" style={{ color: 'var(--success)', fontSize: 12 }}>{notice}</div>}

          {tab === 'users' && (
            <>
              {bootstrapAdmin?.configured && (
                <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                  Environment bootstrap admin active: <span className="mono">{bootstrapAdmin.username}</span>
                </div>
              )}

              <form onSubmit={handleCreate} style={{
                display: 'grid', gridTemplateColumns: '1fr 1fr 120px 1fr auto', gap: 8, alignItems: 'end',
              }}>
                <div>
                  <label style={{ display: 'block', fontSize: 11, color: 'var(--text-secondary)', marginBottom: 4 }}>Username</label>
                  <input className="aca-input" required value={newUsername} onChange={(e) => setNewUsername(e.target.value)} disabled={busy} placeholder="alice" />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: 11, color: 'var(--text-secondary)', marginBottom: 4 }}>Password (12+ chars)</label>
                  <input className="aca-input" type="password" required minLength={12} value={newPassword} onChange={(e) => setNewPassword(e.target.value)} disabled={busy} />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: 11, color: 'var(--text-secondary)', marginBottom: 4 }}>Role</label>
                  <select className="aca-select" value={newRole} onChange={(e) => setNewRole(e.target.value)} disabled={busy}>
                    {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                  </select>
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: 11, color: 'var(--text-secondary)', marginBottom: 4 }}>Email (optional)</label>
                  <input className="aca-input" value={newEmail} onChange={(e) => setNewEmail(e.target.value)} disabled={busy} placeholder="alice@example.com" />
                </div>
                <button type="submit" className="aca-btn-primary" disabled={busy}>Add user</button>
              </form>

              {loading ? <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>Loading users…</div> : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {!users.length && <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>No SQLite RBAC users yet.</div>}
                  {users.map((u) => {
                    const isSelf = u.username === currentUsername
                    return (
                      <div key={u.username} style={{
                        display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10,
                        padding: '8px 10px', border: '1px solid var(--border)', borderRadius: 6,
                      }}>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                          <div className="aca-row" style={{ gap: 8 }}>
                            <strong className="mono" style={{ fontSize: 12 }}>{u.username}</strong>
                            <span className="aca-badge muted">{u.auth_source.toUpperCase()}</span>
                            {u.disabled && <span className="aca-badge error">DISABLED</span>}
                            {isSelf && <span className="aca-badge blue">YOU</span>}
                          </div>
                          {u.email && <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>{u.email}</span>}
                        </div>
                        <div className="aca-row" style={{ gap: 6 }}>
                          <select
                            aria-label={`Role for ${u.username}`}
                            className="aca-select"
                            style={{ width: 120 }}
                            value={u.role}
                            disabled={busy || isSelf}
                            onChange={(e) => handleRoleChange(u, e.target.value)}
                          >
                            {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                          </select>
                          <button className="aca-btn-ghost small" disabled={busy || isSelf} onClick={() => handleToggleDisabled(u)}>
                            {u.disabled ? 'Enable' : 'Disable'}
                          </button>
                          <button className="aca-btn-ghost small danger" disabled={busy || isSelf} onClick={() => handleDelete(u)}>
                            Delete
                          </button>
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}
            </>
          )}

          {tab === 'audit' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {!events.length && <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>No audit events recorded yet.</div>}
              {events.map((ev) => (
                <div key={ev.sequence} style={{
                  display: 'flex', justifyContent: 'space-between', gap: 10, fontSize: 11,
                  padding: '6px 8px', borderBottom: '1px solid var(--border)',
                }}>
                  <div className="mono" style={{ color: 'var(--text-secondary)' }}>
                    <strong>{ev.event_type}</strong> · {ev.actor} ({ev.actor_role}) · {ev.resource || '-'} {ev.detail ? `· ${ev.detail}` : ''}
                  </div>
                  <div className="aca-row" style={{ gap: 8, whiteSpace: 'nowrap' }}>
                    <span className={'aca-badge ' + (ev.outcome === 'allowed' ? 'success' : 'error')}>{ev.outcome.toUpperCase()}</span>
                    <span className="mono" style={{ color: 'var(--text-muted)' }}>{new Date(ev.recorded_at).toLocaleString()}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
