import { useEffect, useState } from 'react'
import { useAuth } from '../contexts/useAuth'
import { fetchAuthProviders } from '../api/session'
import { oidcErrorMessage } from '../utils/rbac'
import Logo from './ui/Logo'

export default function LoginPage() {
  const { login }                 = useAuth()
  const [username,  setUsername]  = useState('')
  const [password,  setPassword]  = useState('')
  const [err,       setErr]       = useState(() => {
    const params = new URLSearchParams(window.location.search)
    return oidcErrorMessage(params.get('auth_error') || '') || null
  })
  const [providers, setProviders] = useState({ local: true, oidc: { enabled: false, display_name: '', login_path: null } })
  const [busy,      setBusy]      = useState(false)

  useEffect(() => {
    let active = true
    const params = new URLSearchParams(window.location.search)
    if (params.has('auth_error')) {
      params.delete('auth_error')
      const cleanUrl = window.location.pathname + (params.toString() ? `?${params.toString()}` : '')
      window.history.replaceState({}, '', cleanUrl)
    }
    fetchAuthProviders()
      .then((data) => { if (active && data) setProviders(data) })
      .catch(() => {})
    return () => { active = false }
  }, [])

  const submit = async (e) => {
    e.preventDefault()
    if (busy) return
    setBusy(true)
    setErr(null)
    try { await login(username, password) }
    catch (error) { setErr(error.message) }
    finally { setPassword(''); setBusy(false) }
  }

  return (
    <div style={{
      minHeight: '100vh', background: 'var(--bg-root)',
      display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 20,
    }}>
      <form onSubmit={submit} style={{
        width: 380, background: 'var(--bg-panel)',
        border: '1px solid var(--border)', borderRadius: 12,
        padding: '40px 32px', display: 'flex', flexDirection: 'column', gap: 20,
      }}>
        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 10 }}>
          <Logo size={32} />
          <div style={{ fontSize: 18, color: 'var(--text-primary)', marginTop: 8 }}>
            Agentic Cloud Assistant
          </div>
          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>AWS Infrastructure Management</div>
        </div>

        {err && (
          <div role="alert" style={{
            background: 'var(--error-dim)', border: '1px solid var(--error)',
            borderRadius: 6, padding: '8px 12px', color: 'var(--error)', fontSize: 12,
          }}>{err}</div>
        )}

        {providers.oidc?.enabled && providers.oidc?.login_path && (
          <a
            href={providers.oidc.login_path}
            className="aca-btn-primary"
            style={{
              padding: '10px 14px', fontSize: 13, textAlign: 'center', textDecoration: 'none',
            }}
          >
            Sign in with {providers.oidc.display_name || 'SSO'}
          </a>
        )}

        {providers.oidc?.enabled && providers.local && (
          <div style={{
            display: 'flex', alignItems: 'center', gap: 10, color: 'var(--text-muted)', fontSize: 11,
          }}>
            <span style={{ flex: 1, height: 1, background: 'var(--border)' }} />
            <span>or sign in locally</span>
            <span style={{ flex: 1, height: 1, background: 'var(--border)' }} />
          </div>
        )}

        {providers.local && (
          <>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div>
                <label htmlFor="login-username" style={{
                  display: 'block', fontSize: 11, color: 'var(--text-secondary)',
                  letterSpacing: '0.06em', textTransform: 'uppercase', marginBottom: 5,
                }}>Username</label>
                <input
                  id="login-username" className="aca-input" autoFocus autoComplete="username" required disabled={busy}
                  value={username} onChange={(e) => setUsername(e.target.value)}
                />
              </div>
              <div>
                <label htmlFor="login-password" style={{
                  display: 'block', fontSize: 11, color: 'var(--text-secondary)',
                  letterSpacing: '0.06em', textTransform: 'uppercase', marginBottom: 5,
                }}>Password</label>
                <input
                  id="login-password" className="aca-input" type="password" autoComplete="current-password" required disabled={busy}
                  value={password} onChange={(e) => setPassword(e.target.value)}
                />
              </div>
            </div>

            <button type="submit" disabled={busy} className="aca-btn-primary" style={{ padding: '10px 14px', fontSize: 13 }}>
              {busy ? 'Signing in…' : 'Sign in'}
            </button>
          </>
        )}

      </form>
    </div>
  )
}
