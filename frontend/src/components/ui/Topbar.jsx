import Logo from './Logo'

export default function Topbar({
  securityScore,
  onOpenSettings,
  onOpenUsers,
  onLogout,
  region,
  hasKeys,
  awsIdentity,
  username,
  role,
  canAdmin,
}) {
  const scoreClass =
    securityScore == null ? null :
    securityScore >= 80   ? 'success' :
    securityScore >= 50   ? 'warning' : 'error'

  const roleClass =
    role === 'admin'    ? 'blue' :
    role === 'approver' ? 'success' :
    role === 'operator' ? 'warning' : 'muted'

  return (
    <header style={{
      position: 'sticky', top: 0, zIndex: 50, height: 48,
      borderBottom: '1px solid var(--border)',
      background: 'rgba(0,0,0,0.8)', backdropFilter: 'blur(12px)',
      WebkitBackdropFilter: 'blur(12px)',
      display: 'flex', alignItems: 'center', justifyContent: 'space-between',
      padding: '0 24px',
    }}>
      <div className="aca-row" style={{ gap: 12 }}>
        <Logo />
        <span style={{ color: 'var(--text-primary)', fontSize: 13, fontWeight: 500 }}>
          Agentic Cloud Assistant
        </span>
        <span style={{ color: 'var(--text-muted)' }}>/</span>
        <span style={{ color: 'var(--text-secondary)', fontSize: 13 }}>AWS Infrastructure</span>
      </div>
      <div className="aca-row" style={{ gap: 8 }}>
        {securityScore != null && (
          <span title="Weighted applicable built-in check families passing. Repeated findings count once per family; this is not an account-wide security rating." className={'aca-badge ' + scoreClass} style={{ padding: '4px 8px', fontSize: 10 }}>
            CHECKS {securityScore}%
          </span>
        )}
        {username && (
          <span className={'aca-badge ' + roleClass} title={`Signed in as ${username} (${role || 'viewer'})`} style={{ padding: '4px 8px', fontSize: 10 }}>
            {username} · {(role || 'viewer').toUpperCase()}
          </span>
        )}
        {canAdmin && onOpenUsers && (
          <button className="aca-btn-ghost small" onClick={onOpenUsers}>USERS</button>
        )}
        <button className="aca-btn-ghost small" onClick={onOpenSettings}>{awsIdentity?.account_id ?? 'AWS unverified'} · {region}</button>
        <button className="aca-btn-ghost small" onClick={onOpenSettings}>
          <span className={'aca-dot-indicator ' + (hasKeys ? 'green' : 'red')} /> MODEL CONFIG
        </button>
        <button className="aca-btn-ghost small danger" onClick={onLogout}>LOGOUT</button>
      </div>
    </header>
  )
}
