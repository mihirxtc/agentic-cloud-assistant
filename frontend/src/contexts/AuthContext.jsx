import { useEffect, useState, useSyncExternalStore } from 'react'
import { AuthContext } from './useAuth'
import { getSession, restoreSession, signIn, signOut, subscribeSession } from '../api/session'
import { canAdmin, canApprove, canPropose, hasRole } from '../utils/rbac'

export function AuthProvider({ children }) {
  const session = useSyncExternalStore(subscribeSession, getSession)
  const [error, setError] = useState(null)

  useEffect(() => {
    let active = true
    restoreSession().catch((err) => { if (active) setError(err.message) })
    return () => { active = false }
  }, [])

  async function retry() {
    setError(null)
    try { await restoreSession() } catch (err) { setError(err.message) }
  }

  return (
    <AuthContext.Provider value={{
      session,
      isAuthenticated: !!session?.authenticated,
      checkingSession: session === undefined,
      sessionError: error,
      retrySession: retry,
      login: signIn,
      logout: signOut,
      username: session?.username || '',
      role: session?.role || '',
      authSource: session?.auth_source || '',
      requireDistinctApprover: !!session?.require_distinct_approver,
      canPropose: canPropose(session),
      canApprove: canApprove(session),
      canAdmin: canAdmin(session),
      hasRole: (minRole) => hasRole(session, minRole),
    }}>
      {children}
    </AuthContext.Provider>
  )
}
