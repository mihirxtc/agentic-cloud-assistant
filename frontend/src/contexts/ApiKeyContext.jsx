import { useCallback, useState, useEffect, useSyncExternalStore } from 'react'
import { ApiKeyContext } from './useApiKeys'
import { useAuth } from './useAuth'
import { authFetch } from '../api/session'
import { listAwsAccounts } from '../api/awsAccounts'
import { getAwsState, subscribeAwsState, refreshAwsIdentity, clearAwsIdentity } from '../api/awsIdentity'
import { DEFAULT_PREFERENCES, browserStorage, readPreferences, savePreferences } from '../utils/preferences'

export function ApiKeyProvider({ children }) {
  const { isAuthenticated } = useAuth()
  const [keys, setKeys] = useState(() => readPreferences(browserStorage()))
  const [serverConfig, setServerConfig] = useState(null)
  const [configError, setConfigError] = useState(null)
  const [awsAccounts, setAwsAccounts] = useState([])
  const awsState = useSyncExternalStore(subscribeAwsState, getAwsState)
  const selectedAccountId = keys.accountId || ''

  const refreshAwsAccounts = useCallback(async () => {
    if (!isAuthenticated) {
      setAwsAccounts([])
      return
    }
    try {
      const res = await listAwsAccounts()
      setAwsAccounts(res.accounts || [])
    } catch {
      setAwsAccounts([])
    }
  }, [isAuthenticated])

  useEffect(() => {
    if (isAuthenticated) refreshAwsIdentity(keys.region, selectedAccountId)
    else clearAwsIdentity()
    return () => clearAwsIdentity()
  }, [isAuthenticated, keys.region, selectedAccountId])

  useEffect(() => {
    savePreferences(browserStorage(), keys)
  }, [keys])

  useEffect(() => {
    if (!isAuthenticated) return
    let active = true
    authFetch('/auth/config').then(async (response) => {
      if (!response.ok) throw new Error('Unable to load server configuration status')
      const config = await response.json()
      if (active) { setServerConfig(config); setConfigError(null) }
    }).catch((err) => { if (active) setConfigError(err.message) })
    listAwsAccounts()
      .then((res) => { if (active) setAwsAccounts(res.accounts || []) })
      .catch(() => { if (active) setAwsAccounts([]) })
    return () => { active = false }
  }, [isAuthenticated])

  function setAllKeys(preferences) { setKeys(savePreferences(browserStorage(), preferences)) }
  function clearAllKeys() { setKeys({ ...DEFAULT_PREFERENCES }) }

  const matchesSelection = awsState.region === keys.region && (awsState.accountId || '') === selectedAccountId

  return (
    <ApiKeyContext.Provider value={{
      keys,
      setAllKeys,
      clearAllKeys,
      awsAccounts,
      refreshAwsAccounts,
      serverConfig: isAuthenticated ? serverConfig : null,
      configError,
      awsIdentity: isAuthenticated && matchesSelection ? awsState.identity : null,
      awsIdentityError: matchesSelection ? awsState.error : null,
      awsIdentityLoading: awsState.loading,
      refreshAwsIdentity: () => refreshAwsIdentity(keys.region, selectedAccountId),
    }}>
      {children}
    </ApiKeyContext.Provider>
  )
}
