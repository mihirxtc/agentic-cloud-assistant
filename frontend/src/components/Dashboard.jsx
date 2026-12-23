import { useState, useEffect, useRef, useCallback, lazy, Suspense } from 'react'
import { useAuth } from '../contexts/useAuth'
import { useApiKeys } from '../contexts/useApiKeys'
import { computeHealthScore } from '../utils/scoring'
import { callTool } from '../api/mcpClient'
import { applyFindingStateToAssessment, clearFindingState, setFindingState } from '../api/findings'
import toast from 'react-hot-toast'
import JobsPanel from './panels/JobsPanel'
import Topbar                from './ui/Topbar'
import ChatPanel             from './panels/ChatPanel'
import ExecutionHistoryPanel from './panels/ExecutionHistoryPanel'

const InfrastructurePanel = lazy(() => import('./panels/InfrastructurePanel'))
const SecurityPanel       = lazy(() => import('./panels/SecurityPanel'))
const CostPanel           = lazy(() => import('./panels/CostPanel'))
const TerraformPanel      = lazy(() => import('./panels/TerraformPanel'))
const SecurityAgentPanel  = lazy(() => import('./panels/SecurityAgentPanel'))
const KnowledgeBasePanel  = lazy(() => import('./panels/KnowledgeBasePanel'))
const PostureTrendsPanel  = lazy(() => import('./panels/PostureTrendsPanel'))

function PanelFallback() {
  return (
    <div className="aca-card" role="status" aria-live="polite" style={{ padding: 20, color: 'var(--text-secondary)', fontSize: 12 }}>
      Loading panel…
    </div>
  )
}

const AUTO_REFRESH_MS = 90_000 // re-scan every 90 s once data is loaded

export default function Dashboard({ onOpenSettings, onOpenUsers }) {
  const { keys, serverConfig, awsIdentity, awsIdentityError, awsIdentityLoading, refreshAwsIdentity } = useApiKeys()
  const { logout, username, role, canAdmin } = useAuth()

  const [infra,           setInfra]           = useState(null)
  const [infraLoading,    setInfraLoading]    = useState(false)
  const [security,        setSecurity]        = useState(null)
  const [securityLoading, setSecurityLoading] = useState(false)
  const [cost,            setCost]            = useState(null)
  const [costLoading,     setCostLoading]     = useState(false)
  const [prefill,         setPrefill]         = useState(null)
  const [securityScore,   setSecurityScore]   = useState(null)
  const [lastRefresh,     setLastRefresh]     = useState(null)
  const [trendRefresh,    setTrendRefresh]    = useState(0)

  const infraLoadingRef = useRef(false)

  const runInfra = useCallback(async () => {
    if (infraLoadingRef.current) return
    infraLoadingRef.current = true
    setInfraLoading(true)
    try {
      setInfra(await callTool('full_aws_scan', { region: keys.region || 'us-east-1' }))
      setLastRefresh(new Date())
      setTrendRefresh((n) => n + 1)
    } catch (error) { setInfra(null); toast.error(error.message) } finally {
      setInfraLoading(false)
      infraLoadingRef.current = false
    }
  }, [keys.region])

  // Auto-refresh every 90 s — but only after the first manual scan
  useEffect(() => {
    if (!infra) return
    const id = setInterval(runInfra, AUTO_REFRESH_MS)
    return () => clearInterval(id)
  }, [infra, runInfra])

  const runSecurity = useCallback(async () => {
    setSecurityLoading(true)
    try {
      const d = await callTool('run_security_analysis_with_summary', {
        model:   keys.model,
        region:  keys.region || 'us-east-1',
      })
      setSecurity(d)
      setSecurityScore(computeHealthScore(d))
      setTrendRefresh((n) => n + 1)
    } catch (error) { setSecurity(null); setSecurityScore(null); toast.error(error.message) } finally { setSecurityLoading(false) }
  }, [keys.model, keys.region])

  const runCost = async (tagKey = '') => {
    setCostLoading(true)
    try {
      const args = { model: keys.model }
      if (typeof tagKey === 'string' && tagKey.trim()) {
        args.tag_key = tagKey.trim()
      }
      setCost(await callTool('get_cost_with_summary', args))
    } catch (error) { setCost(null); toast.error(error.message) } finally { setCostLoading(false) }
  }

  const onFix = (finding) => {
    setPrefill(`Fix ${finding.rule} on ${finding.resource_id}: ${finding.recommendation}`)
    setTimeout(() => {
      document.getElementById('terraform-panel')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }, 50)
  }

  // Direct AWS API fix for public SG ingress findings — no Terraform needed.
  const onDirectFix = useCallback(async (finding) => {
    const portMap = { SSH_PORT_OPEN: 22, RDP_PORT_OPEN: 3389, UNRESTRICTED_ALL_TRAFFIC: -1 }
    const port = portMap[finding.rule]
    if (port === undefined) throw new Error(`No direct fix available for rule ${finding.rule}`)
    const result = await callTool('revoke_open_ingress_rule', {
      idempotency_key: crypto.randomUUID(),
      sg_id:                 finding.resource_id,
      scan_id:               finding.scan_id,
      finding_id:            finding.finding_id || '',
      rule:                  finding.rule || '',
      port,
      region:                keys.region            || 'us-east-1',
    })
    if (result.status !== 'awaiting_approval') throw new Error(result.error || 'No reviewable action was prepared')
    return result
  }, [keys])

  // Deterministic policy-compliant remediation playbook proposal (no LLM HCL generation).
  const onPlaybookFix = useCallback(async (finding, playbookId, extra = {}) => {
    const portMap = { SSH_PORT_OPEN: 22, RDP_PORT_OPEN: 3389, UNRESTRICTED_ALL_TRAFFIC: -1 }
    const args = {
      playbook_id: playbookId,
      resource_id: finding.resource_id || '',
      scan_id: finding.scan_id || '',
      finding_id: finding.finding_id || '',
      rule: finding.rule || '',
      region: keys.region || 'us-east-1',
      idempotency_key: crypto.randomUUID(),
      ...extra,
    }
    if (args.port === undefined && portMap[finding.rule] !== undefined) {
      args.port = portMap[finding.rule]
    }
    const result = await callTool('propose_remediation_playbook', args)
    if (result.status !== 'awaiting_approval') throw new Error(result.error || 'No reviewable playbook action was prepared')
    return result
  }, [keys.region])

  const onUpdateFindingState = useCallback(async (finding, { state, reason = '', expiresAt = null }) => {
    try {
      let updated
      if (state === 'active') {
        updated = await clearFindingState(finding.finding_id)
        toast.success('Finding restored to active')
      } else {
        updated = await setFindingState({
          findingId: finding.finding_id,
          state,
          reason,
          expiresAt,
          accountId: awsIdentity?.account_id || finding.aws_identity?.account_id || '',
          region: awsIdentity?.region || finding.aws_identity?.region || keys.region || '',
          rule: finding.rule || '',
          resourceId: finding.resource_id || '',
        })
        toast.success(state === 'suppressed' ? 'Finding suppressed' : 'Finding acknowledged')
      }
      setSecurity((prev) => applyFindingStateToAssessment(prev, finding.finding_id, updated))
    } catch (error) {
      toast.error(error.message)
      throw error
    }
  }, [awsIdentity, keys.region])

  // Called by TerraformPanel / SecurityAgentPanel after a successful apply
  const onInfraChanged = useCallback(() => {
    setTimeout(runInfra, 3000) // brief delay so AWS state settles
  }, [runInfra])

  const hasKeys = !!serverConfig?.providers?.[keys.model]

  return (
    <div>
      <Topbar
        securityScore={securityScore}
        onOpenSettings={onOpenSettings}
        onOpenUsers={onOpenUsers}
        onLogout={async () => { try { await logout() } catch (error) { toast.error(error.message) } }}
        region={keys.region || 'us-east-1'}
        hasKeys={hasKeys}
        awsIdentity={awsIdentity}
        username={username}
        role={role}
        canAdmin={canAdmin}
      />
      <div role="status" style={{ padding: '12px 24px', color: 'var(--text-secondary)', fontSize: 12 }}>
        {awsIdentityLoading ? 'Verifying AWS account…' : awsIdentityError || (awsIdentity
          ? `Verified account ${awsIdentity.account_id} · ${awsIdentity.region}` : 'AWS connection is not verified')}
        <button className="aca-btn-ghost small" style={{ marginLeft: 12 }} onClick={refreshAwsIdentity} disabled={awsIdentityLoading}>
          Verify connection
        </button>
      </div>
      <div className="aca-grid">
        <fieldset aria-label="AWS operations" disabled={!awsIdentity} style={{ display: 'contents' }}>
        <Suspense fallback={<PanelFallback />}>
        <InfrastructurePanel
          data={infra} loading={infraLoading}
          onScan={runInfra} lastRefresh={lastRefresh}
        />
        </Suspense>
        <Suspense fallback={<PanelFallback />}>
        <SecurityPanel
          data={security}
          loading={securityLoading}
          onScan={runSecurity}
          onFix={onFix}
          onDirectFix={onDirectFix}
          onPlaybookFix={onPlaybookFix}
          onUpdateFindingState={onUpdateFindingState}
        />
        </Suspense>
        <Suspense fallback={<PanelFallback />}>
        <CostPanel data={cost} loading={costLoading} onLoad={runCost} />
        </Suspense>
        <ChatPanel model={keys.model || 'groq'} />
        <Suspense fallback={<PanelFallback />}>
        <TerraformPanel
          model={keys.model || 'groq'}
          awsRegion={keys.region || 'us-east-1'}
          prefill={prefill} onPrefillConsumed={() => setPrefill(null)}
          onApplyComplete={onInfraChanged}
        />
        </Suspense>
        <Suspense fallback={<PanelFallback />}>
        <SecurityAgentPanel
          region={keys.region || 'us-east-1'}
          model={keys.model || 'groq'}
          onApplyComplete={onInfraChanged}
        />
        </Suspense>
        </fieldset>
        <Suspense fallback={<PanelFallback />}>
        <PostureTrendsPanel
          awsIdentity={awsIdentity}
          currentRegion={keys.region || 'us-east-1'}
          refreshSignal={trendRefresh}
        />
        </Suspense>
        <JobsPanel />
        <ExecutionHistoryPanel />
        <Suspense fallback={<PanelFallback />}>
        <KnowledgeBasePanel />
        </Suspense>
      </div>
    </div>
  )
}
