import ActionReview from '../ui/ActionReview'
import { decisionArgs, actionMessage } from '../../utils/approval'
import { verificationMessage } from '../../utils/assessment'
import { approvalEligibility } from '../../utils/rbac'
import { useAuth } from '../../contexts/useAuth'
import { useState, useEffect } from 'react'
import { callTool } from '../../api/mcpClient'
import { authFetch } from '../../api/session'
import { QUICK_REQUESTS } from '../../utils/constants'

const PHASE_BADGE = {
  planning:          ['blue',    'PLANNING'],
  awaiting_approval: ['warning', 'AWAITING APPROVAL'],
  applying:          ['blue',    'APPLYING'],
  complete:          ['success', 'COMPLETE'],
  failed:            ['error',   'FAILED'],
  rejected:          ['muted',   'REJECTED'],
  uncertain:         ['warning', 'OUTCOME UNCERTAIN'],
  invalidated:       ['warning', 'NEW REVIEW REQUIRED'],
}

function ExecutionInline({ hcl, description, awsRegion, model, onApplyComplete, onDone }) {
  const { session, canApprove } = useAuth()
  const [proposal, setProposal] = useState(null)
  const [destroyProposal, setDestroyProposal] = useState(null)
  const [decisionKey] = useState(() => crypto.randomUUID())
  const [proposalKey] = useState(() => crypto.randomUUID())
  const [phase,        setPhase]        = useState('planning')
  const [planOutput,   setPlanOutput]   = useState('')
  const [applyOutput,  setApplyOutput]  = useState('')
  const [executionId,  setExecutionId]  = useState(null)
  const [error,        setError]        = useState(null)
  const [keyFiles,     setKeyFiles]     = useState([])
  const [verifying,    setVerifying]    = useState(false)
  const [verifyResult, setVerifyResult] = useState(null)
  const [rollingBack,  setRollingBack]  = useState(false)
  const [rollbackDone, setRollbackDone] = useState(false)

  const awsArgs = {
    aws_region:            awsRegion    || 'us-east-1',
  }

  useEffect(() => {
    let cancelled = false
    ;(async () => {
      try {
        const r = await callTool('run_terraform_plan_mcp', {
          idempotency_key: proposalKey,
          hcl_config:  hcl,
          description: description || 'Terraform plan',
          ...awsArgs,
        })
        if (cancelled) return
        setPlanOutput(r.plan_output || '')
        setExecutionId(r.execution_id)
        setProposal(r)
        setPhase(['awaiting_approval', 'planning'].includes(r.status) ? r.status : 'failed')
      } catch (e) {
        if (!cancelled) {
          setError(e.message)
          setPhase('failed')
        }
      }
    })()
    return () => { cancelled = true }
  }, []) // eslint-disable-line

  const approve = async () => {
    setPhase('applying')
    try {
      const r = await callTool('run_terraform_apply_mcp', {
        ...decisionArgs(proposal, true, decisionKey),
        ...awsArgs,
      })
      setApplyOutput(r.apply_output || '')
      if (r.key_files?.length) setKeyFiles(r.key_files)
      const finalPhase = ['complete', 'applying', 'uncertain', 'invalidated', 'rejected', 'failed'].includes(r.status) ? r.status : 'failed'
      setPhase(finalPhase)
      if (finalPhase === 'complete') onApplyComplete?.()
      else setError(actionMessage(r))
    } catch (e) {
      setApplyOutput(e.message)
      setError(actionMessage({ status: 'uncertain' }))
      setPhase('uncertain')
    }
  }

  const downloadPem = async (file) => {
    try {
      const res = await authFetch(file.download_path)
      if (!res.ok) throw new Error(`Server returned ${res.status}`)
      const text = await res.text()
      const blob = new Blob([text], { type: 'application/x-pem-file' })
      const url  = URL.createObjectURL(blob)
      const a    = document.createElement('a')
      a.href     = url
      a.download = file.name
      a.click()
      URL.revokeObjectURL(url)
    } catch (e) {
      alert(`Failed to download key file: ${e.message}`)
    }
  }

  const downloadReport = () => {
    const report = {
      generated_at: new Date().toISOString(),
      execution_id: executionId,
      status:       'complete',
      description,
      plan_output:  planOutput,
      apply_output: applyOutput,
    }
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' })
    const url  = URL.createObjectURL(blob)
    const a    = document.createElement('a')
    a.href     = url
    a.download = `audit-${executionId || 'report'}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  const rollback = async () => {
    setRollingBack(true)
    try {
      const proposal = await callTool('rollback_execution', {
        idempotency_key: crypto.randomUUID(),
        execution_id:          executionId,
        aws_region:            awsRegion    || 'us-east-1',
      })
      setDestroyProposal(proposal)
    } catch (error) { setError(error.message) }
    finally { setRollingBack(false) }
  }

  const verify = async () => {
    setVerifying(true)
    setVerifyResult(null)
    try {
      const r = await callTool('run_security_analysis_with_summary', { model: model || 'groq', region: awsRegion || 'us-east-1' })
      setVerifyResult(r)
    } catch { setVerifyResult({ status: 'failed' }) }
    finally { setVerifying(false) }
  }

  const reject = async () => {
    try {
      const result = await callTool('run_terraform_apply_mcp', {
        ...decisionArgs(proposal, false, decisionKey + '-reject'),
        ...awsArgs,
      })
      setPhase(result.status)
      if (result.status !== 'rejected') setError(actionMessage(result))
    } catch (error) { setError(error.message) }
  }

  const [badgeColor, badgeLabel] = PHASE_BADGE[phase] ?? ['blue', phase.toUpperCase()]

  const outputLines = [
    planOutput  ? `# terraform plan\n${planOutput}`  : null,
    phase === 'applying' && !applyOutput ? '# terraform apply\nApplying…' : null,
    applyOutput ? `# terraform apply\n${applyOutput}` : null,
  ].filter(Boolean).join('\n\n')

  return (
    <div style={{
      border: '1px solid var(--border)', borderRadius: 8, padding: 14,
      display: 'flex', flexDirection: 'column', gap: 12, background: 'var(--bg-elevated)',
    }}>
      <div className="aca-row" style={{ justifyContent: 'space-between' }}>
        <span className="aca-panel-title">Execution</span>
        <span className={'aca-badge ' + badgeColor}>{badgeLabel}</span>
      </div>

      {phase === 'planning' && (
        <div style={{ color: 'var(--text-secondary)', fontSize: 13 }}>
          Running terraform init + plan against AWS…
        </div>
      )}

      {outputLines && (
        <pre className="aca-code" style={{ maxHeight: 320, margin: 0 }}>{outputLines}</pre>
      )}

      {error && (
        <div style={{ color: 'var(--error, #f87171)', fontSize: 13 }}>{error}</div>
      )}

      {phase === 'awaiting_approval' && (() => {
        const eligibility = approvalEligibility(session, proposal)
        return (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {!eligibility.allowed && (
              <div role="note" style={{ color: 'var(--warning)', fontSize: 12 }}>{eligibility.reason}</div>
            )}
            <div className="aca-row" style={{ gap: 8 }}>
              <button className="aca-btn-primary" disabled={!eligibility.allowed} onClick={approve}>Approve &amp; Apply</button>
              <button className="aca-btn-ghost small" disabled={!canApprove} onClick={reject}>Reject</button>
            </div>
          </div>
        )
      })()}

      {keyFiles.length > 0 && (
        <div style={{
          background: 'var(--warning-dim)', border: '1px solid var(--warning)',
          borderRadius: 6, padding: '10px 14px',
        }}>
          <div style={{ color: 'var(--warning)', fontSize: 12, marginBottom: 8 }}>
            SSH Private Key generated — download and store securely. This is the only time you can retrieve it.
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            {keyFiles.map((f) => (
              <button key={f.name} className="aca-btn-primary" onClick={() => downloadPem(f)}>
                ↓ Download {f.name}
              </button>
            ))}
          </div>
        </div>
      )}

      {proposal && phase === 'awaiting_approval' && <div className="aca-summary">
        {proposal.action_type} · AWS {proposal.aws_identity?.account_id} · {proposal.aws_identity?.region}
        <div className="mono" style={{ overflowWrap: 'anywhere' }}>Approval digest: {proposal.approval_digest}</div>
      </div>}
      {destroyProposal && <ActionReview key={destroyProposal.execution_id} proposal={destroyProposal} onClose={() => setDestroyProposal(null)} onComplete={() => { setRollbackDone(true); onApplyComplete?.() }} />}
      {['complete', 'failed', 'rejected', 'uncertain', 'invalidated'].includes(phase) && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {phase === 'complete' && (
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', borderTop: '1px solid var(--border)', paddingTop: 12 }}>
              <button className="aca-btn-ghost small" onClick={verify} disabled={verifying}>
                {verifying ? '…Scanning' : '🔄 Re-scan & Verify'}
              </button>
              <button className="aca-btn-ghost small" onClick={downloadReport}>
                ⬇ Download Report
              </button>
              <button className="aca-btn-ghost small" onClick={() =>
                document.getElementById('execution-history-panel')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
              }>
                📋 View History
              </button>
              {!rollbackDone && (
                <button className="aca-btn-ghost small" onClick={rollback} disabled={rollingBack}
                  style={{ color: 'var(--error)' }}>
                  {rollingBack ? 'Preparing destroy plan…' : 'Review destroy plan'}
                </button>
              )}
              <button className="aca-btn-ghost small" onClick={onDone}>↩ New Request</button>
            </div>
          )}
          {phase !== 'complete' && (
            <button className="aca-btn-ghost small" onClick={onDone}>↩ New Request</button>
          )}
          {rollbackDone && (
            <div style={{
              background: 'var(--warning-dim)', border: '1px solid var(--warning)',
              borderRadius: 6, padding: '8px 12px', fontSize: 12, color: 'var(--warning)',
            }}>
              ↩ Reviewed destroy action completed.
            </div>
          )}
          {verifyResult && (
            <div style={{
              background: 'var(--warning-dim)',
              border:     '1px solid var(--warning)',
              borderRadius: 6, padding: '8px 12px', fontSize: 12,
              color: 'var(--warning)',
            }}>
              {verificationMessage(verifyResult)}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

export default function TerraformPanel({ model, awsRegion, prefill, onPrefillConsumed, onApplyComplete, }) {
  const { canPropose } = useAuth()
  const [input,    setInput]    = useState('')
  const [loading,  setLoading]  = useState(false)
  const [result,   setResult]   = useState(null)
  const [copied,   setCopied]   = useState(false)
  const [showExec, setShowExec] = useState(false)

  useEffect(() => {
    if (prefill) {
      setInput(prefill)
      setResult(null)
      setShowExec(false)
      onPrefillConsumed?.()
    }
  }, [prefill]) // eslint-disable-line

  const generate = async (req) => {
    const request = (req ?? input).trim()
    if (!request || loading) return
    if (req) setInput(req)
    setLoading(true)
    setResult(null)
    setShowExec(false)
    try {
      const r = await callTool('generate_terraform_from_request', {
        request,
        model,
        aws_region:            awsRegion    || 'us-east-1',
      })
      setResult(r)
    } catch (e) {
      setResult({ error: e.message || 'Generation failed', hcl: '', validation: { valid: false, message: '' } })
    } finally { setLoading(false) }
  }

  const copy = () => {
    if (!result) return
    navigator.clipboard?.writeText(result.hcl)
    setCopied(true)
    setTimeout(() => setCopied(false), 1200)
  }

  const download = () => {
    const blob = new Blob([result.hcl], { type: 'text/plain' })
    const url  = URL.createObjectURL(blob)
    const a    = document.createElement('a')
    a.href     = url
    a.download = 'main.tf'
    a.click()
    URL.revokeObjectURL(url)
  }

  const modelBadge = model === 'groq' ? 'GROQ' : model === 'anthropic' ? 'ANTHROPIC' : 'OLLAMA'

  return (
    <section id="terraform-panel" className="aca-panel" style={{ gridColumn: 'span 12' }}>
      <div className="aca-panel-hd">
        <div className="aca-row" style={{ gap: 10 }}>
          <span className="aca-panel-title">Terraform Generator</span>
          <span className="aca-badge blue">{modelBadge}</span>
        </div>
      </div>
      <div className="aca-panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
          {QUICK_REQUESTS.map((q) => (
            <button key={q} className="aca-pill-btn" onClick={() => generate(q)}>{q}</button>
          ))}
        </div>
        <div className="aca-row" style={{ gap: 8 }}>
          <input
            className="aca-input"
            placeholder="Describe the resource you want to create…"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter') generate() }}
          />
          <button className="aca-btn-primary"
            onClick={() => generate()} disabled={loading || !input.trim()}
            style={{ whiteSpace: 'nowrap' }}>
            {loading ? 'Generating…' : 'Generate'}
          </button>
        </div>

        {loading && <div className="aca-skel" style={{ height: 260 }} />}

        {result && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div className="aca-row" style={{ gap: 10, flexWrap: 'wrap' }}>
              <span className="aca-badge muted mono">{result.resource_type}</span>
              <span className={'aca-badge ' + (result.validation?.valid ? 'success' : 'error')}>
                {result.validation?.valid ? '✓ VALIDATED' : '✗ INVALID'}
              </span>
              <span style={{ color: 'var(--text-secondary)', fontSize: 12 }}>{result.description}</span>
            </div>

            {result.error && (
              <div style={{
                background: 'var(--error-dim, rgba(255,68,68,0.08))', border: '1px solid var(--error, #f87171)',
                borderRadius: 6, padding: '8px 12px', color: 'var(--error, #f87171)', fontSize: 12,
                fontFamily: 'monospace', whiteSpace: 'pre-wrap', wordBreak: 'break-all',
              }}>
                {result.error}
              </div>
            )}

            {!result.error && result.validation && !result.validation.valid && result.validation.message && (
              <div style={{
                background: 'var(--error-dim, rgba(255,68,68,0.08))', border: '1px solid var(--error, #f87171)',
                borderRadius: 6, padding: '8px 12px', color: 'var(--error, #f87171)', fontSize: 12,
                fontFamily: 'monospace', whiteSpace: 'pre-wrap',
              }}>
                {result.validation.message}
              </div>
            )}

            {result.naming_note && (
              <div style={{
                background: 'var(--warning-dim)', border: '1px solid var(--border)',
                borderRadius: 6, padding: '8px 12px', color: 'var(--warning)', fontSize: 12,
              }}>
                ℹ {result.naming_note}
              </div>
            )}

            {result.hcl && (
              <div style={{ position: 'relative' }}>
                <div style={{ position: 'absolute', top: 8, right: 8, zIndex: 2, display: 'flex', gap: 6 }}>
                  <button className="aca-btn-ghost small"
                    style={{ background: 'var(--bg-elevated)' }}
                    onClick={download}>
                    ↓ Download
                  </button>
                  <button className="aca-btn-ghost small" onClick={copy}
                    style={{ background: 'var(--bg-elevated)' }}>
                    {copied ? '✓ Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="aca-code" style={{ maxHeight: 360, margin: 0 }}>{result.hcl}</pre>
              </div>
            )}

            <div>
              <button className="aca-btn-primary" onClick={() => setShowExec(true)} disabled={showExec || !result.validation?.valid || !canPropose} title={!canPropose ? 'Operator role required to create Terraform plans' : undefined}>
                🚀 Run Plan &amp; Deploy
              </button>
            </div>

            {showExec && (
              <ExecutionInline
                hcl={result.hcl} description={input} awsRegion={awsRegion}
                model={model}
                onApplyComplete={onApplyComplete}
                onDone={() => { setShowExec(false); setResult(null); setInput('') }}
              />
            )}
          </div>
        )}
      </div>
    </section>
  )
}
