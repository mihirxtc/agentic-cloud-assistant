import { authFetch } from './session.js'
import { waitForJob } from './jobs.js'
import { withAwsIdentity } from './awsIdentity.js'

const MCP_ENDPOINT = (import.meta.env?.VITE_MCP_URL ?? '/mcp/').replace(/\/?$/, '/')
export const DEFAULT_REQUEST_TIMEOUT_MS = 120_000

function createRequestSignal(timeoutMs, externalSignal) {
  const controller = new AbortController()
  let timedOut = false
  let timerId = null

  const onExternalAbort = () => controller.abort(externalSignal.reason)

  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort(externalSignal.reason)
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true })
    }
  }

  if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
    timerId = setTimeout(() => {
      timedOut = true
      controller.abort()
    }, timeoutMs)
  }

  return {
    signal: controller.signal,
    didTimeout: () => timedOut,
    cleanup() {
      if (timerId !== null) clearTimeout(timerId)
      if (externalSignal) externalSignal.removeEventListener('abort', onExternalAbort)
    },
  }
}

export class MCPClient {
  constructor(endpoint = MCP_ENDPOINT, { fetchFn = authFetch, defaultTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS } = {}) {
    this.endpoint         = endpoint
    this._fetch           = fetchFn
    this._defaultTimeout  = defaultTimeoutMs
    this._id              = 0
    this._sessionId       = null
    this._initialized     = false
    this._initPromise     = null
  }

  _resetSession() {
    this._initialized = false
    this._initPromise = null
    this._sessionId   = null
  }

  async _fetchWithTimeout(payload, { timeoutMs = this._defaultTimeout, signal } = {}) {
    const headers = {
      'Content-Type': 'application/json',
      'Accept':       'application/json, text/event-stream',
    }
    if (this._sessionId) headers['Mcp-Session-Id'] = this._sessionId

    const guard = createRequestSignal(timeoutMs, signal)
    try {
      const response = await this._fetch(this.endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        signal: guard.signal,
      })
      return { response, guard }
    } catch (err) {
      guard.cleanup()
      if (guard.didTimeout()) {
        throw new Error(`MCP request timed out after ${timeoutMs}ms`)
      }
      if (signal?.aborted || err?.name === 'AbortError') {
        throw new Error('MCP request was cancelled')
      }
      throw err
    }
  }

  async _ensureInitialized(options = {}) {
    if (this._initialized) return
    if (this._initPromise) return this._initPromise
    this._initPromise = this._doInitialize(options)
    return this._initPromise
  }

  async _doInitialize(options = {}) {
    try {
      await this._request({
        method: 'initialize',
        params: {
          protocolVersion: '2024-11-05',
          capabilities: {},
          clientInfo: { name: 'aca-web', version: '1.0.0' },
        },
      }, options)
      await this._notify({ method: 'notifications/initialized' }, options)
      this._initialized = true
    } catch (err) {
      this._resetSession()
      throw err
    }
  }

  async _notify(message, options = {}) {
    const { response: res, guard } = await this._fetchWithTimeout({ jsonrpc: '2.0', ...message }, options)
    try {
      if (!res.ok) throw new Error(`MCP notify failed: ${res.status} ${res.statusText}`)
    } finally {
      guard.cleanup()
    }
  }

  async _request(message, options = {}) {
    const id = ++this._id
    const timeoutMs = options.timeoutMs ?? this._defaultTimeout
    const { response: res, guard } = await this._fetchWithTimeout({ jsonrpc: '2.0', id, ...message }, options)
    try {
      const sid = res.headers.get('mcp-session-id')
      if (sid) this._sessionId = sid

      const contentType = res.headers.get('content-type') || ''

      let data
      if (contentType.includes('text/event-stream')) {
        data = await this._parseSSE(res, id)
      } else if (!res.ok) {
        this._resetSession()
        throw new Error(`MCP server returned ${res.status} ${res.statusText}`)
      } else {
        data = await res.json()
      }

      if (data.error) throw new Error(data.error.message || JSON.stringify(data.error))
      return data.result
    } catch (err) {
      if (guard.didTimeout()) {
        throw new Error(`MCP request timed out after ${timeoutMs}ms`)
      }
      if (options.signal?.aborted || err?.name === 'AbortError') {
        throw new Error('MCP request was cancelled')
      }
      throw err
    } finally {
      guard.cleanup()
    }
  }

  async _parseSSE(response, targetId) {
    const text  = await response.text()
    const lines = text.split('\n')
    for (const line of lines) {
      if (!line.startsWith('data: ')) continue
      try {
        const msg = JSON.parse(line.slice(6))
        if (msg.id === targetId) return msg
        if (msg.result !== undefined || msg.error !== undefined) return msg
      } catch { /* skip malformed */ }
    }
    throw new Error('No matching response in SSE stream')
  }

  async _invokeTool(name, args, options) {
    const result = await this._request({
      method: 'tools/call',
      params: { name, arguments: args },
    }, options)
    if (!result?.content?.length) throw new Error(`Tool "${name}" returned empty content`)
    const text = result.content[0].text
    if (result.isError) throw new Error(text)
    try { return JSON.parse(text) } catch { return { text } }
  }

  async callTool(name, args = {}, options = {}) {
    await this._ensureInitialized(options)
    try {
      return await this._invokeTool(name, args, options)
    } catch (err) {
      if (err.message.includes('406') && !this._initialized) {
        await this._ensureInitialized(options)
        return await this._invokeTool(name, args, options)
      }
      throw err
    }
  }
}

const mcpClient = new MCPClient(MCP_ENDPOINT)

export async function callTool(name, args = {}, options = {}) {
  const { timeoutMs, signal, ...jobOptions } = options
  const result = await mcpClient.callTool(name, withAwsIdentity(name, args), { timeoutMs, signal })
  return result?.job_id && ['queued', 'running', 'interrupted', 'reconciliation_required', 'cancelled', 'complete'].includes(result.status)
    ? waitForJob(result, { ...jobOptions, signal }) : result
}
