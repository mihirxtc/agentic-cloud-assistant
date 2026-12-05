import test from 'node:test'
import assert from 'node:assert/strict'
import { MCPClient } from '../src/api/mcpClient.js'

function sseResponse(payload, headers = {}) {
  return new Response(`event: message\ndata: ${JSON.stringify(payload)}\n\n`, {
    status: 200,
    headers: { 'content-type': 'text/event-stream', ...headers },
  })
}

test('MCPClient initializes session and parses SSE tool responses', async () => {
  const calls = []
  const client = new MCPClient('/mcp/', {
    fetchFn: async (_url, opts) => {
      const body = JSON.parse(opts.body)
      calls.push({ method: body.method, sessionId: opts.headers['Mcp-Session-Id'] ?? null })
      if (body.method === 'initialize') {
        return sseResponse({ jsonrpc: '2.0', id: body.id, result: { protocolVersion: '2024-11-05' } }, { 'mcp-session-id': 'sess-1' })
      }
      if (body.method === 'notifications/initialized') {
        return new Response(null, { status: 202 })
      }
      return sseResponse({
        jsonrpc: '2.0',
        id: body.id,
        result: { content: [{ type: 'text', text: JSON.stringify({ ok: true, tool: body.params.name }) }] },
      })
    },
  })

  const first = await client.callTool('query_knowledge_base', { query: 's3' })
  const second = await client.callTool('query_knowledge_base', { query: 'iam' })
  assert.deepEqual(first, { ok: true, tool: 'query_knowledge_base' })
  assert.deepEqual(second, { ok: true, tool: 'query_knowledge_base' })
  assert.deepEqual(calls.map((c) => c.method), ['initialize', 'notifications/initialized', 'tools/call', 'tools/call'])
  assert.equal(calls[2].sessionId, 'sess-1')
})

test('MCPClient aborts requests that exceed timeoutMs', async () => {
  let observedAbort = false
  const client = new MCPClient('/mcp/', {
    defaultTimeoutMs: 25,
    fetchFn: (_url, opts) => new Promise((_resolve, reject) => {
      opts.signal.addEventListener('abort', () => {
        observedAbort = true
        const err = new Error('aborted')
        err.name = 'AbortError'
        reject(err)
      })
    }),
  })

  await assert.rejects(client.callTool('full_aws_scan', {}), /MCP request timed out after 25ms/)
  assert.equal(observedAbort, true)
})

test('MCPClient respects caller AbortSignal cancellation', async () => {
  const controller = new AbortController()
  const client = new MCPClient('/mcp/', {
    defaultTimeoutMs: 5000,
    fetchFn: (_url, opts) => new Promise((_resolve, reject) => {
      if (opts.signal.aborted) {
        const err = new Error('aborted')
        err.name = 'AbortError'
        reject(err)
        return
      }
      opts.signal.addEventListener('abort', () => {
        const err = new Error('aborted')
        err.name = 'AbortError'
        reject(err)
      })
    }),
  })

  const pending = client.callTool('full_aws_scan', {}, { signal: controller.signal })
  controller.abort()
  await assert.rejects(pending, /MCP request was cancelled/)
})

test('MCPClient retries once after a 406 session reset', async () => {
  let toolAttempts = 0
  const client = new MCPClient('/mcp/', {
    fetchFn: async (_url, opts) => {
      const body = JSON.parse(opts.body)
      if (body.method === 'initialize') {
        return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: {} }), {
          status: 200,
          headers: { 'content-type': 'application/json', 'mcp-session-id': `sess-${toolAttempts}` },
        })
      }
      if (body.method === 'notifications/initialized') {
        return new Response(null, { status: 202 })
      }
      toolAttempts += 1
      if (toolAttempts === 1) {
        return new Response('session expired', { status: 406, statusText: 'Not Acceptable' })
      }
      return new Response(JSON.stringify({
        jsonrpc: '2.0',
        id: body.id,
        result: { content: [{ type: 'text', text: '{"recovered":true}' }] },
      }), { status: 200, headers: { 'content-type': 'application/json' } })
    },
  })

  const result = await client.callTool('list_documents', {})
  assert.deepEqual(result, { recovered: true })
  assert.equal(toolAttempts, 2)
})
