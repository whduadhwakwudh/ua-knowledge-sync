import { afterAll, describe, expect, it } from 'vitest'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import type { FastifyInstance } from 'fastify'
import { buildApp } from '../src/app.js'
import type { AppConfig } from '../src/app.js'
import { createTokenStore } from '../src/token-store.js'

/**
 * Integration tests for POST /v1/ask through the real Fastify stack
 * (auth + rate limit + route validation), with the LLM provider stubbed via
 * buildApp's injectable fetchImpl — no network access.
 */

const HERE = path.dirname(fileURLToPath(import.meta.url))
const VAULT = path.join(HERE, 'fixtures', 'vault')

const tmpDirs: string[] = []
const apps: FastifyInstance[] = []

async function makeRuntimeDir(): Promise<string> {
  const dir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'ua-ask-'))
  tmpDirs.push(dir)
  return dir
}

afterAll(async () => {
  await Promise.all(apps.map((a) => a.close().catch(() => {})))
  await Promise.all(tmpDirs.map((d) => fs.promises.rm(d, { recursive: true, force: true })))
})

type Overrides = Partial<AppConfig> & { fetchImpl?: typeof fetch }

async function makeApp(overrides: Overrides = {}) {
  const runtime = await makeRuntimeDir()
  const config: AppConfig = {
    vaultRoot: VAULT,
    tokenStorePath: path.join(runtime, 'devices.json'),
    bindHost: '127.0.0.1',
    port: 8790,
    markdownMaxBytes: 5 * 1024 * 1024,
    apkMaxBytes: 250 * 1024 * 1024,
    llmBaseUrl: 'https://llm.example.com',
    llmModel: 'test-model',
    llmTimeoutMs: 5_000,
    ...overrides,
  }
  const app = await buildApp(config, { fetchImpl: overrides.fetchImpl })
  apps.push(app)
  const store = createTokenStore({ filePath: config.tokenStorePath })
  const { plaintext } = await store.createDevice('ask-test')
  return { app, token: plaintext }
}

function bearer(token: string): { authorization: string } {
  return { authorization: `Bearer ${token}` }
}

function okAskFetch(answer: string): typeof fetch {
  return (async () =>
    new Response(JSON.stringify({ choices: [{ message: { content: answer } }] }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })) as unknown as typeof fetch
}

function hangingFetch(): typeof fetch {
  return ((_url: string, init: RequestInit) =>
    new Promise<Response>((_resolve, reject) => {
      init.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')))
    })) as unknown as typeof fetch
}

describe('POST /v1/ask', () => {
  it('requires a device token (401 without one)', async () => {
    const { app } = await makeApp({ llmApiKey: 'k' })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      payload: { question: 'hi' },
    })
    expect(res.statusCode).toBe(401)
  })

  it('returns 503 assistant_not_configured when the LLM key is missing', async () => {
    const { app, token } = await makeApp({ llmApiKey: undefined })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: { question: 'hi' },
    })
    expect(res.statusCode).toBe(503)
    expect(res.json()).toEqual({ error: 'assistant_not_configured' })
  })

  it('answers a plain question when configured', async () => {
    const { app, token } = await makeApp({ llmApiKey: 'k', fetchImpl: okAskFetch('同步服务在 8790 端口。') })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: { question: '同步服务在哪？' },
    })
    expect(res.statusCode).toBe(200)
    expect(res.json()).toEqual({ answer: '同步服务在 8790 端口。' })
  })

  it('accepts knowledge chunks and forwards them to the provider', async () => {
    let sentBody: unknown = null
    const fetchImpl = (async (_url: string, init: RequestInit) => {
      sentBody = JSON.parse(String(init.body))
      return new Response(JSON.stringify({ choices: [{ message: { content: 'ok' } }] }), { status: 200 })
    }) as unknown as typeof fetch
    const { app, token } = await makeApp({ llmApiKey: 'k', fetchImpl })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: {
        question: 'wiki 怎么更新？',
        knowledge: [{ title: 'wiki 约定', excerpt: 'wiki 是长期知识层。', relativePath: 'wiki/index.md' }],
      },
    })
    expect(res.statusCode).toBe(200)
    const messages = (sentBody as { messages: { content: string }[] }).messages
    expect(messages[1].content).toContain('wiki/index.md')
  })

  it('accepts AGENTS.md instructions and places them in the provider system message', async () => {
    let sentBody: unknown = null
    const fetchImpl = (async (_url: string, init: RequestInit) => {
      sentBody = JSON.parse(String(init.body))
      return new Response(JSON.stringify({ choices: [{ message: { content: 'ok' } }] }), { status: 200 })
    }) as unknown as typeof fetch
    const { app, token } = await makeApp({ llmApiKey: 'k', fetchImpl })
    const agents = '# AGENTS\n先阅读协议再执行。'
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: { question: '开始', agentInstructions: agents },
    })
    expect(res.statusCode).toBe(200)
    expect((sentBody as { messages: { content: string }[] }).messages[0].content).toContain(agents)
  })

  it('falls back to the vault root AGENTS.md when an older client omits instructions', async () => {
    let sentBody: unknown = null
    const fetchImpl = (async (_url: string, init: RequestInit) => {
      sentBody = JSON.parse(String(init.body))
      return new Response(JSON.stringify({ choices: [{ message: { content: 'ok' } }] }), { status: 200 })
    }) as unknown as typeof fetch
    const { app, token } = await makeApp({ llmApiKey: 'k', fetchImpl })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: { question: '开始' },
    })
    expect(res.statusCode).toBe(200)
    expect((sentBody as { messages: { content: string }[] }).messages[0].content).toContain(
      'This root document is only visible to full-vault-capable clients.',
    )
  })

  it('rejects oversized AGENTS.md instructions with 400', async () => {
    const { app, token } = await makeApp({ llmApiKey: 'k' })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: { question: 'hi', agentInstructions: 'x'.repeat(32_001) },
    })
    expect(res.statusCode).toBe(400)
  })

  it('interleaves conversation history between system and the current question', async () => {
    let sentBody: unknown = null
    const fetchImpl = (async (_url: string, init: RequestInit) => {
      sentBody = JSON.parse(String(init.body))
      return new Response(JSON.stringify({ choices: [{ message: { content: '承接上文。' } }] }), { status: 200 })
    }) as unknown as typeof fetch
    const { app, token } = await makeApp({ llmApiKey: 'k', fetchImpl })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: {
        question: '那 outputs 呢？',
        history: [
          { role: 'user', content: '介绍一下知识库' },
          { role: 'assistant', content: '知识库在 wiki/ 下。' },
        ],
      },
    })
    expect(res.statusCode).toBe(200)
    const messages = (sentBody as { messages: { role: string; content: string }[] }).messages
    expect(messages.length).toBe(4) // system + 2 历史 + 当前问题
    expect(messages[0].role).toBe('system')
    expect(messages[1]).toEqual({ role: 'user', content: '介绍一下知识库' })
    expect(messages[2]).toEqual({ role: 'assistant', content: '知识库在 wiki/ 下。' })
    expect(messages[3].role).toBe('user')
    expect(messages[3].content).toContain('那 outputs 呢？')
  })

  it('rejects malformed history entries with 400', async () => {
    const { app, token } = await makeApp({ llmApiKey: 'k' })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: {
        question: 'hi',
        history: [{ role: 'system', content: '非法角色' }],
      },
    })
    expect(res.statusCode).toBe(400)
    expect(res.json().error).toBe('invalid_request')
  })

  it('rejects more than 20 history items with 400', async () => {
    const { app, token } = await makeApp({ llmApiKey: 'k' })
    const history = Array.from({ length: 21 }, (_, i) => ({
      role: i % 2 === 0 ? 'user' : 'assistant',
      content: `第 ${i} 条`,
    }))
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: { question: 'hi', history },
    })
    expect(res.statusCode).toBe(400)
  })

  it('rejects an empty question with 400', async () => {
    const { app, token } = await makeApp({ llmApiKey: 'k' })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: { question: '   ' },
    })
    expect(res.statusCode).toBe(400)
    expect(res.json().error).toBe('invalid_request')
  })

  it('rejects an oversized question with 400', async () => {
    const { app, token } = await makeApp({ llmApiKey: 'k' })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: { question: 'x'.repeat(2_001) },
    })
    expect(res.statusCode).toBe(400)
  })

  it('rejects more than 10 knowledge chunks with 400', async () => {
    const { app, token } = await makeApp({ llmApiKey: 'k' })
    const knowledge = Array.from({ length: 11 }, (_, i) => ({
      title: `t${i}`,
      excerpt: 'e',
      relativePath: `wiki/${i}.md`,
    }))
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: { question: 'hi', knowledge },
    })
    expect(res.statusCode).toBe(400)
  })

  it('rejects malformed knowledge entries with 400', async () => {
    const { app, token } = await makeApp({ llmApiKey: 'k' })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: { question: 'hi', knowledge: [{ title: 'x' }] },
    })
    expect(res.statusCode).toBe(400)
  })

  it('maps an upstream timeout to 504', async () => {
    const { app, token } = await makeApp({ llmApiKey: 'k', llmTimeoutMs: 30, fetchImpl: hangingFetch() })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: { question: 'hi' },
    })
    expect(res.statusCode).toBe(504)
    expect(res.json()).toEqual({ error: 'assistant_timeout' })
  })

  it('maps an upstream 5xx to 502', async () => {
    const fetchImpl = (async () => new Response('boom', { status: 503 })) as unknown as typeof fetch
    const { app, token } = await makeApp({ llmApiKey: 'k', fetchImpl })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: { question: 'hi' },
    })
    expect(res.statusCode).toBe(502)
    expect(res.json()).toEqual({ error: 'assistant_upstream_error' })
  })

  it('carries X-Content-Type-Options: nosniff on success', async () => {
    const { app, token } = await makeApp({ llmApiKey: 'k', fetchImpl: okAskFetch('ok') })
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: { question: 'hi' },
    })
    expect(res.headers['x-content-type-options']).toBe('nosniff')
  })

  it('never echoes the question in error bodies', async () => {
    const { app, token } = await makeApp({ llmApiKey: 'k', fetchImpl: okAskFetch('ok') })
    const secret = '这是不应回显的问题内容'
    const res = await app.inject({
      method: 'POST',
      url: '/v1/ask',
      headers: bearer(token),
      payload: { question: secret, knowledge: [{ title: 't', excerpt: secret, relativePath: 'wiki/x.md' }] },
    })
    expect(res.statusCode).toBe(200)
    expect(res.body).not.toContain(secret)
  })
})
