import { describe, expect, it } from 'vitest'
import { AskError, createAskService, extractAnswer, systemPrompt, type KnowledgeChunk } from '../src/llm.js'

/**
 * Unit tests for the LLM ask service — all provider interactions run through
 * an injected fetch stub, so nothing touches the network.
 */

const KNOWLEDGE: KnowledgeChunk[] = [
  { title: '同步协议', excerpt: 'manifest 指纹缓存 TTL 5 秒。', relativePath: 'wiki/同步协议.md' },
]

function okFetch(body: unknown): typeof fetch {
  return (async () =>
    new Response(JSON.stringify(body), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })) as unknown as typeof fetch
}

function service(opts: Partial<Parameters<typeof createAskService>[0]> = {}) {
  return createAskService({
    apiKey: 'test-key',
    baseUrl: 'https://llm.example.com',
    model: 'test-model',
    timeoutMs: 5_000,
    ...opts,
  })
}

describe('createAskService', () => {
  it('returns the assistant message content on success', async () => {
    const svc = service({ fetchImpl: okFetch({ choices: [{ message: { content: '答案是 42。' } }] }) })
    const result = await svc.ask('答案是什么？', [])
    expect(result.answer).toBe('答案是 42。')
  })

  it('throws not_configured when no API key is present', async () => {
    const svc = service({ apiKey: undefined })
    await expect(svc.ask('hi', [])).rejects.toMatchObject({ code: 'not_configured' })
  })

  it('posts to {baseUrl}/chat/completions with question and knowledge chunks', async () => {
    let captured: { url: string; body: unknown } | null = null
    const fetchImpl = (async (url: string, init: RequestInit) => {
      captured = { url: String(url), body: JSON.parse(String(init.body)) }
      return new Response(JSON.stringify({ choices: [{ message: { content: 'ok' } }] }), { status: 200 })
    }) as unknown as typeof fetch
    await service({ fetchImpl, baseUrl: 'https://llm.example.com/v1/' }).ask('怎么同步？', KNOWLEDGE)
    expect(captured?.url).toBe('https://llm.example.com/v1/chat/completions')
    const body = captured?.body as { model: string; messages: { role: string; content: string }[] }
    expect(body.model).toBe('test-model')
    expect(body.messages[0].role).toBe('system')
    expect(body.messages[0].content).toContain('正常通用大模型')
    const user = body.messages[1].content
    expect(user).toContain('怎么同步？')
    expect(user).toContain('wiki/同步协议.md')
    expect(user).toContain('manifest 指纹缓存 TTL 5 秒。')
  })

  it('injects the complete AGENTS.md into the system message', async () => {
    let capturedBody: unknown = null
    const fetchImpl = (async (_url: string, init: RequestInit) => {
      capturedBody = JSON.parse(String(init.body))
      return new Response(JSON.stringify({ choices: [{ message: { content: 'ok' } }] }), { status: 200 })
    }) as unknown as typeof fetch
    const agents = '# AGENTS\n完整工作区协议\n不要截断。'
    await service({ fetchImpl }).ask('开始', [], [], agents)
    const system = (capturedBody as { messages: { content: string }[] }).messages[0].content
    expect(system).toContain(agents)
    expect(system).toContain('除 AGENTS.md 外')
  })

  it('never includes knowledge when none is supplied', async () => {
    let capturedBody: unknown = null
    const fetchImpl = (async (_url: string, init: RequestInit) => {
      capturedBody = JSON.parse(String(init.body))
      return new Response(JSON.stringify({ choices: [{ message: { content: 'ok' } }] }), { status: 200 })
    }) as unknown as typeof fetch
    await service({ fetchImpl }).ask('hello', [])
    const user = (capturedBody as { messages: { content: string }[] }).messages[1].content
    expect(user).not.toContain('知识片段')
  })

  it('times out when the upstream never responds (AbortError → code timeout)', async () => {
    const fetchImpl = ((_url: string, init: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init.signal?.addEventListener('abort', () => {
          reject(new DOMException('aborted', 'AbortError'))
        })
      })) as unknown as typeof fetch
    const svc = service({ fetchImpl, timeoutMs: 30 })
    await expect(svc.ask('hi', [])).rejects.toMatchObject({ code: 'timeout' })
  })

  it('maps a non-2xx upstream to code upstream with the status', async () => {
    const fetchImpl = (async () => new Response('boom', { status: 500 })) as unknown as typeof fetch
    const svc = service({ fetchImpl })
    try {
      await svc.ask('hi', [])
      expect.unreachable()
    } catch (err) {
      expect(err).toBeInstanceOf(AskError)
      expect((err as AskError).code).toBe('upstream')
      expect((err as AskError).status).toBe(500)
    }
  })

  it('maps a network-level failure to code network', async () => {
    const fetchImpl = (async () => {
      throw new TypeError('fetch failed')
    }) as unknown as typeof fetch
    const svc = service({ fetchImpl })
    await expect(svc.ask('hi', [])).rejects.toMatchObject({ code: 'network' })
  })

  it('maps a payload without choices to code parse', async () => {
    const svc = service({ fetchImpl: okFetch({ foo: 'bar' }) })
    await expect(svc.ask('hi', [])).rejects.toMatchObject({ code: 'parse' })
  })

  it('sends the bearer key in the Authorization header', async () => {
    let authHeader: string | null = null
    const fetchImpl = (async (_url: string, init: RequestInit) => {
      authHeader = String((init.headers as Record<string, string>).authorization ?? '')
      return new Response(JSON.stringify({ choices: [{ message: { content: 'ok' } }] }), { status: 200 })
    }) as unknown as typeof fetch
    await service({ fetchImpl }).ask('hi', [])
    expect(authHeader).toBe('Bearer test-key')
  })
})

describe('extractAnswer', () => {
  it('returns the first assistant message content', () => {
    expect(
      extractAnswer({ choices: [{ message: { role: 'assistant', content: '甲' } }, { message: { content: '乙' } }] }),
    ).toBe('甲')
  })

  it('returns null for missing/empty content or no choices', () => {
    expect(extractAnswer({ choices: [] })).toBeNull()
    expect(extractAnswer({ choices: [{ message: {} }] })).toBeNull()
    expect(extractAnswer({ choices: [{ message: { content: '   ' } }] })).toBeNull()
    expect(extractAnswer(null)).toBeNull()
  })
})

describe('systemPrompt', () => {
  it('keeps normal model capabilities and uses AGENTS.md as the workspace rules', () => {
    const prompt = systemPrompt('# protocol')
    expect(prompt).toContain('正常通用大模型')
    expect(prompt).toContain('AGENTS.md')
    expect(prompt).toContain('# protocol')
    expect(prompt).toContain('除 AGENTS.md 外')
  })
})
