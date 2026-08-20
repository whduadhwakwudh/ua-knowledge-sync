/**
 * LLM ask service for the knowledge-base assistant (/v1/ask).
 *
 * The service holds the provider API key server-side only (UA_LLM_API_KEY /
 * .env) and never ships it to clients. The client supplies a question plus
 * optional knowledge chunks retrieved locally from its own synced cache; the
 * service composes a system prompt with source attribution rules, calls the
 * OpenAI-compatible chat completions endpoint (DeepSeek by default) with a
 * hard timeout, and returns only the answer text.
 *
 * Every provider interaction is isolated behind an injectable `fetchImpl` so
 * tests can stub the upstream without network access.
 */

export type KnowledgeChunk = {
  title: string
  excerpt: string
  relativePath: string
}

/** 对话历史中的一条消息（客户端当前对话的前序轮次）。 */
export type ChatHistoryItem = {
  role: 'user' | 'assistant'
  content: string
}

export type AskResult = {
  answer: string
}

export type AskErrorCode = 'not_configured' | 'timeout' | 'upstream' | 'network' | 'parse'

export class AskError extends Error {
  readonly code: AskErrorCode
  /** Upstream HTTP status when code === 'upstream'. */
  readonly status?: number

  constructor(code: AskErrorCode, message: string, status?: number) {
    super(message)
    this.name = 'AskError'
    this.code = code
    this.status = status
  }
}

export type AskService = {
  ask(question: string, knowledge: KnowledgeChunk[], history?: ChatHistoryItem[]): Promise<AskResult>
}

export type AskServiceOptions = {
  apiKey?: string
  baseUrl?: string
  model?: string
  timeoutMs?: number
  fetchImpl?: typeof fetch
}

/** Max input sizes the assistant accepts (mirrored by route validation). */
export const MAX_QUESTION_CHARS = 2_000
export const MAX_KNOWLEDGE_CHUNKS = 10
export const MAX_CHUNK_TITLE_CHARS = 200
export const MAX_CHUNK_EXCERPT_CHARS = 1_000
export const MAX_CHUNK_PATH_CHARS = 300
/** 历史消息上限：避免上下文无限膨胀（配合客户端裁剪，服务端兜底拒绝）。 */
export const MAX_HISTORY_ITEMS = 20
export const MAX_HISTORY_ITEM_CHARS = 4_000

export function systemPrompt(): string {
  return (
    '你是「个人知识库」的混合智能助手。用户的知识库包含 wiki（长期知识）、outputs（任务产物）与 raw（原始证据）等 Markdown 笔记。\n' +
    '回答规则：\n' +
    '1. 把下方「知识片段」当作用户的个人背景与优先证据；每个片段标注了来源（相对路径）。\n' +
    '2. 主动结合你的模型通用知识补充解释、背景、对比和建议；不要因为知识库片段不足就拒答或只回答“知识库不足”。\n' +
    '3. 清楚区分两类依据：引用库内内容时标注（来源：wiki/xxx.md）；模型通用知识不得伪造成库内来源。必要时可用“知识库依据”与“外部通用知识”分段。\n' +
    '4. 对“最新”、时效性、价格、政策等可能变化的信息，若本次没有实时搜索结果，明确标注“未联网核验”，不得冒充当前事实。\n' +
    '5. 如果库内证据与模型通用知识冲突，指出冲突与不确定性，不要悄悄抹平。\n' +
    '6. 用中文回答，简洁、条理清晰。'
  )
}

function composeUserContent(question: string, knowledge: KnowledgeChunk[]): string {
  const parts: string[] = [`问题：${question}`]
  if (knowledge.length > 0) {
    const chunks = knowledge
      .map(
        (k, i) =>
          `[${i + 1}] ${k.relativePath} — ${k.title}\n${k.excerpt}`,
      )
      .join('\n\n')
    parts.push(`知识片段（来自用户知识库）：\n${chunks}`)
  }
  parts.push('请结合用户知识库与模型通用知识回答。')
  return parts.join('\n\n')
}

export function createAskService(options: AskServiceOptions): AskService {
  const fetchImpl = options.fetchImpl ?? fetch
  // 默认值兜底：旧配置（无 UA_LLM_*）构建 app 时助手仍可装配，只是未配置 key。
  const baseUrl = options.baseUrl ?? 'https://api.deepseek.com'
  const model = options.model ?? 'deepseek-chat'
  const timeoutMs = options.timeoutMs ?? 60_000
  const endpoint = `${baseUrl.replace(/\/+$/, '')}/chat/completions`

  async function ask(question: string, knowledge: KnowledgeChunk[], history: ChatHistoryItem[] = []): Promise<AskResult> {
    if (!options.apiKey) {
      throw new AskError('not_configured', 'LLM API key is not configured')
    }
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeoutMs)
    // 历史消息透传：过滤非法项，保证只出现 user/assistant 的合法轮次。
    const historyMessages = Array.isArray(history)
      ? history
          .filter(
            (m): m is ChatHistoryItem =>
              m !== null &&
              typeof m === 'object' &&
              (m.role === 'user' || m.role === 'assistant') &&
              typeof m.content === 'string' &&
              m.content.trim().length > 0,
          )
          .map((m) => ({ role: m.role, content: m.content }))
      : []
    let response: Response
    try {
      response = await fetchImpl(endpoint, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${options.apiKey}`,
        },
        body: JSON.stringify({
          model,
          stream: false,
          temperature: 0.3,
          max_tokens: 2_000,
          messages: [
            { role: 'system', content: systemPrompt() },
            ...historyMessages,
            { role: 'user', content: composeUserContent(question, knowledge) },
          ],
        }),
        signal: controller.signal,
      })
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        throw new AskError('timeout', 'LLM request timed out')
      }
      throw new AskError('network', 'LLM request failed at the network layer')
    } finally {
      clearTimeout(timer)
    }

    if (!response.ok) {
      throw new AskError('upstream', `LLM provider returned ${response.status}`, response.status)
    }

    let payload: unknown
    try {
      payload = await response.json()
    } catch {
      throw new AskError('parse', 'LLM response is not valid JSON')
    }
    const answer = extractAnswer(payload)
    if (answer === null) {
      throw new AskError('parse', 'LLM response is missing a usable answer')
    }
    return { answer }
  }

  return { ask }
}

/** Pull the first assistant message text out of a chat-completions payload. */
export function extractAnswer(payload: unknown): string | null {
  if (payload === null || typeof payload !== 'object') return null
  const root = payload as { choices?: unknown }
  if (!Array.isArray(root.choices) || root.choices.length === 0) return null
  const choice = root.choices[0]
  if (choice === null || typeof choice !== 'object') return null
  const message = (choice as { message?: unknown }).message
  if (message === null || typeof message !== 'object') return null
  const content = (message as { content?: unknown }).content
  return typeof content === 'string' && content.trim().length > 0 ? content : null
}
