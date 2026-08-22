import type { Readable } from 'node:stream'
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify'
import rateLimit from '@fastify/rate-limit'
import { PathPolicyError } from './path-policy.js'
import type { OpenedFile, PathPolicy } from './path-policy.js'
import type { TokenStore } from './token-store.js'
import { projectManifest, type Manifest } from './manifest.js'
import { createArtifactIndex } from './artifact-index.js'
import { bearerAuthPlugin } from './auth.js'
import { createIpLimiter } from './ip-limiter.js'
import {
  AskError,
  MAX_CHUNK_EXCERPT_CHARS,
  MAX_CHUNK_PATH_CHARS,
  MAX_CHUNK_TITLE_CHARS,
  MAX_AGENT_INSTRUCTIONS_CHARS,
  MAX_HISTORY_ITEM_CHARS,
  MAX_HISTORY_ITEMS,
  MAX_KNOWLEDGE_CHUNKS,
  MAX_QUESTION_CHARS,
  type AskService,
  type ChatHistoryItem,
  type KnowledgeChunk,
} from './llm.js'

export const DOCUMENT_MIME = 'text/markdown; charset=utf-8'
export const ARTIFACT_MIME = 'application/vnd.android.package-archive'

/** Public (unauthenticated) per-IP limit, applied to /v1/health. */
export const HEALTH_RATE_LIMIT = 30
/** Authenticated per-device-id limit, applied to manifest/document/artifact. */
export const DEVICE_RATE_LIMIT = 300
/** Pre-auth per-IP ceiling on protected routes; the auth hook runs after it. */
export const PREAUTH_IP_RATE_LIMIT = 60
/** Stricter per-device budget for the LLM-backed /v1/ask (heavy upstream call). */
export const ASK_RATE_LIMIT = 20
export const RATE_LIMIT_TIME_WINDOW = '1 minute'

export type RouteDeps = {
  pathPolicy: PathPolicy
  tokenStore: TokenStore
  manifest: () => Promise<Manifest>
  ask: AskService
  filesRoot?: string
  fileMaxBytes: number
}

/* ─── 文件传输（电脑文件夹 → 手机下载） ─────────────────── */

/** Entry id: base64url SHA-256 of the file name（与 manifest 的 id 格式一致）。 */
function fileId(name: string): string {
  return crypto.createHash('sha256').update(name, 'utf8').digest('base64url')
}

/**
 * 列出 UA_FILES_ROOT 下的一层文件（不含子目录、隐藏文件）。
 * 未配置 UA_FILES_ROOT 时返回空列表。每次请求实时 stat，
 * 文件变化无需重启。
 */
async function listFiles(deps: RouteDeps): Promise<{ files: Array<{ id: string; name: string; size: number; mtime: string }> }> {
  if (!deps.filesRoot) return { files: [] }
  const files: Array<{ id: string; name: string; size: number; mtime: string }> = []
  let entries: fs.Dirent[]
  try {
    entries = await fs.promises.readdir(deps.filesRoot, { withFileTypes: true })
  } catch {
    return { files: [] }
  }
  for (const ent of entries) {
    if (!ent.isFile()) continue
    if (ent.name.startsWith('.')) continue
    try {
      const st = await fs.promises.stat(path.join(deps.filesRoot, ent.name))
      if (st.size > deps.fileMaxBytes) continue
      files.push({
        id: fileId(ent.name),
        name: ent.name,
        size: st.size,
        mtime: new Date(st.mtimeMs).toISOString(),
      })
    } catch {
      // A file that vanished between readdir and stat is skipped.
    }
  }
  files.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  return { files }
}

/**
 * 下载单个文件：TOCTOU 安全的打开 + realpath 校验在 UA_FILES_ROOT 内、
 * 拒绝符号链接、超限拒绝。流式返回，支持 Range。
 */
async function openFile(deps: RouteDeps, name: string): Promise<{ handle: fs.promises.FileHandle; size: number } | { error: 'not_found' | 'invalid' | 'too_large' }> {
  if (!deps.filesRoot) return { error: 'not_found' }
  if (name.length === 0 || name.includes('\\') || name.includes('/') || name.includes('\0') || name.startsWith('.')) {
    return { error: 'invalid' }
  }
  const candidate = path.join(deps.filesRoot, name)
  let realRoot: string
  try {
    realRoot = await fs.promises.realpath(deps.filesRoot)
  } catch {
    return { error: 'not_found' }
  }
  let handle: fs.promises.FileHandle
  try {
    handle = await fs.promises.open(candidate, 'r')
  } catch {
    return { error: 'not_found' }
  }
  try {
    const real = await fs.promises.realpath(candidate)
    const rel = path.relative(realRoot, real)
    if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel)) {
      await handle.close().catch(() => {})
      return { error: 'invalid' }
    }
    const st = await handle.stat()
    if (st.size > deps.fileMaxBytes) {
      await handle.close().catch(() => {})
      return { error: 'too_large' }
    }
    return { handle, size: st.size }
  } catch {
    await handle.close().catch(() => {})
    return { error: 'not_found' }
  }
}

function filesHandler(deps: RouteDeps) {
  return async (_request: FastifyRequest, reply: FastifyReply) => {
    const { files } = await listFiles(deps)
    return reply.header('cache-control', 'no-store').send({ files })
  }
}

function fileDownloadHandler(deps: RouteDeps) {
  return async (request: FastifyRequest, reply: FastifyReply) => {
    const { id } = request.params as { id: string }
    // id 是文件名的 base64url(SHA-256)；反查列表拿真实文件名。
    const { files } = await listFiles(deps)
    const entry = files.find((f) => f.id === id)
    if (!entry) {
      return reply.code(404).send({ error: 'not_found' })
    }
    const opened = await openFile(deps, entry.name)
    if ('error' in opened) {
      return reply.code(404).send({ error: 'not_found' })
    }
    const size = opened.size
    const handle = opened.handle as unknown as import('node:fs/promises').FileHandle
    const stream = handle.createReadStream({ autoClose: true })
    stream.once('close', () => handle.close().catch(() => {}))
    stream.once('error', () => handle.close().catch(() => {}))
    return reply
      .type('application/octet-stream')
      .header('content-disposition', `attachment; filename*=UTF-8''${encodeURIComponent(entry.name)}`)
      .header('accept-ranges', 'bytes')
      .header('cache-control', 'private, max-age=0, must-revalidate')
      .header('content-length', String(size))
      .send(stream)
  }
}

/**
 * Stream a file slice straight from the already-opened (TOCTOU-validated)
 * handle without loading the file into memory. The handle is closed when the
 * stream finishes or errors.
 */
function streamFromFileHandle(opened: OpenedFile, range: { start?: number; end?: number }): Readable {
  const handle = opened.handle as unknown as import('node:fs/promises').FileHandle
  const options: { start?: number; end?: number; autoClose?: boolean } = { autoClose: true }
  if (opened.size > 0 && typeof range.start === 'number' && typeof range.end === 'number') {
    options.start = range.start
    options.end = range.end
  }
  const stream = handle.createReadStream(options)
  const closeHandle = (): void => {
    opened.handle.close().catch(() => {
      /* best effort */
    })
  }
  stream.once('close', closeHandle)
  stream.once('error', closeHandle)
  return stream
}

/** If-None-Match: 304 when our strong ETag is among the candidates (weak `W/` prefixes stripped, RFC 7232). */
function ifNoneMatchMatches(header: unknown, etag: string): boolean {
  if (typeof header !== 'string') return false
  return header
    .split(',')
    .map((t) => {
      const trimmed = t.trim()
      return trimmed.startsWith('W/') ? trimmed.slice(2) : trimmed
    })
    .includes(etag)
}

/**
 * Parse a single HTTP byte range (RFC 7233 §2.1): `bytes=start-end`,
 * `bytes=start-` or `bytes=-suffix`. Returns an inclusive [start, end], or
 * null for malformed / multiple / unsatisfiable ranges (→ 416).
 */
export function parseByteRange(headerValue: string, size: number): { start: number; end: number } | null {
  const match = /^bytes=([^,]*)$/i.exec(headerValue.trim())
  if (!match) return null
  const spec = match[1]
  if (spec.length === 0) return null
  const parts = /^(\d*)-(\d*)$/.exec(spec)
  if (!parts || (parts[1] === '' && parts[2] === '')) return null
  const [, startStr, endStr] = parts
  if (startStr === '') {
    const n = Number(endStr)
    if (!Number.isSafeInteger(n) || n <= 0) return null
    if (n >= size) return size === 0 ? null : { start: 0, end: size - 1 }
    return { start: size - n, end: size - 1 }
  }
  const start = Number(startStr)
  if (!Number.isSafeInteger(start)) return null
  if (endStr === '') {
    if (start >= size) return null
    return { start, end: size - 1 }
  }
  const end = Number(endStr)
  if (!Number.isSafeInteger(end) || start > end) return null
  if (start >= size) return null
  // RFC 7233 §2.1: an end beyond the file length is clamped to the last byte.
  return { start, end: Math.min(end, size - 1) }
}

/**
 * Map a serve-time path-policy failure to HTTP. Entries come from the current
 * manifest, so a rejection here means the file changed or disappeared between
 * manifest build and serve: we answer a generic 404 and never reveal which
 * policy rule fired or any path detail. `too_large` also maps to 404 (a 413
 * would leak the size policy); range issues are handled separately as 416 in
 * the artifact route. `vault_unavailable` is an infrastructure fault → 500.
 */
function sendPolicyFailure(reply: FastifyReply, err: unknown): FastifyReply {
  if (err instanceof PathPolicyError) {
    if (err.code === 'vault_unavailable') {
      return reply.code(500).send({ error: 'internal_error' })
    }
    return reply.code(404).send({ error: 'not_found' })
  }
  return reply.code(500).send({ error: 'internal_error' })
}

/**
 * Serve-time consistency guard (closes the ETag/body skew window): the ETag
 * is the manifest's content hash, but the body is streamed from a file
 * re-opened later. If the file changed between manifest build and open —
 * same size is not enough (in-place rewrite) — we 404 instead of serving new
 * bytes under the old ETag, which would let a client cache stale content as
 * the verified revision. mtime tolerance of one second absorbs filesystem
 * timestamp precision differences; a real edit updates mtime anyway.
 */
function entryMatchesOpened(
  entry: { size: number; mtime: string },
  opened: OpenedFile,
  nowMs: number,
): boolean {
  if (entry.size !== opened.size) return false
  const entryMtimeMs = Date.parse(entry.mtime)
  if (!Number.isFinite(entryMtimeMs)) return false
  return Math.abs(opened.stat.mtimeMs - entryMtimeMs) <= 1_000
}

export { entryMatchesOpened }

function manifestHandler(deps: RouteDeps) {
  return async (request: FastifyRequest, reply: FastifyReply) => {
    // Correctness first: rebuild fresh on every request (fingerprint cache
    // inside the manifest builder). Never cache the manifest client-side.
    const manifest = await deps.manifest()
    const query = request.query as { scope?: unknown }
    // Compatibility bridge: 2.3.x only accepts wiki/outputs/raw paths. It must
    // receive that legacy projection so it can sync and download the upgrade
    // APK. New clients explicitly opt into the complete vault hierarchy.
    const selected =
      query.scope === 'full-vault-v1'
        ? manifest
        : projectManifest(manifest, (entry) => /^(wiki|outputs|raw)\//.test(entry.relativePath))
    return reply.header('cache-control', 'no-store').send(selected)
  }
}

function documentHandler(deps: RouteDeps) {
  return async (request: FastifyRequest, reply: FastifyReply) => {
    const { id } = request.params as { id: string }
    const manifest = await deps.manifest()
    // Ids resolve ONLY against the current manifest — a client-supplied
    // string can never reach the path layer. A kind mismatch is a miss too:
    // both get a generic 404 with no path or reason echo.
    const entry = createArtifactIndex(manifest).lookup(id)
    if (!entry || entry.kind !== 'document') {
      return reply.code(404).send({ error: 'not_found' })
    }
    const etag = `"${entry.sha256}"`
    if (ifNoneMatchMatches(request.headers['if-none-match'], etag)) {
      return reply.code(304).send()
    }
    let opened: OpenedFile
    try {
      // pathPolicy.open re-validates and opens TOCTOU-safely.
      opened = await deps.pathPolicy.open(entry.relativePath, 'document')
    } catch (err) {
      return sendPolicyFailure(reply, err)
    }
    if (!entryMatchesOpened(entry, opened, Date.now())) {
      // File changed between manifest build and open: never serve new bytes
      // under the old ETag. Close the handle and answer a generic 404.
      await opened.handle.close().catch(() => {})
      return reply.code(404).send({ error: 'not_found' })
    }
    return reply
      .type(DOCUMENT_MIME)
      .header('etag', etag)
      .header('accept-ranges', 'bytes')
      .header('cache-control', 'private, max-age=0, must-revalidate')
      .header('content-length', String(opened.size))
      .send(streamFromFileHandle(opened, { start: 0, end: opened.size - 1 }))
  }
}

function artifactHandler(deps: RouteDeps) {
  return async (request: FastifyRequest, reply: FastifyReply) => {
    const { id } = request.params as { id: string }
    const manifest = await deps.manifest()
    const entry = createArtifactIndex(manifest).lookup(id)
    if (!entry || entry.kind !== 'artifact') {
      return reply.code(404).send({ error: 'not_found' })
    }
    const etag = `"${entry.sha256}"`
    if (ifNoneMatchMatches(request.headers['if-none-match'], etag)) {
      return reply.code(304).send()
    }
    let opened: OpenedFile
    try {
      opened = await deps.pathPolicy.open(entry.relativePath, 'artifact')
    } catch (err) {
      return sendPolicyFailure(reply, err)
    }
    if (!entryMatchesOpened(entry, opened, Date.now())) {
      await opened.handle.close().catch(() => {})
      return reply.code(404).send({ error: 'not_found' })
    }
    const size = opened.size
    let status = 200
    let start: number | undefined
    let end: number | undefined
    const rangeHeader = request.headers.range
    if (typeof rangeHeader === 'string' && rangeHeader.trim().length > 0) {
      const range = parseByteRange(rangeHeader, size)
      if (!range) {
        // Invalid / multiple / unsatisfiable: RFC 7233 §4.4 → 416 with an
        // empty-content Content-Range. Close the handle we just opened.
        await opened.handle.close().catch(() => {})
        return reply.code(416).header('content-range', `bytes */${size}`).send({ error: 'range_not_satisfiable' })
      }
      status = 206
      start = range.start
      end = range.end
    }
    const replyWith = reply
      .code(status)
      .type(ARTIFACT_MIME)
      .header('etag', etag)
      .header('accept-ranges', 'bytes')
      .header('cache-control', 'private, max-age=0, must-revalidate')
      .header('content-length', String(end !== undefined && start !== undefined ? end - start + 1 : size))
    if (status === 206 && start !== undefined && end !== undefined) {
      replyWith.header('content-range', `bytes ${start}-${end}/${size}`)
    }
    return replyWith.send(streamFromFileHandle(opened, { start, end }))
  }
}

/**
 * Validate the /v1/ask body. Returns normalized question/knowledge/history or
 * an error message string. Content limits mirror src/llm.ts; oversized
 * payloads fail closed with 400 before any upstream call.
 */
function parseAskBody(body: unknown): { question: string; knowledge: KnowledgeChunk[]; history: ChatHistoryItem[]; agentInstructions: string } | { error: string } {
  if (body === null || typeof body !== 'object') {
    return { error: 'body must be a JSON object' }
  }
  const b = body as { question?: unknown; knowledge?: unknown; history?: unknown; agentInstructions?: unknown }
  if (typeof b.question !== 'string') {
    return { error: 'question must be a string' }
  }
  const question = b.question.trim()
  if (question.length === 0) {
    return { error: 'question must not be empty' }
  }
  if (question.length > MAX_QUESTION_CHARS) {
    return { error: `question must not exceed ${MAX_QUESTION_CHARS} characters` }
  }
  const agentInstructions = b.agentInstructions === undefined ? '' : b.agentInstructions
  if (typeof agentInstructions !== 'string') {
    return { error: 'agentInstructions must be a string' }
  }
  if (agentInstructions.length > MAX_AGENT_INSTRUCTIONS_CHARS) {
    return { error: `agentInstructions must not exceed ${MAX_AGENT_INSTRUCTIONS_CHARS} characters` }
  }
  const knowledge: KnowledgeChunk[] = []
  if (b.knowledge !== undefined) {
    if (!Array.isArray(b.knowledge)) {
      return { error: 'knowledge must be an array' }
    }
    if (b.knowledge.length > MAX_KNOWLEDGE_CHUNKS) {
      return { error: `knowledge must not exceed ${MAX_KNOWLEDGE_CHUNKS} chunks` }
    }
    for (const raw of b.knowledge) {
      if (raw === null || typeof raw !== 'object') {
        return { error: 'knowledge chunks must be objects' }
      }
      const chunk = raw as { title?: unknown; excerpt?: unknown; relativePath?: unknown }
      if (typeof chunk.title !== 'string' || typeof chunk.excerpt !== 'string' || typeof chunk.relativePath !== 'string') {
        return { error: 'knowledge chunks need title, excerpt and relativePath strings' }
      }
      if (chunk.title.length > MAX_CHUNK_TITLE_CHARS) {
        return { error: `knowledge title must not exceed ${MAX_CHUNK_TITLE_CHARS} characters` }
      }
      if (chunk.excerpt.length > MAX_CHUNK_EXCERPT_CHARS) {
        return { error: `knowledge excerpt must not exceed ${MAX_CHUNK_EXCERPT_CHARS} characters` }
      }
      if (chunk.relativePath.length > MAX_CHUNK_PATH_CHARS) {
        return { error: `knowledge relativePath must not exceed ${MAX_CHUNK_PATH_CHARS} characters` }
      }
      knowledge.push({
        title: chunk.title,
        excerpt: chunk.excerpt,
        relativePath: chunk.relativePath,
      })
    }
  }
  // 对话历史：可选，[{role:'user'|'assistant', content}]，服务端兜底校验上限。
  const history: ChatHistoryItem[] = []
  if (b.history !== undefined) {
    if (!Array.isArray(b.history)) {
      return { error: 'history must be an array' }
    }
    if (b.history.length > MAX_HISTORY_ITEMS) {
      return { error: `history must not exceed ${MAX_HISTORY_ITEMS} items` }
    }
    for (const raw of b.history) {
      if (raw === null || typeof raw !== 'object') {
        return { error: 'history items must be objects' }
      }
      const item = raw as { role?: unknown; content?: unknown }
      if (item.role !== 'user' && item.role !== 'assistant') {
        return { error: 'history role must be user or assistant' }
      }
      if (typeof item.content !== 'string' || item.content.trim().length === 0) {
        return { error: 'history content must be a non-empty string' }
      }
      if (item.content.length > MAX_HISTORY_ITEM_CHARS) {
        return { error: `history content must not exceed ${MAX_HISTORY_ITEM_CHARS} characters` }
      }
      history.push({ role: item.role, content: item.content })
    }
  }
  return { question, knowledge, history, agentInstructions }
}

/**
 * New clients send the synced root AGENTS.md with every assistant request.
 * Legacy clients cannot see root-level files in their compatibility manifest,
 * so read the same file from the configured vault as a backwards-compatible
 * fallback. A client-supplied non-empty value always wins.
 */
async function resolveAgentInstructions(deps: RouteDeps, supplied: string): Promise<string> {
  if (supplied.trim().length > 0) return supplied

  let opened: OpenedFile | undefined
  try {
    opened = await deps.pathPolicy.open('AGENTS.md', 'document')
    if (opened.size > MAX_AGENT_INSTRUCTIONS_CHARS) return ''
    const handle = opened.handle as unknown as import('node:fs/promises').FileHandle
    return await handle.readFile({ encoding: 'utf8' })
  } catch {
    // A missing/unreadable root protocol must not make the assistant endpoint
    // unavailable; llm.systemPrompt already has a safe generic fallback.
    return ''
  } finally {
    await opened?.handle.close().catch(() => {})
  }
}

function askHandler(deps: RouteDeps) {
  return async (request: FastifyRequest, reply: FastifyReply) => {
    const parsed = parseAskBody(request.body)
    if ('error' in parsed) {
      return reply.code(400).send({ error: 'invalid_request', detail: parsed.error })
    }
    // 问题/知识/历史均属用户内容，绝不写入日志；只记录调用结果状态。
    try {
      const agentInstructions = await resolveAgentInstructions(deps, parsed.agentInstructions)
      const { answer } = await deps.ask.ask(parsed.question, parsed.knowledge, parsed.history, agentInstructions)
      return reply.code(200).send({ answer })
    } catch (err) {
      if (err instanceof AskError) {
        switch (err.code) {
          case 'not_configured':
            return reply.code(503).send({ error: 'assistant_not_configured' })
          case 'timeout':
            return reply.code(504).send({ error: 'assistant_timeout' })
          case 'upstream':
            return reply.code(502).send({ error: 'assistant_upstream_error' })
          case 'network':
            return reply.code(502).send({ error: 'assistant_unavailable' })
          case 'parse':
          default:
            return reply.code(500).send({ error: 'internal_error' })
        }
      }
      return reply.code(500).send({ error: 'internal_error' })
    }
  }
}

/**
 * Route wiring. `/v1/health` is public: it lives at the root scope, a sibling
 * of the auth plugin's encapsulated context, so it is exempt from bearer auth
 * and gets the stricter per-IP limit via route-level config against the root
 * global:false rate-limit instance.
 *
 * Security headers: every response carries `X-Content-Type-Options: nosniff`
 * (no MIME sniffing). The manifest is `Cache-Control: no-store` — the sync
 * client must never serve a stale manifest from a cache. Documents and
 * artifacts use `private, max-age=0, must-revalidate` so conditional
 * If-None-Match (ETag/304) does the freshness negotiation per request.
 */
export function registerRoutes(app: FastifyInstance, deps: RouteDeps): void {
  app.addHook('onSend', async (_request, reply, payload) => {
    reply.header('x-content-type-options', 'nosniff')
    return payload
  })

  app.get('/v1/health', { config: { rateLimit: { max: HEALTH_RATE_LIMIT } } }, async () => ({ ok: true }))

  app.register(
    async (protectedScope) => {
      // Pre-auth per-IP ceiling, applied BEFORE the bearer-auth hook runs.
      // @fastify/rate-limit cannot stack two global instances (the nested one
      // replaces the parent's), so failed-auth floods (garbage tokens) are
      // throttled by this sliding-window limiter and never saturate the
      // token-store verification queue or the device-keyed budget.
      const preauthIp = createIpLimiter(PREAUTH_IP_RATE_LIMIT, 60_000)
      protectedScope.addHook('onRequest', async (request: FastifyRequest, reply: FastifyReply) => {
        if (!preauthIp.allow(request.ip)) {
          return reply.code(429).send({ error: 'rate_limit_exceeded' })
        }
        return undefined
      })

      await protectedScope.register(
        bearerAuthPlugin({
          tokenStore: deps.tokenStore,
          register: async (authed) => {
            await authed.register(rateLimit, {
              global: true,
              max: DEVICE_RATE_LIMIT,
              timeWindow: RATE_LIMIT_TIME_WINDOW,
              keyGenerator: (req: FastifyRequest) => req.device?.id ?? req.ip,
            })
            authed.get('/v1/manifest', manifestHandler(deps))
            authed.get('/v1/documents/:id', documentHandler(deps))
            authed.get('/v1/artifacts/:id', artifactHandler(deps))
            // 文件传输：电脑文件夹 → 手机下载。
            authed.get('/v1/files', filesHandler(deps))
            authed.get('/v1/files/:id', fileDownloadHandler(deps))
            // 智能助手：每设备更严格的预算（上游为 LLM 重调用）。
            authed.post('/v1/ask', { config: { rateLimit: { max: ASK_RATE_LIMIT } } }, askHandler(deps))
          },
        }),
      )
    },
  )
}
