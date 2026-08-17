import type { Readable } from 'node:stream'
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify'
import rateLimit from '@fastify/rate-limit'
import { PathPolicyError } from './path-policy.js'
import type { OpenedFile, PathPolicy } from './path-policy.js'
import type { TokenStore } from './token-store.js'
import type { Manifest } from './manifest.js'
import { createArtifactIndex } from './artifact-index.js'
import { bearerAuthPlugin } from './auth.js'
import { createIpLimiter } from './ip-limiter.js'

export const DOCUMENT_MIME = 'text/markdown; charset=utf-8'
export const ARTIFACT_MIME = 'application/vnd.android.package-archive'

/** Public (unauthenticated) per-IP limit, applied to /v1/health. */
export const HEALTH_RATE_LIMIT = 30
/** Authenticated per-device-id limit, applied to manifest/document/artifact. */
export const DEVICE_RATE_LIMIT = 300
/** Pre-auth per-IP ceiling on protected routes; the auth hook runs after it. */
export const PREAUTH_IP_RATE_LIMIT = 60
export const RATE_LIMIT_TIME_WINDOW = '1 minute'

export type RouteDeps = {
  pathPolicy: PathPolicy
  tokenStore: TokenStore
  manifest: () => Promise<Manifest>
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
  return async (_request: FastifyRequest, reply: FastifyReply) => {
    // Correctness first: rebuild fresh on every request (fingerprint cache
    // inside the manifest builder). Never cache the manifest client-side.
    const manifest = await deps.manifest()
    return reply.header('cache-control', 'no-store').send(manifest)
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
          },
        }),
      )
    },
  )
}