import { afterAll, describe, expect, it } from 'vitest'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import pino from 'pino'
import type { FastifyInstance } from 'fastify'
import { buildApp, createAppLoggerOptions, LOG_REDACT_PATHS, CORS_ORIGINS, HEALTH_RATE_LIMIT, DEVICE_RATE_LIMIT } from '../src/app.js'
import { PREAUTH_IP_RATE_LIMIT, entryMatchesOpened } from '../src/routes.js'
import { createTokenStore } from '../src/token-store.js'
import type { AppConfig } from '../src/app.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const VAULT = path.join(HERE, 'fixtures', 'vault')

const tmpDirs: string[] = []
const apps: FastifyInstance[] = []

async function makeRuntimeDir(): Promise<string> {
  const dir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'ua-api-'))
  tmpDirs.push(dir)
  return dir
}

afterAll(async () => {
  await Promise.all(apps.map((a) => a.close().catch(() => {})))
  await Promise.all(tmpDirs.map((d) => fs.promises.rm(d, { recursive: true, force: true })))
})

async function makeApp(): Promise<{ app: FastifyInstance; config: AppConfig }> {
  const runtime = await makeRuntimeDir()
  const config: AppConfig = {
    vaultRoot: VAULT,
    tokenStorePath: path.join(runtime, 'devices.json'),
    bindHost: '127.0.0.1',
    port: 8790,
    markdownMaxBytes: 5 * 1024 * 1024,
    apkMaxBytes: 250 * 1024 * 1024,
  }
  const app = await buildApp(config)
  apps.push(app)
  return { app, config }
}

/** Create a real device token through the store at the app's runtime path. */
async function makeToken(config: AppConfig, label = 'test-device'): Promise<string> {
  const store = createTokenStore({ filePath: config.tokenStorePath })
  const { plaintext } = await store.createDevice(label)
  return plaintext
}

function bearer(token: string): { authorization: string } {
  return { authorization: `Bearer ${token}` }
}

function idFor(relativePath: string): string {
  return crypto.createHash('sha256').update(relativePath, 'utf8').digest('base64url')
}

const DOC_ID = idFor('wiki/Allowed.md')
const APK_ID = idFor('outputs/app.apk')

describe('GET /v1/health (public)', () => {
  it('returns 200 {ok:true} without any token', async () => {
    const { app } = await makeApp()
    const res = await app.inject({ method: 'GET', url: '/v1/health' })
    expect(res.statusCode).toBe(200)
    expect(res.json()).toEqual({ ok: true })
  })
})

describe('auth: bearer tokens', () => {
  it('rejects /v1/manifest with 401 when no token is present', async () => {
    const { app } = await makeApp()
    const res = await app.inject({ method: 'GET', url: '/v1/manifest' })
    expect(res.statusCode).toBe(401)
    expect(res.body).not.toContain('Bearer')
  })

  it('rejects an invalid token with 401 and never echoes it', async () => {
    const { app } = await makeApp()
    const res = await app.inject({ method: 'GET', url: '/v1/manifest', headers: bearer('not-a-real-token') })
    expect(res.statusCode).toBe(401)
    expect(res.body).not.toContain('not-a-real-token')
  })

  it('rejects a non-Bearer Authorization header with 401', async () => {
    const { app } = await makeApp()
    const res = await app.inject({ method: 'GET', url: '/v1/manifest', headers: { authorization: 'Basic abc' } })
    expect(res.statusCode).toBe(401)
  })

  it('rejects a revoked device with 401', async () => {
    const { app, config } = await makeApp()
    const store = createTokenStore({ filePath: config.tokenStorePath })
    const { plaintext, device } = await store.createDevice('to-revoke')
    const okBefore = await app.inject({ method: 'GET', url: '/v1/manifest', headers: bearer(plaintext) })
    expect(okBefore.statusCode).toBe(200)
    await store.revoke(device.id)
    const res = await app.inject({ method: 'GET', url: '/v1/manifest', headers: bearer(plaintext) })
    expect(res.statusCode).toBe(401)
  })
})

describe('GET /v1/manifest', () => {
  it('defaults to the legacy wiki/outputs/raw scope so an old client can still sync and download an upgrade', async () => {
    const { app, config } = await makeApp()
    const token = await makeToken(config)
    const res = await app.inject({ method: 'GET', url: '/v1/manifest', headers: bearer(token) })
    expect(res.statusCode).toBe(200)
    const body = res.json()
    expect(body.schemaVersion).toBe(1)
    expect(body.revision).toMatch(/^[0-9a-f]{64}$/)
    expect(typeof body.generatedAt).toBe('string')
    const paths = body.entries.map((e: { relativePath: string }) => e.relativePath)
    expect(paths).toEqual([...paths].sort())
    expect(paths).not.toContain('AGENTS.md')
    expect(paths).not.toContain('books/Guide.md')
    expect(paths.every((p: string) => /^(wiki|outputs|raw)\//.test(p))).toBe(true)
    const doc = body.entries.find((e: { relativePath: string }) => e.relativePath === 'wiki/Allowed.md')
    expect(doc).toBeTruthy()
    expect(doc.id).toBe(DOC_ID)
    expect(doc.id.length).toBe(43)
    const apk = body.entries.find((e: { relativePath: string }) => e.relativePath === 'outputs/app.apk')
    expect(apk.kind).toBe('artifact')
    expect(apk.mime).toBe('application/vnd.android.package-archive')
  })

  it('returns the complete folder hierarchy to clients that request the full-vault manifest scope', async () => {
    const { app, config } = await makeApp()
    const token = await makeToken(config)
    const res = await app.inject({
      method: 'GET',
      url: '/v1/manifest?scope=full-vault-v1',
      headers: bearer(token),
    })
    expect(res.statusCode).toBe(200)
    const paths = res.json().entries.map((e: { relativePath: string }) => e.relativePath)
    expect(paths).toContain('AGENTS.md')
    expect(paths).toContain('books/Guide.md')
    expect(paths).toContain('wiki/Allowed.md')
    expect(paths).toContain('outputs/app.apk')
  })

  it('rejects POST /v1/manifest', async () => {
    const { app, config } = await makeApp()
    const token = await makeToken(config)
    const res = await app.inject({ method: 'POST', url: '/v1/manifest', headers: bearer(token) })
    expect(res.statusCode).toBe(404)
  })

  it('never leaks absolute paths in the serialized manifest', async () => {
    const { app, config } = await makeApp()
    const token = await makeToken(config)
    const res = await app.inject({ method: 'GET', url: '/v1/manifest', headers: bearer(token) })
    expect(res.body).not.toMatch(/[A-Za-z]:[\\/]/)
    expect(res.body).not.toContain(VAULT)
  })
})

describe('GET /v1/documents/:id', () => {
  async function setup() {
    const { app, config } = await makeApp()
    const token = await makeToken(config)
    return { app, token }
  }

  it('streams the markdown with the exact content-type and a strong quoted ETag', async () => {
    const { app, token } = await setup()
    const res = await app.inject({ method: 'GET', url: `/v1/documents/${DOC_ID}`, headers: bearer(token) })
    expect(res.statusCode).toBe(200)
    expect(res.headers['content-type']).toBe('text/markdown; charset=utf-8')
    const fixture = await fs.promises.readFile(path.join(VAULT, 'wiki', 'Allowed.md'))
    expect(res.rawPayload.equals(fixture)).toBe(true)
    const sha = crypto.createHash('sha256').update(fixture).digest('hex')
    expect(res.headers.etag).toBe(`"${sha}"`)
    expect(res.headers['accept-ranges']).toBe('bytes')
  })

  it('returns 304 with an empty body when If-None-Match matches the ETag', async () => {
    const { app, token } = await setup()
    const fixture = await fs.promises.readFile(path.join(VAULT, 'wiki', 'Allowed.md'))
    const sha = crypto.createHash('sha256').update(fixture).digest('hex')
    const etag = `"${sha}"`
    const first = await app.inject({ method: 'GET', url: `/v1/documents/${DOC_ID}`, headers: bearer(token) })
    expect(first.statusCode).toBe(200)
    const res = await app.inject({ method: 'GET', url: `/v1/documents/${DOC_ID}`, headers: { ...bearer(token), 'if-none-match': etag } })
    expect(res.statusCode).toBe(304)
    expect(res.body).toBe('')
  })

  it('serves the body when If-None-Match does not match', async () => {
    const { app, token } = await setup()
    const res = await app.inject({ method: 'GET', url: `/v1/documents/${DOC_ID}`, headers: { ...bearer(token), 'if-none-match': '"deadbeef"' } })
    expect(res.statusCode).toBe(200)
  })

  it('returns 404 for an unknown id with a generic body and no path echo', async () => {
    const { app, token } = await setup()
    const res = await app.inject({ method: 'GET', url: '/v1/documents/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', headers: bearer(token) })
    expect(res.statusCode).toBe(404)
    expect(res.json()).toEqual({ error: 'not_found' })
    expect(res.body).not.toContain('Allowed')
    expect(res.body).not.toContain(VAULT)
  })

  it('never resolves client-supplied path-style ids', async () => {
    const { app, token } = await setup()
    for (const evil of ['..%2F..', 'wiki%2FAllowed.md', '%2Fetc%2Fpasswd']) {
      const res = await app.inject({ method: 'GET', url: `/v1/documents/${evil}`, headers: bearer(token) })
      expect(res.statusCode).toBe(404)
      expect(res.body).not.toContain(VAULT)
    }
  })

  it('returns 404 for an artifact id on the document route (kind mismatch)', async () => {
    const { app, token } = await setup()
    const res = await app.inject({ method: 'GET', url: `/v1/documents/${APK_ID}`, headers: bearer(token) })
    expect(res.statusCode).toBe(404)
  })

  it('requires auth: 401 without a token', async () => {
    const { app } = await setup()
    const res = await app.inject({ method: 'GET', url: `/v1/documents/${DOC_ID}` })
    expect(res.statusCode).toBe(401)
  })
})

describe('GET /v1/artifacts/:id', () => {
  it('streams the whole APK with the package content-type and ETag', async () => {
    const { app, config } = await makeApp()
    const token = await makeToken(config)
    const res = await app.inject({ method: 'GET', url: `/v1/artifacts/${APK_ID}`, headers: bearer(token) })
    expect(res.statusCode).toBe(200)
    expect(res.headers['content-type']).toBe('application/vnd.android.package-archive')
    const fixture = await fs.promises.readFile(path.join(VAULT, 'outputs', 'app.apk'))
    expect(res.rawPayload.equals(fixture)).toBe(true)
    const sha = crypto.createHash('sha256').update(fixture).digest('hex')
    expect(res.headers.etag).toBe(`"${sha}"`)
    expect(res.headers['accept-ranges']).toBe('bytes')
  })

  it('returns 304 when If-None-Match matches, even with a Range header', async () => {
    const { app, config } = await makeApp()
    const token = await makeToken(config)
    const fixture = await fs.promises.readFile(path.join(VAULT, 'outputs', 'app.apk'))
    const etag = `"${crypto.createHash('sha256').update(fixture).digest('hex')}"`
    const res = await app.inject({ method: 'GET', url: `/v1/artifacts/${APK_ID}`, headers: { ...bearer(token), 'if-none-match': etag, range: 'bytes=2-5' } })
    expect(res.statusCode).toBe(304)
    expect(res.body).toBe('')
  })

  it('returns 404 for a document id on the artifact route (kind mismatch)', async () => {
    const { app, config } = await makeApp()
    const token = await makeToken(config)
    const res = await app.inject({ method: 'GET', url: `/v1/artifacts/${DOC_ID}`, headers: bearer(token) })
    expect(res.statusCode).toBe(404)
  })
})

describe('rate limiting', () => {
  it('applies the stricter per-IP limit to the public health route', async () => {
    const { app } = await makeApp()
    const statuses: number[] = []
    for (let i = 0; i < HEALTH_RATE_LIMIT + 1; i++) {
      const res = await app.inject({ method: 'GET', url: '/v1/health' })
      statuses.push(res.statusCode)
    }
    expect(statuses.slice(0, HEALTH_RATE_LIMIT).every((s) => s === 200)).toBe(true)
    expect(statuses[statuses.length - 1]).toBe(429)
    // A different IP still gets served (per-IP keying, not a global cap).
    const other = await app.inject({ method: 'GET', url: '/v1/health', remoteAddress: '10.9.8.7' })
    expect(other.statusCode).toBe(200)
  })

  it('keys authenticated routes by device id, so many rapid calls from one IP do not trip the public IP limit', async () => {
    const { app, config } = await makeApp()
    const token = await makeToken(config)
    for (let i = 0; i < HEALTH_RATE_LIMIT + 1; i++) {
      const res = await app.inject({ method: 'GET', url: '/v1/manifest', headers: bearer(token), remoteAddress: '127.0.0.1' })
      expect(res.statusCode).toBe(200)
    }
  })

  it('health stricter than authenticated routes, both finite', () => {
    expect(HEALTH_RATE_LIMIT).toBeLessThan(DEVICE_RATE_LIMIT)
    expect(HEALTH_RATE_LIMIT).toBeGreaterThan(0)
    expect(DEVICE_RATE_LIMIT).toBeGreaterThan(0)
    expect(PREAUTH_IP_RATE_LIMIT).toBeGreaterThan(0)
  })

  it('throttles failed-auth floods by IP before the token store is touched', async () => {
    const { app } = await makeApp()
    const statuses: number[] = []
    // Garbage tokens (no device-keyed limiter can run) must still hit the
    // pre-auth per-IP ceiling instead of burning the token-store verify queue.
    for (let i = 0; i < PREAUTH_IP_RATE_LIMIT + 1; i++) {
      const res = await app.inject({
        method: 'GET',
        url: '/v1/manifest',
        headers: { authorization: 'Bearer garbage-token-not-issued' },
        remoteAddress: '127.0.0.1',
      })
      statuses.push(res.statusCode)
    }
    expect(statuses.slice(0, PREAUTH_IP_RATE_LIMIT).every((s) => s === 401)).toBe(true)
    expect(statuses[statuses.length - 1]).toBe(429)
    // A different IP is not capped by this bucket.
    const other = await app.inject({
      method: 'GET',
      url: '/v1/manifest',
      headers: { authorization: 'Bearer garbage-token-not-issued' },
      remoteAddress: '10.9.8.7',
    })
    expect(other.statusCode).toBe(401)
  })
})

describe('serve-time consistency guard (unit)', () => {
  it('accepts an opened file whose size and mtime match the manifest entry', () => {
    const opened = {
      size: 100,
      stat: { size: 100, mtimeMs: 1_700_000_000_000, ctimeMs: 0, mode: 0, dev: 0, ino: 0, isFile: true },
    } as unknown as Parameters<typeof entryMatchesOpened>[1]
    expect(
      entryMatchesOpened({ size: 100, mtime: new Date(1_700_000_000_000).toISOString() }, opened, Date.now()),
    ).toBe(true)
  })

  it('rejects a size mismatch (file changed between manifest build and open)', () => {
    const opened = {
      size: 101,
      stat: { size: 101, mtimeMs: 1_700_000_000_000, ctimeMs: 0, mode: 0, dev: 0, ino: 0, isFile: true },
    } as unknown as Parameters<typeof entryMatchesOpened>[1]
    expect(
      entryMatchesOpened({ size: 100, mtime: new Date(1_700_000_000_000).toISOString() }, opened, Date.now()),
    ).toBe(false)
  })

  it('rejects a far mtime skew even when the size matches', () => {
    const opened = {
      size: 100,
      stat: { size: 100, mtimeMs: 1_700_000_000_000, ctimeMs: 0, mode: 0, dev: 0, ino: 0, isFile: true },
    } as unknown as Parameters<typeof entryMatchesOpened>[1]
    expect(
      entryMatchesOpened({ size: 100, mtime: new Date(1_700_000_000_000 - 5_000).toISOString() }, opened, Date.now()),
    ).toBe(false)
  })
})

describe('CORS', () => {
  it('answers preflight from an allowed origin with the origin echoed', async () => {
    const { app } = await makeApp()
    const res = await app.inject({
      method: 'OPTIONS',
      url: '/v1/health',
      headers: { origin: 'https://localhost', 'access-control-request-method': 'GET' },
    })
    expect(res.statusCode).toBe(204)
    expect(res.headers['access-control-allow-origin']).toBe('https://localhost')
  })

  it('never sets CORS headers for a disallowed origin', async () => {
    const { app } = await makeApp()
    const preflight = await app.inject({
      method: 'OPTIONS',
      url: '/v1/health',
      headers: { origin: 'https://evil.example', 'access-control-request-method': 'GET' },
    })
    expect(preflight.headers['access-control-allow-origin']).toBeUndefined()
    const get = await app.inject({ method: 'GET', url: '/v1/health', headers: { origin: 'https://evil.example' } })
    expect(get.statusCode).toBe(200)
    expect(get.headers['access-control-allow-origin']).toBeUndefined()
    expect(CORS_ORIGINS).toContain('capacitor://localhost')
    expect(CORS_ORIGINS).toContain('http://localhost:5173')
  })
})

describe('logger redaction', () => {
  it('redacts authorization, tokenHash, plaintext and *.token fields from logs', async () => {
    const lines: string[] = []
    const stream = { write: (s: string) => { lines.push(s); return true } }
    // Mirror fastify's own logger construction (lib/logger-pino.js:
    // `pino(opts, opts.stream)`) using the exact options buildApp passes.
    const logger = pino(createAppLoggerOptions(), stream)
    const secret = 'SECRET-VALUE-never-should-appear'
    logger.warn(
      {
        authorization: secret,
        req: { headers: { authorization: secret } },
        tokenHash: secret,
        plaintext: secret,
        api: { token: secret },
      },
      'probe',
    )
    // pino writes to custom streams asynchronously; let the queue drain.
    await new Promise((resolve) => setImmediate(resolve))
    const joined = lines.join('\n')
    expect(joined).not.toContain(secret)
    expect(joined).toContain('[REDACTED]')
    // The configured paths are exactly the required set.
    expect([...LOG_REDACT_PATHS]).toEqual(['authorization', 'req.headers.authorization', 'tokenHash', 'plaintext', '*.token'])
  })
})

describe('security response headers', () => {
  it('every response carries X-Content-Type-Options: nosniff', async () => {
    const { app, config } = await makeApp()
    const token = await makeToken(config)
    for (const [url, headers] of [
      ['/v1/health', {}],
      ['/v1/manifest', bearer(token)],
      [`/v1/documents/${DOC_ID}`, bearer(token)],
      [`/v1/artifacts/${APK_ID}`, bearer(token)],
      ['/v1/manifest', { authorization: 'Bearer garbage' }], // 401 path too
    ] as const) {
      const res = await app.inject({ method: 'GET', url, headers })
      expect(res.headers['x-content-type-options'], `${url}`).toBe('nosniff')
    }
  })

  it('manifest is no-store so the sync client never caches a stale manifest', async () => {
    const { app, config } = await makeApp()
    const token = await makeToken(config)
    const res = await app.inject({ method: 'GET', url: '/v1/manifest', headers: bearer(token) })
    expect(res.statusCode).toBe(200)
    expect(res.headers['cache-control']).toBe('no-store')
  })

  it('documents and artifacts use private revalidation so ETag/304 governs freshness', async () => {
    const { app, config } = await makeApp()
    const token = await makeToken(config)
    const doc = await app.inject({ method: 'GET', url: `/v1/documents/${DOC_ID}`, headers: bearer(token) })
    expect(doc.headers['cache-control']).toBe('private, max-age=0, must-revalidate')
    const apk = await app.inject({ method: 'GET', url: `/v1/artifacts/${APK_ID}`, headers: bearer(token) })
    expect(apk.headers['cache-control']).toBe('private, max-age=0, must-revalidate')
  })
})
