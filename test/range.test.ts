import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import type { FastifyInstance } from 'fastify'
import { buildApp } from '../src/app.js'
import { createTokenStore } from '../src/token-store.js'
import type { AppConfig } from '../src/app.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const VAULT = path.join(HERE, 'fixtures', 'vault')
const APK_PATH = path.join(VAULT, 'outputs', 'app.apk')

const tmpDirs: string[] = []
const apps: FastifyInstance[] = []

let app: FastifyInstance
let token: string
let apkBytes: Buffer
let apkSize: number
const APK_ID = crypto.createHash('sha256').update('outputs/app.apk', 'utf8').digest('base64url')

beforeAll(async () => {
  const runtime = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'ua-range-'))
  tmpDirs.push(runtime)
  const config: AppConfig = {
    vaultRoot: VAULT,
    tokenStorePath: path.join(runtime, 'devices.json'),
    bindHost: '127.0.0.1',
    port: 8790,
    markdownMaxBytes: 5 * 1024 * 1024,
    apkMaxBytes: 250 * 1024 * 1024,
  }
  app = await buildApp(config)
  apps.push(app)
  const store = createTokenStore({ filePath: config.tokenStorePath })
  const created = await store.createDevice('range-tester')
  token = created.plaintext
  apkBytes = await fs.promises.readFile(APK_PATH)
  apkSize = apkBytes.length
})

afterAll(async () => {
  await Promise.all(apps.map((a) => a.close().catch(() => {})))
  await Promise.all(tmpDirs.map((d) => fs.promises.rm(d, { recursive: true, force: true })))
})

function bearer(): { authorization: string } {
  return { authorization: `Bearer ${token}` }
}

async function getRange(rangeHeader: string) {
  return app.inject({ method: 'GET', url: `/v1/artifacts/${APK_ID}`, headers: { ...bearer(), range: rangeHeader } })
}

describe('GET /v1/artifacts/:id with HTTP Range', () => {
  it('serves bytes=2-5 as 206 with exact slice, Content-Range and Accept-Ranges', async () => {
    const res = await getRange('bytes=2-5')
    expect(res.statusCode).toBe(206)
    expect(res.headers['content-range']).toBe(`bytes 2-5/${apkSize}`)
    expect(res.headers['accept-ranges']).toBe('bytes')
    expect(res.headers['content-length']).toBe('4')
    expect(res.headers['content-type']).toBe('application/vnd.android.package-archive')
    expect(res.rawPayload.equals(apkBytes.subarray(2, 6))).toBe(true)
  })

  it('serves an open-ended range bytes=6- as 206 to the end of the file', async () => {
    const res = await getRange('bytes=6-')
    expect(res.statusCode).toBe(206)
    expect(res.headers['content-range']).toBe(`bytes 6-${apkSize - 1}/${apkSize}`)
    expect(res.rawPayload.length).toBe(apkSize - 6)
    expect(res.rawPayload.equals(apkBytes.subarray(6))).toBe(true)
  })

  it('serves a suffix range bytes=-N as the last N bytes', async () => {
    const res = await getRange('bytes=-4')
    expect(res.statusCode).toBe(206)
    expect(res.headers['content-range']).toBe(`bytes ${apkSize - 4}-${apkSize - 1}/${apkSize}`)
    expect(res.rawPayload.equals(apkBytes.subarray(apkSize - 4))).toBe(true)
  })

  it('clamps an end beyond the file size to the last byte', async () => {
    const res = await getRange(`bytes=0-${apkSize + 1000}`)
    expect(res.statusCode).toBe(206)
    expect(res.headers['content-range']).toBe(`bytes 0-${apkSize - 1}/${apkSize}`)
    expect(res.rawPayload.equals(apkBytes)).toBe(true)
  })

  it('returns 416 with Content-Range bytes */size for an unsatisfiable start', async () => {
    for (const r of [`bytes=${apkSize}-`, `bytes=${apkSize + 10}-${apkSize + 20}`]) {
      const res = await getRange(r)
      expect(res.statusCode).toBe(416)
      expect(res.headers['content-range']).toBe(`bytes */${apkSize}`)
    }
  })

  it('returns 416 for malformed, reversed or multiple ranges', async () => {
    for (const r of ['bytes=abc', 'bytes=5-2', 'bytes=-', 'bytes=', 'bytes=', 'items=0-1', 'bytes=0-1,3-4']) {
      const res = await getRange(r)
      expect(res.statusCode).toBe(416)
      expect(res.headers['content-range']).toBe(`bytes */${apkSize}`)
    }
  })

  it('still serves a full 200 when no Range header is present', async () => {
    const res = await app.inject({ method: 'GET', url: `/v1/artifacts/${APK_ID}`, headers: bearer() })
    expect(res.statusCode).toBe(200)
    expect(res.rawPayload.equals(apkBytes)).toBe(true)
  })

  it('requires auth for ranged requests too', async () => {
    const res = await app.inject({ method: 'GET', url: `/v1/artifacts/${APK_ID}`, headers: { range: 'bytes=2-5' } })
    expect(res.statusCode).toBe(401)
  })
})