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
 * /v1/files 文件传输路由测试：临时目录作 UA_FILES_ROOT，buildApp 注入。
 */

const HERE = path.dirname(fileURLToPath(import.meta.url))
const VAULT = path.join(HERE, 'fixtures', 'vault')

const tmpDirs: string[] = []
const apps: FastifyInstance[] = []

async function makeTmpDir(): Promise<string> {
  const dir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'ua-files-'))
  tmpDirs.push(dir)
  return dir
}

afterAll(async () => {
  await Promise.all(apps.map((a) => a.close().catch(() => {})))
  await Promise.all(tmpDirs.map((d) => fs.promises.rm(d, { recursive: true, force: true })))
})

async function makeApp(filesRoot?: string) {
  const runtime = await makeTmpDir()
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
    filesRoot,
    fileMaxBytes: 500 * 1024 * 1024,
  }
  const app = await buildApp(config)
  apps.push(app)
  const store = createTokenStore({ filePath: config.tokenStorePath })
  const { plaintext } = await store.createDevice('files-test')
  return { app, token: plaintext }
}

function bearer(token: string): { authorization: string } {
  return { authorization: `Bearer ${token}` }
}

describe('GET /v1/files（文件传输）', () => {
  it('requires a device token (401)', async () => {
    const { app } = await makeApp()
    const res = await app.inject({ method: 'GET', url: '/v1/files' })
    expect(res.statusCode).toBe(401)
  })

  it('returns an empty list when UA_FILES_ROOT is not configured', async () => {
    const { app, token } = await makeApp(undefined)
    const res = await app.inject({ method: 'GET', url: '/v1/files', headers: bearer(token) })
    expect(res.statusCode).toBe(200)
    expect(res.json()).toEqual({ files: [] })
  })

  it('lists one level of files, skipping subdirectories and hidden files', async () => {
    const root = await makeTmpDir()
    await fs.promises.writeFile(path.join(root, '报告.pdf'), 'pdf-bytes')
    await fs.promises.writeFile(path.join(root, '照片.jpg'), 'jpg-bytes')
    await fs.promises.writeFile(path.join(root, '.secret'), 'hidden')
    await fs.promises.mkdir(path.join(root, 'subdir'))
    await fs.promises.writeFile(path.join(root, 'subdir', 'nested.txt'), 'nested')

    const { app, token } = await makeApp(root)
    const res = await app.inject({ method: 'GET', url: '/v1/files', headers: bearer(token) })
    expect(res.statusCode).toBe(200)
    const names = res.json().files.map((f: { name: string }) => f.name).sort()
    expect(names).toEqual(['报告.pdf', '照片.jpg'])
    const pdf = res.json().files.find((f: { name: string }) => f.name === '报告.pdf')
    expect(pdf.size).toBe(9)
    expect(typeof pdf.id).toBe('string')
    expect(pdf.id.length).toBe(43)
  })

  it('downloads a file by id with matching content', async () => {
    const root = await makeTmpDir()
    const content = Buffer.from('hello transfer file')
    await fs.promises.writeFile(path.join(root, 'note.txt'), content)

    const { app, token } = await makeApp(root)
    const list = await app.inject({ method: 'GET', url: '/v1/files', headers: bearer(token) })
    const id = list.json().files[0].id
    const res = await app.inject({ method: 'GET', url: `/v1/files/${id}`, headers: bearer(token) })
    expect(res.statusCode).toBe(200)
    expect(res.rawPayload).toEqual(content)
    expect(res.headers['content-disposition']).toContain('note.txt')
    expect(res.headers['cache-control']).toContain('private')
  })

  it('rejects unknown ids and path traversal with 404', async () => {
    const root = await makeTmpDir()
    await fs.promises.writeFile(path.join(root, 'ok.txt'), 'x')

    const { app, token } = await makeApp(root)
    const bad = await app.inject({ method: 'GET', url: '/v1/files/does-not-exist', headers: bearer(token) })
    expect(bad.statusCode).toBe(404)
    // traversal id cannot resolve to a listed file → 404
    const trav = await app.inject({ method: 'GET', url: '/v1/files/%2E%2E%2Fetc%2Fpasswd', headers: bearer(token) })
    expect(trav.statusCode).toBe(404)
  })

  it('carries nosniff on list responses', async () => {
    const { app, token } = await makeApp()
    const res = await app.inject({ method: 'GET', url: '/v1/files', headers: bearer(token) })
    expect(res.headers['x-content-type-options']).toBe('nosniff')
  })
})
