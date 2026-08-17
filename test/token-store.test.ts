import { afterAll, describe, expect, it, vi } from 'vitest'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createTokenStore, TOKEN_PLAINTEXT_RE, TokenStoreError } from '../src/token-store.js'
import type { StoreFs } from '../src/token-store.js'

const tmpDirs: string[] = []
async function makeDir(): Promise<string> {
  const dir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'ua-ts-'))
  tmpDirs.push(dir)
  return dir
}

afterAll(async () => {
  await Promise.all(tmpDirs.map((d) => fs.promises.rm(d, { recursive: true, force: true })))
})

async function makeStore(overrides: Partial<{ filePath: string; fsImpl: StoreFs; compareFn?: (a: Buffer, b: Buffer) => boolean }> = {}) {
  const dir = await makeDir()
  return {
    dir,
    store: createTokenStore({ filePath: overrides.filePath ?? path.join(dir, 'devices.json'), ...overrides }),
    readRaw: () => fs.promises.readFile(overrides.filePath ?? path.join(dir, 'devices.json'), 'utf8'),
  }
}

function fakeWellformedToken(): string {
  return 'uak_' + crypto.randomBytes(32).toString('base64url')
}

describe('token generation contract', () => {
  it('creates tokens matching the exact regex with prefix uak_', async () => {
    const { store } = await makeStore()
    const { plaintext } = await store.createDevice('my-phone')
    expect(plaintext.startsWith('uak_')).toBe(true)
    expect(plaintext).toMatch(TOKEN_PLAINTEXT_RE)
    const token = plaintext.slice('uak_'.length)
    expect(token.length).toBe(43)
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/)
  })

  it('generates unique tokens and device ids', async () => {
    const { store } = await makeStore()
    const tokens = new Set<string>()
    const ids = new Set<string>()
    for (let i = 0; i < 200; i++) {
      const { plaintext, device } = await store.createDevice(`device-${i}`)
      tokens.add(plaintext)
      ids.add(device.id)
    }
    expect(tokens.size).toBe(200)
    expect(ids.size).toBe(200)
  })

  it('produces two distinct tokens for two devices', async () => {
    const { store } = await makeStore()
    const a = await store.createDevice('a')
    const b = await store.createDevice('b')
    expect(a.plaintext).not.toBe(b.plaintext)
  })
})

describe('persistence', () => {
  it('never persists the plaintext, only the sha-256 hash', async () => {
    const { store, readRaw } = await makeStore()
    const { plaintext } = await store.createDevice('  my-phone  ')
    const raw = await readRaw()
    expect(raw).not.toContain(plaintext)
    const parsed = JSON.parse(raw)
    expect(parsed.schemaVersion).toBe(1)
    expect(Array.isArray(parsed.devices)).toBe(true)
    expect(parsed.devices).toHaveLength(1)
    const record = parsed.devices[0]
    expect(record.tokenHash).toMatch(/^[0-9a-f]{64}$/)
    expect(record.tokenHash).not.toBe(plaintext)
    expect(record.label).toBe('my-phone')
    expect(typeof record.id).toBe('string')
    expect(record.createdAt).toMatch(/^\d{4}-\d{2}-\d{2}T/)
    expect(record.lastUsedAt).toBeNull()
    expect(record.revokedAt).toBeNull()
  })

  it('writes under the requested runtime path, not next to the vault', async () => {
    const dir = await makeDir()
    const filePath = path.join(dir, 'runtime', 'devices.json')
    const store = createTokenStore({ filePath })
    await store.createDevice('x')
    const stat = await fs.promises.stat(filePath)
    expect(stat.isFile()).toBe(true)
  })

  it('rejects an empty or whitespace-only label', async () => {
    const { store } = await makeStore()
    for (const bad of ['', '   ', '\t']) {
      try {
        await store.createDevice(bad)
        throw new Error('expected invalid_label error')
      } catch (err) {
        expect(err).toBeInstanceOf(TokenStoreError)
        expect((err as TokenStoreError).code).toBe('invalid_label')
      }
    }
  })
})

describe('list', () => {
  it('returns sanitized records without tokenHash or plaintext', async () => {
    const { store } = await makeStore()
    const { plaintext, device } = await store.createDevice('phone')
    const all = await store.list()
    expect(all).toHaveLength(1)
    const json = JSON.stringify(all)
    expect(json).not.toContain('tokenHash')
    expect(json).not.toContain(plaintext)
    expect(json).not.toContain('devices')
    expect(all[0]).toEqual(expect.objectContaining({
      id: device.id,
      label: 'phone',
      status: 'active',
      createdAt: expect.any(String),
      lastUsedAt: null,
      revokedAt: null,
    }))
  })

  it('reports revoked status in list', async () => {
    const { store } = await makeStore()
    const { device } = await store.createDevice('phone')
    await store.revoke(device.id)
    const [listed] = await store.list()
    expect(listed.status).toBe('revoked')
    expect(listed.revokedAt).toEqual(expect.any(String))
  })
})

describe('verify', () => {
  it('returns sanitized device info for the correct token and updates lastUsedAt', async () => {
    const { store, readRaw } = await makeStore()
    const { plaintext, device } = await store.createDevice('phone')
    const first = await store.verify(plaintext)
    expect(first).not.toBeNull()
    expect(first!.id).toBe(device.id)
    expect(first!.label).toBe('phone')
    expect(first!.status).toBe('active')
    expect(first!.lastUsedAt).toEqual(expect.any(String))
    expect((first as Record<string, unknown>).tokenHash).toBeUndefined()
    expect((first as Record<string, unknown>).plaintext).toBeUndefined()

    const raw = JSON.parse(await readRaw())
    expect(raw.devices[0].lastUsedAt).toEqual(expect.any(String))

    const second = await store.verify(plaintext)
    expect(second!.lastUsedAt).toBeDefined()
  })

  it('returns null for unregistered, malformed, empty and non-string candidates', async () => {
    const { store } = await makeStore()
    const { plaintext } = await store.createDevice('phone')
    await store.verify(plaintext) // registered token still works
    expect(await store.verify(fakeWellformedToken())).toBeNull()
    expect(await store.verify('not-a-token')).toBeNull()
    expect(await store.verify('')).toBeNull()
    expect(await store.verify(undefined as unknown as string)).toBeNull()
    expect(await store.verify(null as unknown as string)).toBeNull()
  })

  it('returns null for a revoked device', async () => {
    const { store } = await makeStore()
    const { plaintext, device } = await store.createDevice('phone')
    await store.revoke(device.id)
    expect(await store.verify(plaintext)).toBeNull()
  })

  it('exercises the constant-time comparison for registered, unregistered and malformed candidates', async () => {
    const { store } = await makeStore()
    const { plaintext } = await store.createDevice('phone')
    const compareFn = vi.fn((a: Buffer, b: Buffer) => crypto.timingSafeEqual(a, b))
    const storeWithSpy = createTokenStore({ filePath: path.join((await makeDir()), 'devices.json'), compareFn })
    await storeWithSpy.createDevice('spy-device')
    await storeWithSpy.verify(plaintext)
    compareFn.mockClear()

    await storeWithSpy.verify(fakeWellformedToken())
    await storeWithSpy.verify('garbage-candidate')
    expect(compareFn.mock.calls.length).toBeGreaterThanOrEqual(2)
    for (const [a, b] of compareFn.mock.calls) {
      expect(a).toBeInstanceOf(Buffer)
      expect(b).toBeInstanceOf(Buffer)
      expect(a.length).toBe(32)
      expect(b.length).toBe(32)
    }
  })
})

describe('verify: constant-time comparisons across every stored record', () => {
  async function makeThree() {
    const dir = await makeDir()
    const compareFn = vi.fn((a: Buffer, b: Buffer) => crypto.timingSafeEqual(a, b))
    const store = createTokenStore({ filePath: path.join(dir, 'devices.json'), compareFn })
    const tokens: string[] = []
    const ids: string[] = []
    for (let i = 0; i < 3; i++) {
      const { plaintext, device } = await store.createDevice(`d${i}`)
      tokens.push(plaintext)
      ids.push(device.id)
    }
    compareFn.mockClear()
    return { store, tokens, ids, compareFn }
  }

  for (const [label, index] of [
    ['first', 0],
    ['middle', 1],
    ['last', 2],
  ] as const) {
    it(`calls compare exactly once per stored record for a ${label}-record match and updates only that record`, async () => {
      const { store, tokens, ids, compareFn } = await makeThree()
      const result = await store.verify(tokens[index])
      expect(result?.id).toBe(ids[index])
      expect(compareFn).toHaveBeenCalledTimes(3)

      const all = await store.list()
      expect(all[index].lastUsedAt).toEqual(expect.any(String))
      for (const [i, d] of all.entries()) {
        if (i !== index) expect(d.lastUsedAt).toBeNull()
      }
    })
  }

  it('calls compare exactly once per stored record for a non-matching candidate and returns null', async () => {
    const { store, compareFn } = await makeThree()
    expect(await store.verify(fakeWellformedToken())).toBeNull()
    expect(compareFn).toHaveBeenCalledTimes(3)
  })

  it('calls compare exactly once per stored record for a revoked candidate and returns null', async () => {
    const { store, tokens, ids, compareFn } = await makeThree()
    await store.revoke(ids[1])
    compareFn.mockClear()
    expect(await store.verify(tokens[1])).toBeNull()
    expect(compareFn).toHaveBeenCalledTimes(3)
    expect((await store.list())[1].lastUsedAt).toBeNull()
  })

  it('calls compare exactly once per stored record for a malformed string candidate and returns null', async () => {
    const { store, compareFn } = await makeThree()
    expect(await store.verify('garbage-candidate')).toBeNull()
    expect(compareFn).toHaveBeenCalledTimes(3)
  })
})

describe('verify: lastUsedAt update is best-effort', () => {
  function errno(code: string): NodeJS.ErrnoException {
    const e = new Error(code) as NodeJS.ErrnoException
    e.code = code
    return e
  }

  /** Real fs wrapper whose mutating operations can be switched off mid-run. */
  function makeSwitchableFs() {
    let frozen = false
    const fsApi: StoreFs = {
      mkdir: (p, o) => fs.promises.mkdir(p, o),
      readFile: (p, e) => fs.promises.readFile(p, e),
      open: async (p, flags, mode) => {
        if (frozen) throw errno('EACCES')
        const fh = await fs.promises.open(p, flags, mode)
        return { writeFile: (d, en) => fh.writeFile(d, en), sync: () => fh.sync(), close: () => fh.close() }
      },
      rename: (a, b) => (frozen ? Promise.reject(errno('EPERM')) : fs.promises.rename(a, b)),
      unlink: (p) => fs.promises.unlink(p),
    }
    return { fsApi, freeze: () => { frozen = true } }
  }

  it('returns the device when the store becomes read-only after create', async () => {
    const dir = await makeDir()
    const filePath = path.join(dir, 'devices.json')
    const { fsApi, freeze } = makeSwitchableFs()
    const store = createTokenStore({ filePath, fsImpl: fsApi })
    const { plaintext, device } = await store.createDevice('phone')
    freeze()

    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    let result: ReturnType<typeof store.verify> extends Promise<infer R> ? R : never = null
    let thrown: unknown = null
    try {
      result = await store.verify(plaintext)
    } catch (err) {
      thrown = err
    }
    consoleError.mockRestore()

    expect(thrown).toBeNull()
    expect(result).not.toBeNull()
    expect(result!.id).toBe(device.id)
    expect(result!.status).toBe('active')
    const json = JSON.stringify(result)
    expect(json).not.toContain('tokenHash')
    expect(json).not.toContain(plaintext)
    expect(consoleError).not.toHaveBeenCalled()

    // The store file is untouched: lastUsedAt may remain old.
    const raw = JSON.parse(await fs.promises.readFile(filePath, 'utf8'))
    expect(raw.devices[0].lastUsedAt).toBeNull()
    expect(raw.devices[0].revokedAt).toBeNull()
  })

  it('never treats a store write fault as an invalid token when only the persist fails', async () => {
    const dir = await makeDir()
    const filePath = path.join(dir, 'devices.json')
    // The device must exist on disk first, so create it with the real fs
    // (create is fail-closed: a write fault there must surface).
    const seeding = createTokenStore({ filePath })
    const { plaintext, device } = await seeding.createDevice('phone')

    // Then verify through a store where reads and the lock work but the
    // final rename always fails: the lastUsedAt persist is advisory only.
    const fsApi: StoreFs = {
      mkdir: (p, o) => fs.promises.mkdir(p, o),
      readFile: (p, e) => fs.promises.readFile(p, e),
      open: async (p, flags, mode) => {
        const fh = await fs.promises.open(p, flags, mode)
        return { writeFile: (d, en) => fh.writeFile(d, en), sync: () => fh.sync(), close: () => fh.close() }
      },
      rename: () => Promise.reject(errno('EPERM')),
      unlink: (p) => fs.promises.unlink(p),
    }
    const store = createTokenStore({ filePath, fsImpl: fsApi })

    let thrown: unknown = null
    let result: Awaited<ReturnType<typeof store.verify>> = null
    try {
      result = await store.verify(plaintext)
    } catch (err) {
      thrown = err
    }
    expect(thrown).toBeNull()
    expect(result?.id).toBe(device.id)
    expect(result?.status).toBe('active')
  })

  it('still propagates a genuinely corrupt store instead of silently accepting a token', async () => {
    const dir = await makeDir()
    const filePath = path.join(dir, 'devices.json')
    await fs.promises.writeFile(filePath, '{ this is not json', 'utf8')
    const store = createTokenStore({ filePath })
    try {
      await store.verify('any-candidate')
      throw new Error('expected corrupt_store error')
    } catch (err) {
      expect(err).toBeInstanceOf(TokenStoreError)
      expect((err as TokenStoreError).code).toBe('corrupt_store')
    }
  })
})

describe('revoke', () => {
  it('marks revokedAt idempotently and reports not-found clearly', async () => {
    const { store, readRaw } = await makeStore()
    const { device } = await store.createDevice('phone')

    const missing = await store.revoke('no-such-id')
    expect(missing).toEqual({ status: 'not_found' })

    const first = await store.revoke(device.id)
    expect(first.status).toBe('revoked')
    if (first.status === 'revoked') {
      expect(first.alreadyRevoked).toBe(false)
      expect(first.device.status).toBe('revoked')
    }

    const second = await store.revoke(device.id)
    expect(second.status).toBe('revoked')
    if (second.status === 'revoked') {
      expect(second.alreadyRevoked).toBe(true)
    }

    const raw = JSON.parse(await readRaw())
    expect(raw.devices[0].revokedAt).toEqual(expect.any(String))
  })
})

describe('fail closed on malformed store JSON', () => {
  it('throws corrupt_store and never silently replaces the file', async () => {
    const { store, readRaw } = await makeStore()
    await store.createDevice('first')
    const original = await readRaw()
    const filePath = path.join(await makeDir(), 'devices.json')
    await fs.promises.writeFile(filePath, '{ this is not json', 'utf8')
    const corrupt = createTokenStore({ filePath })

    for (const op of [
      () => corrupt.list(),
      () => corrupt.verify('any'),
      () => corrupt.revoke('x'),
      () => corrupt.createDevice('x'),
    ]) {
      try {
        await op()
        throw new Error('expected corrupt_store error')
      } catch (err) {
        expect(err).toBeInstanceOf(TokenStoreError)
        expect((err as TokenStoreError).code).toBe('corrupt_store')
      }
    }
    expect(await fs.promises.readFile(filePath, 'utf8')).toBe('{ this is not json')
    expect(await readRaw()).toBe(original)
  })

  it('rejects valid JSON that does not match the store shape', async () => {
    const dir = await makeDir()
    for (const bad of ['{"devices":[]}', '{"schemaVersion":1}', '[]', '"string"', '{"schemaVersion":2,"devices":[]}']) {
      const filePath = path.join(dir, `bad-${crypto.randomUUID()}.json`)
      await fs.promises.writeFile(filePath, bad, 'utf8')
      const store = createTokenStore({ filePath })
      try {
        await store.list()
        throw new Error('expected corrupt_store for shape ' + bad)
      } catch (err) {
        expect((err as TokenStoreError).code).toBe('corrupt_store')
      }
    }
  })
})

describe('atomic writes', () => {
  it('leaves no temporary files behind after mutations', async () => {
    const { store, dir } = await makeStore()
    const { plaintext, device } = await store.createDevice('phone')
    await store.verify(plaintext)
    await store.revoke(device.id)
    const leftovers = (await fs.promises.readdir(dir)).filter((f) => f.endsWith('.tmp'))
    expect(leftovers).toEqual([])
  })

  it('recovers when a stale temporary file is already present', async () => {
    const { store, dir } = await makeStore()
    await fs.promises.writeFile(path.join(dir, 'devices.json.999.tmp'), 'stale', 'utf8')
    const { plaintext } = await store.createDevice('phone')
    expect((await store.verify(plaintext))?.label).toBe('phone')
    const leftovers = (await fs.promises.readdir(dir)).filter((f) => f.endsWith('.tmp'))
    expect(leftovers).toEqual(['devices.json.999.tmp'])
  })

  it('cleans up its own temp file and reports store_write_failed when rename fails', async () => {
    const { store, dir } = await makeStore()
    const { plaintext } = await store.createDevice('first')
    expect(await store.verify(plaintext)).not.toBeNull()

    // Wrap the real fs with a rename that fails once.
    const real: StoreFs = {
      mkdir: (p, o) => fs.promises.mkdir(p, o),
      readFile: (p, e) => fs.promises.readFile(p, e),
      open: async (p, flags, mode) => {
        const fh = await fs.promises.open(p, flags, mode)
        return { writeFile: (d, en) => fh.writeFile(d, en), sync: () => fh.sync(), close: () => fh.close() }
      },
      rename: (_a, _b) => Promise.reject(new Error('simulated rename failure')),
      unlink: (p) => fs.promises.unlink(p),
    }
    const failing = createTokenStore({ filePath: path.join(dir, 'devices.json'), fsImpl: real })
    try {
      await failing.createDevice('second')
      throw new Error('expected store_write_failed')
    } catch (err) {
      expect(err).toBeInstanceOf(TokenStoreError)
      expect((err as TokenStoreError).code).toBe('store_write_failed')
    }
    const leftover = (await fs.promises.readdir(dir)).filter((f) => f.endsWith('.tmp'))
    expect(leftover).toEqual([])
  })

  it('unlinks a stale temp file on EEXIST and retries once with a fresh sequence', async () => {
    const dir = await makeDir()
    const filePath = path.join(dir, 'devices.json')
    // A crashed writer left a temp file that collides with our first attempt.
    const stale = path.join(dir, `.devices.json.${process.pid}.0.tmp`)
    await fs.promises.writeFile(stale, 'stale', 'utf8')

    const store = createTokenStore({ filePath })
    const { plaintext } = await store.createDevice('second-chance')
    expect((await store.verify(plaintext))?.label).toBe('second-chance')

    const leftovers = (await fs.promises.readdir(dir)).filter((f) => f.endsWith('.tmp'))
    expect(leftovers).toEqual([])
    expect(await fs.promises.readFile(filePath, 'utf8')).toContain('second-chance')
  })

  it('fails closed when the retry attempt also collides (retry happens exactly once)', async () => {
    const dir = await makeDir()
    const filePath = path.join(dir, 'devices.json')
    for (const seq of [0, 1]) {
      await fs.promises.writeFile(path.join(dir, `.devices.json.${process.pid}.${seq}.tmp`), 'stale', 'utf8')
    }
    const store = createTokenStore({ filePath })
    try {
      await store.createDevice('x')
      throw new Error('expected store_write_failed')
    } catch (err) {
      expect(err).toBeInstanceOf(TokenStoreError)
      expect((err as TokenStoreError).code).toBe('store_write_failed')
    }
    // Fail closed: the store file must never be created or replaced.
    expect(fs.existsSync(filePath)).toBe(false)
  })

  it('fsyncs the store directory after the rename', async () => {
    const dir = await makeDir()
    const filePath = path.join(dir, 'devices.json')
    let dirSyncCount = 0
    const real: StoreFs = {
      mkdir: (p, o) => fs.promises.mkdir(p, o),
      readFile: (p, e) => fs.promises.readFile(p, e),
      open: async (p, flags, mode) => {
        const fh = await fs.promises.open(p, flags, mode)
        return {
          writeFile: (d, en) => fh.writeFile(d, en),
          sync: async () => {
            if (flags === 'r') dirSyncCount += 1
            return fh.sync()
          },
          close: () => fh.close(),
        }
      },
      rename: (a, b) => fs.promises.rename(a, b),
      unlink: (p) => fs.promises.unlink(p),
    }
    const store = createTokenStore({ filePath, fsImpl: real })
    await store.createDevice('synced')
    expect(dirSyncCount).toBeGreaterThanOrEqual(1)
  })

  it('ignores an unsupported or denied directory fsync', async () => {
    const dir = await makeDir()
    const filePath = path.join(dir, 'devices.json')
    const real: StoreFs = {
      mkdir: (p, o) => fs.promises.mkdir(p, o),
      readFile: (p, e) => fs.promises.readFile(p, e),
      open: async (p, flags, mode) => {
        if (flags === 'r') {
          const e = new Error('directory open not supported') as NodeJS.ErrnoException
          e.code = 'EISDIR'
          throw e
        }
        const fh = await fs.promises.open(p, flags, mode)
        return { writeFile: (d, en) => fh.writeFile(d, en), sync: () => fh.sync(), close: () => fh.close() }
      },
      rename: (a, b) => fs.promises.rename(a, b),
      unlink: (p) => fs.promises.unlink(p),
    }
    const store = createTokenStore({ filePath, fsImpl: real })
    const { plaintext } = await store.createDevice('ok')
    expect((await store.verify(plaintext))?.label).toBe('ok')
  })
})

describe('concurrency', () => {
  it('does not lose records under parallel creates', async () => {
    const { store } = await makeStore()
    await Promise.all(Array.from({ length: 40 }, (_, i) => store.createDevice(`d-${i}`)))
    const all = await store.list()
    expect(all).toHaveLength(40)
    expect(new Set(all.map((d) => d.id)).size).toBe(40)
  })

  it('keeps create, revoke and verify consistent when run concurrently', async () => {
    const { store } = await makeStore()
    const seeds = await Promise.all(Array.from({ length: 30 }, (_, i) => store.createDevice(`seed-${i}`)))
    const revokeTarget = seeds[0]
    const verifyTarget = seeds[1]
    await Promise.all([
      ...Array.from({ length: 10 }, (_, i) => store.createDevice(`late-${i}`)),
      store.revoke(revokeTarget.device.id),
      store.verify(verifyTarget.plaintext),
    ])
    const all = await store.list()
    expect(all).toHaveLength(40)
    const revoked = all.find((d) => d.id === revokeTarget.device.id)
    const verified = all.find((d) => d.id === verifyTarget.device.id)
    expect(revoked?.status).toBe('revoked')
    expect(revoked?.revokedAt).toEqual(expect.any(String))
    expect(verified?.lastUsedAt).toEqual(expect.any(String))
  })
})

const sleepMs = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms))

describe('cross-process store mutation lock', () => {
  const LOCK_SUFFIX = '.lock'

  /**
   * A shared "OS" for two logical writers (two store instances that share
   * `UA_TOKEN_STORE` but not an in-process queue). Wraps the real fs so lock
   * semantics stay faithful, and adds test hooks: count store reads, gate
   * renames to freeze a writer mid-persist.
   */
  function makeSharedFs(filePath: string) {
    const storePath = path.normalize(filePath)
    const state = {
      storeReadCount: 0,
      blockRenames: false,
      renameGates: [] as Array<() => void>,
      readWaiters: [] as Array<() => void>,
    }
    const fsApi: StoreFs = {
      mkdir: (p, o) => fs.promises.mkdir(p, o),
      readFile: async (p, encoding) => {
        if (path.normalize(p) === storePath) {
          state.storeReadCount += 1
          const waiter = state.readWaiters.shift()
          waiter?.()
        }
        return fs.promises.readFile(p, encoding)
      },
      open: async (p, flags, mode) => {
        const fh = await fs.promises.open(p, flags, mode)
        return {
          writeFile: (d, e) => fh.writeFile(d, e),
          sync: () => fh.sync(),
          close: () => fh.close(),
        }
      },
      rename: (from, to) => {
        if (path.normalize(to) === storePath && state.blockRenames) {
          return new Promise((resolve) => {
            state.renameGates.push(() => resolve(fs.promises.rename(from, to)))
          })
        }
        return fs.promises.rename(from, to)
      },
      unlink: (p) => fs.promises.unlink(p),
    }
    return {
      fsApi,
      storeReadCount: () => state.storeReadCount,
      resetStoreReads() {
        state.storeReadCount = 0
      },
      nextStoreRead(): Promise<void> {
        return new Promise((resolve) => state.readWaiters.push(resolve))
      },
      blockRenames() {
        state.blockRenames = true
      },
      releaseRenameGates() {
        state.blockRenames = false
        const gates = state.renameGates.splice(0)
        for (const gate of gates) gate()
      },
    }
  }

  async function makeTwoWriters() {
    const dir = await makeDir()
    const filePath = path.join(dir, 'devices.json')
    const shared = makeSharedFs(filePath)
    const writerA = createTokenStore({ filePath, fsImpl: shared.fsApi })
    const writerB = createTokenStore({ filePath, fsImpl: shared.fsApi })
    return { dir, filePath, shared, writerA, writerB }
  }

  it('holds a second writer at the lock so a persisted revoke cannot be reverted', async () => {
    const { dir, filePath, shared, writerA, writerB } = await makeTwoWriters()
    const { device } = await writerA.createDevice('victim')
    shared.resetStoreReads()

    // Freeze writer A in the middle of its revoke persist (it holds the lock
    // and has read the store; its rename is gated).
    shared.blockRenames()
    const aRead = shared.nextStoreRead()
    const revokeA = writerA.revoke(device.id)
    await aRead

    // Writer B starts a mutation while A still holds the lock: it must spin
    // on the lock and NOT read the store yet. Without a cross-process lock B
    // reads immediately and can overwrite A's revoke with its stale snapshot.
    const createB = writerB.createDevice('late-device')
    await sleepMs(120)
    expect(shared.storeReadCount()).toBe(1)

    shared.releaseRenameGates()
    const [, created] = await Promise.all([revokeA, createB])
    expect(created.device.label).toBe('late-device')

    const all = await writerA.list()
    const victim = all.find((d) => d.id === device.id)
    const late = all.find((d) => d.label === 'late-device')
    expect(victim?.status).toBe('revoked')
    expect(victim?.revokedAt).toEqual(expect.any(String))
    expect(late).toBeDefined()

    const lockLeftovers = (await fs.promises.readdir(dir)).filter((f) => f === path.basename(filePath) + LOCK_SUFFIX)
    expect(lockLeftovers).toEqual([])
  })

  it('stress: two writers on one shared store never lose a create or a revoke', async () => {
    const { writerA, writerB } = await makeTwoWriters()
    const iterations = 10
    for (let i = 0; i < iterations; i++) {
      const { device } = await writerA.createDevice(`victim-${i}`)
      await Promise.all([writerA.revoke(device.id), writerB.createDevice(`late-${i}`)])
    }
    const all = await writerA.list()
    expect(all).toHaveLength(iterations * 2)
    for (const d of all) {
      if (d.label.startsWith('victim-')) {
        expect(d.status).toBe('revoked')
      } else {
        expect(d.status).toBe('active')
      }
    }
  })

  it('waits while a fresh lock is held and proceeds once it is released', async () => {
    const { filePath } = await makeTwoWriters()
    const lockPath = filePath + LOCK_SUFFIX
    const fresh = { holder: crypto.randomUUID(), createdAt: new Date().toISOString() }
    await fs.promises.writeFile(lockPath, JSON.stringify(fresh), 'utf8')

    const store = createTokenStore({ filePath })
    let done = false
    const pending = store.createDevice('waiter').then((r) => {
      done = true
      return r
    })
    await sleepMs(120)
    expect(done).toBe(false)

    await fs.promises.unlink(lockPath)
    const result = await pending
    expect(result.device.label).toBe('waiter')
    expect(fs.existsSync(lockPath)).toBe(false)
  })

  it('reclaims a lock file left behind by a crashed writer once it is stale', async () => {
    const { filePath } = await makeTwoWriters()
    const lockPath = filePath + LOCK_SUFFIX
    // Injectable clock: staleness is measured from the waiter's first
    // observation, so we advance time to cross the window.
    let clock = 1_000_000
    const stale = { holder: crypto.randomUUID(), createdAt: new Date(clock - 60_000).toISOString() }
    await fs.promises.writeFile(lockPath, JSON.stringify(stale), 'utf8')

    const store = createTokenStore({ filePath, lock: { now: () => clock, staleMs: 100, retryMs: 5, waitMs: 10_000 } })
    const pending = store.createDevice('fresh').then((r) => r)
    await sleepMs(30)
    clock += 200
    const { plaintext } = await pending
    expect((await store.verify(plaintext))?.label).toBe('fresh')
    expect(fs.existsSync(lockPath)).toBe(false)
  })

  it('gives a live holder the full stale window from the waiter first noticing the lock, not from its creation', async () => {
    const { filePath, shared, writerA } = await makeTwoWriters()
    const { device } = await writerA.createDevice('victim')
    shared.resetStoreReads()

    // Freeze writer A inside its revoke persist (holds the lock, rename gated).
    shared.blockRenames()
    const aRead = shared.nextStoreRead()
    const revokeA = writerA.revoke(device.id)
    await aRead

    // Simulate the old-bug scenario: the lock's own createdAt is very old,
    // so the pre-fix createdAt-anchored check would reclaim it immediately.
    let clock = 1_000_000
    const lockPath = filePath + LOCK_SUFFIX
    const holder = JSON.parse(await fs.promises.readFile(lockPath, 'utf8'))
    await fs.promises.writeFile(
      lockPath,
      JSON.stringify({ holder: holder.holder, createdAt: new Date(clock - 9_999_999).toISOString() }),
      'utf8',
    )

    // Writer B waits with a fast clock. It must NOT reclaim while less than
    // the stale window has elapsed since B first observed the lock.
    const writerB = createTokenStore({
      filePath,
      fsImpl: shared.fsApi,
      lock: { now: () => clock, staleMs: 100, retryMs: 5, waitMs: 10_000 },
    })
    const createB = writerB.createDevice('late-device')
    await sleepMs(30)
    clock += 50 // still inside B's stale window (100ms)
    await sleepMs(30)
    expect(shared.storeReadCount()).toBe(1)

    // Once the window elapses from B's perspective, the lock is reclaimed.
    clock += 100
    shared.releaseRenameGates()
    const [, created] = await Promise.all([revokeA, createB])
    expect(created.device.label).toBe('late-device')

    const all = await writerA.list()
    expect(all.find((d) => d.id === device.id)?.status).toBe('revoked')
    expect(all.find((d) => d.label === 'late-device')).toBeDefined()
    // No tombstone leftovers either.
    const leftovers = (await fs.promises.readdir(path.dirname(filePath))).filter(
      (f) => f.startsWith(path.basename(filePath) + LOCK_SUFFIX),
    )
    expect(leftovers).toEqual([])
  })

  it('lists devices on a store that is read-only (no write lock required)', async () => {
    const dir = await makeDir()
    const filePath = path.join(dir, 'devices.json')
    const seeding = createTokenStore({ filePath })
    const { device } = await seeding.createDevice('phone')

    // Reads and lock-file open both fail; list must still work (pure read).
    const errno = (code: string): NodeJS.ErrnoException => {
      const e = new Error(code) as NodeJS.ErrnoException
      e.code = code
      return e
    }
    const readOnlyFs: StoreFs = {
      mkdir: () => Promise.reject(errno('EACCES')),
      readFile: (p, e) => fs.promises.readFile(p, e),
      open: () => Promise.reject(errno('EACCES')),
      rename: () => Promise.reject(errno('EACCES')),
      unlink: () => Promise.reject(errno('EACCES')),
    }
    const store = createTokenStore({ filePath, fsImpl: readOnlyFs })
    const all = await store.list()
    expect(all.map((d) => d.id)).toContain(device.id)
  })
})