import { afterAll, describe, expect, it } from 'vitest'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createCachedManifestBuilder, computeVaultFingerprint } from '../src/manifest-cache.js'
import type { Manifest } from '../src/manifest.js'

const tmpDirs: string[] = []
async function makeVault(): Promise<string> {
  const root = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'ua-mc-'))
  tmpDirs.push(root)
  await fs.promises.mkdir(path.join(root, 'wiki'), { recursive: true })
  await fs.promises.mkdir(path.join(root, 'outputs'), { recursive: true })
  await fs.promises.mkdir(path.join(root, 'raw'), { recursive: true })
  await fs.promises.writeFile(path.join(root, 'wiki', 'a.md'), '# A\n', 'utf8')
  await fs.promises.writeFile(path.join(root, 'outputs', 'report.md'), '# R\n', 'utf8')
  await fs.promises.writeFile(path.join(root, 'raw', 'blocked.md'), '# B\n', 'utf8')
  return root
}

afterAll(async () => {
  await Promise.all(tmpDirs.map((d) => fs.promises.rm(d, { recursive: true, force: true })))
})

const BASE_CONFIG = { vaultRoot: '', markdownMaxBytes: 5_242_880, apkMaxBytes: 262_144_000 }

function fakeBuilder(config: typeof BASE_CONFIG, log: string[]): (c: typeof BASE_CONFIG) => Promise<Manifest> {
  return async () => {
    log.push('build')
    return {
      schemaVersion: 1,
      generatedAt: new Date().toISOString(),
      revision: 'a'.repeat(64),
      entries: [],
    }
  }
}

describe('computeVaultFingerprint', () => {
  it('changes when a file is added, edited or removed, and ignores non-allowlisted dirs', async () => {
    const vault = await makeVault()
    const before = await computeVaultFingerprint(vault)

    await fs.promises.writeFile(path.join(vault, 'wiki', 'b.md'), '# B2\n', 'utf8')
    const afterAdd = await computeVaultFingerprint(vault)
    expect(afterAdd).not.toBe(before)

    // Same size, different mtime: touch a.md.
    await fs.promises.writeFile(path.join(vault, 'wiki', 'a.md'), '# A\n', 'utf8')
    const afterEdit = await computeVaultFingerprint(vault)
    expect(afterEdit).not.toBe(afterAdd)

    await fs.promises.unlink(path.join(vault, 'wiki', 'b.md'))
    const afterRemove = await computeVaultFingerprint(vault)
    expect(afterRemove).not.toBe(afterAdd)

    // raw/ is not allowlisted; adding a file there must not change the
    // fingerprint (walkVaultFiles only surfaces wiki/outputs candidates that
    // the policy would accept, but raw/ files are excluded by kindFor at
    // manifest build; the fingerprint must stay stable for them).
    await fs.promises.writeFile(path.join(vault, 'raw', 'extra.md'), '# E\n', 'utf8')
    const afterRawAdd = await computeVaultFingerprint(vault)
    expect(afterRawAdd).toBe(afterRemove)
  })

  it('is deterministic for an unchanged vault', async () => {
    const vault = await makeVault()
    expect(await computeVaultFingerprint(vault)).toBe(await computeVaultFingerprint(vault))
  })
})

describe('createCachedManifestBuilder', () => {
  it('builds once and serves the cached manifest while the vault is unchanged', async () => {
    const vault = await makeVault()
    const log: string[] = []
    const builder = createCachedManifestBuilder({ ...BASE_CONFIG, vaultRoot: vault }, fakeBuilder(BASE_CONFIG, log))

    const first = await builder.build()
    expect(log).toEqual(['build'])
    const second = await builder.build()
    expect(log).toEqual(['build']) // still one build
    expect(second).toBe(first)
  })

  it('rebuilds when the vault changes (new file)', async () => {
    const vault = await makeVault()
    const log: string[] = []
    const builder = createCachedManifestBuilder({ ...BASE_CONFIG, vaultRoot: vault }, fakeBuilder(BASE_CONFIG, log))

    await builder.build()
    await fs.promises.writeFile(path.join(vault, 'wiki', 'c.md'), '# C\n', 'utf8')
    await builder.build()
    expect(log).toEqual(['build', 'build'])
  })

  it('rebuilds after the TTL expires even without a vault change', async () => {
    const vault = await makeVault()
    const log: string[] = []
    let clock = 0
    const builder = createCachedManifestBuilder(
      { ...BASE_CONFIG, vaultRoot: vault, ttlMs: 100, now: () => clock },
      fakeBuilder(BASE_CONFIG, log),
    )

    await builder.build()
    clock += 50
    await builder.build()
    expect(log).toEqual(['build']) // within TTL
    clock += 100
    await builder.build()
    expect(log).toEqual(['build', 'build']) // TTL expired
  })

  it('invalidate forces the next build', async () => {
    const vault = await makeVault()
    const log: string[] = []
    const builder = createCachedManifestBuilder({ ...BASE_CONFIG, vaultRoot: vault }, fakeBuilder(BASE_CONFIG, log))

    await builder.build()
    builder.invalidate()
    await builder.build()
    expect(log).toEqual(['build', 'build'])
  })
})
