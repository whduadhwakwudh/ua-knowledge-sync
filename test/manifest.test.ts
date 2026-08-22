import { afterAll, describe, expect, it } from 'vitest'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { buildManifest } from '../src/manifest.js'
import { createArtifactIndex } from '../src/artifact-index.js'
import type { Manifest, ManifestEntry } from '../src/manifest.js'
import type { AppConfig } from '../src/app.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const SHARED_VAULT = path.join(HERE, 'fixtures', 'vault')

const tmpDirs: string[] = []
async function makeVault(): Promise<string> {
  const root = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'ua-manifest-'))
  tmpDirs.push(root)
  await fs.promises.mkdir(path.join(root, 'wiki', 'sub'), { recursive: true })
  await fs.promises.mkdir(path.join(root, 'outputs'), { recursive: true })
  await fs.promises.mkdir(path.join(root, 'raw'), { recursive: true })
  await fs.promises.mkdir(path.join(root, 'books', 'guide'), { recursive: true })
  await fs.promises.mkdir(path.join(root, 'wiki', '.git'), { recursive: true })
  await fs.promises.writeFile(path.join(root, 'AGENTS.md'), '# Workspace rules\n')
  // Frontmatter title wins over H1.
  await fs.promises.writeFile(path.join(root, 'wiki', 'frontmatter.md'), '---\ntitle: Frontmatter Title\n---\n# H1 Fallback\n\nbody\n')
  // Empty frontmatter title falls through to the H1.
  await fs.promises.writeFile(path.join(root, 'wiki', 'empty-fm-title.md'), "---\ntitle: ''\n---\n# Real H1\n")
  await fs.promises.writeFile(path.join(root, 'wiki', 'h1-only.md'), '# Only H1\n\nbody\n')
  await fs.promises.writeFile(path.join(root, 'wiki', 'no-heading.md'), 'plain text without any heading\n')
  await fs.promises.writeFile(path.join(root, 'wiki', 'sub', 'nested.md'), '# Nested\n')
  await fs.promises.writeFile(path.join(root, 'outputs', 'report.md'), '# Report\n\nsome body text here\n')
  await fs.promises.writeFile(path.join(root, 'outputs', 'app.apk'), Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x00, 0x01, 0x02]))
  // Files that must never be manifest entries:
  await fs.promises.writeFile(path.join(root, 'raw', 'note.md'), '# Raw note\n')
  await fs.promises.writeFile(path.join(root, 'books', 'guide', 'chapter.md'), '# Book chapter\n')
  await fs.promises.writeFile(path.join(root, 'wiki', '.hidden.md'), '# hidden\n')
  await fs.promises.writeFile(path.join(root, 'wiki', '_tmp_scratch.md'), '# tmp\n')
  await fs.promises.writeFile(path.join(root, 'wiki', '.git', 'config.md'), '# git config\n')
  return root
}

afterAll(async () => {
  await Promise.all(tmpDirs.map((d) => fs.promises.rm(d, { recursive: true, force: true })))
})

function configFor(vaultRoot: string): AppConfig {
  return {
    vaultRoot,
    tokenStorePath: path.join(os.tmpdir(), 'ua-manifest-unused-devices.json'),
    bindHost: '127.0.0.1',
    port: 8790,
    markdownMaxBytes: 5 * 1024 * 1024,
    apkMaxBytes: 250 * 1024 * 1024,
  }
}

const EXPECTED_PATHS = [
  'AGENTS.md',
  'books/guide/chapter.md',
  'outputs/app.apk',
  'outputs/report.md',
  'raw/note.md',
  'wiki/empty-fm-title.md',
  'wiki/frontmatter.md',
  'wiki/h1-only.md',
  'wiki/no-heading.md',
  'wiki/sub/nested.md',
] as const

function expectedId(relativePath: string): string {
  return crypto.createHash('sha256').update(relativePath, 'utf8').digest('base64url')
}

function entryByPath(m: Manifest, relativePath: string): ManifestEntry {
  const e = m.entries.find((x) => x.relativePath === relativePath)
  if (!e) throw new Error(`missing entry for ${relativePath}`)
  return e
}

describe('buildManifest: allowlist coverage', () => {
  it('includes exactly the allowlisted files and excludes _tmp/hidden/.git entries', async () => {
    const manifest = await buildManifest(configFor(await makeVault()))
    const paths = manifest.entries.map((e) => e.relativePath)
    expect(paths).toEqual([...EXPECTED_PATHS])
    // raw/ 已加入允许列表：raw 的 Markdown 作为 document 同步。
    expect(paths.some((p) => p.startsWith('raw/'))).toBe(true)
    expect(paths).toContain('AGENTS.md')
    expect(paths).toContain('books/guide/chapter.md')
    expect(paths.some((p) => p.includes('.hidden'))).toBe(false)
    expect(paths.some((p) => p.includes('_tmp'))).toBe(false)
    expect(paths.some((p) => p.includes('.git'))).toBe(false)
  })

  it('runs against the shared fixture vault and yields all six allowlisted files', async () => {
    const manifest = await buildManifest(configFor(SHARED_VAULT))
    expect(manifest.entries.map((e) => e.relativePath).sort()).toEqual([
      'AGENTS.md',
      'books/Guide.md',
      'outputs/app.apk',
      'outputs/report.md',
      'raw/note.md',
      'wiki/Allowed.md',
    ])
    expect(manifest.entries.find((e) => e.relativePath === 'outputs/app.apk')?.kind).toBe('artifact')
    expect(manifest.entries.find((e) => e.relativePath === 'wiki/Allowed.md')?.kind).toBe('document')
    expect(manifest.entries.find((e) => e.relativePath === 'raw/note.md')?.kind).toBe('document')
  })
})

describe('buildManifest: entry schema contract', () => {
  it('emits the exact manifest shape: schemaVersion, generatedAt, revision, sorted entries', async () => {
    const manifest = await buildManifest(configFor(await makeVault()))
    expect(manifest.schemaVersion).toBe(1)
    expect(manifest.generatedAt).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/)
    expect(manifest.revision).toMatch(/^[0-9a-f]{64}$/)
    const sorted = [...manifest.entries].map((e) => e.relativePath).sort()
    expect(manifest.entries.map((e) => e.relativePath)).toEqual(sorted)
  })

  it('produces ids that are exactly 43 base64url chars from the sha-256 of the normalized path', async () => {
    const manifest = await buildManifest(configFor(await makeVault()))
    for (const entry of manifest.entries) {
      expect(entry.id).toMatch(/^[A-Za-z0-9_-]{43}$/)
      expect(entry.id.length).toBe(43)
      expect(entry.id).toBe(expectedId(entry.relativePath))
    }
  })

  it('emits size, mtime (file stat ISO), sha256 (content hex), kind and mime per path', async () => {
    const root = await makeVault()
    const manifest = await buildManifest(configFor(root))
    for (const entry of manifest.entries) {
      const abs = path.join(root, ...entry.relativePath.split('/'))
      const st = await fs.promises.stat(abs)
      const content = await fs.promises.readFile(abs)
      expect(entry.size).toBe(st.size)
      expect(entry.mtime).toBe(new Date(st.mtimeMs).toISOString())
      expect(entry.sha256).toMatch(/^[0-9a-f]{64}$/)
      expect(entry.sha256).toBe(crypto.createHash('sha256').update(content).digest('hex'))
      if (entry.kind === 'document') {
        expect(entry.mime).toBe('text/markdown; charset=utf-8')
      } else {
        expect(entry.kind).toBe('artifact')
        expect(entry.mime).toBe('application/vnd.android.package-archive')
      }
      // Lowercase hex, exactly 64 chars, text form of the contract.
      expect(entry.sha256.toLowerCase()).toBe(entry.sha256)
    }
  })

  it('never leaks absolute paths or drive letters into serialized entries', async () => {
    const root = await makeVault()
    const manifest = await buildManifest(configFor(root))
    const json = JSON.stringify(manifest)
    expect(json).not.toMatch(/[A-Za-z]:[\\/]/)
    expect(json).not.toContain(root)
    for (const entry of manifest.entries) {
      expect(entry.relativePath).not.toMatch(/^(?:[A-Za-z]:)?[\\/]/)
      expect(entry.title).not.toMatch(/[A-Za-z]:[\\/]/)
    }
  })
})

describe('buildManifest: title priority', () => {
  it('uses frontmatter title first, then first H1, then basename without extension', async () => {
    const manifest = await buildManifest(configFor(await makeVault()))
    expect(entryByPath(manifest, 'wiki/frontmatter.md').title).toBe('Frontmatter Title')
    expect(entryByPath(manifest, 'wiki/empty-fm-title.md').title).toBe('Real H1')
    expect(entryByPath(manifest, 'wiki/h1-only.md').title).toBe('Only H1')
    expect(entryByPath(manifest, 'wiki/sub/nested.md').title).toBe('Nested')
    expect(entryByPath(manifest, 'wiki/no-heading.md').title).toBe('no-heading')
    expect(entryByPath(manifest, 'outputs/report.md').title).toBe('Report')
  })

  it('titles an APK from its basename without ever parsing binary content as text', async () => {
    const manifest = await buildManifest(configFor(await makeVault()))
    expect(entryByPath(manifest, 'outputs/app.apk').title).toBe('app')
  })

  it('keeps every title non-empty', async () => {
    const manifest = await buildManifest(configFor(await makeVault()))
    for (const entry of manifest.entries) {
      expect(entry.title.length).toBeGreaterThan(0)
    }
  })
})

describe('buildManifest: determinism and revision', () => {
  it('produces identical manifests (and revision) for two calls with unchanged files', async () => {
    const root = await makeVault()
    const a = await buildManifest(configFor(root))
    const b = await buildManifest(configFor(root))
    expect(a.revision).toBe(b.revision)
    expect(a.entries).toEqual(b.entries)
    expect(a.entries).toHaveLength(EXPECTED_PATHS.length)
  })

  it('changes only the affected entry (sha256) and the top-level revision when one file changes', async () => {
    const root = await makeVault()
    const before = await buildManifest(configFor(root))
    const reportAbs = path.join(root, 'outputs', 'report.md')
    const st = await fs.promises.stat(reportAbs)
    const originalMtimeSeconds = st.mtimeMs / 1000
    // Same length, different content (H1 kept, so the title is unchanged):
    // size/mtime/title stay identical, only the content sha256 shifts.
    await fs.promises.writeFile(reportAbs, '# Report\n\nDIFFERENT text here\n')
    await fs.promises.utimes(reportAbs, originalMtimeSeconds, originalMtimeSeconds)
    const after = await buildManifest(configFor(root))

    expect(after.revision).not.toBe(before.revision)
    const beforeReport = entryByPath(before, 'outputs/report.md')
    const afterReport = entryByPath(after, 'outputs/report.md')
    expect(afterReport.sha256).not.toBe(beforeReport.sha256)
    // All other fields of the changed entry stay identical (size/mtime pinned).
    for (const key of Object.keys(afterReport) as Array<keyof ManifestEntry>) {
      if (key === 'sha256') continue
      expect(afterReport[key]).toEqual(beforeReport[key])
    }
    // Every untouched entry is byte-identical.
    for (const p of EXPECTED_PATHS) {
      if (p === 'outputs/report.md') continue
      expect(entryByPath(after, p)).toEqual(entryByPath(before, p))
    }
  })
})

describe('createArtifactIndex', () => {
  it('maps id to entry and returns undefined for unknown ids', async () => {
    const manifest = await buildManifest(configFor(await makeVault()))
    const index = createArtifactIndex(manifest)
    for (const entry of manifest.entries) {
      expect(index.lookup(entry.id)).toBe(entry)
    }
    expect(index.lookup('no-such-id')).toBeUndefined()
    expect(index.lookup('')).toBeUndefined()
    // The index surface never contains absolute path data.
    expect(JSON.stringify(index)).not.toMatch(/[A-Za-z]:[\\/]/)
  })
})
