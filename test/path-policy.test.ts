import { afterAll, describe, expect, it } from 'vitest'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  createPathPolicy,
  isPathWithin,
  PathPolicyError,
  RULES,
} from '../src/path-policy.js'
import type { FsHandle, FsLike, ResolvedPath } from '../src/path-policy.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const VAULT = path.join(HERE, 'fixtures', 'vault')

const tmpDirs: string[] = []
async function makeRoot(): Promise<string> {
  const root = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'ua-pp-'))
  tmpDirs.push(root)
  return root
}

afterAll(async () => {
  await Promise.all(tmpDirs.map((d) => fs.promises.rm(d, { recursive: true, force: true })))
})

function makePolicy(opts: Partial<{ vaultRoot: string; markdownMaxBytes: number; apkMaxBytes: number; fsImpl: FsLike }> = {}) {
  return createPathPolicy({
    vaultRoot: opts.vaultRoot ?? VAULT,
    markdownMaxBytes: opts.markdownMaxBytes ?? 5_242_880,
    apkMaxBytes: opts.apkMaxBytes ?? 262_144_000,
    fsImpl: opts.fsImpl,
  })
}

async function expectCode(p: Promise<unknown>, code: string) {
  try {
    await p
    throw new Error(`expected PathPolicyError with code "${code}" but resolve succeeded`)
  } catch (err) {
    if (err instanceof PathPolicyError) {
      expect(err.code).toBe(code)
      return err as PathPolicyError
    }
    throw err
  }
}

function expectNoPathLeak(err: PathPolicyError) {
  expect(String(err.message)).not.toContain(VAULT)
  expect(String(err.message)).not.toMatch(/[A-Za-z]:[\\/]/)
}

describe('RULES allowlist', () => {
  it('is the exact required allowlist', () => {
    expect(RULES).toEqual([
      { prefix: '', extension: '.md', kind: 'document' },
      { prefix: 'outputs/', extension: '.apk', kind: 'artifact' },
    ])
  })
})

describe('resolve: allowed paths', () => {
  it('resolves wiki Markdown as document', async () => {
    const p = makePolicy()
    const r = await p.resolve('wiki/Allowed.md', 'document')
    expect(r.relativePath).toBe('wiki/Allowed.md')
    expect(r.kind).toBe('document')
    expect(path.isAbsolute(r.absolutePath)).toBe(true)
    expect(r.absolutePath).toBe(path.resolve(VAULT, 'wiki', 'Allowed.md'))
    expect(r.size).toBeGreaterThan(0)
    expect(r.stat.size).toBe(r.size)
    expect(r.stat.isFile).toBe(true)
  })

  it('resolves outputs Markdown as document', async () => {
    const r = await makePolicy().resolve('outputs/report.md', 'document')
    expect(r.relativePath).toBe('outputs/report.md')
    expect(r.kind).toBe('document')
  })

  it('resolves outputs APK as artifact', async () => {
    const r = await makePolicy().resolve('outputs/app.apk', 'artifact')
    expect(r.relativePath).toBe('outputs/app.apk')
    expect(r.kind).toBe('artifact')
  })

  it('resolves raw Markdown as document (evidence layer is synced read-only)', async () => {
    const r = await makePolicy().resolve('raw/note.md', 'document')
    expect(r.relativePath).toBe('raw/note.md')
    expect(r.kind).toBe('document')
  })

  it('resolves root AGENTS.md and Markdown in any visible vault folder', async () => {
    const root = await makeRoot()
    await fs.promises.mkdir(path.join(root, 'books', 'guide'), { recursive: true })
    await fs.promises.writeFile(path.join(root, 'AGENTS.md'), '# workspace rules\n')
    await fs.promises.writeFile(path.join(root, 'books', 'guide', 'chapter.md'), '# chapter\n')
    const policy = makePolicy({ vaultRoot: root })

    expect((await policy.resolve('AGENTS.md', 'document')).relativePath).toBe('AGENTS.md')
    expect((await policy.resolve('books/guide/chapter.md', 'document')).relativePath).toBe('books/guide/chapter.md')
  })

  it('normalizes backslashes to forward slashes and keeps the original name', async () => {
    const r = await makePolicy().resolve('wiki\\Allowed.md', 'document')
    expect(r.relativePath).toBe('wiki/Allowed.md')
    expect(r.absolutePath).toBe(path.resolve(VAULT, 'wiki', 'Allowed.md'))
  })

  it('matches extensions case-insensitively but returns the original normalized relative path', async () => {
    const r = await makePolicy().resolve('outputs/Report.MD', 'document')
    expect(r.relativePath).toBe('outputs/Report.MD')
    expect(r.kind).toBe('document')
  })

  it('allows a nested markdown file under an allowed root', async () => {
    const root = await makeRoot()
    await fs.promises.mkdir(path.join(root, 'wiki', 'sub'), { recursive: true })
    await fs.promises.writeFile(path.join(root, 'wiki', 'sub', 'note.md'), '# note\n')
    const r = await makePolicy({ vaultRoot: root }).resolve('wiki/sub/note.md', 'document')
    expect(r.relativePath).toBe('wiki/sub/note.md')
  })
})

describe('resolve: traversal and absolute input rejection', () => {
  const cases: Array<[string, string]> = [
    ['POSIX traversal', 'wiki/../outputs/report.md'],
    ['POSIX traversal (dot segment)', 'wiki/./Allowed.md'],
    ['Windows traversal', 'wiki\\..\\outputs\\report.md'],
    ['Windows traversal (dot segment)', 'wiki\\.\\Allowed.md'],
    ['duplicate slashes', 'wiki//Allowed.md'],
    ['trailing slash', 'wiki/Allowed.md/'],
    ['POSIX absolute', '/etc/passwd'],
    ['Windows absolute', 'C:\\Windows\\system32\\x.md'],
    ['Windows absolute forward slashes', 'C:/Windows/x.md'],
    ['UNC path', '\\\\server\\share\\wiki\\x.md'],
    ['UNC forward slashes', '//server/share/wiki/x.md'],
    ['NUL byte', 'wiki/Allowed.md\u0000'],
    ['empty string', ''],
    ['single dot', '.'],
    ['double dot', '..'],
  ]

  for (const [label, input] of cases) {
    it(`rejects ${label}`, async () => {
      const err = await expectCode(makePolicy().resolve(input, 'document'), 'invalid_input')
      expectNoPathLeak(err)
    })
  }
})

describe('resolve: outside the exact allowlist', () => {
  const cases: Array<[string, string, string]> = [
    ['unknown extension', 'wiki/Allowed.txt', 'not_allowed'],
    ['no extension', 'wiki/Allowed', 'not_allowed'],
    ['apk outside outputs', 'books/app.apk', 'not_allowed'],
  ]
  for (const [label, input, code] of cases) {
    it(`rejects ${label}`, async () => {
      const err = await expectCode(makePolicy().resolve(input, 'document'), code)
      expectNoPathLeak(err)
    })
  }
})

describe('resolve: reserved segments', () => {
  const cases: Array<[string, string]> = [
    ['hidden file under wiki', 'wiki/.hidden.md'],
    ['hidden directory segment', 'wiki/.git/config.md'],
    ['.git segment', 'outputs/.git'],
    ['node_modules segment', 'wiki/node_modules/x.md'],
    ['node_modules in any casing', 'outputs/NODE_MODULES/x.md'],
    ['_tmp file under outputs', 'outputs/_tmp_report.md'],
    ['_tmp directory segment', 'wiki/_tmp/x.md'],
    ['_TMP uppercase prefix', 'outputs/_TMP/x.md'],
  ]
  for (const [label, input] of cases) {
    it(`rejects ${label}`, async () => {
      const err = await expectCode(makePolicy().resolve(input, 'document'), 'invalid_input')
      expectNoPathLeak(err)
    })
  }
})

describe('resolve: kind and extension mismatch', () => {
  it('rejects apk requested as document', async () => {
    await expectCode(makePolicy().resolve('outputs/app.apk', 'document'), 'kind_mismatch')
  })
  it('rejects markdown requested as artifact', async () => {
    await expectCode(makePolicy().resolve('outputs/report.md', 'artifact'), 'kind_mismatch')
  })
  it('rejects wiki markdown requested as artifact', async () => {
    await expectCode(makePolicy().resolve('wiki/Allowed.md', 'artifact'), 'kind_mismatch')
  })
})

describe('resolve: filesystem-level rejection', () => {
  it('rejects a missing file with not_found', async () => {
    const err = await expectCode(makePolicy().resolve('wiki/does-not-exist.md', 'document'), 'not_found')
    expectNoPathLeak(err)
  })

  it('rejects a directory (non-regular) with not_file', async () => {
    const root = await makeRoot()
    await fs.promises.mkdir(path.join(root, 'wiki', 'dir.md'), { recursive: true })
    const err = await expectCode(makePolicy({ vaultRoot: root }).resolve('wiki/dir.md', 'document'), 'not_file')
    expect(err.message).toMatch(/regular/i)
  })

  it('rejects a file over the markdown limit', async () => {
    const root = await makeRoot()
    await fs.promises.mkdir(path.join(root, 'wiki'), { recursive: true })
    await fs.promises.writeFile(path.join(root, 'wiki', 'big.md'), 'x'.repeat(64))
    const err = await expectCode(
      makePolicy({ vaultRoot: root, markdownMaxBytes: 16 }).resolve('wiki/big.md', 'document'),
      'too_large',
    )
    expectNoPathLeak(err)
  })

  it('rejects a file over the apk limit', async () => {
    const root = await makeRoot()
    await fs.promises.mkdir(path.join(root, 'outputs'), { recursive: true })
    await fs.promises.writeFile(path.join(root, 'outputs', 'big.apk'), 'x'.repeat(64))
    await expectCode(
      makePolicy({ vaultRoot: root, apkMaxBytes: 16 }).resolve('outputs/big.apk', 'artifact'),
      'too_large',
    )
  })

  it('allows a file exactly at the configured limit', async () => {
    const root = await makeRoot()
    await fs.promises.mkdir(path.join(root, 'outputs'), { recursive: true })
    await fs.promises.writeFile(path.join(root, 'outputs', 'exact.md'), 'x'.repeat(16))
    const r = await makePolicy({ vaultRoot: root, markdownMaxBytes: 16 }).resolve('outputs/exact.md', 'document')
    expect(r.size).toBe(16)
  })

  it('reports vault_unavailable when the vault root does not exist', async () => {
    const root = await makeRoot()
    const gone = path.join(root, 'no-such-vault')
    const err = await expectCode(makePolicy({ vaultRoot: gone }).resolve('wiki/Allowed.md', 'document'), 'vault_unavailable')
    expectNoPathLeak(err)
  })
})

function fakeSymlinkStat(): fs.Stats {
  return {
    isSymbolicLink: () => true,
    isFile: () => false,
    isDirectory: () => false,
    isBlockDevice: () => false,
    isCharacterDevice: () => false,
    isFIFO: () => false,
    isSocket: () => false,
    dev: 0, ino: 0, mode: 0, nlink: 0, uid: 0, gid: 0, rdev: 0, size: 0, blksize: 0, blocks: 0,
    atimeMs: 0, mtimeMs: 0, ctimeMs: 0, birthtimeMs: 0,
    atime: new Date(0), mtime: new Date(0), ctime: new Date(0), birthtime: new Date(0),
  } as fs.Stats
}

describe('resolve: symlinks and junctions in any segment are rejected', () => {
  interface LinkDef { link: string; target: string; type: 'file' | 'dir' | 'junction' }

  function overlaySymlinks(root: string, linkPaths: string[]): FsLike {
    const realFs: FsLike = {
      lstat: (p) => fs.promises.lstat(p),
      stat: (p) => fs.promises.stat(p),
      realpath: (p) => fs.promises.realpath(p),
    }
    const allLinks = new Set(linkPaths.map((l) => path.normalize(l)))
    return {
      lstat: async (p) => (allLinks.has(path.normalize(p)) ? fakeSymlinkStat() : realFs.lstat(p)),
      stat: realFs.stat,
      realpath: realFs.realpath,
    }
  }

  async function tryCreateLinks(links: LinkDef[]): Promise<boolean> {
    const made: string[] = []
    for (const l of links) {
      try {
        fs.symlinkSync(l.target, l.link, l.type)
        made.push(l.link)
      } catch {
        for (const m of made) {
          try { fs.rmSync(m, { recursive: true, force: true }) } catch { /* best effort */ }
        }
        return false
      }
    }
    return true
  }

  async function buildVaultWithSymlinks(): Promise<{ policy: ReturnType<typeof createPathPolicy>; realLinks: boolean }> {
    const root = await makeRoot()
    await fs.promises.mkdir(path.join(root, 'wiki'), { recursive: true })
    await fs.promises.mkdir(path.join(root, 'outputs'), { recursive: true })
    await fs.promises.mkdir(path.join(root, 'outside'), { recursive: true })
    await fs.promises.mkdir(path.join(root, 'realdir'), { recursive: true })
    await fs.promises.writeFile(path.join(root, 'wiki', 'real.md'), '# real\n')
    await fs.promises.writeFile(path.join(root, 'realdir', 'inner.md'), '# inner\n')
    await fs.promises.writeFile(path.join(root, 'outside', 'secret.md'), 'secret\n')

    const links: LinkDef[] = [
      { link: path.join(root, 'wiki', 'escape.md'), target: path.join(root, 'outside', 'secret.md'), type: 'file' },
      { link: path.join(root, 'wiki', 'inside-link.md'), target: path.join(root, 'wiki', 'real.md'), type: 'file' },
      { link: path.join(root, 'wiki', 'sub'), target: path.join(root, 'realdir'), type: process.platform === 'win32' ? 'junction' : 'dir' },
      { link: path.join(root, 'outputs', 'leak.apk'), target: path.join(root, 'outside', 'secret.md'), type: 'file' },
    ]

    const realLinks = await tryCreateLinks(links)
    if (realLinks) {
      return { policy: makePolicy({ vaultRoot: root }), realLinks: true }
    }
    // Windows sandbox may deny symlink/junction creation: fall back to an
    // injected fs that reports the same paths as symbolic links, so every
    // symlink-segment assertion still runs deterministically.
    return { policy: makePolicy({ vaultRoot: root, fsImpl: overlaySymlinks(root, links.map((l) => l.link)) }), realLinks: false }
  }

  async function buildVaultWithSymlinkedRoot(): Promise<{ policy: ReturnType<typeof createPathPolicy>; realLinks: boolean }> {
    const root = await makeRoot()
    await fs.promises.mkdir(path.join(root, 'realdir'), { recursive: true })
    await fs.promises.writeFile(path.join(root, 'realdir', 'Allowed.md'), '# linked\n')
    const link: LinkDef = { link: path.join(root, 'wiki'), target: path.join(root, 'realdir'), type: process.platform === 'win32' ? 'junction' : 'dir' }
    const realLinks = await tryCreateLinks([link])
    if (realLinks) {
      return { policy: makePolicy({ vaultRoot: root }), realLinks: true }
    }
    return { policy: makePolicy({ vaultRoot: root, fsImpl: overlaySymlinks(root, [link.link]) }), realLinks: false }
  }

  it('rejects a final symlink escaping the vault', async () => {
    const { policy } = await buildVaultWithSymlinks()
    const err = await expectCode(policy.resolve('wiki/escape.md', 'document'), 'symlink')
    expectNoPathLeak(err)
  })

  it('rejects a final symlink pointing inside the vault', async () => {
    const { policy } = await buildVaultWithSymlinks()
    await expectCode(policy.resolve('wiki/inside-link.md', 'document'), 'symlink')
  })

  it('rejects a symlink in a middle segment', async () => {
    const { policy } = await buildVaultWithSymlinks()
    await expectCode(policy.resolve('wiki/sub/inner.md', 'document'), 'symlink')
  })

  it('rejects a symlinked root segment under the vault', async () => {
    const { policy } = await buildVaultWithSymlinkedRoot()
    await expectCode(policy.resolve('wiki/Allowed.md', 'document'), 'symlink')
  })

  it('rejects a symlinked apk artifact', async () => {
    const { policy } = await buildVaultWithSymlinks()
    await expectCode(policy.resolve('outputs/leak.apk', 'artifact'), 'symlink')
  })

  it('injected fs: rejects every symlink segment deterministically, even when real link creation is unavailable', async () => {
    const root = await makeRoot()
    await fs.promises.mkdir(path.join(root, 'wiki'), { recursive: true })
    await fs.promises.mkdir(path.join(root, 'wiki', 'sub'), { recursive: true })
    await fs.promises.writeFile(path.join(root, 'wiki', 'real.md'), 'x')
    await fs.promises.writeFile(path.join(root, 'wiki', 'sub', 'x.md'), 'x')
    const fsImpl = overlaySymlinks(root, [path.join(root, 'wiki', 'real.md'), path.join(root, 'wiki', 'sub')])
    const policy = makePolicy({ vaultRoot: root, fsImpl })
    await expectCode(policy.resolve('wiki/real.md', 'document'), 'symlink')
    await expectCode(policy.resolve('wiki/sub/x.md', 'document'), 'symlink')
  })
})

describe('open: TOCTOU-safe file opening', () => {
  it('opens an allowlisted file and the handle matches the resolved identity', async () => {
    const policy = makePolicy()
    const opened = await policy.open('wiki/Allowed.md', 'document')
    expect(opened.relativePath).toBe('wiki/Allowed.md')
    expect(opened.kind).toBe('document')
    expect(opened.size).toBeGreaterThan(0)
    expect(opened.stat.isFile).toBe(true)
    expect(typeof opened.stat.dev).toBe('number')
    expect(typeof opened.stat.ino).toBe('number')
    // The handle is readable and its stat matches the open result.
    const st = await opened.handle.stat()
    expect(st.size).toBe(opened.size)
    await opened.handle.close()
  })

  it('rejects a symlink segment created between resolve and open (TOCTOU window)', async () => {
    const root = await makeRoot()
    await fs.promises.mkdir(path.join(root, 'wiki'), { recursive: true })
    await fs.promises.writeFile(path.join(root, 'wiki', 'real.md'), '# real\n')
    // Inject a fs whose lstat reports the final segment as a symlink only on
    // the second call (the re-check inside open), simulating a swap after
    // resolve.
    let calls = 0
    const base: FsLike = {
      lstat: (p) => fs.promises.lstat(p),
      stat: (p) => fs.promises.stat(p),
      realpath: (p) => fs.promises.realpath(p),
      open: (p) => fs.promises.open(p, 'r') as Promise<FsHandle>,
    }
    const fsImpl: FsLike = {
      ...base,
      lstat: async (p) => {
        calls += 1
        if (calls > 4 && path.normalize(p) === path.normalize(path.join(root, 'wiki', 'real.md'))) {
          return fakeSymlinkStat()
        }
        return fs.promises.lstat(p)
      },
    }
    const policy = makePolicy({ vaultRoot: root, fsImpl })
    // resolve() itself still succeeds; open() re-checks and must reject.
    await policy.resolve('wiki/real.md', 'document')
    await expectCode(policy.open('wiki/real.md', 'document'), 'symlink')
  })

  it('rejects when the file is replaced between resolve and open (dev/ino mismatch)', async () => {
    const root = await makeRoot()
    await fs.promises.mkdir(path.join(root, 'wiki'), { recursive: true })
    await fs.promises.mkdir(path.join(root, 'outside'), { recursive: true })
    await fs.promises.writeFile(path.join(root, 'wiki', 'real.md'), '# real\n')
    await fs.promises.writeFile(path.join(root, 'outside', 'secret.md'), 'secret\n')

    // open() returns a handle whose fstat identity differs from resolve()'s
    // (simulates the path being swapped to a different file after resolve).
    let openCalls = 0
    const fsImpl: FsLike = {
      lstat: (p) => fs.promises.lstat(p),
      stat: (p) => fs.promises.stat(p),
      realpath: (p) => fs.promises.realpath(p),
      open: async (p) => {
        openCalls += 1
        if (openCalls === 1) {
          // First open (inside open()) returns the swapped outside file.
          return fs.promises.open(path.join(root, 'outside', 'secret.md'), 'r') as Promise<FsHandle>
        }
        return fs.promises.open(p, 'r') as Promise<FsHandle>
      },
    }
    const policy = makePolicy({ vaultRoot: root, fsImpl })
    const err = await expectCode(policy.open('wiki/real.md', 'document'), 'symlink')
    expect(err.message).not.toContain(root)
  })

  it('applies size limits and kind checks before opening', async () => {
    const root = await makeRoot()
    await fs.promises.mkdir(path.join(root, 'outputs'), { recursive: true })
    await fs.promises.writeFile(path.join(root, 'outputs', 'big.apk'), Buffer.alloc(64))
    const policy = makePolicy({ vaultRoot: root, markdownMaxBytes: 5_242_880, apkMaxBytes: 32 })
    await expectCode(policy.open('outputs/big.apk', 'artifact'), 'too_large')
  })
})

describe('isPathWithin', () => {
  it('accepts a nested child on posix semantics with case-sensitive compare', () => {
    expect(isPathWithin('/vault', '/vault/wiki/a.md', { pathImpl: path.posix, caseInsensitive: false })).toBe(true)
  })
  it('rejects a sibling on posix semantics', () => {
    expect(isPathWithin('/vault', '/vault2/wiki/a.md', { pathImpl: path.posix, caseInsensitive: false })).toBe(false)
  })
  it('rejects an escaping relative result', () => {
    expect(isPathWithin('/vault', '/vault/../elsewhere/a.md', { pathImpl: path.posix, caseInsensitive: false })).toBe(false)
  })
  it('is case-insensitive when enabled (win32 semantics)', () => {
    expect(isPathWithin('C:\\Vault', 'c:\\vault\\wiki\\a.md', { pathImpl: path.win32, caseInsensitive: true })).toBe(true)
  })
  it('is case-sensitive (disabled switch) on posix semantics', () => {
    expect(isPathWithin('/Vault', '/vault/wiki/a.md', { pathImpl: path.posix, caseInsensitive: false })).toBe(false)
  })
  it('is case-insensitive (enabled switch) on posix semantics', () => {
    expect(isPathWithin('/Vault', '/vault/wiki/a.md', { pathImpl: path.posix, caseInsensitive: true })).toBe(true)
  })
  it('rejects a different drive', () => {
    expect(isPathWithin('C:\\Vault', 'D:\\Vault\\a.md', { pathImpl: path.win32, caseInsensitive: true })).toBe(false)
  })
})

describe('resolve: returned shape', () => {
  it('returns kind, size, normalized relative path and stat metadata', async () => {
    const r: ResolvedPath = await makePolicy().resolve('wiki/Allowed.md', 'document')
    expect(r).toMatchObject({
      relativePath: 'wiki/Allowed.md',
      kind: 'document',
    })
    expect(typeof r.absolutePath).toBe('string')
    expect(typeof r.size).toBe('number')
    expect(r.stat).toMatchObject({ size: r.size, isFile: true })
    expect(typeof r.stat.mtimeMs).toBe('number')
  })
})
