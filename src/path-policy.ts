import fs from 'node:fs'
import path from 'node:path'

/**
 * Exact allowlist of servable paths. A request path must begin with one of
 * these prefixes and its final filename must end with the given extension
 * (matched case-insensitively). The original normalized relative path is
 * preserved, including its case.
 */
export const RULES = [
  { prefix: 'wiki/', extension: '.md', kind: 'document' },
  { prefix: 'outputs/', extension: '.md', kind: 'document' },
  { prefix: 'outputs/', extension: '.apk', kind: 'artifact' },
  { prefix: 'raw/', extension: '.md', kind: 'document' },
] as const

export type AllowedKind = 'document' | 'artifact'

/**
 * Stable error codes so the API layer can map failures without parsing
 * message text. Messages never contain absolute paths.
 */
export type PathErrorCode =
  | 'invalid_input'
  | 'not_allowed'
  | 'kind_mismatch'
  | 'vault_unavailable'
  | 'symlink'
  | 'not_found'
  | 'outside_vault'
  | 'not_file'
  | 'too_large'

const MESSAGES: Record<PathErrorCode, string> = {
  invalid_input: 'path is not allowed by policy',
  not_allowed: 'path is not on the allowed allowlist',
  kind_mismatch: 'requested kind does not match the allowed rule',
  vault_unavailable: 'vault root is not available',
  symlink: 'path contains a symbolic link or junction',
  not_found: 'file does not exist',
  outside_vault: 'path resolves outside the vault root',
  not_file: 'path is not a regular file',
  too_large: 'file exceeds the configured size limit',
}

export class PathPolicyError extends Error {
  readonly code: PathErrorCode

  constructor(code: PathErrorCode, message?: string) {
    super(message ?? MESSAGES[code])
    this.name = 'PathPolicyError'
    this.code = code
  }
}

/** Minimal filesystem surface used by the policy; injectable for tests. */
export interface FsHandle {
  stat(): Promise<fs.Stats>
  close(): Promise<void>
}

export interface FsLike {
  lstat(p: string): Promise<fs.Stats>
  stat(p: string): Promise<fs.Stats>
  realpath(p: string): Promise<string>
  /** Optional non-following open; defaults to fs.promises.open when absent. */
  open?(p: string, flags: string | number): Promise<FsHandle>
}

const realFs: FsLike = {
  lstat: (p) => fs.promises.lstat(p),
  stat: (p) => fs.promises.stat(p),
  realpath: (p) => fs.promises.realpath(p),
  open: (p, flags) => fs.promises.open(p, flags as string) as Promise<FsHandle>,
}

export type PathPolicyOptions = {
  vaultRoot: string
  markdownMaxBytes: number
  apkMaxBytes: number
  fsImpl?: FsLike
}

export type ResolvedPath = {
  /** Normalized '/' relative path, original case preserved. */
  relativePath: string
  /** Canonical absolute path of the real file. */
  absolutePath: string
  kind: AllowedKind
  size: number
  stat: {
    size: number
    mtimeMs: number
    ctimeMs: number
    mode: number
    dev: number
    ino: number
    isFile: boolean
  }
}

export type OpenedFile = {
  /** Normalized '/' relative path, original case preserved. */
  relativePath: string
  kind: AllowedKind
  size: number
  /** Opened non-following handle; caller owns close(). */
  handle: FsHandle
  stat: ResolvedPath['stat']
}

export interface PathPolicy {
  resolve(relativePath: string, expectedKind: AllowedKind): Promise<ResolvedPath>
  /**
   * Resolve then open the file non-following. Re-checks every segment for a
   * symlink/junction immediately before opening (the resolve→open TOCTOU
   * window) and, after opening, verifies dev/ino against the resolved stat so
   * a swapped final segment cannot serve out-of-vault content.
   */
  open(relativePath: string, expectedKind: AllowedKind): Promise<OpenedFile>
}

/**
 * True when `child` resolves inside `parent`. Windows comparisons are
 * case-insensitive when `caseInsensitive` is set (defaults to the platform
 * behavior on the host process).
 */
export function isPathWithin(
  parent: string,
  child: string,
  options: { caseInsensitive?: boolean; pathImpl?: Pick<typeof path, 'relative' | 'isAbsolute'> } = {},
): boolean {
  const impl = options.pathImpl ?? path
  const insensitive = options.caseInsensitive ?? process.platform === 'win32'
  const from = insensitive ? parent.toLowerCase() : parent
  const to = insensitive ? child.toLowerCase() : child
  const rel = impl.relative(from, to)
  const cmp = insensitive ? rel.toLowerCase() : rel
  return cmp === '' || (!cmp.startsWith('..') && !impl.isAbsolute(cmp))
}

function matchRule(relativePath: string): { rule: (typeof RULES)[number]; kind: AllowedKind } | null {
  for (const rule of RULES) {
    if (!relativePath.startsWith(rule.prefix)) continue
    const base = relativePath.slice(rule.prefix.length)
    if (base.length === 0) continue
    if (!base.toLowerCase().endsWith(rule.extension)) continue
    return { rule, kind: rule.kind }
  }
  return null
}

function mapFsError(err: unknown): PathPolicyError {
  const code = (err as NodeJS.ErrnoException | undefined)?.code
  if (code === 'ENOENT' || code === 'ENOTDIR') {
    return new PathPolicyError('not_found')
  }
  return new PathPolicyError('vault_unavailable')
}

export function createPathPolicy(options: PathPolicyOptions): PathPolicy {
  const { vaultRoot, markdownMaxBytes, apkMaxBytes } = options
  const f = options.fsImpl ?? realFs

  return {
    async resolve(relativePath, expectedKind): Promise<ResolvedPath> {
      // ---- pure path validation, before any filesystem access ----
      if (typeof relativePath !== 'string' || relativePath.length === 0) {
        throw new PathPolicyError('invalid_input', 'path must be a non-empty string')
      }
      const rel = relativePath.replaceAll('\\', '/')
      if (rel.includes('\u0000')) {
        throw new PathPolicyError('invalid_input', 'path contains a NUL byte')
      }
      if (rel.startsWith('/') || /^[A-Za-z]:\//.test(rel)) {
        throw new PathPolicyError('invalid_input', 'absolute paths are not allowed')
      }
      const segments = rel.split('/')
      for (const seg of segments) {
        if (seg.length === 0) {
          throw new PathPolicyError('invalid_input', 'path contains an empty path segment')
        }
        if (seg === '.' || seg === '..') {
          throw new PathPolicyError('invalid_input', "path contains a '.' or '..' segment")
        }
        if (seg.startsWith('.')) {
          throw new PathPolicyError('invalid_input', 'path contains a hidden segment or file')
        }
        if (seg.toLowerCase() === 'node_modules') {
          throw new PathPolicyError('invalid_input', "path contains a 'node_modules' segment")
        }
        if (seg.toLowerCase().startsWith('_tmp')) {
          throw new PathPolicyError('invalid_input', "path contains a segment starting with '_tmp'")
        }
      }

      const rule = matchRule(rel)
      if (!rule) {
        throw new PathPolicyError('not_allowed')
      }
      if (rule.kind !== expectedKind) {
        throw new PathPolicyError('kind_mismatch')
      }

      // ---- filesystem validation ----
      let realVault: string
      try {
        realVault = await f.realpath(vaultRoot)
      } catch {
        throw new PathPolicyError('vault_unavailable')
      }

      // Reject symbolic links/junctions in *any* candidate segment, not only
      // the final one. A link escaping or pointing inside is both disallowed.
      let current = realVault
      for (const seg of segments) {
        current = path.join(current, seg)
        let st: fs.Stats
        try {
          st = await f.lstat(current)
        } catch (err) {
          throw mapFsError(err)
        }
        if (st.isSymbolicLink()) {
          throw new PathPolicyError('symlink')
        }
      }

      // Enforce the real candidate resolves under the real vault.
      const candidate = path.join(realVault, ...segments)
      let realCandidate: string
      try {
        realCandidate = await f.realpath(candidate)
      } catch (err) {
        throw mapFsError(err)
      }
      if (!isPathWithin(realVault, realCandidate)) {
        throw new PathPolicyError('outside_vault')
      }

      let st: fs.Stats
      try {
        st = await f.stat(realCandidate)
      } catch (err) {
        throw mapFsError(err)
      }
      if (!st.isFile()) {
        throw new PathPolicyError('not_file')
      }
      const limit = expectedKind === 'artifact' ? apkMaxBytes : markdownMaxBytes
      if (st.size > limit) {
        throw new PathPolicyError('too_large')
      }

      return {
        relativePath: rel,
        absolutePath: realCandidate,
        kind: expectedKind,
        size: st.size,
        stat: {
          size: st.size,
          mtimeMs: st.mtimeMs,
          ctimeMs: st.ctimeMs,
          mode: st.mode,
          dev: st.dev,
          ino: st.ino,
          isFile: true,
        },
      }
    },

    async open(relativePath, expectedKind): Promise<OpenedFile> {
      // Resolve first: this performs every policy check (allowlist, segments,
      // symlinks, containment, file, size) and returns the canonical path and
      // identity. The resolve→open window is then closed below.
      const resolved = await this.resolve(relativePath, expectedKind)

      // Close the TOCTOU window: re-check every segment for a newly created
      // symlink/junction before opening. A link escaping or pointing inside
      // is disallowed regardless of direction.
      let realVault: string
      try {
        realVault = await f.realpath(vaultRoot)
      } catch {
        throw new PathPolicyError('vault_unavailable')
      }
      const segments = resolved.relativePath.split('/')
      let current = realVault
      for (const seg of segments) {
        current = path.join(current, seg)
        let st: fs.Stats
        try {
          st = await f.lstat(current)
        } catch (err) {
          throw mapFsError(err)
        }
        if (st.isSymbolicLink()) {
          throw new PathPolicyError('symlink')
        }
      }

      // Open without following: O_NOFOLLOW on POSIX; on Windows the final
      // segment was just re-lstat'ed and the handle identity is verified
      // below, so a swap between lstat and open cannot escape unnoticed.
      const openFn = f.open ?? realFs.open!
      const flags = process.platform === 'win32' ? 'r' : fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW
      let handle: FsHandle
      try {
        handle = await openFn(resolved.absolutePath, flags)
      } catch (err) {
        const code = (err as NodeJS.ErrnoException | undefined)?.code
        if (code === 'ELOOP' || code === 'EMLINK') {
          throw new PathPolicyError('symlink')
        }
        throw mapFsError(err)
      }
      try {
        const st = await handle.stat()
        if (!st.isFile()) {
          throw new PathPolicyError('not_file')
        }
        if (st.dev !== resolved.stat.dev || st.ino !== resolved.stat.ino) {
          // The file at the path changed between resolve and open; never
          // serve a file we did not validate.
          throw new PathPolicyError('symlink', 'file changed between resolution and open')
        }
        return {
          relativePath: resolved.relativePath,
          kind: resolved.kind,
          size: st.size,
          handle,
          stat: {
            size: st.size,
            mtimeMs: st.mtimeMs,
            ctimeMs: st.ctimeMs,
            mode: st.mode,
            dev: st.dev,
            ino: st.ino,
            isFile: true,
          },
        }
      } catch (err) {
        try {
          await handle.close()
        } catch {
          /* best effort */
        }
        throw err
      }
    },
  }
}