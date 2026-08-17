import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

/** Plaintext device tokens are exactly 32 random bytes, base64url, prefixed. */
export const TOKEN_PREFIX = 'uak_'
export const TOKEN_PLAINTEXT_RE = /^uak_[A-Za-z0-9_-]{43}$/
const TOKEN_BYTES = 32
const TOKEN_HASH_RE = /^[0-9a-f]{64}$/
const CURRENT_SCHEMA_VERSION = 1

/**
 * Cross-process advisory lock parameters. The lock file lives next to the
 * store (`<storePath>.lock`) and carries only a random holder id and a
 * timestamp — never a device token, hash, PID or any secret. Staleness is
 * decided by age alone, so PID reuse can never make a dead lock look alive.
 */
const LOCK_FILE_SUFFIX = '.lock'
const LOCK_STALE_MS = 10_000
const LOCK_RETRY_MS = 10
const LOCK_WAIT_MS = 20_000

export type TokenStoreErrorCode = 'invalid_label' | 'corrupt_store' | 'store_write_failed'

export class TokenStoreError extends Error {
  readonly code: TokenStoreErrorCode

  constructor(code: TokenStoreErrorCode, message: string) {
    super(message)
    this.name = 'TokenStoreError'
    this.code = code
  }
}

export type DeviceRecord = {
  id: string
  label: string
  tokenHash: string
  createdAt: string
  lastUsedAt: string | null
  revokedAt: string | null
}

export type SanitizedDevice = {
  id: string
  label: string
  createdAt: string
  lastUsedAt: string | null
  revokedAt: string | null
  status: 'active' | 'revoked'
}

export type RevokeOutcome =
  | { status: 'revoked'; alreadyRevoked: boolean; device: SanitizedDevice }
  | { status: 'not_found' }

export interface TokenStore {
  createDevice(label: string): Promise<{ plaintext: string; device: SanitizedDevice }>
  verify(candidate: string): Promise<SanitizedDevice | null>
  list(): Promise<SanitizedDevice[]>
  revoke(id: string): Promise<RevokeOutcome>
}

type PersistedState = { schemaVersion: number; devices: DeviceRecord[] }

/** Minimal filesystem surface, injectable for tests. */
export interface TempFile {
  writeFile(data: string, encoding?: BufferEncoding): Promise<unknown>
  sync(): Promise<unknown>
  close(): Promise<unknown>
}

export interface StoreFs {
  mkdir(p: string, options?: { recursive?: boolean }): Promise<unknown>
  readFile(p: string, encoding: BufferEncoding): Promise<string>
  open(p: string, flags: string, mode?: number): Promise<TempFile>
  rename(from: string, to: string): Promise<unknown>
  unlink(p: string): Promise<unknown>
}

const realStoreFs: StoreFs = {
  mkdir: (p, o) => fs.promises.mkdir(p, o),
  readFile: (p, e) => fs.promises.readFile(p, e),
  open: async (p, flags, mode) => {
    const fh = await fs.promises.open(p, flags, mode)
    return { writeFile: (d, e) => fh.writeFile(d, e), sync: () => fh.sync(), close: () => fh.close() }
  },
  rename: (a, b) => fs.promises.rename(a, b),
  unlink: (p) => fs.promises.unlink(p),
}

function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex')
}

function sha256(input: string): Buffer {
  return createHash('sha256').update(input, 'utf8').digest()
}

function nowIso(): string {
  return new Date().toISOString()
}

function sanitize(record: DeviceRecord): SanitizedDevice {
  return {
    id: record.id,
    label: record.label,
    createdAt: record.createdAt,
    lastUsedAt: record.lastUsedAt,
    revokedAt: record.revokedAt,
    status: record.revokedAt ? 'revoked' : 'active',
  }
}

function isRecord(value: unknown): value is DeviceRecord {
  if (typeof value !== 'object' || value === null) return false
  const r = value as Record<string, unknown>
  return (
    typeof r.id === 'string' &&
    r.id.length > 0 &&
    typeof r.label === 'string' &&
    typeof r.tokenHash === 'string' &&
    TOKEN_HASH_RE.test(r.tokenHash) &&
    typeof r.createdAt === 'string' &&
    (r.lastUsedAt === null || typeof r.lastUsedAt === 'string') &&
    (r.revokedAt === null || typeof r.revokedAt === 'string')
  )
}

function validateState(parsed: unknown): PersistedState {
  if (
    typeof parsed === 'object' &&
    parsed !== null &&
    (parsed as Record<string, unknown>).schemaVersion === CURRENT_SCHEMA_VERSION &&
    Array.isArray((parsed as Record<string, unknown>).devices) &&
    ((parsed as Record<string, unknown>).devices as unknown[]).every(isRecord)
  ) {
    return parsed as unknown as PersistedState
  }
  throw new TokenStoreError('corrupt_store', 'device token store is corrupt or has an unsupported schema')
}

export type TokenStoreOptions = {
  /** JSON store path, always under the service runtime path — never the vault. */
  filePath: string
  fsImpl?: StoreFs
  /** Injectable constant-time comparison; defaults to crypto.timingSafeEqual. */
  compareFn?: (a: Buffer, b: Buffer) => boolean
}

export function createTokenStore(options: TokenStoreOptions): TokenStore {
  const { filePath } = options
  const fsApi = options.fsImpl ?? realStoreFs
  const compare = options.compareFn ?? timingSafeEqual

  // Serialize all read-modify-write mutations within this process so that
  // concurrent create/revoke/verify cannot lose records.
  let queue: Promise<unknown> = Promise.resolve()
  function enqueue<T>(task: () => Promise<T>): Promise<T> {
    const run = queue.then(task, task)
    queue = run.then(
      () => undefined,
      () => undefined,
    )
    return run
  }

  const lockPath = filePath + LOCK_FILE_SUFFIX
  const storeDir = path.dirname(filePath)

  function sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms))
  }

  function parseLockContent(raw: string): { holder: string; createdAt: number } | null {
    try {
      const parsed = JSON.parse(raw) as { holder?: unknown; createdAt?: unknown }
      if (typeof parsed.holder !== 'string' || typeof parsed.createdAt !== 'string') return null
      const createdAt = Date.parse(parsed.createdAt)
      if (!Number.isFinite(createdAt)) return null
      return { holder: parsed.holder, createdAt }
    } catch {
      return null
    }
  }

  /**
   * True when the lock file may be reclaimed. A parseable timestamp older than
   * the stale window means the holder crashed or hung. An unparseable lock is
   * either a half-written fresh lock or garbage from a crashed writer; it is
   * only considered stale once it has stayed unreadable for the full window,
   * so a writer that is mid-create is never stolen from.
   */
  async function isStaleLock(firstSeenAt: number): Promise<boolean> {
    let raw: string
    try {
      raw = await fsApi.readFile(lockPath, 'utf8')
    } catch {
      return false
    }
    const parsed = parseLockContent(raw)
    const reference = parsed ? parsed.createdAt : firstSeenAt
    return Date.now() - reference > LOCK_STALE_MS
  }

  /**
   * Take the cross-process advisory lock. The lock file is created with
   * O_EXCL; on collision the holder is given the stale window to finish, then
   * the lock is recovered. No PID is stored or probed, so PID reuse cannot
   * prolong a dead lock. Returns a best-effort release that only unlinks the
   * lock while it still belongs to this holder (avoids un-linking a lock
   * stolen and re-created after a very long stall).
   */
  async function acquireLock(): Promise<() => Promise<void>> {
    const holder = randomUUID()
    try {
      await fsApi.mkdir(storeDir, { recursive: true })
    } catch {
      throw new TokenStoreError('store_write_failed', 'unable to create token store directory')
    }
    const deadline = Date.now() + LOCK_WAIT_MS
    let firstSeenAt: number | null = null
    for (;;) {
      try {
        const fh = await fsApi.open(lockPath, 'wx', 0o600)
        try {
          await fh.writeFile(JSON.stringify({ holder, createdAt: new Date().toISOString() }), 'utf8')
          await fh.sync()
        } finally {
          await fh.close()
        }
        return async () => {
          try {
            const mine = parseLockContent(await fsApi.readFile(lockPath, 'utf8'))
            if (mine?.holder === holder) {
              await fsApi.unlink(lockPath)
            }
          } catch {
            // Best effort: a leftover is reclaimed via staleness.
          }
        }
      } catch (err) {
        const code = (err as NodeJS.ErrnoException | undefined)?.code
        if (code !== 'EEXIST') {
          throw new TokenStoreError('store_write_failed', 'unable to take the token store write lock')
        }
        firstSeenAt ??= Date.now()
        if (await isStaleLock(firstSeenAt)) {
          try {
            await fsApi.unlink(lockPath)
          } catch {
            // Raced with the holder releasing; the next attempt decides.
          }
          continue
        }
        if (Date.now() >= deadline) {
          throw new TokenStoreError('store_write_failed', 'token store is locked by another process')
        }
        await sleep(LOCK_RETRY_MS)
      }
    }
  }

  async function withLock<T>(task: () => Promise<T>): Promise<T> {
    const release = await acquireLock()
    try {
      return await task()
    } finally {
      await release()
    }
  }

  async function readState(): Promise<PersistedState> {
    let raw: string
    try {
      raw = await fsApi.readFile(filePath, 'utf8')
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code
      if (code === 'ENOENT') {
        return { schemaVersion: CURRENT_SCHEMA_VERSION, devices: [] }
      }
      throw new TokenStoreError('corrupt_store', 'device token store is not readable')
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(raw)
    } catch {
      throw new TokenStoreError('corrupt_store', 'device token store is corrupt')
    }
    return validateState(parsed)
  }

  let tmpSeq = 0
  function nextTmpPath(): string {
    return path.join(storeDir, `.${path.basename(filePath)}.${process.pid}.${tmpSeq++}.tmp`)
  }

  /**
   * Best-effort directory fsync after the rename, so the rename itself (and
   * the store slot it replaces) survive a crash. Filesystems that cannot
   * fsync a directory handle — opening a directory on Windows typically fails
   * with EISDIR — are ignored; durability must never turn a successful write
   * into a failure.
   */
  async function syncStoreDir(): Promise<void> {
    let fh: TempFile | null = null
    try {
      fh = await fsApi.open(storeDir, 'r')
      await fh.sync()
    } catch {
      /* unsupported or denied: best-effort only */
    } finally {
      if (fh) {
        try {
          await fh.close()
        } catch {
          /* best effort */
        }
      }
    }
  }

  async function safeClose(handle: TempFile | null): Promise<void> {
    if (handle === null) return
    try {
      await handle.close()
    } catch {
      /* best effort */
    }
  }

  async function persist(state: PersistedState): Promise<void> {
    try {
      await fsApi.mkdir(storeDir, { recursive: true })
    } catch {
      throw new TokenStoreError('store_write_failed', 'unable to create token store directory')
    }
    let fh: TempFile | null = null
    let tmp = nextTmpPath()
    try {
      try {
        fh = await fsApi.open(tmp, 'wx', 0o600)
      } catch (err) {
        // EEXIST means a crashed writer left a stale `.<name>.<pid>.<seq>.tmp`
        // behind (the advisory lock guarantees no live writer can race us).
        // Unlink the stale file and retry once with a fresh sequence number so
        // a single leftover can never wedge the store.
        const code = (err as NodeJS.ErrnoException | undefined)?.code
        if (code !== 'EEXIST') throw err
        try {
          await fsApi.unlink(tmp)
        } catch {
          /* best effort */
        }
        tmp = nextTmpPath()
        fh = await fsApi.open(tmp, 'wx', 0o600)
      }
      await fh.writeFile(JSON.stringify(state, null, 2), 'utf8')
      await fh.sync()
      await fh.close()
      fh = null
      await fsApi.rename(tmp, filePath)
      await syncStoreDir()
    } catch {
      // Close via a parameterized helper: TS 7 control-flow narrows `fh` to
      // never inside this nested catch, and the close path must not depend on
      // that inference. The helper also makes the cleanup single-source.
      await safeClose(fh)
      fh = null
      try {
        await fsApi.unlink(tmp)
      } catch {
        /* best effort */
      }
      throw new TokenStoreError('store_write_failed', 'failed to persist device token store')
    }
  }

  return {
    async createDevice(label) {
      const trimmed = typeof label === 'string' ? label.trim() : ''
      if (trimmed.length === 0) {
        throw new TokenStoreError('invalid_label', 'device label must be a non-empty string')
      }
      // Reject control characters (C0 + C1) so a label can never corrupt a
      // plain-text table or inject terminal escape sequences. The label shown
      // in `token list` is otherwise rendered raw in the plain output.
      if (/[\u0000-\u001f\u007f-\u009f]/.test(trimmed)) {
        throw new TokenStoreError('invalid_label', 'device label must not contain control characters')
      }
      const plaintext = TOKEN_PREFIX + randomBytes(TOKEN_BYTES).toString('base64url')
      const tokenHash = sha256Hex(plaintext)
      const record: DeviceRecord = {
        id: randomUUID(),
        label: trimmed,
        tokenHash,
        createdAt: nowIso(),
        lastUsedAt: null,
        revokedAt: null,
      }
      await enqueue(async () => {
        await withLock(async () => {
          const state = await readState()
          state.devices.push(record)
          await persist(state)
        })
      })
      return { plaintext, device: sanitize(record) }
    },

    async verify(candidate) {
      if (typeof candidate !== 'string') return null
      // Hash the candidate once and compare against EVERY stored record. The
      // comparison count must not depend on whether or where a match occurs,
      // so an observer cannot learn a record's position from timing. The
      // matched record is retained and only persisted after the full loop.
      const candidateHash = sha256(candidate)
      return enqueue(async () => {
        // Acquiring the lock requires write access to the store directory. In
        // a read-only environment (e.g. a mounted read-only store) the lock
        // cannot be created; verification still succeeds read-only. If the
        // store is read-only, no other writer can mutate it anyway, so a
        // lock-free verification cannot race a revocation.
        let release: (() => Promise<void>) | null = null
        try {
          release = await acquireLock()
        } catch {
          release = null
        }
        try {
          const state = await readState()
          let matched: DeviceRecord | null = null
          for (const record of state.devices) {
            const stored = Buffer.from(record.tokenHash, 'hex')
            // Shape validation guarantees 32-byte stored hashes, so this guard
            // never skips a compare for any record of a readable store.
            if (stored.length === TOKEN_BYTES && compare(stored, candidateHash) && matched === null) {
              matched = record
            }
          }
          if (matched === null || matched.revokedAt) return null
          const lastUsedAt = nowIso()
          matched.lastUsedAt = lastUsedAt
          // Best-effort: auth must never depend on write access. A store
          // write fault (read-only file, transient lock, disk error) leaves
          // lastUsedAt stale locally but still authenticates the device.
          if (release) {
            try {
              await persist(state)
            } catch {
              /* lastUsedAt update is advisory only */
            }
          }
          return sanitize({ ...matched, lastUsedAt })
        } finally {
          if (release) {
            await release()
          }
        }
      })
    },

    async list() {
      return enqueue(async () => {
        return withLock(async () => {
          const state = await readState()
          return state.devices.map(sanitize)
        })
      })
    },

    async revoke(id) {
      return enqueue(async () => {
        return withLock(async () => {
          const state = await readState()
          const record = state.devices.find((d) => d.id === id)
          if (!record) return { status: 'not_found' as const }
          if (record.revokedAt) {
            return { status: 'revoked' as const, alreadyRevoked: true, device: sanitize(record) }
          }
          record.revokedAt = nowIso()
          await persist(state)
          return { status: 'revoked' as const, alreadyRevoked: false, device: sanitize(record) }
        })
      })
    },
  }
}