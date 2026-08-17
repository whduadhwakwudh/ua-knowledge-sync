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
 * timestamp — never a device token, hash, PID or any secret.
 *
 * Staleness is anchored to the *waiter's* first observation (`firstSeenAt`),
 * not to the lock's own creation time: a live holder whose critical section
 * is long is given the full stale window from when a waiter first noticed the
 * lock, so a slow-but-alive writer is never stolen from. Only a lock that has
 * stayed unclaimed for the whole window from the waiter's perspective is
 * recovered. Recovery is atomic: the waiter renames the lock file to a
 * private tombstone path, and only the winner of that rename may reclaim, so
 * two waiters can never unlink each other's fresh lock.
 */
const LOCK_FILE_SUFFIX = '.lock'
const LOCK_TOMBSTONE_SUFFIX = '.lock.reap'
const DEFAULT_LOCK_STALE_MS = 30_000
const DEFAULT_LOCK_WAIT_MS = 60_000
const DEFAULT_LOCK_RETRY_MS = 25
const DEFAULT_VERIFY_LOCK_WAIT_MS = 2_000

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

export type LockOptions = {
  /** Injectable clock; defaults to Date.now. */
  now?: () => number
  /** Stale window measured from the waiter's first observation. */
  staleMs?: number
  /** Hard wait limit for mutations. */
  waitMs?: number
  /** Poll interval between attempts. */
  retryMs?: number
  /** Short wait limit for verify()'s advisory lastUsedAt update. */
  verifyWaitMs?: number
}

export type TokenStoreOptions = {
  /** JSON store path, always under the service runtime path — never the vault. */
  filePath: string
  fsImpl?: StoreFs
  /** Injectable constant-time comparison; defaults to crypto.timingSafeEqual. */
  compareFn?: (a: Buffer, b: Buffer) => boolean
  /** Advisory cross-process lock tuning (tests inject a fast clock). */
  lock?: LockOptions
}

export function createTokenStore(options: TokenStoreOptions): TokenStore {
  const { filePath } = options
  const fsApi = options.fsImpl ?? realStoreFs
  const compare = options.compareFn ?? timingSafeEqual
  const lockOpts = options.lock ?? {}
  const now = lockOpts.now ?? Date.now
  const staleMs = lockOpts.staleMs ?? DEFAULT_LOCK_STALE_MS
  const waitMs = lockOpts.waitMs ?? DEFAULT_LOCK_WAIT_MS
  const retryMs = lockOpts.retryMs ?? DEFAULT_LOCK_RETRY_MS
  const verifyWaitMs = lockOpts.verifyWaitMs ?? DEFAULT_VERIFY_LOCK_WAIT_MS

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
   * True when the lock file may be reclaimed. Staleness is anchored to the
   * waiter's first observation (`firstSeenAt`), never to the lock's own
   * creation time: a live holder that is still inside its critical section is
   * given the full stale window from when this waiter first noticed the lock,
   * so a slow-but-alive writer is never stolen from. Only a lock that has
   * stayed unclaimed for the whole window from the waiter's perspective is
   * recovered, so PID reuse can never prolong a dead lock either.
   */
  function isStaleLock(firstSeenAt: number): boolean {
    return now() - firstSeenAt > staleMs
  }

  /**
   * Take the cross-process advisory lock. The lock file is created with
   * O_EXCL; on collision the holder is given the stale window to finish, then
   * the lock is recovered *atomically*: the waiter renames the lock file to a
   * unique tombstone, and only the winner of that rename proceeds to reclaim,
   * so two waiters can never unlink each other's fresh lock. Returns a
   * best-effort release that only unlinks the lock while it still belongs to
   * this holder.
   */
  async function acquireLock(waitBudgetMs: number): Promise<() => Promise<void>> {
    const holder = randomUUID()
    const tombstone = lockPath + LOCK_TOMBSTONE_SUFFIX + '.' + holder
    try {
      await fsApi.mkdir(storeDir, { recursive: true })
    } catch {
      throw new TokenStoreError('store_write_failed', 'unable to create token store directory')
    }
    const deadline = now() + waitBudgetMs
    let firstSeenAt: number | null = null
    for (;;) {
      try {
        const fh = await fsApi.open(lockPath, 'wx', 0o600)
        try {
          await fh.writeFile(JSON.stringify({ holder, createdAt: new Date(now()).toISOString() }), 'utf8')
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
        firstSeenAt ??= now()
        if (isStaleLock(firstSeenAt)) {
          // Atomic claim: only the rename winner may reclaim. If the lock is
          // gone already (winner released or another waiter claimed), retry.
          // On Windows a rename can transiently fail with EPERM/EACCES/EBUSY
          // while another process holds the file open; those are retried like
          // any other lock contention and only a real failure aborts.
          try {
            await fsApi.rename(lockPath, tombstone)
            await fsApi.unlink(tombstone).catch(() => {})
            continue
          } catch (reclaimErr) {
            const reclaimCode = (reclaimErr as NodeJS.ErrnoException | undefined)?.code
            if (reclaimCode === 'ENOENT') continue
            if (reclaimCode === 'EPERM' || reclaimCode === 'EACCES' || reclaimCode === 'EBUSY') {
              if (now() >= deadline) {
                throw new TokenStoreError('store_write_failed', 'token store is locked by another process')
              }
              await sleep(retryMs)
              continue
            }
            throw new TokenStoreError('store_write_failed', 'unable to reclaim the token store write lock')
          }
        }
        if (now() >= deadline) {
          throw new TokenStoreError('store_write_failed', 'token store is locked by another process')
        }
        await sleep(retryMs)
      }
    }
  }

  async function withLock<T>(task: () => Promise<T>): Promise<T> {
    const release = await acquireLock(waitMs)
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
        // Verify takes the advisory lock with a short budget only for its
        // advisory lastUsedAt update. In a read-only environment (or when a
        // slow writer holds the lock) the lock is skipped entirely and
        // verification still succeeds read-only; auth never depends on write
        // access or on the lock.
        let release: (() => Promise<void>) | null = null
        try {
          release = await acquireLock(verifyWaitMs)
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
      // Pure read: no write lock needed. Persists are atomic renames, so a
      // reader always sees either the complete previous or the complete new
      // state, never a partial write.
      return enqueue(async () => {
        const state = await readState()
        return state.devices.map(sanitize)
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