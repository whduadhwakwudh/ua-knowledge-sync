import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

/** Plaintext device tokens are exactly 32 random bytes, base64url, prefixed. */
export const TOKEN_PREFIX = 'uak_'
export const TOKEN_PLAINTEXT_RE = /^uak_[A-Za-z0-9_-]{43}$/
const TOKEN_BYTES = 32
const TOKEN_HASH_RE = /^[0-9a-f]{64}$/
const CURRENT_SCHEMA_VERSION = 1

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
  async function persist(state: PersistedState): Promise<void> {
    const dir = path.dirname(filePath)
    try {
      await fsApi.mkdir(dir, { recursive: true })
    } catch {
      throw new TokenStoreError('store_write_failed', 'unable to create token store directory')
    }
    const tmp = path.join(dir, `.${path.basename(filePath)}.${process.pid}.${tmpSeq++}.tmp`)
    let fh: TempFile | null = null
    try {
      fh = await fsApi.open(tmp, 'wx', 0o600)
      await fh.writeFile(JSON.stringify(state, null, 2), 'utf8')
      await fh.sync()
      await fh.close()
      fh = null
      await fsApi.rename(tmp, filePath)
    } catch {
      if (fh) {
        try {
          await fh.close()
        } catch {
          /* best effort */
        }
      }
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
        const state = await readState()
        state.devices.push(record)
        await persist(state)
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
        await persist(state)
        return sanitize({ ...matched, lastUsedAt })
      })
    },

    async list() {
      return enqueue(async () => {
        const state = await readState()
        return state.devices.map(sanitize)
      })
    },

    async revoke(id) {
      return enqueue(async () => {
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
    },
  }
}