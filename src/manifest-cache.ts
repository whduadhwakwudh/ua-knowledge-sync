import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import type { Manifest } from './manifest.js'
import { walkVaultFiles } from './manifest.js'

/**
 * Short-TTL, fingerprint-keyed manifest cache (post-deployment optimization).
 *
 * `buildManifest` re-walks the vault and re-hashes every file on each call,
 * which is O(vault size) per request. For a read-mostly knowledge base this
 * is needless: when no file changed, the manifest (and its revision) is
 * identical. This module computes a cheap directory fingerprint — sorted
 * allowlisted relative paths plus each file's size and mtime — and reuses the
 * previously built manifest while the fingerprint is unchanged and the cache
 * is younger than TTL. Any real change (add/remove/edit) changes size or
 * mtime and therefore the fingerprint, so a stale manifest can never be
 * served beyond the TTL window even if the filesystem clock misbehaves.
 *
 * The underlying `buildManifest` stays pure and correct; this is only a
 * memoization layer.
 */

export type CachedManifestBuilder = {
  /** Returns the current manifest, possibly from cache. */
  build(): Promise<Manifest>
  /** Drops the cached entry (tests / forced refresh). */
  invalidate(): void
}

export const DEFAULT_MANIFEST_CACHE_TTL_MS = 5_000

export type ManifestCacheOptions = {
  vaultRoot: string
  markdownMaxBytes: number
  apkMaxBytes: number
  ttlMs?: number
  now?: () => number
}

/**
 * Matches the manifest builder's candidate filter (manifest.ts `kindFor` +
 * allowlist prefixes): only `wiki/**\/*.md`, `outputs/**\/*.md`,
 * `outputs/**\/*.apk`, `raw/**\/*.md` become manifest entries, so only those
 * files belong in the fingerprint. Files under books/ or other
 * non-allowlisted directories never affect the manifest and must not
 * invalidate the cache.
 */
function isManifestCandidate(relativePath: string): boolean {
  if (!/^(wiki|outputs|raw)\//.test(relativePath)) return false
  const lower = relativePath.toLowerCase()
  return lower.endsWith('.md') || lower.endsWith('.apk')
}

/**
 * Directory fingerprint: SHA-256 over the sorted `relativePath:size:mtimeMs`
 * lines of every manifest candidate file. Cheap (readdir + stat only — no
 * file contents are read) and complete for change detection: any content
 * edit updates mtime (and usually size); add/remove changes the file set.
 */
export async function computeVaultFingerprint(vaultRoot: string): Promise<string> {
  const files = await walkVaultFiles(vaultRoot)
  const lines: string[] = []
  for (const relativePath of files) {
    if (!isManifestCandidate(relativePath)) continue
    let st: fs.Stats
    try {
      st = await fs.promises.stat(path.join(vaultRoot, ...relativePath.split('/')))
    } catch {
      // A file that disappeared between walk and stat is a change; encode it
      // as an impossible line so the fingerprint differs from any prior one.
      lines.push(`${relativePath}:missing`)
      continue
    }
    lines.push(`${relativePath}:${st.size}:${st.mtimeMs}`)
  }
  lines.sort()
  return crypto.createHash('sha256').update(lines.join('\n'), 'utf8').digest('hex')
}

export function createCachedManifestBuilder<T extends ManifestCacheOptions>(
  config: T,
  buildManifestImpl: (c: T) => Promise<Manifest>,
): CachedManifestBuilder {
  const ttlMs = config.ttlMs ?? DEFAULT_MANIFEST_CACHE_TTL_MS
  const now = config.now ?? Date.now
  let cachedFingerprint: string | null = null
  let cachedManifest: Manifest | null = null
  let cachedAt = 0

  return {
    async build() {
      const fingerprint = await computeVaultFingerprint(config.vaultRoot)
      const age = now() - cachedAt
      if (cachedManifest !== null && cachedFingerprint === fingerprint && age >= 0 && age < ttlMs) {
        return cachedManifest
      }
      const manifest = await buildManifestImpl(config)
      cachedFingerprint = fingerprint
      cachedManifest = manifest
      cachedAt = now()
      return manifest
    },
    invalidate() {
      cachedFingerprint = null
      cachedManifest = null
      cachedAt = 0
    },
  }
}
