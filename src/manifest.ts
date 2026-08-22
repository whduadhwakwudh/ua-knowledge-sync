import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import matter from 'gray-matter'
import { createPathPolicy, PathPolicyError } from './path-policy.js'
import type { AllowedKind } from './path-policy.js'
import type { AppConfig } from './app.js'

/** Fixed by the Android client contract — do not change. */
export const MANIFEST_SCHEMA_VERSION = 1

export type ManifestKind = 'document' | 'artifact'

export type ManifestMime =
  | 'text/markdown; charset=utf-8'
  | 'application/vnd.android.package-archive'

export type ManifestEntry = {
  /** base64url SHA-256 of the normalized relative path, exactly 43 chars. */
  id: string
  /** Allowlisted normalized path with '/', original case preserved. */
  relativePath: string
  kind: ManifestKind
  mime: ManifestMime
  /** Non-negative byte size. */
  size: number
  /** ISO 8601 datetime of the file mtime (Z, ms precision). */
  mtime: string
  /** Lowercase 64-hex SHA-256 of the file content. */
  sha256: string
  /** Non-empty display title. */
  title: string
}

export type Manifest = {
  schemaVersion: 1
  /** Generation time, ISO 8601; excluded from the revision hash. */
  generatedAt: string
  /** Lowercase 64-hex SHA-256 of the stable JSON of sorted entries. */
  revision: string
  entries: ManifestEntry[]
}

const MIME_BY_KIND: Record<ManifestKind, ManifestMime> = {
  document: 'text/markdown; charset=utf-8',
  artifact: 'application/vnd.android.package-archive',
}

function sha256Hex(input: Buffer | string): string {
  return crypto.createHash('sha256').update(input).digest('hex')
}

/** Stable revision for a sorted manifest-entry projection. */
function revisionForEntries(entries: readonly ManifestEntry[]): string {
  const stableJson = JSON.stringify(
    entries.map((e) => ({
      id: e.id,
      relativePath: e.relativePath,
      kind: e.kind,
      mime: e.mime,
      size: e.size,
      mtime: e.mtime,
      sha256: e.sha256,
      title: e.title,
    })),
  )
  return sha256Hex(stableJson)
}

/**
 * Build a contract-valid manifest projection with its own revision. This lets
 * the API keep old clients on their historical path scope while newer clients
 * opt into the complete vault hierarchy without creating an upgrade deadlock.
 */
export function projectManifest(manifest: Manifest, keep: (entry: ManifestEntry) => boolean): Manifest {
  const entries = manifest.entries.filter(keep)
  return {
    schemaVersion: MANIFEST_SCHEMA_VERSION,
    generatedAt: manifest.generatedAt,
    revision: revisionForEntries(entries),
    entries,
  }
}

/**
 * Entry id: base64url (unpadded) SHA-256 of the normalized relative path —
 * 32 bytes → exactly 43 chars. Independently reproducible by the client.
 */
function entryId(relativePath: string): string {
  return crypto.createHash('sha256').update(relativePath, 'utf8').digest('base64url')
}

const H1_RE = /^#[ \t]+(.+?)[ \t]*$/m

function basenameWithoutExtension(relativePath: string): string {
  return path.posix.basename(relativePath).replace(/\.[^.]+$/, '')
}

/**
 * Title priority: frontmatter `title` → first H1 → basename without
 * extension. Markdown-only logic; APKs never enter this function.
 */
function titleForMarkdown(content: Buffer, relativePath: string): string {
  const text = content.toString('utf8')
  let body = text
  let data: Record<string, unknown> = {}
  try {
    const parsed = matter(text)
    body = parsed.content
    data = parsed.data ?? {}
  } catch {
    // Malformed frontmatter: fall through to heading/basename heuristics.
  }
  const fmTitle = typeof data.title === 'string' ? data.title.trim() : ''
  if (fmTitle.length > 0) return fmTitle
  const h1 = H1_RE.exec(body)
  const heading = h1?.[1]?.trim()
  if (heading && heading.length > 0) return heading
  return basenameWithoutExtension(relativePath)
}

/**
 * Directories that can never produce servable entries (the policy rejects
 * every component under them, so skipping them keeps the walk lean without
 * changing the result): hidden segments, `node_modules`, `_tmp*`.
 */
function isSkippableDir(name: string): boolean {
  if (name.startsWith('.')) return true
  const lower = name.toLowerCase()
  return lower === 'node_modules' || lower.startsWith('_tmp')
}

export async function walkVaultFiles(vaultRoot: string): Promise<string[]> {
  const files: string[] = []
  async function walk(absDir: string, relDir: string): Promise<void> {
    let entries: fs.Dirent[]
    try {
      entries = await fs.promises.readdir(absDir, { withFileTypes: true })
    } catch {
      // Unreadable subtree: it is simply not part of the servable vault.
      return
    }
    for (const ent of entries) {
      // Symlinks are rejected by the policy; never follow them while walking.
      if (ent.isSymbolicLink()) continue
      const abs = path.join(absDir, ent.name)
      const rel = relDir.length === 0 ? ent.name : `${relDir}/${ent.name}`
      if (ent.isDirectory()) {
        if (isSkippableDir(ent.name)) continue
        await walk(abs, rel)
      } else if (ent.isFile()) {
        files.push(rel)
      }
    }
  }
  await walk(vaultRoot, '')
  return files
}

function kindFor(relativePath: string): AllowedKind | null {
  const lower = relativePath.toLowerCase()
  if (lower.endsWith('.md')) return 'document'
  if (lower.endsWith('.apk')) return 'artifact'
  return null
}

/**
 * Survey the vault and build the manifest. Every candidate path must pass the
 * path-policy allowlist/validation (`policy.resolve`) before it becomes an
 * entry. All visible Markdown files (including root AGENTS.md and nested
 * books/docs/tasks content) are eligible; hidden segments, `_tmp*`, `.git`,
 * `node_modules`, symlinks and traversal remain excluded by construction.
 * Entries are sorted by relativePath; the revision hashes only the sorted
 * entries (never generatedAt); unchanged files yield the same revision.
 */
export async function buildManifest(config: AppConfig): Promise<Manifest> {
  const policy = createPathPolicy({
    vaultRoot: config.vaultRoot,
    markdownMaxBytes: config.markdownMaxBytes,
    apkMaxBytes: config.apkMaxBytes,
  })

  const entries: ManifestEntry[] = []
  for (const relativePath of await walkVaultFiles(config.vaultRoot)) {
    const kind = kindFor(relativePath)
    if (!kind) continue
    let resolved
    try {
      resolved = await policy.resolve(relativePath, kind)
    } catch (err) {
      // PathPolicyError = not allowlisted / invalid / symlink / missing /
      // too large: skip. Anything else is a real failure.
      if (err instanceof PathPolicyError) continue
      throw err
    }
    if (resolved.kind !== kind) continue

    const content = await fs.promises.readFile(resolved.absolutePath)
    // Safety invariant from the manifest contract: serialized entries must
    // never contain an absolute path or a drive letter.
    if (/^[A-Za-z]:[\\/]/.test(relativePath) || relativePath.startsWith('/') || relativePath.includes('\\')) {
      throw new Error(`manifest invariant violated: unsafe relative path ${JSON.stringify(relativePath)}`)
    }
    const entry: ManifestEntry = {
      id: entryId(relativePath),
      relativePath,
      kind,
      mime: MIME_BY_KIND[kind],
      size: resolved.stat.size,
      mtime: new Date(resolved.stat.mtimeMs).toISOString(),
      sha256: sha256Hex(content),
      title: kind === 'artifact' ? basenameWithoutExtension(relativePath) : titleForMarkdown(content, relativePath),
    }
    if (entry.id.length !== 43 || entry.title.length === 0) {
      throw new Error(`manifest invariant violated: malformed entry for ${JSON.stringify(relativePath)}`)
    }
    entries.push(entry)
  }

  entries.sort((a, b) => (a.relativePath < b.relativePath ? -1 : a.relativePath > b.relativePath ? 1 : 0))

  return {
    schemaVersion: MANIFEST_SCHEMA_VERSION,
    generatedAt: new Date().toISOString(),
    revision: revisionForEntries(entries),
    entries,
  }
}
