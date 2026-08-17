import type { Manifest, ManifestEntry } from './manifest.js'

/**
 * Read-only id → entry lookup over a manifest. Entries carry only relative
 * paths, so this surface never exposes absolute paths by construction. Routes
 * resolve ids exclusively through this index — never from client input.
 */
export interface ArtifactIndex {
  lookup(id: string): ManifestEntry | undefined
}

export function createArtifactIndex(manifest: Manifest): ArtifactIndex {
  const byId = new Map<string, ManifestEntry>()
  for (const entry of manifest.entries) {
    byId.set(entry.id, entry)
  }
  return {
    lookup: (id) => byId.get(id),
  }
}