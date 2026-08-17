import { describe, expect, it } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

/**
 * Static safety test for the deployment scripts of ua-knowledge-sync.
 *
 * Reads every `scripts/*.ps1` and `scripts/*.vbs` file plus `docs/*.md` and
 * enforces, WITHOUT executing anything, the deployment invariants:
 *
 *  - deployment scripts never mutate DSH-owned resources (8787 / 3080 /
 *    cloudflared / remote-gateway) — at most a comment may explain the
 *    isolation boundary; the read-only `dsh-regression.ps1` guard is exempt
 *    because it only READS DSH status;
 *  - every `schtasks` create/delete/query names exactly `UA Knowledge API`;
 *  - no write to the cloudflared config (`config.yml`);
 *  - install/uninstall/start-hidden/public-smoke/rollback contain the exact
 *    artifact names and env contract required by the runbook;
 *  - no valid-length device-token literal (`uak_` + 43-char body) appears in
 *    any script or doc.
 *
 * Deterministic and fast: only `fs` reads, no child processes.
 */

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(TEST_DIR, '..')
const SCRIPTS_DIR = path.join(ROOT, 'scripts')
const DOCS_DIR = path.join(ROOT, 'docs')

/**
 * Reads a project text file, decoding it regardless of encoding: WSH runs
 * .vbs through the system ANSI codepage unless the file is UTF-16 LE with a
 * BOM, so start-hidden.vbs is stored as UTF-16 LE + BOM (the vault path is
 * non-ASCII). UTF-8 files (ps1/md) are read as-is with a BOM stripped.
 */
function readProjectText(relative: string): string {
  const abs = path.join(ROOT, relative)
  const raw = fs.readFileSync(abs)
  // UTF-16 LE with BOM (FF FE).
  if (raw.length >= 2 && raw[0] === 0xff && raw[1] === 0xfe) {
    return raw.toString('utf16le').replace(/^\uFEFF/, '')
  }
  return raw.toString('utf8').replace(/^\uFEFF/, '')
}

/** Every script file in scripts/ (file name → content), BOM-stripped. */
function readAllScripts(): Record<string, string> {
  const files = fs
    .readdirSync(SCRIPTS_DIR)
    .filter((name) => /\.(ps1|vbs)$/i.test(name))
    .sort()
  const out: Record<string, string> = {}
  for (const name of files) {
    out[name] = readProjectText(path.posix.join('scripts', name))
  }
  return out
}

/** Every markdown file in docs/ (file name → content), BOM-stripped. */
function readAllDocs(): Record<string, string> {
  const files = fs.readdirSync(DOCS_DIR).filter((name) => name.endsWith('.md')).sort()
  const out: Record<string, string> = {}
  for (const name of files) {
    out[name] = readProjectText(path.posix.join('docs', name))
  }
  return out
}

/** The deployment scripts = everything except the read-only DSH guard. */
function deploymentScripts(scripts: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [name, content] of Object.entries(scripts)) {
    if (name === 'dsh-regression.ps1') continue
    out[name] = content
  }
  return out
}

/** True when a PowerShell line is a comment (`#` line comment or inside `<# #>`). */
function classifyPsLine(line: string, inBlock: boolean): { isComment: boolean; inBlock: boolean } {
  const trimmed = line.trim()
  if (trimmed.startsWith('<#')) {
    return { isComment: true, inBlock: !trimmed.includes('#>') }
  }
  if (inBlock) {
    return { isComment: true, inBlock: !trimmed.includes('#>') }
  }
  if (trimmed.startsWith('#')) {
    return { isComment: true, inBlock: false }
  }
  return { isComment: false, inBlock: false }
}

const DSH_RESOURCE_RE = /8787|3080|cloudflared|remote-gateway/i
const SCHTASKS_RE = /schtasks/i
const EXACT_TASK_NAME = 'UA Knowledge API'
const TOKEN_BODY_PATTERN = '[A-Za-z0-9_-]{43}'
// Constructed from fragments on purpose: the test file must itself never
// contain a full-length token literal that a naive substring scan could hit.
const VALID_TOKEN_RE = new RegExp('uak_' + TOKEN_BODY_PATTERN)

const EXPECTED_DEPLOYMENT_FILES = [
  'install-autostart.ps1',
  'public-smoke.ps1',
  'rollback.ps1',
  'start-hidden.vbs',
  'uninstall-autostart.ps1',
]

describe('deployment scripts (static safety)', () => {
  const scripts = readAllScripts()
  const deployed = deploymentScripts(scripts)

  it('ships all five deployment files next to the DSH guard', () => {
    for (const name of EXPECTED_DEPLOYMENT_FILES) {
      expect(deployed, `missing deployment file scripts/${name}`).toHaveProperty(name)
    }
    expect(scripts['dsh-regression.ps1']).toBeDefined()
  })

  it('never mutates DSH resources: 8787/3080/cloudflared/remote-gateway appear only in comments', () => {
    for (const [name, content] of Object.entries(deployed)) {
      const isVbs = name.endsWith('.vbs')
      let inBlockComment = false
      const lines = content.split(/\r?\n/)
      for (let i = 0; i < lines.length; i++) {
        const trimmed = lines[i].trim()
        let isComment = false
        if (isVbs) {
          isComment = trimmed.startsWith("'")
        } else {
          const classified = classifyPsLine(lines[i], inBlockComment)
          isComment = classified.isComment
          inBlockComment = classified.inBlock
        }
        if (!isComment) {
          expect(
            trimmed,
            `scripts/${name} line ${i + 1} references a DSH-owned resource outside a comment`,
          ).not.toMatch(DSH_RESOURCE_RE)
        }
      }
    }
  })

  it('never writes the cloudflared config (no config.yml / .cloudflared anywhere)', () => {
    for (const [name, content] of Object.entries(deployed)) {
      expect(content, `scripts/${name} must not reference config.yml`).not.toContain('config.yml')
      expect(content, `scripts/${name} must not reference .cloudflared`).not.toContain('.cloudflared')
    }
  })

  it('every schtasks create/delete/query names exactly the UA Knowledge API task', () => {
    for (const [name, content] of Object.entries(deployed)) {
      const lines = content.split(/\r?\n/)
      for (let i = 0; i < lines.length; i++) {
        if (SCHTASKS_RE.test(lines[i])) {
          expect(
            lines[i],
            `scripts/${name} line ${i + 1} runs schtasks for a task other than ${EXACT_TASK_NAME}`,
          ).toContain(EXACT_TASK_NAME)
        }
      }
    }
  })

  it('install-autostart.ps1 registers the exact task name and the hidden launcher path', () => {
    const content = deployed['install-autostart.ps1']
    expect(content).toContain(EXACT_TASK_NAME)
    expect(content).toContain('D:\\ua-knowledge-sync\\scripts\\start-hidden.vbs')
    expect(content).toMatch(/\/Create/i)
    expect(content).toMatch(/\/SC ONLOGON/i)
    expect(content).toMatch(/\/TN/i)
    expect(content).toMatch(/Force/)
  })

  it('uninstall-autostart.ps1 deletes exactly the UA Knowledge API task', () => {
    const content = deployed['uninstall-autostart.ps1']
    expect(content).toContain(EXACT_TASK_NAME)
    expect(content).toMatch(/\/Delete/i)
  })

  it('start-hidden.vbs launches the server hidden with the full runtime env and no token literal', () => {
    const content = deployed['start-hidden.vbs']
    expect(content).toContain('UA_VAULT_ROOT')
    expect(content).toContain('UA_TOKEN_STORE')
    expect(content).toContain('UA_BIND_HOST')
    expect(content).toContain('UA_PORT')
    expect(content).toContain('D:\\ua-knowledge-sync\\runtime\\devices.json')
    expect(content).toContain('127.0.0.1')
    expect(content).toContain('8790')
    // dist build entry: "node D:\ua-knowledge-sync\dist\server.js"
    expect(content).toContain('dist\\server.js')
    // Hidden launch mechanics: windowStyle 0 (or an equivalent marker).
    expect(content).toMatch(/windowStyle/i)
    expect(content).toMatch(/WINDOW_HIDDEN/i)
    // The VBS must carry no token-shaped literal at all — not even a prefix.
    expect(content).not.toContain('uak_')
  })

  it('start-hidden.vbs is stored as UTF-16 LE with BOM (WSH requirement for non-ASCII vault paths)', () => {
    const raw = fs.readFileSync(path.join(SCRIPTS_DIR, 'start-hidden.vbs'))
    expect(raw.length).toBeGreaterThanOrEqual(2)
    expect(raw[0]).toBe(0xff)
    expect(raw[1]).toBe(0xfe)
  })

  it('public-smoke.ps1 reads UA_DEVICE_TOKEN from the environment only and never prints it', () => {
    const content = deployed['public-smoke.ps1']
    expect(content).toContain('UA_DEVICE_TOKEN')
    expect(content).toContain('dsh-regression.ps1')
    // The smoke target origin must be parameterized with this default.
    expect(content).toContain('kb-api.ghhvn22.online')
    const outputStatement = /Write-|echo|Out-|Console|Format-/i
    const lines = content.split(/\r?\n/)
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].includes('UA_DEVICE_TOKEN')) {
        expect(
          lines[i],
          `scripts/public-smoke.ps1 line ${i + 1} prints or echoes the device token`,
        ).not.toMatch(outputStatement)
      }
    }
  })

  it('rollback.ps1 contains the port-8790 containment check and no DSH port references', () => {
    const content = deployed['rollback.ps1']
    expect(content).toContain('8790')
    expect(content).toContain('ua-knowledge-sync')
    expect(content).toContain('Win32_Process')
    expect(content).not.toContain('8787')
    expect(content).not.toContain('3080')
    expect(content).not.toContain('cloudflared')
  })

  it('contains no valid-length device token literal in scripts or docs', () => {
    const allTexts: Array<[string, string]> = [
      ...Object.entries(scripts),
      ...Object.entries(readAllDocs()),
    ]
    expect(allTexts.length).toBeGreaterThan(0)
    for (const [name, content] of allTexts) {
      expect(content, `valid-length token literal found in ${name}`).not.toMatch(VALID_TOKEN_RE)
    }
  })
})