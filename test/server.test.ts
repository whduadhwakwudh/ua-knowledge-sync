import { describe, expect, it } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { ConfigError, isLoopbackHost, loadConfig, validateBind } from '../src/config.js'
import { isMainEntry, main, reportStartupError, startServer } from '../src/server.js'
import type { AppConfig } from '../src/app.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const DSH_REGRESSION_SCRIPT = path.join(HERE, '..', 'scripts', 'dsh-regression.ps1')

const DEFAULT_HOST = '127.0.0.1'
const DEFAULT_PORT = 8790

const VALID_CONFIG: AppConfig = {
  vaultRoot: 'C:/vault',
  tokenStorePath: 'C:/runtime/devices.json',
  bindHost: DEFAULT_HOST,
  port: DEFAULT_PORT,
  markdownMaxBytes: 5 * 1024 * 1024,
  apkMaxBytes: 250 * 1024 * 1024,
}

function configErrorCode(fn: () => unknown): string {
  try {
    fn()
  } catch (err) {
    expect(err).toBeInstanceOf(ConfigError)
    return (err as ConfigError).code
  }
  throw new Error('expected a ConfigError to be thrown')
}

describe('loadConfig guard rails (server entry safety)', () => {
  it('defaults UA_BIND_HOST to exactly 127.0.0.1 and UA_PORT to exactly 8790', () => {
    const cfg = loadConfig({ UA_VAULT_ROOT: 'C:/vault' })
    expect(cfg.bindHost).toBe(DEFAULT_HOST)
    expect(cfg.port).toBe(DEFAULT_PORT)
  })

  it('honours explicit UA_* environment overrides', () => {
    const cfg = loadConfig({
      UA_VAULT_ROOT: 'C:/vault',
      UA_BIND_HOST: '::1',
      UA_PORT: '9001',
      UA_TOKEN_STORE: 'C:/runtime/devices.json',
      UA_MARKDOWN_MAX_BYTES: '1024',
      UA_APK_MAX_BYTES: '2048',
    })
    expect(cfg.bindHost).toBe('::1')
    expect(cfg.port).toBe(9001)
    expect(cfg.tokenStorePath).toBe('C:/runtime/devices.json')
    expect(cfg.markdownMaxBytes).toBe(1024)
    expect(cfg.apkMaxBytes).toBe(2048)
  })

  it('rejects a missing UA_VAULT_ROOT with code vault_root_required', () => {
    expect(configErrorCode(() => loadConfig({}))).toBe('vault_root_required')
  })

  it('rejects UA_PORT 8787 (DSH gateway) with code protected_port', () => {
    expect(configErrorCode(() => loadConfig({ UA_VAULT_ROOT: 'C:/vault', UA_PORT: '8787' }))).toBe('protected_port')
  })

  it('rejects UA_PORT 3080 (DSH web) with code protected_port', () => {
    expect(configErrorCode(() => loadConfig({ UA_VAULT_ROOT: 'C:/vault', UA_PORT: '3080' }))).toBe('protected_port')
  })

  it('rejects a token store path inside the vault root (absolute) with code token_store_inside_vault', () => {
    const code = configErrorCode(() =>
      loadConfig({ UA_VAULT_ROOT: 'C:/vault', UA_TOKEN_STORE: 'C:/vault/runtime/devices.json' }),
    )
    expect(code).toBe('token_store_inside_vault')
  })

  it('rejects a token store path inside the vault root (relative) with code token_store_inside_vault', () => {
    const code = configErrorCode(() =>
      loadConfig({ UA_VAULT_ROOT: './vault', UA_TOKEN_STORE: './vault/runtime/devices.json' }),
    )
    expect(code).toBe('token_store_inside_vault')
  })

  it('accepts a token store outside the vault root', () => {
    const cfg = loadConfig({ UA_VAULT_ROOT: 'C:/vault', UA_TOKEN_STORE: 'C:/runtime/devices.json' })
    expect(cfg.tokenStorePath).toBe('C:/runtime/devices.json')
  })

  it('accepts a token store on a sibling path that merely shares a prefix', () => {
    const cfg = loadConfig({ UA_VAULT_ROOT: 'C:/vault', UA_TOKEN_STORE: 'C:/vault-backup/devices.json' })
    expect(cfg.tokenStorePath).toBe('C:/vault-backup/devices.json')
  })

  it('accepts the default relative token store when the vault is an absolute path', () => {
    const cfg = loadConfig({ UA_VAULT_ROOT: 'C:/vault' })
    expect(cfg.tokenStorePath).toBe('./runtime/devices.json')
  })
})

describe('validateBind', () => {
  it('accepts loopback hosts on a normal port', () => {
    expect(() => validateBind(8790, '127.0.0.1')).not.toThrow()
    expect(() => validateBind(8790, '::1')).not.toThrow()
    expect(() => validateBind(8790, 'localhost')).not.toThrow()
  })

  it('rejects 8787 with code protected_port', () => {
    expect(configErrorCode(() => validateBind(8787, DEFAULT_HOST))).toBe('protected_port')
  })

  it('rejects 3080 with code protected_port', () => {
    expect(configErrorCode(() => validateBind(3080, DEFAULT_HOST))).toBe('protected_port')
  })

  it('allows 0.0.0.0 for LAN self-hosting but rejects other public binds', () => {
    expect(() => validateBind(8790, '0.0.0.0')).not.toThrow()
    expect(configErrorCode(() => validateBind(8790, '192.168.1.10'))).toBe('non_loopback_host')
    expect(configErrorCode(() => validateBind(8790, '2001:db8::1'))).toBe('non_loopback_host')
  })

  it('treats only literal loopback hosts as loopback', () => {
    expect(isLoopbackHost('127.0.0.1')).toBe(true)
    expect(isLoopbackHost('::1')).toBe(true)
    expect(isLoopbackHost('localhost')).toBe(true)
    expect(isLoopbackHost('0.0.0.0')).toBe(false)
    expect(isLoopbackHost('192.168.1.10')).toBe(false)
  })
})

describe('server module import safety', () => {
  it('importing the module does not listen', async () => {
    const server = await import('../src/server.js')
    // Under the test runner the process argv[1] is not the server file, so the
    // main-entry guard must be false and no top-level listen may have happened.
    expect(server.isMainEntry(process.argv[1])).toBe(false)
    const listeningServers = process
      ._getActiveHandles()
      .filter((h) => (h as { listening?: boolean }).listening === true)
    expect(listeningServers).toHaveLength(0)
  })

  it('the main-entry guard identifies the server file itself', () => {
    const serverFilePath = fileURLToPath(new URL('../src/server.ts', import.meta.url))
    expect(isMainEntry(serverFilePath)).toBe(true)
    expect(isMainEntry(undefined)).toBe(false)
  })
})

describe('startServer', () => {
  it('rejects a DSH-protected port before listening', async () => {
    await expect(startServer({ ...VALID_CONFIG, port: 8787 })).rejects.toMatchObject({ code: 'protected_port' })
  })

  it('rejects a public bind host before listening', async () => {
    await expect(startServer({ ...VALID_CONFIG, bindHost: '192.168.1.10' })).rejects.toMatchObject({
      code: 'non_loopback_host',
    })
  })

  it('rejects before building the app, so nothing is created or bound', async () => {
    const spyConfig = { ...VALID_CONFIG, port: 3080 }
    await expect(startServer(spyConfig)).rejects.toBeInstanceOf(ConfigError)
  })
})

describe('main (server entry)', () => {
  it('refuses startup on a DSH-protected port and exits nonzero without listening', async () => {
    const lines: string[] = []
    const code = await main({ UA_VAULT_ROOT: 'C:/vault', UA_PORT: '8787' }, { stderr: (l) => lines.push(l) })
    expect(code).toBe(1)
    expect(lines).toEqual(['server failed to start'])
  })

  it('refuses startup on a non-loopback bind host and exits nonzero without listening', async () => {
    const lines: string[] = []
    const code = await main({ UA_VAULT_ROOT: 'C:/vault', UA_BIND_HOST: '192.168.1.10' }, { stderr: (l) => lines.push(l) })
    expect(code).toBe(1)
    expect(lines).toEqual(['server failed to start'])
  })

  it('refuses startup when the environment is invalid', async () => {
    const lines: string[] = []
    const code = await main({}, { stderr: (l) => lines.push(l) })
    expect(code).toBe(1)
    expect(lines).toEqual(['server failed to start'])
  })
})

describe('reportStartupError', () => {
  it('prints one fixed generic line and never echoes the underlying error', () => {
    const lines: string[] = []
    const code = reportStartupError((l) => lines.push(l), new Error('C:/secret/runtime/devices.json leaked'))
    expect(code).toBe(1)
    expect(lines).toEqual(['server failed to start'])
  })
})

describe('scripts/dsh-regression.ps1 (present, read-only, not executed)', () => {
  it('exists and contains the three required checks', async () => {
    const ps1 = await fs.promises.readFile(DSH_REGRESSION_SCRIPT, 'utf8')
    expect(ps1).toContain('_gateway/health')
    expect(ps1).toContain('dsh.example.com')
    expect(ps1).toContain('dsh-gateway')
  })

  it('contains no mutating process/config/tunnel operations', async () => {
    const ps1 = await fs.promises.readFile(DSH_REGRESSION_SCRIPT, 'utf8')
    const forbidden = /Stop-Process|Start-Process|Restart-Service|Set-Service|Set-Content|Add-Content|Set-Item|New-Item|Remove-Item|Invoke-Expression|sc\s+config/i
    expect(ps1).not.toMatch(forbidden)
  })

  it('tolerates native stderr warnings on Windows PowerShell 5.1 while checking cloudflared', async () => {
    const ps1 = await fs.promises.readFile(DSH_REGRESSION_SCRIPT, 'utf8')
    expect(ps1).toContain("$ErrorActionPreference = 'Continue'")
    expect(ps1).toContain('$cloudflaredExitCode = $LASTEXITCODE')
    expect(ps1).toContain("Where-Object { $_.name -eq 'dsh-gateway' }")
  })
})
