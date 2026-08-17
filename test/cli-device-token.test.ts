import { afterAll, describe, expect, it } from 'vitest'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { parseCliArgs, reportFatalError, resolveTokenStorePath, runCli } from '../src/cli/device-token.js'
import { createTokenStore } from '../src/token-store.js'
import type { TokenStore } from '../src/token-store.js'

const tmpDirs: string[] = []
async function makeDir(): Promise<string> {
  const dir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'ua-cli-'))
  tmpDirs.push(dir)
  return dir
}

afterAll(async () => {
  await Promise.all(tmpDirs.map((d) => fs.promises.rm(d, { recursive: true, force: true })))
})

async function makeCli() {
  const dir = await makeDir()
  const store = createTokenStore({ filePath: path.join(dir, 'devices.json') })
  const stdout: string[] = []
  const stderr: string[] = []
  const runner = (argv: string[]) =>
    runCli(argv, { store, stdout: (s) => stdout.push(s), stderr: (s) => stderr.push(s) })
  return { dir, store, stdout, stderr, runner }
}

/** A syntactically valid-looking token computed in the test, never issued. */
function validFakeToken(): string {
  return 'uak_' + crypto.randomBytes(32).toString('base64url')
}

describe('parseCliArgs', () => {
  it('parses create with a --label value', () => {
    expect(parseCliArgs(['create', '--label', 'my-phone'])).toEqual({
      ok: true,
      command: { kind: 'create', label: 'my-phone' },
    })
  })

  it('parses create with --label=value form', () => {
    expect(parseCliArgs(['create', '--label=my-phone'])).toEqual({
      ok: true,
      command: { kind: 'create', label: 'my-phone' },
    })
  })

  it('rejects labels containing control characters with fixed text', () => {
    for (const bad of ['tab\there', 'new\nline', 'esc\u001b[31m', 'del\u007f', 'c1\u009b']) {
      expect(parseCliArgs(['create', '--label', bad])).toEqual({
        ok: false,
        error: 'label must not contain control characters',
      })
      expect(parseCliArgs(['create', `--label=${bad}`])).toEqual({
        ok: false,
        error: 'label must not contain control characters',
      })
    }
  })

  it('rejects duplicate options instead of silently keeping the last value', () => {
    expect(parseCliArgs(['create', '--label', 'a', '--label', 'b'])).toEqual({
      ok: false,
      error: 'duplicate option: --label',
    })
    expect(parseCliArgs(['create', '--label=a', '--label=b'])).toEqual({
      ok: false,
      error: 'duplicate option: --label',
    })
    expect(parseCliArgs(['revoke', '--id', 'a', '--id', 'b'])).toEqual({
      ok: false,
      error: 'duplicate option: --id',
    })
  })

  it('parses list and list --json', () => {
    expect(parseCliArgs(['list'])).toEqual({ ok: true, command: { kind: 'list', json: false } })
    expect(parseCliArgs(['list', '--json'])).toEqual({ ok: true, command: { kind: 'list', json: true } })
  })

  it('parses revoke with a runtime --id value', () => {
    expect(parseCliArgs(['revoke', '--id', 'abc-123'])).toEqual({ ok: true, command: { kind: 'revoke', id: 'abc-123' } })
  })

  it('parses help', () => {
    expect(parseCliArgs(['--help'])).toEqual({ ok: true, command: { kind: 'help' } })
    expect(parseCliArgs(['help'])).toEqual({ ok: true, command: { kind: 'help' } })
  })

  const bad: Array<[string, string[]]> = [
    ['create without label', ['create']],
    ['create with missing label value', ['create', '--label']],
    ['create with empty label value', ['create', '--label=']],
    ['revoke without id', ['revoke']],
    ['revoke with missing id value', ['revoke', '--id']],
    ['unknown command', ['bogus']],
    ['unknown option', ['create', '--bogus', 'x']],
    ['unknown option on list', ['list', '--bogus']],
    ['extra positional', ['create', '--label', 'x', 'extra']],
    ['no arguments', []],
  ]
  for (const [label, argv] of bad) {
    it(`rejects ${label}`, () => {
      const result = parseCliArgs(argv)
      expect(result.ok).toBe(false)
      if (!result.ok) expect(typeof result.error).toBe('string')
    })
  }
})

describe('runCli create', () => {
  it('prints the plaintext exactly once on stdout with a warning on stderr', async () => {
    const { runner, stdout, stderr, store } = await makeCli()
    const code = await runner(['create', '--label', 'my-phone'])
    expect(code).toBe(0)
    expect(stdout).toHaveLength(1)
    const line = stdout[0]
    expect(line.endsWith('\n')).toBe(true)
    const plaintext = line.trimEnd()
    expect(plaintext).toMatch(/^uak_[A-Za-z0-9_-]{43}$/)
    expect(stderr.length).toBeGreaterThan(0)
    const allStderr = stderr.join('\n')
    expect(allStderr).not.toContain(plaintext)
    expect(allStderr.toLowerCase()).toContain('warning')
    const [dev] = await store.list()
    expect(dev.label).toBe('my-phone')
  })

  it('trims the label before storing', async () => {
    const { runner, store } = await makeCli()
    await runner(['create', '--label', '  pad-me  '])
    const [dev] = await store.list()
    expect(dev.label).toBe('pad-me')
  })
})

describe('runCli list', () => {
  it('prints only id, label, timestamps and status in plain form', async () => {
    const { runner, stdout, stderr, store } = await makeCli()
    const { plaintext, device } = await store.createDevice('phone')
    const code = await runner(['list'])
    expect(code).toBe(0)
    const text = stdout.join('')
    for (const col of ['id', 'label', 'createdAt', 'lastUsedAt', 'revokedAt', 'status']) {
      expect(text).toContain(col)
    }
    expect(text).toContain(device.id)
    expect(text).toContain('phone')
    expect(text).toContain('active')
    expect(text).not.toContain('tokenHash')
    expect(text).not.toContain('devices')
    expect(text).not.toContain(plaintext)
    expect(stderr).toEqual([])
  })

  it('prints a JSON array with sanitized fields for --json', async () => {
    const { runner, stdout, store } = await makeCli()
    const { plaintext, device } = await store.createDevice('phone')
    const code = await runner(['list', '--json'])
    expect(code).toBe(0)
    const parsed = JSON.parse(stdout.join(''))
    expect(Array.isArray(parsed)).toBe(true)
    expect(parsed).toHaveLength(1)
    expect(parsed[0]).toEqual({
      id: device.id,
      label: 'phone',
      createdAt: expect.any(String),
      lastUsedAt: null,
      revokedAt: null,
      status: 'active',
    })
    expect(JSON.stringify(parsed)).not.toContain('tokenHash')
    expect(JSON.stringify(parsed)).not.toContain(plaintext)
    expect(JSON.stringify(parsed)).not.toContain('devices')
  })

  it('escapes control characters in the plain table but keeps them in --json', async () => {
    const { dir, runner, stdout } = await makeCli()
    // createDevice now rejects control characters, so simulate historical
    // dirty data by writing the store file directly.
    const filePath = path.join(dir, 'devices.json')
    const raw = {
      schemaVersion: 1,
      devices: [
        { id: 'id-1', label: 'safe', tokenHash: 'a'.repeat(64), createdAt: '2026-01-01T00:00:00.000Z', lastUsedAt: null, revokedAt: null },
        { id: 'id-2', label: 'tab\there', tokenHash: 'b'.repeat(64), createdAt: '2026-01-01T00:00:00.000Z', lastUsedAt: null, revokedAt: null },
        { id: 'id-3', label: 'new\nline', tokenHash: 'c'.repeat(64), createdAt: '2026-01-01T00:00:00.000Z', lastUsedAt: null, revokedAt: null },
        { id: 'id-4', label: 'esc\u001b[31mred\u001b[0m', tokenHash: 'd'.repeat(64), createdAt: '2026-01-01T00:00:00.000Z', lastUsedAt: null, revokedAt: null },
      ],
    }
    await fs.promises.writeFile(filePath, JSON.stringify(raw), 'utf8')

    await runner(['list'])
    const text = stdout.join('')
    expect(text).toContain('safe')
    expect(text).toContain('\\t')
    expect(text).toContain('\\n')
    expect(text).toContain('\\u001b')
    expect(text).not.toContain('tab\there')
    expect(text).not.toContain('new\nline')
    expect(text).not.toContain('\u001b[31m')
    // The header keeps its real tab separators.
    expect(text).toContain('id\tlabel\tcreatedAt')

    stdout.length = 0
    await runner(['list', '--json'])
    const parsed = JSON.parse(stdout.join(''))
    expect(parsed.map((d: { label: string }) => d.label)).toEqual(
      expect.arrayContaining(['safe', 'tab\there', 'new\nline', 'esc\u001b[31mred\u001b[0m']),
    )
  })
})

describe('runCli revoke', () => {
  it('revokes a known device and exits 0', async () => {
    const { runner, store } = await makeCli()
    const { device } = await store.createDevice('phone')
    const code = await runner(['revoke', '--id', device.id])
    expect(code).toBe(0)
    const [listed] = await store.list()
    expect(listed.status).toBe('revoked')
  })

  it('treats a second revoke as idempotent success', async () => {
    const { runner, store } = await makeCli()
    const { device } = await store.createDevice('phone')
    await runner(['revoke', '--id', device.id])
    const code = await runner(['revoke', '--id', device.id])
    expect(code).toBe(0)
  })

  it('reports not-found with a nonzero exit', async () => {
    const { runner, stderr } = await makeCli()
    const code = await runner(['revoke', '--id', 'does-not-exist'])
    expect(code).toBe(1)
    expect(stderr.join('')).not.toBe('')
  })
})

describe('runCli invalid arguments', () => {
  it('exits nonzero, prints usage on stderr, nothing on stdout, no secrets', async () => {
    const { runner, stdout, stderr } = await makeCli()
    const code = await runner(['create'])
    expect(code).toBe(1)
    expect(stdout).toEqual([])
    const text = stderr.join('')
    expect(text.toLowerCase()).toContain('usage')
    expect(text).not.toMatch(/uak_/)
  })

  it('does not leak a plaintext token into any non-stdout stream', async () => {
    const { runner, store } = await makeCli()
    const { plaintext } = await store.createDevice('private')
    const stdout: string[] = []
    const stderr: string[] = []
    await runCli(['list'], { store, stdout: (s) => stdout.push(s), stderr: (s) => stderr.push(s) })
    await runCli(['revoke', '--id', 'missing'], { store, stdout: (s) => stdout.push(s), stderr: (s) => stderr.push(s) })
    for (const line of [...stdout, ...stderr]) {
      expect(line).not.toContain(plaintext)
    }
  })
})

describe('resolveTokenStorePath', () => {
  it('defaults to the runtime devices path when UA_TOKEN_STORE is absent or empty', () => {
    expect(resolveTokenStorePath({})).toBe('./runtime/devices.json')
    expect(resolveTokenStorePath({ UA_TOKEN_STORE: '   ' })).toBe('./runtime/devices.json')
  })

  it('uses UA_TOKEN_STORE when set, trimming whitespace', () => {
    expect(resolveTokenStorePath({ UA_TOKEN_STORE: ' ./runtime/other.json ' })).toBe('./runtime/other.json')
  })
})

describe('no argv-derived secrets in CLI output', () => {
  it('pasted token as unknown command: parse error and output stay generic', async () => {
    const token = validFakeToken()
    const parsed = parseCliArgs([token])
    expect(parsed).toEqual({ ok: false, error: 'unknown command' })

    const { runner, stdout, stderr } = await makeCli()
    const code = await runner([token])
    expect(code).toBe(1)
    const text = [...stdout, ...stderr].join('\n')
    expect(text).not.toContain(token)
    expect(stderr.join('')).toContain('unknown command')
  })

  it('pasted token as positional argument: parse error and output stay generic', async () => {
    const token = validFakeToken()
    const parsed = parseCliArgs(['create', '--label', 'phone', token])
    expect(parsed).toEqual({ ok: false, error: 'unexpected argument' })

    const { runner, stdout, stderr } = await makeCli()
    const code = await runner(['create', '--label', 'phone', token])
    expect(code).toBe(1)
    const text = [...stdout, ...stderr].join('\n')
    expect(text).not.toContain(token)
    expect(stderr.join('')).toContain('unexpected argument')
  })

  it('pasted token as option name: parse error and output stay generic', async () => {
    const token = validFakeToken()
    const parsed = parseCliArgs(['create', `--${token}`])
    expect(parsed).toEqual({ ok: false, error: 'unknown option' })

    const { runner, stdout, stderr } = await makeCli()
    const code = await runner(['create', `--${token}`])
    expect(code).toBe(1)
    const text = [...stdout, ...stderr].join('\n')
    expect(text).not.toContain(token)
    expect(stderr.join('')).toContain('unknown option')
  })

  it('pasted token as option value: not echoed on any stream', async () => {
    const token = validFakeToken()
    // --label accepts any non-empty value; the point is the argv value must
    // never be dumped into stdout/stderr, regardless of command outcome.
    const { runner, stdout, stderr } = await makeCli()
    const code = await runner(['create', '--label', token])
    expect(code).toBe(0)
    const text = [...stdout, ...stderr].join('\n')
    expect(text).not.toContain(token)
    expect(stdout).toHaveLength(1)
  })

  it('pasted token as revoke --id value: not-found error stays generic', async () => {
    const token = validFakeToken()
    const { runner, stdout, stderr } = await makeCli()
    const code = await runner(['revoke', '--id', token])
    expect(code).toBe(1)
    const text = [...stdout, ...stderr].join('\n')
    expect(text).not.toContain(token)
    expect(stderr.join('')).toContain('no device with the given id')
  })

  it('authorization-like secret as command: never echoed', async () => {
    const secret = `Authorization: Bearer ${validFakeToken()}`
    const parsed = parseCliArgs([secret])
    expect(parsed).toEqual({ ok: false, error: 'unknown command' })

    const { runner, stdout, stderr } = await makeCli()
    const code = await runner([secret])
    expect(code).toBe(1)
    const text = [...stdout, ...stderr].join('\n')
    expect(text).not.toContain(secret)
    expect(text).not.toContain('Authorization')
    expect(text).not.toContain('Bearer')
  })

  it('safe allowlisted option-name errors still name the fixed option', () => {
    expect(parseCliArgs(['create', '--label'])).toEqual({ ok: false, error: '--label requires a value' })
    expect(parseCliArgs(['revoke', '--id'])).toEqual({ ok: false, error: '--id requires a value' })
    expect(parseCliArgs(['create'])).toEqual({ ok: false, error: 'create requires --label <label>' })
    expect(parseCliArgs(['revoke'])).toEqual({ ok: false, error: 'revoke requires --id <id>' })
  })
})

describe('reportFatalError (main rejection handler)', () => {
  it('never prints the original error message, even when it carries a secret or path', () => {
    const secret = validFakeToken()
    const stderr: string[] = []
    const err = new Error(`boom with ${secret} at C:\\Users\\private\\devices.json`)
    reportFatalError(err, (line) => stderr.push(line))

    expect(stderr).toEqual(['error: device token command failed'])
    const text = stderr.join('\n')
    expect(text).not.toContain(secret)
    expect(text).not.toContain('boom')
    expect(text).not.toContain('C:\\Users')
  })

  it('prints the fixed message for non-Error rejections as well', () => {
    const stderr: string[] = []
    reportFatalError('raw string payload', (line) => stderr.push(line))
    expect(stderr).toEqual(['error: device token command failed'])
  })
})