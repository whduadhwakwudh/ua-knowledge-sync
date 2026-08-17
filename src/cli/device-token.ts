import { pathToFileURL } from 'node:url'
import { createTokenStore } from '../token-store.js'
import type { TokenStore } from '../token-store.js'

export type CliCommand =
  | { kind: 'create'; label: string }
  | { kind: 'list'; json: boolean }
  | { kind: 'revoke'; id: string }
  | { kind: 'help' }

export type CliParseResult = { ok: true; command: CliCommand } | { ok: false; error: string }

const COMMANDS = ['create', 'list', 'revoke'] as const

export function parseCliArgs(argv: readonly string[]): CliParseResult {
  if (argv.length === 0) {
    return { ok: false, error: 'no command given' }
  }
  const [command, ...rest] = argv
  if (command === '--help' || command === '-h' || command === 'help') {
    return { ok: true, command: { kind: 'help' } }
  }
  if (!(COMMANDS as readonly string[]).includes(command)) {
    // Never interpolate argv: an accidental paste of a token or secret as the
    // command would otherwise be echoed to stderr.
    return { ok: false, error: 'unknown command' }
  }

  const options: Record<string, string> = {}
  let json = false
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i]
    if (!arg.startsWith('--')) {
      // Generic message: the offending argument is user-controlled and must
      // never be echoed back (it could be a pasted token or secret).
      return { ok: false, error: 'unexpected argument' }
    }
    const eq = arg.indexOf('=')
    const name = eq === -1 ? arg.slice(2) : arg.slice(2, eq)
    const inlineValue = eq === -1 ? undefined : arg.slice(eq + 1)

    if (name === 'help') {
      return { ok: true, command: { kind: 'help' } }
    }
    if (name === 'json') {
      if (inlineValue !== undefined) {
        return { ok: false, error: '--json takes no value' }
      }
      json = true
      continue
    }
    if (name === 'label' || name === 'id') {
      let value = inlineValue
      if (value === undefined) {
        i += 1
        if (i >= rest.length) {
          return { ok: false, error: `--${name} requires a value` }
        }
        value = rest[i]
      }
      if (value.length === 0) {
        return { ok: false, error: `--${name} requires a non-empty value` }
      }
      if (name === 'label' && /[\u0000-\u001f\u007f-\u009f]/.test(value)) {
        // Fixed text only: the offending label is user-controlled and a
        // control character could hide a pasted secret or corrupt the table.
        return { ok: false, error: 'label must not contain control characters' }
      }
      if (options[name] !== undefined) {
        // Repeated options would silently keep the last value; reject instead.
        return { ok: false, error: `duplicate option: --${name}` }
      }
      options[name] = value
      continue
    }
    // Fall-through: `name` did not match any known option, so it is fully
    // user-controlled and must never be echoed back (could be a pasted token).
    return { ok: false, error: 'unknown option' }
  }

  if (command === 'create') {
    if (options.label === undefined) {
      return { ok: false, error: 'create requires --label <label>' }
    }
    if (options.id !== undefined) {
      return { ok: false, error: 'unexpected option: --id' }
    }
    return { ok: true, command: { kind: 'create', label: options.label } }
  }
  if (command === 'revoke') {
    if (options.id === undefined) {
      return { ok: false, error: 'revoke requires --id <id>' }
    }
    if (options.label !== undefined) {
      return { ok: false, error: 'unexpected option: --label' }
    }
    return { ok: true, command: { kind: 'revoke', id: options.id } }
  }
  // list
  if (options.label !== undefined || options.id !== undefined) {
    return { ok: false, error: 'unexpected option for list' }
  }
  return { ok: true, command: { kind: 'list', json } }
}

const USAGE = [
  'usage:',
  '  token create --label <label>   create a device token (plaintext printed once)',
  '  token list [--json]            list registered devices',
  '  token revoke --id <id>         revoke a device by id',
  '  token help                     show this help',
].join('\n')

export type CliDeps = {
  store: TokenStore
  stdout: (line: string) => void
  stderr: (line: string) => void
}

/**
 * Escapes a field for the plain-text device table. Control characters (C0/C1)
 * are rendered as visible escape sequences so an unexpected label or corrupt
 * record can neither break the tab-separated layout nor inject terminal
 * control sequences; backslash is escaped first so the output is unambiguous.
 */
export function escapePlainField(value: string): string {
  return value.replace(/[\u0000-\u001f\u007f-\u009f\\]/g, (ch) => {
    switch (ch) {
      case '\\':
        return '\\\\'
      case '\t':
        return '\\t'
      case '\n':
        return '\\n'
      case '\r':
        return '\\r'
      default: {
        const code = ch.codePointAt(0) ?? 0
        return `\\u${code.toString(16).padStart(4, '0')}`
      }
    }
  })
}

/** Pure CLI runner with injected store and streams; returns an exit code. */
export async function runCli(argv: readonly string[], deps: CliDeps): Promise<number> {
  const parsed = parseCliArgs(argv)
  if (!parsed.ok) {
    deps.stderr(`error: ${parsed.error}`)
    deps.stderr(USAGE)
    return 1
  }

  switch (parsed.command.kind) {
    case 'help':
      deps.stdout(`${USAGE}\n`)
      return 0
    case 'create': {
      const { plaintext, device } = await deps.store.createDevice(parsed.command.label)
      deps.stdout(`${plaintext}\n`)
      deps.stderr(`warning: the token for device "${device.id}" is shown only once; store it now.`)
      return 0
    }
    case 'list': {
      const devices = await deps.store.list()
      if (parsed.command.json) {
        deps.stdout(`${JSON.stringify(devices, null, 2)}\n`)
      } else {
        deps.stdout('id\tlabel\tcreatedAt\tlastUsedAt\trevokedAt\tstatus\n')
        for (const d of devices) {
          const fields = [d.id, d.label, d.createdAt, d.lastUsedAt ?? '', d.revokedAt ?? '', d.status]
          deps.stdout(`${fields.map(escapePlainField).join('\t')}\n`)
        }
      }
      return 0
    }
    case 'revoke': {
      const outcome = await deps.store.revoke(parsed.command.id)
      if (outcome.status === 'not_found') {
        deps.stderr('error: no device with the given id was found')
        return 1
      }
      deps.stdout(outcome.alreadyRevoked ? `device ${parsed.command.id} is already revoked\n` : `device ${parsed.command.id} revoked\n`)
      return 0
    }
  }
}

/**
 * The store always lives under the service runtime path. Defaults to
 * ./runtime/devices.json when UA_TOKEN_STORE is absent or blank.
 */
export function resolveTokenStorePath(env: Readonly<Record<string, string | undefined>>): string {
  const value = env?.UA_TOKEN_STORE?.trim()
  return value && value.length > 0 ? value : './runtime/devices.json'
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const store = createTokenStore({ filePath: resolveTokenStorePath(process.env) })
  return runCli(argv, {
    store,
    stdout: (line) => process.stdout.write(line),
    stderr: (line) => process.stderr.write(line),
  })
}

/**
 * Fixed message for unexpected CLI failures. The original error is never
 * printed: an injected or system error message can contain argv-derived
 * secrets, absolute paths or other sensitive text. The store's own errors
 * already surface generic stable messages; the simplest safe behavior is a
 * single fixed line regardless of the error.
 */
export function reportFatalError(_err: unknown, stderr: (line: string) => void): void {
  stderr('error: device token command failed')
}

const isMainEntry = process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href
if (isMainEntry) {
  main().then(
    (code) => {
      process.exitCode = code
    },
    (err: unknown) => {
      reportFatalError(err, (line) => process.stderr.write(line))
      process.exitCode = 1
    },
  )
}