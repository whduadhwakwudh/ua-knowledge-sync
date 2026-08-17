import { z } from 'zod'
import type { AppConfig } from './app.js'

export const DEFAULT_BIND_HOST = '127.0.0.1'
export const DEFAULT_PORT = 8790
export const DEFAULT_TOKEN_STORE = './runtime/devices.json'
export const DEFAULT_MARKDOWN_MAX_BYTES = 5 * 1024 * 1024 // 5 MB
export const DEFAULT_APK_MAX_BYTES = 250 * 1024 * 1024 // 250 MB

export type ConfigErrorCode = 'vault_root_required' | 'invalid_env'

export class ConfigError extends Error {
  readonly code: ConfigErrorCode

  constructor(code: ConfigErrorCode, message: string) {
    super(message)
    this.name = 'ConfigError'
    this.code = code
  }
}

const envSchema = z.object({
  UA_BIND_HOST: z.string().trim().min(1, 'UA_BIND_HOST must be a non-empty string').default(DEFAULT_BIND_HOST),
  UA_PORT: z
    .coerce
    .number()
    .int('UA_PORT must be an integer')
    .positive('UA_PORT must be a positive integer')
    .max(65_535, 'UA_PORT must not exceed 65535')
    .default(DEFAULT_PORT),
  UA_VAULT_ROOT: z.string().trim().min(1, 'UA_VAULT_ROOT is required and must be a non-empty path'),
  UA_TOKEN_STORE: z.string().trim().min(1, 'UA_TOKEN_STORE must be a non-empty path').default(DEFAULT_TOKEN_STORE),
  UA_MARKDOWN_MAX_BYTES: z.coerce.number().int('UA_MARKDOWN_MAX_BYTES must be an integer').positive('UA_MARKDOWN_MAX_BYTES must be a positive integer').default(DEFAULT_MARKDOWN_MAX_BYTES),
  UA_APK_MAX_BYTES: z.coerce.number().int('UA_APK_MAX_BYTES must be an integer').positive('UA_APK_MAX_BYTES must be a positive integer').default(DEFAULT_APK_MAX_BYTES),
})

/**
 * Pure configuration loader. Parses `UA_*` environment variables with Zod and
 * returns the existing AppConfig shape. Missing optional variables fall back
 * to safe defaults; `UA_VAULT_ROOT` is required and non-empty. Invalid values
 * fail closed by throwing ConfigError with a stable code — never a server.
 */
export function loadConfig(env: Record<string, string | undefined>): AppConfig {
  const parsed = envSchema.safeParse(env)
  if (!parsed.success) {
    const issues = parsed.error.issues
    const vaultIssue = issues.some((i) => i.path[0] === 'UA_VAULT_ROOT')
    const code: ConfigErrorCode = vaultIssue ? 'vault_root_required' : 'invalid_env'
    const detail = issues.map((i) => i.message).join('; ')
    throw new ConfigError(code, `invalid environment configuration: ${detail}`)
  }
  const v = parsed.data
  return {
    vaultRoot: v.UA_VAULT_ROOT,
    bindHost: v.UA_BIND_HOST,
    port: v.UA_PORT,
    tokenStorePath: v.UA_TOKEN_STORE,
    markdownMaxBytes: v.UA_MARKDOWN_MAX_BYTES,
    apkMaxBytes: v.UA_APK_MAX_BYTES,
  }
}