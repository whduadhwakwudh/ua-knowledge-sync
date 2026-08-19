import fs from 'node:fs'
import path from 'node:path'
import { z } from 'zod'
import type { AppConfig } from './app.js'

export const DEFAULT_BIND_HOST = '127.0.0.1'
export const DEFAULT_PORT = 8790
export const DEFAULT_TOKEN_STORE = './runtime/devices.json'
export const DEFAULT_MARKDOWN_MAX_BYTES = 5 * 1024 * 1024 // 5 MB
export const DEFAULT_APK_MAX_BYTES = 250 * 1024 * 1024 // 250 MB
export const DEFAULT_LLM_BASE_URL = 'https://api.deepseek.com'
export const DEFAULT_LLM_MODEL = 'deepseek-chat'
export const DEFAULT_LLM_TIMEOUT_MS = 60_000
export const DEFAULT_FILE_MAX_BYTES = 500 * 1024 * 1024 // 500 MB

/**
 * Ports owned by the DeepSeek Harness host. The knowledge API must NEVER bind
 * either of them: 8787 is the local DSH gateway, 3080 the DSH web UI.
 */
export const PROTECTED_PORTS = [8787, 3080] as const

/**
 * The only bind hosts this service may use. A non-loopback bind would expose
 * the knowledge API publicly — refused at startup.
 */
export const LOOPBACK_HOSTS: ReadonlySet<string> = new Set(['127.0.0.1', '::1', 'localhost'])

export function isLoopbackHost(host: string): boolean {
  return LOOPBACK_HOSTS.has(host.trim().toLowerCase())
}

export type ConfigErrorCode =
  | 'vault_root_required'
  | 'invalid_env'
  | 'protected_port'
  | 'non_loopback_host'
  | 'token_store_inside_vault'

export class ConfigError extends Error {
  readonly code: ConfigErrorCode

  constructor(code: ConfigErrorCode, message: string) {
    super(message)
    this.name = 'ConfigError'
    this.code = code
  }
}

/**
 * Bind-target guard, evaluated BEFORE the app is built or any socket is
 * opened. `host` is optional so config loading can enforce just the port rule
 * (a non-loopback host stays a startup concern), while server entry passes
 * both. Error messages never echo the offending port or host.
 *
 * `0.0.0.0` is allowed for LAN self-hosting (a phone on the same Wi-Fi can
 * reach the API over http). The vault stays read-only and bearer-token
 * authenticated, but traffic is unencrypted on the LAN — the ops guide warns
 * to only use this on a trusted network.
 */
export function validateBind(port: number, host?: string): void {
  if (PROTECTED_PORTS.some((p) => p === port)) {
    throw new ConfigError('protected_port', 'UA_PORT must not be a DSH-protected port')
  }
  if (host !== undefined && host.trim().toLowerCase() !== '0.0.0.0' && !isLoopbackHost(host)) {
    throw new ConfigError('non_loopback_host', 'UA_BIND_HOST must be a loopback address or 0.0.0.0')
  }
}

/** True when `childPath` resolves strictly inside `parentPath` (never equal). */
function isPathInside(childPath: string, parentPath: string): boolean {
  const resolvedParent = path.resolve(parentPath)
  const resolvedChild = path.resolve(childPath)
  const rel = path.relative(resolvedParent, resolvedChild)
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel)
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
  // 智能助手（/v1/ask）配置。UA_LLM_API_KEY 可选：未配置时助手路由返回 503，
  // 其余服务不受影响。密钥只存服务端（环境变量或 .env），绝不下发到客户端。
  UA_LLM_API_KEY: z.string().trim().optional(),
  UA_LLM_BASE_URL: z.string().trim().min(1, 'UA_LLM_BASE_URL must be a non-empty URL').default(DEFAULT_LLM_BASE_URL),
  UA_LLM_MODEL: z.string().trim().min(1, 'UA_LLM_MODEL must be a non-empty model id').default(DEFAULT_LLM_MODEL),
  UA_LLM_TIMEOUT_MS: z.coerce.number().int('UA_LLM_TIMEOUT_MS must be an integer').positive('UA_LLM_TIMEOUT_MS must be a positive integer').default(DEFAULT_LLM_TIMEOUT_MS),
  // 文件传输：可选目录（手机 App 可浏览并下载其中文件）。未配置时 /v1/files 返回空。
  UA_FILES_ROOT: z.string().trim().optional(),
  UA_FILE_MAX_BYTES: z.coerce.number().int('UA_FILE_MAX_BYTES must be an integer').positive('UA_FILE_MAX_BYTES must be a positive integer').default(DEFAULT_FILE_MAX_BYTES),
})

/**
 * Read a simple `KEY=VALUE` dotenv-style file. Returns only defined
 * non-empty values; comments (`#`) and blank lines are skipped. Values are
 * trimmed; quotes are not stripped (matching the conservative .env usage
 * here). Never throws for a missing or unreadable file — callers treat the
 * result as "no file". Secrets in `.env` stay out of git (see .gitignore).
 */
export function loadEnvFile(filePath: string): Record<string, string> {
  const out: Record<string, string> = {}
  let raw: string
  try {
    raw = fs.readFileSync(filePath, 'utf8')
  } catch {
    return out
  }
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (trimmed.length === 0 || trimmed.startsWith('#')) continue
    const eq = trimmed.indexOf('=')
    if (eq <= 0) continue
    const key = trimmed.slice(0, eq).trim()
    const value = trimmed.slice(eq + 1).trim()
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) && value.length > 0) {
      out[key] = value
    }
  }
  return out
}

/**
 * Pure configuration loader. Parses `UA_*` environment variables with Zod and
 * returns the existing AppConfig shape. Missing optional variables fall back
 * to safe defaults; `UA_VAULT_ROOT` is required and non-empty. Invalid values
 * fail closed by throwing ConfigError with a stable code — never a server.
 *
 * Two DSH-safety rules are enforced here, before anything can run: the port
 * must not be a DSH-protected port, and the token store must not live inside
 * the vault root (the vault is read-only evidence; runtime state never mixes
 * with it). The loopback-only bind rule is enforced at server startup.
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
  validateBind(v.UA_PORT)
  if (isPathInside(v.UA_TOKEN_STORE, v.UA_VAULT_ROOT)) {
    throw new ConfigError('token_store_inside_vault', 'UA_TOKEN_STORE must not reside inside UA_VAULT_ROOT')
  }
  return {
    vaultRoot: v.UA_VAULT_ROOT,
    bindHost: v.UA_BIND_HOST,
    port: v.UA_PORT,
    tokenStorePath: v.UA_TOKEN_STORE,
    markdownMaxBytes: v.UA_MARKDOWN_MAX_BYTES,
    apkMaxBytes: v.UA_APK_MAX_BYTES,
    llmApiKey: v.UA_LLM_API_KEY && v.UA_LLM_API_KEY.length > 0 ? v.UA_LLM_API_KEY : undefined,
    llmBaseUrl: v.UA_LLM_BASE_URL,
    llmModel: v.UA_LLM_MODEL,
    llmTimeoutMs: v.UA_LLM_TIMEOUT_MS,
    filesRoot: v.UA_FILES_ROOT && v.UA_FILES_ROOT.length > 0 ? v.UA_FILES_ROOT : undefined,
    fileMaxBytes: v.UA_FILE_MAX_BYTES,
  }
}