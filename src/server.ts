import { pathToFileURL, fileURLToPath } from 'node:url'
import path from 'node:path'
import type { FastifyInstance } from 'fastify'
import { buildApp } from './app.js'
import type { AppConfig } from './app.js'
import { loadConfig, loadEnvFile, validateBind } from './config.js'

/** 部署目录固定为 D:\ua-knowledge-sync；.env 位于项目根（gitignored）。 */
const ENV_FILE_PATH = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '.env')

/**
 * Fixed, generic failure line. The original error is never printed: its
 * message could carry environment-derived secrets, absolute paths or other
 * sensitive text. Startup failures are always one stable line.
 */
export function reportStartupError(stderr: (line: string) => void, _err: unknown): number {
  stderr('server failed to start')
  return 1
}

/**
 * Build the app and listen on the validated host/port only. Runs the bind
 * guard BEFORE building anything, so a DSH-protected port (8787/3080) or a
 * non-loopback bind host refuses startup with a ConfigError and no socket is
 * ever opened.
 */
export async function startServer(config: AppConfig): Promise<FastifyInstance> {
  validateBind(config.port, config.bindHost)
  const app = await buildApp(config)
  await app.listen({ host: config.bindHost, port: config.port })
  return app
}

/**
 * Entry orchestration: load the validated config, start the server, then
 * install graceful shutdown for SIGINT/SIGTERM (app.close() → exit 0). Every
 * failure path returns 1 and prints the generic line — never config details.
 */
export async function main(
  env: Record<string, string | undefined> = process.env,
  deps: { stderr?: (line: string) => void } = {},
): Promise<number> {
  const stderr = deps.stderr ?? ((line: string) => process.stderr.write(`${line}\n`))

  let config: AppConfig
  try {
    // .env 提供非机密默认 + 服务端密钥（如 UA_LLM_API_KEY）；显式环境变量优先。
    const fileEnv = loadEnvFile(ENV_FILE_PATH)
    config = loadConfig({ ...fileEnv, ...env })
  } catch (err) {
    return reportStartupError(stderr, err)
  }

  let app: FastifyInstance
  try {
    app = await startServer(config)
  } catch (err) {
    return reportStartupError(stderr, err)
  }

  let closing = false
  const shutdown = (signal: string): void => {
    if (closing) return
    closing = true
    stderr(`received ${signal}; closing server`)
    app.close().then(
      () => process.exit(0),
      (err: unknown) => {
        reportStartupError(stderr, err)
        process.exit(1)
      },
    )
  }
  process.once('SIGINT', () => shutdown('SIGINT'))
  process.once('SIGTERM', () => shutdown('SIGTERM'))
  return 0
}

/**
 * Main-entry guard: only run the server when this file is actually the entry
 * module, so tests can import it without anything listening.
 */
export function isMainEntry(argv1: string | undefined): boolean {
  return argv1 !== undefined && import.meta.url === pathToFileURL(argv1).href
}

if (isMainEntry(process.argv[1])) {
  main().then(
    (code) => {
      process.exitCode = code
    },
    () => {
      reportStartupError((line) => process.stderr.write(`${line}\n`), null)
      process.exitCode = 1
    },
  )
}