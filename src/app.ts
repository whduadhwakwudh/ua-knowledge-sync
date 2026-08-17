import Fastify from 'fastify'
import type { FastifyInstance } from 'fastify'
import cors from '@fastify/cors'
import rateLimit from '@fastify/rate-limit'
import type { DestinationStream, LoggerOptions } from 'pino'
import { createTokenStore } from './token-store.js'
import { createPathPolicy } from './path-policy.js'
import { buildManifest } from './manifest.js'
import { createCachedManifestBuilder } from './manifest-cache.js'
import { registerRoutes, HEALTH_RATE_LIMIT, RATE_LIMIT_TIME_WINDOW } from './routes.js'

export type AppConfig = {
  vaultRoot: string
  tokenStorePath: string
  bindHost: string
  port: number
  markdownMaxBytes: number
  apkMaxBytes: number
}

/**
 * Pino redaction paths: anything that could carry a credential or token is
 * redacted from every log line before it is written.
 */
export const LOG_REDACT_PATHS = ['authorization', 'req.headers.authorization', 'tokenHash', 'plaintext', '*.token']

/**
 * The exact origin allowlist for CORS — never `*`/`true`. Local dev shells
 * (Electron-style `https://localhost`/`capacitor://localhost`) and the Vite
 * dev server are the only accepted origins.
 */
export const CORS_ORIGINS = [
  'https://localhost',
  'capacitor://localhost',
  'http://localhost:5173',
  'http://127.0.0.1:5173',
]

/**
 * Pino options used for the server logger; `stream` is injectable for tests.
 * (pino v10 takes the stream as its second constructor argument — Fastify
 * does `pino(opts, opts.stream)` internally — so the typed surface here is
 * `LoggerOptions` plus the optional stream field.)
 */
export type AppLoggerOptions = LoggerOptions & { stream?: DestinationStream }

export function createAppLoggerOptions(stream?: DestinationStream): AppLoggerOptions {
  return {
    level: 'info',
    redact: { paths: [...LOG_REDACT_PATHS], censor: '[REDACTED]' },
    ...(stream ? { stream } : {}),
  }
}

/**
 * Assemble the API application. Returns a fully-registered Fastify instance
 * that is NOT listening — `listen` is the caller's job. Creates the token
 * store and path policy from config, wires CORS (allowlisted origins), rate
 * limiting (public IP-limited, authenticated device-keyed), and the routes.
 */
export async function buildApp(config: AppConfig): Promise<FastifyInstance> {
  const app = Fastify({ logger: createAppLoggerOptions() })

  const tokenStore = createTokenStore({ filePath: config.tokenStorePath })
  const pathPolicy = createPathPolicy({
    vaultRoot: config.vaultRoot,
    markdownMaxBytes: config.markdownMaxBytes,
    apkMaxBytes: config.apkMaxBytes,
  })
  // Fingerprint-keyed short-TTL cache: an unchanged vault reuses the cached
  // manifest instead of re-walking and re-hashing everything per request.
  // One builder instance is shared by all routes for the app's lifetime.
  const manifestBuilder = createCachedManifestBuilder(config, (c) => buildManifest(c))

  await app.register(cors, { origin: CORS_ORIGINS })
  // Root rate-limit instance is opt-in (global: false): only routes declaring
  // config.rateLimit are limited here — /v1/health opts in with the stricter
  // per-IP limit. Authenticated routes get their own device-keyed instance
  // inside registerRoutes.
  await app.register(rateLimit, {
    global: false,
    max: HEALTH_RATE_LIMIT,
    timeWindow: RATE_LIMIT_TIME_WINDOW,
  })

  registerRoutes(app, {
    tokenStore,
    pathPolicy,
    manifest: () => manifestBuilder.build(),
  })
  return app
}

export { HEALTH_RATE_LIMIT, DEVICE_RATE_LIMIT } from './routes.js'