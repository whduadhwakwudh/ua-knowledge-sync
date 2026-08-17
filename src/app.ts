import Fastify from 'fastify'

export type AppConfig = {
  vaultRoot: string
  tokenStorePath: string
  bindHost: string
  port: number
  markdownMaxBytes: number
  apkMaxBytes: number
}

export async function buildApp(_config: AppConfig) {
  return Fastify({ logger: false })
}