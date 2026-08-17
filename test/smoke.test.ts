import { describe, expect, it } from 'vitest'
import { buildApp } from '../src/app.js'

describe('buildApp', () => {
  it('returns a Fastify app without listening', async () => {
    const app = await buildApp({
      vaultRoot: 'D:/fixture/vault',
      tokenStorePath: 'D:/fixture/runtime/devices.json',
      bindHost: '127.0.0.1',
      port: 8790,
      markdownMaxBytes: 5_242_880,
      apkMaxBytes: 262_144_000,
    })
    expect(app.server.listening).toBe(false)
    await app.close()
  })
})