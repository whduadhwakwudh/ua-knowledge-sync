import { describe, expect, it } from 'vitest'
import { ConfigError, loadConfig } from '../src/config.js'

const REQUIRED = { UA_VAULT_ROOT: 'C:/vault' }

describe('loadConfig', () => {
  it('applies defaults for all optional variables', () => {
    const cfg = loadConfig({ ...REQUIRED })
    expect(cfg).toEqual({
      vaultRoot: 'C:/vault',
      bindHost: '127.0.0.1',
      port: 8790,
      tokenStorePath: './runtime/devices.json',
      markdownMaxBytes: 5_242_880,
      apkMaxBytes: 262_144_000,
      llmApiKey: undefined,
      llmBaseUrl: 'https://api.deepseek.com',
      llmModel: 'deepseek-chat',
      llmTimeoutMs: 60_000,
      filesRoot: undefined,
      fileMaxBytes: 500 * 1024 * 1024,
    })
  })

  it('parses explicit values from the environment', () => {
    const cfg = loadConfig({
      ...REQUIRED,
      UA_BIND_HOST: '0.0.0.0',
      UA_PORT: '9000',
      UA_TOKEN_STORE: './runtime/other.json',
      UA_MARKDOWN_MAX_BYTES: '1024',
      UA_APK_MAX_BYTES: '2048',
    })
    expect(cfg).toEqual({
      vaultRoot: 'C:/vault',
      bindHost: '0.0.0.0',
      port: 9000,
      tokenStorePath: './runtime/other.json',
      markdownMaxBytes: 1024,
      apkMaxBytes: 2048,
      llmApiKey: undefined,
      llmBaseUrl: 'https://api.deepseek.com',
      llmModel: 'deepseek-chat',
      llmTimeoutMs: 60_000,
      filesRoot: undefined,
      fileMaxBytes: 500 * 1024 * 1024,
    })
  })

  it('parses LLM configuration when present and treats an empty key as unset', () => {
    const cfg = loadConfig({
      ...REQUIRED,
      UA_LLM_API_KEY: '  sk-abc  ',
      UA_LLM_BASE_URL: 'https://llm.custom.example/',
      UA_LLM_MODEL: 'deepseek-reasoner',
      UA_LLM_TIMEOUT_MS: '30000',
    })
    expect(cfg.llmApiKey).toBe('sk-abc')
    expect(cfg.llmBaseUrl).toBe('https://llm.custom.example/')
    expect(cfg.llmModel).toBe('deepseek-reasoner')
    expect(cfg.llmTimeoutMs).toBe(30_000)
    expect(loadConfig({ ...REQUIRED, UA_LLM_API_KEY: '   ' }).llmApiKey).toBeUndefined()
  })

  it('trims surrounding whitespace from string values', () => {
    const cfg = loadConfig({ ...REQUIRED, UA_VAULT_ROOT: '  D:/vault  ', UA_BIND_HOST: ' 127.0.0.1 ' })
    expect(cfg.vaultRoot).toBe('D:/vault')
    expect(cfg.bindHost).toBe('127.0.0.1')
  })

  it('returns a plain object of the same AppConfig shape', () => {
    const cfg = loadConfig({ ...REQUIRED })
    expect(cfg).not.toBeNull()
    expect(typeof cfg.port).toBe('number')
    expect(typeof cfg.markdownMaxBytes).toBe('number')
    expect(typeof cfg.apkMaxBytes).toBe('number')
  })

  describe('UA_VAULT_ROOT is required', () => {
    it('rejects a missing value', () => {
      expect(() => loadConfig({})).toThrowError(ConfigError)
    })
    it('rejects an empty value', () => {
      expect(() => loadConfig({ UA_VAULT_ROOT: '' })).toThrowError(ConfigError)
    })
    it('rejects whitespace-only value', () => {
      expect(() => loadConfig({ UA_VAULT_ROOT: '   ' })).toThrowError(ConfigError)
    })
    it('reports the vault_root_required code', () => {
      try {
        loadConfig({})
        throw new Error('expected loadConfig to throw')
      } catch (err) {
        expect(err).toBeInstanceOf(ConfigError)
        expect((err as ConfigError).code).toBe('vault_root_required')
      }
    })
  })

  describe('invalid values fail closed', () => {
    const badCases: Array<[string, Record<string, string>]> = [
      ['non-numeric port', { UA_PORT: 'abc' }],
      ['zero port', { UA_PORT: '0' }],
      ['negative port', { UA_PORT: '-1' }],
      ['port above 65535', { UA_PORT: '70000' }],
      ['fractional port', { UA_PORT: '80.5' }],
      ['negative markdown limit', { UA_MARKDOWN_MAX_BYTES: '-5' }],
      ['non-numeric markdown limit', { UA_MARKDOWN_MAX_BYTES: 'many' }],
      ['fractional apk limit', { UA_APK_MAX_BYTES: '1.5' }],
      ['zero apk limit', { UA_APK_MAX_BYTES: '0' }],
      ['empty bind host', { UA_BIND_HOST: '' }],
      ['empty token store path', { UA_TOKEN_STORE: '  ' }],
    ]
    for (const [label, overrides] of badCases) {
      it(`rejects ${label}`, () => {
        try {
          loadConfig({ ...REQUIRED, ...overrides })
          throw new Error(`expected loadConfig to throw for ${label}`)
        } catch (err) {
          expect(err).toBeInstanceOf(ConfigError)
          expect((err as ConfigError).code).toBe('invalid_env')
        }
      })
    }
  })

  it('ignores unrelated environment keys', () => {
    const cfg = loadConfig({ ...REQUIRED, PATH: 'C:\\bin', UA_UNRELATED: 'x' })
    expect(cfg.port).toBe(8790)
  })
})