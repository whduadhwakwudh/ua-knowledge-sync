import { describe, expect, it } from 'vitest'
import { createIpLimiter } from '../src/ip-limiter.js'

describe('createIpLimiter (sliding window)', () => {
  it('allows up to max requests in the window, then rejects', () => {
    let clock = 0
    const limiter = createIpLimiter(3, 60_000, () => clock)
    expect(limiter.allow('1.2.3.4')).toBe(true)
    expect(limiter.allow('1.2.3.4')).toBe(true)
    expect(limiter.allow('1.2.3.4')).toBe(true)
    expect(limiter.allow('1.2.3.4')).toBe(false)
    expect(limiter.allow('1.2.3.4')).toBe(false)
  })

  it('keys buckets per IP', () => {
    let clock = 0
    const limiter = createIpLimiter(1, 60_000, () => clock)
    expect(limiter.allow('1.2.3.4')).toBe(true)
    expect(limiter.allow('1.2.3.4')).toBe(false)
    expect(limiter.allow('5.6.7.8')).toBe(true)
  })

  it('expires the window and admits again', () => {
    let clock = 0
    const limiter = createIpLimiter(1, 60_000, () => clock)
    expect(limiter.allow('1.2.3.4')).toBe(true)
    expect(limiter.allow('1.2.3.4')).toBe(false)
    clock += 61_000
    expect(limiter.allow('1.2.3.4')).toBe(true)
  })

  it('respects an injected nowMs per call', () => {
    const limiter = createIpLimiter(2, 60_000, () => 0)
    expect(limiter.allow('1.2.3.4', 0)).toBe(true)
    expect(limiter.allow('1.2.3.4', 30_000)).toBe(true)
    // At 60_000 the entry from 0 is expired (60000-0 is not < 60000), so only
    // the 30_000 entry remains (1 < max 2) → allowed.
    expect(limiter.allow('1.2.3.4', 60_000)).toBe(true)
    // At 120_000 all entries have expired → allowed again.
    expect(limiter.allow('1.2.3.4', 120_000)).toBe(true)
  })

  it('reset clears a bucket', () => {
    const limiter = createIpLimiter(1, 60_000, () => 0)
    expect(limiter.allow('1.2.3.4')).toBe(true)
    expect(limiter.allow('1.2.3.4')).toBe(false)
    limiter.reset('1.2.3.4')
    expect(limiter.allow('1.2.3.4')).toBe(true)
  })
})
