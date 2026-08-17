/**
 * Minimal sliding-window per-IP limiter (Batch 2 hardening).
 *
 * @fastify/rate-limit cannot express two stacked global limits (a nested
 * global:true instance replaces its parent's), so failed-auth floods on the
 * protected routes get a dedicated sliding-window limiter that runs BEFORE
 * the bearer-auth hook. This keeps garbage-token floods from saturating the
 * token-store verification queue while authenticated traffic stays on the
 * device-keyed limiter.
 *
 * The limiter is a plain factory over an injectable clock; it keeps no
 * credentials and is safe to unit-test without any network.
 */

export type IpLimiter = {
  /** Returns true when the IP may proceed, false when it is over the window. */
  allow(ip: string, nowMs?: number): boolean
  /** Removes a bucket (tests / reset). */
  reset(ip: string): void
}

export function createIpLimiter(max: number, windowMs: number, now: () => number = Date.now): IpLimiter {
  const buckets = new Map<string, number[]>()
  return {
    allow(ip, nowMs = now()) {
      const recent = (buckets.get(ip) ?? []).filter((t) => nowMs - t < windowMs)
      if (recent.length >= max) {
        buckets.set(ip, recent)
        return false
      }
      recent.push(nowMs)
      buckets.set(ip, recent)
      return true
    },
    reset(ip) {
      buckets.delete(ip)
    },
  }
}
