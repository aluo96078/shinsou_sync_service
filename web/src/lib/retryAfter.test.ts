import { describe, expect, it } from 'vitest'
import { retryAfterMs } from './retryAfter'

describe('retryAfterMs', () => {
  const now = Date.parse('2026-12-07T10:00:00Z')
  it('reads delta-seconds and HTTP-dates from the header', () => {
    expect(retryAfterMs('7', undefined, now)).toBe(7000)
    expect(retryAfterMs('Mon, 07 Dec 2026 10:00:30 GMT', undefined, now)).toBe(30_000)
    expect(retryAfterMs('Mon, 07 Dec 2026 09:00:00 GMT', undefined, now)).toBe(0) // in the past
  })
  it('falls back to the body, and the header wins when both are there', () => {
    expect(retryAfterMs(null, 5, now)).toBe(5000)
    expect(retryAfterMs('garbage', 5, now)).toBe(5000)
    expect(retryAfterMs('2', 90, now)).toBe(2000)
  })
  it('says nothing when there is nothing usable', () => {
    expect(retryAfterMs(null, undefined, now)).toBeNull()
    expect(retryAfterMs('', -1, now)).toBeNull()
    expect(retryAfterMs('soon', 'x', now)).toBeNull()
  })
})
