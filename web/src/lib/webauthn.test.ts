import { describe, expect, it } from 'vitest'
import { narrowAllowList, takePrfOutput } from './webauthn'

describe('takePrfOutput', () => {
  it('returns the PRF output and removes it from what goes to the server', () => {
    const cred: Record<string, unknown> = {
      id: 'x',
      clientExtensionResults: { prf: { enabled: true, results: { first: 'AAECAwQ' } } },
    }
    const out = takePrfOutput(cred)
    expect(Array.from(out ?? [])).toEqual([0, 1, 2, 3, 4])
    expect(JSON.stringify(cred)).not.toContain('results')
    expect(JSON.stringify(cred)).not.toContain('AAECAwQ')
  })
  it('accepts raw buffers (the fallback path) and strips them too', () => {
    const cred: Record<string, unknown> = {
      clientExtensionResults: { prf: { results: { first: new Uint8Array([9, 8, 7]).buffer } } },
    }
    expect(Array.from(takePrfOutput(cred) ?? [])).toEqual([9, 8, 7])
    expect((cred.clientExtensionResults as { prf: object }).prf).toEqual({})
  })
  it('is null without PRF', () => {
    expect(takePrfOutput({ clientExtensionResults: {} })).toBeNull()
    expect(takePrfOutput({})).toBeNull()
  })
})

describe('narrowAllowList', () => {
  const opts = { allowCredentials: [{ id: 'a' }, { id: 'b' }, { id: 'c' }], challenge: 'z' }
  it('keeps only the wanted credentials', () => {
    expect(narrowAllowList(opts, ['b', 'c']).allowCredentials).toEqual([{ id: 'b' }, { id: 'c' }])
  })
  it('leaves the options alone without a filter', () => {
    expect(narrowAllowList(opts, undefined)).toBe(opts)
  })
})
