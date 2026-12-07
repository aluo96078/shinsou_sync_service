import { describe, expect, it } from 'vitest'
import { b64uEncode } from '@/e2ee/b64u'
import { parseAppAuthQuery, safeRedirectTarget, validRedirectUri } from './appAuth'

const enc = (o: unknown) => b64uEncode(new TextEncoder().encode(JSON.stringify(o)))
const challenge = 'A'.repeat(43)

function q(over: Record<string, string | undefined> = {}) {
  const base: Record<string, string | undefined> = {
    client: 'shinsou-app',
    intent: 'login',
    redirect_uri: 'shinsou://auth/callback',
    code_challenge: challenge,
    state: 'abc_123',
    device: enc({ name: 'Pixel 9', platform: 'android', appVersion: '2.0.0' }),
    ...over,
  }
  return (name: string) => base[name]
}

describe('validRedirectUri', () => {
  it('accepts exactly the two forms', () => {
    expect(validRedirectUri('shinsou://auth/callback')).toBe(true)
    expect(validRedirectUri('http://127.0.0.1:1024/callback')).toBe(true)
    expect(validRedirectUri('http://127.0.0.1:65535/callback')).toBe(true)
  })
  it('rejects everything else', () => {
    for (const bad of [
      'shinsou://auth/callback/',
      'shinsou://auth/callback?x=1',
      'shinsou://other/callback',
      'https://evil.test/callback',
      'http://localhost:5000/callback',
      'http://127.0.0.1/callback',
      'http://127.0.0.1:1023/callback',
      'http://127.0.0.1:65536/callback',
      'http://127.0.0.1:05000/callback',
      'http://127.0.0.1:5000/callback#x',
      'http://user@127.0.0.1:5000/callback',
      'https://127.0.0.1:5000/callback',
      'javascript:alert(1)',
      '',
    ]) {
      expect(validRedirectUri(bad), bad).toBe(false)
    }
  })
})

describe('parseAppAuthQuery', () => {
  it('parses a valid login request', () => {
    const r = parseAppAuthQuery(q())
    expect(r.ok).toBe(true)
    if (r.ok) {
      expect(r.request.device).toEqual({ name: 'Pixel 9', platform: 'android', appVersion: '2.0.0' })
      expect(r.request.epk).toBeNull()
    }
  })
  it('requires epk for prf and checks its size', () => {
    expect(parseAppAuthQuery(q({ intent: 'prf' }))).toEqual({ ok: false, error: 'epkRequired' })
    expect(parseAppAuthQuery(q({ intent: 'prf', epk: b64uEncode(new Uint8Array(31)) }))).toEqual({ ok: false, error: 'epk' })
    const ok = parseAppAuthQuery(q({ intent: 'prf', epk: b64uEncode(new Uint8Array(32).fill(7)) }))
    expect(ok.ok).toBe(true)
  })
  it('accepts reauth without epk and ignores none of the other checks', () => {
    const r = parseAppAuthQuery(q({ intent: 'reauth' }))
    expect(r.ok).toBe(true)
    if (r.ok) {
      expect(r.request.intent).toBe('reauth')
      expect(r.request.epk).toBeNull()
    }
    expect(parseAppAuthQuery(q({ intent: 'reauth', client: 'x' }))).toEqual({ ok: false, error: 'client' })
  })
  it('names the first problem', () => {
    expect(parseAppAuthQuery(q({ client: 'x' }))).toEqual({ ok: false, error: 'client' })
    expect(parseAppAuthQuery(q({ intent: 'root' }))).toEqual({ ok: false, error: 'intent' })
    expect(parseAppAuthQuery(q({ redirect_uri: 'https://evil.test' }))).toEqual({ ok: false, error: 'redirect' })
    expect(parseAppAuthQuery(q({ code_challenge: 'short' }))).toEqual({ ok: false, error: 'challenge' })
    expect(parseAppAuthQuery(q({ state: 'a b' }))).toEqual({ ok: false, error: 'state' })
    expect(parseAppAuthQuery(q({ device: enc({ name: 'x', platform: 'web', appVersion: '1' }) }))).toEqual({ ok: false, error: 'device' })
    expect(parseAppAuthQuery(q({ device: 'not base64 json' }))).toEqual({ ok: false, error: 'device' })
    for (const bad of ['nope', 123, '', '{0b7c1c0e-1111-4222-8333-444455556666}']) {
      expect(parseAppAuthQuery(q({ device: enc({ name: 'x', platform: 'android', appVersion: '1', installationId: bad }) }))).toEqual({ ok: false, error: 'device' })
    }
  })
})

describe('safeRedirectTarget', () => {
  it('only follows the validated redirect uri', () => {
    expect(safeRedirectTarget('shinsou://auth/callback?code=a&state=b', 'shinsou://auth/callback')).not.toBeNull()
    expect(safeRedirectTarget('https://evil.test/?code=a', 'shinsou://auth/callback')).toBeNull()
    expect(safeRedirectTarget('shinsou://auth/callbackX?code=a', 'shinsou://auth/callback')).toBeNull()
  })
})

describe('installationSecret in the device of the hand-off', () => {
  const dev = (secret: unknown) => enc({ name: 'x', platform: 'android', appVersion: '1', installationId: '0b7c1c0e-1111-4222-8333-444455556666', installationSecret: secret })
  it('is refused whatever it looks like: the address must not carry a secret', () => {
    for (const secret of [b64uEncode(new Uint8Array(32).fill(7)), '', 'x', 12, null]) {
      expect(parseAppAuthQuery(q({ device: dev(secret) }))).toEqual({ ok: false, error: 'device' })
    }
  })
})

describe('installationId in the device of the hand-off', () => {
  it('is kept, lower-cased, and left out when the app sends none', () => {
    const id = '0B7C1C0E-1111-4222-8333-444455556666'
    const q = (device: string) => (name: string) =>
      ({ client: 'shinsou-app', intent: 'login', redirect_uri: 'shinsou://auth/callback', code_challenge: 'A'.repeat(43), state: 's1', device })[name]
    const r = parseAppAuthQuery(q(enc({ name: 'Pixel', platform: 'android', appVersion: '1', installationId: id })))
    expect(r.ok && r.request.device).toEqual({ name: 'Pixel', platform: 'android', appVersion: '1', installationId: id.toLowerCase() })
    const none = parseAppAuthQuery(q(enc({ name: 'Pixel', platform: 'android', appVersion: '1' })))
    expect(none.ok && 'installationId' in none.request.device).toBe(false)
  })
})
