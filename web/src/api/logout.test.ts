// Sign-out names the sign-in this tab remembers, so a stale tab cannot end a newer sign-in.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

beforeEach(() => {
  document.cookie = 'shinsou_csrf=csrf-1; Path=/'
})
afterEach(() => {
  vi.unstubAllGlobals()
  document.cookie = 'shinsou_csrf=; Max-Age=0; Path=/'
})

describe('web logout', () => {
  it('sends the session id the tab remembers', async () => {
    vi.resetModules()
    const session = await import('./session')
    const auth = await import('./auth')
    session.setTokens({ accessToken: 'a', accessTokenExpiresAt: Date.now() + 600_000, userId: 'u1', sessionId: 's1' })
    const bodies: unknown[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        if (String(url).endsWith('/web/logout')) bodies.push(JSON.parse(String(init?.body ?? 'null')))
        return new Response(null, { status: 204 })
      }),
    )
    await auth.logout()
    expect(bodies).toEqual([{ sessionId: 's1' }])
  })

  it('names the sign-in it had when the click happened, and shares one request between repeated clicks', async () => {
    vi.resetModules()
    const session = await import('./session')
    const auth = await import('./auth')
    session.setTokens({ accessToken: 'a', accessTokenExpiresAt: Date.now() + 600_000, userId: 'u1', sessionId: 's1' })
    const bodies: unknown[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        if (String(url).endsWith('/web/logout')) bodies.push(JSON.parse(String(init?.body ?? 'null')))
        return new Response(null, { status: 204 })
      }),
    )
    const first = auth.logout()
    const second = auth.logout() // identity is already being forgotten when this runs
    await Promise.all([first, second])
    expect(bodies).toEqual([{ sessionId: 's1' }])
  })

  it('does not ask the server to end the cookie\'s sign-in when the tab has no identity', async () => {
    vi.resetModules()
    const auth = await import('./auth')
    const fetchMock = vi.fn(async () => new Response(null, { status: 204 }))
    vi.stubGlobal('fetch', fetchMock)
    await auth.logout()
    expect(fetchMock).not.toHaveBeenCalled()
  })
})
