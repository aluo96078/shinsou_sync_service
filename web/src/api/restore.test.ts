// A restore that fails for a transient reason is retried; a logout that cannot take the lock says so.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

beforeEach(() => {
  document.cookie = 'shinsou_csrf=csrf-1; Path=/'
  localStorage.clear()
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.useRealTimers()
  document.cookie = 'shinsou_csrf=; Max-Age=0; Path=/'
})

const ok = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })

describe('sessionReady', () => {
  it('does not cache a transient failure: the next call tries again and restores the session', async () => {
    vi.resetModules()
    vi.stubGlobal('navigator', { ...navigator, locks: undefined })
    let n = 0
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (String(url).endsWith('/web/refresh')) {
          if (n++ === 0) throw new TypeError('offline')
          return ok({ accessToken: 'a', accessTokenExpiresAt: Date.now() + 600_000, userId: 'u1', sessionId: 's1' })
        }
        return ok({ id: 'u1', username: 'alice', role: 'user' })
      }),
    )
    const auth = await import('./auth')
    const session = await import('./session')
    await auth.sessionReady()
    expect(session.session.user).toBeNull() // not restored, and not decided either
    await auth.sessionReady() // a later call (the visibility handler makes it too) restores
    expect(session.session.user?.username).toBe('alice')
  })

  it('a definite answer is kept: a refused cookie does not retry', async () => {
    vi.resetModules()
    vi.stubGlobal('navigator', { ...navigator, locks: undefined })
    const fetchMock = vi.fn(async () => new Response(null, { status: 401 }))
    vi.stubGlobal('fetch', fetchMock)
    const auth = await import('./auth')
    await auth.sessionReady()
    await auth.sessionReady()
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })
})

describe('restore reads /me with retries', () => {
  const tokens = () => ok({ accessToken: 'a', accessTokenExpiresAt: Date.now() + 600_000, userId: 'u1', sessionId: 's1' })

  it('waits out a 429 (Retry-After) and then restores', async () => {
    vi.resetModules()
    vi.useFakeTimers()
    vi.stubGlobal('navigator', { ...navigator, locks: undefined })
    let me = 0
    const times: number[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (String(url).endsWith('/web/refresh')) return tokens()
        times.push(Date.now())
        if (me++ === 0) {
          return new Response(JSON.stringify({ error: { code: 'rate_limited', message: 'slow', retryAfterSeconds: 3 } }), {
            status: 429,
            headers: { 'Content-Type': 'application/json', 'Retry-After': '3' },
          })
        }
        return ok({ id: 'u1', username: 'alice', role: 'user' })
      }),
    )
    const auth = await import('./auth')
    const session = await import('./session')
    const p = auth.sessionReady()
    await vi.advanceTimersByTimeAsync(10_000)
    await p
    expect(session.session.user?.username).toBe('alice')
    expect(times).toHaveLength(2)
    expect(times[1]! - times[0]!).toBeGreaterThanOrEqual(3000) // it waited the Retry-After, not a tight loop
  })

  it('a transient /me failure keeps the tokens and is not settled; a 401 clears the session', async () => {
    vi.resetModules()
    vi.useFakeTimers()
    vi.stubGlobal('navigator', { ...navigator, locks: undefined })
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => (String(url).endsWith('/web/refresh') ? tokens() : new Response(null, { status: 503 }))),
    )
    let auth = await import('./auth')
    let session = await import('./session')
    let p = auth.sessionReady()
    await vi.advanceTimersByTimeAsync(10_000)
    await p
    expect(session.session.user).toBeNull()
    expect(session.session.accessToken).toBe('a') // the refresh worked: not thrown away
    vi.resetModules()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) =>
        String(url).endsWith('/web/refresh')
          ? tokens()
          : new Response(JSON.stringify({ error: { code: 'unauthorized', message: 'no' } }), { status: 401, headers: { 'Content-Type': 'application/json' } }),
      ),
    )
    auth = await import('./auth')
    session = await import('./session')
    p = auth.sessionReady()
    await vi.advanceTimersByTimeAsync(10_000)
    await p
    expect(session.session.accessToken).toBeNull()
  })
})

describe('logout without the lock', () => {
  it('rejects with a retryable error, keeps the local session and sends nothing', async () => {
    vi.resetModules()
    vi.useFakeTimers()
    vi.stubGlobal('navigator', { ...navigator, locks: undefined })
    const fetchMock = vi.fn(async () => new Response(null, { status: 204 }))
    vi.stubGlobal('fetch', fetchMock)
    localStorage.setItem('shinsou-refresh', JSON.stringify({ owner: 'other-tab', expires: Date.now() + 3_600_000 }))
    const session = await import('./session')
    const auth = await import('./auth')
    const { LeaseTimeoutError } = await import('@/lib/leaseLock')
    session.setTokens({ accessToken: 'a', accessTokenExpiresAt: Date.now() + 600_000, userId: 'u1', sessionId: 's1' })
    const p = auth.logout().catch((e: unknown) => e)
    await vi.advanceTimersByTimeAsync(20_000)
    expect(await p).toBeInstanceOf(LeaseTimeoutError)
    expect(fetchMock).not.toHaveBeenCalled()
    expect(session.session.accessToken).toBe('a') // still signed in here: no fake success
    expect(session.currentSessionId()).toBe('s1')
  })
})

describe('Retry-After from the header only, as an HTTP-date, or too long to wait for', () => {
  const tokens = () => ok({ accessToken: 'a', accessTokenExpiresAt: Date.now() + 600_000, userId: 'u1', sessionId: 's1' })

  async function restoreWith(retryAfter: () => string) {
    vi.resetModules()
    vi.useFakeTimers()
    vi.stubGlobal('navigator', { ...navigator, locks: undefined })
    const times: number[] = []
    let me = 0
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (String(url).endsWith('/web/refresh')) return tokens()
        times.push(Date.now())
        if (me++ === 0) return new Response('busy', { status: 429, headers: { 'Retry-After': retryAfter() } }) // no JSON body
        return ok({ id: 'u1', username: 'alice', role: 'user' })
      }),
    )
    const auth = await import('./auth')
    const session = await import('./session')
    return { auth, session, times }
  }

  it('waits for a header-only delta-seconds value', async () => {
    const { auth, session, times } = await restoreWith(() => '4')
    const p = auth.sessionReady()
    await vi.advanceTimersByTimeAsync(10_000)
    await p
    expect(session.session.user?.username).toBe('alice')
    expect(times[1]! - times[0]!).toBeGreaterThanOrEqual(4000)
  })

  it('waits for an HTTP-date', async () => {
    const { auth, session, times } = await restoreWith(() => new Date(Date.now() + 5000).toUTCString())
    const p = auth.sessionReady()
    await vi.advanceTimersByTimeAsync(10_000)
    await p
    expect(session.session.user?.username).toBe('alice')
    expect(times[1]! - times[0]!).toBeGreaterThanOrEqual(3000) // an HTTP-date has whole-second resolution
  })

  it('a wait over the budget is not slept through: the restore is unsettled and the next attempt waits for it', async () => {
    const { auth, session, times } = await restoreWith(() => '60')
    const p = auth.sessionReady()
    await vi.advanceTimersByTimeAsync(1_000)
    await p // returned without sitting through 60 seconds
    expect(session.session.user).toBeNull()
    expect(times).toHaveLength(1)
    await vi.advanceTimersByTimeAsync(61_000) // the scheduled retry runs once the Retry-After is over
    expect(times).toHaveLength(2)
    expect(session.session.user?.username).toBe('alice')
  })
})

describe('a sign-in whose request got no answer', () => {
  const loginBody = { username: 'alice', password: 'pw' } as never
  const tokens = (attemptId?: string) =>
    ok({ accessToken: 'a', accessTokenExpiresAt: Date.now() + 600_000, userId: 'u1', sessionId: 's1', ...(attemptId ? { attemptId } : {}) })

  /** The login request never answers. probe says what the session in the browser's cookie is. */
  async function run(probe: (url: string, attemptId: string) => Response | Promise<Response>) {
    vi.resetModules()
    vi.stubGlobal('navigator', { ...navigator, locks: undefined })
    let attemptId = ''
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        if (String(url).endsWith('/web/login')) {
          attemptId = (JSON.parse(String(init?.body)) as { attemptId: string }).attemptId
          throw new TypeError('timed out') // the answer never came
        }
        return probe(String(url), attemptId)
      }),
    )
    const auth = await import('./auth')
    const session = await import('./session')
    const result = await auth.login(loginBody).then(() => 'ok', (e: unknown) => e)
    return { result, session, attemptId: () => attemptId }
  }
  const me = () => ok({ id: 'u1', username: 'alice', role: 'user' })

  it('the request carries an attempt id, and the session that answers it is adopted', async () => {
    const { result, session, attemptId } = await run((u, a) => (u.endsWith('/web/refresh') ? tokens(a) : me()))
    expect(attemptId()).toMatch(/^[A-Za-z0-9_-]{16,64}$/)
    expect(result).toBe('ok')
    expect(session.session.user?.username).toBe('alice')
  })

  it('a cookie the browser already had (another attempt, or none) is not taken for this sign-in', async () => {
    for (const probe of [(u: string) => (u.endsWith('/web/refresh') ? tokens('some-older-attempt-id') : me()), (u: string) => (u.endsWith('/web/refresh') ? tokens() : me())]) {
      const { result, session } = await run(probe)
      expect(result).toMatchObject({ code: 'network' })
      expect(session.session.accessToken).toBeNull()
      expect(session.session.user).toBeNull()
    }
  })

  it('another tab signed in meanwhile: its session is not adopted by this attempt either', async () => {
    const { result, session } = await run((u) => (u.endsWith('/web/refresh') ? tokens('attempt-of-the-other-tab') : me()))
    expect(result).toMatchObject({ code: 'network' })
    expect(session.session.user).toBeNull()
  })

  it('the server refused the cookie, or the probe cannot answer: nothing is adopted and the error is thrown', async () => {
    for (const probe of [() => new Response(null, { status: 401 }), () => { throw new TypeError('still offline') }]) {
      const { result, session } = await run(probe as never)
      expect(result).toMatchObject({ code: 'network' })
      expect(session.session.user).toBeNull()
    }
  })
})

describe('a slow refresh answer from an earlier sign-in', () => {
  it('is dropped when the tab signed in again meanwhile', async () => {
    vi.resetModules()
    vi.stubGlobal('navigator', { ...navigator, locks: undefined })
    let release!: () => void
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (String(url).endsWith('/web/refresh')) {
          await new Promise<void>((r) => (release = r))
          return new Response(JSON.stringify({ error: { code: 'session_expired', message: 'x' } }), { status: 401, headers: { 'Content-Type': 'application/json' } })
        }
        return ok({ accessToken: 'new', accessTokenExpiresAt: Date.now() + 600_000, userId: 'u2', sessionId: 's2', user: { id: 'u2', username: 'bob', role: 'user' } })
      }),
    )
    const session = await import('./session')
    const auth = await import('./auth')
    session.setTokens({ accessToken: 'old', accessTokenExpiresAt: Date.now() + 600_000, userId: 'u1', sessionId: 's1' })
    const slow = session.refreshSession() // sent in the old sign-in
    await vi.waitFor(() => expect(release).toBeTypeOf('function'))
    await auth.login({ username: 'bob', password: 'pw' } as never) // the tab signs in as bob meanwhile
    release()
    expect(await slow).toBe('failed') // not "denied": it must not sign bob out
    expect(session.session.sessionExpired).toBe(false)
    expect(session.session.accessToken).toBe('new')
    expect(session.session.user?.username).toBe('bob')
  })
})
