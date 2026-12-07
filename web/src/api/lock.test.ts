// 登入／註冊／passkey verify 與 refresh 共用同一把鎖；匯出類 body 讀取在身分改變時中止。
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const jsonResponse = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
const session = { accessToken: 'tok', accessTokenExpiresAt: Date.now() + 600_000, user: { id: 'U' }, userId: 'U', sessionId: 's' }

async function load(webauthn = true) {
  vi.resetModules()
  if (webauthn) {
    vi.doMock('@/lib/webauthn', () => ({
      getAssertion: vi.fn(async () => ({ credential: { id: 'c' }, credentialId: 'c' })),
      createCredential: vi.fn(async () => ({ credential: { id: 'c' } })),
    }))
  }
  const s = await import('./session')
  const auth = await import('./auth')
  const client = await import('./client')
  return { s, auth, client }
}

beforeEach(() => {
  document.cookie = 'shinsou_csrf=c1; Path=/'
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.doUnmock('@/lib/webauthn')
  document.cookie = 'shinsou_csrf=; Max-Age=0; Path=/'
})

/** 用假的 navigator.locks 記錄誰在持鎖時送出了 fetch。 */
function stubLocks() {
  let held = 0
  const state = { held: () => held, maxHeld: 0 }
  vi.stubGlobal('navigator', {
    locks: {
      request: async (_n: string, fn: () => Promise<unknown>) => {
        held++
        state.maxHeld = Math.max(state.maxHeld, held)
        try {
          return await fn()
        } finally {
          held--
        }
      },
    },
  })
  return state
}

describe('web cookie 競態：共用 Web Lock', () => {
  it('login 與 register 在持鎖期間送出請求', async () => {
    const locks = stubLocks()
    const heldAt: Record<string, number> = {}
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      heldAt[url] = locks.held()
      return jsonResponse(200, { ...session, user: { id: 'U' } })
    }))
    const { auth } = await load()
    await auth.login({ username: 'u', password: 'p' } as never)
    await auth.register({ username: 'u', password: 'p' } as never)
    expect(heldAt['/api/v1/web/login']).toBe(1)
    expect(heldAt['/api/v1/web/register']).toBe(1)
  })

  it('passkey：等使用者操作期間不持鎖，只有送出 verify 時持鎖', async () => {
    const locks = stubLocks()
    const heldAt: Record<string, number> = {}
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      heldAt[url] = locks.held()
      if (url.endsWith('/options')) return jsonResponse(200, { ceremonyId: 'z', publicKey: {} })
      return jsonResponse(200, { ...session, user: { id: 'U' } })
    }))
    const { auth } = await load()
    await auth.loginWithPasskey()
    expect(heldAt['/api/v1/web/passkey/options']).toBe(0)
    expect(heldAt['/api/v1/web/passkey/verify']).toBe(1)
  })

  it('refresh 不取鎖：登入持鎖時 refresh 照常送出（工作階段 cookie 不輪替）', async () => {
    const locks = stubLocks()
    const heldAt: Record<string, number> = {}
    let releaseLogin!: () => void
    const order: string[] = []
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      heldAt[url] = locks.held()
      if (url === '/api/v1/web/login') {
        order.push('login:start')
        await new Promise<void>((r) => (releaseLogin = r))
        order.push('login:end')
        return jsonResponse(200, { ...session, user: { id: 'U' } })
      }
      order.push('refresh')
      return jsonResponse(200, session)
    }))
    const { auth, s } = await load()
    s.setTokens({ accessToken: 'old', accessTokenExpiresAt: Date.now() + 600_000, userId: 'U', sessionId: 's' }) // already signed in as the same session
    const p1 = auth.login({ username: 'u', password: 'p' } as never)
    await vi.waitFor(() => expect(order).toEqual(['login:start']))
    await s.refreshSession() // does not wait for the sign-in
    expect(order).toEqual(['login:start', 'refresh'])
    expect(heldAt['/api/v1/web/refresh']).toBe(1) // only the login holds the lock; refresh did not add one
    releaseLogin()
    await p1
  })

  it('沒有 Web Locks：兩個登入類呼叫仍然互斥', async () => {
    vi.stubGlobal('navigator', {})
    const order: string[] = []
    let releaseFirst!: () => void
    let n = 0
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      if (url === '/api/v1/web/login') {
        const me = ++n
        order.push(`login${me}:start`)
        if (me === 1) await new Promise<void>((r) => (releaseFirst = r))
        order.push(`login${me}:end`)
      }
      return jsonResponse(200, { ...session, user: { id: 'U' } })
    }))
    const { auth } = await load()
    const p1 = auth.login({ username: 'u', password: 'p' } as never)
    await vi.waitFor(() => expect(order).toEqual(['login1:start']))
    const p2 = auth.login({ username: 'u', password: 'p' } as never)
    await new Promise((r) => setTimeout(r, 40))
    expect(order).toEqual(['login1:start']) // the second one waits for the lease
    releaseFirst()
    await p1
    await p2
    expect(order).toEqual(['login1:start', 'login1:end', 'login2:start', 'login2:end'])
  })
})

describe('body 讀取追蹤', () => {
  it('blob 下載在 headers 後 body 讀取中，身分改變會中止', async () => {
    let bodyStarted!: () => void
    const started = new Promise<void>((r) => (bodyStarted = r))
    vi.stubGlobal('fetch', vi.fn(async (_u: string, init?: RequestInit) => {
      const signal = init?.signal as AbortSignal
      const body = new ReadableStream({
        start(c) {
          c.enqueue(new TextEncoder().encode('part'))
          bodyStarted()
          signal.addEventListener('abort', () => c.error(signal.reason))
        },
      })
      return new Response(body, { status: 200 })
    }))
    const { client } = await load()
    const p = client.blob('GET', '/api/v1/me/export').catch((e: unknown) => e)
    await started
    client.abortAllRequests() // 身分改變時 session.onIdentityChange 會呼叫它
    expect(await p).toMatchObject({ name: 'AbortError' })
  })

  it('blob 正常讀完回傳內容與 Content-Disposition', async () => {
    vi.stubGlobal('fetch', vi.fn(async () =>
      new Response('hello', { status: 200, headers: { 'Content-Disposition': 'attachment; filename="x.json"' } }),
    ))
    const { client } = await load()
    const r = await client.blob('GET', '/api/v1/me/export')
    expect(await r.blob.text()).toBe('hello')
    expect(r.contentDisposition).toContain('x.json')
  })
})
