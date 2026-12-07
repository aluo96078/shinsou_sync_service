// H1：另一分頁登入 B 後，A 分頁的 401 → refresh 讀到 B 的共用 cookie，不能以 B 的 token 重送。
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const jsonResponse = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
const apiError = (status: number, code: string) => jsonResponse(status, { error: { code, message: code } })

function setCookie(value: string | null) {
  document.cookie = value === null ? 'shinsou_csrf=; Max-Age=0; Path=/' : `shinsou_csrf=${value}; Path=/`
}

async function load() {
  vi.resetModules()
  const session = await import('./session')
  const client = await import('./client')
  const e2ee = await import('@/e2ee')
  const store = await import('@/stores/e2ee')
  return { ...session, ...client, e2ee, store }
}

const tokens = (userId: string, sessionId: string, accessToken: string) => ({
  accessToken,
  accessTokenExpiresAt: Date.now() + 600_000,
  userId,
  sessionId,
})

beforeEach(() => setCookie('csrf-1'))
afterEach(() => {
  vi.unstubAllGlobals()
  setCookie(null)
})

async function scenario(refreshBody: ReturnType<typeof tokens>) {
  const calls: { url: string; auth?: string }[] = []
  const pending: { signal?: AbortSignal | null }[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      const auth = (init?.headers as Record<string, string> | undefined)?.Authorization
      calls.push({ url, ...(auth ? { auth } : {}) })
      if (url === '/api/v1/web/refresh') return jsonResponse(200, refreshBody)
      if (url === '/api/v1/slow') {
        pending.push({ signal: init?.signal })
        return new Promise<Response>((_, reject) =>
          init?.signal?.addEventListener('abort', () => reject(init.signal!.reason)),
        )
      }
      return apiError(401, 'unauthorized')
    }),
  )
  const m = await load()
  await m.e2ee.getSodium()
  m.setTokens(tokens('A', 'sess-A', 'tok-A'))
  m.session.user = { id: 'A', encryption: 'e2ee', epoch: 1 } as never
  m.e2ee.setUnlocked('A', 1, new Uint8Array(32).fill(1))
  return { m, calls, pending }
}

describe('refresh 回來的身分與本分頁不同', () => {
  for (const [name, body] of [
    ['另一個使用者 B', tokens('B', 'sess-B', 'tok-B')],
    ['同一使用者重新登入（sessionId 改變）', tokens('A', 'sess-A2', 'tok-A2')],
  ] as const) {
    it(`${name}：不重送、鎖 vault、abort 進行中請求、清掉使用者`, async () => {
      const { m, calls, pending } = await scenario(body)
      const lost = vi.fn()
      m.onAuthLost(lost)
      const slow = m.json('GET', '/api/v1/slow')
      const slowResult = slow.catch((e: unknown) => e)
      await vi.waitFor(() => expect(pending).toHaveLength(1))

      await expect(m.json('GET', '/api/v1/me')).rejects.toMatchObject({ name: 'AbortError' })

      // 原請求只送過一次（舊 token），沒有以 B 的 token 重送
      expect(calls.filter((c) => c.url === '/api/v1/me')).toEqual([{ url: '/api/v1/me', auth: 'Bearer tok-A' }])
      expect(calls.some((c) => c.auth === `Bearer ${body.accessToken}`)).toBe(false)
      expect(m.session.accessToken).toBeNull()
      expect(m.session.user).toBeNull()
      expect(m.session.identityChanged).toBe(true)
      expect(lost).toHaveBeenCalledTimes(1)
      // vault 已鎖、generation 遞增
      expect(m.e2ee.e2eeState.status).toBe('locked')
      expect(m.e2ee.getAmk('A', 1)).toBeNull()
      // 進行中的請求被 abort
      expect(pending[0]!.signal?.aborted).toBe(true)
      expect(await slowResult).toMatchObject({ name: 'AbortError' })
    })
  }

  it('同一身分的 refresh 照常重送', async () => {
    const { m, calls } = await scenario(tokens('A', 'sess-A', 'tok-A2'))
    await expect(m.json('GET', '/api/v1/me')).rejects.toMatchObject({ status: 401 })
    expect(calls.filter((c) => c.url === '/api/v1/me').map((c) => c.auth)).toEqual(['Bearer tok-A', 'Bearer tok-A2'])
    expect(m.session.identityChanged).toBe(false)
  })

  it('重新登入（setTokens 帶新 id）清掉 identityChanged', async () => {
    const { m } = await scenario(tokens('B', 'sess-B', 'tok-B'))
    await expect(m.json('GET', '/api/v1/me')).rejects.toBeTruthy()
    expect(m.session.identityChanged).toBe(true)
    m.setTokens(tokens('B', 'sess-B', 'tok-B'))
    expect(m.session.identityChanged).toBe(false)
  })
})

describe('同分頁登出／換帳號', () => {
  async function slowScenario(reader: 'json' | 'blob' = 'json') {
    const { m, pending } = await scenario(tokens('A', 'sess-A', 'tok-A'))
    // body 讀取中的請求：headers 先到，body 永遠不結束，直到被 abort
    vi.stubGlobal(
      'fetch',
      vi.fn(async (_url: string, init?: RequestInit) => {
        pending.push({ signal: init?.signal })
        return new Promise<Response>((_, reject) =>
          init?.signal?.addEventListener('abort', () => reject(init.signal!.reason)),
        )
      }),
    )
    const p = (reader === 'json' ? m.json('GET', '/api/v1/slow') : m.blob('GET', '/api/v1/export')).catch(
      (e: unknown) => e,
    )
    await vi.waitFor(() => expect(pending).toHaveLength(1))
    return { m, pending, p }
  }

  it('A 進行中同分頁 clearSession：請求被 abort、結果不交付、vault 已鎖', async () => {
    const { m, pending, p } = await slowScenario()
    m.clearSession()
    expect(pending[0]!.signal?.aborted).toBe(true)
    expect(await p).toMatchObject({ name: 'AbortError' })
    expect(m.e2ee.e2eeState.status).toBe('locked')
    expect(m.e2ee.getAmk('A', 1)).toBeNull()
  })

  it('A 進行中同分頁登入 B（setTokens 帶新身分）：請求被 abort、vault 已鎖', async () => {
    const { m, pending, p } = await slowScenario()
    m.setTokens(tokens('B', 'sess-B', 'tok-B'))
    expect(pending[0]!.signal?.aborted).toBe(true)
    expect(await p).toMatchObject({ name: 'AbortError' })
    expect(m.e2ee.e2eeState.status).toBe('locked')
    expect(m.e2ee.getAmk('A', 1)).toBeNull()
  })

  it('同帳號重新登入（sessionId 改變）同樣中止並鎖 vault', async () => {
    const { m, p } = await slowScenario('blob')
    m.setTokens(tokens('A', 'sess-A2', 'tok-A2'))
    expect(await p).toMatchObject({ name: 'AbortError' })
    expect(m.e2ee.e2eeState.status).toBe('locked')
  })

  it('身分在 body 讀完前改變（沒有 abort 也不交付）：丟 AbortError', async () => {
    const { m } = await scenario(tokens('A', 'sess-A', 'tok-A'))
    vi.stubGlobal('fetch', vi.fn(async () => jsonResponse(200, { ok: true })))
    const r = m
      .readBody('GET', '/api/v1/x', {}, async (res) => {
        const v = await res.json()
        m.setTokens(tokens('B', 'sess-B', 'tok-B'))
        return v
      })
      .catch((e: unknown) => e)
    expect(await r).toMatchObject({ name: 'AbortError' })
  })

  it('401 refresh 之後、重送前身分已變：不重送', async () => {
    const { m, calls } = await scenario(tokens('A', 'sess-A', 'tok-A2'))
    const original = globalThis.fetch as unknown as (url: string, init?: RequestInit) => Promise<Response>
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        const res = await original(url, init)
        // refresh 完成的同時，同分頁登入了 B
        if (url === '/api/v1/web/refresh') m.setTokens(tokens('B', 'sess-B', 'tok-B'))
        return res
      }),
    )
    await expect(m.json('GET', '/api/v1/me')).rejects.toMatchObject({ name: 'AbortError' })
    expect(calls.filter((c) => c.url === '/api/v1/me')).toHaveLength(1)
  })
})
