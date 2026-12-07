import { withLease } from '@/lib/leaseLock'
import { reactive } from 'vue'
import { readCsrfCookie } from '@/lib/cookies'
import { LOCKED_REQUEST_TIMEOUT_MS } from './timeouts'
import { retryAfterMs } from '@/lib/retryAfter'
import type { User, WebTokens } from './types'

/**
 * In-memory session. The access token is never written to localStorage, sessionStorage or a
 * cookie; the refresh token lives in an HttpOnly cookie the page cannot read.
 */
export const session = reactive<{
  accessToken: string | null
  expiresAt: number
  user: User | null
  /** 另一個分頁換了帳號或重新登入：本分頁的身分已失效，登入頁據此顯示說明。 */
  identityChanged: boolean
  /** 工作階段已過期（閒置或絕對上限）或是升級前的舊登入：登入頁據此顯示「請重新登入」。 */
  sessionExpired: boolean
  /** 工作階段的絕對上限（unix 毫秒）；未知為 0。 */
  sessionExpiresAt: number
}>({ accessToken: null, expiresAt: 0, user: null, identityChanged: false, sessionExpired: false, sessionExpiresAt: 0 })

/** The cross-tab lock of the calls that write the session cookies (sign-in, sign-out). Refresh does not take it. */
export const REFRESH_LOCK = 'shinsou-refresh'
/** Refresh this long before the access token expires. */
export const REFRESH_LEAD_MS = 60_000

/** `identity`：refresh 回來的 userId／sessionId 與本分頁登入時記住的不同（另一分頁換了帳號）。 */
export type RefreshResult = 'ok' | 'denied' | 'failed' | 'identity'

/** 本分頁登入（或首次 refresh）時記住的身分：伺服器端的使用者與 session id。 */
interface Identity {
  userId: string
  sessionId: string
}
let identity: Identity | null = null
const identityHandlers = new Set<() => void>()

/** 目前身分（userId+sessionId）的比對用字串；未登入為 null。請求發出時記下，交付結果前再核對。 */
export function currentIdentityKey(): string | null {
  return identity ? `${identity.userId}\u0000${identity.sessionId}` : null
}

/** 本分頁記住的 session id；未登入為 null。登出請求帶它，伺服器只在仍是同一次登入時才撤銷。 */
export function currentSessionId(): string | null {
  return identity ? identity.sessionId : null
}

/** 執行所有已註冊的身分清理（鎖 vault、abort 進行中請求與 body 讀取）；單一失敗不擋其餘。 */
function runIdentityHandlers(): void {
  for (const h of [...identityHandlers]) {
    try {
      h()
    } catch {
      // 一個清理失敗不能擋住其餘清理
    }
  }
}

/** 身分改變時要做的清理（鎖 vault、abort 進行中請求），由各模組自行註冊以避免循環匯入。 */
export function onIdentityChange(handler: () => void): () => void {
  identityHandlers.add(handler)
  return () => identityHandlers.delete(handler)
}

/**
 * The sign-in generation: it changes whenever the tab signs in, signs out or changes identity. A refresh
 * remembers the generation it was sent in and drops its answer when it moved (a slow answer for the old
 * session must not clear, or be adopted by, the new one).
 */
let generation = 0
export function currentGeneration(): number {
  return generation
}

let timer: ReturnType<typeof setTimeout> | null = null
let inflight: Promise<RefreshResult> | null = null
let authLostHandler: (() => void) | null = null

export function isSignedIn(): boolean {
  return session.user !== null
}

export function onAuthLost(handler: (() => void) | null): void {
  authLostHandler = handler
}

export function setTokens(
  tokens: Pick<WebTokens, 'accessToken' | 'accessTokenExpiresAt'> & { userId?: string; sessionId?: string; sessionExpiresAt?: number },
): void {
  if (typeof tokens.userId === 'string' && typeof tokens.sessionId === 'string') {
    // 同一分頁直接換帳號或重新登入（身分與記住的不同）：先清理舊身分的請求與 vault，再採用新 token。
    if (identity && (identity.userId !== tokens.userId || identity.sessionId !== tokens.sessionId)) {
      runIdentityHandlers()
    }
  }
  session.accessToken = tokens.accessToken
  session.expiresAt = tokens.accessTokenExpiresAt
  session.sessionExpired = false
  if (typeof tokens.sessionExpiresAt === 'number') session.sessionExpiresAt = tokens.sessionExpiresAt
  if (typeof tokens.userId === 'string' && typeof tokens.sessionId === 'string') {
    if (!identity || identity.userId !== tokens.userId || identity.sessionId !== tokens.sessionId) generation++
    identity = { userId: tokens.userId, sessionId: tokens.sessionId }
    session.identityChanged = false
  }
  scheduleRefresh()
}

export function clearSession(): void {
  // 登出、換帳號、刪除帳號等所有清掉身分的路徑都先通知清理（鎖 vault、abort 進行中請求）。
  runIdentityHandlers()
  session.accessToken = null
  session.expiresAt = 0
  session.user = null
  session.identityChanged = false
  identity = null
  generation++
  if (timer) clearTimeout(timer)
  timer = null
}

/**
 * refresh 讀到的 cookie 屬於另一個身分（另一分頁登入了別的帳號，或同帳號重新登入）：
 * 先通知清理（鎖 vault、abort 進行中請求），再清掉本分頁的 token 與使用者，
 * 絕不採用新身分的 token，並導向登入頁讓使用者重新確認。
 */
function handleIdentityChanged(): void {
  // clearSession 會先執行所有身分清理。
  clearSession()
  session.identityChanged = true
  authLostHandler?.()
}

/** Clears the session and lets the router send the user to the sign-in page. */
export function handleAuthLost(): void {
  const wasSignedIn = session.user !== null || session.accessToken !== null
  clearSession()
  if (wasSignedIn) authLostHandler?.()
}

function scheduleRefresh(): void {
  if (timer) clearTimeout(timer)
  timer = null
  if (!session.accessToken) return
  const delay = Math.max(session.expiresAt - Date.now() - REFRESH_LEAD_MS, 5_000)
  timer = setTimeout(() => {
    void refreshSession().then((r) => {
      if (r === 'denied') handleAuthLost()
    })
  }, delay)
}

/** True when the token expires within the refresh lead time (used when a tab wakes up). */
export function tokenIsStale(): boolean {
  return session.accessToken !== null && session.expiresAt - Date.now() < REFRESH_LEAD_MS
}

/**
 * Runs fn while holding the cross-tab lock that guards the session cookies. Anything that reads
 * the CSRF cookie and then sends it (refresh, logout), or that makes the server rotate the cookies
 * (login, register, passkey verify), has to run under it, or a rotation in
 * another tab can slip in between.
 */
export async function withRefreshLock<T>(fn: () => Promise<T>): Promise<T> {
  const locks = typeof navigator !== 'undefined' ? navigator.locks : undefined
  if (locks && typeof locks.request === 'function') return locks.request(REFRESH_LOCK, fn)
  // No Web Locks (an old browser, an insecure context): tabs exclude each other with a localStorage
  // lease, and calls in this tab queue behind each other (lib/leaseLock).
  return withLease(REFRESH_LOCK, fn)
}

async function doRefresh(): Promise<RefreshResult> {
  const first = await refreshOnce(readCsrfCookie())
  if (first !== 'denied') return first
  // A refusal while the csrf cookie changed under us means another tab signed in meanwhile (a new
  // session, so a new cookie and token): read the cookie again and try once more before treating
  // the session as gone.
  const now = readCsrfCookie()
  return now && now !== lastSentCsrf ? refreshOnce(now) : first
}

let lastSentCsrf: string | null = null

/** 401 session_expired: the session ran out (idle or absolute limit) or is an old-design login; the login page says so. */
async function noteSessionExpired(res: Response, gen: number): Promise<void> {
  try {
    const body = (await res.json()) as { error?: { code?: string } }
    if (gen === generation && body.error?.code === 'session_expired') session.sessionExpired = true
  } catch {
    // no readable body: a plain denial
  }
}

let retryNotBefore = 0

/** Remembers how long a 429 asked to wait (header seconds or HTTP-date, else `bodySeconds`) so retries wait for it. */
export function noteRetryAfter(header: string | null, bodySeconds?: unknown): void {
  let ms = retryAfterMs(header, bodySeconds) ?? 1000
  if (ms <= 0) ms = 1000
  retryNotBefore = Math.max(retryNotBefore, Date.now() + ms)
}

/** Milliseconds until the last Retry-After has passed (0 when it has). */
export function retryAfterRemaining(): number {
  return Math.max(0, retryNotBefore - Date.now())
}

/** Waits until the last Retry-After has passed. */
export function waitForRetryAfter(): Promise<void> {
  const ms = retryAfterRemaining()
  return ms > 0 ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve()
}

async function refreshOnce(csrf: string | null): Promise<RefreshResult> {
  lastSentCsrf = csrf
  if (!csrf) return 'denied'
  // The whole exchange (headers and body) is bounded and abortable: the cross-tab lock is released
  // only when this function returns, i.e. after the request has really ended.
  const ctl = new AbortController()
  const timer = setTimeout(() => ctl.abort(), LOCKED_REQUEST_TIMEOUT_MS)
  const gen = generation
  try {
    let res: Response
    try {
      res = await fetch('/api/v1/web/refresh', {
        method: 'POST',
        headers: {
          'X-CSRF-Token': csrf,
          'Shinsou-Api-Version': '1',
          Accept: 'application/json',
        },
        signal: ctl.signal,
      })
    } catch {
      return 'failed'
    }
    // The answer belongs to the sign-in the request was sent in. If the tab signed in, out or changed
    // identity meanwhile, it says nothing about the session it has now: drop it, whatever it is.
    if (gen !== generation) return 'failed'
    if (res.status === 401 || res.status === 403) {
      if (res.status === 401) await noteSessionExpired(res, gen)
      return gen !== generation ? 'failed' : 'denied'
    }
    if (res.status === 429) noteRetryAfter(res.headers.get('Retry-After'))
    if (!res.ok) return 'failed'
    try {
      const body = (await res.json()) as WebTokens
      if (gen !== generation) return 'failed'
      if (typeof body.accessToken !== 'string') return 'failed'
      // 伺服器 refresh 回應帶 userId／sessionId；與記住的不同就是身分改變，不採用這個 token。
      if (
        identity &&
        typeof body.userId === 'string' &&
        typeof body.sessionId === 'string' &&
        (body.userId !== identity.userId || body.sessionId !== identity.sessionId)
      ) {
        handleIdentityChanged()
        return 'identity'
      }
      setTokens(body)
      return 'ok'
    } catch {
      return 'failed'
    }
  } finally {
    clearTimeout(timer)
  }
}

/**
 * Obtains a new access token from the web session cookie. Concurrent callers in this tab share one
 * request. Across tabs nothing is serialised: the session cookie never rotates and the server
 * writes no cookie here, so any number of tabs may refresh at once (docs/spec/web.md section 1.7).
 */
export function refreshSession(): Promise<RefreshResult> {
  if (!inflight) {
    inflight = doRefresh().finally(() => {
      inflight = null
    })
  }
  return inflight
}

/**
 * After a sign-in whose answer never came: asks the server (the session cookie, if any) which sign-in
 * attempt made the session and adopts it only when it is `attemptId`. 'mine': adopted (tokens set).
 * 'other': a different session or none (a cookie the browser already had, another tab's sign-in):
 * nothing is changed. 'unknown': the probe itself did not get an answer.
 */
export async function probeSignIn(attemptId: string): Promise<'mine' | 'other' | 'unknown'> {
  const csrf = readCsrfCookie()
  if (!csrf) return 'other'
  const gen = generation
  const ctl = new AbortController()
  const timer = setTimeout(() => ctl.abort(), LOCKED_REQUEST_TIMEOUT_MS)
  try {
    const res = await fetch('/api/v1/web/refresh', {
      method: 'POST',
      headers: { 'X-CSRF-Token': csrf, 'Shinsou-Api-Version': '1', Accept: 'application/json' },
      signal: ctl.signal,
    })
    if (res.status === 401 || res.status === 403) return 'other'
    if (!res.ok) return 'unknown'
    const body = (await res.json()) as WebTokens & { attemptId?: string }
    if (gen !== generation) return 'unknown'
    if (typeof body.accessToken !== 'string' || body.attemptId !== attemptId) return 'other'
    setTokens(body)
    return 'mine'
  } catch {
    return 'unknown'
  } finally {
    clearTimeout(timer)
  }
}
