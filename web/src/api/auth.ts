import { LeaseTimeoutError } from '@/lib/leaseLock'
import { readCsrfCookie } from '@/lib/cookies'
import { ApiError } from './client'
import * as endpoints from './endpoints'
import {
  clearSession,
  currentSessionId,
  refreshSession,
  session,
  setTokens,
  tokenIsStale,
  noteRetryAfter,
  retryAfterRemaining,
  waitForRetryAfter,
  probeSignIn,
  handleAuthLost,
  withRefreshLock,
} from './session'
import { getAssertion, createCredential, type Assertion } from '@/lib/webauthn'
import type { WebLoginRequest, WebRegisterRequest, WebSession } from './types'

function adopt(s: WebSession): void {
  setTokens(s)
  session.user = s.user
}

// 登入、註冊、passkey verify 都會讓伺服器改寫 session／CSRF cookie，與 refresh、logout 共用同一把鎖，
// 避免另一分頁的 refresh 讀到舊 CSRF 或把剛換掉的 cookie 又蓋回去。adopt 也在鎖內，
// 讓「cookie 已換、記憶體身分還沒換」的空窗不會被 refresh 插進來。
export async function login(body: WebLoginRequest): Promise<void> {
  const attemptId = newAttemptId()
  await signInLocked(attemptId, async () => adopt(await endpoints.webLogin({ ...body, attemptId })))
}

export async function register(body: WebRegisterRequest): Promise<void> {
  const attemptId = newAttemptId()
  await signInLocked(attemptId, async () => adopt(await endpoints.webRegister({ ...body, attemptId })))
}

/** A random id for one sign-in attempt (the server keeps it on the session it creates). */
function newAttemptId(): string {
  const b = new Uint8Array(16)
  crypto.getRandomValues(b)
  return btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/**
 * A sign-in that timed out (or lost its connection) after the request left may or may not have
 * happened on the server: the state is undetermined. It is settled here, outside the lock, by asking the
 * server which sign-in attempt made the session the browser's cookie names (`attemptId`, sent with the
 * request and answered by /web/refresh). Only when it is this attempt is the session adopted (and /me
 * read); a cookie the browser already had, another tab's sign-in, or no session at all adopt nothing.
 * Either way the original error is thrown unless the attempt is proven, and nothing the old session
 * holds is touched.
 */
async function signInLocked(attemptId: string, run: () => Promise<void>): Promise<void> {
  try {
    await withRefreshLock(run)
  } catch (e) {
    if (!isUndetermined(e)) throw e
    if ((await probeSignIn(attemptId)) === 'mine') {
      try {
        session.user = await endpoints.getMe()
        return // this attempt did sign in
      } catch {
        // fall through: not provable
      }
    }
    throw e
  }
}

/** The request may have reached the server: a timeout, an abort, or a lost connection. */
function isUndetermined(e: unknown): boolean {
  if (e instanceof DOMException) return e.name === 'TimeoutError' || e.name === 'AbortError'
  return e instanceof ApiError && e.code === 'network'
}

/** Reloads `/me` (after verifying an email, changing it, ...). */
export async function reloadMe(): Promise<void> {
  session.user = await endpoints.getMe()
}

/**
 * Signs out on the server, then forgets the session locally. When the server refuses, the session
 * is kept and the error is thrown: the refresh cookie is still valid, so pretending otherwise would
 * sign the user back in on the next reload.
 */
let logoutInflight: Promise<void> | null = null

export function logout(): Promise<void> {
  // Repeated clicks (or two components) share one sign-out: the second would otherwise read the
  // identity after the first already forgot it.
  if (!logoutInflight) {
    // The sign-in this tab remembers is taken now, before anything waits: a refresh that lands
    // while the lock is queued must not change which sign-in this logout names.
    const sessionId = currentSessionId()
    logoutInflight = doLogout(sessionId).finally(() => {
      logoutInflight = null
    })
  }
  return logoutInflight
}

async function doLogout(sessionId: string | null): Promise<void> {
  // A tab that does not know which sign-in it holds cannot tell whether the refresh cookie is its
  // own (another tab may have signed in again): it forgets its local state and does not ask the
  // server to end whatever the cookie names.
  if (sessionId) {
    try {
      // Under the refresh lock, so a rotation in another tab cannot swap the CSRF cookie mid-way.
      await withRefreshLock(() => endpoints.webLogout(sessionId))
    } catch (e) {
      // The lock could not be taken: nothing was sent. The local session stays and the caller shows
      // a retry; saying "signed out" here would be a lie about a request that never went out.
      if (e instanceof LeaseTimeoutError) throw e
      if (e instanceof ApiError && e.status !== 401) throw e
      // The server cannot be reached, or the session is gone already: forget it locally.
    }
  }
  clearSession()
}

let ready: Promise<void> | null = null
let visibilityBound = false

/**
 * Restores a session from the refresh cookie, if there is one. The router waits for this before
 * the first navigation resolves. A transient failure while the cookie may still be valid (the
 * network, the server, a busy lock) is not remembered as the answer: the next call, and the next
 * time the tab becomes visible, tries the restore again.
 */
export function sessionReady(): Promise<void> {
  if (!ready) {
    const attempt: Promise<void> = restore().then((settled) => {
      if (!settled && ready === attempt) ready = null
    })
    ready = attempt
  }
  return ready
}

/** Resolves true when the restore reached an answer (a session, or none), false when it may be retried. */
async function restore(): Promise<boolean> {
  let settled = true
  if (readCsrfCookie()) {
    if (retryAfterRemaining() > 0) {
      // the server asked to wait (429) and the earlier attempt did not use up the wait: try later
      scheduleRestoreRetry()
      settled = false
    } else {
      const outcome = await refreshSession()
      if (outcome === 'ok') {
        settled = await loadUser()
      } else if (outcome === 'failed') {
        settled = false // the cookie may still be good
        if (retryAfterRemaining() > 0) scheduleRestoreRetry()
      }
    }
  }
  bindVisibilityRetry()
  return settled
}

const ME_ATTEMPTS = 3
/** The most the restore sleeps in one go for a Retry-After; a longer wait is scheduled instead. */
export const RESTORE_WAIT_BUDGET_MS = 10_000
let restoreRetryTimer: ReturnType<typeof setTimeout> | null = null

/** Tries the restore again once the server's Retry-After has passed. */
function scheduleRestoreRetry(): void {
  if (restoreRetryTimer) return
  restoreRetryTimer = setTimeout(() => {
    restoreRetryTimer = null
    void sessionReady()
  }, retryAfterRemaining() + 50)
}

/**
 * Reads /me after a refresh. A 401 means the session is not usable (cleared); a 429 is waited out
 * for its Retry-After when that fits the budget, otherwise the next attempt is scheduled for when it
 * ends; the network or a 5xx is tried a few times. If it still fails the tokens stay (the cookie is
 * good) and the restore is reported as not settled, so it is tried again later.
 */
async function loadUser(): Promise<boolean> {
  for (let attempt = 1; attempt <= ME_ATTEMPTS; attempt++) {
    try {
      session.user = await endpoints.getMe()
      return true
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        clearSession()
        return true
      }
      if (e instanceof ApiError && e.status === 429) {
        noteRetryAfter(null, e.retryAfterSeconds)
      } else if (e instanceof DOMException && e.name === 'AbortError') {
        return false
      }
      if (attempt === ME_ATTEMPTS) return false
      if (retryAfterRemaining() > RESTORE_WAIT_BUDGET_MS) {
        scheduleRestoreRetry() // too long to sit through here: the next attempt waits for it
        return false
      }
      await waitForRetryAfter()
    }
  }
  return false
}

function bindVisibilityRetry(): void {
  if (visibilityBound || typeof document === 'undefined') return
  visibilityBound = true
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState !== 'visible') return
    if (!session.user && readCsrfCookie()) {
      // not signed in here, yet the browser holds a refresh cookie: the earlier restore did not finish
      void sessionReady()
    } else if (tokenIsStale()) {
      void refreshSession().then((r) => {
        if (r === 'denied') handleAuthLost()
      })
    }
  })
}

/**
 * Signs in with a discoverable passkey. `conditional` waits in the background for the user to pick
 * a passkey from the username field's autofill (it never resolves on its own; call
 * `cancelPasskeyCeremony()` to stop it). Resolves with the assertion that signed in, whose
 * `credentialId` tells which passkey was used.
 */
export async function loginWithPasskey(conditional = false): Promise<Assertion> {
  const options = await endpoints.webPasskeyLoginOptions()
  const assertion = await getAssertion(options.publicKey, { conditional })
  // 只在送出 verify 的那一刻持鎖；等使用者操作（getAssertion）期間不持鎖，否則會卡住所有 refresh。
  const attemptId = newAttemptId()
  await signInLocked(attemptId, async () =>
    adopt(await endpoints.webPasskeyLoginVerify({ ceremonyId: options.ceremonyId, credential: assertion.credential, attemptId })),
  )
  return assertion
}

/** Creates an account whose only way to sign in is a new passkey, and signs it in. */
export async function registerWithPasskey(input: endpoints.PasskeySignupInput & { name?: string }): Promise<void> {
  const { name, ...account } = input
  const options = await endpoints.webPasskeySignupOptions(account)
  const { credential } = await createCredential(options.publicKey)
  const attemptId = newAttemptId()
  await signInLocked(attemptId, async () =>
    adopt(
      await endpoints.webPasskeySignupVerify({
        ...account,
        attemptId,
        ...(name ? { name } : {}),
        ceremonyId: options.ceremonyId,
        credential,
      }),
    ),
  )
}
