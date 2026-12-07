import { buildQuery, type QueryValue } from '@/lib/query'
import { retryAfterMs } from '@/lib/retryAfter'
import { currentIdentityKey, handleAuthLost, onIdentityChange, refreshSession, session } from './session'
import type { ErrorBody, ErrorCode } from './types'

/** `code` is one of the OpenAPI error codes, or a local code (`network`, `http_<status>`). */
export class ApiError extends Error {
  readonly status: number
  readonly code: ErrorCode | (string & {})
  readonly retryAfterSeconds: number | undefined
  /** The whole `error` object: some codes carry extra members (`count`, `affectedUsers`, `epoch`, ...). */
  readonly details: Readonly<Record<string, unknown>>

  constructor(
    status: number,
    code: string,
    message: string,
    retryAfterSeconds?: number,
    details: Record<string, unknown> = {},
  ) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.retryAfterSeconds = retryAfterSeconds
    this.details = details
  }
}

export interface RequestOptions {
  body?: unknown
  query?: Record<string, QueryValue>
  /** Send the bearer token and handle 401 by refreshing. Default true. */
  auth?: boolean
  headers?: Record<string, string>
  signal?: AbortSignal
  /**
   * Aborts the request (headers and body) after this long. Requests made while holding the cross-tab
   * lock set it: the lock is released only once the request has really ended.
   */
  timeoutMs?: number
}

function isErrorBody(v: unknown): v is ErrorBody {
  if (typeof v !== 'object' || v === null) return false
  const e = (v as { error?: unknown }).error
  return typeof e === 'object' && e !== null && typeof (e as { code?: unknown }).code === 'string'
}

async function toApiError(res: Response): Promise<ApiError> {
  let parsed: unknown = null
  try {
    parsed = await res.clone().json()
  } catch {
    parsed = null
  }
  // The header (seconds or an HTTP-date) and the body member say the same thing; the header wins when valid.
  const ms = retryAfterMs(res.headers.get('Retry-After'), isErrorBody(parsed) ? parsed.error.retryAfterSeconds : undefined)
  const retry = ms !== null && ms > 0 ? Math.ceil(ms / 1000) : undefined
  if (isErrorBody(parsed)) {
    const e = parsed.error
    return new ApiError(res.status, e.code, e.message ?? res.statusText, retry, e as Record<string, unknown>)
  }
  return new ApiError(res.status, `http_${res.status}`, res.statusText || `HTTP ${res.status}`, retry)
}

function isCredentialError(e: ApiError): boolean {
  return e.code === 'invalid_credentials' || e.code === 'passkey_invalid'
}

/** 進行中請求的 AbortController；身分改變時全部 abort（見 session.onIdentityChange）。 */
const inflightControllers = new Set<AbortController>()

function identityAbortError(): DOMException {
  return new DOMException('The signed-in account changed in another tab', 'AbortError')
}

/** Aborts every request in flight (they reject with AbortError). */
export function abortAllRequests(): void {
  for (const c of [...inflightControllers]) c.abort(identityAbortError())
  inflightControllers.clear()
}
onIdentityChange(abortAllRequests)

/** 發出請求時的身分已不是目前身分：丟棄結果並以 AbortError 拒絕。 */
function assertSameIdentity(origin: string | null): void {
  if (currentIdentityKey() !== origin) throw identityAbortError()
}

async function send(method: string, path: string, opts: RequestOptions, ctl: AbortController): Promise<Response> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Shinsou-Api-Version': '1',
    ...opts.headers,
  }
  if (opts.auth !== false && session.accessToken) {
    headers.Authorization = `Bearer ${session.accessToken}`
  }
  const init: RequestInit = { method, headers, signal: ctl.signal }
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json'
    init.body = JSON.stringify(opts.body)
  }
  try {
    return await fetch(path + buildQuery(opts.query), init)
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') throw e
    throw new ApiError(0, 'network', 'Network error')
  }
}

/**
 * Performs a request and returns the successful Response. On `401` the access token is refreshed
 * once and the request is repeated once; if the refresh is refused the session is cleared and the
 * router is told to go to the sign-in page. Non-2xx responses throw ApiError.
 */
export async function request(
  method: string,
  path: string,
  opts: RequestOptions = {},
): Promise<Response> {
  const { res, release } = await requestTracked(method, path, opts)
  release()
  return res
}

/** Like request, but the request stays abortable until `release()` (call it once the body is read). */
async function requestTracked(
  method: string,
  path: string,
  opts: RequestOptions,
): Promise<{ res: Response; release: () => void; origin: string | null }> {
  const ctl = new AbortController()
  const outer = opts.signal
  const onOuterAbort = () => ctl.abort(outer?.reason)
  if (outer) {
    if (outer.aborted) ctl.abort(outer.reason)
    else outer.addEventListener('abort', onOuterAbort, { once: true })
  }
  const origin = currentIdentityKey()
  inflightControllers.add(ctl)
  const timer = opts.timeoutMs ? setTimeout(() => ctl.abort(new DOMException('The request timed out', 'TimeoutError')), opts.timeoutMs) : null
  const release = () => {
    if (timer) clearTimeout(timer)
    inflightControllers.delete(ctl)
    outer?.removeEventListener('abort', onOuterAbort)
  }
  try {
    const res = await perform(method, path, opts, ctl, origin)
    assertSameIdentity(origin)
    return { res, release, origin }
  } catch (e) {
    release()
    throw e
  }
}

async function perform(
  method: string,
  path: string,
  opts: RequestOptions,
  ctl: AbortController,
  origin: string | null,
): Promise<Response> {
  let res = await send(method, path, opts, ctl)
  if (res.status === 401 && opts.auth !== false) {
    const first = await toApiError(res)
    // A wrong password or a refused passkey is a 401 too, but not a session problem.
    if (isCredentialError(first)) throw first
    const outcome = await refreshSession()
    // the identity this request was made under is gone (another sign-in, a sign-out): nothing is resent
    assertSameIdentity(origin)
    if (outcome === 'denied') {
      handleAuthLost()
      throw first
    }
    if (outcome === 'failed') throw first
    // 另一分頁換了帳號：refresh 拿到的是別人的 token，絕不重送原請求。
    if (outcome === 'identity') throw identityAbortError()
    if (ctl.signal.aborted) throw ctl.signal.reason
    assertSameIdentity(origin)
    res = await send(method, path, opts, ctl)
    if (res.status === 401) {
      const second = await toApiError(res)
      if (!isCredentialError(second)) handleAuthLost()
      throw second
    }
  }
  if (!res.ok) throw await toApiError(res)
  return res
}

/** 送出請求並用 read 讀 body；追蹤（可被身分改變中止）一直持續到 body 讀完，而不是 headers 到就放掉。 */
export async function readBody<T>(
  method: string,
  path: string,
  opts: RequestOptions,
  read: (res: Response) => Promise<T>,
): Promise<T> {
  const { res, release, origin } = await requestTracked(method, path, opts)
  try {
    const value = await read(res)
    // body 讀完後再核對一次：身分已變就不把結果交給呼叫者（含匯出下載的 blob）。
    assertSameIdentity(origin)
    return value
  } finally {
    release()
  }
}

export function json<T>(method: string, path: string, opts: RequestOptions = {}): Promise<T> {
  return readBody(method, path, opts, async (res) => (await res.json()) as T)
}

/** 下載檔案：body 讀完才釋放追蹤，身分改變時進行中的 body 讀取會被中止。 */
export function blob(
  method: string,
  path: string,
  opts: RequestOptions = {},
): Promise<{ blob: Blob; contentDisposition: string | null }> {
  return readBody(method, path, opts, async (res) => ({
    blob: await res.blob(),
    contentDisposition: res.headers.get('Content-Disposition'),
  }))
}

export async function noContent(
  method: string,
  path: string,
  opts: RequestOptions = {},
): Promise<void> {
  await request(method, path, opts)
}
