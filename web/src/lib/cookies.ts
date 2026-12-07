/** Reads one cookie from a `document.cookie`-style string. */
export function parseCookie(cookieString: string, name: string): string | null {
  for (const part of cookieString.split(';')) {
    const eq = part.indexOf('=')
    if (eq < 0) continue
    if (part.slice(0, eq).trim() !== name) continue
    const raw = part.slice(eq + 1).trim()
    try {
      return decodeURIComponent(raw)
    } catch {
      return raw
    }
  }
  return null
}

/**
 * The csrf cookies of the web session: `__Host-shinsou_csrf` over TLS, `shinsou_csrf` when the server
 * has none (docs/spec/web.md section 1.1).
 */
export const CSRF_COOKIES = ['__Host-shinsou_csrf', 'shinsou_csrf'] as const
export const CSRF_COOKIE = CSRF_COOKIES[1]

/**
 * The name this page reads: over https only the prefixed cookie (a plain-named one can be planted from a
 * parent domain and must not count), otherwise only the plain one.
 */
export function csrfCookieName(): string {
  return typeof location !== 'undefined' && location.protocol === 'https:' ? CSRF_COOKIES[0] : CSRF_COOKIES[1]
}

export function readCsrfCookie(): string | null {
  if (typeof document === 'undefined') return null
  const v = parseCookie(document.cookie, csrfCookieName())
  return v && v.length > 0 ? v : null
}
