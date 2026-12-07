/**
 * How long a server asked the client to wait, in milliseconds: the `Retry-After` header (delta-seconds,
 * or an HTTP-date) when it is valid, else the `retryAfterSeconds` member of the error body. null when
 * neither says anything usable. A date in the past is 0.
 */
export function retryAfterMs(header: string | null | undefined, bodySeconds?: unknown, now: number = Date.now()): number | null {
  if (header) {
    const h = header.trim()
    if (/^\d+$/.test(h)) return Number(h) * 1000
    const at = Date.parse(h)
    if (Number.isFinite(at)) return Math.max(0, at - now)
  }
  if (typeof bodySeconds === 'number' && Number.isFinite(bodySeconds) && bodySeconds >= 0) return bodySeconds * 1000
  return null
}
