// The /app-auth hand-off request (docs/spec/passkey.md section 10): what the app puts in the
// query string and how strictly the page checks it before doing anything with it.
import { b64uDecode } from '@/e2ee/b64u'

export type AppAuthIntent = 'login' | 'register' | 'enroll' | 'prf' | 'reauth'
export const INTENTS: readonly AppAuthIntent[] = ['login', 'register', 'enroll', 'prf', 'reauth']

export interface AppDevice {
  name: string
  platform: 'android' | 'ios' | 'desktop'
  appVersion: string
  /** The app's stable installation id (a UUID, lower case); absent for an app that sends none. */
  installationId?: string
}

export interface AppAuthRequest {
  intent: AppAuthIntent
  redirectUri: string
  codeChallenge: string
  state: string
  device: AppDevice
  /** The app's one-time X25519 public key (32 bytes), when it sent one. */
  epk: Uint8Array | null
  /** The same key as sent (base64url). */
  epkText: string | null
}

export type AppAuthParseError =
  | 'client'
  | 'intent'
  | 'redirect'
  | 'challenge'
  | 'state'
  | 'device'
  | 'epk'
  | 'epkRequired'

const CHALLENGE = /^[A-Za-z0-9_-]{43}$/
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const STATE = /^[A-Za-z0-9._~-]{1,256}$/
const LOOPBACK = /^http:\/\/127\.0\.0\.1:([1-9][0-9]{3,4})\/callback$/

/** shinsou://auth/callback, or http://127.0.0.1:<1024-65535>/callback; nothing else. */
export function validRedirectUri(uri: string): boolean {
  if (uri === 'shinsou://auth/callback') return true
  const m = LOOPBACK.exec(uri)
  if (!m) return false
  const port = Number(m[1])
  return port >= 1024 && port <= 65535
}

function decodeDevice(text: string): AppDevice | null {
  try {
    const raw = new TextDecoder('utf-8', { fatal: true }).decode(b64uDecode(text))
    const v = JSON.parse(raw) as Record<string, unknown>
    const name = typeof v.name === 'string' ? v.name.trim() : ''
    const appVersion = typeof v.appVersion === 'string' ? v.appVersion.trim() : ''
    const platform = v.platform
    if (name.length < 1 || [...name].length > 64 || [...appVersion].length > 64) return null
    if (platform !== 'android' && platform !== 'ios' && platform !== 'desktop') return null
    let installationId: string | undefined
    if (v.installationId !== undefined) {
      // Kept and sent on to the server, which claims the same device only with the matching secret.
      if (typeof v.installationId !== 'string' || !UUID.test(v.installationId)) return null
      installationId = v.installationId.toLowerCase()
    }
    // The secret never travels in the address (it would reach history, logs and referrers): a device
    // parameter that carries one is refused, not trimmed. The app sends it in the token exchange.
    if ('installationSecret' in v) return null
    const device: AppDevice = { name, platform, appVersion }
    if (installationId) device.installationId = installationId
    return device
  } catch {
    return null
  }
}

/** Parses the query of /app-auth. Returns the request, or the first thing that is wrong with it. */
export function parseAppAuthQuery(
  get: (name: string) => string | null | undefined,
): { ok: true; request: AppAuthRequest } | { ok: false; error: AppAuthParseError } {
  if (get('client') !== 'shinsou-app') return { ok: false, error: 'client' }
  const intent = get('intent') as AppAuthIntent
  if (!INTENTS.includes(intent)) return { ok: false, error: 'intent' }
  const redirectUri = get('redirect_uri') ?? ''
  if (!validRedirectUri(redirectUri)) return { ok: false, error: 'redirect' }
  const codeChallenge = get('code_challenge') ?? ''
  if (!CHALLENGE.test(codeChallenge)) return { ok: false, error: 'challenge' }
  const state = get('state') ?? ''
  if (!STATE.test(state)) return { ok: false, error: 'state' }
  const device = decodeDevice(get('device') ?? '')
  if (!device) return { ok: false, error: 'device' }
  const epkText = get('epk') || null
  let epk: Uint8Array | null = null
  if (epkText) {
    try {
      epk = b64uDecode(epkText)
    } catch {
      return { ok: false, error: 'epk' }
    }
    if (epk.length !== 32) return { ok: false, error: 'epk' }
  }
  if (intent === 'prf' && !epk) return { ok: false, error: 'epkRequired' }
  return { ok: true, request: { intent, redirectUri, codeChallenge, state, device, epk, epkText } }
}

/** The URL to navigate to after complete(): it must continue the redirect_uri that was validated. */
export function safeRedirectTarget(redirectUrl: string, redirectUri: string): string | null {
  return redirectUrl.startsWith(redirectUri + '?code=') || redirectUrl.startsWith(redirectUri + '?state=')
    ? redirectUrl
    : null
}
