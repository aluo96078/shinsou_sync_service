// Browser side of the passkey ceremonies (docs/spec/passkey.md). The server sends WebAuthn options
// as JSON; the native PublicKeyCredential.parse...FromJSON turns them into the real thing when the
// browser has it, otherwise @simplewebauthn/browser does the conversions.
//
// PRF results are the one thing that must never reach the server: every credential this module
// returns has `clientExtensionResults.prf.results` removed, and the PRF output is handed to the
// caller separately.
import {
  base64URLStringToBuffer,
  browserSupportsWebAuthn,
  browserSupportsWebAuthnAutofill,
  bufferToBase64URLString,
  startAuthentication,
  startRegistration,
} from '@simplewebauthn/browser'
import { PasskeyError } from './passkeyError'

export type OptionsJSON = Record<string, unknown>
export type CredentialJSON = Record<string, unknown>

export interface Assertion {
  /** What goes to the server: the serialised credential without any PRF result. */
  credential: CredentialJSON
  /** base64url credential id that signed. */
  credentialId: string
  /** The PRF output for the salt in the options (32 bytes), if the authenticator evaluated it. */
  prfOutput: Uint8Array | null
}

export function passkeysSupported(): boolean {
  return typeof window !== 'undefined' && typeof navigator !== 'undefined' && browserSupportsWebAuthn()
}

export async function conditionalSupported(): Promise<boolean> {
  if (!passkeysSupported()) return false
  try {
    if (typeof PublicKeyCredential.isConditionalMediationAvailable === 'function') {
      return await PublicKeyCredential.isConditionalMediationAvailable()
    }
    return await browserSupportsWebAuthnAutofill()
  } catch {
    return false
  }
}

const hasNativeParse = () =>
  typeof PublicKeyCredential !== 'undefined' &&
  typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function' &&
  typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function'

// One ceremony at a time: starting another one (or leaving the page) cancels the pending one, in
// particular the conditional-UI request that waits in the background of the sign-in page.
let pending: AbortController | null = null

export function cancelPasskeyCeremony(): void {
  pending?.abort()
  pending = null
}

function begin(): AbortSignal {
  cancelPasskeyCeremony()
  pending = new AbortController()
  return pending.signal
}

function toFailure(e: unknown): PasskeyError {
  if (e instanceof PasskeyError) return e
  const name = (e as { name?: string } | null)?.name
  if (name === 'NotAllowedError' || name === 'AbortError') return new PasskeyError('cancelled')
  return new PasskeyError('failed', e instanceof Error ? e.message : undefined)
}

/** Removes `prf.results` from clientExtensionResults and returns it (first). Pure; exported for tests. */
export function takePrfOutput(credential: CredentialJSON): Uint8Array | null {
  const ext = credential.clientExtensionResults as { prf?: { results?: { first?: unknown } } } | undefined
  const prf = ext?.prf
  if (!prf) return null
  const first = prf.results?.first
  if (prf.results) delete prf.results
  if (typeof first === 'string') {
    try {
      return new Uint8Array(base64URLStringToBuffer(first))
    } catch {
      return null
    }
  }
  if (first instanceof ArrayBuffer) return new Uint8Array(first)
  if (ArrayBuffer.isView(first)) return new Uint8Array(first.buffer.slice(first.byteOffset, first.byteOffset + first.byteLength))
  return null
}

/** Keeps only the allowCredentials entries whose id is in `ids` (base64url); no-op when `ids` is undefined. */
export function narrowAllowList(options: OptionsJSON, ids: readonly string[] | undefined): OptionsJSON {
  if (!ids) return options
  const list = (options.allowCredentials as { id: string }[] | undefined) ?? []
  return { ...options, allowCredentials: list.filter((c) => ids.includes(c.id)) }
}

function prfSaltOf(options: OptionsJSON): string | null {
  const first = (options.extensions as { prf?: { eval?: { first?: unknown } } } | undefined)?.prf?.eval?.first
  return typeof first === 'string' ? first : null
}

export interface AssertionOptions {
  /** Conditional UI: the browser offers passkeys in the username field's autofill. */
  conditional?: boolean
  /** Only these credentials (base64url ids) may answer. */
  allowCredentialIds?: readonly string[]
}

/** Asks for an assertion. `options` is the `publicKey` object of an options response. */
export async function getAssertion(options: OptionsJSON, opts: AssertionOptions = {}): Promise<Assertion> {
  if (!passkeysSupported()) throw new PasskeyError('unsupported')
  const narrowed = narrowAllowList(options, opts.allowCredentialIds)
  if (opts.allowCredentialIds && ((narrowed.allowCredentials as unknown[]) ?? []).length === 0) {
    throw new PasskeyError('failed', 'none of the allowed passkeys is registered for this account')
  }
  const signal = begin()
  try {
    let credential: CredentialJSON
    let prf: Uint8Array | null
    if (hasNativeParse()) {
      const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(
        narrowed as unknown as PublicKeyCredentialRequestOptionsJSON,
      )
      const init: CredentialRequestOptions = { publicKey, signal }
      if (opts.conditional) init.mediation = 'conditional'
      const got = (await navigator.credentials.get(init)) as PublicKeyCredential | null
      if (!got) throw new PasskeyError('failed', 'no credential returned')
      // The PRF output is read before serialising: toJSON() encodes it, and takePrfOutput strips it.
      const rawPrf = (got.getClientExtensionResults() as { prf?: { results?: { first?: ArrayBuffer } } }).prf?.results?.first
      credential = got.toJSON() as unknown as CredentialJSON
      takePrfOutput(credential)
      prf = rawPrf ? new Uint8Array(rawPrf) : null
    } else {
      // simplewebauthn passes extension inputs through untouched, so the salt must already be bytes.
      const salt = prfSaltOf(narrowed)
      const patched = salt
        ? { ...narrowed, extensions: { ...(narrowed.extensions as object), prf: { eval: { first: base64URLStringToBuffer(salt) } } } }
        : narrowed
      const res = await startAuthentication({
        optionsJSON: patched as never,
        useBrowserAutofill: opts.conditional === true,
      })
      credential = res as unknown as CredentialJSON
      prf = takePrfOutput(credential)
    }
    const id = credential.rawId
    if (typeof id !== 'string') throw new PasskeyError('failed', 'credential without id')
    return { credential, credentialId: id, prfOutput: prf }
  } catch (e) {
    throw toFailure(e)
  } finally {
    if (pending?.signal === signal) pending = null
  }
}

export interface Created {
  credential: CredentialJSON
  prfCapable: boolean
}

/** Creates a credential. `options` is the `publicKey` object of a creation-options response. */
export async function createCredential(options: OptionsJSON): Promise<Created> {
  if (!passkeysSupported()) throw new PasskeyError('unsupported')
  const signal = begin()
  try {
    let credential: CredentialJSON
    if (hasNativeParse()) {
      const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(
        options as unknown as PublicKeyCredentialCreationOptionsJSON,
      )
      const made = (await navigator.credentials.create({ publicKey, signal })) as PublicKeyCredential | null
      if (!made) throw new PasskeyError('failed', 'no credential returned')
      credential = made.toJSON() as unknown as CredentialJSON
    } else {
      credential = (await startRegistration({ optionsJSON: options as never })) as unknown as CredentialJSON
    }
    const ext = credential.clientExtensionResults as { prf?: { enabled?: boolean } } | undefined
    return { credential, prfCapable: ext?.prf?.enabled === true }
  } catch (e) {
    throw toFailure(e)
  } finally {
    if (pending?.signal === signal) pending = null
  }
}

export { bufferToBase64URLString, base64URLStringToBuffer }
