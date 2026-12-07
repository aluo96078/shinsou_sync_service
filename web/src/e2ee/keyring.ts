// Keyring document (spec section 5): types, unlocking and adding wraps.
import { b64uDecode, b64uEncode } from './b64u'
import {
  KDF_MAX_M, KDF_MAX_T, KDF_MIN_M, KDF_MIN_T,
  kPrfFromOutput, parseRecoveryKey, subkey, unwrap, verifyCheck, wrap,
} from './crypto'
import { E2eeError } from './errors'
import { derivePassphraseKey } from './kdf'
import { getSodium } from './sodium'

export interface KeyringKdf {
  alg: 'argon2id13' | string
  t: number
  m: number
  p: number
  salt: string
}

export interface KeyringWrap {
  type: 'recovery' | 'passphrase' | 'prf'
  /** b64u: 8 random bytes for recovery/passphrase, b64u(credentialId) for prf. */
  id: string
  nonce: string
  ct: string
  createdAt: string
  kdf?: KeyringKdf
  label?: string
}

export interface Keyring {
  v: 1
  epoch: number
  mode: 'e2ee' | 'e2ee_blinded'
  check: string
  wraps: KeyringWrap[]
}

export type UnlockSecret =
  | { type: 'recovery'; recoveryKey: string }
  | { type: 'passphrase'; passphrase: string }
  | { type: 'prf'; credentialId: string; prfOutput: Uint8Array }

function tryUnwrap(w: KeyringWrap, kWrap: Uint8Array, keyring: Keyring, userId: string): Uint8Array | null {
  try {
    const amk = unwrap(kWrap, b64uDecode(w.nonce), b64uDecode(w.ct), userId, keyring.epoch, w.type, w.id)
    return verifyCheck(amk, userId, keyring.epoch, keyring.check) ? amk : null
  } catch {
    return null
  }
}

/**
 * Unlocks the keyring and returns the AMK. All wraps of the matching type are tried, and a result
 * only counts when the AMK reproduces `keyring.check`. Throws E2eeError:
 * - 'bad_recovery_key' / 'checksum' for a malformed recovery key (so the UI can say "typo?"),
 * - 'wrong_key' when nothing unlocked.
 * Passphrase wraps with KDF parameters outside the server's bounds are skipped. Argon2 runs
 * in a Web Worker (synchronously on the calling thread where Workers are unavailable).
 */
export async function unlockKeyring(keyring: Keyring, userId: string, secret: UnlockSecret): Promise<Uint8Array> {
  await getSodium()
  const wraps = keyring.wraps ?? []
  switch (secret.type) {
    case 'recovery': {
      const kRec = subkey(parseRecoveryKey(secret.recoveryKey), 'recovery', 1)
      for (const w of wraps) {
        if (w.type !== 'recovery') continue
        const amk = tryUnwrap(w, kRec, keyring, userId)
        if (amk) return amk
      }
      break
    }
    case 'passphrase': {
      for (const w of wraps) {
        const k = w.kdf
        if (w.type !== 'passphrase' || !k) continue
        if (
          k.alg !== 'argon2id13' || k.p !== 1 || k.t < KDF_MIN_T || k.t > KDF_MAX_T || k.m < KDF_MIN_M || k.m > KDF_MAX_M
        ) continue
        let kWrap: Uint8Array
        try {
          kWrap = await derivePassphraseKey(secret.passphrase, b64uDecode(k.salt), k.t, k.m)
        } catch (e) {
          if (e instanceof E2eeError) continue // bad parameters or salt: skip this wrap
          throw e // the worker itself failed: surface it instead of claiming a wrong passphrase
        }
        const amk = tryUnwrap(w, kWrap, keyring, userId)
        if (amk) return amk
      }
      break
    }
    case 'prf': {
      const kPrf = kPrfFromOutput(secret.prfOutput)
      for (const w of wraps) {
        if (w.type !== 'prf' || w.id !== secret.credentialId) continue
        const amk = tryUnwrap(w, kPrf, keyring, userId)
        if (amk) return amk
      }
      break
    }
  }
  throw new E2eeError('wrong_key', 'no wrap could be unlocked with this secret')
}

export interface BuildPrfWrapInput {
  amk: Uint8Array
  userId: string
  epoch: number
  /** b64u of the WebAuthn credential id. */
  credentialId: string
  /** 32-byte WebAuthn PRF output (`results.first`). */
  prfOutput: Uint8Array
  label?: string
  /** RFC 3339 timestamp. */
  createdAt: string
  /** Test vectors only. */
  nonce?: Uint8Array
}

export async function buildPrfWrap(input: BuildPrfWrapInput): Promise<KeyringWrap> {
  await getSodium()
  const { nonce, ct } = wrap(
    kPrfFromOutput(input.prfOutput), input.amk, input.userId, input.epoch, 'prf', input.credentialId, input.nonce,
  )
  const out: KeyringWrap = {
    type: 'prf', id: input.credentialId, nonce: b64uEncode(nonce), ct: b64uEncode(ct), createdAt: input.createdAt,
  }
  if (input.label !== undefined) out.label = input.label
  return out
}

/**
 * Returns a new keyring with `w` appended (epoch, mode and check unchanged). A wrap with the same
 * (type, id) already present throws 'duplicate_wrap': replacing a wrap is a "change" that the
 * server only accepts after a recent reauth.
 */
export function addWrapToKeyring(keyring: Keyring, w: KeyringWrap): Keyring {
  if (keyring.wraps.some((x) => x.type === w.type && x.id === w.id)) {
    throw new E2eeError('duplicate_wrap', 'a wrap with this type and id already exists')
  }
  return { ...keyring, wraps: [...keyring.wraps.map((x) => ({ ...x })), { ...w }] }
}
