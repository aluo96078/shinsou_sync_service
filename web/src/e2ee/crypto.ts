// Byte-level E2EE primitives, mirroring docs/spec/e2ee.md and internal/e2ee/*.go.
//
// Everything here is synchronous and needs libsodium to be initialised first: `await getSodium()`
// once (the high-level entry points in keyring.ts / sync.ts do that for you).

import { b64uDecode, b64uEncode, concatBytes, hexEncode, utf8 } from './b64u'
import { E2eeError } from './errors'
import { sodiumSync } from './sodium'

export const KEY_SIZE = 32
export const NONCE_SIZE = 24
export const CHECK_SIZE = 16
export const TAG_SIZE = 16
export const WRAP_CT_SIZE = KEY_SIZE + TAG_SIZE
export const ENVELOPE_PREFIX = 'e1.'

/** Server-side envelope format check (spec section 4). */
export const ENVELOPE_RE = /^e1\.[1-9][0-9]{0,9}\.[A-Za-z0-9_-]{55,}$/

// Argon2 bounds the server enforces (spec section 5.2); a client must refuse anything outside.
export const KDF_MIN_T = 2
export const KDF_MAX_T = 10
export const KDF_MIN_M = 65536
export const KDF_MAX_M = 1 << 20

export type WrapType = 'recovery' | 'passphrase' | 'prf'

const fmt = (msg: string) => new E2eeError('bad_format', msg)

function requireKey(k: Uint8Array): void {
  if (k.length !== KEY_SIZE) throw fmt(`key must be ${KEY_SIZE} bytes`)
}

/** B2b(key, msg): BLAKE2b-256, keyed when key is non-null. */
export function b2b(key: Uint8Array | null, msg: string): Uint8Array {
  return sodiumSync().crypto_generichash(32, utf8(msg), key)
}

/** subkey(key, ctx, id) = B2b(key, "shx-kdf/v1|" + ctx + "|" + dec(id)). */
export function subkey(key: Uint8Array, ctx: string, id: number): Uint8Array {
  requireKey(key)
  return b2b(key, `shx-kdf/v1|${ctx}|${id}`)
}

/** Blinded record key for e2ee_blinded accounts (spec section 3). */
export function blindKey(kIndex: Uint8Array, kind: string, standardKey: string): string {
  requireKey(kIndex)
  return 'b' + hexEncode(b2b(kIndex, `shx-key/v1|${kind}|${standardKey}`))
}

/** Key verification code (spec section 5.1), b64u of the first 16 bytes. */
export function computeCheck(kCheck: Uint8Array, userId: string, epoch: number): string {
  requireKey(kCheck)
  return b64uEncode(b2b(kCheck, `shx-check/v1|${userId}|${epoch}`).subarray(0, CHECK_SIZE))
}

/** True when the AMK reproduces the keyring's `check` (constant-time compare of the strings). */
export function verifyCheck(amk: Uint8Array, userId: string, epoch: number, check: string): boolean {
  if (amk.length !== KEY_SIZE) return false
  const want = utf8(computeCheck(subkey(amk, 'check', 1), userId, epoch))
  const got = utf8(check)
  if (want.length !== got.length) return false
  return sodiumSync().memcmp(want, got)
}

// ---- AEAD ----

function aeadSeal(k: Uint8Array, nonce: Uint8Array, pt: Uint8Array, ad: Uint8Array): Uint8Array {
  if (k.length !== KEY_SIZE || nonce.length !== NONCE_SIZE) throw fmt('bad key or nonce size')
  return sodiumSync().crypto_aead_xchacha20poly1305_ietf_encrypt(pt, ad, null, nonce, k)
}

function aeadOpen(k: Uint8Array, nonce: Uint8Array, ct: Uint8Array, ad: Uint8Array): Uint8Array {
  if (k.length !== KEY_SIZE || nonce.length !== NONCE_SIZE) throw fmt('bad key or nonce size')
  try {
    return sodiumSync().crypto_aead_xchacha20poly1305_ietf_decrypt(null, ct, ad, nonce, k)
  } catch {
    throw new E2eeError('auth', 'authentication failed')
  }
}

export function randomNonce(): Uint8Array {
  return sodiumSync().randombytes_buf(NONCE_SIZE)
}

// ---- Field envelopes ----

export function fieldAD(userId: string, kind: string, key: string, field: string, clock: string): Uint8Array {
  return utf8(`shx-field/v1|${userId}|${kind}|${key}|${field}|${clock}`)
}

/**
 * Seals the JSON text `pt` (string, or UTF-8 bytes) of one field. `key` is the key as sent on the
 * wire (blinded key for e2ee_blinded) and `clock` must equal clocks[field] byte for byte.
 * `nonce` is only for test vectors; leave it out in production so a CSPRNG nonce is used.
 */
export function sealField(
  kField: Uint8Array,
  epoch: number,
  userId: string,
  kind: string,
  key: string,
  field: string,
  clock: string,
  pt: string | Uint8Array,
  nonce?: Uint8Array,
): string {
  const ptBytes = typeof pt === 'string' ? utf8(pt) : pt
  if (!Number.isInteger(epoch) || epoch < 1 || ptBytes.length === 0) throw fmt('bad epoch or empty plaintext')
  const n = nonce ?? randomNonce()
  const ct = aeadSeal(kField, n, ptBytes, fieldAD(userId, kind, key, field, clock))
  return ENVELOPE_PREFIX + epoch + '.' + b64uEncode(concatBytes(n, ct))
}

/** Checks the envelope format; returns epoch and nonce||ct. */
export function parseEnvelope(s: string): { epoch: number; raw: Uint8Array } {
  if (!ENVELOPE_RE.test(s)) throw fmt('envelope')
  const rest = s.slice(ENVELOPE_PREFIX.length)
  const dot = rest.indexOf('.')
  const epoch = Number(rest.slice(0, dot))
  if (!Number.isSafeInteger(epoch) || epoch > 2 ** 31 - 1) throw fmt('epoch')
  const raw = b64uDecode(rest.slice(dot + 1))
  if (raw.length < NONCE_SIZE + TAG_SIZE + 1) throw fmt('envelope too short')
  return { epoch, raw }
}

/** Decrypts an envelope; `epoch` is the current epoch and must equal the envelope's. Returns the JSON text bytes. */
export function openField(
  kField: Uint8Array,
  epoch: number,
  userId: string,
  kind: string,
  key: string,
  field: string,
  clock: string,
  envelope: string,
): Uint8Array {
  const { epoch: e, raw } = parseEnvelope(envelope)
  if (e !== epoch) throw new E2eeError('epoch', 'envelope epoch mismatch')
  return aeadOpen(kField, raw.subarray(0, NONCE_SIZE), raw.subarray(NONCE_SIZE), fieldAD(userId, kind, key, field, clock))
}

/** openField + JSON.parse. Any failure throws E2eeError. */
export function openFieldJson(
  kField: Uint8Array,
  epoch: number,
  userId: string,
  kind: string,
  key: string,
  field: string,
  clock: string,
  envelope: string,
): unknown {
  const pt = openField(kField, epoch, userId, kind, key, field, clock, envelope)
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(pt))
  } catch {
    throw fmt('field plaintext is not JSON')
  }
}

// ---- Wraps ----

export function wrapAD(userId: string, epoch: number, type: string, id: string): Uint8Array {
  return utf8(`shx-wrap/v1|${userId}|${epoch}|${type}|${id}`)
}

/** Wraps `amk` under `kWrap`. `nonce` only for test vectors. */
export function wrap(
  kWrap: Uint8Array,
  amk: Uint8Array,
  userId: string,
  epoch: number,
  type: WrapType | string,
  id: string,
  nonce?: Uint8Array,
): { nonce: Uint8Array; ct: Uint8Array } {
  requireKey(amk)
  const n = nonce ?? randomNonce()
  return { nonce: n, ct: aeadSeal(kWrap, n, amk, wrapAD(userId, epoch, type, id)) }
}

export function unwrap(
  kWrap: Uint8Array,
  nonce: Uint8Array,
  ct: Uint8Array,
  userId: string,
  epoch: number,
  type: WrapType | string,
  id: string,
): Uint8Array {
  if (nonce.length !== NONCE_SIZE || ct.length !== WRAP_CT_SIZE) throw fmt('bad wrap sizes')
  return aeadOpen(kWrap, nonce, ct, wrapAD(userId, epoch, type, id))
}

/**
 * K_wrap of a passphrase wrap: Argon2id v1.3 over NFC(passphrase) with p=1, 32-byte output.
 * `m` is in KiB. The parameters come from the wrap itself and are range-checked here, because a
 * hostile keyring must not be able to make the client burn unbounded memory or time.
 * Note: runs synchronously on the calling thread and can take seconds at the default 256 MiB.
 */
export function passphraseKey(passphrase: string, salt: Uint8Array, t: number, m: number): Uint8Array {
  return argon2idKey(utf8(passphrase.normalize('NFC')), salt, t, m)
}

/** Argon2id over already NFC-encoded password bytes; shared by passphraseKey and the KDF worker. */
export function argon2idKey(password: Uint8Array, salt: Uint8Array, t: number, m: number): Uint8Array {
  const s = sodiumSync()
  checkKdfParams(t, m)
  if (salt.length !== s.crypto_pwhash_SALTBYTES) throw fmt('kdf salt must be 16 bytes')
  return s.crypto_pwhash(KEY_SIZE, password, salt, t, m * 1024, s.crypto_pwhash_ALG_ARGON2ID13)
}

/** Range check of the Argon2 parameters (no libsodium needed). */
export function checkKdfParams(t: number, m: number): void {
  if (
    !Number.isInteger(t) || !Number.isInteger(m) ||
    t < KDF_MIN_T || t > KDF_MAX_T || m < KDF_MIN_M || m > KDF_MAX_M
  ) {
    throw new E2eeError('bad_kdf', 'argon2 parameters out of range')
  }
}

// ---- Recovery key (spec section 6) ----

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'
const RECOVERY_CHARS = 55
const GROUP_LEN = 5

function rkChecksum(rk: Uint8Array): Uint8Array {
  return b2b(null, 'shx-rk/v1|' + b64uEncode(rk)).subarray(0, 2)
}

/** 32 random bytes. */
export function generateRecoveryKey(): Uint8Array {
  return sodiumSync().randombytes_buf(KEY_SIZE)
}

/** Formats a 32-byte recovery key as 11 groups of 5 Crockford Base32 characters joined with `-`. */
export function formatRecoveryKey(rk: Uint8Array): string {
  requireKey(rk)
  const data = concatBytes(rk, rkChecksum(rk))
  let out = ''
  let n = 0
  let acc = 0
  let bits = 0
  const emit = (v: number) => {
    if (n > 0 && n % GROUP_LEN === 0) out += '-'
    out += CROCKFORD[v & 31]
    n++
  }
  for (const b of data) {
    acc = (acc << 8) | b
    bits += 8
    while (bits >= 5) {
      bits -= 5
      emit(acc >> bits)
      acc &= (1 << bits) - 1
    }
  }
  if (bits > 0) emit(acc << (5 - bits))
  return out
}

/**
 * Parses user input. Throws E2eeError 'bad_recovery_key' (characters, length, padding) or
 * 'checksum' (probably a typo).
 */
export function parseRecoveryKey(input: string): Uint8Array {
  const bad = (msg: string) => new E2eeError('bad_recovery_key', msg)
  const chars: string[] = []
  for (const ch of input) {
    if (ch === '-' || ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') continue
    if (ch.codePointAt(0)! > 127) throw bad('invalid character')
    let c = ch
    if (c >= 'a' && c <= 'z') c = c.toUpperCase()
    if (c === 'O') c = '0'
    else if (c === 'I' || c === 'L') c = '1'
    chars.push(c)
  }
  if (chars.length !== RECOVERY_CHARS) throw bad(`recovery key must be ${RECOVERY_CHARS} characters`)
  let acc = 0
  let bits = 0
  const data: number[] = []
  for (const c of chars) {
    const v = CROCKFORD.indexOf(c)
    if (v < 0) throw bad('invalid character')
    acc = (acc << 5) | v
    bits += 5
    if (bits >= 8) {
      bits -= 8
      data.push((acc >> bits) & 0xff)
      acc &= (1 << bits) - 1
    }
  }
  if (acc !== 0) throw bad('nonzero padding')
  const all = Uint8Array.from(data)
  const rk = all.slice(0, KEY_SIZE)
  const sum = all.subarray(KEY_SIZE)
  const want = rkChecksum(rk)
  if (sum[0] !== want[0] || sum[1] !== want[1]) throw new E2eeError('checksum', 'checksum mismatch (typo?)')
  return rk
}

// ---- PRF passkeys (spec section 7) ----

/** Salt for WebAuthn `prf.eval.first`: SHA-256("shinsou-e2ee-prf-v1|" + b64u(userHandle)). */
export function prfSalt(userHandle: Uint8Array): Uint8Array {
  return sodiumSync().crypto_hash_sha256(utf8('shinsou-e2ee-prf-v1|' + b64uEncode(userHandle)))
}

/** K_prf = subkey(prfOutput, "prf", 1). */
export function kPrfFromOutput(prfOutput: Uint8Array): Uint8Array {
  return subkey(prfOutput, 'prf', 1)
}

/** X25519 public key of a secret key. */
export function publicKeyFromSecret(secret: Uint8Array): Uint8Array {
  if (secret.length !== 32) throw fmt('x25519 key must be 32 bytes')
  return sodiumSync().crypto_scalarmult_base(secret)
}

function boxSeal(msg: string, pub: Uint8Array): string {
  if (pub.length !== 32) throw fmt('x25519 key must be 32 bytes')
  return b64uEncode(sodiumSync().crypto_box_seal(utf8(msg), pub))
}

function boxOpen(sealed: string, pub: Uint8Array, secret: Uint8Array): string {
  if (pub.length !== 32 || secret.length !== 32) throw fmt('x25519 key must be 32 bytes')
  const raw = b64uDecode(sealed)
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(sodiumSync().crypto_box_seal_open(raw, pub, secret))
  } catch {
    throw new E2eeError('auth', 'sealed box could not be opened')
  }
}

/** Seals K_prf for the app's one-time X25519 public key `epk` (browser handoff). */
export function sealPrf(credentialId: Uint8Array, kPrf: Uint8Array, epk: Uint8Array): string {
  if (kPrf.length !== KEY_SIZE || credentialId.length === 0) throw fmt('bad prf input')
  return boxSeal(`shx-prf/v1|${b64uEncode(credentialId)}|${b64uEncode(kPrf)}`, epk)
}

/** Opens a sealedPrf. The caller must still compare credentialId with the one in the auth response. */
export function openPrf(
  sealed: string,
  epkPub: Uint8Array,
  epkSecret: Uint8Array,
): { credentialId: Uint8Array; kPrf: Uint8Array } {
  const parts = boxOpen(sealed, epkPub, epkSecret).split('|')
  if (parts.length !== 3 || parts[0] !== 'shx-prf/v1') throw fmt('prf payload')
  const credentialId = b64uDecode(parts[1]!)
  const kPrf = b64uDecode(parts[2]!)
  if (credentialId.length === 0) throw fmt('credential id')
  if (kPrf.length !== KEY_SIZE) throw fmt('prf key')
  return { credentialId, kPrf }
}

// ---- Device handoff (spec section 8) ----

/** 6-digit short authentication string of a new device's public key. */
export function sas(npk: Uint8Array): string {
  const h = b2b(null, 'shx-sas/v1|' + b64uEncode(npk))
  const n = ((h[0]! << 24) | (h[1]! << 16) | (h[2]! << 8) | h[3]!) >>> 0
  return String(n % 1_000_000).padStart(6, '0')
}

/** Old device: seals the AMK for the new device's public key. */
export function sealHandoff(userId: string, epoch: number, amk: Uint8Array, npk: Uint8Array): string {
  requireKey(amk)
  if (!Number.isInteger(epoch) || epoch < 1) throw fmt('bad epoch')
  return boxSeal(`shx-handoff/v1|${userId}|${epoch}|${b64uEncode(amk)}`, npk)
}

/**
 * New device: opens a handoff. The caller must check userId and epoch and then verify the AMK
 * with `verifyCheck`.
 */
export function openHandoff(
  sealed: string,
  npk: Uint8Array,
  nsk: Uint8Array,
): { userId: string; epoch: number; amk: Uint8Array } {
  const parts = boxOpen(sealed, npk, nsk).split('|')
  if (parts.length !== 4 || parts[0] !== 'shx-handoff/v1') throw fmt('handoff payload')
  const epochText = parts[2]!
  if (!/^[1-9][0-9]*$/.test(epochText) || !Number.isSafeInteger(Number(epochText))) throw fmt('handoff epoch')
  const amk = b64uDecode(parts[3]!)
  if (amk.length !== KEY_SIZE) throw fmt('handoff amk')
  return { userId: parts[1]!, epoch: Number(epochText), amk }
}
