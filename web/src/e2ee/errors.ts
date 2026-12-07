export type E2eeErrorCode =
  | 'bad_format' // malformed input (b64u, lengths, envelope shape, ...)
  | 'auth' // AEAD authentication failed (wrong key, AD or tampered data)
  | 'epoch' // envelope epoch differs from the current epoch
  | 'bad_recovery_key' // recovery key has bad characters, length or padding
  | 'checksum' // recovery key checksum mismatch (likely a typo)
  | 'wrong_key' // no wrap could be unlocked with the given secret
  | 'bad_kdf' // passphrase wrap carries KDF parameters outside the allowed range
  | 'duplicate_wrap'
  | 'not_ready' // libsodium has not been initialised
  | 'resync_required' // server answered 410 and a full pull is needed
  | 'state_changed' // 410 with another epoch, 409 e2ee_state_mismatch or 409 e2ee_setup_required: re-read GET /me/e2ee, do not sync

export class E2eeError extends Error {
  readonly code: E2eeErrorCode

  constructor(code: E2eeErrorCode, message?: string) {
    super(message ?? code)
    this.name = 'E2eeError'
    this.code = code
  }
}
