/** A passkey ceremony that did not produce a credential, for a reason the user can act on. */
export type PasskeyFailure = 'unsupported' | 'cancelled' | 'failed' | 'no_prf'

export class PasskeyError extends Error {
  readonly reason: PasskeyFailure

  constructor(reason: PasskeyFailure, message?: string) {
    super(message ?? reason)
    this.name = 'PasskeyError'
    this.reason = reason
  }
}
