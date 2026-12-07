// Message protocol of the Argon2id worker (kdf.worker.ts), kept separate so it can be tested and
// shared without importing the worker itself.

import { E2eeError } from './errors'

export interface KdfRequest {
  id: number
  /** NFC-normalised UTF-8 passphrase bytes; transferred to the worker, which zeroes them. */
  password: Uint8Array
  salt: Uint8Array
  t: number
  /** KiB. */
  m: number
}

export type KdfResponse =
  | { id: number; ok: true; key: Uint8Array }
  | { id: number; ok: false; code: string; message: string }

/** Minimal Worker surface the wrapper needs (so tests can supply a fake). */
export interface KdfWorkerLike {
  postMessage(msg: KdfRequest, transfer: Transferable[]): void
  addEventListener(type: 'message', fn: (ev: { data: KdfResponse }) => void): void
  addEventListener(type: 'error', fn: (ev: { message?: string }) => void): void
  addEventListener(type: 'messageerror', fn: (ev: unknown) => void): void
  terminate(): void
}

export function toError(r: { code: string; message: string }): E2eeError {
  return new E2eeError(r.code as ConstructorParameters<typeof E2eeError>[0], r.message)
}
