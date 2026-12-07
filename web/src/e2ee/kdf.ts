// Passphrase KDF entry point. Argon2id at the default 256 MiB takes seconds, so in a browser it
// runs in a module Web Worker; where Workers do not exist (vitest/jsdom) it falls back to the
// synchronous implementation on the calling thread.

import { utf8 } from './b64u'
import { checkKdfParams, passphraseKey } from './crypto'
import type { KdfRequest, KdfResponse, KdfWorkerLike } from './kdf-protocol'
import { toError } from './kdf-protocol'
import { E2eeError } from './errors'
import { getSodium } from './sodium'

export type KdfWorkerFactory = () => KdfWorkerLike

const defaultFactory: KdfWorkerFactory = () =>
  new Worker(new URL('./kdf.worker.ts', import.meta.url), { type: 'module' }) as unknown as KdfWorkerLike

let nextId = 1

/**
 * Runs one request on a fresh worker (terminated afterwards so the 256 MiB heap is released).
 * `password` is transferred and zeroed by the worker.
 */
export function runKdfInWorker(
  make: KdfWorkerFactory,
  password: Uint8Array,
  salt: Uint8Array,
  t: number,
  m: number,
): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const id = nextId++
    let worker: KdfWorkerLike | null = null
    let transferred = false
    let settled = false
    // 只清「尚未 transfer」的 buffer：transfer 後 password 已 detached（byteLength 0），
    // 對它 fill 會拋 TypeError。
    const wipe = () => {
      if (transferred || password.byteLength === 0) return
      try {
        password.fill(0)
      } catch {
        // 已 detached 或不可寫：沒有東西可清
      }
    }
    // 每條結束路徑都經過這裡：不論清理是否出錯，promise 一定 settle 且 worker 一定 terminate。
    const finish = (settle: () => void) => {
      if (settled) return
      settled = true
      try {
        try {
          worker?.terminate()
        } catch {
          // worker 已死或無法終止：照樣清理並 settle
        }
        wipe()
      } finally {
        settle()
      }
    }
    try {
      worker = make()
    } catch (e) {
      finish(() => reject(e))
      return
    }
    worker.addEventListener('message', (ev) => {
      const r: KdfResponse = ev.data
      if (r.id !== id) return
      finish(() => (r.ok ? resolve(r.key) : reject(toError(r))))
    })
    // Every failure path ends the worker and settles the promise: the password buffer has been
    // transferred, so nothing can retry and a hung promise would hang the unlock dialog.
    worker.addEventListener('error', (ev) => finish(() => reject(new Error(ev.message || 'KDF worker failed'))))
    worker.addEventListener('messageerror', () =>
      finish(() => reject(new Error('KDF worker sent an unreadable message'))),
    )
    const req: KdfRequest = { id, password, salt, t, m }
    try {
      worker.postMessage(req, [password.buffer])
      transferred = true
    } catch (e) {
      // postMessage 失敗時 buffer 通常未被 transfer（byteLength 仍在），wipe 會自行判斷。
      finish(() => reject(e))
    }
  })
}

/** K_wrap of a passphrase wrap (see passphraseKey), computed off the main thread when possible. */
export async function derivePassphraseKey(
  passphrase: string,
  salt: Uint8Array,
  t: number,
  m: number,
  make: KdfWorkerFactory | null = typeof Worker === 'undefined' ? null : defaultFactory,
): Promise<Uint8Array> {
  checkKdfParams(t, m) // refuse hostile parameters before spawning anything
  if (salt.length !== 16) throw new E2eeError('bad_format', 'kdf salt must be 16 bytes')
  if (!make) {
    await getSodium()
    return passphraseKey(passphrase, salt, t, m)
  }
  // utf8() may return a view into a larger buffer; copy so the transferred buffer is exactly ours.
  const password = utf8(passphrase.normalize('NFC')).slice()
  return runKdfInWorker(make, password, salt.slice(), t, m)
}
