// Web Worker that runs Argon2id off the main thread. Loaded by kdf.ts via
// `new Worker(new URL('./kdf.worker.ts', import.meta.url), { type: 'module' })`.

import { argon2idKey } from './crypto'
import { E2eeError } from './errors'
import type { KdfRequest, KdfResponse } from './kdf-protocol'
import { getSodium } from './sodium'

const scope = self as unknown as {
  addEventListener(type: 'message', fn: (ev: { data: KdfRequest }) => void): void
  postMessage(msg: KdfResponse, transfer: Transferable[]): void
}

scope.addEventListener('message', (ev) => {
  const { id, password, salt, t, m } = ev.data
  void (async () => {
    try {
      await getSodium()
      const key = argon2idKey(password, salt, t, m)
      scope.postMessage({ id, ok: true, key }, [key.buffer])
    } catch (e) {
      const code = e instanceof E2eeError ? e.code : 'bad_format'
      scope.postMessage({ id, ok: false, code, message: e instanceof Error ? e.message : String(e) }, [])
    } finally {
      password.fill(0)
    }
  })()
})
