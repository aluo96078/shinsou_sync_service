// Lazy loader for libsodium (sumo build, because argon2id is only in the sumo build).
//
// The WASM module is bundled inside libsodium-wrappers-sumo as a base64 blob, so no extra fetch is
// made. Browsers need CSP `script-src 'wasm-unsafe-eval'` to instantiate it.

import { E2eeError } from './errors'

export type Sodium = typeof import('libsodium-wrappers-sumo')

let loading: Promise<Sodium> | null = null
let loaded: Sodium | null = null

/** Loads and initialises libsodium once. Await this before calling any synchronous crypto helper. */
export function getSodium(): Promise<Sodium> {
  loading ??= import('libsodium-wrappers-sumo').then(async (mod) => {
    const s = ((mod as unknown as { default?: Sodium }).default ?? mod) as Sodium
    await s.ready
    loaded = s
    return s
  })
  return loading
}

/** The initialised instance; throws if `getSodium()` has not resolved yet. */
export function sodiumSync(): Sodium {
  if (!loaded) throw new E2eeError('not_ready', 'libsodium is not initialised; await getSodium() first')
  return loaded
}
