// In-memory unlock state. The AMK lives in a module-level variable only: it is NEVER written to
// localStorage, sessionStorage, IndexedDB, cookies or anywhere else, so a reload locks the vault.
import { readonly, reactive } from 'vue'
import { subkey } from './crypto'

export interface E2eeState {
  status: 'locked' | 'unlocked'
  userId: string | null
  epoch: number | null
}

const state = reactive<E2eeState>({ status: 'locked', userId: null, epoch: null })

/** Reactive, read-only view for components. */
export const e2eeState = readonly(state)

interface Unlocked {
  userId: string
  epoch: number
  amk: Uint8Array
  kField?: Uint8Array
  kIndex?: Uint8Array
  kCheck?: Uint8Array
}

let current: Unlocked | null = null
let generation = 0

/**
 * Bumped by every lock() and setUnlocked(). An async job notes it when it starts and drops its
 * result when it no longer matches: the key (and the account) it worked for is gone.
 */
export const getGeneration = (): number => generation

/** Stores a copy of the AMK (so the caller may wipe its own). libsodium must already be initialised. */
export function setUnlocked(userId: string, epoch: number, amk: Uint8Array): void {
  lock()
  current = { userId, epoch, amk: Uint8Array.from(amk) }
  state.status = 'unlocked'
  state.userId = userId
  state.epoch = epoch
}

/** The AMK, or null when locked or when the account/epoch differs. Do not mutate or persist it. */
export function getAmk(userId: string, epoch: number): Uint8Array | null {
  return current && current.userId === userId && current.epoch === epoch ? current.amk : null
}

function derived(userId: string, epoch: number, name: 'kField' | 'kIndex' | 'kCheck', ctx: string): Uint8Array | null {
  const c = current
  if (!c || c.userId !== userId || c.epoch !== epoch) return null
  return (c[name] ??= subkey(c.amk, ctx, 1))
}

export const getFieldKey = (userId: string, epoch: number) => derived(userId, epoch, 'kField', 'field')
export const getIndexKey = (userId: string, epoch: number) => derived(userId, epoch, 'kIndex', 'index')
export const getCheckKey = (userId: string, epoch: number) => derived(userId, epoch, 'kCheck', 'check')

/** Wipes all key material and flips the state to locked. */
export function lock(): void {
  generation++
  if (current) {
    current.amk.fill(0)
    current.kField?.fill(0)
    current.kIndex?.fill(0)
    current.kCheck?.fill(0)
  }
  current = null
  state.status = 'locked'
  state.userId = null
  state.epoch = null
}
