// Browser-side E2EE state: what the server says about the account, the unlock flows and the
// decrypted snapshot. The AMK itself lives in '@/e2ee/store' (a module variable, never storage).
import { computed, ref, shallowRef, triggerRef, watch } from 'vue'
import { json } from '@/api/client'
import { getE2ee, putKeyring, reauthOptions } from '@/api/endpoints'
import { onIdentityChange, session } from '@/api/session'
import type { E2eeState } from '@/api/types'
import {
  E2eeError,
  addWrapToKeyring,
  buildPrfWrap,
  b64uDecode,
  e2eeState,
  fetchAndDecrypt,
  getAmk,
  getGeneration,
  getSodium,
  lock,
  setUnlocked,
  unlockKeyring,
  type FetchProgress,
  type Keyring,
  type Snapshot,
  type UnlockSecret,
} from '@/e2ee'
import { cancelPendingFilterUpdates, clearEncryptedFilters } from '@/stores/libraryFilters'
import { PasskeyError } from '@/lib/passkeyError'
import { getAssertion } from '@/lib/webauthn'
import { ApiError } from '@/api/client'

/** The last GET /me/e2ee answer (null until loaded). */
export const e2eeInfo = ref<E2eeState | null>(null)

/** The decrypted records. A shallow ref plus `snapshotVersion`: the snapshot is merged in place. */
export const snapshot = shallowRef<Snapshot | null>(null)
export const snapshotVersion = ref(0)
export const snapshotProgress = ref<FetchProgress | null>(null)
/** Who the published snapshot belongs to: the user and the key generation it was decrypted under. */
let snapshotOwner: Token | null = null

/** The snapshot, but only when it was decrypted for the current user and key generation. */
export function ownedSnapshot(): Snapshot | null {
  const snap = snapshot.value
  const o = snapshotOwner
  if (!snap || !o || stale(o) || snap.userId !== o.userId) return null
  return snap
}

export const encrypted = computed(() => (session.user?.encryption ?? 'none') !== 'none')
export const encryptionMode = computed(() => session.user?.encryption ?? 'none')

/** 搜尋 debounce 排程當下的身分標記：帳號、vault generation（每次鎖定／解鎖遞增）與加密模式。 */
export const searchContext = (): string => `${session.user?.id ?? ''}|${getGeneration()}|${encryptionMode.value}`

const unlocked = computed(
  () =>
    e2eeState.status === 'unlocked' &&
    e2eeState.userId === session.user?.id &&
    e2eeState.epoch === (e2eeInfo.value?.epoch ?? session.user?.epoch ?? null),
)
/** An encrypted account whose key this tab does not hold. */
export const accountLocked = computed(() => encrypted.value && !unlocked.value)
export const accountUnlocked = computed(() => encrypted.value && unlocked.value)

/** Aborts the running sync. Replaced by every sync; lockVault() fires it. */
let syncAbort: AbortController | null = null

function abortError(): DOMException {
  return new DOMException('The account or its key changed', 'AbortError')
}

/**
 * Everything derived from one unlocked session: the account, the generation (bumped by every lock
 * and unlock) and the epoch. Async work notes it up front and checks it before writing back.
 */
interface Token {
  userId: string
  generation: number
}
const takeToken = (userId: string): Token => ({ userId, generation: getGeneration() })
const stale = (t: Token): boolean => t.generation !== getGeneration() || session.user?.id !== t.userId

export async function loadE2ee(): Promise<E2eeState> {
  const uid = session.user?.id
  const gen = getGeneration()
  const info = await getE2ee()
  // The account was switched, signed out or locked while this was in flight: not our answer to keep.
  if (session.user?.id !== uid || getGeneration() !== gen) throw abortError()
  e2eeInfo.value = info
  const u = session.user
  if (u && (u.encryption !== info.encryption || u.epoch !== info.epoch)) {
    session.user = { ...u, encryption: info.encryption, epoch: info.epoch }
  }
  // A mode change or key rotation elsewhere invalidates the key held here.
  if (e2eeState.status === 'unlocked' && (e2eeState.epoch !== info.epoch || info.encryption === 'none')) lockVault()
  return info
}

export function lockVault(): void {
  syncAbort?.abort(abortError())
  syncAbort = null
  inflight = null
  lock()
  snapshotOwner = null
  snapshot.value = null
  snapshotVersion.value++
  snapshotProgress.value = null
  clearEncryptedFilters()
}

function requireKeyring(info: E2eeState): Keyring {
  if (info.encryption === 'none' || !info.keyring) throw new E2eeError('wrong_key', 'the account is not encrypted')
  return info.keyring as unknown as Keyring
}

async function afterUnlock(info: E2eeState, amk: Uint8Array, started: Token): Promise<void> {
  // The tab was locked or the account switched while the key was being derived.
  if (stale(started)) {
    amk.fill(0)
    throw abortError()
  }
  setUnlocked(started.userId, info.epoch, amk)
  await syncSnapshot()
}

/** Unlocks with a recovery key or passphrase typed in, or with a PRF output already obtained. */
export async function unlockWith(secret: UnlockSecret): Promise<void> {
  const userId = session.user?.id
  if (!userId) throw new E2eeError('wrong_key', 'not signed in')
  const info = await loadE2ee()
  const started = takeToken(userId)
  const amk = await unlockKeyring(requireKeyring(info), userId, secret)
  await afterUnlock(info, amk, started)
}

/** The base64url credential ids of the keyring's PRF wraps. */
export function prfWrapIds(info: E2eeState | null): string[] {
  return (info?.keyring?.wraps ?? []).filter((w) => w.type === 'prf').map((w) => w.id)
}

/**
 * Unlocks with a passkey that has a PRF wrap. The PRF salt comes with the reauth options (the
 * server knows the user handle); the output is used here and never sent anywhere.
 */
export async function unlockWithPasskey(): Promise<void> {
  const info = await loadE2ee()
  const uid = session.user?.id
  if (!uid) throw new E2eeError('wrong_key', 'not signed in')
  const started = takeToken(uid)
  const keyring = requireKeyring(info)
  const ids = prfWrapIds(info)
  if (ids.length === 0) throw new E2eeError('wrong_key', 'no passkey can unlock this account')
  const o = await reauthOptions()
  const a = await getAssertion(o.publicKey, { allowCredentialIds: ids })
  if (!a.prfOutput) throw new PasskeyError('no_prf')
  const userId = started.userId
  const amk = await unlockKeyring(keyring, userId, { type: 'prf', credentialId: a.credentialId, prfOutput: a.prfOutput })
  await afterUnlock(info, amk, started)
}

/**
 * Adds a PRF wrap for `credentialId` (a prf-capable passkey of the account) to the keyring. The
 * account has to be unlocked here: the new wrap seals the AMK. Adding a wrap needs no reauth.
 */
export async function addPrfWrap(credentialId: string, label: string): Promise<void> {
  const userId = session.user?.id
  const info = await loadE2ee()
  if (!userId || !info.keyring) throw new E2eeError('wrong_key', 'the account is not encrypted')
  const amk = getAmk(userId, info.epoch)
  if (!amk) throw new E2eeError('wrong_key', 'unlock the account in this browser first')
  const o = await reauthOptions()
  const a = await getAssertion(o.publicKey, { allowCredentialIds: [credentialId] })
  if (!a.prfOutput) throw new PasskeyError('no_prf')
  await getSodium()
  const wrap = await buildPrfWrap({
    amk,
    userId,
    epoch: info.epoch,
    credentialId: a.credentialId,
    prfOutput: a.prfOutput,
    label: label.slice(0, 64),
    createdAt: new Date().toISOString(),
  })
  const next = addWrapToKeyring(info.keyring as unknown as Keyring, wrap)
  await putKeyring(next, info.keyringVersion)
  await loadE2ee()
}

let inflight: { token: Token; promise: Promise<void> } | null = null

/**
 * Pulls and decrypts changes (incrementally after the first time). Needs the account unlocked.
 * A running sync is shared only within one user and key generation, and lock/logout/account
 * switch aborts it (see lockVault).
 */
export function syncSnapshot(signal?: AbortSignal): Promise<void> {
  const userId = session.user?.id
  if (inflight && !stale(inflight.token)) return inflight.promise
  if (!userId) return Promise.reject(new E2eeError('wrong_key', 'not signed in'))
  const token = takeToken(userId)
  const ctl = new AbortController()
  syncAbort = ctl
  if (signal) {
    if (signal.aborted) ctl.abort(signal.reason)
    else signal.addEventListener('abort', () => ctl.abort(signal.reason), { once: true })
  }
  const promise: Promise<void> = doSync(token, ctl.signal).finally(() => {
    if (inflight?.promise === promise) inflight = null
    if (syncAbort === ctl) syncAbort = null
  })
  inflight = { token, promise }
  return promise
}

async function doSync(token: Token, signal: AbortSignal): Promise<void> {
  const { userId } = token
  const info = e2eeInfo.value ?? (await loadE2ee())
  if (stale(token)) throw abortError()
  if (info.encryption === 'none') return
  const amk = getAmk(userId, info.epoch)
  if (!amk) throw new E2eeError('wrong_key', 'locked')
  try {
    const snap = await fetchAndDecrypt({
      userId,
      epoch: info.epoch,
      mode: info.encryption,
      amk,
      fetcher: (path, headers, sig) => json('GET', path, { headers, ...(sig ? { signal: sig } : {}) }),
      onProgress: (p) => {
        if (!stale(token)) snapshotProgress.value = { ...p }
      },
      signal,
      ...(ownedSnapshot() ? { base: ownedSnapshot() as Snapshot } : {}),
    })
    // The result belongs to the account and key it was fetched for; anything else is dropped.
    if (stale(token) || signal.aborted) throw abortError()
    snapshotOwner = token
    snapshot.value = snap
    triggerRef(snapshot)
    snapshotVersion.value++
  } catch (e) {
    if (stale(token)) throw e
    if (e instanceof E2eeError && e.code === 'state_changed') {
      // The epoch moved (mode switch or key rotation elsewhere: 410 with another epoch or 409
      // e2ee_state_mismatch). The key held here is for the old epoch: wipe it synchronously, before
      // any await, so nothing can use it while /me/e2ee is being re-read. No full sync.
      lockVault()
      try {
        await loadE2ee()
      } catch {
        // 回讀失敗或期間又換了帳號／鎖定：已鎖定，維持原本的錯誤即可
      }
    } else if ((e instanceof E2eeError && e.code === 'resync_required') || (e instanceof ApiError && e.status === 410)) {
      await loadE2ee()
    }
    throw e
  } finally {
    if (!stale(token)) snapshotProgress.value = null
  }
}

// 加密模式變更（none／e2ee／e2ee_blinded 互轉）時，舊模式下輸入的搜尋字不再有效。
watch(encryptionMode, cancelPendingFilterUpdates, { flush: 'sync' })

// 另一個分頁換了帳號或重新登入：先鎖 vault（遞增 generation、abort 進行中的同步）。
onIdentityChange(lockVault)

// An account switch or sign-out must not leave the previous account's key, records or running
// sync behind (the epoch alone would not tell two accounts apart).
watch(
  () => session.user?.id ?? null,
  () => {
    lockVault()
    e2eeInfo.value = null
  },
  { flush: 'sync' },
)

export { b64uDecode }
