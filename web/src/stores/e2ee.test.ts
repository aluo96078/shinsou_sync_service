// Account switch / lock must not let a late sync of account A publish A's library into B's store.
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'
import { getAmk, getSodium, setUnlocked, subkey, sealField, e2eeState } from '@/e2ee'
import { session } from '@/api/session'

const AMK = Uint8Array.from({ length: 32 }, (_, i) => i + 1)
const EPOCH = 2

const mocks = vi.hoisted(() => ({
  json: vi.fn(),
  getE2ee: vi.fn(),
  serverList: vi.fn(),
}))
vi.mock('@/api/client', async (orig) => ({ ...(await orig<typeof import('@/api/client')>()), json: mocks.json }))
vi.mock('@/api/endpoints', () => ({ getE2ee: mocks.getE2ee, listLibrary: mocks.serverList, putKeyring: vi.fn(), reauthOptions: vi.fn() }))
vi.mock('@/lib/webauthn', () => ({ getAssertion: vi.fn() }))

import { ApiError } from '@/api/client'
import { accountLocked, e2eeInfo, lockVault, ownedSnapshot, snapshot, syncSnapshot } from '@/stores/e2ee'
import { getLibraryEntry, listLibrary } from '@/stores/librarySource'

const user = (id: string) => ({ id, encryption: 'e2ee', epoch: EPOCH }) as never
const info = { encryption: 'e2ee', epoch: EPOCH, keyringVersion: 1, keyring: { wraps: [] } } as never

function record(userId: string, key: string) {
  const kField = subkey(AMK, 'field', 1)
  const clock = '10:0:dev1'
  const f = sealField(kField, EPOCH, userId, 'library', key, 'title', clock, JSON.stringify('Book of ' + userId))
  return { kind: 'library', key, seq: 1, fields: { title: f }, clocks: { title: clock } }
}

beforeAll(async () => {
  await getSodium()
})

beforeEach(() => {
  mocks.json.mockReset()
  mocks.getE2ee.mockReset().mockResolvedValue(info)
  lockVault()
  session.user = null
})

describe('account switch during a sync', () => {
  it('drops the late result of account A and never serves it to account B', async () => {
    session.user = user('A')
    await nextTick()
    setUnlocked('A', EPOCH, AMK)
    e2eeInfo.value = info
    let release!: () => void
    const gate = new Promise<void>((r) => (release = r))
    let seenSignal: AbortSignal | undefined
    mocks.json.mockImplementation(async (_m: string, _p: string, o: { signal?: AbortSignal }) => {
      seenSignal = o.signal
      await gate
      return { records: [record('A', 'local:1')], nextSince: 1, hasMore: false, pullCheckpoint: 1 }
    })
    const syncA = syncSnapshot()
    await vi.waitFor(() => expect(mocks.json).toHaveBeenCalled())

    // switch to B (A's session is gone, B has not unlocked)
    session.user = user('B')
    await nextTick()
    expect(seenSignal?.aborted).toBe(true)
    expect(e2eeState.status).toBe('locked')
    release()
    await expect(syncA).rejects.toMatchObject({ name: 'AbortError' })
    expect(snapshot.value).toBeNull()
    expect(ownedSnapshot()).toBeNull()
  })

  it('librarySource refuses a snapshot whose owner is not the current user', async () => {
    session.user = user('A')
    setUnlocked('A', EPOCH, AMK)
    e2eeInfo.value = info
    mocks.json.mockResolvedValue({ records: [record('A', 'local:1')], nextSince: 1, hasMore: false, pullCheckpoint: 1 })
    await syncSnapshot()
    expect((await listLibrary({})).items).toHaveLength(1)
    // forced hand-over: B signs in but a stale snapshot object is still in the ref
    const stale = snapshot.value
    session.user = user('B')
    await nextTick()
    snapshot.value = stale
    expect(ownedSnapshot()).toBeNull()
    // the sync that would repopulate it needs B's own key, which this tab does not hold
    await expect(getLibraryEntry('local:1')).rejects.toMatchObject({ code: 'wrong_key' })
  })

  it('lock aborts a running sync and bumps the generation', async () => {
    session.user = user('A')
    setUnlocked('A', EPOCH, AMK)
    e2eeInfo.value = info
    mocks.json.mockImplementation((_m: string, _p: string, o: { signal: AbortSignal }) =>
      new Promise((_, reject) => o.signal.addEventListener('abort', () => reject(o.signal.reason))),
    )
    const p = syncSnapshot()
    await vi.waitFor(() => expect(mocks.json).toHaveBeenCalled())
    lockVault()
    await expect(p).rejects.toMatchObject({ name: 'AbortError' })
    expect(snapshot.value).toBeNull()
  })
})

describe('a plaintext tab whose account was encrypted elsewhere', () => {
  it('409 e2ee_account re-reads /me/e2ee and switches the session to the encrypted account', async () => {
    session.user = { id: 'A', encryption: 'none', epoch: 0 } as never
    mocks.serverList.mockRejectedValue(new ApiError(409, 'e2ee_account', 'encrypted'))
    mocks.getE2ee.mockResolvedValue(info)
    await expect(listLibrary({ sort: 'recent', offset: 0, limit: 50 })).rejects.toMatchObject({ code: 'e2ee_account' })
    expect(mocks.getE2ee).toHaveBeenCalled()
    expect((session.user as { encryption?: string } | null)?.encryption).toBe('e2ee')
    expect(accountLocked.value).toBe(true)
  })
})

describe('server says the state changed', () => {
  it('410 with a new epoch re-reads /me/e2ee, locks and does not run a full sync', async () => {
    session.user = user('A')
    setUnlocked('A', EPOCH, AMK)
    e2eeInfo.value = info
    mocks.getE2ee.mockResolvedValue({ ...(info as object), epoch: EPOCH + 1 })
    mocks.json.mockRejectedValue(new ApiError(410, 'resync_required', 'gone', undefined, { epoch: EPOCH + 1 }))
    await expect(syncSnapshot()).rejects.toMatchObject({ code: 'state_changed' })
    expect(mocks.json).toHaveBeenCalledTimes(1)
    expect(mocks.getE2ee).toHaveBeenCalled()
    expect(e2eeState.status).toBe('locked')
    expect(snapshot.value).toBeNull()
  })

  it('409 e2ee_setup_required (reset elsewhere on a required server) wipes the key and the snapshot, re-reads /me/e2ee', async () => {
    session.user = user('A')
    setUnlocked('A', EPOCH, AMK)
    e2eeInfo.value = info
    mocks.json.mockRejectedValue(new ApiError(409, 'e2ee_setup_required', 'x'))
    mocks.getE2ee.mockResolvedValue({ ...(info as object), encryption: 'none', epoch: EPOCH + 1, keyring: null })
    await expect(syncSnapshot()).rejects.toMatchObject({ code: 'state_changed' })
    expect(mocks.json).toHaveBeenCalledTimes(1)
    expect(mocks.getE2ee).toHaveBeenCalled()
    expect(e2eeState.status).toBe('locked')
    expect(snapshot.value).toBeNull()
  })

  it('409 e2ee_state_mismatch re-reads /me/e2ee and locks', async () => {
    session.user = user('A')
    setUnlocked('A', EPOCH, AMK)
    e2eeInfo.value = info
    mocks.json.mockRejectedValue(new ApiError(409, 'e2ee_state_mismatch', 'x', undefined, { encryption: 'e2ee', epoch: EPOCH + 1 }))
    mocks.getE2ee.mockResolvedValue({ ...(info as object), epoch: EPOCH + 1 })
    await expect(syncSnapshot()).rejects.toMatchObject({ code: 'state_changed' })
    expect(mocks.json).toHaveBeenCalledTimes(1)
    expect(mocks.getE2ee).toHaveBeenCalled()
    expect(e2eeState.status).toBe('locked')
  })

  it('sends the epoch header on every request', async () => {
    session.user = user('A')
    setUnlocked('A', EPOCH, AMK)
    e2eeInfo.value = info
    mocks.json.mockResolvedValue({ records: [], nextSince: 0, hasMore: false, pullCheckpoint: 0 })
    await syncSnapshot()
    expect(mocks.json.mock.calls[0]![2].headers['Shinsou-E2EE-Epoch']).toBe(`e2ee:${EPOCH}`)
  })
})

describe('epoch 改變：不等網路就鎖', () => {
  for (const [name, err] of [
    ['409 e2ee_state_mismatch', new ApiError(409, 'e2ee_state_mismatch', 'x', undefined, { epoch: EPOCH + 1 })],
    ['410 帶新 epoch', new ApiError(410, 'resync_required', 'gone', undefined, { epoch: EPOCH + 1 })],
  ] as const) {
    it(`${name}：getE2ee 還 pending 時已鎖、AMK 與快照已清除`, async () => {
      session.user = user('A')
      setUnlocked('A', EPOCH, AMK)
      e2eeInfo.value = info
      mocks.json.mockResolvedValueOnce({ records: [record('A', 'local:1')], nextSince: 1, hasMore: true, pullCursor: 'cur' })
      mocks.json.mockRejectedValueOnce(err)
      let release!: (v: unknown) => void
      mocks.getE2ee.mockReturnValue(new Promise((r) => (release = r)))
      const p = syncSnapshot()
      const result = p.catch((e: unknown) => e)
      await vi.waitFor(() => expect(mocks.getE2ee).toHaveBeenCalled())
      // getE2ee 尚未回來
      expect(e2eeState.status).toBe('locked')
      expect(getAmk('A', EPOCH)).toBeNull()
      expect(snapshot.value).toBeNull()
      expect(ownedSnapshot()).toBeNull()
      release({ ...(info as object), epoch: EPOCH + 1 })
      expect(await result).toMatchObject({ code: 'state_changed' })
      expect((e2eeInfo.value as { epoch: number } | null)?.epoch).toBe(EPOCH + 1)
    })
  }

  it('回讀期間又鎖定／換帳號：不採用回讀結果', async () => {
    session.user = user('A')
    setUnlocked('A', EPOCH, AMK)
    e2eeInfo.value = info
    mocks.json.mockRejectedValue(new ApiError(409, 'e2ee_state_mismatch', 'x', undefined, { epoch: EPOCH + 1 }))
    let release!: (v: unknown) => void
    mocks.getE2ee.mockReturnValue(new Promise((r) => (release = r)))
    const result = syncSnapshot().catch((e: unknown) => e)
    await vi.waitFor(() => expect(mocks.getE2ee).toHaveBeenCalled())
    lockVault() // generation 再遞增
    release({ ...(info as object), epoch: EPOCH + 5 })
    expect(await result).toMatchObject({ code: 'state_changed' })
    expect((e2eeInfo.value as { epoch: number } | null)?.epoch).toBe(EPOCH) // 沒有被過期的回讀覆蓋
  })
})
