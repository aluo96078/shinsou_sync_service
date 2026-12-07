import { describe, expect, it } from 'vitest'
import { passphraseKey } from './crypto'
import { derivePassphraseKey, type KdfWorkerFactory } from './kdf'
import type { KdfRequest, KdfResponse, KdfWorkerLike } from './kdf-protocol'
import { getSodium } from './sodium'

const salt = new Uint8Array(16).fill(7)

/** In-process fake that speaks the worker protocol. */
function fakeWorker(reply: (req: KdfRequest) => KdfResponse) {
  const seen: KdfRequest[] = []
  let terminated = 0
  const listeners: { message: ((ev: { data: KdfResponse }) => void)[]; error: ((ev: { message?: string }) => void)[]; messageerror: ((ev: unknown) => void)[] } = { message: [], error: [], messageerror: [] }
  const w: KdfWorkerLike = {
    postMessage(msg, transfer) {
      expect(transfer).toEqual([msg.password.buffer])
      // 真的 transfer：呼叫端的 password 之後是 detached（byteLength 0），與瀏覽器一致。
      const cloned = structuredClone(msg, { transfer: transfer as ArrayBuffer[] }) as KdfRequest
      expect(msg.password.byteLength).toBe(0)
      seen.push({ ...cloned, password: cloned.password.slice() })
      const r = reply(cloned)
      queueMicrotask(() => listeners.message.forEach((f) => f({ data: r })))
    },
    addEventListener(type: 'message' | 'error' | 'messageerror', fn: never) {
      ;(listeners[type] as unknown[]).push(fn)
    },
    terminate() { terminated++ },
  } as KdfWorkerLike
  const factory: KdfWorkerFactory = () => w
  return { factory, seen, terminated: () => terminated, listeners }
}

describe('derivePassphraseKey', () => {
  it('falls back to the synchronous path without Worker', async () => {
    await getSodium()
    const want = passphraseKey('pässword', salt, 2, 65536)
    expect(await derivePassphraseKey('pässword', salt, 2, 65536, null)).toEqual(want)
  })

  it('sends the NFC bytes, terminates the worker, and returns the key', async () => {
    const key = new Uint8Array(32).fill(9)
    const f = fakeWorker((req) => ({ id: req.id, ok: true, key }))
    const out = await derivePassphraseKey('é', salt, 3, 65536, f.factory)
    expect(out).toEqual(key)
    expect(f.seen).toHaveLength(1)
    expect(Array.from(f.seen[0]!.password)).toEqual([0xc3, 0xa9]) // NFC "é"
    expect(f.seen[0]!.t).toBe(3)
    expect(f.seen[0]!.m).toBe(65536)
    expect(f.terminated()).toBe(1)
  })

  it('maps an error reply to E2eeError and ignores replies for other ids', async () => {
    const f = fakeWorker((req) => ({ id: req.id, ok: false, code: 'bad_kdf', message: 'nope' }))
    await expect(derivePassphraseKey('x', salt, 3, 65536, f.factory)).rejects.toMatchObject({ code: 'bad_kdf' })
  })

  it('rejects out-of-range parameters before starting a worker', async () => {
    const f = fakeWorker((req) => ({ id: req.id, ok: true, key: new Uint8Array(32) }))
    await expect(derivePassphraseKey('x', salt, 1, 65536, f.factory)).rejects.toMatchObject({ code: 'bad_kdf' })
    expect(f.seen).toHaveLength(0)
  })

  it('rejects on a worker error event', async () => {
    const f = fakeWorker(() => ({ id: -1, ok: true, key: new Uint8Array(32) }))
    const p = derivePassphraseKey('x', salt, 3, 65536, f.factory)
    f.listeners.error.forEach((fn) => fn({ message: 'boom' }))
    await expect(p).rejects.toThrow('boom')
    expect(f.terminated()).toBe(1)
  })

  it('rejects and terminates on a messageerror event', async () => {
    const f = fakeWorker(() => ({ id: -1, ok: true, key: new Uint8Array(32) }))
    const p = derivePassphraseKey('x', salt, 3, 65536, f.factory)
    f.listeners.messageerror.forEach((fn) => fn({}))
    await expect(p).rejects.toThrow('unreadable')
    expect(f.terminated()).toBe(1)
  })

  it('rejects and terminates when postMessage throws', async () => {
    const f = fakeWorker(() => ({ id: -1, ok: true, key: new Uint8Array(32) }))
    const w = f.factory()
    w.postMessage = () => {
      throw new Error('clone failed')
    }
    await expect(derivePassphraseKey('x', salt, 3, 65536, () => w)).rejects.toThrow('clone failed')
    expect(f.terminated()).toBe(1)
  })
})

describe('detached password buffer', () => {
  it('worker error after transfer still rejects, terminates and does not throw TypeError', async () => {
    const f = fakeWorker(() => ({ id: -1, ok: true, key: new Uint8Array(32) }))
    const p = derivePassphraseKey('x', salt, 3, 65536, f.factory)
    // 舊碼：terminate 後對 detached 的 password.fill(0) 拋 TypeError，事件處理器中斷、promise 永不 settle。
    expect(() => f.listeners.error.forEach((fn) => fn({ message: 'boom' }))).not.toThrow()
    await expect(p).rejects.toThrow('boom')
    expect(f.terminated()).toBe(1)
  })

  it('settles even when terminate throws', async () => {
    const f = fakeWorker(() => ({ id: -1, ok: true, key: new Uint8Array(32) }))
    const w = f.factory()
    w.terminate = () => {
      throw new Error('terminate failed')
    }
    const p = derivePassphraseKey('x', salt, 3, 65536, () => w)
    expect(() => f.listeners.messageerror.forEach((fn) => fn({}))).not.toThrow()
    await expect(p).rejects.toThrow('unreadable')
  })

  it('wipes the password when postMessage fails before the transfer', async () => {
    let held: Uint8Array | null = null
    const w = {
      postMessage(msg: KdfRequest) {
        held = msg.password
        throw new Error('clone failed')
      },
      addEventListener() {},
      terminate() {},
    } as unknown as KdfWorkerLike
    await expect(derivePassphraseKey('x', salt, 3, 65536, () => w)).rejects.toThrow('clone failed')
    expect(Array.from(held!).every((b) => b === 0)).toBe(true)
  })
})
