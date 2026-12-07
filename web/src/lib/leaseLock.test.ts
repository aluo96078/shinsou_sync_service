import { afterEach, describe, expect, it, vi } from 'vitest'
import { LeaseTimeoutError, withLease } from './leaseLock'

afterEach(() => {
  localStorage.clear()
  vi.unstubAllGlobals()
  vi.resetModules()
})

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms))

describe('localStorage lease lock', () => {
  it('three interleaved responses never overlap and all finish', async () => {
    let inside = 0
    let max = 0
    const order: string[] = []
    // Each "tab" gets its answer at a different time and holds the lock while it handles it.
    const tab = (name: string, work: number) =>
      withLease('test.lock', async () => {
        inside++
        max = Math.max(max, inside)
        order.push(name + ':start')
        await sleep(work)
        order.push(name + ':end')
        inside--
        return name
      })
    const results = await Promise.all([tab('a', 40), tab('b', 10), tab('c', 25)])
    expect(results).toEqual(['a', 'b', 'c'])
    expect(max).toBe(1)
    // every start is followed by its own end before the next start
    for (let i = 0; i < order.length; i += 2) expect(order[i]?.split(':')[0]).toBe(order[i + 1]?.split(':')[0])
    expect(localStorage.getItem('test.lock')).toBeNull()
  })

  it('takes over a lease whose owner died (it expired)', async () => {
    localStorage.setItem('test.lock', JSON.stringify({ owner: 'dead-tab', expires: Date.now() - 1 }))
    expect(await withLease('test.lock', async () => 'ran')).toBe('ran')
  })

  it('waits while another owner holds a live lease, then runs', async () => {
    localStorage.setItem('test.lock', JSON.stringify({ owner: 'other', expires: Date.now() + 120 }))
    const t0 = Date.now()
    await withLease('test.lock', async () => undefined)
    expect(Date.now() - t0).toBeGreaterThanOrEqual(100)
  })

  it('falls back to an in-tab mutex when localStorage cannot be written', async () => {
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('quota', 'QuotaExceededError')
    })
    let inside = 0
    let max = 0
    const run = (ms: number) =>
      withLease('test.lock', async () => {
        inside++
        max = Math.max(max, inside)
        await sleep(ms)
        inside--
      })
    await Promise.all([run(20), run(5), run(10)])
    expect(max).toBe(1)
    vi.restoreAllMocks()
  })

  it('fails with a retryable error at the wait cap and never runs the work', async () => {
    localStorage.setItem('test.lock', JSON.stringify({ owner: 'stuck', expires: Date.now() + 60_000 }))
    const t0 = Date.now()
    let ran = false
    const err = await withLease('test.lock', async () => { ran = true }, 10_000, 150).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(LeaseTimeoutError)
    expect((err as LeaseTimeoutError).retryable).toBe(true)
    expect(ran).toBe(false)
    expect(Date.now() - t0).toBeGreaterThanOrEqual(140)
    // the other owner's lease is not ours to remove
    expect(JSON.parse(localStorage.getItem('test.lock') ?? '{}').owner).toBe('stuck')
  })

  it('two tabs (separate module instances) keep their responses in order even when the later one is faster', async () => {
    vi.resetModules()
    const tabA = await import('./leaseLock')
    vi.resetModules()
    const tabB = await import('./leaseLock')
    expect(tabA.withLease).not.toBe(tabB.withLease) // different in-tab queues: only the lease connects them
    const events: string[] = []
    const a = tabA.withLease('x.lock', async () => {
      events.push('A:sent')
      await sleep(80) // A's response is slow
      events.push('A:received')
    })
    await sleep(5)
    const b = tabB.withLease('x.lock', async () => {
      events.push('B:sent')
      await sleep(5) // B's response would be quick
      events.push('B:received')
    })
    await Promise.all([a, b])
    expect(events).toEqual(['A:sent', 'A:received', 'B:sent', 'B:received'])
  })

  it('the wait cap counts from the call, in-tab queue included, and the queue keeps its order', async () => {
    const order: string[] = []
    const first = withLease('q.lock', async () => {
      order.push('first:start')
      await sleep(300)
      order.push('first:end')
    })
    const t0 = Date.now()
    const second = withLease('q.lock', async () => { order.push('second') }, 10_000, 100)
    const third = withLease('q.lock', async () => { order.push('third') })
    const err = await second.catch((e: unknown) => e)
    expect(err).toBeInstanceOf(LeaseTimeoutError)
    expect(Date.now() - t0).toBeLessThan(250) // gave up at its own cap, not after the holder
    await Promise.all([first, third])
    // the one behind did not overtake the holder that was still running
    expect(order).toEqual(['first:start', 'first:end', 'third'])
  })

  it('the wait cap is exact: it does not overshoot, and a lease freed before the cap is taken', async () => {
    // a live lease that outlasts the cap: rejected within a few ms of the cap, not a poll interval later
    localStorage.setItem('edge.lock', JSON.stringify({ owner: 'o', expires: Date.now() + 60_000 }))
    const t0 = Date.now()
    await withLease('edge.lock', async () => 1, 10_000, 40).catch(() => undefined)
    expect(Date.now() - t0).toBeLessThan(40 + 20)
    // a lease that expires before the cap: taken, not timed out
    localStorage.setItem('edge.lock', JSON.stringify({ owner: 'o', expires: Date.now() + 30 }))
    expect(await withLease('edge.lock', async () => 'ran', 10_000, 200)).toBe('ran')
    // a cap that is already spent when the call reaches the head of the queue: rejects, runs nothing
    let ran = false
    const err = await withLease('edge.lock', async () => { ran = true }, 10_000, 0).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(LeaseTimeoutError)
    expect(ran).toBe(false)
  })

  it('a lease won after the cap has passed is given back and not used', async () => {
    // free lease, but confirming it takes SETTLE (15 ms) and the cap is 5 ms: the cap is over by then
    let ran = false
    const err = await withLease('late.lock', async () => { ran = true }, 10_000, 5).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(LeaseTimeoutError)
    expect(ran).toBe(false)
    expect(localStorage.getItem('late.lock')).toBeNull() // released, so the next caller is not blocked
    expect(await withLease('late.lock', async () => 'ran')).toBe('ran')
  })

  it('without storage, a cap that ran out in the in-tab queue rejects before the work starts', async () => {
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('quota', 'QuotaExceededError')
    })
    const first = withLease('mem.lock', async () => { await sleep(60) })
    let ran = false
    const second = withLease('mem.lock', async () => { ran = true }, 10_000, 20).catch((e: unknown) => e)
    expect(await second).toBeInstanceOf(LeaseTimeoutError)
    await first
    expect(ran).toBe(false)
    vi.restoreAllMocks()
  })

  it('wakes on a storage event instead of waiting for the next poll', async () => {
    localStorage.setItem('test.lock', JSON.stringify({ owner: 'other', expires: Date.now() + 60_000 }))
    const t0 = Date.now()
    const p = withLease('test.lock', async () => Date.now() - t0, 10_000, 5_000)
    await sleep(60)
    localStorage.removeItem('test.lock')
    window.dispatchEvent(new StorageEvent('storage', { key: 'test.lock', newValue: null }))
    const took = await p
    expect(took).toBeGreaterThanOrEqual(55)
    expect(took).toBeLessThan(250)
  })

  it('releases the lease when the work throws', async () => {
    await expect(withLease('test.lock', async () => Promise.reject(new Error('boom')))).rejects.toThrow('boom')
    expect(localStorage.getItem('test.lock')).toBeNull()
  })

  it('withRefreshLock uses it when Web Locks are missing', async () => {
    vi.stubGlobal('navigator', { ...navigator, locks: undefined })
    const { withRefreshLock } = await import('@/api/session')
    let inside = 0
    let max = 0
    const run = (ms: number) =>
      withRefreshLock(async () => {
        inside++
        max = Math.max(max, inside)
        await sleep(ms)
        inside--
      })
    await Promise.all([run(30), run(5), run(15)])
    expect(max).toBe(1)
  })
})
