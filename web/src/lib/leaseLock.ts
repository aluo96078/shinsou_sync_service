// A cross-tab mutex for browsers without the Web Locks API: a lease kept in localStorage.
//
// The lease is {owner, expires}. A tab takes it when there is none or the one there has expired,
// writes its own, waits a beat and reads it back: only the tab whose owner id is still there holds the
// lock (the last writer wins, the others see someone else's id and wait). The holder renews the lease
// while it works and removes it when done; if the tab dies, the lease runs out after the TTL and the
// others go on. Waiters wake on the `storage` event of the key (the holder released it) and also poll,
// since an expiry raises no event.
//
// Failure modes, all degrading to less exclusion, never to a hang:
//  - localStorage cannot be written (private mode, quota, blocked): the lock is an in-tab mutex only.
//  - A holder that stays alive but never finishes: a waiter gives up after `maxWait` and fails with
//    LeaseTimeoutError (retryable). It never runs the work without the lease: a request that mutates
//    the session cookies must not be sent while another tab may be doing the same.
//  - localStorage has no compare-and-set, so two tabs can in rare races both believe they hold it.
// Known limitation: refreshes in overlapping tabs can therefore overlap in that rare race. That is
// harmless by design: the server's refresh is idempotent inside its grace (docs/spec/passkey.md
// section 16), so both tabs get the same new cookies.

export const LEASE_TTL_MS = 10_000
export const LEASE_MAX_WAIT_MS = 15_000
const POLL_MS = 25
const SETTLE_MS = 15

/** The lease could not be taken within the wait cap. Nothing was run; the caller may try again. */
export class LeaseTimeoutError extends Error {
  readonly retryable = true
  constructor(key: string) {
    super(`could not take the cross-tab lock ${key} in time`)
    this.name = 'LeaseTimeoutError'
  }
}

interface Lease {
  owner: string
  expires: number
}

function read(key: string): Lease | null {
  try {
    const raw = localStorage.getItem(key)
    if (!raw) return null
    const v = JSON.parse(raw) as Partial<Lease>
    return typeof v.owner === 'string' && typeof v.expires === 'number' ? { owner: v.owner, expires: v.expires } : null
  } catch {
    return null
  }
}

/** Writes (or removes, with null) the lease; false when storage refuses. */
function write(key: string, lease: Lease | null): boolean {
  try {
    if (lease) localStorage.setItem(key, JSON.stringify(lease))
    else localStorage.removeItem(key)
    return true
  } catch {
    return false
  }
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms))
const ownerId = () => `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`

/** Resolves after ms, or as soon as another tab changes the key. */
function waitForChange(key: string, ms: number): Promise<void> {
  return new Promise((resolve) => {
    let done = false
    const finish = () => {
      if (done) return
      done = true
      clearTimeout(timer)
      if (typeof window !== 'undefined') window.removeEventListener('storage', onStorage)
      resolve()
    }
    const onStorage = (e: StorageEvent) => {
      if (e.key === key || e.key === null) finish()
    }
    const timer = setTimeout(finish, ms)
    if (typeof window !== 'undefined') window.addEventListener('storage', onStorage)
  })
}

// Calls in this tab queue behind each other (per key), whether or not storage works.
const tails = new Map<string, Promise<void>>()

/**
 * Runs fn holding the lease named key. The wait cap `maxWait` counts from the moment of the call, the
 * in-tab queue included: when it is spent the call rejects with LeaseTimeoutError without running
 * fn. When localStorage cannot be written at all, the lock is an in-tab mutex only (there is no
 * other tab to coordinate with through it).
 *
 * The lease is released when fn's promise settles, so fn must not resolve while the request it made
 * may still be in flight (callers bound their requests with an AbortController and wait for them).
 */
export function withLease<T>(key: string, fn: () => Promise<T>, ttl = LEASE_TTL_MS, maxWait = LEASE_MAX_WAIT_MS): Promise<T> {
  const deadline = Date.now() + maxWait
  const prev = tails.get(key) ?? Promise.resolve()
  const run = waitUntil(prev, deadline, key).then(() => acquireAndRun(key, fn, ttl, deadline))
  // The next caller in this tab waits for the earlier holder as well as for this call: a call that
  // gave up early must not let the one behind it overtake a holder that is still running.
  const tail = Promise.allSettled([prev, run]).then(() => undefined)
  tails.set(key, tail)
  void tail.then(() => {
    if (tails.get(key) === tail) tails.delete(key)
  })
  return run
}

// The deadline is the last instant a call may still try: at it (`now === deadline`) is on time, after
// it (`now > deadline`) the cap is spent. The cap is checked in the queue, before every poll, and again
// after the lease was confirmed: a lease that is only won after the cap is given back, not used.
const spent = (deadline: number): boolean => Date.now() > deadline

/** Resolves when p settles, or rejects with LeaseTimeoutError once the deadline has passed. */
function waitUntil(p: Promise<void>, deadline: number, key: string): Promise<void> {
  if (spent(deadline)) return Promise.reject(new LeaseTimeoutError(key))
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new LeaseTimeoutError(key)), deadline - Date.now() + 1)
    void p.then(
      () => {
        clearTimeout(t)
        resolve()
      },
      () => {
        clearTimeout(t)
        resolve()
      },
    )
  })
}

async function acquireAndRun<T>(key: string, fn: () => Promise<T>, ttl: number, deadline: number): Promise<T> {
  const owner = ownerId()
  let held = false
  for (;;) {
    if (spent(deadline)) throw new LeaseTimeoutError(key)
    const cur = read(key)
    if (!cur || cur.expires <= Date.now() || cur.owner === owner) {
      if (!write(key, { owner, expires: Date.now() + ttl })) break // storage cannot be written: in-tab mutex only
      await sleep(SETTLE_MS)
      if (read(key)?.owner === owner) {
        if (spent(deadline)) {
          write(key, null) // won too late: give it back, do not use it
          throw new LeaseTimeoutError(key)
        }
        held = true
        break
      }
    }
    // The cap is checked after an attempt, never before one: a lease that is free at the very
    // moment the cap runs out is still taken (the last attempt), and the wait never overshoots the cap
    // by a poll interval.
    const left = deadline - Date.now()
    if (left < 0) throw new LeaseTimeoutError(key)
    await waitForChange(key, Math.max(1, Math.min(POLL_MS, left)))
  }
  if (!held) {
    // storage cannot be written: the in-tab queue was the whole wait
    if (spent(deadline)) throw new LeaseTimeoutError(key)
    return fn()
  }
  const renew = setInterval(() => {
    if (read(key)?.owner === owner) write(key, { owner, expires: Date.now() + ttl })
  }, Math.max(ttl / 3, 50))
  try {
    return await fn()
  } finally {
    clearInterval(renew)
    if (read(key)?.owner === owner) write(key, null)
  }
}
