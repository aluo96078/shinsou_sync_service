import { beforeAll, describe, expect, it } from 'vitest'
import { blindKey, sealField, subkey } from './crypto'
import { buildLibraryView, getLibraryEntry } from './library'
import { getSodium } from './sodium'
import { E2EE_HEADERS, compareHlc, fetchAndDecrypt, getRecord, isLive, mergeRecord, recordKey, type Fetcher, type FetchOptions } from './sync'

const USER = '0b7c1a52-3d4e-4f60-8a9b-c1d2e3f40516'
const EPOCH = 2
const AMK = Uint8Array.from({ length: 32 }, (_, i) => i + 1)
const WORK_HASH = 'a'.repeat(64)
const UNIT_HASH = 'b'.repeat(64)
const clk = (ms: number, c = 0) => `${ms}:${c}:dev1`

let kField: Uint8Array
let kIndex: Uint8Array
beforeAll(async () => {
  await getSodium()
  kField = subkey(AMK, 'field', 1)
  kIndex = subkey(AMK, 'index', 1)
})

interface RecIn {
  kind: string
  key: string // standard key
  seq: number
  fields?: Record<string, unknown>
  clocks?: Record<string, string>
  deleted?: { value: boolean; clock: string }
  cleared?: string
  work?: object
  unitRemoteId?: string
  blinded?: boolean
  ident?: object | null // blinded only; null = omit
  epoch?: number
}

/** Builds a server-side record with encrypted fields, like the server would return it. */
function wire(r: RecIn) {
  const key = r.blinded ? blindKey(kIndex, r.kind, r.key) : r.key
  const clocks: Record<string, string> = { ...(r.clocks ?? {}) }
  const plain: Record<string, unknown> = { ...(r.fields ?? {}) }
  if (r.blinded && r.ident !== null) {
    plain.ident = r.ident ?? { v: 1, key: r.key, work: null, unitRemoteId: null }
    clocks.ident ??= clk(1)
  }
  const fields: Record<string, string> = {}
  for (const [f, v] of Object.entries(plain)) {
    fields[f] = sealField(kField, r.epoch ?? EPOCH, USER, r.kind, key, f, clocks[f]!, JSON.stringify(v))
  }
  const out: Record<string, unknown> = { kind: r.kind, key, seq: r.seq, fields, clocks }
  if (r.deleted) out.deleted = r.deleted
  if (r.cleared) out.cleared = r.cleared
  if (r.work) out.work = r.work
  if (r.unitRemoteId) out.unitRemoteId = r.unitRemoteId
  return out
}

/**
 * Serves `recs` in pages of `pageSize` by seq, like GET /sync/changes (docs/spec/sync-semantics.md
 * section 8): `since=0` starts a snapshot bounded by the highest seq (startSeq), its pages carry a
 * cursor, the last one `pullCheckpoint = nextSince = startSeq`; `since>0` without `pull` is an
 * ordinary increment. Records every request.
 */
function fakeServer(recs: object[], pageSize: number) {
  const calls: { path: string; headers: Record<string, string> }[] = []
  const fetcher: Fetcher = async (path, headers) => {
    calls.push({ path, headers })
    const q = new URL(path, 'http://x').searchParams
    const since = Number(q.get('since'))
    const pull = q.get('pull')
    const all = recs as { seq: number }[]
    const startSeq = all.reduce((m, r) => Math.max(m, r.seq), 0)
    const snapshot = since === 0 || pull !== null
    const top = snapshot ? (pull !== null ? Number(pull.split(':')[1]) : startSeq) : Infinity
    const sorted = all.filter((r) => r.seq > since && r.seq <= top).sort((a, b) => a.seq - b.seq)
    const page = sorted.slice(0, pageSize)
    const hasMore = sorted.length > pageSize
    const next = page.length ? page[page.length - 1]!.seq : since
    if (!snapshot) return { records: page, nextSince: next, hasMore }
    if (hasMore) return { records: page, nextSince: next, hasMore, pullCursor: `c:${top}` }
    return { records: page, nextSince: top, hasMore, pullCheckpoint: top }
  }
  return { fetcher, calls }
}

const opts = (fetcher: Fetcher, mode: 'e2ee' | 'e2ee_blinded', extra: Partial<FetchOptions> = {}): FetchOptions => ({
  userId: USER, epoch: EPOCH, mode, amk: AMK, fetcher, ...extra,
})

const workDesc = { keyVersion: 1, packageId: 'p', sourceId: 's', remoteId: '1', hash: WORK_HASH, title: 'Srv Title', contentKind: 'manga' }

describe('fetchAndDecrypt (e2ee)', () => {
  it('pages through all records, sends the E2EE header and reports progress', async () => {
    const recs = [1, 2, 3, 4, 5].map((i) =>
      wire({ kind: 'library', key: `local:${i}`, seq: i, fields: { title: `T${i}` }, clocks: { title: clk(10) } }),
    )
    const { fetcher, calls } = fakeServer(recs, 2)
    const seen: number[] = []
    const snap = await fetchAndDecrypt(opts(fetcher, 'e2ee', { onProgress: (p) => seen.push(p.records) }))
    expect(calls.map((c) => c.path)).toEqual([
      '/api/v1/sync/changes?since=0&limit=500',
      '/api/v1/sync/changes?since=2&limit=500&pull=c%3A5',
      '/api/v1/sync/changes?since=4&limit=500&pull=c%3A5',
      '/api/v1/sync/changes?since=5&limit=500', // the catch-up from the checkpoint
    ])
    expect(calls.every((c) => c.headers['Shinsou-E2EE'] === '1')).toBe(true)
    expect(E2EE_HEADERS['Shinsou-E2EE']).toBe('1')
    expect(seen).toEqual([2, 4, 5, 5])
    expect(snap.records.size).toBe(5)
    expect(snap.nextSince).toBe(5)
    expect(getRecord(snap, 'library', 'local:3')!.fields.title).toBe('T3')
  })

  it('drops only the field that fails to decrypt', async () => {
    const good = wire({ kind: 'library', key: 'local:1', seq: 1, fields: { title: 'ok', note: 'n' }, clocks: { title: clk(10), note: clk(10) } })
    const f = good.fields as Record<string, string>
    f.note = f.note!.slice(0, -2) + (f.note!.endsWith('AA') ? 'BB' : 'AA') // corrupt the tag
    const wrongEpoch = wire({ kind: 'library', key: 'local:2', seq: 2, fields: { title: 'e' }, clocks: { title: clk(10) }, epoch: EPOCH + 1 })
    const plaintext = { kind: 'library', key: 'local:3', seq: 3, fields: { title: 'plain' }, clocks: { title: clk(10) } }
    const { fetcher } = fakeServer([good, wrongEpoch, plaintext], 10)
    const snap = await fetchAndDecrypt(opts(fetcher, 'e2ee'))
    expect(getRecord(snap, 'library', 'local:1')!.fields).toEqual({ title: 'ok' })
    expect(getRecord(snap, 'library', 'local:2')!.fields).toEqual({})
    expect(getRecord(snap, 'library', 'local:3')!.fields).toEqual({})
    expect(snap.stats.droppedFields).toBe(3)
  })

  it('applies deletes, cleared and clocks', async () => {
    const recs = [
      // the server's state of local:1: deleted at 20, which cleared the title (<= 20) but not pinned (30)
      wire({ kind: 'library', key: 'local:1', seq: 2, fields: { pinned: true }, clocks: { pinned: clk(30) }, deleted: { value: true, clock: clk(20) }, cleared: clk(20) }),
      wire({ kind: 'library', key: 'local:2', seq: 3, fields: { title: 'live' }, clocks: { title: clk(10) } }),
      wire({ kind: 'library', key: 'local:3', seq: 4, fields: { title: 'dead' }, clocks: { title: clk(10) }, deleted: { value: true, clock: clk(50) } }),
    ]
    const { fetcher } = fakeServer(recs, 3)
    const snap = await fetchAndDecrypt(opts(fetcher, 'e2ee'))
    const r1 = getRecord(snap, 'library', 'local:1')!
    expect(r1.fields).toEqual({ pinned: true })
    expect(r1.deleted).toEqual({ value: true, clock: clk(20) })
    expect(r1.cleared).toBe(clk(20))
    // the view hides deleted records
    expect(buildLibraryView(snap, {}).items.map((i) => i.key)).toEqual(['local:2'])
  })

  it('a full pull keeps what it could not read, and drops what the server no longer has', async () => {
    const mk = (n: number, extra: object = {}) =>
      wire({ kind: 'library', key: `local:${n}`, seq: n, fields: { title: `t${n}` }, clocks: { title: clk(10) }, ...extra })
    const base = await fetchAndDecrypt(opts(fakeServer([mk(1), mk(2), mk(3)], 10).fetcher, 'e2ee'))
    expect(base.records.size).toBe(3)
    // a 410 restarts the pull as a full one: local:1 comes back unreadable (another key's envelope),
    // local:2 readable, local:3 is gone from the server
    const server = fakeServer([mk(1, { epoch: EPOCH + 1 }), mk(2)], 10)
    let n = 0
    const f: Fetcher = async (p, h, sg) => {
      if (n++ === 0) throw Object.assign(new Error('gone'), { status: 410, details: { epoch: EPOCH } })
      return server.fetcher(p, h, sg)
    }
    const snap = await fetchAndDecrypt(opts(f, 'e2ee', { base }))
    expect(snap.stats.resynced).toBe(true)
    expect(getRecord(snap, 'library', 'local:1')!.fields.title).toBe('t1') // unreadable now, still there
    expect(getRecord(snap, 'library', 'local:2')!.fields.title).toBe('t2')
    expect(getRecord(snap, 'library', 'local:3')).toBeUndefined()
  })

  it('a newer tombstone without a readable ident beats the older cached live record', async () => {
    const mk = (n: number) => wire({ kind: 'library', key: `local:${n}`, seq: n, blinded: true, fields: { title: `t${n}` }, clocks: { title: clk(10) } })
    const base = await fetchAndDecrypt(opts(fakeServer([mk(1), mk(2)], 10).fetcher, 'e2ee_blinded'))
    expect(base.records.size).toBe(2)
    // a restart as a full pull: the snapshot has local:1 live but its ident does not open (skipped), then the
    // catch-up brings its tombstone (seq 9, no ident either): the newer tombstone wins over the cached record
    const live1 = wire({ kind: 'library', key: 'local:1', seq: 1, blinded: true, ident: null, fields: { title: 'x' }, clocks: { title: clk(10) } })
    const tomb1 = wire({ kind: 'library', key: 'local:1', seq: 9, blinded: true, ident: null, deleted: { value: true, clock: clk(50) }, cleared: clk(50) })
    let n = 0
    const f: Fetcher = async (p) => {
      if (n++ === 0) throw Object.assign(new Error('gone'), { status: 410, details: { epoch: EPOCH } })
      const q = new URL(p, 'http://x').searchParams
      if (q.get('since') === '0') return { records: [live1], nextSince: 1, hasMore: false, pullCheckpoint: 1 }
      return { records: [tomb1], nextSince: 9, hasMore: false }
    }
    const snap = await fetchAndDecrypt(opts(f, 'e2ee_blinded', { base }))
    expect(snap.records.size).toBe(0) // local:1 deleted, local:2 absent on the server
    // and without the tombstone the unreadable live record stays
    let m = 0
    const g: Fetcher = async (p) => {
      if (m++ === 0) throw Object.assign(new Error('gone'), { status: 410, details: { epoch: EPOCH } })
      const q = new URL(p, 'http://x').searchParams
      if (q.get('since') === '0') return { records: [live1], nextSince: 1, hasMore: false, pullCheckpoint: 1 }
      return { records: [], nextSince: 1, hasMore: false }
    }
    const kept = await fetchAndDecrypt(opts(g, 'e2ee_blinded', { base }))
    expect(kept.records.size).toBe(1)
  })

  it('a newer full state replaces the cached one: a recreate after a cleaned-up tombstone is live', async () => {
    const tomb = wire({ kind: 'library', key: 'local:1', seq: 5, fields: { title: 'gone' }, clocks: { title: clk(10) }, deleted: { value: true, clock: clk(50) }, cleared: clk(50) })
    const base = await fetchAndDecrypt(opts(fakeServer([tomb], 10).fetcher, 'e2ee'))
    expect(isLive(getRecord(base, 'library', 'local:1')!)).toBe(false)
    // the tombstone was cleaned up and another device made the key again (a state with no deleted
    // register at all, and its own clocks): the cache must show it, not the old deleted/cleared
    const again = wire({ kind: 'library', key: 'local:1', seq: 9, fields: { title: 'back' }, clocks: { title: clk(20) } })
    const snap = await fetchAndDecrypt(opts(fakeServer([again], 10).fetcher, 'e2ee', { base }))
    const r = getRecord(snap, 'library', 'local:1')!
    expect(isLive(r)).toBe(true)
    expect(r.fields).toEqual({ title: 'back' })
    expect(r.deleted).toBeUndefined()
    expect(r.cleared).toBeUndefined()
    expect(buildLibraryView(snap, {}).items.map((i) => i.key)).toEqual(['local:1'])
    // an older state never overwrites a newer one
    const stale = wire({ kind: 'library', key: 'local:1', seq: 6, fields: { title: 'stale' }, clocks: { title: clk(99) } })
    const s2 = await fetchAndDecrypt(opts(fakeServer([stale], 10).fetcher, 'e2ee', { base: snap }))
    expect(getRecord(s2, 'library', 'local:1')!.fields.title).toBe('back')
    mergeRecord(snap, { kind: 'library', key: 'local:1', wireKey: 'local:1', seq: 6, work: null, unitRemoteId: null, fields: { title: 'stale' }, clocks: { title: clk(99) } })
    expect(getRecord(snap, 'library', 'local:1')!.fields.title).toBe('back')
  })

  it('takes work from the plain record and links units by work hash', async () => {
    const recs = [
      wire({ kind: 'library', key: WORK_HASH, seq: 1, work: workDesc, fields: { addedAt: 5 }, clocks: { addedAt: clk(10) } }),
      wire({ kind: 'unit', key: UNIT_HASH, seq: 2, work: workDesc, unitRemoteId: 'ch1', fields: { read: true }, clocks: { read: clk(10) } }),
    ]
    const snap = await fetchAndDecrypt(opts(fakeServer(recs, 10).fetcher, 'e2ee'))
    const item = buildLibraryView(snap, {}).items[0]!
    expect(item).toMatchObject({ key: WORK_HASH, title: 'Srv Title', contentKind: 'manga', trackedUnits: 1, readUnits: 1 })
  })

  it('incremental pull continues from base.nextSince; 410 restarts from 0', async () => {
    const recs = [
      wire({ kind: 'library', key: 'local:1', seq: 1, fields: { title: 'a' }, clocks: { title: clk(10) } }),
      wire({ kind: 'library', key: 'local:2', seq: 2, fields: { title: 'b' }, clocks: { title: clk(10) } }),
    ]
    const first = await fetchAndDecrypt(opts(fakeServer(recs.slice(0, 1), 10).fetcher, 'e2ee'))
    expect(first.nextSince).toBe(1)
    const s2 = fakeServer(recs, 10)
    const next = await fetchAndDecrypt(opts(s2.fetcher, 'e2ee', { base: first }))
    expect(s2.calls[0]!.path).toContain('since=1')
    expect(next.records.size).toBe(2)

    let n = 0
    const gone = Object.assign(new Error('gone'), { status: 410 })
    const flaky: Fetcher = async (p, h, sg) => {
      if (n++ === 0) throw gone
      return fakeServer(recs, 10).fetcher(p, h, sg)
    }
    const re = await fetchAndDecrypt(opts(flaky, 'e2ee', { base: next }))
    expect(re.stats.resynced).toBe(true)
    expect(re.records.size).toBe(2)

    await expect(fetchAndDecrypt(opts(async () => { throw gone }, 'e2ee'))).rejects.toMatchObject({ code: 'resync_required' })
  })

  it('a full pull is a snapshot followed by a catch-up from its checkpoint', async () => {
    const recs = [1, 2, 3, 4, 5].map((n) =>
      wire({ kind: 'library', key: `local:${n}`, seq: n, fields: { title: `t${n}` }, clocks: { title: clk(10) } }),
    )
    const server = fakeServer(recs, 2)
    const snap = await fetchAndDecrypt(opts(server.fetcher, 'e2ee'))
    expect(server.calls.map((c) => new URL(c.path, 'http://x').search.replace('&limit=500', ''))).toEqual([
      '?since=0',
      '?since=2&pull=c%3A5', // later snapshot pages carry the cursor of the page before
      '?since=4&pull=c%3A5',
      '?since=5', // the catch-up: an ordinary increment from the checkpoint, no cursor
    ])
    expect(snap.nextSince).toBe(5)
    expect(snap.records.size).toBe(5)
  })

  it('the catch-up delivers what changed during the snapshot (a tombstone for a deleted record)', async () => {
    const live = wire({ kind: 'library', key: 'local:1', seq: 1, fields: { title: 'a' }, clocks: { title: clk(10) } })
    const tomb = wire({ kind: 'library', key: 'local:1', seq: 3, deleted: { value: true, clock: clk(20) } })
    let step = 0
    const f: Fetcher = async (path) => {
      step++
      const q = new URL(path, 'http://x').searchParams
      if (q.get('since') === '0') return { records: [live], nextSince: 1, hasMore: true, pullCursor: 'cur' }
      if (q.get('pull')) return { records: [], nextSince: 2, hasMore: false, pullCheckpoint: 2 }
      expect(q.get('since')).toBe('2') // the catch-up starts at the checkpoint
      return { records: [tomb], nextSince: 3, hasMore: false }
    }
    const snap = await fetchAndDecrypt(opts(f, 'e2ee'))
    expect(step).toBe(3)
    expect(snap.nextSince).toBe(3)
    expect(isLive(snap.records.get(recordKey('library', 'local:1'))!)).toBe(false)
  })

  it('restarts once from 0 on pull_cursor_invalid or a same-epoch 410, then gives up', async () => {
    const recs = [1, 2, 3].map((n) =>
      wire({ kind: 'library', key: `local:${n}`, seq: n, fields: { title: `t${n}` }, clocks: { title: clk(10) } }),
    )
    for (const err of [
      Object.assign(new Error('x'), { status: 400, code: 'pull_cursor_invalid' }),
      Object.assign(new Error('x'), { status: 410, details: { epoch: EPOCH, reason: 'pull_expired' } }),
    ]) {
      const inner = fakeServer(recs, 2)
      let n = 0
      const flaky: Fetcher = async (p, h, sg) => {
        if (new URL(p, 'http://x').searchParams.get('pull') && n++ === 0) throw err
        return inner.fetcher(p, h, sg)
      }
      const snap = await fetchAndDecrypt(opts(flaky, 'e2ee'))
      expect(snap.stats.resynced).toBe(true)
      expect(snap.records.size).toBe(3)
      const always: Fetcher = async (p, h, sg) => {
        if (new URL(p, 'http://x').searchParams.get('pull')) throw err
        return inner.fetcher(p, h, sg)
      }
      await expect(fetchAndDecrypt(opts(always, 'e2ee'))).rejects.toMatchObject({ code: 'resync_required' })
    }
  })

  it('a 409 or a 410 for another epoch during the snapshot ends the pull as state_changed', async () => {
    const recs = [1, 2, 3].map((n) => wire({ kind: 'library', key: `local:${n}`, seq: n, fields: { title: 'a' }, clocks: { title: clk(10) } }))
    for (const err of [
      Object.assign(new Error('x'), { status: 409, code: 'e2ee_state_mismatch' }),
      Object.assign(new Error('x'), { status: 410, details: { epoch: EPOCH + 1, reason: 'epoch_changed' } }),
    ]) {
      const inner = fakeServer(recs, 2)
      let calls = 0
      const f: Fetcher = async (p, h, sg) => {
        if (new URL(p, 'http://x').searchParams.get('pull')) {
          calls++
          throw err
        }
        return inner.fetcher(p, h, sg)
      }
      await expect(fetchAndDecrypt(opts(f, 'e2ee'))).rejects.toMatchObject({ code: 'state_changed' })
      expect(calls).toBe(1)
    }
  })

  it('sends Shinsou-E2EE-Epoch with the mode and epoch it believes in', async () => {
    const { fetcher, calls } = fakeServer([], 10)
    await fetchAndDecrypt(opts(fetcher, 'e2ee'))
    await fetchAndDecrypt(opts(fetcher, 'e2ee_blinded'))
    expect(calls.map((c) => c.headers['Shinsou-E2EE-Epoch'])).toEqual([`e2ee:${EPOCH}`, `e2ee_blinded:${EPOCH}`])
    expect(calls.every((c) => c.headers['Shinsou-E2EE'] === '1')).toBe(true)
  })

  it('a 410 carrying another epoch is not retried as a full sync', async () => {
    const recs = [wire({ kind: 'library', key: 'local:1', seq: 1, fields: { title: 'a' }, clocks: { title: clk(10) } })]
    const base = await fetchAndDecrypt(opts(fakeServer(recs, 10).fetcher, 'e2ee'))
    let calls = 0
    const gone = Object.assign(new Error('gone'), { status: 410, details: { code: 'resync_required', epoch: EPOCH + 1 } })
    const f: Fetcher = async () => {
      calls++
      throw gone
    }
    await expect(fetchAndDecrypt(opts(f, 'e2ee', { base }))).rejects.toMatchObject({ code: 'state_changed' })
    expect(calls).toBe(1) // no restart from since=0
    // the same epoch (or none) keeps the old behaviour: restart from 0
    const same = Object.assign(new Error('gone'), { status: 410, details: { epoch: EPOCH } })
    let n = 0
    const g: Fetcher = async (p, h, sg) => {
      if (n++ === 0) throw same
      return fakeServer(recs, 10).fetcher(p, h, sg)
    }
    expect((await fetchAndDecrypt(opts(g, 'e2ee', { base }))).stats.resynced).toBe(true)
  })

  it('a 410 whose lastResetEpoch is above the synced epoch is state_changed, even with the same epoch', async () => {
    const recs = [wire({ kind: 'library', key: 'local:1', seq: 1, fields: { title: 'a' }, clocks: { title: clk(10) } })]
    const base = await fetchAndDecrypt(opts(fakeServer(recs, 10).fetcher, 'e2ee'))
    let calls = 0
    const gone = Object.assign(new Error('gone'), { status: 410, details: { epoch: EPOCH, lastResetEpoch: EPOCH + 1 } })
    await expect(fetchAndDecrypt(opts(async () => { calls++; throw gone }, 'e2ee', { base }))).rejects.toMatchObject({ code: 'state_changed' })
    expect(calls).toBe(1)
  })

  it('409 e2ee_setup_required ends the pull as state_changed', async () => {
    const setup = Object.assign(new Error('x'), { status: 409, code: 'e2ee_setup_required' })
    await expect(fetchAndDecrypt(opts(async () => { throw setup }, 'e2ee'))).rejects.toMatchObject({ code: 'state_changed' })
  })

  it('409 e2ee_state_mismatch ends the pull as state_changed', async () => {
    const mismatch = Object.assign(new Error('x'), { status: 409, code: 'e2ee_state_mismatch', details: { encryption: 'none', epoch: 0 } })
    await expect(fetchAndDecrypt(opts(async () => { throw mismatch }, 'e2ee'))).rejects.toMatchObject({ code: 'state_changed' })
  })

  it('honours AbortSignal and rejects malformed responses', async () => {
    const ac = new AbortController()
    ac.abort()
    await expect(fetchAndDecrypt(opts(fakeServer([], 1).fetcher, 'e2ee', { signal: ac.signal }))).rejects.toThrow()
    await expect(fetchAndDecrypt(opts(async () => ({ nope: 1 }), 'e2ee'))).rejects.toMatchObject({ code: 'bad_format' })
    await expect(
      fetchAndDecrypt(opts(async () => ({ records: [], nextSince: 0, hasMore: true }), 'e2ee')),
    ).rejects.toMatchObject({ code: 'bad_format' })
  })
})

describe('fetchAndDecrypt (e2ee_blinded)', () => {
  const identWork = { keyVersion: 1, packageId: 'p', sourceId: 's', remoteId: '1', title: 'Blind Title' }

  it('recovers keys and work from ident and skips records whose ident cannot be opened', async () => {
    const libIdent = { v: 1, key: WORK_HASH, work: identWork, unitRemoteId: null }
    const recs = [
      wire({ kind: 'library', key: WORK_HASH, seq: 1, blinded: true, ident: libIdent, fields: { addedAt: 7 }, clocks: { addedAt: clk(10) } }),
      wire({ kind: 'library', key: 'local:1', seq: 2, blinded: true, fields: { title: 'Local' }, clocks: { title: clk(10) } }),
      wire({ kind: 'library', key: 'local:noident', seq: 3, blinded: true, ident: null, fields: { title: 'x' }, clocks: { title: clk(10) } }),
      // ident claims a different standard key than the blinded wire key: rejected
      wire({
        kind: 'library', key: 'local:liar', seq: 4, blinded: true, ident: { v: 1, key: 'local:other', work: null, unitRemoteId: null },
        fields: { title: 'x' }, clocks: { title: clk(10) },
      }),
      wire({
        kind: 'unit', key: UNIT_HASH, seq: 5, blinded: true, ident: { v: 1, key: UNIT_HASH, work: identWork, unitRemoteId: 'ch1' },
        fields: { read: true }, clocks: { read: clk(10) },
      }),
    ]
    // a wire key never seen in the vectors; every wire key must look like b<64 hex>
    for (const r of recs) expect((r as { key: string }).key).toMatch(/^b[0-9a-f]{64}$/)
    const snap = await fetchAndDecrypt(opts(fakeServer(recs, 2).fetcher, 'e2ee_blinded'))
    expect(snap.stats.skippedRecords).toBe(2)
    expect(snap.records.size).toBe(3)
    const lib = getRecord(snap, 'library', WORK_HASH)!
    expect(lib.fields).toEqual({ addedAt: 7 }) // ident is not exposed as a field
    expect(lib.wireKey).toBe(blindKey(kIndex, 'library', WORK_HASH))
    expect(lib.workHash).toMatch(/^[0-9a-f]{64}$/)
    const unit = getRecord(snap, 'unit', UNIT_HASH)!
    expect(unit.unitRemoteId).toBe('ch1')
    expect(unit.workHash).toBe(lib.workHash) // computed from the descriptor, so units link to the entry

    const view = buildLibraryView(snap, { sort: 'title' })
    expect(view.items.map((i) => i.title)).toEqual(['Blind Title', 'Local'])
    // the URL key is the blinded wire key, never the standard work hash (access logs)
    expect(view.items.some((i) => i.key === WORK_HASH)).toBe(false)
    const wk = blindKey(kIndex, 'library', WORK_HASH)
    expect(view.items.find((i) => i.key === wk)).toMatchObject({ trackedUnits: 1, readUnits: 1 })
    expect(getLibraryEntry(snap, wk)).toMatchObject({ key: wk, title: 'Blind Title' })
    expect(getLibraryEntry(snap, WORK_HASH)).toBeNull()
  })

  it('applies a later tombstone whose ident was cleared, using the remembered ident', async () => {
    const live = wire({
      kind: 'library', key: 'local:1', seq: 1, blinded: true, fields: { title: 'T' }, clocks: { title: clk(10) },
    })
    const tomb = wire({
      kind: 'library', key: 'local:1', seq: 2, blinded: true, ident: null, deleted: { value: true, clock: clk(40) }, cleared: clk(40),
    })
    const base = await fetchAndDecrypt(opts(fakeServer([live], 10).fetcher, 'e2ee_blinded'))
    expect(buildLibraryView(base, {}).total).toBe(1)
    const next = await fetchAndDecrypt(opts(fakeServer([live, tomb], 10).fetcher, 'e2ee_blinded', { base }))
    expect(buildLibraryView(next, {}).total).toBe(0)
    expect(getRecord(next, 'library', 'local:1')!.deleted?.value).toBe(true)
    // a fresh full pull cannot identify the tombstone and skips it
    const fresh = await fetchAndDecrypt(opts(fakeServer([tomb], 10).fetcher, 'e2ee_blinded'))
    expect(fresh.stats.skippedRecords).toBe(1)
  })
})

describe('compareHlc', () => {
  it('orders by millis, counter, device', () => {
    expect(compareHlc('9:0:a', '10:0:a')).toBeLessThan(0)
    expect(compareHlc('10:2:a', '10:10:a')).toBeLessThan(0)
    expect(compareHlc('10:1:a', '10:1:b')).toBeLessThan(0)
    expect(compareHlc('10:1:a', '10:1:a')).toBe(0)
  })
})
