import { beforeAll, describe, expect, it } from 'vitest'
import { buildLibraryView, getLibraryEntry, listCategories } from './library'
import { getSodium } from './sodium'
import { createSnapshot, mergeRecord, type Snapshot, type WireWork } from './sync'

beforeAll(async () => {
  await getSodium()
})

const hash = (c: string) => c.repeat(64)
const clock = (ms: number) => `${ms}:0:dev1`

function put(
  s: Snapshot, kind: string, key: string, fields: Record<string, unknown>,
  extra: { work?: WireWork | null; unitRemoteId?: string; ms?: number; deleted?: boolean } = {},
) {
  const ms = extra.ms ?? 1000
  mergeRecord(s, {
    kind, key, wireKey: key, seq: 1, work: extra.work ?? null, unitRemoteId: extra.unitRemoteId ?? null,
    fields, clocks: Object.fromEntries(Object.keys(fields).map((f) => [f, clock(ms)])),
    ...(extra.deleted ? { deleted: { value: true, clock: clock(ms + 1) } } : {}),
  })
}

const work = (h: string, title: string, extra: Partial<WireWork> = {}): WireWork => ({
  keyVersion: 1, packageId: 'p', sourceId: 's', remoteId: h.slice(0, 4), hash: h, title, contentKind: 'novel', ...extra,
})

function fixture(): Snapshot {
  const s = createSnapshot('u', 1, 'e2ee')
  const A = hash('a'), B = hash('b'), C = hash('c')
  put(s, 'library', A, { addedAt: 100, categoryIds: ['c1'] }, { work: work(A, 'Alpha Tale', { author: 'Zed Writer' }), ms: 500 })
  put(s, 'library', B, { addedAt: 300, pinned: true, archived: true, customTitle: 'beta custom' }, { work: work(B, 'Beta'), ms: 600 })
  put(s, 'library', C, { addedAt: 200, categoryIds: ['c1', 'c2'], title: 'ignored' }, { work: work(C, 'charlie 100%') })
  put(s, 'library', 'local:1', { title: 'Local_Book', author: 'Me', contentKind: 'manga', addedAt: 'bad', categoryIds: 'oops', pinned: 'yes' })
  put(s, 'library', 'local:gone', { title: 'Gone' }, { deleted: true })
  put(s, 'progress', A, { progression: 3, unitRemoteId: 'ch2' })
  put(s, 'progress', B, { progression: 'x', unitRemoteId: 5 })
  put(s, 'history', B, { lastReadAt: 9000 })
  put(s, 'history', C, { lastReadAt: 8000 }, { deleted: true })
  put(s, 'unit', hash('1'), { read: true, lastPageIndex: 4.7 }, { work: work(A, 'Alpha Tale'), unitRemoteId: 'ch1', ms: 2000 })
  put(s, 'unit', hash('2'), { read: false, bookmarked: true }, { work: work(A, 'Alpha Tale'), unitRemoteId: 'ch2', ms: 3000 })
  put(s, 'unit', hash('3'), { read: true }, { work: work(A, 'Alpha Tale'), unitRemoteId: 'ch3', ms: 1500, deleted: true })
  put(s, 'category', 'c2', { name: 'Two', order: 1 })
  put(s, 'category', 'c1', { name: 'One', order: 1 })
  put(s, 'category', 'default', { name: 'Default', order: 'x' })
  put(s, 'category', 'cx', { name: 5, order: -1 })
  put(s, 'category', 'dead', { name: 'Dead' }, { deleted: true })
  return s
}

const keys = (s: Snapshot, q: Parameters<typeof buildLibraryView>[1]) => buildLibraryView(s, q).items.map((i) => i.key)

describe('library view', () => {
  it('excludes archived and deleted by default, sorted by recent', () => {
    const s = fixture()
    // recent = lastReadAt ?? addedAt ?? updatedAt: C (200, history is deleted), A (100), local:1 (updatedAt 1000)
    expect(keys(s, {})).toEqual(['local:1', hash('c'), hash('a')].sort((x, y) => rank(x) - rank(y)))
    function rank(k: string) {
      return { 'local:1': 0, [hash('c')]: 1, [hash('a')]: 2 }[k]!
    }
    expect(buildLibraryView(s, {}).total).toBe(3)
  })

  it('archived include / only', () => {
    const s = fixture()
    expect(keys(s, { archived: 'only' })).toEqual([hash('b')])
    expect(keys(s, { archived: 'include' })[0]).toBe(hash('b')) // lastReadAt 9000
    expect(keys(s, { archived: 'include' })).toHaveLength(4)
  })

  it('resolves title, author, kind and tolerates wrong-typed fields', () => {
    const s = fixture()
    const items = buildLibraryView(s, { archived: 'include', sort: 'title' }).items
    const by = Object.fromEntries(items.map((i) => [i.key, i]))
    expect(by[hash('b')]!.title).toBe('beta custom')
    expect(by[hash('c')]!.title).toBe('charlie 100%')
    expect(by['local:1']).toMatchObject({
      title: 'Local_Book', author: 'Me', contentKind: 'manga', local: true, addedAt: null, categoryIds: [], pinned: false,
      trackedUnits: 0, readUnits: 0,
    })
    expect(by[hash('a')]).toMatchObject({
      author: 'Zed Writer', contentKind: 'novel', progression: 1, currentUnitRemoteId: 'ch2', lastReadAt: null,
      trackedUnits: 2, readUnits: 1, local: false,
    })
    expect(by[hash('b')]).toMatchObject({ progression: null, currentUnitRemoteId: null, lastReadAt: 9000, pinned: true })
    expect(by[hash('c')]!.lastReadAt).toBeNull() // deleted history is ignored
  })

  it('title sort is case-insensitive', () => {
    expect(keys(fixture(), { sort: 'title' })).toEqual([hash('a'), hash('c'), 'local:1'])
  })

  it('added sort: newest first, missing last', () => {
    expect(keys(fixture(), { sort: 'added' })).toEqual([hash('c'), hash('a'), 'local:1'])
  })

  it('q matches title and author case-insensitively with literal wildcards', () => {
    const s = fixture()
    expect(keys(s, { q: 'ALPHA' })).toEqual([hash('a')])
    expect(keys(s, { q: 'zed' })).toEqual([hash('a')])
    expect(keys(s, { q: '100%' })).toEqual([hash('c')])
    expect(keys(s, { q: '%' })).toEqual([hash('c')])
    expect(keys(s, { q: '_' })).toEqual(['local:1'])
    expect(keys(s, { q: 'nomatch' })).toEqual([])
  })

  it('category filter incl. default', () => {
    const s = fixture()
    expect(keys(s, { category: 'c1', sort: 'added' })).toEqual([hash('c'), hash('a')])
    expect(keys(s, { category: 'c2' })).toEqual([hash('c')])
    expect(keys(s, { category: 'default' })).toEqual(['local:1'])
    expect(keys(s, { category: 'default', archived: 'include' })).toEqual([hash('b'), 'local:1'])
  })

  it('pages with offset/limit and clamps limit', () => {
    const s = fixture()
    const p = buildLibraryView(s, { sort: 'title', offset: 1, limit: 1 })
    expect(p).toMatchObject({ total: 3, offset: 1, limit: 1 })
    expect(p.items.map((i) => i.key)).toEqual([hash('c')])
    expect(buildLibraryView(s, { limit: 1000 }).limit).toBe(100)
    expect(buildLibraryView(s, { limit: 0 }).limit).toBe(1)
    expect(buildLibraryView(s, {}).limit).toBe(50)
  })

  it('ties break by key', () => {
    const s = createSnapshot('u', 1, 'e2ee')
    for (const k of ['local:b', 'local:a', 'local:c']) put(s, 'library', k, { title: 'same', addedAt: 5 })
    expect(keys(s, { sort: 'title' })).toEqual(['local:a', 'local:b', 'local:c'])
    expect(keys(s, { sort: 'added' })).toEqual(['local:a', 'local:b', 'local:c'])
    expect(keys(s, { sort: 'recent' })).toEqual(['local:a', 'local:b', 'local:c'])
  })
})

describe('categories and entry detail', () => {
  it('orders by order, name, key and defaults bad fields', () => {
    expect(listCategories(fixture())).toEqual([
      { key: 'cx', name: '', order: -1 },
      { key: 'default', name: 'Default', order: 0 },
      { key: 'c1', name: 'One', order: 1 },
      { key: 'c2', name: 'Two', order: 1 },
    ])
  })

  it('returns the entry with units, most recently changed first', () => {
    const d = getLibraryEntry(fixture(), hash('a'))!
    expect(d.title).toBe('Alpha Tale')
    expect(d.work).toMatchObject({ hash: hash('a'), title: 'Alpha Tale' })
    expect(d.units).toEqual([
      { unitRemoteId: 'ch2', read: false, bookmarked: true, lastPageIndex: null, updatedAt: 3000 },
      { unitRemoteId: 'ch1', read: true, bookmarked: false, lastPageIndex: 4, updatedAt: 2000 },
    ])
  })

  it('returns null for unknown, deleted entries; local entries have no work', () => {
    const s = fixture()
    expect(getLibraryEntry(s, 'nope')).toBeNull()
    expect(getLibraryEntry(s, 'local:gone')).toBeNull()
    expect(getLibraryEntry(s, 'local:1')).toMatchObject({ work: null, units: [] })
  })
})
