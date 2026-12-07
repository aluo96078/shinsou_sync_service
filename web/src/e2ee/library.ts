// Client-side library view over a decrypted Snapshot. Mirrors the server's web library endpoints
// (internal/library/library.go, docs/spec/web.md section 5) for E2EE accounts, where the server
// cannot read the records.
//
// Differences from the server, all unavoidable on the client:
// - `updatedAt` is the newest HLC millis among the record's clocks (the server uses its own
//   updated_at column), so the `recent` fallback and the units order are approximations.
// - `title` sort compares lower-cased UTF-16 strings; PostgreSQL may order non-ASCII differently.
// - Paging is offset/limit like the server (default 50, limit clamped to 1..100).
import type { Category, LibraryDetail, LibraryItem, LibraryPage, LibraryUnit } from '@/api/types'
import { isLive, liveRecords, getRecord, parseHlc, type Snapshot, type SnapshotRecord, type WireWork } from './sync'

export const MAX_UNITS = 5000
export const DEFAULT_LIMIT = 50
export const MAX_LIMIT = 100

export interface LibraryQuery {
  q?: string
  category?: string
  archived?: 'exclude' | 'include' | 'only'
  sort?: 'recent' | 'title' | 'added'
  offset?: number
  limit?: number
}

const MAX_SAFE = Number.MAX_SAFE_INTEGER
const isStr = (v: unknown): v is string => typeof v === 'string'

/** Integer value of a numeric field; out of range reads as missing and fractions are floored. */
function jInt(v: unknown): number | null {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < -MAX_SAFE || v > MAX_SAFE) return null
  return Math.floor(v)
}

/** Numeric field clamped to [0, 1]. */
function jFrac(v: unknown): number | null {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < -1e15 || v > 1e15) return null
  return Math.max(0, Math.min(1, v))
}

function jStrings(v: unknown): string[] {
  return Array.isArray(v) ? v.filter(isStr) : []
}

const nullableStr = (v: unknown): string | null => (isStr(v) ? v : null)

function updatedMillis(r: SnapshotRecord): number {
  let best = 0
  for (const c of [...Object.values(r.clocks), r.deleted?.clock ?? '']) {
    const p = parseHlc(c)
    if (p && p.millis > best) best = p.millis
  }
  return best
}

function workField(w: WireWork | null, name: string): string | null {
  return w ? nullableStr(w[name]) : null
}

/**
 * The key a library entry is addressed by in URLs. A blinded account must not put the standard
 * work hash anywhere the server can see (access logs of a reload of /library/<key>), so it uses
 * the blinded wire key, which the server already knows.
 */
const itemKey = (r: SnapshotRecord, snap: Snapshot): string => (snap.mode === 'e2ee_blinded' ? r.wireKey : r.key)

function buildItem(r: SnapshotRecord, snap: Snapshot, counts: Map<string, { tracked: number; read: number }>): LibraryItem {
  const f = r.fields
  const w = r.work
  const custom = isStr(f.customTitle) && f.customTitle !== '' ? f.customTitle : null
  const kindField = isStr(f.contentKind) && (f.contentKind === 'manga' || f.contentKind === 'novel') ? f.contentKind : null
  const workKind = workField(w, 'contentKind')
  const kind = workKind !== null ? workKind : kindField
  const progress = getRecord(snap, 'progress', r.key)
  const history = getRecord(snap, 'history', r.key)
  const p = progress && isLive(progress) ? progress : undefined
  const h = history && isLive(history) ? history : undefined
  const c = r.workHash ? counts.get(r.workHash) : undefined
  return {
    key: itemKey(r, snap),
    title: custom ?? workField(w, 'title') ?? nullableStr(f.title) ?? '',
    author: workField(w, 'author') ?? nullableStr(f.author),
    contentKind: kind as LibraryItem['contentKind'],
    coverUrl: workField(w, 'coverUrl'),
    sourceName: workField(w, 'sourceName'),
    language: workField(w, 'language'),
    local: r.key.startsWith('local:'),
    addedAt: jInt(f.addedAt),
    categoryIds: jStrings(f.categoryIds),
    pinned: f.pinned === true,
    archived: f.archived === true,
    trackedUnits: c?.tracked ?? 0,
    readUnits: c?.read ?? 0,
    progression: p ? jFrac(p.fields.progression) : null,
    currentUnitRemoteId: p ? nullableStr(p.fields.unitRemoteId) : null,
    lastReadAt: h ? jInt(h.fields.lastReadAt) : null,
    updatedAt: updatedMillis(r),
  }
}

function unitCounts(snap: Snapshot): Map<string, { tracked: number; read: number }> {
  const m = new Map<string, { tracked: number; read: number }>()
  for (const u of liveRecords(snap, 'unit')) {
    if (!u.workHash) continue
    const e = m.get(u.workHash) ?? { tracked: 0, read: 0 }
    e.tracked++
    if (u.fields.read === true) e.read++
    m.set(u.workHash, e)
  }
  return m
}

function allItems(snap: Snapshot): LibraryItem[] {
  const counts = unitCounts(snap)
  return liveRecords(snap, 'library').map((r) => buildItem(r, snap, counts))
}

const cmpKey = (a: LibraryItem, b: LibraryItem) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0)

function comparator(sort: LibraryQuery['sort']): (a: LibraryItem, b: LibraryItem) => number {
  switch (sort) {
    case 'title':
      return (a, b) => {
        const la = a.title.toLowerCase()
        const lb = b.title.toLowerCase()
        if (la !== lb) return la < lb ? -1 : 1
        if (a.title !== b.title) return a.title < b.title ? -1 : 1
        return cmpKey(a, b)
      }
    case 'added':
      return (a, b) => {
        const x = a.addedAt
        const y = b.addedAt
        if (x != null && y != null && x !== y) return y - x
        if (x != null && y == null) return -1
        if (x == null && y != null) return 1
        return cmpKey(a, b)
      }
    default: {
      const rank = (i: LibraryItem) => i.lastReadAt ?? i.addedAt ?? i.updatedAt
      return (a, b) => rank(b) - rank(a) || cmpKey(a, b)
    }
  }
}

/** Filtered, sorted and paged library, shaped like GET /api/v1/library. */
export function buildLibraryView(snap: Snapshot, query: LibraryQuery = {}): LibraryPage {
  const offset = Math.max(0, Math.floor(query.offset ?? 0))
  const limit = Math.min(MAX_LIMIT, Math.max(1, Math.floor(query.limit ?? DEFAULT_LIMIT)))
  const needle = (query.q ?? '').toLowerCase()
  const category = query.category ?? ''
  const archived = query.archived ?? 'exclude'

  const matched = allItems(snap).filter((it) => {
    if (needle && !it.title.toLowerCase().includes(needle) && !(it.author ?? '').toLowerCase().includes(needle)) return false
    if (category === 'default') {
      if (it.categoryIds.length !== 0) return false
    } else if (category !== '' && !it.categoryIds.includes(category)) return false
    if (archived === 'only') return it.archived
    if (archived === 'exclude') return !it.archived
    return true
  })
  matched.sort(comparator(query.sort))
  return { items: matched.slice(offset, offset + limit), total: matched.length, offset, limit }
}

/** Live categories ordered by `order`, then name, then key. */
export function listCategories(snap: Snapshot): Category[] {
  const out: Category[] = liveRecords(snap, 'category').map((r) => ({
    key: r.key,
    name: nullableStr(r.fields.name) ?? '',
    order: jInt(r.fields.order) ?? 0,
  }))
  out.sort((a, b) => a.order - b.order || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0) || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
  return out
}

/** One entry with its work and chapters, or null when there is no live library record (server: 404). */
export function getLibraryEntry(snap: Snapshot, key: string): LibraryDetail | null {
  const r =
    snap.mode === 'e2ee_blinded'
      ? liveRecords(snap, 'library').find((x) => x.wireKey === key)
      : getRecord(snap, 'library', key)
  if (!r || !isLive(r)) return null
  const counts = unitCounts(snap)
  const item = buildItem(r, snap, counts)
  let work: LibraryDetail['work'] = null
  if (r.work && r.workHash) work = { ...r.work, hash: r.workHash } as unknown as LibraryDetail['work']
  const units: LibraryUnit[] = []
  if (r.workHash) {
    const mine = liveRecords(snap, 'unit').filter((u) => u.workHash === r.workHash)
    mine.sort((a, b) => updatedMillis(b) - updatedMillis(a) || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
    for (const u of mine.slice(0, MAX_UNITS)) {
      units.push({
        unitRemoteId: u.unitRemoteId ?? '',
        read: u.fields.read === true,
        bookmarked: u.fields.bookmarked === true,
        lastPageIndex: jInt(u.fields.lastPageIndex),
        updatedAt: updatedMillis(u),
      })
    }
  }
  return { ...item, work, units }
}
