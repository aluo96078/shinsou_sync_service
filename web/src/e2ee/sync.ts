// Pull-only E2EE sync: pages GET /api/v1/sync/changes, decrypts every field (spec section 4) and
// merges the result into an in-memory Snapshot with the server's field-level LWW rules
// (docs/spec/sync-semantics.md section 4 and 6).
//
// The fetcher is injected so the caller can use the app's authenticated API client. It receives a
// full path with query (`/api/v1/sync/changes?since=0&limit=500`) and the headers that MUST be
// sent: `Shinsou-E2EE: 1` (the server answers 409 e2ee_client_required without it) and
// `Shinsou-E2EE-Epoch: <mode>:<epoch>` (409 e2ee_state_mismatch when the account moved on). It should
// resolve to the parsed JSON body and throw an error carrying `status` (like ApiError) on non-2xx;
// a `status === 410` triggers the resync logic below. The optional third argument is the abort
// signal.

import { utf8 } from './b64u'
import { blindKey, openFieldJson, subkey } from './crypto'
import { E2eeError } from './errors'
import { getSodium, sodiumSync } from './sodium'

export const E2EE_HEADERS: Readonly<Record<string, string>> = Object.freeze({ 'Shinsou-E2EE': '1' })
export const EPOCH_HEADER = 'Shinsou-E2EE-Epoch'
export const PAGE_LIMIT = 500

/** `Shinsou-E2EE-Epoch: <mode>:<epoch>`: the state this client believes the account is in. */
export function epochHeaders(mode: string, epoch: number): Record<string, string> {
  return { ...E2EE_HEADERS, [EPOCH_HEADER]: `${mode}:${epoch}` }
}

export type Fetcher = (path: string, headers: Record<string, string>, signal?: AbortSignal) => Promise<unknown>

/** Work descriptor as the server or an `ident` carries it. Only the identity fields are guaranteed. */
export interface WireWork {
  keyVersion?: number
  packageId?: string
  sourceId?: string
  remoteId?: string
  hash?: string
  title?: string
  author?: string | null
  coverUrl?: string | null
  contentKind?: string
  language?: string | null
  sourceName?: string | null
  repositoryUrl?: string | null
  [k: string]: unknown
}

export interface Ident {
  /** Standard (unblinded) record key. */
  key: string
  work: WireWork | null
  unitRemoteId: string | null
}

export interface SnapshotRecord {
  kind: string
  /** Standard key (recovered from `ident` for blinded accounts). */
  key: string
  /** Key as stored on the server. */
  wireKey: string
  seq: number
  work: WireWork | null
  /** Hash of `work` (64 hex) when known; links unit records to library entries. */
  workHash: string | null
  unitRemoteId: string | null
  /** Decrypted, JSON-parsed field values (the reserved `ident` field is not included). */
  fields: Record<string, unknown>
  clocks: Record<string, string>
  deleted?: { value: boolean; clock: string }
  cleared?: string
}

export interface SyncStats {
  pages: number
  records: number
  /** Fields dropped because they failed to decrypt or were not envelopes. */
  droppedFields: number
  /** Blinded records skipped because their `ident` could not be opened. */
  skippedRecords: number
  resynced: boolean
}

export interface Snapshot {
  userId: string
  epoch: number
  mode: 'e2ee' | 'e2ee_blinded'
  /** Pass back as `base` to pull only newer changes. */
  nextSince: number
  records: Map<string, SnapshotRecord>
  /** kind + NUL + wireKey -> ident, so later tombstones of blinded records can still be applied. */
  identByWire: Map<string, Ident>
  stats: SyncStats
}

export interface FetchProgress {
  pages: number
  records: number
  droppedFields: number
  skippedRecords: number
}

export interface FetchOptions {
  userId: string
  epoch: number
  mode: 'e2ee' | 'e2ee_blinded'
  amk: Uint8Array
  fetcher: Fetcher
  onProgress?: (p: FetchProgress) => void
  signal?: AbortSignal
  /** Continue from an earlier snapshot (same user/epoch/mode). A 410 discards it and restarts from 0. */
  base?: Snapshot
}

export const recordKey = (kind: string, key: string): string => `${kind}\u0000${key}`

export function createSnapshot(userId: string, epoch: number, mode: Snapshot['mode']): Snapshot {
  return {
    userId, epoch, mode, nextSince: 0, records: new Map(), identByWire: new Map(),
    stats: { pages: 0, records: 0, droppedFields: 0, skippedRecords: 0, resynced: false },
  }
}

export function getRecord(s: Snapshot, kind: string, key: string): SnapshotRecord | undefined {
  return s.records.get(recordKey(kind, key))
}

export const isLive = (r: SnapshotRecord): boolean => !(r.deleted && r.deleted.value)

/** Live (not deleted) records of one kind. */
export function liveRecords(s: Snapshot, kind: string): SnapshotRecord[] {
  const out: SnapshotRecord[] = []
  for (const r of s.records.values()) if (r.kind === kind && isLive(r)) out.push(r)
  return out
}

// ---- HLC ----

const HLC_RE = /^(0|[1-9][0-9]{0,15}):(0|[1-9][0-9]{0,9}):([A-Za-z0-9_-]{1,64})$/

export function parseHlc(s: string): { millis: number; counter: number; device: string } | null {
  const m = HLC_RE.exec(s)
  if (!m) return null
  const millis = Number(m[1])
  const counter = Number(m[2])
  if (millis > Number.MAX_SAFE_INTEGER || counter > 2 ** 31 - 1) return null
  return { millis, counter, device: m[3]! }
}

/** millis, then counter, then device id bytes. Unparsable clocks fall back to plain string order. */
export function compareHlc(a: string, b: string): number {
  const x = parseHlc(a)
  const y = parseHlc(b)
  if (!x || !y) return a < b ? -1 : a > b ? 1 : 0
  if (x.millis !== y.millis) return x.millis < y.millis ? -1 : 1
  if (x.counter !== y.counter) return x.counter < y.counter ? -1 : 1
  return x.device < y.device ? -1 : x.device > y.device ? 1 : 0
}

// ---- helpers ----

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)
const isStr = (v: unknown): v is string => typeof v === 'string'

/** work(v1) hash: sha256("w1|" lp(packageId) lp(sourceId) lp(remoteId)), spec work-key.md. */
export function workHashOf(work: WireWork | null | undefined): string | null {
  if (!work) return null
  if (isStr(work.hash) && /^[0-9a-f]{64}$/.test(work.hash)) return work.hash
  const { packageId, sourceId, remoteId } = work
  if (!isStr(packageId) || !isStr(sourceId) || !isStr(remoteId)) return null
  const lp = (s: string) => `${utf8(s).length}:${s}`
  const h = sodiumSync().crypto_hash_sha256(utf8('w1|' + lp(packageId) + lp(sourceId) + lp(remoteId)))
  return Array.from(h, (b) => (b < 16 ? '0' : '') + b.toString(16)).join('')
}

function parseIdent(v: unknown): Ident | null {
  if (!isObj(v) || v.v !== 1 || !isStr(v.key)) return null
  const work = v.work === null || v.work === undefined ? null : isObj(v.work) ? (v.work as WireWork) : undefined
  if (work === undefined) return null
  const unit = v.unitRemoteId === null || v.unitRemoteId === undefined ? null : isStr(v.unitRemoteId) ? v.unitRemoteId : undefined
  if (unit === undefined) return null
  return { key: v.key, work, unitRemoteId: unit }
}

// ---- merge (sync-semantics section 4, client side of section 6) ----

export interface IncomingRecord {
  kind: string
  key: string
  wireKey: string
  seq: number
  work: WireWork | null
  unitRemoteId: string | null
  fields: Record<string, unknown>
  clocks: Record<string, string>
  deleted?: { value: boolean; clock: string }
  cleared?: string
}

/**
 * Puts one decrypted server record state into the snapshot. A state with a newer seq than the cached
 * one replaces it (the server's state is complete). At the same seq the states merge: a field wins
 * when it has no local value or its clock is >= the local one (equal clocks: the server's value wins,
 * section 6). The deleted register is LWW; `cleared` is the max of all delete clocks; fields whose
 * clock is <= `cleared` are dropped.
 */
export function mergeRecord(s: Snapshot, inc: IncomingRecord): void {
  const k = recordKey(inc.kind, inc.key)
  const existing = s.records.get(k)
  // The server sends a record's FULL current state, so a state with a newer seq replaces what the read-only
  // cache holds: merging it field by field would keep a stale deleted/cleared of a tombstone that was
  // cleaned up and a record that was created again under the same key. (An equal seq is the same state, or
  // several partial states of one pull as callers such as tests build them: those still merge.)
  if (existing !== undefined && inc.seq < existing.seq) return // an older state of the record: nothing to learn
  const replace = existing !== undefined && inc.seq > existing.seq
  const cur: SnapshotRecord = (replace
    ? { kind: existing.kind, key: existing.key, wireKey: existing.wireKey, seq: existing.seq, work: existing.work,
        workHash: existing.workHash, unitRemoteId: existing.unitRemoteId, fields: {}, clocks: {} }
    : existing) ?? {
    kind: inc.kind, key: inc.key, wireKey: inc.wireKey, seq: 0, work: null, workHash: null, unitRemoteId: null,
    fields: {}, clocks: {},
  }
  const next: SnapshotRecord = { ...cur, fields: { ...cur.fields }, clocks: { ...cur.clocks }, wireKey: inc.wireKey }
  next.seq = Math.max(cur.seq, inc.seq)
  if (inc.work) {
    next.work = inc.work
    next.workHash = workHashOf(inc.work)
  }
  if (inc.unitRemoteId !== null) next.unitRemoteId = inc.unitRemoteId

  if (inc.deleted && (!next.deleted || compareHlc(inc.deleted.clock, next.deleted.clock) >= 0)) {
    next.deleted = { ...inc.deleted }
  }
  const raise = (c: string | undefined) => {
    if (c && (!next.cleared || compareHlc(c, next.cleared) > 0)) next.cleared = c
  }
  if (inc.deleted?.value) raise(inc.deleted.clock)
  raise(inc.cleared)

  for (const [f, v] of Object.entries(inc.fields)) {
    const c = inc.clocks[f]!
    const old = next.clocks[f]
    if (old === undefined || compareHlc(c, old) >= 0) {
      next.fields[f] = v
      next.clocks[f] = c
    }
  }
  const cleared = next.cleared
  if (cleared) {
    for (const [f, c] of Object.entries(next.clocks)) {
      if (compareHlc(c, cleared) <= 0) {
        delete next.fields[f]
        delete next.clocks[f]
      }
    }
  }
  s.records.set(k, next)
}

// ---- decrypt + pull ----

interface Ctx {
  /** kind + NUL + wire key of every record the pull returned that is not a tombstone (readable or not). */
  /** wire id (kind, NUL, wire key) -> the newest state seen in this pull: its seq and whether it is a tombstone. */
  seen: Map<string, { seq: number; tomb: boolean }>
  /** record key (as in the snapshot's map: kind, NUL, wire key) -> names of fields that could not be read. */
  unreadable: Map<string, Set<string>>
  opts: FetchOptions
  kField: Uint8Array
  kIndex: Uint8Array
}

function noteUnreadable(ctx: Ctx, kind: string, wireKey: string, field: string): void {
  const k = recordKey(kind, wireKey)
  const set = ctx.unreadable.get(k) ?? new Set<string>()
  set.add(field)
  ctx.unreadable.set(k, set)
}

function applyRecord(snap: Snapshot, raw: unknown, ctx: Ctx): void {
  if (!isObj(raw) || !isStr(raw.kind) || !isStr(raw.key) || typeof raw.seq !== 'number') return
  const { kind, key: wireKey } = raw
  // Seen first, before anything can fail: a live record this client cannot read is still on the
  // server, so a full pull must not treat it as absent (docs/spec/sync-semantics.md section 8.4).
  const tomb = isObj(raw.deleted) && raw.deleted.value === true
  {
    const id = recordKey(kind, wireKey)
    const prev = ctx.seen.get(id)
    // The newest state wins, so a tombstone that comes later (the catch-up, maybe without an `ident` this
    // client can open) is not undone by an earlier live state of the same record.
    if (!prev || (raw.seq as number) >= prev.seq) ctx.seen.set(id, { seq: raw.seq as number, tomb })
  }
  const rawFields = isObj(raw.fields) ? raw.fields : {}
  const rawClocks = isObj(raw.clocks) ? raw.clocks : {}
  const { userId, epoch, mode } = ctx.opts

  const fields: Record<string, unknown> = {}
  const clocks: Record<string, string> = {}
  let ident: unknown
  let identOk = false
  for (const [name, value] of Object.entries(rawFields)) {
    const clock = rawClocks[name]
    if (!isStr(value) || !isStr(clock)) {
      snap.stats.droppedFields++
      noteUnreadable(ctx, kind, wireKey, name)
      continue
    }
    try {
      const v = openFieldJson(ctx.kField, epoch, userId, kind, wireKey, name, clock, value)
      if (mode === 'e2ee_blinded' && name === 'ident') {
        ident = v
        identOk = true
      } else {
        fields[name] = v
        clocks[name] = clock
      }
    } catch {
      snap.stats.droppedFields++
      noteUnreadable(ctx, kind, wireKey, name)
    }
  }

  let key = wireKey
  let work: WireWork | null = isObj(raw.work) ? (raw.work as WireWork) : null
  let unitRemoteId: string | null = isStr(raw.unitRemoteId) && raw.unitRemoteId !== '' ? raw.unitRemoteId : null
  if (mode === 'e2ee_blinded') {
    const wireId = recordKey(kind, wireKey)
    let id = identOk ? parseIdent(ident) : null
    // The wire key must really be the blinded form of the claimed standard key.
    if (id && blindKey(ctx.kIndex, kind, id.key) !== wireKey) id = null
    if (id) snap.identByWire.set(wireId, id)
    else id = snap.identByWire.get(wireId) ?? null
    if (!id) {
      snap.stats.skippedRecords++
      return
    }
    key = id.key
    work = id.work
    unitRemoteId = id.unitRemoteId
  }

  const inc: IncomingRecord = { kind, key, wireKey, seq: raw.seq, work, unitRemoteId, fields, clocks }
  const d = raw.deleted
  if (isObj(d) && typeof d.value === 'boolean' && isStr(d.clock)) inc.deleted = { value: d.value, clock: d.clock }
  if (isStr(raw.cleared) && raw.cleared !== '') inc.cleared = raw.cleared
  mergeRecord(snap, inc)
}

const is410 = (e: unknown): boolean => isObj(e) && (e as { status?: unknown }).status === 410

/** 409 e2ee_state_mismatch: the account's mode or epoch is not what the header claimed. */
const isStateMismatch = (e: unknown): boolean =>
  isObj(e) && (e as { status?: unknown }).status === 409 && (e as { code?: unknown }).code === 'e2ee_state_mismatch'

/**
 * 409 e2ee_setup_required: the account was reset (or switched off) on a server that requires
 * encryption. Like a state mismatch, the key held here belongs to a state that no longer exists.
 */
const isSetupRequired = (e: unknown): boolean =>
  isObj(e) && (e as { status?: unknown }).status === 409 && (e as { code?: unknown }).code === 'e2ee_setup_required'

/** The `epoch` member of a 410 error body (ApiError keeps it in `details`), when there is one. */
function epochOf410(e: unknown): number | null {
  const d = isObj(e) ? (e as { details?: unknown }).details : undefined
  const n = isObj(d) ? d.epoch : undefined
  return typeof n === 'number' && Number.isInteger(n) ? n : null
}

/**
 * After a full pull, "absent" means deleted, except for a record the server returned alive that this
 * client could not read (an `ident` that does not open; or fields that do not decrypt, which keep their
 * cached values): it stays in the cache instead of vanishing from the library.
 */
function keepUnreadable(snap: Snapshot, prior: Snapshot | null, ctx: Ctx): void {
  if (!prior || prior === snap) return
  if (prior.userId !== snap.userId || prior.epoch !== snap.epoch || prior.mode !== snap.mode) return
  for (const [k, r] of prior.records) {
    const wireId = recordKey(r.kind, r.wireKey)
    if (ctx.seen.get(wireId)?.tomb !== false) continue // not on the server any more, or deleted since: gone
    const now = snap.records.get(k)
    if (!now) {
      snap.records.set(k, r) // returned alive but unreadable as a whole
    } else {
      // returned, but some fields could not be read: those keep their cached values
      const bad = ctx.unreadable.get(wireId)
      if (bad) {
        for (const f of bad) {
          if (f in r.fields && !(f in now.fields)) {
            now.fields[f] = r.fields[f]
            now.clocks[f] = r.clocks[f]!
          }
        }
      }
    }
    const id = prior.identByWire.get(wireId)
    if (id && !snap.identByWire.has(wireId)) snap.identByWire.set(wireId, id)
  }
}

/** 400 pull_cursor_invalid: the cursor does not belong to this pull any more. */
const isPullCursorInvalid = (e: unknown): boolean =>
  isObj(e) && (e as { status?: unknown }).status === 400 && (e as { code?: unknown }).code === 'pull_cursor_invalid'

/** The `lastResetEpoch` member of a 410 error body, when there is one. */
function lastResetOf410(e: unknown): number | null {
  const d = isObj(e) ? (e as { details?: unknown }).details : undefined
  const n = isObj(d) ? d.lastResetEpoch : undefined
  return typeof n === 'number' && Number.isInteger(n) ? n : null
}

/**
 * Pulls from `base.nextSince` (an incremental pull), or, without a usable base, makes a full pull
 * (docs/spec/sync-semantics.md section 8): a snapshot phase (`since=0`, then `since=<nextSince>&pull=<cursor>`
 * for every page that has a successor; the last page carries `pullCheckpoint`), then a catch-up phase from the
 * checkpoint with ordinary increments. The watermark (`nextSince`) is the catch-up's final one. Failed
 * fields are dropped individually; blinded records whose `ident` cannot be opened are skipped.
 *
 * Errors: 409 -> E2eeError('state_changed'); a 410 for another epoch -> 'state_changed'; 400
 * pull_cursor_invalid, or a 410 for the same epoch (any phase) -> the pull restarts once from 0 with a fresh
 * snapshot (`stats.resynced`); a second one throws E2eeError('resync_required') (the caller should re-read
 * GET /me/e2ee).
 */
export async function fetchAndDecrypt(opts: FetchOptions): Promise<Snapshot> {
  await getSodium()
  const ctx: Ctx = { seen: new Map(), unreadable: new Map(), opts, kField: subkey(opts.amk, 'field', 1), kIndex: subkey(opts.amk, 'index', 1) }
  let snap =
    opts.base && opts.base.userId === opts.userId && opts.base.epoch === opts.epoch && opts.base.mode === opts.mode
      ? opts.base
      : createSnapshot(opts.userId, opts.epoch, opts.mode)
  let restarted = false
  // The snapshot the caller had before; a full pull replaces it, minus what the server no longer has.
  const prior = snap.nextSince > 0 ? snap : null
  let fullPull = snap.nextSince === 0
  // Where the pull is: 'snapshot' (full pull, with its cursor), or 'increment' (catch-up, or an
  // incremental pull from a base). A fresh snapshot always starts as a full pull.
  let phase: 'snapshot' | 'increment' = snap.nextSince === 0 ? 'snapshot' : 'increment'
  let cursor = ''

  for (;;) {
    if (opts.signal?.aborted) throw opts.signal.reason ?? new DOMException('Aborted', 'AbortError')
    const since = snap.nextSince
    let query = `since=${since}&limit=${PAGE_LIMIT}`
    if (phase === 'snapshot' && cursor) query += `&pull=${encodeURIComponent(cursor)}`
    let body: unknown
    try {
      body = await opts.fetcher(`/api/v1/sync/changes?${query}`, epochHeaders(opts.mode, opts.epoch), opts.signal)
    } catch (e) {
      if (isStateMismatch(e)) throw new E2eeError('state_changed', 'server answered 409 e2ee_state_mismatch')
      if (isSetupRequired(e)) throw new E2eeError('state_changed', 'server answered 409 e2ee_setup_required')
      if (!is410(e) && !isPullCursorInvalid(e)) throw e
      // A 410 that names another epoch is a mode switch or key rotation: the key held here is
      // for the old epoch, so a full pull with it would only show an empty library.
      const newEpoch = is410(e) ? epochOf410(e) : null
      // docs/spec/sync-semantics.md section 7, step 0: (a) a reset happened since the epoch this client
      // synced (lastResetEpoch above it), whatever `epoch` says; (b) the epoch is another one.
      const lastReset = is410(e) ? lastResetOf410(e) : null
      if (lastReset !== null && lastReset > opts.epoch) {
        throw new E2eeError('state_changed', `server answered 410: the account was reset (epoch ${lastReset})`)
      }
      if (newEpoch !== null && newEpoch !== opts.epoch) {
        throw new E2eeError('state_changed', `server answered 410 for epoch ${newEpoch}`)
      }
      // The same epoch (a floor, an expired pull, a lost cursor): drop the position and what was read, start over once.
      if (restarted) throw new E2eeError('resync_required', 'server answered 410 or pull_cursor_invalid again')
      snap = createSnapshot(opts.userId, opts.epoch, opts.mode)
      restarted = true
      snap.stats.resynced = true
      phase = 'snapshot'
      cursor = ''
      fullPull = true
      ctx.seen.clear()
      ctx.unreadable.clear()
      continue
    }
    if (!isObj(body) || !Array.isArray(body.records) || typeof body.nextSince !== 'number') {
      throw new E2eeError('bad_format', 'unexpected /sync/changes response')
    }
    for (const r of body.records) applyRecord(snap, r, ctx)
    snap.stats.pages++
    snap.stats.records += body.records.length
    opts.onProgress?.({
      pages: snap.stats.pages, records: snap.stats.records,
      droppedFields: snap.stats.droppedFields, skippedRecords: snap.stats.skippedRecords,
    })
    const more = body.hasMore === true
    if (more && body.nextSince <= since) throw new E2eeError('bad_format', 'pagination did not advance')
    if (phase === 'snapshot') {
      if (more) {
        if (typeof body.pullCursor !== 'string' || body.pullCursor === '') {
          throw new E2eeError('bad_format', 'a snapshot page with a successor carries no pullCursor')
        }
        cursor = body.pullCursor
        snap.nextSince = body.nextSince
        continue
      }
      // The last snapshot page: the catch-up starts at its checkpoint.
      const cp = body.pullCheckpoint
      if (typeof cp !== 'number' || !Number.isInteger(cp) || cp < 0) {
        throw new E2eeError('bad_format', 'the last snapshot page carries no pullCheckpoint')
      }
      snap.nextSince = cp
      // An account that was empty when the pull began has no checkpoint to catch up from (a catch-up
      // from 0 would be another full pull): it is done, and the next sync starts from 0 again.
      if (cp === 0) {
        if (fullPull) keepUnreadable(snap, prior ?? opts.base ?? null, ctx)
        return snap
      }
      phase = 'increment'
      cursor = ''
      continue
    }
    snap.nextSince = Math.max(since, body.nextSince)
    if (!more) break
  }
  if (fullPull) keepUnreadable(snap, prior ?? opts.base ?? null, ctx)
  return snap
}
