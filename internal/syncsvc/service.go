package syncsvc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aluo96078/shinsou_sync_service/internal/apierr"
	"github.com/aluo96078/shinsou_sync_service/internal/e2ee"
	"github.com/aluo96078/shinsou_sync_service/internal/lww"
	"github.com/aluo96078/shinsou_sync_service/internal/notify"
	"github.com/aluo96078/shinsou_sync_service/internal/workkey"
)

// Service merges pushed records and serves pulls.
type Service struct {
	pool         *pgxpool.Pool
	hub          *notify.Hub
	defaultQuota int
	now          func() time.Time
	required     func(ctx context.Context, q Querier, lock bool) (bool, error)
	pullKey      []byte
}

// Client describes the caller of a sync request for the E2EE gates.
type Client struct {
	// E2EE is true when the request carried "Shinsou-E2EE: 1".
	E2EE bool
	// State is the "Shinsou-E2EE-Epoch" precondition (nil when the header was absent): the
	// encryption mode and epoch the client believes the account is in.
	State *ClientState
	// LockCaller, when set, re-checks the calling session inside the push transaction, right after
	// the user row lock (lock order users -> devices): the session, the device and the account must
	// still be valid when the merge happens, however long the push waited for the lock. A failure
	// aborts the push with its own error (401). The server's own writes (PushFor is not used for
	// them) have no client and no such check.
	LockCaller func(ctx context.Context, tx pgx.Tx) error
	// PullCursor is the `pull` parameter of a changes request (the cursor of the previous snapshot
	// page); empty when absent.
	PullCursor string
	// PullPresent is true when the request had a `pull` parameter at all (empty, repeated or
	// undecodable ones included: those leave PullCursor empty and are refused as invalid cursors).
	PullPresent bool
	// DeviceID and SessionID identify the calling session; a cursor is bound to them.
	DeviceID, SessionID uuid.UUID
}

// ClientState is the parsed "Shinsou-E2EE-Epoch: <mode>:<epoch>" header.
type ClientState struct {
	Mode  string
	Epoch int
}

// ParseClientState parses "<mode>:<epoch>", for example "none:0" or "e2ee_blinded:4".
func ParseClientState(h string) (*ClientState, error) {
	mode, num, ok := strings.Cut(h, ":")
	if !ok || (mode != "none" && mode != "e2ee" && mode != "e2ee_blinded") || num == "" || len(num) > 9 {
		return nil, errors.New("Shinsou-E2EE-Epoch must look like none:0, e2ee:3 or e2ee_blinded:4")
	}
	for _, c := range num {
		if c < '0' || c > '9' {
			return nil, errors.New("Shinsou-E2EE-Epoch must look like none:0, e2ee:3 or e2ee_blinded:4")
		}
	}
	n, err := strconv.Atoi(num)
	if err != nil {
		return nil, err
	}
	return &ClientState{Mode: mode, Epoch: n}, nil
}

// SetE2EEPolicy installs the function that reports whether the instance requires encryption. It
// reads the settings rows through q, never a cache; with lock set (the push transaction, behind
// the exclusive policy lock of PATCH /admin/settings) it first takes the shared policy advisory
// lock, so it sees every committed change. Without it the policy is optional.
func (s *Service) SetE2EEPolicy(f func(ctx context.Context, q Querier, lock bool) (bool, error)) {
	s.required = f
}

// requiredNow reports whether the instance requires encryption.
func (s *Service) requiredNow(ctx context.Context, q Querier, lock bool) (bool, error) {
	if s.required == nil {
		return false, nil
	}
	return s.required(ctx, q, lock)
}

// account is the encryption state of the user a request belongs to.
type account struct {
	encryption string
	epoch      int
	lastReset  int // users.last_reset_epoch
}

func (a account) encrypted() bool { return a.encryption != "none" }
func (a account) blinded() bool   { return a.encryption == "e2ee_blinded" }

// gate applies the header and policy rules of docs/spec/e2ee.md section 9. A none account on a
// server that requires encryption ("setup required") gets 409 e2ee_setup_required from push and
// from changes alike: the plaintext snapshot a transition needs is read through the transition's
// source endpoint instead (section 10.3.4).
func gate(a account, c Client, required bool) *apierr.Error {
	if a.encrypted() {
		if !c.E2EE {
			return apierr.New(http.StatusConflict, "e2ee_client_required",
				"this account is end-to-end encrypted; send the Shinsou-E2EE: 1 header from a client that supports it")
		}
		return nil
	}
	if required {
		return apierr.New(http.StatusConflict, "e2ee_setup_required", "this server requires end-to-end encryption; set it up before syncing")
	}
	return nil
}

// checkState is the Shinsou-E2EE-Epoch precondition: 409 e2ee_state_mismatch when the account is
// not in the mode and epoch the client believes. It runs after the gates and before the cursor
// checks, and in push it runs under the user row lock, so it is serialised with transitions.
//
// write is a push. A push into an account that has ever changed its epoch (epoch > 0) must carry the
// header: a client that does not send it cannot know the account was switched or reset underneath
// it, and its old-epoch content (plaintext or envelopes) must not be merged into the new state. An
// epoch 0 account has never been switched, so the header stays optional there (older clients).
func checkState(a account, c Client, write bool) *apierr.Error {
	if (c.State == nil && !(write && a.epoch > 0)) || (c.State != nil && c.State.Mode == a.encryption && c.State.Epoch == a.epoch) {
		return nil
	}
	return apierr.New(http.StatusConflict, "e2ee_state_mismatch", "the account's encryption state is not the one the client expects; read it again").
		With("encryption", a.encryption).With("epoch", a.epoch)
}

// ErrNotPlaintext is returned by Push (the server's own writes, without a client) when the
// account is end-to-end encrypted or the instance requires encryption: the server must not write a
// plaintext record then. The decision is made under the user row lock, in the writing transaction.
var ErrNotPlaintext = errors.New("syncsvc: the account does not take plaintext records from the server")

// echoable is s as it may be echoed in a push result, which is stored as jsonb for replays: a NUL or
// invalid UTF-8 would fail the whole batch, so it is replaced by U+FFFD (the record is rejected
// anyway; clients match results by position).
func echoable(s string) string {
	if Storable(s) {
		return s
	}
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
}

// noAccount turns "the user row is gone" (the account was deleted while the request ran or waited
// for the lock) into 401 instead of a 500.
func noAccount(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return apierr.Unauthorized("this account no longer exists")
	}
	return err
}

// PrecheckPush is the fast, non-transactional state check a push handler runs before it reads the
// request body: with a Shinsou-E2EE-Epoch header it answers the gate and 409 e2ee_state_mismatch
// from the account's committed state, so a client whose state is stale does not get its content
// read at all. It narrows, but cannot close, the window in which a plaintext body reaches the server
// (the state can change right after this check); the authoritative check stays in the push
// transaction, under the user row lock.
func (s *Service) PrecheckPush(ctx context.Context, userID uuid.UUID, c Client) error {
	var a account
	if err := s.pool.QueryRow(ctx, `select encryption, sync_epoch from users where id = $1`, userID).Scan(&a.encryption, &a.epoch); err != nil {
		return noAccount(err)
	}
	required, err := s.requiredNow(ctx, s.pool, false)
	if err != nil {
		return err
	}
	if e := gate(a, c, required); e != nil {
		return e
	}
	if e := checkState(a, c, true); e != nil {
		return e
	}
	return nil
}

// New creates the sync service. defaultQuota is the per-user record limit (0 = unlimited).
func New(pool *pgxpool.Pool, hub *notify.Hub, defaultQuota int) *Service {
	return &Service{pool: pool, hub: hub, defaultQuota: defaultQuota, now: time.Now}
}

func errResync(a account, reason string) *apierr.Error {
	return apierr.New(http.StatusGone, "resync_required", "the cursor is older than the retained history; pull again from since=0").
		With("epoch", a.epoch).With("lastResetEpoch", a.lastReset).With("reason", reason)
}

// work is a work row known during one push.
type work struct {
	id   int64
	desc Work
}

type stateKey struct{ kind, key string }

type entry struct {
	state  lww.State
	seq    int64
	exists bool
	dirty  bool
	work   *work
	unit   string
}

type prepared struct {
	rec    PushRecord
	key    string
	reject string
	work   *work
	unit   string
}

// Push merges a batch inside one transaction that holds the user's row lock, which makes the
// sequence numbers it hands out commit in order.
func (s *Service) Push(ctx context.Context, userID uuid.UUID, req PushRequest) (*PushResponse, error) {
	return s.push(ctx, userID, req, nil, nil)
}

// PushFor is Push for a request from a client: the E2EE header and policy gates apply.
func (s *Service) PushFor(ctx context.Context, userID uuid.UUID, req PushRequest, c Client) (*PushResponse, error) {
	return s.push(ctx, userID, req, &c, nil)
}

// PushIf is Push for the server's own writes with a guard: guard runs inside the push transaction,
// right after the user row lock and the account checks, and the batch is merged only if it returns
// true. When it returns false nothing is written and the result is nil (skipped).
func (s *Service) PushIf(ctx context.Context, userID uuid.UUID, req PushRequest, guard func(ctx context.Context, tx pgx.Tx) (bool, error)) (*PushResponse, error) {
	return s.push(ctx, userID, req, nil, guard)
}

func (s *Service) push(ctx context.Context, userID uuid.UUID, req PushRequest, client *Client, guard func(ctx context.Context, tx pgx.Tx) (bool, error)) (*PushResponse, error) {
	batchID, err := uuid.Parse(req.BatchID)
	if err != nil {
		return nil, apierr.Validation("batchId must be a UUID")
	}
	if req.Since == nil || *req.Since < 0 {
		return nil, apierr.Validation("since is required and must be >= 0")
	}
	if len(req.Records) > MaxRecordsPerBatch || len(req.Works) > MaxWorksPerBatch {
		return nil, apierr.New(http.StatusRequestEntityTooLarge, "payload_too_large", "at most 500 records and 500 works per batch")
	}
	works := map[string]Work{}
	for _, w := range req.Works {
		if e := validateWork(w); e != nil {
			return nil, e
		}
		works[w.Hash] = w
	}

	var (
		resp     *PushResponse
		startSeq int64
		endSeq   int64
	)
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		resp, startSeq, endSeq, err = s.pushTx(ctx, tx, userID, batchID, req, works, client, guard)
		return err
	})
	if err != nil {
		return nil, err
	}
	if endSeq > startSeq {
		s.hub.Publish(userID, endSeq)
	}
	return resp, nil
}

// PushInTx is PushIf inside a transaction the caller owns, for a server write that must commit
// together with other changes (accepting a share). It takes the same locks in the same order (the
// policy lock, then the user row), so the caller must not hold a lock that comes after them. The
// returned seq (0 when nothing was written) is for Notify once the transaction committed.
func (s *Service) PushInTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, req PushRequest, guard func(ctx context.Context, tx pgx.Tx) (bool, error)) (*PushResponse, int64, error) {
	batchID, err := uuid.Parse(req.BatchID)
	if err != nil {
		return nil, 0, apierr.Validation("batchId must be a UUID")
	}
	works := map[string]Work{}
	for _, w := range req.Works {
		if e := validateWork(w); e != nil {
			return nil, 0, e
		}
		works[w.Hash] = w
	}
	resp, startSeq, endSeq, err := s.pushTx(ctx, tx, userID, batchID, req, works, nil, guard)
	if endSeq <= startSeq {
		endSeq = 0
	}
	return resp, endSeq, err
}

// Notify tells the user's streams that the sequence moved (after the transaction of PushInTx committed).
func (s *Service) Notify(userID uuid.UUID, seq int64) {
	if seq > 0 {
		s.hub.Publish(userID, seq)
	}
}

// pushTx is the push inside a transaction. The request's works are already validated.
func (s *Service) pushTx(ctx context.Context, tx pgx.Tx, userID, batchID uuid.UUID, req PushRequest, works map[string]Work, client *Client, guard func(ctx context.Context, tx pgx.Tx) (bool, error)) (resp *PushResponse, startSeq, endSeq int64, err error) {
	err = func() error {
		// The policy lock (shared) before the user row, the order every transaction that depends on
		// the policy uses; the setting is read under it, so a PATCH that committed is seen and one
		// in progress is waited for.
		required, err := s.requiredNow(ctx, tx, true)
		if err != nil {
			return err
		}
		var floor int64
		var quota *int
		var acct account
		err = tx.QueryRow(ctx, `select sync_seq, sync_floor_seq, record_quota, encryption, sync_epoch, last_reset_epoch from users where id = $1 for update`, userID).
			Scan(&startSeq, &floor, &quota, &acct.encryption, &acct.epoch, &acct.lastReset)
		if err != nil {
			return noAccount(err)
		}
		if client != nil && client.LockCaller != nil {
			if err := client.LockCaller(ctx, tx); err != nil {
				return err
			}
		}
		if client != nil {
			if e := gate(acct, *client, required); e != nil {
				return e
			}
			if e := checkState(acct, *client, true); e != nil {
				return e
			}
		}
		if client == nil && (acct.encrypted() || required) {
			return ErrNotPlaintext
		}
		if guard != nil {
			proceed, err := guard(ctx, tx)
			if err != nil || !proceed {
				resp, endSeq = nil, startSeq
				return err
			}
		}
		if acct.blinded() && len(req.Works) > 0 {
			return apierr.New(http.StatusUnprocessableEntity, "e2ee_key", "a blinded account must not push works; the work descriptor travels in the encrypted ident field")
		}
		// A replay is answered before the floor check: the batch was already merged, so the
		// client must get its stored response even if tombstone GC has since raised the floor
		// past the cursor it sent. Its next pull reports the resync.
		var stored []byte
		err = tx.QueryRow(ctx, `select response from sync_batches where user_id = $1 and batch_id = $2`, userID, batchID).Scan(&stored)
		if err == nil {
			resp = &PushResponse{}
			endSeq = startSeq // a replay changes nothing
			return json.Unmarshal(stored, resp)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if *req.Since != 0 && *req.Since < floor {
			return errResync(acct, ReasonFloor)
		}
		limit := s.defaultQuota
		if quota != nil {
			limit = *quota
		}
		resp, endSeq, err = s.merge(ctx, tx, userID, startSeq, limit, works, req.Records, acct)
		if err != nil {
			return err
		}
		body, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `insert into sync_batches (user_id, batch_id, response) values ($1, $2, $3)`, userID, batchID, body)
		return err
	}()
	return resp, startSeq, endSeq, err
}

func (s *Service) merge(ctx context.Context, tx pgx.Tx, userID uuid.UUID, startSeq int64, quota int,
	batchWorks map[string]Work, records []PushRecord, acct account) (*PushResponse, int64, error) {

	known, err := s.loadWorks(ctx, tx, userID, batchWorks, records)
	if err != nil {
		return nil, 0, err
	}

	// Pass 1: validate keys and resolve works.
	prep := make([]prepared, len(records))
	for i, rec := range records {
		prep[i] = prepared{rec: rec, key: rec.Key}
		p := &prep[i]
		if rec.Invalid { // decode-time marker: before the envelope check, so it is invalid_record whatever the mode
			p.reject = invalidResult(rec.InvalidResult)
			continue
		}
		if !kinds[rec.Kind] {
			p.reject = string(lww.InvalidRecord)
			continue
		}
		if acct.blinded() {
			p.reject = blindedKeyCheck(rec)
		} else {
			s.resolveWork(p, known)
		}
		if p.reject == "" && acct.encrypted() {
			p.reject = envelopeCheck(rec.Fields, acct.epoch)
		}
	}

	// Load the current state of every touched record in one query.
	var ks, kk []string
	seen := map[stateKey]bool{}
	for _, p := range prep {
		sk := stateKey{p.rec.Kind, p.key}
		if p.reject == "" && !seen[sk] {
			seen[sk] = true
			ks, kk = append(ks, p.rec.Kind), append(kk, p.key)
		}
	}
	states, err := loadStates(ctx, tx, userID, ks, kk)
	if err != nil {
		return nil, 0, err
	}

	var (
		seq        = startSeq
		count      = -1
		nowMillis  = s.now().UnixMilli()
		results    = make([]PushResult, len(prep))
		batch      = &pgx.Batch{}
		writeOrder []stateKey
	)
	for i, p := range prep {
		res := PushResult{Kind: echoable(p.rec.Kind), Key: echoable(p.rec.Key)}
		if p.reject != "" {
			res.Result = p.reject
			results[i] = res
			continue
		}
		push, bad := toLWW(p.rec)
		if bad {
			res.Result = string(lww.InvalidRecord)
			results[i] = res
			continue
		}
		sk := stateKey{p.rec.Kind, p.key}
		e := states[sk]
		if e == nil {
			e = &entry{}
			states[sk] = e
		}
		var cur *lww.State
		if e.exists {
			cur = &e.state
		}
		var (
			next lww.State
			r    lww.Result
		)
		if acct.encrypted() {
			next, r = lww.MergeEncrypted(cur, push, nowMillis)
		} else {
			next, r = lww.Merge(cur, push, nowMillis)
		}
		if r.Rejected() {
			res.Result = string(r)
			results[i] = res
			continue
		}
		// A blinded record that is live after the merge (first push, a changed work, or a revival
		// from a tombstone) must carry its encrypted ident: without it no device can tell which work
		// the record belongs to.
		if acct.blinded() && (next.Deleted == nil || !next.Deleted.Value) {
			if _, ok := next.Fields[lww.IdentField]; !ok {
				res.Result = ResultE2EEKey
				results[i] = res
				continue
			}
		}
		if r == lww.Applied {
			if !e.exists && quota > 0 {
				if count < 0 {
					if err := tx.QueryRow(ctx, `select count(*) from sync_records where user_id = $1`, userID).Scan(&count); err != nil {
						return nil, 0, err
					}
				}
				if count >= quota {
					res.Result = ResultQuotaExceeded
					results[i] = res
					continue
				}
			}
			if !e.exists {
				count++
			}
			if !e.dirty {
				seq++ // a record changed twice in one batch consumes a single seq
				e.seq = seq
			}
			e.state, e.exists = next, true
			e.work, e.unit = p.work, p.unit
			if !e.dirty {
				writeOrder = append(writeOrder, sk)
			}
			e.dirty = true
		}
		res.Result = string(r)
		res.Record = toRecord(sk, e, p.work, p.unit)
		results[i] = res
	}

	for _, sk := range writeOrder {
		e := states[sk]
		if err := queueUpsert(batch, userID, sk, e); err != nil {
			return nil, 0, err
		}
	}
	if batch.Len() > 0 {
		br := tx.SendBatch(ctx, batch)
		for range batch.Len() {
			if _, err := br.Exec(); err != nil {
				_ = br.Close()
				return nil, 0, err
			}
		}
		if err := br.Close(); err != nil {
			return nil, 0, err
		}
	}
	if seq != startSeq {
		if _, err := tx.Exec(ctx, `update users set sync_seq = $2 where id = $1`, userID, seq); err != nil {
			return nil, 0, err
		}
	}
	// Results for a record touched more than once in the batch must show the final seq of
	// the intermediate states they saw; that is already captured in each result.
	return &PushResponse{Results: results, Seq: seq}, seq, nil
}

func toLWW(rec PushRecord) (lww.Push, bool) {
	p := lww.Push{Clocks: rec.Clocks}
	if len(rec.Fields) > 0 {
		// What is merged, stored and answered is the canonical form of each value (the one the size
		// checks measure), never the request's own bytes: the check and the write see the same JSON.
		p.Fields = make(map[string]json.RawMessage, len(rec.Fields))
		for k, v := range rec.Fields {
			if !jsonSafe(v) {
				return lww.Push{}, true
			}
			c, ok := lww.CanonicalValue(v)
			if !ok {
				return lww.Push{}, true
			}
			p.Fields[k] = c
		}
	}
	if rec.Deleted != nil {
		if rec.Deleted.Value == nil {
			return lww.Push{}, true
		}
		p.Deleted = &lww.Register{Value: *rec.Deleted.Value, Clock: rec.Deleted.Clock}
	}
	return p, false
}

func toRecord(sk stateKey, e *entry, w *work, unit string) *SyncRecord {
	r := &SyncRecord{Kind: sk.kind, Key: sk.key, Seq: e.seq, Fields: e.state.Fields, Clocks: e.state.Clocks,
		Deleted: e.state.Deleted, Cleared: e.state.Cleared, UnitRemoteID: unit}
	if r.Fields == nil {
		r.Fields = map[string]json.RawMessage{}
	}
	if r.Clocks == nil {
		r.Clocks = map[string]string{}
	}
	if w != nil {
		d := w.desc
		r.Work = &d
	}
	return r
}

func queueUpsert(b *pgx.Batch, userID uuid.UUID, sk stateKey, e *entry) error {
	fields, err := json.Marshal(e.state.Fields)
	if err != nil {
		return err
	}
	clocks, err := json.Marshal(e.state.Clocks)
	if err != nil {
		return err
	}
	var deleted any
	if e.state.Deleted != nil {
		d, err := json.Marshal(e.state.Deleted)
		if err != nil {
			return err
		}
		deleted = d
	}
	var cleared, unit any
	if e.state.Cleared != "" {
		cleared = e.state.Cleared
	}
	if e.unit != "" {
		unit = e.unit
	}
	var workID any
	if e.work != nil {
		workID = e.work.id
	}
	b.Queue(`insert into sync_records (user_id, kind, key, work_id, unit_remote_id, fields, clocks, deleted, cleared, seq, updated_at)
		values ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8::jsonb, $9, $10, now())
		on conflict (user_id, kind, key) do update set
			work_id = excluded.work_id, unit_remote_id = excluded.unit_remote_id, fields = excluded.fields,
			clocks = excluded.clocks, deleted = excluded.deleted, cleared = excluded.cleared,
			seq = excluded.seq, updated_at = now()`,
		userID, sk.kind, sk.key, workID, unit, fields, clocks, deleted, cleared, e.seq)
	return nil
}

func loadStates(ctx context.Context, tx Querier, userID uuid.UUID, kinds, keys []string) (map[stateKey]*entry, error) {
	out := map[stateKey]*entry{}
	// Keys the database cannot hold name no record and would fail the whole batch as parameters.
	fk, fv := make([]string, 0, len(kinds)), make([]string, 0, len(keys))
	for i := range kinds {
		if Storable(kinds[i]) && Storable(keys[i]) {
			fk, fv = append(fk, kinds[i]), append(fv, keys[i])
		}
	}
	kinds, keys = fk, fv
	if len(kinds) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `select r.kind, r.key, r.fields, r.clocks, r.deleted, r.cleared, r.seq, r.unit_remote_id
		from sync_records r
		join unnest($2::text[], $3::text[]) as t(kind, key) on t.kind = r.kind and t.key = r.key
		where r.user_id = $1`, userID, kinds, keys)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			kind, key       string
			fields, clocks  []byte
			deleted         []byte
			cleared, unitID *string
			seq             int64
		)
		if err := rows.Scan(&kind, &key, &fields, &clocks, &deleted, &cleared, &seq, &unitID); err != nil {
			return nil, err
		}
		st, err := decodeState(fields, clocks, deleted, cleared)
		if err != nil {
			return nil, err
		}
		e := &entry{state: st, seq: seq, exists: true}
		if unitID != nil {
			e.unit = *unitID
		}
		out[stateKey{kind, key}] = e
	}
	return out, rows.Err()
}

func decodeState(fields, clocks, deleted []byte, cleared *string) (lww.State, error) {
	st := lww.State{Fields: map[string]json.RawMessage{}, Clocks: map[string]string{}}
	if err := json.Unmarshal(fields, &st.Fields); err != nil {
		return st, err
	}
	if err := json.Unmarshal(clocks, &st.Clocks); err != nil {
		return st, err
	}
	if deleted != nil {
		var d lww.Register
		if err := json.Unmarshal(deleted, &d); err != nil {
			return st, err
		}
		st.Deleted = &d
	}
	if cleared != nil {
		st.Cleared = *cleared
	}
	return st, nil
}

// loadWorks upserts the batch's descriptors and looks up other works referenced by records.
func (s *Service) loadWorks(ctx context.Context, tx pgx.Tx, userID uuid.UUID, batch map[string]Work, records []PushRecord) (map[string]*work, error) {
	known := map[string]*work{}
	hashes := make([]string, 0, len(batch))
	for h := range batch {
		hashes = append(hashes, h)
	}
	sort.Strings(hashes) // consistent lock order across concurrent pushes
	for _, h := range hashes {
		wk, err := upsertWork(ctx, tx, userID, batch[h])
		if err != nil {
			return nil, err
		}
		known[h] = wk
	}
	var missing []string
	seen := map[string]bool{}
	for _, r := range records {
		h := ""
		switch {
		case r.Kind == "unit":
			h = r.Work
		case workKeyed(r.Kind):
			h = r.Key
		}
		if hashRe.MatchString(h) && known[h] == nil && !seen[h] {
			seen[h] = true
			missing = append(missing, h)
		}
	}
	if len(missing) == 0 {
		return known, nil
	}
	rows, err := tx.Query(ctx, `select id, hash, key_version, package_id, source_id, remote_id, title, author, cover_url,
		content_kind, language, source_name, repository_url from works where hash = any($1)`, missing)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var w work
		var kv int16
		if err := rows.Scan(&w.id, &w.desc.Hash, &kv, &w.desc.PackageID, &w.desc.SourceID, &w.desc.RemoteID, &w.desc.Title,
			&w.desc.Author, &w.desc.CoverURL, &w.desc.ContentKind, &w.desc.Language, &w.desc.SourceName, &w.desc.RepositoryURL); err != nil {
			return nil, err
		}
		w.desc.KeyVersion = int(kv)
		cp := w
		known[w.desc.Hash] = &cp
	}
	return known, rows.Err()
}

// Changes returns records with seq > since, ascending.
func (s *Service) Changes(ctx context.Context, userID uuid.UUID, since int64, limit int) (*ChangesResponse, error) {
	return s.changes(ctx, userID, since, limit, nil)
}

// ChangesFor is Changes for a request from a client: the E2EE header and policy gates apply.
func (s *Service) ChangesFor(ctx context.Context, userID uuid.UUID, since int64, limit int, c Client) (*ChangesResponse, error) {
	return s.changes(ctx, userID, since, limit, &c)
}

func (s *Service) changes(ctx context.Context, userID uuid.UUID, since int64, limit int, client *Client) (*ChangesResponse, error) {
	if limit < 1 || limit > MaxChangesLimit {
		limit = MaxChangesLimit
	}
	out := &ChangesResponse{Records: []SyncRecord{}, NextSince: since}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var floor int64
	var acct account
	var seq int64
	if err := tx.QueryRow(ctx, `select sync_floor_seq, encryption, sync_epoch, sync_seq, last_reset_epoch from users where id = $1`, userID).
		Scan(&floor, &acct.encryption, &acct.epoch, &seq, &acct.lastReset); err != nil {
		return nil, err
	}
	out.Seq = seq
	if client != nil {
		required, err := s.requiredNow(ctx, tx, false)
		if err != nil {
			return nil, err
		}
		if e := gate(acct, *client, required); e != nil {
			return nil, e
		}
		if e := checkState(acct, *client, false); e != nil {
			return nil, e
		}
	}
	// Which kind of request this is (docs/spec/sync-semantics.md section 8): the first page of a full
	// pull (since=0), a later snapshot page (since>0 with `pull`), or an ordinary incremental pull.
	// The cursor checks come after authentication, the E2EE gates and the state precondition above.
	top := int64(-1) // upper bound of a snapshot page; -1: not a snapshot page
	var claims pullClaims
	switch {
	case client == nil:
		// a server-internal read: plain incremental
		if since != 0 && since < floor {
			return nil, errResync(acct, ReasonFloor)
		}
	case since == 0:
		if client.PullPresent {
			return nil, errPullInvalid()
		}
		if len(s.pullKey) == 0 {
			return nil, apierr.New(http.StatusInternalServerError, "internal", "the full-pull key is not configured")
		}
		top = seq // startSeq: read in this REPEATABLE READ snapshot, with the records below
		claims = pullClaims{V: pullVersion, User: userID, Device: client.DeviceID, Session: client.SessionID, Epoch: acct.epoch,
			LastReset: acct.lastReset, Top: top, Start: s.now().Unix()}
	case client.PullPresent:
		c, err := s.parsePull(client.PullCursor)
		if err != nil {
			return nil, err
		}
		if c.User != userID || c.Device != client.DeviceID || c.Session != client.SessionID || c.Next != since {
			return nil, errPullInvalid()
		}
		if c.Epoch != acct.epoch || c.LastReset != acct.lastReset {
			return nil, errResync(acct, ReasonEpochChanged)
		}
		if s.now().Unix() >= c.Expires {
			return nil, errResync(acct, ReasonPullExpired)
		}
		claims, top = *c, c.Top
	default:
		if since < floor {
			return nil, errResync(acct, ReasonFloor)
		}
	}
	upper := int64(1<<62 - 1)
	if top >= 0 {
		upper = top
	}
	rows, err := tx.Query(ctx, `select `+recordColumns+`
		from sync_records r left join works w on w.id = r.work_id
		where r.user_id = $1 and r.seq > $2 and r.seq <= $4 order by r.seq limit $3`, userID, since, limit+1, upper)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out.Records, out.HasMore, err = scanRecords(rows, limit)
	if err != nil {
		return nil, err
	}
	if n := len(out.Records); n > 0 {
		out.NextSince = out.Records[n-1].Seq
	}
	if top >= 0 {
		if out.HasMore {
			out.PullCursor = s.nextPullCursor(claims, out.NextSince)
		} else {
			// the last snapshot page: the checkpoint is startSeq, and so is nextSince, so the catch-up
			// starts right above the snapshot whatever the last record's seq was
			cp := top
			out.PullCheckpoint = &cp
			out.NextSince = top
		}
	}
	return out, nil
}

// recordColumns is the select list scanRecords reads: a sync_records row r joined with its work w.
const recordColumns = `r.kind, r.key, r.seq, r.unit_remote_id, r.fields, r.clocks, r.deleted, r.cleared,
	w.hash, w.key_version, w.package_id, w.source_id, w.remote_id, w.title, w.author, w.cover_url,
	w.content_kind, w.language, w.source_name, w.repository_url`

// scanRecords reads up to limit rows of recordColumns; a row beyond limit only sets hasMore.
func scanRecords(rows pgx.Rows, limit int) (records []SyncRecord, hasMore bool, err error) {
	records = []SyncRecord{}
	for rows.Next() {
		var (
			rec                      SyncRecord
			unit                     *string
			fields, clocks, deleted  []byte
			cleared                  *string
			hash, pkg, src, rid, ttl *string
			kv                       *int16
			author, cover, ck        *string
			lang, srcName, repo      *string
		)
		if err := rows.Scan(&rec.Kind, &rec.Key, &rec.Seq, &unit, &fields, &clocks, &deleted, &cleared,
			&hash, &kv, &pkg, &src, &rid, &ttl, &author, &cover, &ck, &lang, &srcName, &repo); err != nil {
			return nil, false, err
		}
		st, err := decodeState(fields, clocks, deleted, cleared)
		if err != nil {
			return nil, false, err
		}
		rec.Fields, rec.Clocks, rec.Deleted, rec.Cleared = st.Fields, st.Clocks, st.Deleted, st.Cleared
		if unit != nil {
			rec.UnitRemoteID = *unit
		}
		if hash != nil {
			rec.Work = &Work{KeyVersion: int(*kv), PackageID: *pkg, SourceID: *src, RemoteID: *rid, Hash: *hash, Title: *ttl,
				Author: author, CoverURL: cover, ContentKind: *ck, Language: lang, SourceName: srcName, RepositoryURL: repo}
		}
		if len(records) == limit {
			return records, true, rows.Err()
		}
		records = append(records, rec)
	}
	return records, false, rows.Err()
}

// CurrentSeq returns the latest sequence number handed out for the user.
func (s *Service) CurrentSeq(ctx context.Context, userID uuid.UUID) (int64, error) {
	var seq int64
	err := s.pool.QueryRow(ctx, `select sync_seq from users where id = $1`, userID).Scan(&seq)
	return seq, err
}

var blindedKeyRe = regexp.MustCompile(`^b[0-9a-f]{64}$`)

// blindedKeyCheck is the key rule of a blinded account: every key is a blinded key and the record
// carries no work reference (docs/spec/e2ee.md sections 3 and 9).
func blindedKeyCheck(rec PushRecord) string {
	if !blindedKeyRe.MatchString(rec.Key) || rec.Work != "" || rec.UnitRemoteID != nil {
		return ResultE2EEKey
	}
	return ""
}

// envelopeCheck requires every field value to be a field envelope of the account's epoch.
func envelopeCheck(fields map[string]json.RawMessage, epoch int) string {
	envelopes := make([]string, 0, len(fields))
	for _, raw := range fields {
		var str string
		if json.Unmarshal(raw, &str) != nil || !e2ee.EnvelopeRe.MatchString(str) || string(raw) != `"`+str+`"` {
			return ResultE2EEPlaintext
		}
		envelopes = append(envelopes, str)
	}
	for _, str := range envelopes {
		n, err := strconv.Atoi(strings.SplitN(str, ".", 3)[1])
		if err != nil || n != epoch {
			return ResultE2EEEpoch
		}
	}
	return ""
}

// resolveWork validates the key of a record on a plaintext or e2ee account and binds it to its work.
func (s *Service) resolveWork(p *prepared, known map[string]*work) {
	rec := p.rec
	switch {
	case rec.Kind == "unit":
		w, ok := known[rec.Work]
		if !hashRe.MatchString(rec.Work) || rec.UnitRemoteID == nil {
			p.reject = ResultInvalidKey
			return
		}
		if !ok {
			p.reject = ResultUnknownWork
			return
		}
		id := workkey.Work{KeyVersion: w.desc.KeyVersion, PackageID: w.desc.PackageID, SourceID: w.desc.SourceID, RemoteID: w.desc.RemoteID}
		unitHash, err := id.UnitHash(*rec.UnitRemoteID)
		if err != nil || unitHash != rec.Key {
			p.reject = ResultInvalidKey
			return
		}
		p.work, p.unit = w, *rec.UnitRemoteID
	case !validKey(rec.Kind, rec.Key):
		p.reject = ResultInvalidKey
	case workKeyed(rec.Kind) && hashRe.MatchString(rec.Key):
		w, ok := known[rec.Key]
		if !ok {
			p.reject = ResultUnknownWork
			return
		}
		p.work = w
	}
}

// upsertWork stores or refreshes a work descriptor and returns it with the stored source data.
func upsertWork(ctx context.Context, tx pgx.Tx, userID uuid.UUID, w Work) (*work, error) {
	var id int64
	err := tx.QueryRow(ctx, `insert into works (hash, key_version, package_id, source_id, remote_id, title, author, cover_url,
			content_kind, language, source_name, repository_url, updated_by)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		on conflict (hash) do update set title = excluded.title, author = excluded.author, cover_url = excluded.cover_url,
			content_kind = excluded.content_kind, language = coalesce(excluded.language, works.language),
			source_name = coalesce(excluded.source_name, works.source_name),
			repository_url = coalesce(excluded.repository_url, works.repository_url),
			updated_by = excluded.updated_by, updated_at = now()
		where (works.title, works.author, works.cover_url, works.content_kind, works.language, works.source_name, works.repository_url)
			is distinct from (excluded.title, excluded.author, excluded.cover_url, excluded.content_kind,
			coalesce(excluded.language, works.language), coalesce(excluded.source_name, works.source_name),
			coalesce(excluded.repository_url, works.repository_url))
		returning id, language, source_name, repository_url`,
		w.Hash, w.KeyVersion, w.PackageID, w.SourceID, w.RemoteID, w.Title, w.Author, w.CoverURL,
		w.ContentKind, w.Language, w.SourceName, w.RepositoryURL, userID).Scan(&id, &w.Language, &w.SourceName, &w.RepositoryURL)
	if errors.Is(err, pgx.ErrNoRows) {
		// Unchanged. The stored source data still goes back with the records: the pushed
		// descriptor may have left out what the server already knows.
		err = tx.QueryRow(ctx, `select id, language, source_name, repository_url from works where hash = $1`, w.Hash).
			Scan(&id, &w.Language, &w.SourceName, &w.RepositoryURL)
	}
	if err != nil {
		return nil, err
	}
	return &work{id: id, desc: w}, nil
}

// ValidateWork checks a descriptor and recomputes its hash.
func ValidateWork(w Work) *apierr.Error { return validateWork(w) }

// UpsertWork stores or refreshes a work descriptor inside tx and returns its row id.
func UpsertWork(ctx context.Context, tx pgx.Tx, userID uuid.UUID, w Work) (int64, error) {
	wk, err := upsertWork(ctx, tx, userID, w)
	if err != nil {
		return 0, err
	}
	return wk.id, nil
}

func invalidResult(r string) string {
	if r != "" {
		return r
	}
	return string(lww.InvalidRecord)
}
