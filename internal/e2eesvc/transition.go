package e2eesvc

// Staged transition (docs/spec/e2ee.md section 10.3): every change of an account's encryption
// mode or epoch (except the reset) is prepared in a staging area and then replaces the old data in
// one transaction.
//
// Lock order (spec section 10.3.10, passkey.md section 13): users (FOR UPDATE) -> e2ee_transitions
// -> e2ee_transition_records / e2ee_transition_works -> sync_records -> sync_batches ->
// e2ee_handoffs -> work_disclosures -> works -> user_keyrings -> audit_log. The upload of staged
// records takes only the transition row, never the user row.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aluo96078/shinsou_sync_service/internal/apierr"
	"github.com/aluo96078/shinsou_sync_service/internal/auth"
	"github.com/aluo96078/shinsou_sync_service/internal/e2ee"
	"github.com/aluo96078/shinsou_sync_service/internal/settings"
	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

// workHashRe is the only text that can be a work hash; anything else is left out of the query that
// looks staged works up (it could hold a NUL and fail the whole batch) and is answered per record.
var workHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Transition states.
const (
	StateStaging   = "staging"
	StateCommitted = "committed"
	StateAborted   = "aborted"
	StateExpired   = "expired"
)

// Limits of a transition.
const (
	TransitionIdleTTL = 24 * time.Hour
	TransitionMaxAge  = 72 * time.Hour
	// TransitionRetention is how long a closed transition stays queryable.
	TransitionRetention = 30 * 24 * time.Hour

	MaxStagedRecordsPerRequest = 500
	MaxStagedWorksPerRequest   = 500
	// MaxStagedWorks caps the work descriptors staged for one transition.
	MaxStagedWorks = 100000
	// MaxStageBody is the body limit of a staging upload.
	MaxStageBody = 4 << 20
	// MaxStagedSample is the length of the sample of a transition_incomplete error.
	MaxStagedSample = 100
)

// Progress is the work left of a staging transition.
type Progress struct {
	SourceRecords  int   `json:"sourceRecords"`
	Staged         int   `json:"staged"`
	Omitted        int   `json:"omitted"`
	OmittedFields  int   `json:"omittedFields"`
	Pending        int   `json:"pending"`
	StagedBytes    int64 `json:"stagedBytes"`
	MaxStagedBytes int64 `json:"maxStagedBytes"`
}

// Transition is the transition object of the API (section 10.3.2).
type Transition struct {
	ID         uuid.UUID `json:"id"`
	State      string    `json:"state"`
	From       string    `json:"from"`
	To         string    `json:"to"`
	FromEpoch  int       `json:"fromEpoch"`
	Epoch      int       `json:"epoch"`
	DeviceID   uuid.UUID `json:"deviceId"`
	DeviceName string    `json:"deviceName"`
	CreatedAt  int64     `json:"createdAt"`
	ExpiresAt  int64     `json:"expiresAt"`
	ClosedAt   *int64    `json:"closedAt"`
	Progress   *Progress `json:"progress"`
	Result     *Result   `json:"result"`
}

// TransitionSummary is the `transition` member of GET /me/e2ee and of transition_in_progress.
type TransitionSummary struct {
	ID         uuid.UUID `json:"id"`
	To         string    `json:"to"`
	Epoch      int       `json:"epoch"`
	DeviceName string    `json:"deviceName"`
	Own        bool      `json:"own"`
	CreatedAt  int64     `json:"createdAt"`
	ExpiresAt  int64     `json:"expiresAt"`
}

func errTransitionClosed(state string) *apierr.Error {
	return apierr.New(http.StatusConflict, "transition_closed", "this transition is closed").With("state", state)
}

func errEpochConflict(epoch int) *apierr.Error {
	return apierr.New(http.StatusConflict, "epoch_conflict", "the account changed on another device; read it again").With("epoch", epoch)
}

func errTransitionNotFound() *apierr.Error { return apierr.NotFound("transition not found") }

// transitionRow is a row of e2ee_transitions with the creator's device name.
type transitionRow struct {
	pk, id, userID       uuid.UUID
	deviceID             uuid.UUID
	requestHash          []byte
	deviceName           string
	state, from, to      string
	fromEpoch            int
	keyring              []byte
	stagedCount          int
	omittedCount         int
	omittedFields        int
	stagedBytes          int64
	result               []byte
	createdAt, expiresAt time.Time
	closedAt             *time.Time
	overdue              bool // expires_at has passed, judged by the database clock when the row was read (after any lock wait)
}

const transitionCols = `t.pk, t.id, t.user_id, t.device_id, d.name, t.state, t.from_mode, t.to_mode, t.from_epoch, t.keyring,
	t.staged_count, t.omitted_count, t.omitted_fields, t.staged_bytes, t.result, t.created_at, t.expires_at, t.closed_at,
	t.expires_at <= clock_timestamp(), t.request_hash`

const transitionFrom = ` from e2ee_transitions t join devices d on d.id = t.device_id`

func scanTransition(row pgx.Row) (*transitionRow, error) {
	var t transitionRow
	err := row.Scan(&t.pk, &t.id, &t.userID, &t.deviceID, &t.deviceName, &t.state, &t.from, &t.to, &t.fromEpoch, &t.keyring,
		&t.stagedCount, &t.omittedCount, &t.omittedFields, &t.stagedBytes, &t.result, &t.createdAt, &t.expiresAt, &t.closedAt, &t.overdue, &t.requestHash)
	return &t, err
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// loadTransition reads the caller's transition. creatorOnly restricts it to the creating device;
// anything else is not found. forUpdate locks the row (the user row must be locked first when the
// transaction needs it).
func loadTransition(ctx context.Context, q rowQuerier, id uuid.UUID, p *auth.Principal, creatorOnly, forUpdate bool) (*transitionRow, error) {
	sql := `select ` + transitionCols + transitionFrom + ` where t.id = $1 and t.user_id = $2`
	args := []any{id, p.UserID}
	if creatorOnly {
		sql += ` and t.device_id = $3`
		args = append(args, p.DeviceID)
	}
	if forUpdate {
		sql += ` for update of t`
	}
	t, err := scanTransition(q.QueryRow(ctx, sql, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errTransitionNotFound()
	}
	if err != nil {
		return nil, err
	}
	if forUpdate {
		// now() is the start of the transaction and the select list may be evaluated before a lock
		// wait ends: judge the expiry again at the moment the lock is actually held.
		var now time.Time
		if err := q.QueryRow(ctx, `select clock_timestamp()`).Scan(&now); err != nil {
			return nil, err
		}
		t.overdue = !now.Before(t.expiresAt)
	}
	return t, nil
}

// effectiveState is what the API reports: a staging transition past its expiry is expired even
// before the job flipped it.
func (t *transitionRow) effectiveState() string {
	if t.state == StateStaging && t.overdue {
		return StateExpired
	}
	return t.state
}

func (s *Service) view(ctx context.Context, q rowQuerier, t *transitionRow) (*Transition, error) {
	out := &Transition{
		ID: t.id, State: t.effectiveState(), From: t.from, To: t.to, FromEpoch: t.fromEpoch, Epoch: t.fromEpoch + 1,
		DeviceID: t.deviceID, DeviceName: t.deviceName, CreatedAt: t.createdAt.UnixMilli(), ExpiresAt: t.expiresAt.UnixMilli(),
	}
	if t.closedAt != nil {
		ms := t.closedAt.UnixMilli()
		out.ClosedAt = &ms
	}
	if t.state == StateCommitted && t.result != nil {
		var r Result
		if err := json.Unmarshal(t.result, &r); err != nil {
			return nil, err
		}
		out.Result = &r
	}
	if out.State == StateStaging {
		pr, err := s.progress(ctx, q, t)
		if err != nil {
			return nil, err
		}
		out.Progress = pr
	}
	return out, nil
}

func (s *Service) progress(ctx context.Context, q rowQuerier, t *transitionRow) (*Progress, error) {
	pr := &Progress{Staged: t.stagedCount, Omitted: t.omittedCount, OmittedFields: t.omittedFields,
		StagedBytes: t.stagedBytes, MaxStagedBytes: s.stagingMax}
	err := q.QueryRow(ctx, `select count(*)::int,
			(count(*) filter (where not exists (select 1 from e2ee_transition_records s
				where s.transition_pk = $2 and s.source_kind = r.kind and s.source_key = r.key and s.source_seq = r.seq)))::int
		from sync_records r where r.user_id = $1`, t.userID, t.pk).Scan(&pr.SourceRecords, &pr.Pending)
	return pr, err
}

func summary(t *transitionRow, p *auth.Principal) *TransitionSummary {
	return &TransitionSummary{ID: t.id, To: t.to, Epoch: t.fromEpoch + 1, DeviceName: t.deviceName,
		Own: t.deviceID == p.DeviceID, CreatedAt: t.createdAt.UnixMilli(), ExpiresAt: t.expiresAt.UnixMilli()}
}

// activeSummary is the transition member of GET /me/e2ee: the user's live staging transition.
func (s *Service) activeSummary(ctx context.Context, q rowQuerier, p *auth.Principal) (*TransitionSummary, error) {
	t, err := scanTransition(q.QueryRow(ctx, `select `+transitionCols+transitionFrom+
		` where t.user_id = $1 and t.state = 'staging' and t.expires_at > now()`, p.UserID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return summary(t, p), nil
}

// --- start ---

// StartRequest is the body of POST /me/e2ee/transitions.
type StartRequest struct {
	ID        string          `json:"id"`
	To        string          `json:"to"`
	FromEpoch *int            `json:"fromEpoch"`
	Keyring   json.RawMessage `json:"keyring"`
}

// startHash is the immutable fingerprint of a start request: the device, the target, the epoch and
// the canonical keyring document. It is stored with the transition and is what a repeat of the
// start is compared with, so it keeps matching after the keyring draft lost a prf wrap to a deleted
// passkey. nil means the request cannot be fingerprinted (it is invalid), which matches nothing.
func startHash(userID, deviceID uuid.UUID, req StartRequest) []byte {
	if req.FromEpoch == nil || *req.FromEpoch < 0 {
		return nil
	}
	var canonical []byte
	switch {
	case req.To == None && nullJSON(req.Keyring):
	case req.To == E2EE || req.To == Blinded:
		if nullJSON(req.Keyring) {
			return nil
		}
		// The form only: whether the passkeys behind a prf wrap exist is checked by the first start.
		_, c, err := e2ee.CanonicalKeyring(req.Keyring, userID.String(), *req.FromEpoch+1, req.To, func(string) bool { return true })
		if err != nil {
			return nil
		}
		canonical = c
	default:
		return nil
	}
	h := sha256.New()
	fmt.Fprintf(h, "shx-transition-start/v1|%s|%s|%d|", deviceID, req.To, *req.FromEpoch)
	h.Write(canonical)
	return h.Sum(nil)
}

func (t *transitionRow) sameStart(hash []byte) bool {
	return hash != nil && bytes.Equal(t.requestHash, hash)
}

// policyIn is the effective instance policy read from the database inside tx, behind the shared
// policy advisory lock (settings.E2EEPolicyLockKey), so it cannot change until tx is over.
func (s *Service) policyIn(ctx context.Context, tx pgx.Tx) (Policy, error) {
	if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock_shared($1)`, settings.E2EEPolicyLockKey); err != nil {
		return Policy{}, err
	}
	return s.policyNow(ctx, tx)
}

// StartTransition creates a staging transition (POST /me/e2ee/transitions). created is false when
// the request repeated an earlier one and the existing transition is returned.
func (s *Service) StartTransition(ctx context.Context, p *auth.Principal, req StartRequest) (out *Transition, created bool, err error) {
	id, idErr := uuid.Parse(req.ID)
	hash := startHash(p.UserID, p.DeviceID, req)

	// A repeat of a start that already happened needs no new confirmation (section 10.3.3, step 1).
	if idErr == nil {
		t, err := loadTransition(ctx, s.pool, id, p, false, false)
		switch {
		case err == nil:
			if !t.sameStart(hash) {
				return nil, false, errIDConflict()
			}
			v, err := s.view(ctx, s.pool, t)
			return v, false, err
		case !isNotFound(err):
			return nil, false, err
		}
	}
	if err := s.auth.RequireRecentReauth(p); err != nil {
		return nil, false, err
	}
	switch {
	case idErr != nil:
		return nil, false, apierr.Validation("id must be a UUID")
	case req.To != None && req.To != E2EE && req.To != Blinded:
		return nil, false, apierr.Validation("to must be none, e2ee or e2ee_blinded")
	case req.FromEpoch == nil || *req.FromEpoch < 0:
		return nil, false, apierr.Validation("fromEpoch is required")
	case (req.To == None) != nullJSON(req.Keyring):
		return nil, false, apierr.Validation("a keyring is required unless to is none, and not allowed when it is")
	}
	// A fast refusal from the committed settings; the transaction below decides under the lock.
	if pol, err := s.policyNow(ctx, s.pool); err != nil {
		return nil, false, err
	} else if err := checkPolicy(pol, req.To); err != nil {
		return nil, false, err
	}

	var (
		replay  *transitionRow
		fresh   *transitionRow
		expired bool
	)
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		replay, fresh, expired = nil, nil, false
		pol, err := s.policyIn(ctx, tx)
		if err != nil {
			return err
		}
		caller, err := s.auth.LockCaller(ctx, tx, p, false)
		if err != nil {
			return err
		}
		var (
			mode  string
			epoch int
		)
		if err := tx.QueryRow(ctx, `select encryption, sync_epoch from users where id = $1`, p.UserID).Scan(&mode, &epoch); err != nil {
			return err
		}
		// The same start may have won the lock first. A repeat is answered before the confirmation
		// is looked at: it reveals nothing new, and the wait for the lock may have outlived it.
		if t, err := loadTransition(ctx, tx, id, p, false, false); err == nil {
			if !t.sameStart(hash) {
				return errIDConflict()
			}
			replay = t
			return nil
		} else if !isNotFound(err) {
			return err
		}
		if err := s.auth.RequireFreshReauth(caller); err != nil {
			return err
		}
		if err := checkPolicy(pol, req.To); err != nil {
			return err
		}
		if *req.FromEpoch != epoch {
			return errEpochConflict(epoch)
		}
		if mode == None && req.To == None {
			return errNotEnabled()
		}
		// At most one staging transition. One past its expiry is closed on the spot (the job
		// would do the same; it also deletes the staged data).
		cur, err := scanTransition(tx.QueryRow(ctx, `select `+transitionCols+transitionFrom+
			` where t.user_id = $1 and t.state = 'staging' for update of t`, p.UserID))
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return err
		case cur.overdue:
			if _, err := tx.Exec(ctx, `update e2ee_transitions set state = 'expired', closed_at = now(), updated_at = now() where pk = $1`, cur.pk); err != nil {
				return err
			}
			if err := audit(ctx, tx, p.UserID, "e2ee.transition_expire", map[string]any{"id": cur.id}); err != nil {
				return err
			}
			expired = true
		default:
			return apierr.New(http.StatusConflict, "transition_in_progress", "another transition is already in progress; abort it first").
				With("transition", summary(cur, p))
		}
		var canonical []byte
		if req.To != None {
			prf, err := prfChecker(ctx, tx, p.UserID)
			if err != nil {
				return err
			}
			if _, canonical, err = e2ee.CanonicalKeyring(req.Keyring, p.UserID.String(), epoch+1, req.To, prf); err != nil {
				return errInvalidKeyring(err)
			}
		}
		_, err = tx.Exec(ctx, `insert into e2ee_transitions (id, user_id, device_id, state, from_mode, to_mode, from_epoch, keyring, request_hash, expires_at)
			values ($1, $2, $3, 'staging', $4, $5, $6, $7::jsonb, $8, clock_timestamp() + make_interval(secs => $9))`,
			id, p.UserID, p.DeviceID, mode, req.To, epoch, canonical, hash, TransitionIdleTTL.Seconds())
		if err != nil {
			return err
		}
		if err := audit(ctx, tx, p.UserID, "e2ee.transition_start", map[string]any{"id": id, "from": mode, "to": req.To, "fromEpoch": epoch, "epoch": epoch + 1}); err != nil {
			return err
		}
		fresh, err = loadTransition(ctx, tx, id, p, false, false)
		return err
	})
	if err != nil {
		return nil, false, err
	}
	if replay != nil {
		v, err := s.view(ctx, s.pool, replay)
		return v, false, err
	}
	if expired {
		s.hub.PublishEvent(p.UserID, `{"event":"e2ee_transition_closed"}`)
	}
	s.hub.PublishEvent(p.UserID, `{"event":"e2ee_transition_pending"}`)
	v, err := s.view(ctx, s.pool, fresh)
	return v, true, err
}

func errIDConflict() *apierr.Error {
	return apierr.New(http.StatusConflict, "transition_id_conflict", "a transition with this id exists with different content")
}

func isNotFound(err error) bool {
	e, ok := apierr.As(err)
	return ok && e.Status == http.StatusNotFound
}

// --- read ---

// GetTransition returns a transition of the caller's account (any device may ask).
func (s *Service) GetTransition(ctx context.Context, p *auth.Principal, id uuid.UUID) (*Transition, error) {
	t, err := loadTransition(ctx, s.pool, id, p, false, false)
	if err != nil {
		return nil, err
	}
	return s.view(ctx, s.pool, t)
}

// SourcePage is the body of GET /me/e2ee/transitions/{id}/source.
type SourcePage struct {
	Records   []syncsvc.SyncRecord `json:"records"`
	NextAfter int64                `json:"nextAfter"`
	HasMore   bool                 `json:"hasMore"`
}

// TransitionSource lists the source records of a staging transition (creator device only). The
// authorisation, the transition's state, the account's epoch and the page itself are read in one
// REPEATABLE READ snapshot, so a commit or a reset cannot slip in between them: the page is either
// the old epoch's data of a still-open transition or an error, never new-epoch data or an empty page.
func (s *Service) TransitionSource(ctx context.Context, p *auth.Principal, id uuid.UUID, after int64, limit int, pendingOnly bool) (*SourcePage, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := sessionValid(ctx, tx, p); err != nil {
		return nil, err
	}
	t, err := loadTransition(ctx, tx, id, p, true, false)
	if err != nil {
		return nil, err
	}
	if st := t.effectiveState(); st != StateStaging {
		return nil, errTransitionClosed(st)
	}
	var (
		mode  string
		epoch int
	)
	if err := tx.QueryRow(ctx, `select encryption, sync_epoch from users where id = $1`, p.UserID).Scan(&mode, &epoch); err != nil {
		return nil, err
	}
	if mode != t.from || epoch != t.fromEpoch {
		return nil, errEpochConflict(epoch)
	}
	recs, more, err := s.sync.SourceRecords(ctx, tx, p.UserID, t.pk, after, limit, pendingOnly)
	if err != nil {
		return nil, err
	}
	page := &SourcePage{Records: recs, NextAfter: after, HasMore: more}
	if n := len(recs); n > 0 {
		page.NextAfter = recs[n-1].Seq
	}
	return page, nil
}

// sessionValid checks, without locking, that the caller's session is still the live one of an
// active account (for reads).
func sessionValid(ctx context.Context, q rowQuerier, p *auth.Principal) error {
	var (
		revoked *time.Time
		session uuid.UUID
		status  string
	)
	err := q.QueryRow(ctx, `select d.revoked_at, d.session_id, u.status from devices d join users u on u.id = d.user_id
		where d.id = $1 and d.user_id = $2`, p.DeviceID, p.UserID).Scan(&revoked, &session, &status)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (revoked != nil || session != p.SessionID || status != "active")) {
		return apierr.Unauthorized("this session has ended")
	}
	return err
}

// --- upload ---

// StageResult is the outcome of one staged record.
type StageResult struct {
	Kind      string `json:"kind"`
	SourceKey string `json:"sourceKey"`
	Result    string `json:"result"`
}

// StageResponse is the body returned by POST /me/e2ee/transitions/{id}/records.
type StageResponse struct {
	Results  []StageResult `json:"results"`
	Progress *Progress     `json:"progress"`
}

// stagedMeta is what the bookkeeping needs to know about the stored row of one source.
type stagedMeta struct {
	present bool
	omit    bool
	key     string
	bytes   int
	fields  int // omitted fields
}

// StageRecords validates and stores a batch of staged records (creator device only).
func (s *Service) StageRecords(ctx context.Context, p *auth.Principal, id uuid.UUID, req syncsvc.StageRequest) (*StageResponse, error) {
	if len(req.Records) > MaxStagedRecordsPerRequest || len(req.Works) > MaxStagedWorksPerRequest {
		return nil, apierr.New(http.StatusRequestEntityTooLarge, "payload_too_large", "at most 500 records and 500 works per request")
	}
	works := make(map[string]syncsvc.Work, len(req.Works))
	for _, w := range req.Works {
		if e := syncsvc.ValidateWork(w); e != nil {
			return nil, e
		}
		works[w.Hash] = w
	}
	var resp *StageResponse
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// The caller's device row first (FOR SHARE, so a revocation of this session waits for us and
		// we see one that already happened), then only the transition row: the upload never takes
		// the user row. Lock order: devices before e2ee_transitions.
		if err := s.auth.LockCallerDevice(ctx, tx, p); err != nil {
			return err
		}
		t, err := loadTransition(ctx, tx, id, p, true, true)
		if err != nil {
			return err
		}
		if st := t.effectiveState(); st != StateStaging {
			return errTransitionClosed(st)
		}
		var (
			mode  string
			epoch int
		)
		if err := tx.QueryRow(ctx, `select encryption, sync_epoch from users where id = $1`, p.UserID).Scan(&mode, &epoch); err != nil {
			return err
		}
		if mode != t.from || epoch != t.fromEpoch {
			return errEpochConflict(epoch)
		}
		switch {
		case t.to == Blinded && len(works) > 0:
			return apierr.New(http.StatusUnprocessableEntity, "e2ee_key", "a transition to a blinded account must not upload works")
		case t.from != Blinded && len(works) > 0:
			return apierr.Validation("works are only used when leaving a blinded account")
		}
		resp, err = s.stage(ctx, tx, p, t, works, req.Records)
		return err
	})
	return resp, err
}

func (s *Service) stage(ctx context.Context, tx pgx.Tx, p *auth.Principal, t *transitionRow, works map[string]syncsvc.Work, records []syncsvc.StagedRecord) (*StageResponse, error) {
	// Work descriptors a record may use: the ones of this request (reqWorks, which this call also
	// stores) and the ones staged before.
	reqWorks := works
	works = make(map[string]syncsvc.Work, len(reqWorks))
	for h, w := range reqWorks {
		works[h] = w
	}
	if t.from == Blinded && t.to != Blinded {
		want := map[string]bool{}
		for _, r := range records {
			if r.Work != "" {
				want[r.Work] = true
			}
			want[r.Key] = true
		}
		var missing []string
		for h := range want {
			if _, ok := works[h]; !ok && workHashRe.MatchString(h) {
				missing = append(missing, h)
			}
		}
		if len(missing) > 0 {
			rows, err := tx.Query(ctx, `select descriptor from e2ee_transition_works where transition_pk = $1 and hash = any($2)`, t.pk, missing)
			if err != nil {
				return nil, err
			}
			descs, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
			if err != nil {
				return nil, err
			}
			for _, raw := range descs {
				var w syncsvc.Work
				if err := json.Unmarshal(raw, &w); err != nil {
					return nil, err
				}
				works[w.Hash] = w
			}
		}
	}

	// The sources, the rows already staged for them, and the rows that hold the new keys.
	keys := make([]syncsvc.SourceKey, 0, len(records))
	srcKinds, srcKeys, newKinds, newKeys := []string{}, []string{}, []string{}, []string{}
	for _, r := range records {
		// A source whose key the database cannot hold (NUL, bad UTF-8) is source_missing, and a new
		// key it cannot hold is refused by the key checks; neither goes into a query parameter, where
		// it would fail the whole batch with a database error.
		if syncsvc.Storable(r.Source.Kind) && syncsvc.Storable(r.Source.Key) {
			keys = append(keys, syncsvc.SourceKey{Kind: r.Source.Kind, Key: r.Source.Key})
			srcKinds, srcKeys = append(srcKinds, r.Source.Kind), append(srcKeys, r.Source.Key)
			if !r.Omit && syncsvc.Storable(r.Key) {
				newKinds, newKeys = append(newKinds, r.Source.Kind), append(newKeys, r.Key)
			}
		}
	}
	sources, err := syncsvc.LoadSources(ctx, tx, p.UserID, keys)
	if err != nil {
		return nil, err
	}
	cur := map[syncsvc.SourceKey]*stagedMeta{}
	rows, err := tx.Query(ctx, `select s.source_kind, s.source_key, s.omit, coalesce(s.key, ''), s.bytes, cardinality(s.omitted_fields)
		from e2ee_transition_records s
		join unnest($2::text[], $3::text[]) as q(kind, key) on q.kind = s.source_kind and q.key = s.source_key
		where s.transition_pk = $1`, t.pk, srcKinds, srcKeys)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var (
			k syncsvc.SourceKey
			m stagedMeta
		)
		if err := rows.Scan(&k.Kind, &k.Key, &m.omit, &m.key, &m.bytes, &m.fields); err != nil {
			rows.Close()
			return nil, err
		}
		m.present = true
		cur[k] = &m
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	owner := map[syncsvc.SourceKey]string{} // (kind, new key) -> source key that holds it
	rows, err = tx.Query(ctx, `select s.source_kind, s.key, s.source_key from e2ee_transition_records s
		join unnest($2::text[], $3::text[]) as q(kind, key) on q.kind = s.source_kind and q.key = s.key
		where s.transition_pk = $1 and not s.omit`, t.pk, newKinds, newKeys)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var kind, key, src string
		if err := rows.Scan(&kind, &key, &src); err != nil {
			rows.Close()
			return nil, err
		}
		owner[syncsvc.SourceKey{Kind: kind, Key: key}] = src
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	sc := syncsvc.StageContext{From: t.from, To: t.to, ToEpoch: t.fromEpoch + 1, NowMs: s.now().UnixMilli(), Works: works}
	var (
		results     = make([]StageResult, len(records))
		batch       = &pgx.Batch{}
		dStaged     int
		dOmitted    int
		dOmitFields int
		dBytes      int64
		anySuccess  bool
	)
	for i, rec := range records {
		sk := syncsvc.SourceKey{Kind: rec.Source.Kind, Key: rec.Source.Key}
		res := StageResult{Kind: rec.Source.Kind, SourceKey: rec.Source.Key}
		var srcState *syncsvc.SourceState
		if st, ok := sources[sk]; ok {
			srcState = &st
		}
		outcome, staged := syncsvc.ValidateStaged(sc, rec, srcState)
		old := cur[sk]
		if old == nil {
			old = &stagedMeta{}
		}
		if outcome == syncsvc.StageStaged {
			nk := syncsvc.SourceKey{Kind: rec.Source.Kind, Key: staged.Key}
			if holder, taken := owner[nk]; taken && holder != rec.Source.Key {
				outcome = syncsvc.StageKeyConflict
			}
		}
		res.Result = outcome
		results[i] = res
		if outcome != syncsvc.StageStaged && outcome != syncsvc.StageOmitted {
			continue
		}
		anySuccess = true
		// Bookkeeping: remove what the old row contributed, add the new one.
		if old.present {
			if old.omit {
				dOmitted--
			} else {
				dStaged--
				dOmitFields -= old.fields
				dBytes -= int64(old.bytes)
				delete(owner, syncsvc.SourceKey{Kind: rec.Source.Kind, Key: old.key})
			}
		}
		nm := &stagedMeta{present: true, omit: staged.Omit}
		if staged.Omit {
			dOmitted++
			batch.Queue(`insert into e2ee_transition_records (transition_pk, source_kind, source_key, source_seq, omit, staged_at)
				values ($1, $2, $3, $4, true, now())
				on conflict (transition_pk, source_kind, source_key) do update set source_seq = excluded.source_seq, omit = true,
					key = null, work_hash = null, unit_remote_id = null, fields = null, clocks = null, deleted = null, cleared = null,
					omitted_fields = '{}', bytes = 0, staged_at = now()`,
				t.pk, rec.Source.Kind, rec.Source.Key, rec.Source.Seq)
		} else {
			dStaged++
			dOmitFields += len(staged.OmitFields)
			dBytes += int64(staged.Bytes)
			nm.key, nm.bytes, nm.fields = staged.Key, staged.Bytes, len(staged.OmitFields)
			owner[syncsvc.SourceKey{Kind: rec.Source.Kind, Key: staged.Key}] = rec.Source.Key
			var cleared, workHash any
			if staged.Cleared != "" {
				cleared = staged.Cleared
			}
			if staged.WorkHash != "" {
				workHash = staged.WorkHash
			}
			omitFields := staged.OmitFields
			if omitFields == nil {
				omitFields = []string{}
			}
			batch.Queue(`insert into e2ee_transition_records (transition_pk, source_kind, source_key, source_seq, omit, key, work_hash,
					unit_remote_id, fields, clocks, deleted, cleared, omitted_fields, bytes, staged_at)
				values ($1, $2, $3, $4, false, $5, $6, $7, $8::jsonb, $9::jsonb, $10::jsonb, $11, $12, $13, now())
				on conflict (transition_pk, source_kind, source_key) do update set source_seq = excluded.source_seq, omit = false,
					key = excluded.key, work_hash = excluded.work_hash, unit_remote_id = excluded.unit_remote_id,
					fields = excluded.fields, clocks = excluded.clocks, deleted = excluded.deleted, cleared = excluded.cleared,
					omitted_fields = excluded.omitted_fields, bytes = excluded.bytes, staged_at = now()`,
				t.pk, rec.Source.Kind, rec.Source.Key, rec.Source.Seq, staged.Key, workHash, staged.UnitRemoteID,
				staged.FieldsJSON, staged.ClocksJSON, staged.DeletedJSON, cleared, omitFields, staged.Bytes)
		}
		cur[sk] = nm
	}
	// Every work descriptor of the request is kept for the records of this and later requests. They
	// count toward the staged bytes (an overwrite by the difference) and are capped in number, so
	// the staging area cannot grow through works alone.
	type stored struct {
		hash string
		raw  []byte
	}
	var toStore []stored
	if len(reqWorks) > 0 {
		hashes := make([]string, 0, len(reqWorks))
		for h := range reqWorks {
			hashes = append(hashes, h)
		}
		sort.Strings(hashes)
		rows, err := tx.Query(ctx, `select hash, bytes from e2ee_transition_works where transition_pk = $1 and hash = any($2)`, t.pk, hashes)
		if err != nil {
			return nil, err
		}
		oldBytes := map[string]int{}
		for rows.Next() {
			var (
				h string
				n int
			)
			if err := rows.Scan(&h, &n); err != nil {
				rows.Close()
				return nil, err
			}
			oldBytes[h] = n
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		var have int
		if err := tx.QueryRow(ctx, `select count(*)::int from e2ee_transition_works where transition_pk = $1`, t.pk).Scan(&have); err != nil {
			return nil, err
		}
		if have+len(hashes)-len(oldBytes) > MaxStagedWorks {
			return nil, apierr.New(http.StatusRequestEntityTooLarge, "staging_quota", "too many work descriptors staged for this transition").
				With("stagedBytes", t.stagedBytes).With("maxStagedBytes", s.stagingMax)
		}
		for _, h := range hashes {
			raw, err := json.Marshal(reqWorks[h])
			if err != nil {
				return nil, err
			}
			dBytes += int64(len(raw)) - int64(oldBytes[h])
			toStore = append(toStore, stored{h, raw})
		}
	}
	// One decision for the whole request, on the final total: the records' growth and the works'
	// growth or shrinkage are added up first (a request that shrinks a descriptor while adding a
	// record is judged by what it leaves, not by its records alone). A request that does not grow
	// the staging area is never refused for its size.
	if total := t.stagedBytes + dBytes; total > s.stagingMax && dBytes > 0 {
		return nil, apierr.New(http.StatusRequestEntityTooLarge, "staging_quota", "the staging area of this transition is full").
			With("stagedBytes", t.stagedBytes).With("maxStagedBytes", s.stagingMax)
	}
	if batch.Len() > 0 {
		br := tx.SendBatch(ctx, batch)
		for range batch.Len() {
			if _, err := br.Exec(); err != nil {
				_ = br.Close()
				return nil, err
			}
		}
		if err := br.Close(); err != nil {
			return nil, err
		}
	}
	for _, w := range toStore {
		if _, err := tx.Exec(ctx, `insert into e2ee_transition_works (transition_pk, hash, descriptor, bytes) values ($1, $2, $3::jsonb, $4)
			on conflict (transition_pk, hash) do update set descriptor = excluded.descriptor, bytes = excluded.bytes`,
			t.pk, w.hash, w.raw, len(w.raw)); err != nil {
			return nil, err
		}
	}
	if anySuccess || dBytes != 0 {
		err := tx.QueryRow(ctx, `update e2ee_transitions set staged_count = staged_count + $2, omitted_count = omitted_count + $3,
				omitted_fields = omitted_fields + $4, staged_bytes = staged_bytes + $5, updated_at = now(),
				expires_at = case when $8 then least(clock_timestamp() + make_interval(secs => $6), created_at + make_interval(secs => $7)) else expires_at end
			where pk = $1 returning staged_count, omitted_count, omitted_fields, staged_bytes, expires_at`,
			t.pk, dStaged, dOmitted, dOmitFields, dBytes, TransitionIdleTTL.Seconds(), TransitionMaxAge.Seconds(), anySuccess).
			Scan(&t.stagedCount, &t.omittedCount, &t.omittedFields, &t.stagedBytes, &t.expiresAt)
		if err != nil {
			return nil, err
		}
	}
	pr, err := s.progress(ctx, tx, t)
	if err != nil {
		return nil, err
	}
	return &StageResponse{Results: results, Progress: pr}, nil
}

// --- commit ---

// CommitRequest is the body of POST /me/e2ee/transitions/{id}/commit.
type CommitRequest struct {
	Omitted       *int `json:"omitted"`
	OmittedFields *int `json:"omittedFields"`
}

// CommitTransition replaces the account's data with the staged records (creator device only).
func (s *Service) CommitTransition(ctx context.Context, p *auth.Principal, id uuid.UUID, req CommitRequest) (*Result, error) {
	if req.Omitted == nil || *req.Omitted < 0 || req.OmittedFields == nil || *req.OmittedFields < 0 {
		return nil, apierr.Validation("omitted and omittedFields are required (>= 0)")
	}
	var (
		res    Result
		newSeq int64
		fresh  bool // this call committed it (not a replay)
	)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		fresh = false
		// The policy lock first (shared), then the user row: the policy is read from the database
		// behind that lock, so an administrator's change either committed before this transaction
		// looks or waits until it is over.
		pol, err := s.policyIn(ctx, tx)
		if err != nil {
			return err
		}
		// No reauth here: the start verified it, and the completeness check below guarantees the
		// commit loses nothing. LockCaller still re-checks the session under the user lock.
		if _, err := s.auth.LockCaller(ctx, tx, p, false); err != nil {
			return err
		}
		t, err := loadTransition(ctx, tx, id, p, true, true)
		if err != nil {
			return err
		}
		if t.state == StateCommitted {
			return json.Unmarshal(t.result, &res)
		}
		if st := t.effectiveState(); st != StateStaging {
			return errTransitionClosed(st)
		}
		var (
			mode  string
			epoch int
			seq   int64
		)
		if err := tx.QueryRow(ctx, `select encryption, sync_epoch, sync_seq from users where id = $1`, p.UserID).Scan(&mode, &epoch, &seq); err != nil {
			return err
		}
		if mode != t.from || epoch != t.fromEpoch {
			return errEpochConflict(epoch)
		}
		if err := checkPolicy(pol, t.to); err != nil {
			return err
		}
		if err := s.checkComplete(ctx, tx, p.UserID, t, seq, req); err != nil {
			return err
		}
		var canonical []byte
		if t.to != None {
			prf, err := prfChecker(ctx, tx, p.UserID)
			if err != nil {
				return err
			}
			if _, canonical, err = e2ee.CanonicalKeyring(t.keyring, p.UserID.String(), t.fromEpoch+1, t.to, prf); err != nil {
				return errInvalidKeyring(err)
			}
		}
		n, err := s.applyCommit(ctx, tx, p, t, seq, canonical, &res)
		if err != nil {
			return err
		}
		newSeq, fresh = res.Seq, true
		return audit(ctx, tx, p.UserID, "e2ee.transition", map[string]any{"from": t.from, "to": t.to, "fromEpoch": t.fromEpoch,
			"epoch": t.fromEpoch + 1, "records": n, "omitted": *req.Omitted, "omittedFields": *req.OmittedFields})
	})
	if err != nil {
		return nil, err
	}
	if fresh {
		s.hub.Publish(p.UserID, newSeq)
		s.hub.PublishEvent(p.UserID, `{"event":"e2ee_transition","epoch":`+strconv.Itoa(res.Epoch)+`,"reset":false}`)
	}
	return &res, nil
}

// checkComplete is steps 7 and 8 of the commit: every source record has a staged record made from
// its current seq, and the user confirmed the omitted counts. Staged records whose source is gone
// are dropped.
func (s *Service) checkComplete(ctx context.Context, tx pgx.Tx, userID uuid.UUID, t *transitionRow, seq int64, req CommitRequest) error {
	if _, err := tx.Exec(ctx, `delete from e2ee_transition_records s where s.transition_pk = $1
		and not exists (select 1 from sync_records r where r.user_id = $2 and r.kind = s.source_kind and r.key = s.source_key)`, t.pk, userID); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `select r.kind, r.key, r.seq, s.source_seq is null
		from sync_records r left join e2ee_transition_records s
			on s.transition_pk = $2 and s.source_kind = r.kind and s.source_key = r.key
		where r.user_id = $1 and (s.source_seq is null or s.source_seq <> r.seq) order by r.seq`, userID, t.pk)
	if err != nil {
		return err
	}
	defer rows.Close()
	type sample struct {
		Kind string `json:"kind"`
		Key  string `json:"key"`
		Seq  int64  `json:"seq"`
	}
	var missing, stale int
	samples := []sample{}
	for rows.Next() {
		var (
			sm  sample
			mis bool
		)
		if err := rows.Scan(&sm.Kind, &sm.Key, &sm.Seq, &mis); err != nil {
			return err
		}
		if mis {
			missing++
		} else {
			stale++
		}
		if len(samples) < MaxStagedSample {
			samples = append(samples, sm)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	if missing+stale > 0 {
		return apierr.New(http.StatusConflict, "transition_incomplete", "the staged records do not cover the account's records; stage the pending ones and commit again").
			With("missing", missing).With("stale", stale).With("seq", seq).With("sample", samples)
	}
	var omitted, omittedFields int
	if err := tx.QueryRow(ctx, `select (count(*) filter (where omit))::int, coalesce(sum(cardinality(omitted_fields)), 0)::int
		from e2ee_transition_records where transition_pk = $1`, t.pk).Scan(&omitted, &omittedFields); err != nil {
		return err
	}
	if omitted != *req.Omitted || omittedFields != *req.OmittedFields {
		return apierr.New(http.StatusConflict, "omitted_mismatch", "the omitted counts do not match what is staged").
			With("omitted", omitted).With("omittedFields", omittedFields)
	}
	return nil
}

// applyCommit replaces the user's records, moves the epoch and the keyring, and closes the
// transition. It returns the number of records written. The user row is already locked.
func (s *Service) applyCommit(ctx context.Context, tx pgx.Tx, p *auth.Principal, t *transitionRow, seq int64, keyring []byte, res *Result) (int64, error) {
	// The new records, in the order of their sources, in a temp table: the old ones are deleted
	// and the new ones inserted without depending on the order of the two inside one statement.
	if _, err := tx.Exec(ctx, `create temp table e2ee_commit_new (
			kind text not null, key text not null, work_id bigint, work_hash text, unit_remote_id text,
			fields jsonb not null, clocks jsonb not null, deleted jsonb, cleared text, updated_at timestamptz not null,
			source_seq bigint not null) on commit drop`); err != nil {
		return 0, err
	}
	// work_id and unit_remote_id: kept between the non-blinded modes, empty for a blinded account,
	// and taken from the staged works when leaving a blinded one.
	keepWork, staged := t.from != Blinded && t.to != Blinded, t.from == Blinded && t.to != Blinded
	if _, err := tx.Exec(ctx, `insert into e2ee_commit_new (kind, key, work_id, work_hash, unit_remote_id, fields, clocks, deleted, cleared, updated_at, source_seq)
		select s.source_kind, s.key,
			case when $3 then r.work_id end,
			case when $4 then case when s.source_kind = 'unit' then s.work_hash
				when s.source_kind in ('library', 'progress', 'history') and s.key ~ '^[0-9a-f]{64}$' then s.key end end,
			case when $3 then r.unit_remote_id when $4 then s.unit_remote_id end,
			s.fields, s.clocks, s.deleted, s.cleared, r.updated_at, r.seq
		from e2ee_transition_records s
		join sync_records r on r.user_id = $1 and r.kind = s.source_kind and r.key = s.source_key
		where s.transition_pk = $2 and not s.omit`, p.UserID, t.pk, keepWork, staged); err != nil {
		return 0, err
	}
	var descriptors map[string]syncsvc.Work
	if staged {
		// Only the descriptors some new record refers to: the rest is never loaded.
		rows, err := tx.Query(ctx, `select w.descriptor from e2ee_transition_works w where w.transition_pk = $1
			and w.hash in (select work_hash from e2ee_commit_new where work_hash is not null)`, t.pk)
		if err != nil {
			return 0, err
		}
		raws, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		if err != nil {
			return 0, err
		}
		descriptors = make(map[string]syncsvc.Work, len(raws))
		for _, raw := range raws {
			var w syncsvc.Work
			if err := json.Unmarshal(raw, &w); err != nil {
				return 0, err
			}
			descriptors[w.Hash] = w
		}
	}
	if _, err := tx.Exec(ctx, `delete from e2ee_transition_records where transition_pk = $1`, t.pk); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `delete from e2ee_transition_works where transition_pk = $1`, t.pk); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `delete from sync_records where user_id = $1`, p.UserID); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `delete from sync_batches where user_id = $1`, p.UserID); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `delete from e2ee_handoffs where user_id = $1`, p.UserID); err != nil {
		return 0, err
	}
	if t.to != Blinded {
		if _, err := tx.Exec(ctx, `delete from work_disclosures where user_id = $1`, p.UserID); err != nil {
			return 0, err
		}
	}
	if staged {
		rows, err := tx.Query(ctx, `select distinct work_hash from e2ee_commit_new where work_hash is not null order by 1`)
		if err != nil {
			return 0, err
		}
		hashes, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return 0, err
		}
		for _, h := range hashes {
			w, ok := descriptors[h]
			if !ok {
				return 0, errors.New("e2eesvc: a staged record refers to a work that was not staged")
			}
			if _, err := syncsvc.UpsertWork(ctx, tx, p.UserID, w); err != nil {
				return 0, err
			}
		}
	}
	tag, err := tx.Exec(ctx, `insert into sync_records (user_id, kind, key, work_id, unit_remote_id, fields, clocks, deleted, cleared, seq, updated_at)
		select $1, n.kind, n.key, coalesce(n.work_id, w.id), n.unit_remote_id, n.fields, n.clocks, n.deleted, n.cleared,
			$2 + row_number() over (order by n.source_seq), n.updated_at
		from e2ee_commit_new n left join works w on w.hash = n.work_hash`, p.UserID, seq)
	if err != nil {
		return 0, err
	}
	n := tag.RowsAffected()
	next := t.fromEpoch + 1
	newSeq := seq + max(n, 1)
	// Every cursor at or below the old sync_seq is below the new floor: the other devices get 410.
	if _, err := tx.Exec(ctx, `update users set encryption = $2, sync_epoch = $3, sync_seq = $4, sync_floor_seq = $5 where id = $1`,
		p.UserID, t.to, next, newSeq, seq+1); err != nil {
		return 0, err
	}
	*res = Result{Encryption: t.to, Epoch: next, Seq: newSeq}
	if err := tx.QueryRow(ctx, `select last_reset_epoch from users where id = $1`, p.UserID).Scan(&res.LastResetEpoch); err != nil {
		return 0, err
	}
	if t.to == None {
		if _, err := tx.Exec(ctx, `delete from user_keyrings where user_id = $1`, p.UserID); err != nil {
			return 0, err
		}
	} else {
		err := tx.QueryRow(ctx, `insert into user_keyrings (user_id, version, epoch, body, updated_by_device)
			values ($1, 1, $2, $3::jsonb, $4)
			on conflict (user_id) do update set version = user_keyrings.version + 1, epoch = excluded.epoch,
				body = excluded.body, updated_at = now(), updated_by_device = excluded.updated_by_device
			returning version`, p.UserID, next, keyring, p.DeviceID).Scan(&res.KeyringVersion)
		if err != nil {
			return 0, err
		}
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return 0, err
	}
	_, err = tx.Exec(ctx, `update e2ee_transitions set state = 'committed', result = $2::jsonb, closed_at = now(), updated_at = now() where pk = $1`, t.pk, raw)
	return n, err
}

// --- abort ---

// AbortTransition closes a transition without effect on the account's data (DELETE
// /me/e2ee/transitions/{id}). Any device of the account may abort, without a confirmation.
func (s *Service) AbortTransition(ctx context.Context, p *auth.Principal, id uuid.UUID) error {
	var closed bool
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		closed = false
		if _, err := s.auth.LockCaller(ctx, tx, p, false); err != nil {
			return err
		}
		t, err := loadTransition(ctx, tx, id, p, false, true)
		if err != nil {
			return err
		}
		final, action := StateAborted, "e2ee.transition_abort"
		switch t.state {
		case StateAborted, StateExpired:
			return nil
		case StateCommitted:
			return errTransitionClosed(StateCommitted)
		}
		if t.overdue {
			// Past its expiry (judged now that the lock is held): it ends as expired, the same
			// state GET reports for it, not as aborted.
			final, action = StateExpired, "e2ee.transition_expire"
		}
		if _, err := tx.Exec(ctx, `delete from e2ee_transition_records where transition_pk = $1`, t.pk); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from e2ee_transition_works where transition_pk = $1`, t.pk); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update e2ee_transitions set state = $2, closed_at = now(), updated_at = now(),
			staged_count = 0, omitted_count = 0, omitted_fields = 0, staged_bytes = 0 where pk = $1`, t.pk, final); err != nil {
			return err
		}
		closed = true
		return audit(ctx, tx, p.UserID, action, map[string]any{"id": id, "to": t.to, "fromEpoch": t.fromEpoch})
	})
	if err == nil && closed {
		s.hub.PublishEvent(p.UserID, `{"event":"e2ee_transition_closed"}`)
	}
	return err
}

// --- keyring draft ---

// stripPRFWrap removes the prf wrap of a deleted credential from a keyring document. changed is
// false when it held no such wrap.
func stripPRFWrap(body []byte, credentialID []byte) (out []byte, changed bool, err error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, false, err
	}
	var wraps []json.RawMessage
	if err := json.Unmarshal(doc["wraps"], &wraps); err != nil {
		return nil, false, err
	}
	target := e2ee.B64u(credentialID)
	kept := make([]json.RawMessage, 0, len(wraps))
	for _, raw := range wraps {
		var w struct{ Type, ID string }
		if err := json.Unmarshal(raw, &w); err != nil {
			return nil, false, err
		}
		if w.Type == e2ee.WrapPRF && w.ID == target {
			continue
		}
		kept = append(kept, raw)
	}
	if len(kept) == len(wraps) {
		return body, false, nil
	}
	if doc["wraps"], err = marshalNoEscape(kept); err != nil {
		return nil, false, err
	}
	out, err = marshalNoEscape(doc)
	return out, true, err
}

// stripTransitionDraft removes the prf wrap of a deleted passkey from the keyring draft of the
// user's staging transition. The draft keeps its recovery wrap, so it stays valid. The caller
// already holds the user row lock.
func stripTransitionDraft(ctx context.Context, tx pgx.Tx, userID uuid.UUID, credentialID []byte) error {
	var (
		pk   uuid.UUID
		body []byte
	)
	err := tx.QueryRow(ctx, `select pk, keyring from e2ee_transitions where user_id = $1 and state = 'staging' and keyring is not null for update`, userID).Scan(&pk, &body)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	out, changed, err := stripPRFWrap(body, credentialID)
	if err != nil || !changed {
		return err
	}
	_, err = tx.Exec(ctx, `update e2ee_transitions set keyring = $2::jsonb, updated_at = now() where pk = $1`, pk, bytes.TrimSpace(out))
	return err
}

// marshalNoEscape is compact JSON without HTML escaping, the keyring's authoritative encoding.
func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
