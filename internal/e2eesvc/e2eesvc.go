// Package e2eesvc is the server side of end-to-end encryption (docs/spec/e2ee.md): the account's
// encryption state, its keyring, mode transitions, the device hand-off mailbox and the
// disclosures of a blinded account.
//
// The server never sees a key or a plaintext. It stores the keyring as an opaque document that
// passes the structure checks of e2ee.ValidateKeyring, and it changes the mode only through a
// staged transition that replaces the synced data in one transaction (transition.go).
package e2eesvc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aluo96078/shinsou_sync_service/internal/apierr"
	"github.com/aluo96078/shinsou_sync_service/internal/auth"
	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/e2ee"
	"github.com/aluo96078/shinsou_sync_service/internal/notify"
	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

// Encryption modes of an account.
const (
	None    = "none"
	E2EE    = "e2ee"
	Blinded = "e2ee_blinded"
)

// Limits of the hand-off mailbox.
const (
	HandoffTTL         = 10 * time.Minute
	MaxActiveHandoffs  = 3
	maxSealedBytes     = 1024
	minSealedBytes     = 49 // crypto_box_seal overhead (48) plus at least one byte
	maxDisclosureCount = 20000
)

// ResetConfirmation is the text POST /me/e2ee/reset requires.
const ResetConfirmation = "DELETE-SYNC-DATA"

// Policy is the instance policy as the API reports it.
type Policy struct {
	Mode     string `json:"mode"`
	Blinding string `json:"blinding"`
	Social   string `json:"social"`
}

// Service implements the E2EE endpoints.
type Service struct {
	pool *pgxpool.Pool
	hub  *notify.Hub
	auth *auth.Service
	sync *syncsvc.Service
	// policyNow reads the effective policy from the settings rows (committed state, no cache).
	policyNow  func(ctx context.Context, q auth.Reader) (Policy, error)
	stagingMax int64
	now        func() time.Time
}

// New creates the service. policyNow reads the effective instance policy from the database through q;
// stagingMaxBytes caps the staged bytes of one transition (docs/spec/e2ee.md section 10.3.5).
func New(pool *pgxpool.Pool, hub *notify.Hub, a *auth.Service, sync *syncsvc.Service,
	policyNow func(ctx context.Context, q auth.Reader) (Policy, error), stagingMaxBytes int64) *Service {
	return &Service{pool: pool, hub: hub, auth: a, sync: sync, policyNow: policyNow, stagingMax: stagingMaxBytes, now: time.Now}
}

// --- errors ---

func errNotEnabled() *apierr.Error {
	return apierr.New(http.StatusConflict, "e2ee_not_enabled", "end-to-end encryption is not enabled on this account")
}

func errPolicy(msg string) *apierr.Error {
	return apierr.New(http.StatusForbidden, "e2ee_policy", msg)
}

func errInvalidKeyring(err error) *apierr.Error {
	return apierr.New(http.StatusUnprocessableEntity, "invalid_keyring", err.Error())
}

// ErrSocialDisabled is the answer of a blinded account's share and review writes while the
// instance turned e2eeSocial off.
func ErrSocialDisabled() *apierr.Error {
	return apierr.New(http.StatusForbidden, "e2ee_social_disabled", "sharing and reviews are turned off for blinded accounts on this server")
}

// ErrAccount is the answer of the web library endpoints for an encrypted account.
func ErrAccount() *apierr.Error {
	return apierr.New(http.StatusConflict, "e2ee_account", "this account is end-to-end encrypted; the server cannot read its library")
}

func errNotBlinded() *apierr.Error {
	return apierr.New(http.StatusConflict, "e2ee_not_blinded", "this account is not a blinded end-to-end encrypted account")
}

// --- state ---

// State is the body of GET /api/v1/me/e2ee.
type State struct {
	Encryption     string          `json:"encryption"`
	Epoch          int             `json:"epoch"`
	Keyring        json.RawMessage `json:"keyring"`
	KeyringVersion int             `json:"keyringVersion"`
	// LastResetEpoch is the epoch the account got from its latest reset (0: never reset). A device
	// whose last synced epoch is below it knows a reset happened in between.
	LastResetEpoch int    `json:"lastResetEpoch"`
	Policy         Policy `json:"policy"`
	// Transition is the account's staging transition (section 10.3), nil when there is none.
	Transition *TransitionSummary `json:"transition"`
}

// Get returns the caller's state. The keyring version is the ETag. The state and the transition
// summary are read in one REPEATABLE READ snapshot, so they describe the same moment.
func (s *Service) Get(ctx context.Context, p *auth.Principal) (*State, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	st := &State{Keyring: json.RawMessage("null")}
	err = tx.QueryRow(ctx, `select u.encryption, u.sync_epoch, coalesce(k.version, 0), k.body, u.last_reset_epoch
		from users u left join user_keyrings k on k.user_id = u.id where u.id = $1`, p.UserID).
		Scan(&st.Encryption, &st.Epoch, &st.KeyringVersion, &st.Keyring, &st.LastResetEpoch)
	if err != nil {
		return nil, err
	}
	if st.Keyring == nil {
		st.Keyring = json.RawMessage("null")
	}
	if st.Policy, err = s.policyNow(ctx, tx); err != nil {
		return nil, err
	}
	if st.Transition, err = s.activeSummary(ctx, tx, p); err != nil {
		return nil, err
	}
	return st, nil
}

// Account returns the encryption mode and epoch of a user.
func (s *Service) Account(ctx context.Context, userID uuid.UUID) (mode string, epoch int, err error) {
	err = s.pool.QueryRow(ctx, `select encryption, sync_epoch from users where id = $1`, userID).Scan(&mode, &epoch)
	return mode, epoch, err
}

// SocialBlocked reports whether the user is a blinded account on an instance that turned
// social features off for them.
func (s *Service) SocialBlocked(ctx context.Context, userID uuid.UUID) (bool, error) {
	pol, err := s.policyNow(ctx, s.pool)
	if err != nil {
		return false, err
	}
	if pol.Social != config.SocialDisabled {
		return false, nil
	}
	mode, _, err := s.Account(ctx, userID)
	return mode == Blinded, err
}

// SocialCheckIn is the social-policy check for a write that runs in the caller's transaction: it
// reads the policy under the shared policy lock (so a PATCH that committed is seen and one in
// progress is waited for) and refuses a blinded account while social features are off for it.
// The order is the policy lock, then lock (the caller's user row and session, auth.LockCaller), then
// the account's mode read under those locks: an account that turned blinded, or a session that ended,
// while the request waited is seen here.
func (s *Service) SocialCheckIn(ctx context.Context, tx pgx.Tx, userID uuid.UUID, lock func(ctx context.Context, tx pgx.Tx) error) error {
	pol, err := s.policyIn(ctx, tx)
	if err != nil {
		return err
	}
	if lock != nil {
		if err := lock(ctx, tx); err != nil {
			return err
		}
	}
	if pol.Social != config.SocialDisabled {
		return nil
	}
	var mode string
	if err := tx.QueryRow(ctx, `select encryption from users where id = $1`, userID).Scan(&mode); err != nil {
		return err
	}
	if mode == Blinded {
		return ErrSocialDisabled()
	}
	return nil
}

// --- keyring ---

// prfChecker loads the user's prf-capable credential ids once.
func prfChecker(ctx context.Context, tx pgx.Tx, userID uuid.UUID) (func(string) bool, error) {
	rows, err := tx.Query(ctx, `select credential_id from webauthn_credentials where user_id = $1 and prf_capable`, userID)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (string, error) {
		var b []byte
		err := r.Scan(&b)
		return base64.RawURLEncoding.EncodeToString(b), err
	})
	if err != nil {
		return nil, err
	}
	set := make(map[string]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}
	return func(id string) bool { return set[id] }, nil
}

// parseIfMatch reads a single strong entity tag such as "3".
func parseIfMatch(h string) (int, bool) {
	h = strings.TrimSpace(h)
	if len(h) < 3 || h[0] != '"' || h[len(h)-1] != '"' {
		return 0, false
	}
	n, err := strconv.Atoi(h[1 : len(h)-1])
	return n, err == nil && n >= 0
}

// weakens reports whether next drops or changes a wrap of prev, or changes the check value.
// Label and createdAt are cosmetic; everything that decides whether a key still unwraps counts.
func weakens(prev, next *e2ee.Keyring) bool {
	if prev.Check != next.Check {
		return true
	}
	type id struct{ typ, id string }
	byID := map[id]e2ee.WrapEntry{}
	for _, w := range next.Wraps {
		byID[id{w.Type, w.ID}] = w
	}
	for _, old := range prev.Wraps {
		cur, ok := byID[id{old.Type, old.ID}]
		if !ok || cur.Nonce != old.Nonce || cur.CT != old.CT || !sameKDF(cur.KDF, old.KDF) {
			return true
		}
	}
	return false
}

func sameKDF(a, b *e2ee.KDF) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// PutKeyring replaces the keyring (PUT /me/e2ee/keyring). Removing or changing an existing wrap
// needs a recent reauth; adding one does not, because adding needs the account key.
func (s *Service) PutKeyring(ctx context.Context, p *auth.Principal, ifMatch string, body []byte) (int, error) {
	if ifMatch == "" {
		return 0, apierr.New(http.StatusPreconditionRequired, "precondition_required", "send If-Match with the keyring version")
	}
	want, ok := parseIfMatch(ifMatch)
	if !ok {
		return 0, apierr.BadRequest(`If-Match must be a quoted keyring version such as "3"`)
	}
	var version int
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := s.auth.LockCaller(ctx, tx, p, false); err != nil {
			return err
		}
		var (
			mode  string
			epoch int
		)
		if err := tx.QueryRow(ctx, `select encryption, sync_epoch from users where id = $1 for update`, p.UserID).Scan(&mode, &epoch); err != nil {
			return err
		}
		if mode == None {
			return errNotEnabled()
		}
		var (
			cur     int
			oldBody []byte
		)
		err := tx.QueryRow(ctx, `select version, body from user_keyrings where user_id = $1`, p.UserID).Scan(&cur, &oldBody)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotEnabled()
		}
		if err != nil {
			return err
		}
		if cur != want {
			return apierr.New(http.StatusPreconditionFailed, "keyring_conflict", "the keyring changed; read it again and retry").With("keyringVersion", cur)
		}
		prf, err := prfChecker(ctx, tx, p.UserID)
		if err != nil {
			return err
		}
		// next and canonical come from the same parse: what is compared and stored is what was validated.
		next, canonical, err := e2ee.CanonicalKeyring(body, p.UserID.String(), epoch, mode, prf)
		if err != nil {
			return errInvalidKeyring(err)
		}
		var prev e2ee.Keyring
		if err := json.Unmarshal(oldBody, &prev); err != nil {
			return err
		}
		if weakens(&prev, next) {
			// Fresh, under the lock: a revocation that committed while this waited is seen here.
			if _, err := s.auth.LockCaller(ctx, tx, p, true); err != nil {
				return err
			}
		}
		err = tx.QueryRow(ctx, `update user_keyrings set version = version + 1, body = $2::jsonb, updated_at = now(), updated_by_device = $3
			where user_id = $1 returning version`, p.UserID, canonical, p.DeviceID).Scan(&version)
		if err != nil {
			return err
		}
		return audit(ctx, tx, p.UserID, "e2ee.keyring_update", map[string]any{"version": version, "wraps": len(next.Wraps)})
	})
	return version, err
}

// PasskeyRemoved is the auth.PasskeyRemovedHook: it drops the "prf" wrap of the deleted
// credential from the keyring, and from the keyring draft of a staging transition, in the same
// transaction, so a deleted passkey can no longer unlock the account key.
func PasskeyRemoved(ctx context.Context, tx pgx.Tx, userID uuid.UUID, credentialID []byte) error {
	var body []byte
	err := tx.QueryRow(ctx, `select body from user_keyrings where user_id = $1 for update`, userID).Scan(&body)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return err
	default:
		out, changed, err := stripPRFWrap(body, credentialID)
		if err != nil {
			return err
		}
		if changed {
			var version int
			err = tx.QueryRow(ctx, `update user_keyrings set version = version + 1, body = $2::jsonb, updated_at = now(), updated_by_device = null
				where user_id = $1 returning version`, userID, out).Scan(&version)
			if err != nil {
				return err
			}
			if err := audit(ctx, tx, userID, "e2ee.prf_wrap_removed", map[string]any{"version": version}); err != nil {
				return err
			}
		}
	}
	return stripTransitionDraft(ctx, tx, userID, credentialID)
}

// --- results, policy, reset ---

// Result is the answer of a committed transition or a reset.
type Result struct {
	Encryption     string `json:"encryption"`
	Epoch          int    `json:"epoch"`
	KeyringVersion int    `json:"keyringVersion"`
	Seq            int64  `json:"seq"`
	// LastResetEpoch is the account's latest reset epoch (0: never), see State.
	LastResetEpoch int `json:"lastResetEpoch"`
}

func nullJSON(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || bytes.Equal(t, []byte("null"))
}

// checkPolicy is the policy matrix of docs/spec/e2ee.md section 10.3.3.
func checkPolicy(pol Policy, to string) *apierr.Error {
	switch {
	case to != None && pol.Mode == config.E2EEDisabled:
		return errPolicy("end-to-end encryption is turned off on this server")
	case to == None && pol.Mode == config.E2EERequired:
		return errPolicy("this server requires end-to-end encryption")
	case to == E2EE && pol.Blinding == config.BlindingRequired:
		return errPolicy("this server requires blinded end-to-end encryption")
	case to == Blinded && pol.Blinding == config.BlindingDisabled:
		return errPolicy("blinded end-to-end encryption is turned off on this server")
	}
	return nil
}

// Reset clears the synced data, the keyring and every transition of the account (POST
// /me/e2ee/reset), without staging: with no key there is nothing to stage. It does not check the
// required mode: on such an instance the account waits for a new setup.
//
// fromEpoch is the epoch the client believes the account is at; any other current epoch is 409
// epoch_conflict and nothing is deleted. A repeat of a reset that already ran (its response was
// lost) is told apart from a stale one by the saved result: it is answered 200 only while the
// account still sits exactly at the epoch that reset produced (epoch == fromEpoch + 1 ==
// last_reset_epoch), which means nothing changed the epoch since. Once any transition or another
// reset moved the epoch, the repeat is 409 and the new data is never touched.
func (s *Service) Reset(ctx context.Context, p *auth.Principal, confirm string, fromEpoch *int) (*Result, error) {
	if confirm != ResetConfirmation {
		return nil, apierr.Validation(`confirm must be "` + ResetConfirmation + `"`)
	}
	if fromEpoch == nil || *fromEpoch < 0 {
		return nil, apierr.Validation("fromEpoch is required")
	}
	// A repeat of the reset that already ran needs no new confirmation: it deletes nothing.
	if res, err := s.resetReplay(ctx, s.pool, p.UserID, *fromEpoch); err != nil || res != nil {
		return res, err
	}
	// No confirmation is looked at before the transaction: a repeat (200) and a stale request
	// (409) must not be answered 403 because the confirmation of the first call has expired. Under
	// the lock the order is: saved result of a finished reset (200), epoch conflict (409), and only
	// for a reset that would really delete, the fresh confirmation (403).
	var (
		res    Result
		replay *Result
		from   string
	)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		replay = nil
		// The policy lock (shared) before the user row, like every transaction that changes the mode.
		if _, err := s.policyIn(ctx, tx); err != nil {
			return err
		}
		// Authorisation: the caller must still be a live session, checked under the user lock
		// (which LockCaller takes), and the confirmation is looked at under it too.
		caller, err := s.auth.LockCaller(ctx, tx, p, false)
		if err != nil {
			return err
		}
		var epoch int
		if err := tx.QueryRow(ctx, `select encryption, sync_epoch from users where id = $1`, p.UserID).Scan(&from, &epoch); err != nil {
			return err
		}
		if epoch != *fromEpoch {
			r, err := s.resetReplay(ctx, tx, p.UserID, *fromEpoch)
			if err != nil {
				return err
			}
			if r == nil {
				return errEpochConflict(epoch)
			}
			replay = r
			return nil
		}
		if err := s.auth.RequireFreshReauth(caller); err != nil {
			return err
		}
		// A staging transition's client finds 404 afterwards and decides from the keyring's check.
		// Parent rows are locked in primary key order first, the same order the cleanup job and every
		// other transaction use, so the cascade deletes below cannot interleave into a deadlock.
		if _, err := tx.Exec(ctx, `select pk from e2ee_transitions where user_id = $1 order by pk for update`, p.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from e2ee_transitions where user_id = $1`, p.UserID); err != nil {
			return err
		}
		for _, q := range []string{
			`delete from sync_records where user_id = $1`,
			`delete from sync_batches where user_id = $1`,
			`delete from e2ee_handoffs where user_id = $1`,
			`delete from work_disclosures where user_id = $1`,
			`delete from user_keyrings where user_id = $1`,
		} {
			if _, err := tx.Exec(ctx, q, p.UserID); err != nil {
				return err
			}
		}
		// The sequence moves up by one so that a device that was fully caught up (since equal to
		// the old sync_seq) also sees since < sync_floor_seq and gets 410.
		err = tx.QueryRow(ctx, `update users set encryption = 'none', sync_epoch = sync_epoch + 1, sync_seq = sync_seq + 1,
				sync_floor_seq = sync_seq + 1, last_reset_epoch = sync_epoch + 1, last_reset_seq = sync_seq + 1
			where id = $1 returning sync_epoch, sync_seq, last_reset_epoch`, p.UserID).Scan(&res.Epoch, &res.Seq, &res.LastResetEpoch)
		if err != nil {
			return err
		}
		res.Encryption = None
		return audit(ctx, tx, p.UserID, "e2ee.reset", map[string]any{"from": from, "to": None, "fromEpoch": epoch, "epoch": res.Epoch})
	})
	if err != nil {
		return nil, err
	}
	if replay != nil {
		return replay, nil
	}
	s.hub.Publish(p.UserID, res.Seq)
	s.hub.PublishEvent(p.UserID, `{"event":"e2ee_transition","epoch":`+strconv.Itoa(res.Epoch)+`,"reset":true}`)
	return &res, nil
}

// resetReplay returns the saved result of the reset that produced epoch fromEpoch + 1 when the
// account still sits at exactly that epoch (none, epoch == last_reset_epoch), else nil.
func (s *Service) resetReplay(ctx context.Context, q rowQuerier, userID uuid.UUID, fromEpoch int) (*Result, error) {
	var (
		res Result
		seq int64
	)
	err := q.QueryRow(ctx, `select encryption, sync_epoch, last_reset_epoch, last_reset_seq from users where id = $1`, userID).
		Scan(&res.Encryption, &res.Epoch, &res.LastResetEpoch, &seq)
	if err != nil {
		return nil, err
	}
	if res.Epoch != fromEpoch+1 || res.LastResetEpoch != res.Epoch || res.Encryption != None {
		return nil, nil
	}
	res.Seq = seq
	return &res, nil
}

func audit(ctx context.Context, tx pgx.Tx, userID uuid.UUID, action string, detail any) error {
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `insert into audit_log (actor_id, action, target_type, target_id, detail) values ($1, $2, 'user', $3, $4)`,
		userID, action, userID.String(), raw)
	return err
}

// --- hand-off mailbox ---

// Handoff is one request in the mailbox as the old device sees it.
type Handoff struct {
	ID         uuid.UUID `json:"id"`
	PublicKey  string    `json:"publicKey"`
	DeviceName string    `json:"deviceName"`
	CreatedAt  int64     `json:"createdAt"`
	ExpiresAt  int64     `json:"expiresAt"`
}

// HandoffCreated is the answer of POST /me/e2ee/handoffs.
type HandoffCreated struct {
	ID        uuid.UUID `json:"id"`
	SAS       string    `json:"sas"`
	ExpiresAt int64     `json:"expiresAt"`
}

// CreateHandoff opens a request for the new device with its one-time public key.
func (s *Service) CreateHandoff(ctx context.Context, p *auth.Principal, publicKey string) (*HandoffCreated, error) {
	pub, err := e2ee.DecodeB64u(publicKey)
	if err != nil || len(pub) != 32 {
		return nil, apierr.Validation("publicKey must be 32 bytes, base64url without padding")
	}
	out := &HandoffCreated{ID: uuid.New(), SAS: e2ee.SAS(pub)}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var mode, device string
		if _, err := s.auth.LockCaller(ctx, tx, p, false); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `select encryption from users where id = $1`, p.UserID).Scan(&mode); err != nil {
			return err
		}
		if mode == None {
			return errNotEnabled()
		}
		var n int
		if err := tx.QueryRow(ctx, `select count(*)::int from e2ee_handoffs where user_id = $1 and expires_at > now()`, p.UserID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxActiveHandoffs {
			return apierr.New(http.StatusConflict, "handoff_limit", "too many open hand-off requests; wait for them to expire")
		}
		if err := tx.QueryRow(ctx, `select name from devices where id = $1`, p.DeviceID).Scan(&device); err != nil {
			return err
		}
		var expires time.Time
		err := tx.QueryRow(ctx, `insert into e2ee_handoffs (id, user_id, device_id, new_device_pub, device_name, expires_at)
			values ($1, $2, $3, $4, $5, now() + make_interval(secs => $6)) returning expires_at`,
			out.ID, p.UserID, p.DeviceID, pub, device, HandoffTTL.Seconds()).Scan(&expires)
		out.ExpiresAt = expires.UnixMilli()
		return err
	})
	if err != nil {
		return nil, err
	}
	s.hub.PublishEvent(p.UserID, `{"event":"e2ee_handoff"}`)
	return out, nil
}

// ListHandoffs returns the open requests that wait for an old device: those of the account that
// another device of it created.
func (s *Service) ListHandoffs(ctx context.Context, p *auth.Principal) ([]Handoff, error) {
	rows, err := s.pool.Query(ctx, `select id, new_device_pub, device_name, created_at, expires_at from e2ee_handoffs
		where user_id = $1 and device_id <> $2 and sealed is null and expires_at > now() order by created_at`, p.UserID, p.DeviceID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Handoff, error) {
		var (
			h        Handoff
			pub      []byte
			cr, expi time.Time
		)
		err := r.Scan(&h.ID, &pub, &h.DeviceName, &cr, &expi)
		h.PublicKey, h.CreatedAt, h.ExpiresAt = e2ee.B64u(pub), cr.UnixMilli(), expi.UnixMilli()
		return h, err
	})
}

// DeliverHandoff stores the sealed key for a request. It works once, and not from the device that
// created the request.
func (s *Service) DeliverHandoff(ctx context.Context, p *auth.Principal, id uuid.UUID, sealed string) error {
	userID := p.UserID
	raw, err := e2ee.DecodeB64u(sealed)
	if err != nil || len(raw) < minSealedBytes || len(raw) > maxSealedBytes {
		return apierr.Validation("sealed must be base64url without padding, 49 to 1024 bytes")
	}
	var updated int64
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := s.auth.LockCaller(ctx, tx, p, false); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `update e2ee_handoffs set sealed = $3 where id = $1 and user_id = $2 and device_id <> $4 and sealed is null and expires_at > now()`,
			id, userID, raw, p.DeviceID)
		updated = tag.RowsAffected()
		return err
	})
	if err != nil {
		return err
	}
	if updated == 1 {
		return nil
	}
	var delivered bool
	err = s.pool.QueryRow(ctx, `select sealed is not null from e2ee_handoffs where id = $1 and user_id = $2 and device_id <> $3 and expires_at > now()`, id, userID, p.DeviceID).Scan(&delivered)
	if errors.Is(err, pgx.ErrNoRows) {
		return apierr.NotFound("hand-off request not found or expired")
	}
	if err != nil {
		return err
	}
	return apierr.New(http.StatusConflict, "handoff_delivered", "this hand-off request was already answered")
}

// HandoffStatus is the answer of the new device's poll.
type HandoffStatus struct {
	Status string `json:"status"`
	Sealed string `json:"sealed,omitempty"`
}

// PollHandoff reports the state of a request. Only the device that created it can poll; once the
// sealed key has been handed out the request is deleted. An unknown, foreign (other account or
// other device) or expired id is reported as expired.
func (s *Service) PollHandoff(ctx context.Context, p *auth.Principal, id uuid.UUID) (*HandoffStatus, error) {
	var out HandoffStatus
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// The caller's device first (FOR SHARE) with its session re-checked: a request that waited
		// while the same installation signed in again (a new session) must not take the sealed key
		// with the old session. Same authorisation as creating and delivering a hand-off.
		if err := s.auth.LockCallerDevice(ctx, tx, p); err != nil {
			return err
		}
		var (
			sealed  []byte
			expired bool
		)
		err := tx.QueryRow(ctx, `select sealed, expires_at <= now() from e2ee_handoffs where id = $1 and user_id = $2 and device_id = $3 for update`, id, p.UserID, p.DeviceID).
			Scan(&sealed, &expired)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			out.Status = "expired"
			return nil
		case err != nil:
			return err
		case expired:
			out.Status = "expired"
		case sealed == nil:
			out.Status = "pending"
			return nil
		default:
			out.Status, out.Sealed = "delivered", e2ee.B64u(sealed)
		}
		_, err = tx.Exec(ctx, `delete from e2ee_handoffs where id = $1`, id)
		return err
	})
	return &out, err
}

// --- disclosures ---

// Disclosure is one disclosed work.
type Disclosure struct {
	Work        syncsvc.Work `json:"work"`
	DisclosedAt int64        `json:"disclosedAt"`
}

func (s *Service) requireBlinded(ctx context.Context, userID uuid.UUID) error {
	mode, _, err := s.Account(ctx, userID)
	if err != nil {
		return err
	}
	if mode != Blinded {
		return errNotBlinded()
	}
	return nil
}

// Disclose records that the caller holds a work, so shares and reviews of it are allowed
// (POST /works/disclose). It also stores the descriptor in works.
func (s *Service) Disclose(ctx context.Context, p *auth.Principal, w syncsvc.Work) (string, error) {
	userID := p.UserID
	if e := syncsvc.ValidateWork(w); e != nil {
		return "", e
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Both authorisation checks are made inside the transaction: the policy lock (shared) first,
		// the setting read under it, then the user row lock and the account's mode.
		pol, err := s.policyIn(ctx, tx)
		if err != nil {
			return err
		}
		// Lock order: policy lock, user row and the caller's session (LockCaller: it checks the
		// session, the device and the account are still live), then the work and the disclosure.
		if _, err := s.auth.LockCaller(ctx, tx, p, false); err != nil {
			return err
		}
		var mode string
		if err := tx.QueryRow(ctx, `select encryption from users where id = $1`, userID).Scan(&mode); err != nil {
			return err
		}
		if mode != Blinded {
			return errNotBlinded()
		}
		if pol.Social == config.SocialDisabled {
			return ErrSocialDisabled()
		}
		id, err := syncsvc.UpsertWork(ctx, tx, userID, w)
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `select count(*)::int from work_disclosures where user_id = $1`, userID).Scan(&n); err != nil {
			return err
		}
		if n >= maxDisclosureCount {
			return apierr.New(http.StatusConflict, "quota_exceeded", "too many disclosed works")
		}
		_, err = tx.Exec(ctx, `insert into work_disclosures (user_id, work_id) values ($1, $2) on conflict do nothing`, userID, id)
		return err
	})
	return w.Hash, err
}

// Disclosures lists what the caller disclosed.
func (s *Service) Disclosures(ctx context.Context, userID uuid.UUID) ([]Disclosure, error) {
	if err := s.requireBlinded(ctx, userID); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `select w.hash, w.key_version, w.package_id, w.source_id, w.remote_id, w.title, w.author, w.cover_url,
			w.content_kind, w.language, w.source_name, w.repository_url, d.disclosed_at
		from work_disclosures d join works w on w.id = d.work_id where d.user_id = $1 order by d.disclosed_at desc, w.id`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Disclosure, error) {
		var (
			d  Disclosure
			kv int16
			at time.Time
		)
		w := &d.Work
		err := r.Scan(&w.Hash, &kv, &w.PackageID, &w.SourceID, &w.RemoteID, &w.Title, &w.Author, &w.CoverURL,
			&w.ContentKind, &w.Language, &w.SourceName, &w.RepositoryURL, &at)
		w.KeyVersion, d.DisclosedAt = int(kv), at.UnixMilli()
		return d, err
	})
}

// Revoke withdraws a disclosure. Reviews already written stay.
func (s *Service) Revoke(ctx context.Context, userID uuid.UUID, hash string) error {
	if err := s.requireBlinded(ctx, userID); err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `delete from work_disclosures d using works w where w.id = d.work_id and w.hash = $2 and d.user_id = $1`, userID, hash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return apierr.NotFound("no such disclosure")
	}
	return nil
}
