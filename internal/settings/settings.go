// Package settings holds the instance settings an administrator can change at runtime. The
// environment provides the defaults; overrides live in instance_settings. The effective values are
// kept in memory (the server is a single process), loaded at start and refreshed after each change.
package settings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aluo96078/shinsou_sync_service/internal/apierr"
	"github.com/aluo96078/shinsou_sync_service/internal/config"
)

// Values are the effective settings. Empty URL and contact strings mean "none".
type Values struct {
	Name              string
	Description       string
	Registration      string
	EmailVerification string
	TermsURL          string
	PrivacyURL        string
	Contact           string
	Sharing           string // config.SharingEnabled or config.SharingDisabled
	Reviews           string // config.Enabled or config.Disabled
	VisitorBrowsing   string // config.Enabled or config.Disabled
	Passkeys          string // config.Enabled or config.Disabled
	Passwordless      string // config.Enabled or config.Disabled
	E2EE              string // config.E2EEDisabled, E2EEOptional or E2EERequired
	E2EEBlinding      string // config.BlindingUser, BlindingRequired or BlindingDisabled
	E2EESocial        string // config.SocialDisclose or SocialDisabled
}

// keys maps the JSON name used by the API to the instance_settings key.
var keys = []struct{ api, db string }{
	{"name", "name"},
	{"description", "description"},
	{"registration", "registration"},
	{"emailVerification", "email_verification"},
	{"termsUrl", "terms_url"},
	{"privacyUrl", "privacy_url"},
	{"contact", "contact"},
	{"sharing", "sharing"},
	{"reviews", "reviews"},
	{"visitorBrowsing", "visitor_browsing"},
	{"passkeys", "passkeys"},
	{"passwordless", "passwordless"},
	{"e2ee", "e2ee"},
	{"e2eeBlinding", "e2ee_blinding"},
	{"e2eeSocial", "e2ee_social"},
}

func dbKey(api string) (string, bool) {
	for _, k := range keys {
		if k.api == api {
			return k.db, true
		}
	}
	return "", false
}

func (v *Values) field(db string) *string {
	switch db {
	case "name":
		return &v.Name
	case "description":
		return &v.Description
	case "registration":
		return &v.Registration
	case "email_verification":
		return &v.EmailVerification
	case "terms_url":
		return &v.TermsURL
	case "privacy_url":
		return &v.PrivacyURL
	case "contact":
		return &v.Contact
	case "sharing":
		return &v.Sharing
	case "reviews":
		return &v.Reviews
	case "visitor_browsing":
		return &v.VisitorBrowsing
	case "passkeys":
		return &v.Passkeys
	case "passwordless":
		return &v.Passwordless
	case "e2ee":
		return &v.E2EE
	case "e2ee_blinding":
		return &v.E2EEBlinding
	case "e2ee_social":
		return &v.E2EESocial
	}
	return nil
}

// Store is the in-memory view of the settings.
type Store struct {
	pool           *pgxpool.Pool
	emailAvailable bool
	defaults       Values

	patchMu sync.Mutex // serialises Patch end to end
	// afterCommit runs right after a patch committed (a test hook: cancel the request there).
	afterCommit func()
	// commitResult, when set, runs after a successful commit and may return an error (test hook).
	commitResult func() error

	mu         sync.RWMutex
	effective  Values
	overridden []string
	gen        uint64 // bumped by every publish of a patch or a load; see Refresh
}

// New creates a store whose defaults come from cfg. Call Load before use.
func New(pool *pgxpool.Pool, cfg config.Config) *Store {
	d := Values{Name: cfg.InstanceName, Description: cfg.InstanceDescription, Registration: cfg.Registration,
		EmailVerification: cfg.EmailVerification, TermsURL: cfg.TermsURL, PrivacyURL: cfg.PrivacyURL, Contact: cfg.Contact, Sharing: cfg.Sharing,
		Reviews: cfg.Reviews, VisitorBrowsing: cfg.VisitorBrowsing, Passkeys: cfg.Passkeys, Passwordless: cfg.Passwordless,
		E2EE: cfg.E2EE, E2EEBlinding: cfg.E2EEBlinding, E2EESocial: cfg.E2EESocial}
	return &Store{pool: pool, emailAvailable: cfg.EmailAvailable(), defaults: d, effective: d}
}

// Get returns the effective values.
func (s *Store) Get() Values {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.effective
}

// Defaults returns the environment defaults.
func (s *Store) Defaults() Values { return s.defaults }

// Overridden lists the API names of the keys whose value comes from the database.
func (s *Store) Overridden() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.overridden)
}

// EmailAvailable reports whether the server can send mail.
func (s *Store) EmailAvailable() bool { return s.emailAvailable }

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Load reads the overrides from the database.
func (s *Store) Load(ctx context.Context) error {
	s.patchMu.Lock()
	defer s.patchMu.Unlock()
	return s.reload(ctx, s.pool)
}

// PasskeyLockKey is the pg_advisory_xact_lock key that serialises everything that decides who can
// still sign in with what: PATCH settings that disables passkeys (it counts the accounts without a
// password), passkey-only registration and removing a password. Take it first in the transaction.
const PasskeyLockKey int64 = 0x7368785f706b3031 // "shx_pk01"

// E2EEPolicyLockKey serialises changes of the E2EE policy against the transactions that act on it
// (starting and committing a staged transition, and the reset). PATCH settings takes it exclusively
// and the transitions take it shared, always after PasskeyLockKey when both are needed, so a
// transition that already passed its policy check commits before a policy change takes effect, and
// one that starts after it sees the new policy.
const E2EEPolicyLockKey int64 = 0x7368785f65653031 // "shx_ee01"

// Refresh re-reads the settings into the cache. Requests call it first, so the cache that display
// endpoints and the feature toggles read is as of the start of the request; a failure keeps the last
// value (decisions about E2EE and its policy never use the cache, see PolicyIn).
func (s *Store) Refresh(ctx context.Context) error {
	// No patchMu: a request must not queue behind a PATCH that waits for an advisory lock. The
	// read is published only when no patch published meanwhile (the generation is unchanged), so an
	// older read can never overwrite a newer value.
	s.mu.RLock()
	gen := s.gen
	s.mu.RUnlock()
	eff, over, err := s.compute(ctx, s.pool)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.gen == gen {
		s.effective, s.overridden = eff, over
	}
	s.mu.Unlock()
	return nil
}

// Fresh reads the effective values from the database through q (normally the caller's
// transaction), not from the in-memory copy, which is refreshed only after a patch commits.
// Under PasskeyLockKey it is the committed truth.
func (s *Store) Fresh(ctx context.Context, q querier) (Values, error) {
	v, _, err := s.compute(ctx, q)
	return v, err
}

func (s *Store) reload(ctx context.Context, q querier) error {
	eff, over, err := s.compute(ctx, q)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.effective, s.overridden = eff, over
	s.gen++
	s.mu.Unlock()
	return nil
}

func (s *Store) compute(ctx context.Context, q querier) (Values, []string, error) {
	rows, err := q.Query(ctx, `select key, value from instance_settings where key = any($1)`, dbKeys())
	if err != nil {
		return Values{}, nil, err
	}
	type kv struct {
		Key   string
		Value []byte
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (kv, error) {
		var x kv
		return x, r.Scan(&x.Key, &x.Value)
	})
	if err != nil {
		return Values{}, nil, err
	}
	eff := s.defaults
	var over []string
	for _, x := range list {
		var str string
		if json.Unmarshal(x.Value, &str) != nil {
			continue // not a string: ignore a corrupt row rather than refusing to start
		}
		if f := eff.field(x.Key); f != nil {
			*f = str
			for _, k := range keys {
				if k.db == x.Key {
					over = append(over, k.api)
				}
			}
		}
	}
	slices.Sort(over)
	return eff, over, nil
}

func dbKeys() []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = k.db
	}
	return out
}

// Patch applies a partial update: a string sets an override, null removes it. The change and its
// audit entry are written in one transaction; the in-memory values are refreshed afterwards.
func (s *Store) Patch(ctx context.Context, actor uuid.UUID, patch map[string]json.RawMessage) error {
	return s.PatchWith(ctx, actor, patch, PatchOptions{})
}

// PatchOptions are the explicit confirmations a risky change needs.
type PatchOptions struct {
	// Confirm acknowledges switching e2ee to required (409 confirmation_required without it).
	Confirm bool
	// Force acknowledges disabling passkeys while passkey-only accounts exist
	// (409 passkey_only_users_exist without it).
	Force bool
}

// PatchWith is Patch with the confirmations of opts.
func (s *Store) PatchWith(ctx context.Context, actor uuid.UUID, patch map[string]json.RawMessage, opts PatchOptions) error {
	if len(patch) == 0 {
		return apierr.Validation("at least one setting is required")
	}
	s.patchMu.Lock()
	defer s.patchMu.Unlock()
	set := map[string]string{}
	reset := []string{}
	detail := map[string]any{}
	var applies []func(*Values) // what the patch does to the values, applied to what the database holds
	for api, raw := range patch {
		db, ok := dbKey(api)
		if !ok {
			return apierr.Validation("unknown setting " + api)
		}
		if string(raw) == "null" {
			reset = append(reset, db)
			detail[api] = nil
			applies = append(applies, func(v *Values) { *v.field(db) = *s.defaults.field(db) })
			continue
		}
		var str string
		if err := json.Unmarshal(raw, &str); err != nil {
			return apierr.Validation(api + " must be a string or null")
		}
		str = strings.TrimSpace(str)
		if err := validate(api, str); err != nil {
			return err
		}
		set[db] = str
		detail[api] = str
		applies = append(applies, func(v *Values) { *v.field(db) = str })
	}
	// One transaction for the checks and the write, behind the advisory lock that passkey-only
	// registration and password removal also take: without it an account without a password could
	// be created between the count below and the write, and be locked out by it.
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, PasskeyLockKey); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, E2EEPolicyLockKey); err != nil {
		return err
	}
	// The values the checks below compare against are read from the settings rows inside this
	// transaction, under the locks, not from the cache: a confirmation is judged against what is
	// really in force.
	cur, err := s.Fresh(ctx, tx)
	if err != nil {
		return err
	}
	next := cur
	for _, f := range applies {
		f(&next)
	}
	if next.EmailVerification == config.EmailRequired && !s.emailAvailable {
		return apierr.New(409, "email_unavailable", "email verification cannot be required: the server has no SMTP configured")
	}
	extraAudit := ""
	var warnDetail map[string]any
	if next.E2EE == config.E2EERequired && cur.E2EE != config.E2EERequired {
		var n int
		if err := tx.QueryRow(ctx, `select count(*)::int from users where encryption = 'none' and status = 'active'`).Scan(&n); err != nil {
			return err
		}
		if !opts.Confirm {
			return apierr.New(409, "confirmation_required",
				"requiring e2ee stops sync for every account that has not enabled encryption until its owner sets it up; repeat the request with confirm: true to proceed").
				With("affectedUsers", n).With("setting", "e2ee")
		}
		extraAudit = "settings.e2ee_required"
		warnDetail = map[string]any{"affectedUsers": n, "confirmed": true}
	}
	if next.Passkeys == config.Disabled && cur.Passkeys != config.Disabled {
		var n int
		if err := tx.QueryRow(ctx, `select count(*)::int from users where password_hash is null`).Scan(&n); err != nil {
			return err
		}
		if n > 0 && !opts.Force {
			return apierr.New(409, "passkey_only_users_exist",
				"accounts without a password can only sign in with a passkey; disabling passkeys would lock them out (pass force: true to do it anyway)").
				With("count", n)
		}
		if n > 0 {
			detail["passkeysForced"] = n
		}
	}
	detailJSON, _ := json.Marshal(map[string]any{"changes": detail})

	var (
		eff             Values
		over            []string
		commitAttempted bool
	)
	err = func() error {
		for db, v := range set {
			val, _ := json.Marshal(v)
			if _, err := tx.Exec(ctx, `insert into instance_settings (key, value) values ($1, $2)
				on conflict (key) do update set value = excluded.value, updated_at = now()`, db, val); err != nil {
				return err
			}
		}
		if len(reset) > 0 {
			if _, err := tx.Exec(ctx, `delete from instance_settings where key = any($1)`, reset); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `insert into audit_log (actor_id, action, target_type, detail) values ($1, 'settings.update', 'settings', $2)`,
			actor, detailJSON); err != nil {
			return err
		}
		if extraAudit != "" {
			wd, _ := json.Marshal(warnDetail)
			if _, err := tx.Exec(ctx, `insert into audit_log (actor_id, action, target_type, detail) values ($1, $2, 'settings', $3)`,
				actor, extraAudit, wd); err != nil {
				return err
			}
		}
		// The effective values the commit will make true, computed inside the transaction (it sees
		// its own writes). They are published after the commit without another read, so a cancelled
		// request context or a failing query cannot leave the in-memory policy behind the database.
		var err error
		eff, over, err = s.compute(ctx, tx)
		if err != nil {
			return err
		}
		err = tx.Commit(ctx)
		commitAttempted = true
		if s.afterCommit != nil {
			s.afterCommit()
		}
		if err == nil && s.commitResult != nil {
			err = s.commitResult() // a test hook: the commit went through but the answer is an error
		}
		if err != nil {
			return err
		}
		return nil
	}()
	if err != nil {
		// A commit that ends in an unknown state (the connection broke) is re-read for the cache's
		// sake only; every decision that depends on the policy reads the settings rows itself, so a
		// stale cache cannot change what the server enforces. A definite rollback
		// (pgx.ErrTxCommitRollback) and any error before the commit need no re-read.
		if commitAttempted && !errors.Is(err, pgx.ErrTxCommitRollback) {
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if rerr := s.reload(rctx, s.pool); rerr != nil {
				slog.Error("settings: the outcome of a commit is unknown and the settings could not be re-read; the cache may be stale", "commitError", err, "readError", rerr)
			}
		}
		return err
	}
	s.mu.Lock()
	s.effective, s.overridden = eff, over
	s.gen++
	s.mu.Unlock()
	return nil
}

func validate(api, v string) error {
	switch api {
	case "name":
		if n := utf8.RuneCountInString(v); n < 1 || n > 80 {
			return apierr.Validation("name must be 1-80 characters")
		}
	case "description":
		if utf8.RuneCountInString(v) > 500 {
			return apierr.Validation("description must be at most 500 characters")
		}
	case "registration":
		switch v {
		case config.RegistrationOpen, config.RegistrationInvite, config.RegistrationClosed:
		default:
			return apierr.Validation("registration must be open, invite or closed")
		}
	case "emailVerification":
		switch v {
		case config.EmailDisabled, config.EmailOptional, config.EmailRequired:
		default:
			return apierr.Validation("emailVerification must be disabled, optional or required")
		}
	case "termsUrl", "privacyUrl":
		if v == "" {
			return nil
		}
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || len(v) > 2048 {
			return apierr.Validation(fmt.Sprintf("%s must be an absolute http(s) URL of at most 2048 characters", api))
		}
	case "contact":
		if utf8.RuneCountInString(v) > 200 {
			return apierr.Validation("contact must be at most 200 characters")
		}
	case "sharing":
		if v != config.SharingEnabled && v != config.SharingDisabled {
			return apierr.Validation("sharing must be enabled or disabled")
		}
	case "e2ee":
		if v != config.E2EEDisabled && v != config.E2EEOptional && v != config.E2EERequired {
			return apierr.Validation("e2ee must be disabled, optional or required")
		}
	case "e2eeBlinding":
		if v != config.BlindingUser && v != config.BlindingRequired && v != config.BlindingDisabled {
			return apierr.Validation("e2eeBlinding must be user, required or disabled")
		}
	case "e2eeSocial":
		if v != config.SocialDisclose && v != config.SocialDisabled {
			return apierr.Validation("e2eeSocial must be disclose or disabled")
		}
	case "reviews", "visitorBrowsing", "passkeys", "passwordless":
		if v != config.Enabled && v != config.Disabled {
			return apierr.Validation(api + " must be enabled or disabled")
		}
	}
	return nil
}
