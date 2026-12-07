package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aluo96078/shinsou_sync_service/internal/apierr"
	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/e2ee"
	"github.com/aluo96078/shinsou_sync_service/internal/instance"
	"github.com/aluo96078/shinsou_sync_service/internal/mail"
)

const (
	// ceremonyTTL is how long a challenge stays valid.
	ceremonyTTL = 5 * time.Minute
	// maxPasskeys caps the passkeys one account may hold.
	maxPasskeys = 20

	ceremonyRegister = "register"
	ceremonyLogin    = "login"
	ceremonyReauth   = "reauth"
	ceremonySignup   = "signup"

	// KeyRPID is the instance_settings key remembering the RP ID passkeys were registered under.
	KeyRPID = "webauthn_rp_id"
)

// PasskeyRemovedHook runs inside the transaction that deletes a passkey.
type PasskeyRemovedHook func(ctx context.Context, tx pgx.Tx, userID uuid.UUID, credentialID []byte) error

// SetPasskeyRemovedHook installs the hook DeletePasskey calls after removing the row.
// The E2EE service uses it to drop the matching "prf" wrap from the keyring (e2eesvc.PasskeyRemoved).
func (s *Service) SetPasskeyRemovedHook(h PasskeyRemovedHook) { s.onPasskeyRemoved = h }

// initWebAuthn derives the relying party from PUBLIC_URL: the RP ID is its host name, the one
// origin is its scheme and authority. http is accepted for localhost only. When PUBLIC_URL does
// not allow that, passkeys are unavailable and rpError says why.
func (s *Service) initWebAuthn() {
	u, err := url.Parse(s.cfg.PublicURL)
	switch {
	case s.cfg.PublicURL == "":
		s.rpError = errors.New("SHINSOU_PUBLIC_URL is not set")
		return
	case err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http"):
		s.rpError = fmt.Errorf("SHINSOU_PUBLIC_URL is not an absolute http(s) URL: %q", s.cfg.PublicURL)
		return
	}
	host := strings.ToLower(u.Hostname())
	if u.Scheme == "http" && host != "localhost" && !strings.HasSuffix(host, ".localhost") {
		s.rpError = errors.New("passkeys need https (http is accepted for localhost only)")
		return
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:                   host,
		RPDisplayName:          s.cfg.InstanceName,
		RPOrigins:              []string{u.Scheme + "://" + strings.ToLower(u.Host)},
		RPOpaqueOrigins:        s.cfg.AndroidOrigins(),
		AttestationPreference:  protocol.PreferNoAttestation,
		AuthenticatorSelection: passkeySelection(),
		// Clients may add extension outputs (prf results) to a login that did not ask for them.
		ExtensionsUnsolicitedOutputPolicy: protocol.UnsolicitedOutputPolicyIgnore,
	})
	if err != nil {
		s.rpError = err
		return
	}
	s.wa, s.rpID = wa, host
}

func passkeySelection() protocol.AuthenticatorSelection {
	yes := true
	return protocol.AuthenticatorSelection{
		RequireResidentKey: &yes,
		ResidentKey:        protocol.ResidentKeyRequirementRequired,
		UserVerification:   protocol.VerificationRequired,
	}
}

// RPID returns the relying party ID passkeys are bound to ("" when passkeys are unavailable).
func (s *Service) RPID() string { return s.rpID }

// RPUnavailableReason explains why passkeys cannot work with the current configuration ("" if they can).
func (s *Service) RPUnavailableReason() string {
	if s.rpError != nil {
		return s.rpError.Error()
	}
	return ""
}

func (s *Service) passkeysEnabled() bool {
	if s.live != nil {
		return s.live.Get().Passkeys == config.Enabled
	}
	return s.cfg.Passkeys == config.Enabled
}

func (s *Service) passwordlessEnabled() bool {
	if s.live != nil {
		return s.live.Get().Passwordless == config.Enabled
	}
	return s.cfg.Passwordless == config.Enabled
}

// Features reports what the instance currently offers (for /.well-known/shinsou).
func (s *Service) Features() (passkeys, passwordless bool) {
	passkeys = s.wa != nil && s.passkeysEnabled()
	return passkeys, passkeys && s.passwordlessEnabled()
}

// requirePasskeys fails when passkeys are switched off or cannot work with this PUBLIC_URL.
func (s *Service) requirePasskeys() error {
	if !s.passkeysEnabled() {
		return errFeatureDisabled("passkey sign-in")
	}
	if s.wa == nil {
		return apierr.New(http.StatusForbidden, "feature_disabled", "passkeys are unavailable: "+s.rpError.Error())
	}
	return nil
}

// CheckRPID compares the RP ID in use with the one stored when passkeys were first used. A
// first run stores it. A change is logged; the stored value only follows the current one while no
// passkey exists (nothing to invalidate), otherwise the administrator accepts it (AcceptRPID).
func (s *Service) CheckRPID(ctx context.Context, log *slog.Logger) {
	if s.wa == nil {
		log.Warn("passkeys are unavailable", "reason", s.RPUnavailableReason())
		return
	}
	stored, changed, err := s.RPStatus(ctx)
	if err != nil {
		log.Error("checking the passkey RP ID", "err", err)
		return
	}
	switch {
	case stored == "":
		err = s.storeRPID(ctx)
	case changed:
		var n int
		if err = s.pool.QueryRow(ctx, `select count(*) from webauthn_credentials`).Scan(&n); err == nil && n == 0 {
			err = s.storeRPID(ctx)
		} else if err == nil {
			log.Warn("the passkey RP ID changed: every existing passkey stops working and passkey-only accounts cannot sign in until recovered",
				"stored", stored, "current", s.rpID, "credentials", n)
		}
	}
	if err != nil {
		log.Error("storing the passkey RP ID", "err", err)
	}
}

// RPStatus returns the stored RP ID ("" if none yet) and whether it differs from the current one.
func (s *Service) RPStatus(ctx context.Context) (stored string, changed bool, err error) {
	var raw []byte
	err = s.pool.QueryRow(ctx, `select value from instance_settings where key = $1`, KeyRPID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		return "", false, err
	}
	return stored, s.wa != nil && stored != s.rpID, nil
}

func (s *Service) storeRPID(ctx context.Context) error {
	val, _ := json.Marshal(s.rpID)
	_, err := s.pool.Exec(ctx, `insert into instance_settings (key, value) values ($1, $2)
		on conflict (key) do update set value = excluded.value, updated_at = now()`, KeyRPID, val)
	return err
}

// AcceptRPID makes the current RP ID the stored one (the administrator confirmed the change).
func (s *Service) AcceptRPID(ctx context.Context, actor uuid.UUID) error {
	if s.wa == nil {
		return apierr.New(http.StatusConflict, "conflict", "passkeys are unavailable: "+s.rpError.Error())
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		val, _ := json.Marshal(s.rpID)
		if _, err := tx.Exec(ctx, `insert into instance_settings (key, value) values ($1, $2)
			on conflict (key) do update set value = excluded.value, updated_at = now()`, KeyRPID, val); err != nil {
			return err
		}
		return auditTx(ctx, tx, &actor, "passkey.rp_id_accept", "settings", KeyRPID, map[string]string{"rpId": s.rpID})
	})
}

// --- webauthn.User ---

type waUser struct {
	id    []byte
	name  string
	creds []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return u.id }
func (u *waUser) WebAuthnName() string                       { return u.name }
func (u *waUser) WebAuthnDisplayName() string                { return u.name }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

type queryer interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ensureUserHandle returns the user's WebAuthn user handle, creating it (64 random bytes) the
// first time it is needed.
func ensureUserHandle(ctx context.Context, q queryer, userID uuid.UUID) ([]byte, error) {
	var h []byte
	if err := q.QueryRow(ctx, `select webauthn_user_handle from users where id = $1`, userID).Scan(&h); err != nil {
		return nil, err
	}
	if len(h) > 0 {
		return h, nil
	}
	fresh := make([]byte, 64)
	if _, err := rand.Read(fresh); err != nil {
		return nil, err
	}
	// Whoever wins the race sets it; everyone then reads the stored value.
	err := q.QueryRow(ctx, `update users set webauthn_user_handle = coalesce(webauthn_user_handle, $2) where id = $1
		returning webauthn_user_handle`, userID, fresh).Scan(&h)
	return h, err
}

func loadCredentials(ctx context.Context, q queryer, userID uuid.UUID) ([]webauthn.Credential, error) {
	rows, err := q.Query(ctx, `select credential_id, public_key, sign_count, aaguid, transports, backup_eligible, backup_state
		from webauthn_credentials where user_id = $1 order by created_at`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (webauthn.Credential, error) {
		var (
			c          webauthn.Credential
			count      int64
			aaguid     *uuid.UUID
			transports []string
		)
		if err := r.Scan(&c.ID, &c.PublicKey, &count, &aaguid, &transports, &c.Flags.BackupEligible, &c.Flags.BackupState); err != nil {
			return c, err
		}
		c.Flags.UserPresent, c.Flags.UserVerified = true, true
		c.Authenticator.SignCount = uint32(count)
		if aaguid != nil {
			c.Authenticator.AAGUID = aaguid[:]
		}
		for _, t := range transports {
			c.Transport = append(c.Transport, protocol.AuthenticatorTransport(t))
		}
		return c, nil
	})
}

func (s *Service) loadUser(ctx context.Context, q queryer, userID uuid.UUID, username string) (*waUser, error) {
	handle, err := ensureUserHandle(ctx, q, userID)
	if err != nil {
		return nil, err
	}
	creds, err := loadCredentials(ctx, q, userID)
	if err != nil {
		return nil, err
	}
	return &waUser{id: handle, name: username, creds: creds}, nil
}

// --- ceremonies ---

// CeremonyOptions is what the begin endpoints answer: the id to send back with the result and
// the WebAuthn options (PublicKeyCredentialCreationOptions or ...RequestOptions as JSON).
type CeremonyOptions struct {
	CeremonyID uuid.UUID `json:"ceremonyId"`
	PublicKey  any       `json:"publicKey"`
}

type signupPending struct {
	Username string  `json:"username"`
	Email    *string `json:"email"`
	Handle   []byte  `json:"handle"`
}

type ceremonySession struct {
	WebAuthn webauthn.SessionData `json:"webauthn"`
	Signup   *signupPending       `json:"signup,omitempty"`
}

// ceremonyBinding ties a ceremony to the session (device) that started it and to what it is for.
// The zero value binds nothing (login and signup ceremonies have no session yet).
type ceremonyBinding struct {
	session *uuid.UUID
	intent  string
}

// bindTo binds to the caller's sign-in (devices.session_id), not just its device: signing in again
// on the same device is a new session and cannot finish the earlier one's ceremony.
func bindTo(p *Principal, intent string) ceremonyBinding {
	return ceremonyBinding{session: &p.SessionID, intent: intent}
}

func (b ceremonyBinding) intentArg() *string {
	if b.intent == "" {
		return nil
	}
	return &b.intent
}

func (s *Service) saveCeremony(ctx context.Context, kind string, userID *uuid.UUID, bind ceremonyBinding, sess ceremonySession) (uuid.UUID, error) {
	raw, err := json.Marshal(sess)
	if err != nil {
		return uuid.Nil, err
	}
	id := uuid.New()
	_, err = s.pool.Exec(ctx, `insert into webauthn_ceremonies (id, user_id, kind, session, expires_at, session_id, intent) values ($1, $2, $3, $4, $5, $6, $7)`,
		id, userID, kind, raw, s.now().Add(ceremonyTTL), bind.session, bind.intentArg())
	return id, err
}

func errCeremony() *apierr.Error {
	return apierr.New(http.StatusBadRequest, "bad_request", "the passkey ceremony is unknown, expired or already used; start again")
}

// takeCeremony consumes a ceremony: it can be used once, whatever the outcome of the check that
// follows, so a challenge is never replayed.
//
// A ceremony that is bound to a session and an intent is only consumed by that session for that
// intent; any other caller gets the same error and does not burn it.
func (s *Service) takeCeremony(ctx context.Context, id uuid.UUID, kind string, userID *uuid.UUID, bind ceremonyBinding) (*ceremonySession, error) {
	var raw []byte
	err := s.pool.QueryRow(ctx, `delete from webauthn_ceremonies where id = $1 and kind = $2 and expires_at > $4
		and user_id is not distinct from $3 and session_id is not distinct from $5 and intent is not distinct from $6
		returning session`, id, kind, userID, s.now(), bind.session, bind.intentArg()).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errCeremony()
	}
	if err != nil {
		return nil, err
	}
	var sess ceremonySession
	if err := json.Unmarshal(raw, &sess); err != nil {
		return nil, errCeremony()
	}
	return &sess, nil
}

// waError turns a library failure into the API error; verification problems are client errors.
func waError(status int, what string, err error) error {
	var pe *protocol.Error
	if errors.As(err, &pe) {
		msg := what
		if status == http.StatusBadRequest && pe.Details != "" {
			msg += ": " + pe.Details
		}
		return apierr.New(status, "passkey_invalid", msg)
	}
	return err
}

func (s *Service) instanceName() string {
	_, _, n := s.policy()
	return n
}

// --- registering a passkey for an existing account ---

// Passkey is a registered credential as listed to its owner.
type Passkey struct {
	ID             uuid.UUID `json:"id"`
	CredentialID   string    `json:"credentialId"`
	Name           string    `json:"name"`
	CreatedAt      int64     `json:"createdAt"`
	LastUsedAt     *int64    `json:"lastUsedAt"`
	PRFCapable     bool      `json:"prfCapable"`
	BackupEligible bool      `json:"backupEligible"`
	BackupState    bool      `json:"backupState"`
	Transports     []string  `json:"transports"`
	AAGUID         *string   `json:"aaguid"`
}

// BeginPasskeyRegistration starts adding a passkey to the caller's account. It needs a recent
// reauth. The options always ask for the prf extension (support detection only).
func (s *Service) BeginPasskeyRegistration(ctx context.Context, p *Principal) (*CeremonyOptions, error) {
	if err := s.requirePasskeys(); err != nil {
		return nil, err
	}
	if err := s.RequireRecentReauth(p); err != nil {
		return nil, err
	}
	var username string
	if err := s.pool.QueryRow(ctx, `select username from users where id = $1`, p.UserID).Scan(&username); err != nil {
		return nil, err
	}
	u, err := s.loadUser(ctx, s.pool, p.UserID, username)
	if err != nil {
		return nil, err
	}
	if len(u.creds) >= maxPasskeys {
		return nil, apierr.New(http.StatusConflict, "conflict", fmt.Sprintf("an account can have at most %d passkeys", maxPasskeys))
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(u.creds))
	for _, c := range u.creds {
		exclude = append(exclude, c.Descriptor())
	}
	creation, sess, err := s.wa.BeginRegistration(u,
		webauthn.WithExclusions(exclude),
		webauthn.WithRegistrationRelyingPartyName(s.instanceName()),
		webauthn.WithExtensions(webauthn.WithExtensionPRFSupport(), webauthn.WithExtensionCredProps()))
	if err != nil {
		return nil, err
	}
	id, err := s.saveCeremony(ctx, ceremonyRegister, &p.UserID, bindTo(p, ""), ceremonySession{WebAuthn: *sess})
	if err != nil {
		return nil, err
	}
	return &CeremonyOptions{CeremonyID: id, PublicKey: creation.Response}, nil
}

// FinishPasskeyRegistration verifies the new credential and stores it. name may be empty.
func (s *Service) FinishPasskeyRegistration(ctx context.Context, p *Principal, ceremonyID uuid.UUID, credential json.RawMessage, name string) (*Passkey, error) {
	if err := s.requirePasskeys(); err != nil {
		return nil, err
	}
	if err := s.RequireRecentReauth(p); err != nil {
		return nil, err
	}
	name, err := cleanPasskeyName(name)
	if err != nil {
		return nil, err
	}
	sess, err := s.takeCeremony(ctx, ceremonyID, ceremonyRegister, &p.UserID, bindTo(p, ""))
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(credential)
	if err != nil {
		return nil, waError(http.StatusBadRequest, "the passkey response is malformed", err)
	}
	var username string
	if err := s.pool.QueryRow(ctx, `select username from users where id = $1`, p.UserID).Scan(&username); err != nil {
		return nil, err
	}
	u, err := s.loadUser(ctx, s.pool, p.UserID, username)
	if err != nil {
		return nil, err
	}
	cred, err := s.wa.CreateCredential(u, sess.WebAuthn, parsed)
	if err != nil {
		return nil, waError(http.StatusBadRequest, "the passkey was not accepted", err)
	}
	var out *Passkey
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := s.LockCaller(ctx, tx, p, true); err != nil {
			return err
		}
		_, n, err := lockLoginMethods(ctx, tx, p.UserID)
		if err != nil {
			return err
		}
		if n >= maxPasskeys {
			return apierr.New(http.StatusConflict, "conflict", fmt.Sprintf("an account can have at most %d passkeys", maxPasskeys))
		}
		if name == "" {
			name = fmt.Sprintf("Passkey %d", n+1)
		}
		pk, err := insertCredential(ctx, tx, p.UserID, cred, name)
		if err != nil {
			return err
		}
		out = pk
		return auditTx(ctx, tx, &p.UserID, "passkey.register", "user", p.UserID.String(),
			map[string]any{"passkeyId": pk.ID, "prfCapable": pk.PRFCapable})
	})
	if err != nil {
		return nil, err
	}
	s.securityMail(ctx, p.UserID, mail.EventPasskeyAdded)
	return out, nil
}

func cleanPasskeyName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if n := utf8.RuneCountInString(name); n > 64 {
		return "", apierr.Validation("passkey name must be at most 64 characters")
	}
	return name, nil
}

func insertCredential(ctx context.Context, tx pgx.Tx, userID uuid.UUID, c *webauthn.Credential, name string) (*Passkey, error) {
	if name == "" {
		name = "Passkey"
	}
	var aaguid *uuid.UUID
	if id, err := uuid.FromBytes(c.Authenticator.AAGUID); err == nil && id != uuid.Nil {
		aaguid = &id
	}
	transports := make([]string, 0, len(c.Transport))
	for _, t := range c.Transport {
		transports = append(transports, string(t))
	}
	prf := c.Extensions.PRFEnabled != nil && *c.Extensions.PRFEnabled
	pk := &Passkey{ID: uuid.New(), CredentialID: base64.RawURLEncoding.EncodeToString(c.ID), Name: name, PRFCapable: prf,
		BackupEligible: c.Flags.BackupEligible, BackupState: c.Flags.BackupState, Transports: transports}
	if aaguid != nil {
		v := aaguid.String()
		pk.AAGUID = &v
	}
	var created time.Time
	err := tx.QueryRow(ctx, `insert into webauthn_credentials (id, user_id, credential_id, public_key, sign_count, aaguid, transports,
			backup_eligible, backup_state, prf_capable, name) values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) returning created_at`,
		pk.ID, userID, c.ID, c.PublicKey, int64(c.Authenticator.SignCount), aaguid, transports, c.Flags.BackupEligible, c.Flags.BackupState,
		prf, name).Scan(&created)
	if err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23505" {
			return nil, apierr.New(http.StatusConflict, "conflict", "this passkey is already registered")
		}
		return nil, err
	}
	pk.CreatedAt = created.UnixMilli()
	return pk, nil
}

// ListPasskeys returns the caller's passkeys, oldest first.
func (s *Service) ListPasskeys(ctx context.Context, p *Principal) ([]Passkey, error) {
	rows, err := s.pool.Query(ctx, `select id, credential_id, name, created_at, last_used_at, prf_capable, backup_eligible, backup_state,
			transports, aaguid from webauthn_credentials where user_id = $1 order by created_at, id`, p.UserID)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Passkey, error) {
		var (
			k       Passkey
			cid     []byte
			created time.Time
			used    *time.Time
			aaguid  *uuid.UUID
		)
		if err := r.Scan(&k.ID, &cid, &k.Name, &created, &used, &k.PRFCapable, &k.BackupEligible, &k.BackupState, &k.Transports, &aaguid); err != nil {
			return k, err
		}
		k.CredentialID = base64.RawURLEncoding.EncodeToString(cid)
		k.CreatedAt = created.UnixMilli()
		if used != nil {
			v := used.UnixMilli()
			k.LastUsedAt = &v
		}
		if aaguid != nil {
			v := aaguid.String()
			k.AAGUID = &v
		}
		return k, nil
	})
	if list == nil {
		list = []Passkey{}
	}
	return list, err
}

// RenamePasskey renames one of the caller's passkeys.
func (s *Service) RenamePasskey(ctx context.Context, p *Principal, id uuid.UUID, name string) (*Passkey, error) {
	name, err := cleanPasskeyName(name)
	if err != nil {
		return nil, err
	}
	if name == "" {
		return nil, apierr.Validation("passkey name must be 1-64 characters")
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := s.LockCaller(ctx, tx, p, false); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `update webauthn_credentials set name = $3 where id = $1 and user_id = $2`, id, p.UserID, name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return apierr.NotFound("passkey not found")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	list, err := s.ListPasskeys(ctx, p)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			return &list[i], nil
		}
	}
	return nil, apierr.NotFound("passkey not found")
}

// DeletePasskey removes a passkey after a recent reauth. The last way to sign in cannot be
// removed: without a password the last passkey stays (409 last_login_method).
func (s *Service) DeletePasskey(ctx context.Context, p *Principal, id uuid.UUID) error {
	if err := s.RequireRecentReauth(p); err != nil {
		return err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// The user row lock serialises this with removing the password and with other deletions.
		if _, err := s.LockCaller(ctx, tx, p, true); err != nil {
			return err
		}
		has, count, err := lockLoginMethods(ctx, tx, p.UserID)
		if err != nil {
			return err
		}
		var credID []byte
		err = tx.QueryRow(ctx, `select credential_id from webauthn_credentials where id = $1 and user_id = $2`, id, p.UserID).Scan(&credID)
		if errors.Is(err, pgx.ErrNoRows) {
			return apierr.NotFound("passkey not found")
		}
		if err != nil {
			return err
		}
		if !has && count <= 1 {
			return errLastLoginMethod()
		}
		// Unredeemed hand-off codes the passkey vouched for (assertion for enroll/prf/reauth/login with
		// PRF) die with it.
		if _, err := tx.Exec(ctx, `delete from app_auth_codes where user_id = $1 and credential_id = $2`, p.UserID, credID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from webauthn_credentials where id = $1`, id); err != nil {
			return err
		}
		if s.onPasskeyRemoved != nil {
			if err := s.onPasskeyRemoved(ctx, tx, p.UserID, credID); err != nil {
				return err
			}
		}
		return auditTx(ctx, tx, &p.UserID, "passkey.remove", "user", p.UserID.String(), map[string]any{"passkeyId": id})
	})
	if err != nil {
		return err
	}
	s.securityMail(ctx, p.UserID, mail.EventPasskeyRemoved)
	return nil
}

// --- signing in with a passkey ---

// BeginPasskeyLogin starts a discoverable-credential sign-in (no username needed).
func (s *Service) BeginPasskeyLogin(ctx context.Context) (*CeremonyOptions, error) {
	if err := s.requirePasskeys(); err != nil {
		return nil, err
	}
	assertion, sess, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, err
	}
	id, err := s.saveCeremony(ctx, ceremonyLogin, nil, ceremonyBinding{}, ceremonySession{WebAuthn: *sess})
	if err != nil {
		return nil, err
	}
	return &CeremonyOptions{CeremonyID: id, PublicKey: assertion.Response}, nil
}

// PasskeyLoginInput is the finishing request of a passkey sign-in.
type PasskeyLoginInput struct {
	CeremonyID uuid.UUID
	Credential json.RawMessage
	Device     *DeviceInfo
}

func errPasskeyRejected() *apierr.Error {
	return apierr.New(http.StatusUnauthorized, "passkey_invalid", "the passkey was not accepted")
}

// PasskeyLogin verifies the assertion and creates a device session. A suspended account is
// refused; a sign counter that did not advance (unless both it and the stored one are 0, as with
// synced passkeys) is refused as a possible clone.
func (s *Service) PasskeyLogin(ctx context.Context, in PasskeyLoginInput) (*Session, error) {
	if err := s.requirePasskeys(); err != nil {
		return nil, err
	}
	dev, err := validateDevice(in.Device)
	if err != nil {
		return nil, err
	}
	sess, err := s.takeCeremony(ctx, in.CeremonyID, ceremonyLogin, nil, ceremonyBinding{})
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(in.Credential)
	if err != nil {
		return nil, waError(http.StatusUnauthorized, "the passkey was not accepted", err)
	}
	var found struct {
		id       uuid.UUID
		username string
		status   string
	}
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		err := s.pool.QueryRow(ctx, `select u.id, u.username, u.status from users u where u.webauthn_user_handle = $1
			and exists (select 1 from webauthn_credentials c where c.user_id = u.id and c.credential_id = $2)`, userHandle, rawID).
			Scan(&found.id, &found.username, &found.status)
		if err != nil {
			return nil, err
		}
		creds, err := loadCredentials(ctx, s.pool, found.id)
		if err != nil {
			return nil, err
		}
		return &waUser{id: userHandle, name: found.username, creds: creds}, nil
	}
	_, cred, err := s.wa.ValidatePasskeyLogin(handler, sess.WebAuthn, parsed)
	if err != nil {
		return nil, waError(http.StatusUnauthorized, "the passkey was not accepted", err)
	}
	if found.status != "active" {
		return nil, apierr.Forbidden("this account is suspended")
	}
	if cred.Authenticator.CloneWarning {
		s.counterRegression(ctx, found.id, cred.ID)
		return nil, errPasskeyRejected()
	}
	var session *Session
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// users first (lock order users -> credentials -> devices), then the credential, then the
		// device; the guard in newSession re-checks that the credential still exists.
		if err := lockForSession(ctx, tx, found.id, sessionGuard{credentialID: cred.ID}); err != nil {
			return err
		}
		if err := touchCredential(ctx, tx, cred); err != nil {
			return err
		}
		var (
			user    User
			created time.Time
		)
		if err := tx.QueryRow(ctx, `select id, username, email, email_verified, role, created_at from users where id = $1`, found.id).
			Scan(&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.Role, &created); err != nil {
			return err
		}
		user.CreatedAt = created.UnixMilli()
		user.Handle = s.handle(user.Username)
		var err error
		session, err = s.newSession(ctx, tx, user, dev, sessionGuard{credentialID: cred.ID})
		return err
	})
	if errors.Is(err, errCounterRaced) {
		s.counterRegression(ctx, found.id, cred.ID)
		return nil, errPasskeyRejected()
	}
	return session, err
}

var errCounterRaced = errors.New("sign counter did not advance")

// touchCredential stores the new sign counter, backup state and use time. The counter only moves
// forward (0 -> 0 allowed), so two assertions racing on the same counter cannot both succeed.
func touchCredential(ctx context.Context, tx pgx.Tx, c *webauthn.Credential) error {
	n := int64(c.Authenticator.SignCount)
	tag, err := tx.Exec(ctx, `update webauthn_credentials set sign_count = $2, backup_state = $3, last_used_at = now()
		where credential_id = $1 and (sign_count < $2 or ($2 = 0 and sign_count = 0))`, c.ID, n, c.Flags.BackupState)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errCounterRaced
	}
	return nil
}

func (s *Service) counterRegression(ctx context.Context, userID uuid.UUID, credentialID []byte) {
	_, _ = s.pool.Exec(ctx, `insert into audit_log (actor_id, action, target_type, target_id, detail) values ($1, 'passkey.counter_regression', 'user', $2, $3)`,
		userID, userID.String(), fmt.Sprintf(`{"credentialId":%q}`, base64.RawURLEncoding.EncodeToString(credentialID)))
}

// --- reauth with a passkey ---

// Intents of a reauth ceremony: what the assertion may be used for. The ceremony is bound to the
// session that asked for it and to one of these.
const (
	ReauthIntentReauth  = "reauth"   // POST /auth/reauth: recent-auth for this session
	ReauthIntentAppAuth = "app_auth" // POST /web/app-auth/complete: the assertion of an app hand-off
)

// ValidReauthIntent reports whether s names an intent; the empty string means ReauthIntentReauth.
func ValidReauthIntent(s string) bool {
	return s == "" || s == ReauthIntentReauth || s == ReauthIntentAppAuth
}

// BeginReauth starts a passkey confirmation for the caller (an allow list of their credentials).
// The ceremony belongs to the calling session and to intent ("" means ReauthIntentReauth).
func (s *Service) BeginReauth(ctx context.Context, p *Principal, intent string) (*CeremonyOptions, error) {
	if err := s.requirePasskeys(); err != nil {
		return nil, err
	}
	if !ValidReauthIntent(intent) {
		return nil, apierr.Validation("intent must be reauth or app_auth")
	}
	if intent == "" {
		intent = ReauthIntentReauth
	}
	var username string
	if err := s.pool.QueryRow(ctx, `select username from users where id = $1`, p.UserID).Scan(&username); err != nil {
		return nil, err
	}
	u, err := s.loadUser(ctx, s.pool, p.UserID, username)
	if err != nil {
		return nil, err
	}
	if len(u.creds) == 0 {
		return nil, apierr.New(http.StatusConflict, "conflict", "the account has no passkey")
	}
	// Every confirmation also asks for the PRF output over the account's salt (e2ee.md section 7):
	// the user handle is known here, which a discoverable sign-in cannot offer. Authenticators
	// without PRF ignore it. The page uses the result for the in-browser unlock and the hand-off.
	assertion, sess, err := s.wa.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired),
		webauthn.WithAssertionExtensions(webauthn.WithExtensionPRF(protocol.PRFValues{First: e2ee.PrfSalt(u.id)})))
	if err != nil {
		return nil, err
	}
	id, err := s.saveCeremony(ctx, ceremonyReauth, &p.UserID, bindTo(p, intent), ceremonySession{WebAuthn: *sess})
	if err != nil {
		return nil, err
	}
	return &CeremonyOptions{CeremonyID: id, PublicKey: assertion.Response}, nil
}

// verifyReauthAssertion checks a passkey assertion made from BeginReauth options and returns the
// credential ID that signed it.
func (s *Service) verifyReauthAssertion(ctx context.Context, p *Principal, in ReauthInput, intent string) ([]byte, error) {
	if err := s.requirePasskeys(); err != nil {
		return nil, err
	}
	sess, err := s.takeCeremony(ctx, in.CeremonyID, ceremonyReauth, &p.UserID, bindTo(p, intent))
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(in.Credential)
	if err != nil {
		return nil, waError(http.StatusUnauthorized, "the passkey was not accepted", err)
	}
	var username string
	if err := s.pool.QueryRow(ctx, `select username from users where id = $1`, p.UserID).Scan(&username); err != nil {
		return nil, err
	}
	u, err := s.loadUser(ctx, s.pool, p.UserID, username)
	if err != nil {
		return nil, err
	}
	cred, err := s.wa.ValidateLogin(u, sess.WebAuthn, parsed)
	if err != nil {
		return nil, waError(http.StatusUnauthorized, "the passkey was not accepted", err)
	}
	if cred.Authenticator.CloneWarning {
		s.counterRegression(ctx, p.UserID, cred.ID)
		return nil, errPasskeyRejected()
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return touchCredential(ctx, tx, cred) })
	if errors.Is(err, errCounterRaced) {
		s.counterRegression(ctx, p.UserID, cred.ID)
		return nil, errPasskeyRejected()
	}
	if err != nil {
		return nil, err
	}
	return cred.ID, nil
}

// --- creating an account with a passkey only ---

// PasskeySignupInput starts a passkey-only registration.
type PasskeySignupInput struct {
	Username   string
	Email      *string
	InviteCode *string
	SetupCode  *string
}

func (s *Service) requirePasswordless() error {
	if err := s.requirePasskeys(); err != nil {
		return err
	}
	if !s.passwordlessEnabled() {
		return errFeatureDisabled("registering without a password")
	}
	return nil
}

// BeginPasskeySignup validates the registration (policy, invite or setup code, username, email)
// without consuming anything, and returns the options for creating the first passkey.
func (s *Service) BeginPasskeySignup(ctx context.Context, in PasskeySignupInput) (*CeremonyOptions, error) {
	if err := s.requirePasswordless(); err != nil {
		return nil, err
	}
	username := strings.TrimSpace(in.Username)
	if !usernameRe.MatchString(username) {
		return nil, apierr.Validation("username must be 3-32 characters of a-z, 0-9 and _")
	}
	email, err := normalizeEmail(in.Email)
	if err != nil {
		return nil, err
	}
	setup := deref(in.SetupCode) != ""
	invite := deref(in.InviteCode)
	if err := s.checkSignupPolicy(setup, invite, email); err != nil {
		return nil, err
	}
	registration, _, _ := s.policy()
	switch {
	case setup:
		ok, err := instance.CheckSetupCode(ctx, s.pool, *in.SetupCode)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, apierr.Forbidden("invalid setup code")
		}
	case registration == config.RegistrationInvite:
		ok, err := instance.CheckInvite(ctx, s.pool, invite)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, apierr.New(http.StatusForbidden, "invite_required", "the invite code is invalid, expired or used up")
		}
	}
	var taken, emailTaken bool
	if err := s.pool.QueryRow(ctx, `select exists (select 1 from users where lower(username) = lower($1)),
		$2::text is not null and exists (select 1 from users where lower(email) = lower($2::text))`, username, email).Scan(&taken, &emailTaken); err != nil {
		return nil, err
	}
	if taken {
		return nil, apierr.New(http.StatusConflict, "username_taken", "this username is taken")
	}
	if emailTaken {
		return nil, apierr.New(http.StatusConflict, "email_taken", "this email address is already registered")
	}
	handle := make([]byte, 64)
	if _, err := rand.Read(handle); err != nil {
		return nil, err
	}
	u := &waUser{id: handle, name: username}
	creation, sess, err := s.wa.BeginRegistration(u,
		webauthn.WithRegistrationRelyingPartyName(s.instanceName()),
		webauthn.WithExtensions(webauthn.WithExtensionPRFSupport(), webauthn.WithExtensionCredProps()))
	if err != nil {
		return nil, err
	}
	id, err := s.saveCeremony(ctx, ceremonySignup, nil, ceremonyBinding{}, ceremonySession{WebAuthn: *sess,
		Signup: &signupPending{Username: username, Email: email, Handle: handle}})
	if err != nil {
		return nil, err
	}
	return &CeremonyOptions{CeremonyID: id, PublicKey: creation.Response}, nil
}

// PasskeySignupFinish completes a passkey-only registration.
type PasskeySignupFinish struct {
	CeremonyID uuid.UUID
	Credential json.RawMessage
	Name       string
	InviteCode *string
	SetupCode  *string
	Device     *DeviceInfo
}

// FinishPasskeySignup verifies the credential, creates the account (no password) and signs the
// device in. The username and email are the ones validated by BeginPasskeySignup.
func (s *Service) FinishPasskeySignup(ctx context.Context, in PasskeySignupFinish) (*Session, error) {
	if err := s.requirePasswordless(); err != nil {
		return nil, err
	}
	dev, err := validateDevice(in.Device)
	if err != nil {
		return nil, err
	}
	name, err := cleanPasskeyName(in.Name)
	if err != nil {
		return nil, err
	}
	sess, err := s.takeCeremony(ctx, in.CeremonyID, ceremonySignup, nil, ceremonyBinding{})
	if err != nil {
		return nil, err
	}
	if sess.Signup == nil {
		return nil, errCeremony()
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(in.Credential)
	if err != nil {
		return nil, waError(http.StatusBadRequest, "the passkey response is malformed", err)
	}
	u := &waUser{id: sess.Signup.Handle, name: sess.Signup.Username}
	cred, err := s.wa.CreateCredential(u, sess.WebAuthn, parsed)
	if err != nil {
		return nil, waError(http.StatusBadRequest, "the passkey was not accepted", err)
	}
	if name == "" {
		name = "Passkey 1"
	}
	return s.createAccount(ctx, newAccount{username: sess.Signup.Username, email: sess.Signup.Email, hash: nil,
		setupCode: in.SetupCode, inviteCode: in.InviteCode, device: dev, handle: sess.Signup.Handle, credential: cred, credName: name})
}
