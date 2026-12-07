// Package auth implements accounts, sessions and devices.
package auth

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	netmail "net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/crypto/hkdf"

	"github.com/aluo96078/shinsou_sync_service/internal/apierr"
	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/instance"
	"github.com/aluo96078/shinsou_sync_service/internal/mail"
	"github.com/aluo96078/shinsou_sync_service/internal/settings"
)

var usernameRe = regexp.MustCompile(`^[a-z0-9_]{3,32}$`)

var platforms = map[string]bool{"android": true, "ios": true, "desktop": true, "web": true}

// Wire types (api/openapi.yaml).
type (
	DeviceInfo struct {
		Name       string `json:"name"`
		Platform   string `json:"platform"`
		AppVersion string `json:"appVersion"`
		// SyncDeviceID is set by the server for a client with a stable identity (a browser's
		// device cookie): signing in again then reuses that device instead of adding one.
		SyncDeviceID string `json:"-"`
		// Web is set by the browser endpoints only (never decoded from a request): it names the channel
		// the refresh token family is issued through. The client's own `platform` decides nothing.
		Web bool `json:"-"`
		// AttemptID is the browser's sign-in attempt id (web endpoints only), kept with the web session;
		// RetireWebToken is the web session token the browser held when it signed in: that session ends in
		// the sign-in's own transaction (never read from a JSON body).
		AttemptID      string `json:"-"`
		RetireWebToken string `json:"-"`
		// InstallationIDIn and InstallationSecretIn are what the client sent (pointers: absent is not
		// the empty string, which is malformed). The app's stable installation identity is a UUID it
		// makes once and keeps across sign-outs; the secret is 32 random bytes, base64url without
		// padding (43 characters), kept in secure storage. validateDevice checks them and fills the
		// fields below; nothing else reads these two (docs/spec/passkey.md section 15).
		InstallationIDIn     *string `json:"installationId,omitempty"`
		InstallationSecretIn *string `json:"installationSecret,omitempty"`
		// InstallationID is the checked id (lower-case UUID). It is kept in the hand-off code's JSON.
		InstallationID string `json:"installationIdChecked,omitempty"`
		// InstallationSecretHash is the hex SHA-256 of the checked secret, never the secret. A value
		// sent by a client is discarded by validateDevice.
		InstallationSecretHash string `json:"installationSecretHash,omitempty"`
	}
	User struct {
		ID            uuid.UUID `json:"id"`
		Username      string    `json:"username"`
		Handle        string    `json:"handle,omitempty"`
		Email         *string   `json:"email"`
		EmailVerified bool      `json:"emailVerified"`
		Role          string    `json:"role"`
		CreatedAt     int64     `json:"createdAt"`
		// HasPassword is false for a passkey-only account; PasskeyCount is how many passkeys it has.
		HasPassword  bool `json:"hasPassword"`
		PasskeyCount int  `json:"passkeyCount"`
		// Encryption is "none", "e2ee" or "e2ee_blinded"; Epoch is users.sync_epoch (docs/spec/e2ee.md).
		Encryption string `json:"encryption"`
		Epoch      int    `json:"epoch"`
	}
	Device struct {
		ID uuid.UUID `json:"id"`
		// SessionID is the device's current sign-in (devices.session_id); it is not sent to clients
		// as part of the device, the tokens carry it.
		SessionID    uuid.UUID `json:"-"`
		SyncDeviceID string    `json:"syncDeviceId"`
		Name         string    `json:"name"`
		Platform     string    `json:"platform"`
		AppVersion   *string   `json:"appVersion"`
		CreatedAt    int64     `json:"createdAt"`
		LastSeenAt   int64     `json:"lastSeenAt"`
		Current      bool      `json:"current"`
	}
	Tokens struct {
		AccessToken          string `json:"accessToken"`
		AccessTokenExpiresAt int64  `json:"accessTokenExpiresAt"`
		RefreshToken         string `json:"refreshToken"`
		// UserID and SessionID let a client check that a refresh still belongs to the sign-in it
		// holds: another tab that signs in as someone else (or again) changes them.
		UserID    uuid.UUID `json:"userId"`
		SessionID uuid.UUID `json:"sessionId"`
		// RefreshGraceSeconds is how long a lost refresh answer may be retried with the same refresh
		// token (idempotently, docs/spec/passkey.md section 16): above 0 only when the grace is on and
		// this device is bound to an installation secret. A client retries only when it is above 0.
		RefreshGraceSeconds int `json:"refreshGraceSeconds"`
		// RefreshAttemptIds tells the client that this server records `refreshAttemptId` and answers a late
		// repeat of the same attempt with 401 refresh_retry_expired instead of revoking (section 16). Always true.
		RefreshAttemptIds bool `json:"refreshAttemptIds"`
		// WebToken is the opaque web session token of a browser sign-in (set as a cookie, never in the
		// body) and WebExpiresAt the session's absolute limit in unix milliseconds; both are empty for a
		// native sign-in, which gets a refresh token instead (docs/spec/web.md section 1).
		WebToken     string `json:"-"`
		WebExpiresAt int64  `json:"-"`
		// WebAttemptID is the sign-in attempt id the web session was made for.
		WebAttemptID string `json:"-"`
	}
	Session struct {
		Tokens
		User   User   `json:"user"`
		Device Device `json:"device"`
	}
	RegisterInput struct {
		Username   string      `json:"username"`
		Password   string      `json:"password"`
		Email      *string     `json:"email"`
		InviteCode *string     `json:"inviteCode"`
		SetupCode  *string     `json:"setupCode"`
		Device     *DeviceInfo `json:"device"`
	}
	LoginInput struct {
		Username string      `json:"username"`
		Password string      `json:"password"`
		Device   *DeviceInfo `json:"device"`
	}
)

// Principal is an authenticated caller.
type Principal struct {
	UserID   uuid.UUID
	DeviceID uuid.UUID
	// SessionID is the sign-in the access token belongs to (devices.session_id).
	SessionID    uuid.UUID
	SyncDeviceID string
	Role         string
	Expires      time.Time
	// EmailVerified is the account's current flag (read on every request).
	EmailVerified bool
	// ReauthAt is when this device last confirmed the account with a password or a passkey
	// (nil: never). RequireRecentReauth checks it against the 5 minute window.
	ReauthAt *time.Time
}

// Service is the account service.
type Service struct {
	pool   *pgxpool.Pool
	cfg    config.Config
	hasher *Hasher
	tokens *Issuer
	now    func() time.Time
	host   string
	live   *settings.Store
	mailer Mailer

	// WebAuthn relying party (passkey.go). nil when PUBLIC_URL does not allow passkeys.
	wa      *webauthn.WebAuthn
	rpID    string
	rpError error
	// onPasskeyRemoved runs inside the transaction that deletes a passkey (SetPasskeyRemovedHook).
	onPasskeyRemoved PasskeyRemovedHook
}

// Mailer queues outgoing mail. Enqueue never blocks on the network.
type Mailer interface {
	Enabled() bool
	Enqueue(m mail.Message) bool
}

// NewService creates the service. Registration and verification policy come from cfg until
// WithRuntime hands over the live settings.
func NewService(pool *pgxpool.Pool, cfg config.Config, hasher *Hasher, tokens *Issuer) *Service {
	s := &Service{pool: pool, cfg: cfg, hasher: hasher, tokens: tokens, now: time.Now}
	if u, err := url.Parse(cfg.PublicURL); err == nil {
		s.host = u.Host
	}
	s.initWebAuthn()
	return s
}

// WithRuntime attaches the live instance settings and the outgoing mail queue.
func (s *Service) WithRuntime(live *settings.Store, mailer Mailer) *Service {
	s.live, s.mailer = live, mailer
	return s
}

// policy returns the effective registration and verification policy and the instance name.
func (s *Service) policy() (registration, verification, name string) {
	if s.live != nil {
		v := s.live.Get()
		return v.Registration, v.EmailVerification, v.Name
	}
	return s.cfg.Registration, s.cfg.EmailVerification, s.cfg.InstanceName
}

func (s *Service) mailEnabled() bool { return s.mailer != nil && s.mailer.Enabled() }

// policyIn is policy read from the settings rows through q (a transaction), not from the cache.
func (s *Service) policyIn(ctx context.Context, q interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}) (registration, verification, name string, err error) {
	if s.live == nil {
		registration, verification, name = s.policy()
		return registration, verification, name, nil
	}
	v, err := s.live.Fresh(ctx, q)
	return v.Registration, v.EmailVerification, v.Name, err
}

// lockPolicy takes the shared policy advisory lock (the one PATCH /admin/settings holds exclusively),
// so the settings read afterwards in this transaction are the committed ones and cannot change until
// it ends. Call it before the user row is locked: the order is policy lock, user row, the rest.
func lockPolicy(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `select pg_advisory_xact_lock_shared($1)`, settings.E2EEPolicyLockKey)
	return err
}

// RequiresVerification reports whether the instance currently demands a verified address.
func (s *Service) RequiresVerification() bool {
	_, v, _ := s.policy()
	return v == config.EmailRequired
}

// EmailAvailable reports whether mail can be sent.
func (s *Service) EmailAvailable() bool { return s.mailEnabled() }

// Register creates an account and signs this device in.
func (s *Service) Register(ctx context.Context, in RegisterInput) (*Session, error) {
	username := strings.TrimSpace(in.Username)
	if !usernameRe.MatchString(username) {
		return nil, apierr.Validation("username must be 3-32 characters of a-z, 0-9 and _")
	}
	if err := validatePassword(in.Password); err != nil {
		return nil, err
	}
	email, err := normalizeEmail(in.Email)
	if err != nil {
		return nil, err
	}
	dev, err := validateDevice(in.Device)
	if err != nil {
		return nil, err
	}
	if err := s.checkSignupPolicy(deref(in.SetupCode) != "", deref(in.InviteCode), email); err != nil {
		return nil, err
	}
	hash, err := s.hasher.Hash(in.Password)
	if err != nil {
		return nil, err
	}
	return s.createAccount(ctx, newAccount{username: username, email: email, hash: &hash,
		setupCode: in.SetupCode, inviteCode: in.InviteCode, device: dev})
}

// checkSignupPolicy applies the registration and email policies that do not need the database.
func (s *Service) checkSignupPolicy(setup bool, invite string, email *string) error {
	registration, verification, _ := s.policy()
	return checkSignupValues(registration, verification, setup, invite, email)
}

func checkSignupValues(registration, verification string, setup bool, invite string, email *string) error {
	if !setup {
		switch registration {
		case config.RegistrationClosed:
			return apierr.New(http.StatusForbidden, "registration_closed", "registration is closed on this server")
		case config.RegistrationInvite:
			if invite == "" {
				return apierr.New(http.StatusForbidden, "invite_required", "an invite code is required to register")
			}
		}
	}
	if verification == config.EmailRequired && email == nil {
		return apierr.New(http.StatusUnprocessableEntity, "email_required", "an email address is required to register on this server")
	}
	return nil
}

// newAccount is what createAccount needs. hash is nil for a passkey-only account, which then
// carries the WebAuthn user handle and the credential it registered with.
type newAccount struct {
	username   string
	email      *string
	hash       *string
	setupCode  *string
	inviteCode *string
	device     DeviceInfo
	handle     []byte
	credential *webauthn.Credential
	credName   string
}

// createAccount inserts the user (consuming the setup code or invite) and signs the device in.
func (s *Service) createAccount(ctx context.Context, in newAccount) (*Session, error) {
	setup := deref(in.setupCode) != ""
	invite := deref(in.inviteCode)
	// A passkey-only account is created under the passkey advisory lock, with the policy read from the
	// database inside it (see settings.PasskeyLockKey): disabling passkeys counts such accounts under
	// the same lock.
	passkeyOnly := in.credential != nil
	// The policy may have changed since the registration began (a passkey ceremony takes a while):
	// apply it again, at the point the account is created.
	if err := s.checkSignupPolicy(setup, invite, in.email); err != nil {
		return nil, err
	}
	_, _, instanceName := s.policy()
	var (
		session      *Session
		mailToken    string
		verification string
	)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Under the advisory lock, read every account-creation policy once, from the database, and
		// check them all before an invite is consumed or anything is written.
		registration, ver, err := s.lockSignupPolicy(ctx, tx, passkeyOnly, setup, invite, in.email)
		if err != nil {
			return err
		}
		verification = ver
		role := "user"
		switch {
		case setup:
			ok, err := instance.ConsumeSetupCode(ctx, tx, *in.setupCode)
			if err != nil {
				return err
			}
			if !ok {
				return apierr.Forbidden("invalid setup code")
			}
			role = "admin"
		case registration == config.RegistrationInvite:
			ok, err := instance.ConsumeInvite(ctx, tx, invite)
			if err != nil {
				return err
			}
			if !ok {
				return apierr.New(http.StatusForbidden, "invite_required", "the invite code is invalid, expired or used up")
			}
		}

		user := User{ID: uuid.New(), Username: in.username, Email: in.email, Role: role}
		var created time.Time
		err = tx.QueryRow(ctx, `insert into users (id, username, email, password_hash, role, webauthn_user_handle)
			values ($1, $2, $3, $4, $5, $6) returning created_at`, user.ID, in.username, in.email, in.hash, role, in.handle).Scan(&created)
		if err != nil {
			var pg *pgconn.PgError
			if errors.As(err, &pg) && pg.Code == "23505" {
				if strings.Contains(pg.ConstraintName, "email") {
					return apierr.New(http.StatusConflict, "email_taken", "this email address is already registered")
				}
				return apierr.New(http.StatusConflict, "username_taken", "this username is taken")
			}
			return err
		}
		user.CreatedAt = created.UnixMilli()
		user.Handle = s.handle(in.username)
		if role == "admin" {
			_, err = tx.Exec(ctx, `insert into audit_log (actor_id, action, target_type, target_id) values ($1, 'user.admin_bootstrap', 'user', $2)`, user.ID, user.ID.String())
			if err != nil {
				return err
			}
		}
		if in.credential != nil {
			if _, err := insertCredential(ctx, tx, user.ID, in.credential, in.credName); err != nil {
				return err
			}
			if err := auditTx(ctx, tx, &user.ID, "passkey.register", "user", user.ID.String(), map[string]any{"signup": true}); err != nil {
				return err
			}
		}
		if in.email != nil && verification != config.EmailDisabled && s.mailEnabled() {
			if mailToken, err = insertMailToken(ctx, tx, user.ID, purposeVerify, *in.email, verifyTTL); err != nil {
				return err
			}
		}
		session, err = s.newSession(ctx, tx, user, in.device, sessionGuard{})
		return err
	})
	if err != nil {
		return nil, err
	}
	if mailToken != "" {
		s.mailer.Enqueue(mail.VerifyEmail(instanceName, s.cfg.PublicURL, *in.email, mailToken))
	}
	return session, nil
}

// Login verifies the password and creates a new device session.
func (s *Service) Login(ctx context.Context, in LoginInput) (*Session, error) {
	dev, err := validateDevice(in.Device)
	if err != nil {
		return nil, err
	}
	var (
		user    User
		hash    *string
		status  string
		created time.Time
	)
	err = s.pool.QueryRow(ctx, `select id, username, email, email_verified, role, status, password_hash, created_at
		from users where lower(username) = lower($1)`, strings.TrimSpace(in.Username)).
		Scan(&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.Role, &status, &hash, &created)
	if errors.Is(err, pgx.ErrNoRows) {
		s.hasher.DummyVerify(in.Password)
		return nil, errInvalidCredentials()
	}
	if err != nil {
		return nil, err
	}
	if hash == nil {
		// A passkey-only account answers exactly like a wrong password.
		s.hasher.DummyVerify(in.Password)
		return nil, errInvalidCredentials()
	}
	if !s.hasher.Verify(in.Password, *hash) {
		return nil, errInvalidCredentials()
	}
	if status != "active" {
		return nil, apierr.Forbidden("this account is suspended")
	}
	user.CreatedAt = created.UnixMilli()
	user.Handle = s.handle(user.Username)
	var session *Session
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		session, err = s.newSession(ctx, tx, user, dev, sessionGuard{passwordHash: hash, checkPassword: true})
		return err
	})
	if err != nil {
		return nil, err
	}
	return session, nil
}

func errInvalidCredentials() *apierr.Error {
	return apierr.New(http.StatusUnauthorized, "invalid_credentials", "wrong username or password")
}

// sessionGuard is what a sign-in verified outside the transaction and must still hold when the
// session is created, under the user row lock.
type sessionGuard struct {
	// passwordHash, when checkPassword, is the hash the password was verified against.
	passwordHash  *string
	checkPassword bool
	// credentialID, when set, is the passkey that signed; it must still exist.
	credentialID []byte
}

// lockForSession is the first step of every transaction that creates a session. Lock order of all
// sign-in paths: users (FOR UPDATE) -> credentials / hand-off codes -> devices. It re-reads the
// account (deleted or suspended meanwhile) and re-checks what the sign-in relied on, so a password
// change, removal or passkey deletion that committed after the verification refuses the sign-in.
func lockForSession(ctx context.Context, tx pgx.Tx, userID uuid.UUID, g sessionGuard) error {
	var (
		status string
		hash   *string
	)
	err := tx.QueryRow(ctx, `select status, password_hash from users where id = $1 for update`, userID).Scan(&status, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return errInvalidCredentials()
	}
	if err != nil {
		return err
	}
	if status != "active" {
		return apierr.Forbidden("this account is suspended")
	}
	if g.checkPassword && (hash == nil || g.passwordHash == nil || *hash != *g.passwordHash) {
		return errInvalidCredentials()
	}
	if g.credentialID != nil {
		var ok bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from webauthn_credentials where user_id = $1 and credential_id = $2)`,
			userID, g.credentialID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return errPasskeyRejected()
		}
	}
	return nil
}

func (s *Service) newSession(ctx context.Context, tx pgx.Tx, user User, info DeviceInfo, g sessionGuard) (*Session, error) {
	if err := lockForSession(ctx, tx, user.ID, g); err != nil {
		return nil, err
	}
	if info.Web {
		if err := s.lockWebDevices(ctx, tx, user.ID, info); err != nil {
			return nil, err
		}
	}
	dev, err := s.createDevice(ctx, tx, user.ID, info)
	if err != nil {
		return nil, err
	}
	channel := "native"
	if info.Web {
		channel = "web"
	}
	tokens, err := s.issueTokens(ctx, tx, user.ID, dev.ID, dev.SessionID, channel)
	if err != nil {
		return nil, err
	}
	if info.Web {
		if tokens.WebToken, tokens.WebExpiresAt, err = s.createWebSession(ctx, tx, user.ID, dev.ID, dev.SessionID, info.AttemptID); err != nil {
			return nil, err
		}
		tokens.WebAttemptID = info.AttemptID
		// The session the browser held until now ends in this transaction, or the sign-in does not happen.
		if err := s.retireWebSession(ctx, tx, info.RetireWebToken, dev.ID); err != nil {
			return nil, err
		}
	}
	// Signing in is itself a fresh confirmation of the account.
	if _, err := tx.Exec(ctx, `update devices set reauth_at = $2 where id = $1`, dev.ID, s.now()); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `select password_hash is not null, (select count(*)::int from webauthn_credentials where user_id = $1),
			encryption, sync_epoch from users where id = $1`, user.ID).
		Scan(&user.HasPassword, &user.PasskeyCount, &user.Encryption, &user.Epoch); err != nil {
		return nil, err
	}
	return &Session{Tokens: tokens, User: user, Device: dev}, nil
}

func (s *Service) createDevice(ctx context.Context, tx pgx.Tx, userID uuid.UUID, info DeviceInfo) (Device, error) {
	if info.SyncDeviceID != "" {
		return s.claimDevice(ctx, tx, userID, info)
	}
	if info.InstallationID != "" && info.InstallationSecretHash != "" {
		return s.claimInstallation(ctx, tx, userID, info)
	}
	// No installation identity, or no secret to prove it: always a new device, never a claim.
	return s.insertDevice(ctx, tx, userID, info, false)
}

// insertDevice creates a device with a random sync device id. With installation set the row also
// records the installation id and the hash of its secret (nil when the insert lost a race for the
// installation: the caller looks again).
func (s *Service) insertDevice(ctx context.Context, tx pgx.Tx, userID uuid.UUID, info DeviceInfo, installation bool) (Device, error) {
	var hash []byte
	instID := ""
	if installation {
		hash, _ = hex.DecodeString(info.InstallationSecretHash)
		instID = info.InstallationID
	}
	for range 5 {
		var rnd [6]byte
		_, _ = rand.Read(rnd[:])
		d := Device{ID: uuid.New(), SyncDeviceID: info.Platform + "-" + hex.EncodeToString(rnd[:]), Name: info.Name,
			Platform: info.Platform, Current: true}
		if info.AppVersion != "" {
			v := info.AppVersion
			d.AppVersion = &v
		}
		var created time.Time
		err := tx.QueryRow(ctx, `insert into devices (id, user_id, sync_device_id, name, platform, app_version, installation_id, installation_secret_hash)
			values ($1, $2, $3, $4, $5, $6, nullif($7, '')::uuid, $8)
			on conflict do nothing returning created_at, session_id`,
			d.ID, userID, d.SyncDeviceID, d.Name, d.Platform, d.AppVersion, instID, hash).Scan(&created, &d.SessionID)
		if errors.Is(err, pgx.ErrNoRows) {
			if installation {
				return Device{}, errInstallationRace
			}
			continue
		}
		if err != nil {
			return Device{}, err
		}
		d.CreatedAt = created.UnixMilli()
		d.LastSeenAt = d.CreatedAt
		return d, nil
	}
	return Device{}, errors.New("could not allocate a sync device id")
}

// installationSecretHash checks an installation secret (exactly 43 characters, then strict base64url of
// 32 bytes) and returns the hex SHA-256 of the decoded bytes. 422 validation_failed otherwise.
func installationSecretHash(secret string) (string, error) {
	if len(secret) != 43 {
		return "", apierr.Validation("installationSecret must be 32 bytes, base64url without padding (43 characters)")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(secret)
	if err != nil || len(raw) != 32 {
		return "", apierr.Validation("installationSecret must be 32 bytes, base64url without padding (43 characters)")
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ParseInstallationSecret reads an installationSecret request member given as raw JSON: absent and
// null are the same (nil: no secret), a string is returned for the format check, anything else (a
// number, an object, ...) is 422.
func ParseInstallationSecret(raw json.RawMessage) (*string, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return nil, nil
	}
	var s string
	if err := json.Unmarshal(t, &s); err != nil {
		return nil, apierr.Validation("installationSecret must be a string of 43 base64url characters")
	}
	return &s, nil
}

// InstallationSecretHashBytes checks a secret as validateDevice does and returns its SHA-256.
func InstallationSecretHashBytes(secret string) ([]byte, error) {
	h, err := installationSecretHash(secret)
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(h)
}

var errInstallationRace = errors.New("auth: the installation's device was created meanwhile")

// claimInstallation gives an app installation its device. A device is located by all three of
// (user_id, installation_id, secret hash) and the hash is compared again in constant time. Only a
// device found that way and not signed out or deleted by the user is claimed: it keeps its device id
// and sync device id, gets a new session (the old tokens stop working) and loses its refresh tokens
// and unredeemed hand-off codes. In every other case (nothing found: an unknown id, a wrong secret)
// the sign-in creates a new device that records this installation id and hash; the lookup by all
// three means other secrets are never touched or locked, so the answer, the work done and the
// timing do not depend on whether the id is already in use.
func (s *Service) claimInstallation(ctx context.Context, tx pgx.Tx, userID uuid.UUID, info DeviceInfo) (Device, error) {
	want, err := hex.DecodeString(info.InstallationSecretHash)
	if err != nil || len(want) != sha256.Size {
		return s.insertDevice(ctx, tx, userID, info, false)
	}
	// An earlier sign-in's unredeemed hand-off codes die first (codes are locked before devices).
	if _, err := tx.Exec(ctx, `delete from app_auth_codes where source_device_id in
		(select id from devices where user_id = $1 and installation_id = $2 and installation_secret_hash = $3)`,
		userID, info.InstallationID, want); err != nil {
		return Device{}, err
	}
	for range 5 {
		var (
			id      uuid.UUID
			revoked *time.Time
			have    []byte
		)
		err := tx.QueryRow(ctx, `select id, revoked_at, installation_secret_hash from devices
			where user_id = $1 and installation_id = $2 and installation_secret_hash = $3 for update`,
			userID, info.InstallationID, want).Scan(&id, &revoked, &have)
		switch {
		case err == nil && subtle.ConstantTimeCompare(have, want) == 1:
			if revoked == nil {
				d := Device{ID: id, Name: info.Name, Platform: info.Platform, Current: true}
				if info.AppVersion != "" {
					v := info.AppVersion
					d.AppVersion = &v
				}
				var created, seen time.Time
				err = tx.QueryRow(ctx, `update devices set name = $2, platform = $3, app_version = $4, last_seen_at = now(),
					session_id = gen_random_uuid() where id = $1 returning sync_device_id, created_at, last_seen_at, session_id`,
					id, d.Name, d.Platform, d.AppVersion).Scan(&d.SyncDeviceID, &created, &seen, &d.SessionID)
				if err != nil {
					return Device{}, err
				}
				if _, err := tx.Exec(ctx, `delete from refresh_tokens where device_id = $1`, id); err != nil {
					return Device{}, err
				}
				d.CreatedAt, d.LastSeenAt = created.UnixMilli(), seen.UnixMilli()
				return d, nil
			}
			// The user signed this device out: it is never revived. It is replaced by a new row
			// (the same installation, a new device id), and its staged transitions go with it.
			if _, err := tx.Exec(ctx, `delete from devices where id = $1`, id); err != nil {
				return Device{}, err
			}
		case err == nil, errors.Is(err, pgx.ErrNoRows):
		default:
			return Device{}, err
		}
		d, err := s.insertDevice(ctx, tx, userID, info, true)
		if errors.Is(err, errInstallationRace) {
			continue // another sign-in of this installation created the row meanwhile: look again
		}
		return d, err
	}
	return Device{}, errors.New("could not claim the installation's device")
}

// claimDevice gives a client with a stable identity its one device of this account. A device that
// is still signed in is kept, and its earlier refresh tokens stop working: the client holds a
// single session. A signed-out one is replaced by a new row, never revived, so access tokens
// issued before the sign-out stay dead. The row is locked first, so a concurrent sign-out either
// is seen here or waits and then ends the new session too.
func (s *Service) claimDevice(ctx context.Context, tx pgx.Tx, userID uuid.UUID, info DeviceInfo) (Device, error) {
	d := Device{SyncDeviceID: info.SyncDeviceID, Name: info.Name, Platform: info.Platform, Current: true} // a browser: no installation columns
	if info.AppVersion != "" {
		v := info.AppVersion
		d.AppVersion = &v
	}
	// An earlier sign-in's unredeemed hand-off codes die first (codes are locked before devices).
	if _, err := tx.Exec(ctx, `delete from app_auth_codes where source_device_id in
		(select id from devices where user_id = $1 and sync_device_id = $2)`, userID, d.SyncDeviceID); err != nil {
		return Device{}, err
	}
	for range 5 {
		var (
			id            uuid.UUID
			sessionID     uuid.UUID
			revoked       *time.Time
			created, seen time.Time
		)
		err := tx.QueryRow(ctx, `select id, revoked_at from devices where user_id = $1 and sync_device_id = $2 for update`,
			userID, d.SyncDeviceID).Scan(&id, &revoked)
		switch {
		case err == nil && revoked == nil:
			// A new sign-in on a kept device is a new session: the old access tokens stop working.
			err = tx.QueryRow(ctx, `update devices set name = $2, platform = $3, app_version = $4, last_seen_at = now(),
				session_id = gen_random_uuid() where id = $1 returning created_at, last_seen_at, session_id`,
				id, d.Name, d.Platform, d.AppVersion).Scan(&created, &seen, &sessionID)
			if err != nil {
				return Device{}, err
			}
			if _, err := tx.Exec(ctx, `delete from refresh_tokens where device_id = $1`, id); err != nil {
				return Device{}, err
			}
			// the earlier sign-in's web session ends with its session id
			if _, err := tx.Exec(ctx, `delete from web_sessions where device_id = $1`, id); err != nil {
				return Device{}, err
			}
		case err == nil || errors.Is(err, pgx.ErrNoRows):
			if err == nil {
				if _, err := tx.Exec(ctx, `delete from devices where id = $1`, id); err != nil {
					return Device{}, err
				}
			}
			id = uuid.New()
			err = tx.QueryRow(ctx, `insert into devices (id, user_id, sync_device_id, name, platform, app_version)
				values ($1, $2, $3, $4, $5, $6)
				on conflict (user_id, sync_device_id) do nothing returning created_at, last_seen_at, session_id`,
				id, userID, d.SyncDeviceID, d.Name, d.Platform, d.AppVersion).Scan(&created, &seen, &sessionID)
			if errors.Is(err, pgx.ErrNoRows) {
				continue // another sign-in of this browser created the row meanwhile: claim that one
			}
			if err != nil {
				return Device{}, err
			}
		default:
			return Device{}, err
		}
		d.ID, d.SessionID = id, sessionID
		d.CreatedAt = created.UnixMilli()
		d.LastSeenAt = seen.UnixMilli()
		return d, nil
	}
	return Device{}, errors.New("could not claim the browser's device")
}

// issueTokens signs an access token and creates a refresh token of the given channel ("web" or
// "native"): the endpoint that issues it decides, not the device's self-declared platform, and a
// rotation passes on the channel of the (locked) parent row.
func (s *Service) issueTokens(ctx context.Context, tx pgx.Tx, userID, deviceID, sessionID uuid.UUID, channel string) (Tokens, error) {
	now := s.now()
	access, exp, err := s.tokens.Sign(userID, deviceID, sessionID, now)
	if err != nil {
		return Tokens{}, err
	}
	var bound bool
	if err := tx.QueryRow(ctx, `select installation_secret_hash is not null from devices where id = $1`, deviceID).Scan(&bound); err != nil {
		return Tokens{}, err
	}
	if channel == "web" {
		// A browser holds a web session (createWebSession), not a refresh token.
		return Tokens{AccessToken: access, AccessTokenExpiresAt: exp.UnixMilli(), UserID: userID, SessionID: sessionID}, nil
	}
	refresh, hash := NewRefreshToken()
	if _, err := tx.Exec(ctx, `insert into refresh_tokens (token_hash, device_id, expires_at, channel) values ($1, $2, $3, $4)`,
		hash, deviceID, now.Add(s.cfg.RefreshTokenTTL), channel); err != nil {
		return Tokens{}, err
	}
	return Tokens{AccessToken: access, AccessTokenExpiresAt: exp.UnixMilli(), RefreshToken: refresh, UserID: userID, SessionID: sessionID,
		RefreshGraceSeconds: s.graceSeconds(bound), RefreshAttemptIds: true}, nil
}

// RefreshBinding says who presents a refresh token, for the retry grace. Web is a browser cookie
// refresh (CSRF-protected, no installation secret). Otherwise SecretHash is the SHA-256 of the
// installation secret the app sent with the request (nil: none).
type RefreshBinding struct {
	Web        bool
	SecretHash []byte
	// AttemptHash is the SHA-256 of the request's refreshAttemptId (nil: none was sent).
	AttemptHash []byte
}

// Refresh rotates a refresh token. Presenting an already rotated token revokes the device, except for
// the retry grace: within RefreshGrace of the rotation, while the token it issued has not been used,
// and from a presenter bound to the device (see RefreshBinding), the rotated token is answered with
// the same child refresh token again (and a fresh access token). The device is not revoked and the
// child stays valid; once the child is used, presenting the old token again is reuse.
func (s *Service) Refresh(ctx context.Context, token string, bind RefreshBinding) (*Tokens, error) {
	hash := HashRefreshToken(token)
	var (
		result  *Tokens
		failure error
	)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var (
			deviceID, userID uuid.UUID
			sessionID        uuid.UUID
			expires          time.Time
			rotated          *time.Time
			revoked          *time.Time
			status           string
			rotatedTo        []byte
			rotatedChild     []byte
			rotatedAttempt   []byte
			withinGrace      bool
			deviceHash       []byte
			channel          *string
		)
		// The device row is locked before the token row, the order sign-in and sign-out use, so a
		// refresh that meets one of them waits instead of deadlocking.
		err := tx.QueryRow(ctx, `select d.id from refresh_tokens rt join devices d on d.id = rt.device_id
			where rt.token_hash = $1 for update of d`, hash).Scan(&deviceID)
		if errors.Is(err, pgx.ErrNoRows) {
			failure = apierr.Unauthorized("invalid refresh token")
			return nil
		}
		if err != nil {
			return err
		}
		// The grace is measured with the clock read now, after the device lock was granted (a wait
		// for the lock does not count as time inside the grace, and may take it past its end).
		err = tx.QueryRow(ctx, `select rt.device_id, d.user_id, d.session_id, rt.expires_at, rt.rotated_at, d.revoked_at, u.status,
				rt.rotated_to, rt.rotated_child, d.installation_secret_hash, rt.channel, rt.rotated_attempt,
				(rt.rotated_at is not null and rt.rotated_at > clock_timestamp() - make_interval(secs => $2))
			from refresh_tokens rt join devices d on d.id = rt.device_id join users u on u.id = d.user_id
			where rt.token_hash = $1 for update of rt`, hash, s.cfg.RefreshGrace.Seconds()).
			Scan(&deviceID, &userID, &sessionID, &expires, &rotated, &revoked, &status, &rotatedTo, &rotatedChild, &deviceHash, &channel, &rotatedAttempt, &withinGrace)
		if errors.Is(err, pgx.ErrNoRows) {
			failure = apierr.Unauthorized("invalid refresh token")
			return nil
		}
		if err != nil {
			return err
		}
		if revoked != nil || status != "active" {
			failure = apierr.Unauthorized("this device has been signed out")
			return nil
		}
		// The channel the family was issued through must be the one it is presented on: an app's
		// token is not a cookie and a cookie is not an app's token. Rows from before the column count
		// as native. Nothing is revoked (a wrong door is not a theft signal by itself).
		issued := "native"
		if channel != nil {
			issued = *channel
		}
		presented := "native"
		if bind.Web {
			presented = "web"
		}
		if issued != presented {
			failure = apierr.Unauthorized("invalid refresh token")
			return nil
		}
		if rotated != nil {
			// The idempotent retry (not bounded by the parent's own expiry: the grace counts from the rotation):
			// the same child is returned as many times as asked while it has not
			// been used. Only the holder of the rotated token can decrypt it, and a native client must
			// also prove the installation secret the device was bound to.
			if s.cfg.RefreshGrace > 0 && withinGrace && len(rotatedChild) > 0 && len(rotatedTo) > 0 &&
				(bind.Web || (len(deviceHash) == sha256.Size && len(bind.SecretHash) == sha256.Size && subtle.ConstantTimeCompare(deviceHash, bind.SecretHash) == 1)) {
				var childUnused bool
				if err := tx.QueryRow(ctx, `select exists (select 1 from refresh_tokens where token_hash = $1 and device_id = $2 and rotated_at is null)`,
					rotatedTo, deviceID).Scan(&childUnused); err != nil {
					return err
				}
				if childUnused {
					if child, ok := openChild(token, rotatedChild); ok && bytes.Equal(HashRefreshToken(child), rotatedTo) {
						access, exp, err := s.tokens.Sign(userID, deviceID, sessionID, s.now())
						if err != nil {
							return err
						}
						result = &Tokens{AccessToken: access, AccessTokenExpiresAt: exp.UnixMilli(), RefreshToken: child,
							UserID: userID, SessionID: sessionID, RefreshGraceSeconds: s.graceSeconds(deviceHash != nil), RefreshAttemptIds: true}
						return nil
					}
				}
			}
			// A late repeat of the attempt that made the rotation (the same refreshAttemptId, and a bound
			// presenter: the installation secret when the device has one): not reuse. Nothing is issued and
			// nothing is revoked; the chain the first attempt made goes on.
			if len(bind.AttemptHash) == sha256.Size && len(rotatedAttempt) == sha256.Size && subtle.ConstantTimeCompare(rotatedAttempt, bind.AttemptHash) == 1 &&
				(len(deviceHash) == 0 || (len(bind.SecretHash) == sha256.Size && subtle.ConstantTimeCompare(deviceHash, bind.SecretHash) == 1)) {
				failure = apierr.New(http.StatusUnauthorized, "refresh_retry_expired", "this refresh was already done; use the tokens it returned")
				return nil
			}
			// Beyond the grace, the child already used, a presenter that is not bound, or no retry copy
			// left: reuse. The device is signed out.
			if err := revokeDevice(ctx, tx, deviceID); err != nil {
				return err
			}
			failure = apierr.New(http.StatusUnauthorized, "refresh_token_reused", "refresh token was already used; the device has been signed out")
			return nil // commit the revocation
		}
		if !expires.After(s.now()) {
			failure = apierr.Unauthorized("refresh token expired")
			return nil
		}
		if _, err := tx.Exec(ctx, `update devices set last_seen_at = now() where id = $1`, deviceID); err != nil {
			return err
		}
		t, err := s.issueTokens(ctx, tx, userID, deviceID, sessionID, issued)
		if err != nil {
			return err
		}
		// The child is kept encrypted with a key only the holder of this token can derive, for the
		// grace period or until the child is first used.
		var sealed []byte
		if s.cfg.RefreshGrace > 0 {
			sealed = sealChild(token, t.RefreshToken)
		}
		// Everything that may block comes first; rotated_at is written last. It is the moment of the
		// rotation (clock_timestamp, not the start of the transaction): a rotation that waited for the
		// device lock or for a row must not start with part of its grace already spent. The child
		// remembers its parent, so clearing the parent's copy is a key lookup.
		childHash := HashRefreshToken(t.RefreshToken)
		if _, err := tx.Exec(ctx, `update refresh_tokens set rotated_from = $2 where token_hash = $1`, childHash, hash); err != nil {
			return err
		}
		// This token's first use: the copy its parent kept for retries is no longer needed.
		if _, err := tx.Exec(ctx, `update refresh_tokens p set rotated_child = null from refresh_tokens c
			where c.token_hash = $1 and p.token_hash = c.rotated_from and p.rotated_child is not null`, hash); err != nil {
			return err
		}
		// The attempt id is recorded only for a presenter that is bound: on a device with an installation
		// secret hash, only when this first rotation proved the secret too (the rotation itself needs no
		// secret and is unchanged). Otherwise a thief who rotated without the secret would plant an id.
		var attemptToRecord []byte
		if len(deviceHash) == 0 || (len(bind.SecretHash) == sha256.Size && subtle.ConstantTimeCompare(deviceHash, bind.SecretHash) == 1) {
			attemptToRecord = bind.AttemptHash
		}
		if _, err := tx.Exec(ctx, `update refresh_tokens set rotated_at = clock_timestamp(), rotated_to = $2, rotated_child = $3, rotated_attempt = $4 where token_hash = $1`,
			hash, childHash, sealed, nilIfEmpty(attemptToRecord)); err != nil {
			return err
		}
		result = &t
		return nil
	})
	if err != nil {
		return nil, err
	}
	if failure != nil {
		return nil, failure
	}
	return result, nil
}

// graceSeconds is what a response tells the client about the retry grace: the grace in whole seconds
// when it is on and this device is bound to an installation secret (so the client can use it), else 0.
func (s *Service) graceSeconds(bound bool) int {
	if !bound || s.cfg.RefreshGrace <= 0 {
		return 0
	}
	// floor(grace): a sub-second grace is announced as 0 (the client must not rely on a retry).
	return int(s.cfg.RefreshGrace / time.Second)
}

// childKey derives the key that seals a child refresh token from the token that was rotated.
func childKey(parent string) []byte {
	key := make([]byte, 32)
	_, _ = io.ReadFull(hkdf.New(sha256.New, []byte(parent), nil, []byte("shx-refresh-child/v1")), key)
	return key
}

func sealChild(parent, child string) []byte {
	block, err := aes.NewCipher(childKey(parent))
	if err != nil {
		return nil
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil
	}
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	return gcm.Seal(nonce, nonce, []byte(child), nil)
}

func openChild(parent string, sealed []byte) (string, bool) {
	block, err := aes.NewCipher(childKey(parent))
	if err != nil {
		return "", false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(sealed) < gcm.NonceSize()+gcm.Overhead() {
		return "", false
	}
	pt, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], nil)
	if err != nil {
		return "", false
	}
	return string(pt), true
}

func revokeDevice(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) error {
	// Unredeemed hand-off codes of this device die with it: the exchange checks the source session
	// (see ExchangeAppCode) and the codes expire in 60 seconds; no lock on them is taken here, so
	// the lock order users -> app_auth_codes -> devices holds.
	if _, err := tx.Exec(ctx, `update devices set revoked_at = now() where id = $1 and revoked_at is null`, deviceID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `delete from refresh_tokens where device_id = $1 and rotated_at is null`, deviceID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `delete from web_sessions where device_id = $1`, deviceID); err != nil {
		return err
	}
	// The sealed copy of a child token (the retry grace) goes with the device: nothing is served
	// from a revoked device, and the ciphertext is not kept.
	if _, err := tx.Exec(ctx, `update refresh_tokens set rotated_child = null where device_id = $1 and rotated_child is not null`, deviceID); err != nil {
		return err
	}
	// The device's staging E2EE transition ends with it, in the same transaction (see
	// abortStaging).
	return abortStaging(ctx, tx, "device_id = $1", deviceID)
}

// abortStaging aborts the staging E2EE transitions that match cond (a condition on
// e2ee_transitions with its arguments) and deletes their staged data, in the caller's transaction.
// Every path that revokes devices calls it, after the device rows were updated: the lock order is
// devices, then the transition rows (the one the upload path uses). A transition can only be
// continued by the device that started it, so it would otherwise hold the account's one staging
// slot until it expired. No data of the account changes.
func abortStaging(ctx context.Context, tx pgx.Tx, cond string, args ...any) error {
	_, err := tx.Exec(ctx, `with t as (
			update e2ee_transitions set state = 'aborted', closed_at = now(), updated_at = now(),
				staged_count = 0, omitted_count = 0, omitted_fields = 0, staged_bytes = 0
			where state = 'staging' and `+cond+` returning pk),
		r as (delete from e2ee_transition_records where transition_pk in (select pk from t))
		delete from e2ee_transition_works where transition_pk in (select pk from t)`, args...)
	return err
}

// Authenticate validates an access token and checks that its device is still signed in.
func (s *Service) Authenticate(ctx context.Context, token string) (*Principal, error) {
	userID, deviceID, sessionID, exp, err := s.tokens.Parse(token, s.now())
	if err != nil {
		return nil, apierr.Unauthorized("invalid or expired access token")
	}
	p := &Principal{UserID: userID, DeviceID: deviceID, SessionID: sessionID, Expires: exp}
	var (
		status   string
		revoked  *time.Time
		lastSeen time.Time
	)
	err = s.pool.QueryRow(ctx, `select u.role, u.status, u.email_verified, d.sync_device_id, d.revoked_at, d.last_seen_at, d.reauth_at
		from devices d join users u on u.id = d.user_id where d.id = $1 and d.user_id = $2 and d.session_id = $3`, deviceID, userID, sessionID).
		Scan(&p.Role, &status, &p.EmailVerified, &p.SyncDeviceID, &revoked, &lastSeen, &p.ReauthAt)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (revoked != nil || status != "active")) {
		return nil, apierr.Unauthorized("this device has been signed out")
	}
	if err != nil {
		return nil, err
	}
	if s.now().Sub(lastSeen) > time.Minute {
		_, _ = s.pool.Exec(ctx, `update devices set last_seen_at = now() where id = $1`, deviceID)
	}
	return p, nil
}

// Logout signs out the calling device.
func (s *Service) Logout(ctx context.Context, p *Principal) error {
	// Conditional on the session the caller signed in with: a sign-out that arrives after the same
	// device signed in again (a new session_id) must not end the new sign-in.
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `update devices set revoked_at = now() where id = $1 and session_id = $2 and revoked_at is null`, p.DeviceID, p.SessionID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from refresh_tokens where device_id = $1 and rotated_at is null`, p.DeviceID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from web_sessions where device_id = $1`, p.DeviceID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update refresh_tokens set rotated_child = null where device_id = $1 and rotated_child is not null`, p.DeviceID); err != nil {
			return err
		}
		return abortStaging(ctx, tx, "device_id = $1", p.DeviceID)
	})
}

// Me returns the caller's account.
func (s *Service) Me(ctx context.Context, userID uuid.UUID) (*User, error) {
	return s.MeIn(ctx, s.pool, userID)
}

// Reader is what a pool or a transaction offers for reading.
type Reader interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// MeIn is Me read through q (for example a REPEATABLE READ snapshot).
func (s *Service) MeIn(ctx context.Context, q Reader, userID uuid.UUID) (*User, error) {
	var (
		u       User
		created time.Time
	)
	err := q.QueryRow(ctx, `select u.id, u.username, u.email, u.email_verified, u.role, u.created_at, u.password_hash is not null,
			(select count(*)::int from webauthn_credentials c where c.user_id = u.id), u.encryption, u.sync_epoch
		from users u where u.id = $1`, userID).
		Scan(&u.ID, &u.Username, &u.Email, &u.EmailVerified, &u.Role, &created, &u.HasPassword, &u.PasskeyCount, &u.Encryption, &u.Epoch)
	if err != nil {
		return nil, err
	}
	u.CreatedAt = created.UnixMilli()
	u.Handle = s.handle(u.Username)
	return &u, nil
}

// ListDevices returns the caller's signed-in devices.
func (s *Service) ListDevices(ctx context.Context, p *Principal) ([]Device, error) {
	return s.ListDevicesIn(ctx, s.pool, p)
}

// ListDevicesIn is ListDevices read through q.
func (s *Service) ListDevicesIn(ctx context.Context, q Reader, p *Principal) ([]Device, error) {
	rows, err := q.Query(ctx, `select id, sync_device_id, name, platform, app_version, created_at, last_seen_at
		from devices where user_id = $1 and revoked_at is null order by created_at`, p.UserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Device{}
	for rows.Next() {
		d, err := scanDevice(rows, p.DeviceID)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func scanDevice(row pgx.Row, current uuid.UUID) (Device, error) {
	var (
		d                 Device
		created, lastSeen time.Time
	)
	if err := row.Scan(&d.ID, &d.SyncDeviceID, &d.Name, &d.Platform, &d.AppVersion, &created, &lastSeen); err != nil {
		return Device{}, err
	}
	d.CreatedAt, d.LastSeenAt, d.Current = created.UnixMilli(), lastSeen.UnixMilli(), d.ID == current
	return d, nil
}

// RenameDevice renames one of the caller's devices.
func (s *Service) RenameDevice(ctx context.Context, p *Principal, id uuid.UUID, name string) (*Device, error) {
	name = strings.TrimSpace(name)
	if n := utf8.RuneCountInString(name); n < 1 || n > 64 {
		return nil, apierr.Validation("device name must be 1-64 characters")
	}
	row := s.pool.QueryRow(ctx, `update devices set name = $3 where id = $1 and user_id = $2 and revoked_at is null
		returning id, sync_device_id, name, platform, app_version, created_at, last_seen_at`, id, p.UserID, name)
	d, err := scanDevice(row, p.DeviceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, apierr.NotFound("device not found")
	}
	if err != nil {
		return nil, err
	}
	return &d, nil
}

// SignOutDevice signs out one of the caller's devices (possibly the current one). Under the
// account lock (users -> devices, the same order as every sign-in) it re-checks the caller's
// session, then locks the target and revokes it only if it is still the sign-in the caller saw when
// the request started: a device that signed in again while this waited (a new session_id) is left
// alone, 409 conflict.
func (s *Service) SignOutDevice(ctx context.Context, p *Principal, id uuid.UUID) error {
	var seen uuid.UUID
	err := s.pool.QueryRow(ctx, `select session_id from devices where id = $1 and user_id = $2 and revoked_at is null`, id, p.UserID).Scan(&seen)
	if errors.Is(err, pgx.ErrNoRows) {
		return apierr.NotFound("device not found")
	}
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := s.LockCaller(ctx, tx, p, false); err != nil {
			return err
		}
		var session uuid.UUID
		err := tx.QueryRow(ctx, `select session_id from devices where id = $1 and user_id = $2 and revoked_at is null for update`, id, p.UserID).Scan(&session)
		if errors.Is(err, pgx.ErrNoRows) {
			return apierr.NotFound("device not found")
		}
		if err != nil {
			return err
		}
		if session != seen {
			return apierr.New(http.StatusConflict, "conflict", "the device signed in again; reload the device list")
		}
		return revokeDevice(ctx, tx, id)
	})
}

func (s *Service) handle(username string) string {
	if s.host == "" {
		return ""
	}
	return "@" + username + "@" + s.host
}

func validatePassword(p string) error {
	if n := utf8.RuneCountInString(p); n < 8 || n > 256 {
		return apierr.Validation("password must be 8-256 characters")
	}
	return nil
}

func normalizeEmail(e *string) (*string, error) {
	if e == nil {
		return nil, nil
	}
	v := strings.TrimSpace(*e)
	if v == "" {
		return nil, nil
	}
	addr, err := netmail.ParseAddress(v)
	if err != nil || addr.Address != v || len(v) > 254 {
		return nil, apierr.Validation("email address is not valid")
	}
	return &v, nil
}

func validateDevice(d *DeviceInfo) (DeviceInfo, error) {
	if d == nil {
		return DeviceInfo{}, apierr.Validation("device is required")
	}
	out := DeviceInfo{Name: strings.TrimSpace(d.Name), Platform: d.Platform, AppVersion: strings.TrimSpace(d.AppVersion),
		SyncDeviceID: d.SyncDeviceID, Web: d.Web, AttemptID: d.AttemptID, RetireWebToken: d.RetireWebToken}
	if d.InstallationIDIn != nil {
		id, err := uuid.Parse(*d.InstallationIDIn)
		if err != nil || len(*d.InstallationIDIn) != 36 {
			return DeviceInfo{}, apierr.BadRequest("installationId must be a UUID")
		}
		out.InstallationID = id.String()
	}
	if d.InstallationSecretIn != nil {
		// Present means well formed, the empty string included (422). Without an installation id the
		// secret is still checked but then ignored.
		hash, err := installationSecretHash(*d.InstallationSecretIn)
		if err != nil {
			return DeviceInfo{}, err
		}
		if out.InstallationID != "" {
			out.InstallationSecretHash = hash
		}
	}
	if n := utf8.RuneCountInString(out.Name); n < 1 || n > 64 {
		return DeviceInfo{}, apierr.Validation("device name must be 1-64 characters")
	}
	if !platforms[out.Platform] {
		return DeviceInfo{}, apierr.Validation("device platform must be android, ios or desktop")
	}
	// "web" is what the browser endpoints give their own devices (d.Web, never read from a request): a
	// native client cannot claim it, or it would get native credentials for a browser device.
	if out.Platform == "web" && !d.Web {
		return DeviceInfo{}, apierr.Validation("device platform must be android, ios or desktop")
	}
	if utf8.RuneCountInString(out.AppVersion) > 64 {
		return DeviceInfo{}, apierr.Validation("appVersion is too long")
	}
	return out, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// DeviceActive reports whether this sign-in (device and session id) is still current and its account is active. Streams
// call it periodically so a revoked device is disconnected.
func (s *Service) DeviceActive(ctx context.Context, userID, deviceID, sessionID uuid.UUID) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `select exists (select 1 from devices d join users u on u.id = d.user_id
		where d.id = $1 and d.user_id = $2 and d.session_id = $3 and d.revoked_at is null and u.status = 'active')`, deviceID, userID, sessionID).Scan(&ok)
	return ok, err
}

// nilIfEmpty is b, or nil (SQL null) when it is empty.
func nilIfEmpty(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

// ParseRefreshAttemptID checks the optional refreshAttemptId of a refresh request (absent or null: none,
// the string must be 22 to 64 characters of base64url) and returns its SHA-256 (nil: none).
func ParseRefreshAttemptID(raw json.RawMessage) ([]byte, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return nil, nil
	}
	var id string
	if err := json.Unmarshal(t, &id); err != nil || !refreshAttemptRe.MatchString(id) {
		return nil, apierr.Validation("refreshAttemptId must be 22 to 64 characters of A-Z, a-z, 0-9, - and _")
	}
	sum := sha256.Sum256([]byte(id))
	return sum[:], nil
}

var refreshAttemptRe = regexp.MustCompile(`^[A-Za-z0-9_-]{22,64}$`)
