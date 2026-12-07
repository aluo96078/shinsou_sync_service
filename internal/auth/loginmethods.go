package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aluo96078/shinsou_sync_service/internal/apierr"
	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/mail"
	"github.com/aluo96078/shinsou_sync_service/internal/settings"
)

// ReauthWindow is how long a password or passkey confirmation counts as "recent".
const ReauthWindow = 5 * time.Minute

func errReauthRequired() *apierr.Error {
	return apierr.New(http.StatusForbidden, "reauth_required", "confirm with your password or a passkey first (POST /api/v1/auth/reauth)")
}

func errLastLoginMethod() *apierr.Error {
	return apierr.New(http.StatusConflict, "last_login_method", "this is the last way to sign in to the account")
}

func errFeatureDisabled(what string) *apierr.Error {
	return apierr.New(http.StatusForbidden, "feature_disabled", what+" is turned off on this server")
}

// RequireRecentReauth fails with 403 reauth_required unless the calling device confirmed the
// account with a password or a passkey during the last ReauthWindow.
func (s *Service) RequireRecentReauth(p *Principal) error {
	if p.ReauthAt == nil || s.now().Sub(*p.ReauthAt) > ReauthWindow || p.ReauthAt.After(s.now().Add(time.Minute)) {
		return errReauthRequired()
	}
	return nil
}

// Caller is the state of the calling sign-in as LockCaller read it under the user lock.
type Caller struct {
	// PasswordHash is the account's password hash at that moment (nil: passkey-only).
	PasswordHash *string
	// ReauthAt is the device's last confirmation, read under the lock.
	ReauthAt *time.Time
}

// LockCaller is the first step of every write transaction that needs a recent reauth or that adds
// or removes a login method, clears data or changes keys. In lock order it locks the user row
// (FOR UPDATE), then the calling device (FOR SHARE), and re-reads under those locks what the
// middleware saw before the transaction: the account is active, the device is not revoked, the
// device's session_id is still the caller's, and, with requireReauth, the confirmation is still
// inside the window. A revocation, sign-out or re-login that committed while this operation waited
// for the lock makes it fail (401, or 403 reauth_required) and nothing is written.
//
// Applied to: passkey register (finish), rename and delete; password set, change and remove; email
// change; account deletion; e2ee keyring PUT, transition and reset; hand-off create and deliver.
func (s *Service) LockCaller(ctx context.Context, tx pgx.Tx, p *Principal, requireReauth bool) (*Caller, error) {
	var (
		c      Caller
		status string
	)
	err := tx.QueryRow(ctx, `select status, password_hash from users where id = $1 for update`, p.UserID).Scan(&status, &c.PasswordHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, apierr.Unauthorized("this account no longer exists")
	}
	if err != nil {
		return nil, err
	}
	if status != "active" {
		return nil, apierr.Unauthorized("this account is not active")
	}
	var (
		revoked *time.Time
		session uuid.UUID
	)
	err = tx.QueryRow(ctx, `select revoked_at, session_id, reauth_at from devices where id = $1 and user_id = $2 for share`,
		p.DeviceID, p.UserID).Scan(&revoked, &session, &c.ReauthAt)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (revoked != nil || session != p.SessionID)) {
		return nil, apierr.Unauthorized("this session has ended")
	}
	if err != nil {
		return nil, err
	}
	if requireReauth {
		if err := s.RequireFreshReauth(&c); err != nil {
			return nil, err
		}
	}
	return &c, nil
}

// LockCallerDevice is the lighter sibling of LockCaller for writes that must not take the user row
// lock (the upload of staged E2EE records): it locks the caller's device row FOR SHARE, so a
// revocation or re-login of that device waits until the transaction is over, and checks under that
// lock that the session is still the caller's and the account is active. Call it first in the
// transaction, before any lock on the transition (lock order: devices before e2ee_transitions).
func (s *Service) LockCallerDevice(ctx context.Context, tx pgx.Tx, p *Principal) error {
	var (
		revoked *time.Time
		session uuid.UUID
	)
	err := tx.QueryRow(ctx, `select revoked_at, session_id from devices where id = $1 and user_id = $2 for share`, p.DeviceID, p.UserID).Scan(&revoked, &session)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (revoked != nil || session != p.SessionID)) {
		return apierr.Unauthorized("this session has ended")
	}
	if err != nil {
		return err
	}
	var status string
	err = tx.QueryRow(ctx, `select status from users where id = $1`, p.UserID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return apierr.Unauthorized("this account no longer exists")
	}
	if err != nil {
		return err
	}
	if status != "active" {
		return apierr.Unauthorized("this account is not active")
	}
	return nil
}

// RequireFreshReauth checks the confirmation read by LockCaller against the window.
func (s *Service) RequireFreshReauth(c *Caller) error {
	if c.ReauthAt == nil || s.now().Sub(*c.ReauthAt) > ReauthWindow || c.ReauthAt.After(s.now().Add(time.Minute)) {
		return errReauthRequired()
	}
	return nil
}

// confirmSensitive is the check in front of changing the address and deleting the account: the
// password when the account has one, a recent reauth when it does not. It returns the hash the
// password was verified against (nil for the reauth case); the write transaction compares it with
// the hash it reads under the lock.
func (s *Service) confirmSensitive(ctx context.Context, p *Principal, password string) (*string, error) {
	var hash *string
	if err := s.pool.QueryRow(ctx, `select password_hash from users where id = $1`, p.UserID).Scan(&hash); err != nil {
		return nil, err
	}
	if hash == nil {
		return nil, s.RequireRecentReauth(p)
	}
	if !s.hasher.Verify(password, *hash) {
		return nil, errInvalidCredentials()
	}
	return hash, nil
}

// confirmedUnderLock re-checks, with the caller locked, what confirmSensitive relied on.
func (s *Service) confirmedUnderLock(c *Caller, verified *string) error {
	if verified == nil {
		if c.PasswordHash != nil { // a password was set meanwhile: the reauth path no longer applies
			return errInvalidCredentials()
		}
		return s.RequireFreshReauth(c)
	}
	if c.PasswordHash == nil || *c.PasswordHash != *verified {
		return errInvalidCredentials()
	}
	return nil
}

// securityMail tells the account's owner about a change to the sign-in methods. Nothing is sent
// without SMTP, without an address, or to an unverified address on an instance that verifies.
func (s *Service) securityMail(ctx context.Context, userID uuid.UUID, event string) {
	if !s.mailEnabled() {
		return
	}
	var (
		email    *string
		verified bool
	)
	if err := s.pool.QueryRow(ctx, `select email, email_verified from users where id = $1`, userID).Scan(&email, &verified); err != nil || email == nil {
		return
	}
	_, verification, name := s.policy()
	if !verified && verification != config.EmailDisabled {
		return
	}
	s.mailer.Enqueue(mail.SecurityNotice(name, *email, event))
}

// auditTx appends an audit_log row; actor may be nil.
func auditTx(ctx context.Context, tx pgx.Tx, actor *uuid.UUID, action, targetType, targetID string, detail any) error {
	var raw []byte
	if detail != nil {
		var err error
		if raw, err = json.Marshal(detail); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `insert into audit_log (actor_id, action, target_type, target_id, detail) values ($1, $2, $3, $4, $5)`,
		actor, action, targetType, targetID, raw)
	return err
}

// ChangePassword updates the password and signs out every other device. An account that has a
// password must present it; an account without one (passkey-only) sets its first password after a
// recent reauth instead.
func (s *Service) ChangePassword(ctx context.Context, p *Principal, current, next string) error {
	if err := validatePassword(next); err != nil {
		return err
	}
	var hash *string
	if err := s.pool.QueryRow(ctx, `select password_hash from users where id = $1`, p.UserID).Scan(&hash); err != nil {
		return err
	}
	setting := hash == nil
	if setting {
		if err := s.RequireRecentReauth(p); err != nil {
			return err
		}
	} else if !s.hasher.Verify(current, *hash) {
		return errInvalidCredentials()
	}
	newHash, err := s.hasher.Hash(next)
	if err != nil {
		return err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		c, err := s.LockCaller(ctx, tx, p, setting)
		if err != nil {
			return err
		}
		// Changed under us (added, removed or replaced meanwhile): compare with what was verified.
		if setting != (c.PasswordHash == nil) || (!setting && *c.PasswordHash != *hash) {
			return apierr.New(http.StatusConflict, "conflict", "the account's password changed; try again")
		}
		if _, err := tx.Exec(ctx, `update users set password_hash = $2, password_changed_at = now() where id = $1`, p.UserID, newHash); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from app_auth_codes where user_id = $1 and source_device_id <> $2`, p.UserID, p.DeviceID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update devices set revoked_at = now() where user_id = $1 and id <> $2 and revoked_at is null`, p.UserID, p.DeviceID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from refresh_tokens where device_id in (select id from devices where user_id = $1 and id <> $2)`, p.UserID, p.DeviceID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from web_sessions where user_id = $1 and device_id <> $2`, p.UserID, p.DeviceID); err != nil {
			return err
		}
		// The other devices are gone, so are the staging transitions they started.
		if err := abortStaging(ctx, tx, "user_id = $1 and device_id <> $2", p.UserID, p.DeviceID); err != nil {
			return err
		}
		action := "password.change"
		if setting {
			action = "password.set"
		}
		return auditTx(ctx, tx, &p.UserID, action, "user", p.UserID.String(), nil)
	})
	if err != nil {
		return err
	}
	if setting {
		s.securityMail(ctx, p.UserID, mail.EventPasswordSet)
	}
	return nil
}

// RemovePassword turns the account into a passkey-only one. It needs a recent reauth, at least
// one passkey and the instance's passwordless setting.
func (s *Service) RemovePassword(ctx context.Context, p *Principal) error {
	if !s.passwordlessEnabled() {
		return errFeatureDisabled("passwordless sign-in")
	}
	if err := s.requirePasskeys(); err != nil {
		return err
	}
	if err := s.RequireRecentReauth(p); err != nil {
		return err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Behind the passkey advisory lock, with the passwordless policy read inside it: the instance
		// settings PATCH that disables passkeys counts the passwordless accounts under the same lock.
		if err := s.lockPasskeyPolicy(ctx, tx, true); err != nil {
			return err
		}
		if _, err := s.LockCaller(ctx, tx, p, true); err != nil {
			return err
		}
		has, count, err := lockLoginMethods(ctx, tx, p.UserID)
		if err != nil {
			return err
		}
		if !has {
			return apierr.New(http.StatusConflict, "conflict", "the account has no password")
		}
		if count < 1 {
			return errLastLoginMethod() // the password is all it has
		}
		if _, err := tx.Exec(ctx, `update users set password_hash = null, password_changed_at = now() where id = $1`, p.UserID); err != nil {
			return err
		}
		return auditTx(ctx, tx, &p.UserID, "password.remove", "user", p.UserID.String(), nil)
	})
	if err != nil {
		return err
	}
	s.securityMail(ctx, p.UserID, mail.EventPasswordRemoved)
	return nil
}

// ReauthInput confirms the account with a password or with a passkey assertion made from options
// returned by BeginReauth.
type ReauthInput struct {
	Password   string
	CeremonyID uuid.UUID
	Credential json.RawMessage
}

// Reauth marks the calling device as recently confirmed. A passkey-only account can only use a
// passkey: its (missing) password never matches.
func (s *Service) Reauth(ctx context.Context, p *Principal, in ReauthInput) error {
	if len(in.Credential) > 0 {
		if _, err := s.verifyReauthAssertion(ctx, p, in, ReauthIntentReauth); err != nil {
			return err
		}
	} else {
		if in.Password == "" {
			return apierr.Validation("password or a passkey credential is required")
		}
		if err := s.VerifyPassword(ctx, p.UserID, in.Password); err != nil {
			return err
		}
	}
	return s.stampReauth(ctx, s.pool, p)
}

// stampReauth marks the caller's sign-in as recently confirmed. It is one conditional update (user
// active, device of this user, same session, not revoked): a session that ended or was replaced while
// the confirmation ran gets 401 instead of a stamp.
func (s *Service) stampReauth(ctx context.Context, q execer, p *Principal) error {
	tag, err := q.Exec(ctx, `update devices d set reauth_at = $4 from users u
		where d.id = $1 and d.user_id = $2 and d.session_id = $3 and d.revoked_at is null and u.id = d.user_id and u.status = 'active'`,
		p.DeviceID, p.UserID, p.SessionID, s.now())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return apierr.Unauthorized("this session has ended")
	}
	return nil
}

// lockPasskeyPolicy takes the advisory lock that serialises passkey-only registration, password
// removal and the settings change that disables passkeys, then checks, against the database and not
// the cache, that passkeys (and, with passwordless, passwordless accounts) are still switched on.
func (s *Service) lockPasskeyPolicy(ctx context.Context, tx pgx.Tx, passwordless bool) error {
	if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, settings.PasskeyLockKey); err != nil {
		return err
	}
	passkeys, pwless := s.cfg.Passkeys == config.Enabled, s.cfg.Passwordless == config.Enabled
	if s.live != nil {
		v, err := s.live.Fresh(ctx, tx)
		if err != nil {
			return err
		}
		passkeys, pwless = v.Passkeys == config.Enabled, v.Passwordless == config.Enabled
	}
	if !passkeys {
		return errFeatureDisabled("passkey sign-in")
	}
	if passwordless && !pwless {
		return errFeatureDisabled("passwordless sign-in")
	}
	return nil
}

// lockSignupPolicy takes the passkey advisory lock, then reads every policy that decides whether an
// account may be created (registration, emailVerification, passkeys, passwordless) from the
// database in one go and checks them all; the invite or setup code is consumed by the caller after
// this, in the same transaction. Returns the registration and email policies it used.
func (s *Service) lockSignupPolicy(ctx context.Context, tx pgx.Tx, passkeyOnly, setup bool, invite string, email *string) (registration, verification string, err error) {
	if _, err = tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, settings.PasskeyLockKey); err != nil {
		return
	}
	registration, verification = s.cfg.Registration, s.cfg.EmailVerification
	passkeys, pwless := s.cfg.Passkeys == config.Enabled, s.cfg.Passwordless == config.Enabled
	if s.live != nil {
		v, ferr := s.live.Fresh(ctx, tx)
		if ferr != nil {
			return "", "", ferr
		}
		registration, verification = v.Registration, v.EmailVerification
		passkeys, pwless = v.Passkeys == config.Enabled, v.Passwordless == config.Enabled
	}
	if passkeyOnly {
		if !passkeys {
			return "", "", errFeatureDisabled("passkey sign-in")
		}
		if !pwless {
			return "", "", errFeatureDisabled("registering without a password")
		}
	}
	if err = checkSignupValues(registration, verification, setup, invite, email); err != nil {
		return "", "", err
	}
	return registration, verification, nil
}

// lockLoginMethods locks the user row and only then counts the login methods, in two statements.
// Under READ COMMITTED one statement that both locks and counts would count with a snapshot taken
// before the lock was granted, so two transactions that each remove one method could both see
// the other one still there. Every change to the set of login methods (removing the password,
// deleting or adding a passkey) goes through this.
func lockLoginMethods(ctx context.Context, tx pgx.Tx, userID uuid.UUID) (hasPassword bool, passkeys int, err error) {
	if err = tx.QueryRow(ctx, `select password_hash is not null from users where id = $1 for update`, userID).Scan(&hasPassword); err != nil {
		return false, 0, err
	}
	err = tx.QueryRow(ctx, `select count(*)::int from webauthn_credentials where user_id = $1`, userID).Scan(&passkeys)
	return hasPassword, passkeys, err
}
