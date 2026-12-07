package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aluo96078/shinsou_sync_service/internal/apierr"
)

// Browser hand-off for the app (docs/spec/passkey.md section 10): the app opens /app-auth in the
// system browser, the page authenticates the user (passkey or password) and calls
// CompleteAppAuth; the app gets a one-time code on its redirect_uri and exchanges it (PKCE) at
// POST /api/v1/auth/app/token.

const (
	// AppAuthCodeTTL is how long an authorization code can be exchanged.
	AppAuthCodeTTL = 60 * time.Second

	IntentLogin    = "login"
	IntentRegister = "register"
	IntentEnroll   = "enroll"
	IntentPRF      = "prf"
	// IntentReauth 讓 App 以網頁上的 Passkey 斷言確認帳號：不建立工作階段，只更新 Bearer 裝置的 reauth_at。
	IntentReauth = "reauth"

	maxSealedPRF = 4096
	minSealedPRF = 64
)

var (
	redirectDesktopRe = regexp.MustCompile(`^http://127\.0\.0\.1:([1-9][0-9]{3,4})/callback$`)
	pkceChallengeRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	pkceVerifierRe    = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	appStateRe        = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,256}$`)
)

func errInvalidGrant() *apierr.Error {
	return apierr.New(http.StatusBadRequest, "invalid_grant", "the authorization code is invalid, expired or already used")
}

// ValidAppIntent reports whether s is one of the five hand-off intents.
func ValidAppIntent(s string) bool {
	switch s {
	case IntentLogin, IntentRegister, IntentEnroll, IntentPRF, IntentReauth:
		return true
	}
	return false
}

// ValidRedirectURI accepts exactly the two forms RFC 8252 allows for this app: the custom scheme
// shinsou://auth/callback (Android, iOS) and the desktop loopback http://127.0.0.1:<port>/callback
// with a port from 1024 to 65535. No query, fragment, user info or other host.
func ValidRedirectURI(uri string) bool {
	if uri == "shinsou://auth/callback" {
		return true
	}
	m := redirectDesktopRe.FindStringSubmatch(uri)
	if m == nil {
		return false
	}
	port, err := strconv.Atoi(m[1])
	return err == nil && port >= 1024 && port <= 65535
}

// AppAuthCompleteInput is what the /app-auth page sends once the user authenticated in it.
type AppAuthCompleteInput struct {
	Intent        string
	RedirectURI   string
	CodeChallenge string
	State         string
	Device        *DeviceInfo
	// SealedPRF is K_prf sealed to the app's one-time key (b64u); the page never sends it unsealed.
	SealedPRF string
	// Assertion is a passkey assertion from the reauth options (they carry the PRF salt). It is
	// required for enroll and prf, and for any request that carries SealedPRF.
	Assertion *ReauthInput
}

// CompleteAppAuth records a one-time code for the signed-in browser session and returns the URL
// to send the browser to. The session must have been confirmed within the reauth window, which a
// sign-in or registration in the page itself satisfies; an older session has to reauthenticate
// first (403 reauth_required). For enroll, prf and reauth the page must additionally prove the same user
// with a passkey assertion: it names the credential the app gets back.
func (s *Service) CompleteAppAuth(ctx context.Context, p *Principal, in AppAuthCompleteInput) (string, error) {
	if !ValidAppIntent(in.Intent) {
		return "", apierr.Validation("intent must be login, register, enroll, prf or reauth")
	}
	if !ValidRedirectURI(in.RedirectURI) {
		return "", apierr.Validation("redirectUri must be shinsou://auth/callback or http://127.0.0.1:<port>/callback")
	}
	if !pkceChallengeRe.MatchString(in.CodeChallenge) {
		return "", apierr.Validation("codeChallenge must be a base64url SHA-256 (43 characters)")
	}
	if !appStateRe.MatchString(in.State) {
		return "", apierr.Validation("state must be 1-256 URL-safe characters")
	}
	// The address-bar hand-off never carries the secret: one that is there is ignored, not stored
	// (the page refuses it before it gets here).
	if in.Device != nil {
		d := *in.Device
		d.InstallationSecretIn = nil
		in.Device = &d
	}
	dev, err := validateDevice(in.Device)
	if err != nil {
		return "", err
	}
	if dev.Platform == "web" {
		return "", apierr.Validation("device platform must be android, ios or desktop")
	}
	var sealed []byte
	if in.SealedPRF != "" {
		if sealed, err = base64.RawURLEncoding.Strict().DecodeString(in.SealedPRF); err != nil || len(sealed) < minSealedPRF || len(sealed) > maxSealedPRF {
			return "", apierr.Validation("sealedPrf is not a valid sealed box")
		}
	}
	if in.Intent == IntentReauth && in.SealedPRF != "" {
		return "", apierr.Validation("sealedPrf is not accepted for intent reauth")
	}
	needsAssertion := in.Intent == IntentEnroll || in.Intent == IntentPRF || in.Intent == IntentReauth || sealed != nil
	if in.Intent == IntentPRF && sealed == nil {
		return "", apierr.Validation("sealedPrf is required for intent prf")
	}
	var credentialID []byte
	if in.Assertion != nil && len(in.Assertion.Credential) > 0 {
		if credentialID, err = s.verifyReauthAssertion(ctx, p, *in.Assertion, ReauthIntentAppAuth); err != nil {
			return "", err
		}
	} else {
		if needsAssertion {
			return "", apierr.Validation("a passkey assertion is required")
		}
		if err := s.RequireRecentReauth(p); err != nil {
			return "", err
		}
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	code := base64.RawURLEncoding.EncodeToString(raw)
	hash := sha256.Sum256([]byte(code))
	devJSON, err := json.Marshal(dev)
	if err != nil {
		return "", err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `insert into app_auth_codes (code_hash, user_id, code_challenge, redirect_uri, device, intent,
				sealed_prf, credential_id, expires_at, source_device_id, source_session_id) values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			hash[:], p.UserID, in.CodeChallenge, in.RedirectURI, devJSON, in.Intent, sealed, credentialID, s.now().Add(AppAuthCodeTTL), p.DeviceID, p.SessionID); err != nil {
			return err
		}
		return auditTx(ctx, tx, &p.UserID, "app_auth.issue", "user", p.UserID.String(),
			map[string]any{"intent": in.Intent, "device": dev.Name, "platform": dev.Platform, "prf": sealed != nil})
	})
	if err != nil {
		return "", err
	}
	q := url.Values{"code": {code}, "state": {in.State}}
	return in.RedirectURI + "?" + q.Encode(), nil
}

// AppTokenInput is the exchange request.
type AppTokenInput struct {
	Code         string
	CodeVerifier string
	RedirectURI  string
	// InstallationSecret is the app's installation secret (optional; nil: absent, which means a new
	// installation). The code carries only the installation id; the secret arrives here, in the
	// request body, never in the browser's address.
	InstallationSecret *string
}

// AppTokenResponse answers the exchange. For login and register it is a full Session; for enroll
// and prf only Intent, SealedPRF and CredentialID are set.
type AppTokenResponse struct {
	*Session
	Intent       string  `json:"intent"`
	SealedPRF    *string `json:"sealedPrf,omitempty"`
	CredentialID *string `json:"credentialId,omitempty"`
	// OK 只在 intent=reauth 時為 true。
	OK bool `json:"ok,omitempty"`
}

// ExchangeAppCode trades a code for the result of the hand-off. A code works once: it is marked
// used before anything else is checked, so a wrong verifier or redirect_uri burns it, as does a
// replay. Every failure is 400 invalid_grant. enroll, prf and reauth need the bearer token (p) of the
// same user the code was issued to and create no session (reauth also stamps that token's device with reauth_at); a missing token is 401 and leaves the
// code unused.
func (s *Service) ExchangeAppCode(ctx context.Context, p *Principal, in AppTokenInput) (*AppTokenResponse, error) {
	if in.Code == "" || len(in.Code) > 128 {
		return nil, errInvalidGrant()
	}
	// A malformed secret is refused before the code is touched (it does not burn it).
	secretHash := ""
	if in.InstallationSecret != nil {
		h, err := installationSecretHash(*in.InstallationSecret)
		if err != nil {
			return nil, err
		}
		secretHash = h
	}
	hash := sha256.Sum256([]byte(in.Code))
	var (
		out      *AppTokenResponse
		grantErr error
	)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Lock order users -> app_auth_codes -> devices (RevokeUserDevices, password change and
		// recovery take the user row first, then delete codes, then revoke devices). The code's owner
		// is read without a lock, the user row is share-locked, and only then is the code locked and
		// read again; creating the app's device below needs the user row anyway.
		var owner uuid.UUID
		err := tx.QueryRow(ctx, `select user_id from app_auth_codes where code_hash = $1`, hash[:]).Scan(&owner)
		if errors.Is(err, pgx.ErrNoRows) {
			grantErr = errInvalidGrant()
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `select 1 from users where id = $1 for update`, owner); err != nil {
			return err
		}
		var (
			userID                uuid.UUID
			challenge, redirect   string
			devJSON               []byte
			intent                string
			sealed, credentialID  []byte
			expires               time.Time
			used                  *time.Time
			source, sourceSession uuid.UUID
		)
		err = tx.QueryRow(ctx, `select user_id, code_challenge, redirect_uri, device, intent, sealed_prf, credential_id, expires_at, used_at,
				source_device_id, source_session_id
			from app_auth_codes where code_hash = $1 for update`, hash[:]).
			Scan(&userID, &challenge, &redirect, &devJSON, &intent, &sealed, &credentialID, &expires, &used, &source, &sourceSession)
		if errors.Is(err, pgx.ErrNoRows) {
			grantErr = errInvalidGrant()
			return nil
		}
		if err != nil {
			return err
		}
		if userID != owner {
			grantErr = errInvalidGrant()
			return nil
		}
		if used != nil || !s.now().Before(expires) {
			grantErr = errInvalidGrant()
			return nil
		}
		// The browser session that issued the code must still be that sign-in: not signed out or
		// revoked, and not replaced by a newer sign-in of the same device (session_id). A password
		// change, recovery and a new sign-in on the device also delete its codes.
		var sourceLive bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from devices where id = $1 and revoked_at is null and session_id = $2)`, source, sourceSession).Scan(&sourceLive); err != nil {
			return err
		}
		if !sourceLive {
			grantErr = errInvalidGrant()
			return nil
		}
		// The passkey that vouched for the code (its assertion named it) must still exist; deleting a
		// passkey also deletes its unredeemed codes, this covers any other way it can disappear.
		if credentialID != nil {
			var credLive bool
			if err := tx.QueryRow(ctx, `select exists (select 1 from webauthn_credentials where user_id = $1 and credential_id = $2)`,
				userID, credentialID).Scan(&credLive); err != nil {
				return err
			}
			if !credLive {
				grantErr = errInvalidGrant()
				return nil
			}
		}
		bearer := intent == IntentEnroll || intent == IntentPRF || intent == IntentReauth
		if bearer && p == nil {
			grantErr = apierr.Unauthorized("this hand-off needs the bearer token of the signed-in account")
			return nil
		}
		// From here on the code is spent, whatever the outcome.
		if _, err := tx.Exec(ctx, `update app_auth_codes set used_at = $2 where code_hash = $1`, hash[:], s.now()); err != nil {
			return err
		}
		verifier := sha256.Sum256([]byte(in.CodeVerifier))
		computed := base64.RawURLEncoding.EncodeToString(verifier[:])
		if !pkceVerifierRe.MatchString(in.CodeVerifier) ||
			subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) != 1 ||
			subtle.ConstantTimeCompare([]byte(in.RedirectURI), []byte(redirect)) != 1 {
			grantErr = errInvalidGrant()
			return nil
		}
		if bearer && p.UserID != userID {
			grantErr = errInvalidGrant()
			return nil
		}
		resp := &AppTokenResponse{Intent: intent}
		if intent == IntentReauth {
			// 網頁上的 Passkey 斷言已確認帳號：把持有 Bearer 的 App 裝置標為剛確認過。
			if err := s.stampReauth(ctx, tx, p); err != nil {
				return err
			}
			resp.OK = true
		}
		if sealed != nil {
			v := base64.RawURLEncoding.EncodeToString(sealed)
			resp.SealedPRF = &v
		}
		if credentialID != nil {
			v := base64.RawURLEncoding.EncodeToString(credentialID)
			resp.CredentialID = &v
		}
		if !bearer {
			var info DeviceInfo
			if err := json.Unmarshal(devJSON, &info); err != nil {
				return err
			}
			// The secret decides the claim here, at the exchange; whatever the code stored is replaced.
			info.InstallationSecretHash = ""
			if info.InstallationID != "" {
				info.InstallationSecretHash = secretHash
			}
			var (
				user    User
				status  string
				created time.Time
			)
			if err := tx.QueryRow(ctx, `select id, username, email, email_verified, role, created_at, status from users where id = $1`, userID).
				Scan(&user.ID, &user.Username, &user.Email, &user.EmailVerified, &user.Role, &created, &status); err != nil {
				return err
			}
			if status != "active" {
				grantErr = apierr.Forbidden("this account is suspended")
				return nil
			}
			user.CreatedAt = created.UnixMilli()
			user.Handle = s.handle(user.Username)
			session, err := s.newSession(ctx, tx, user, info, sessionGuard{})
			if err != nil {
				return err
			}
			resp.Session = session
		}
		out = resp
		return nil
	})
	if err != nil {
		return nil, err
	}
	if grantErr != nil {
		return nil, grantErr
	}
	return out, nil
}
