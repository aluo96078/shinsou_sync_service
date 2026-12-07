package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aluo96078/shinsou_sync_service/internal/apierr"
)

// Web sessions (docs/spec/web.md section 1): a browser holds one opaque token that never rotates and
// trades it at /web/refresh for access tokens. Only the SHA-256 of the token is stored.

// NewWebToken returns a web session token (32 random bytes, base64url, 43 characters) and its hash.
func NewWebToken() (token string, hash []byte) {
	var b [32]byte
	_, _ = rand.Read(b[:])
	token = base64.RawURLEncoding.EncodeToString(b[:])
	return token, HashWebToken(token)
}

// HashWebToken is the SHA-256 stored for a web session token.
func HashWebToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// createWebSession replaces the device's web session with a new one, in the sign-in's transaction
// (lock order users -> devices -> web_sessions). expiresAt is unix milliseconds.
func (s *Service) createWebSession(ctx context.Context, tx pgx.Tx, userID, deviceID, sessionID uuid.UUID, attemptID string) (token string, expiresAt int64, err error) {
	token, hash := NewWebToken()
	expires := s.now().Add(s.webMax())
	if _, err = tx.Exec(ctx, `delete from web_sessions where device_id = $1`, deviceID); err != nil {
		return "", 0, err
	}
	var attempt *string
	if attemptID != "" {
		attempt = &attemptID
	}
	if _, err = tx.Exec(ctx, `insert into web_sessions (token_hash, user_id, device_id, session_id, last_seen_at, expires_at, attempt_id)
		values ($1, $2, $3, $4, $5, $6, $7)`, hash, userID, deviceID, sessionID, s.now(), expires, attempt); err != nil {
		return "", 0, err
	}
	return token, expires.UnixMilli(), nil
}

func (s *Service) webIdle() time.Duration {
	if s.cfg.WebSessionIdle > 0 {
		return s.cfg.WebSessionIdle
	}
	return 168 * time.Hour
}

func (s *Service) webMax() time.Duration {
	if s.cfg.WebSessionMax > 0 {
		return s.cfg.WebSessionMax
	}
	return 720 * time.Hour
}

// webTouchInterval is how stale last_seen_at must be before a refresh writes it: min(5m, idle/4).
func (s *Service) webTouchInterval() time.Duration {
	return min(5*time.Minute, s.webIdle()/4)
}

// WebRefreshResult is what /web/refresh answers: fresh access token, and the session's absolute limit.
type WebRefreshResult struct {
	Tokens
	SessionExpiresAt int64
	// AttemptID is the sign-in attempt id the session was created with (empty: none).
	AttemptID string
}

// ErrSessionExpired is the 401 of a web session past its idle or absolute limit.
func ErrSessionExpired() *apierr.Error {
	return apierr.New(http.StatusUnauthorized, "session_expired", "the web session has expired; sign in again")
}

// WebRefresh trades a web session token for an access token. Nothing rotates and nothing is
// revoked: the same token may be presented any number of times, concurrently. Validity is decided by one
// query that reads the session, its device and its user together. An expired or invalid session is
// deleted (when it exists) and answered 401 (`session_expired` when it was a real session that
// ran out). cleared tells the caller to clear the cookies (always, on any error).
func (s *Service) WebRefresh(ctx context.Context, token string) (*WebRefreshResult, error) {
	hash := HashWebToken(token)
	var (
		userID, deviceID, wsSession, devSession uuid.UUID
		created, lastSeen, expires              time.Time
		status, platform                        string
		attempt                                 *string
		revoked                                 *time.Time
	)
	err := s.pool.QueryRow(ctx, `select ws.user_id, ws.device_id, ws.session_id, d.session_id, ws.last_seen_at, ws.expires_at,
			u.status, d.platform, d.revoked_at, ws.created_at, ws.attempt_id
		from web_sessions ws join devices d on d.id = ws.device_id join users u on u.id = ws.user_id
		where ws.token_hash = $1`, hash).
		Scan(&userID, &deviceID, &wsSession, &devSession, &lastSeen, &expires, &status, &platform, &revoked, &created, &attempt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, apierr.Unauthorized("no web session")
	}
	if err != nil {
		return nil, err
	}
	now := s.now()
	if !now.Before(expires) || !now.Before(lastSeen.Add(s.webIdle())) {
		_, _ = s.pool.Exec(ctx, `delete from web_sessions where token_hash = $1`, hash)
		return nil, ErrSessionExpired()
	}
	if status != "active" || revoked != nil || wsSession != devSession || platform != "web" {
		_, _ = s.pool.Exec(ctx, `delete from web_sessions where token_hash = $1`, hash)
		return nil, apierr.Unauthorized("this web session is no longer valid")
	}
	if now.Sub(lastSeen) >= s.webTouchInterval() {
		// conditional, so concurrent refreshes write it once
		_, _ = s.pool.Exec(ctx, `update web_sessions set last_seen_at = $2 where token_hash = $1 and last_seen_at < $3`,
			hash, now, now.Add(-s.webTouchInterval()))
	}
	access, exp, err := s.tokens.Sign(userID, deviceID, devSession, now)
	if err != nil {
		return nil, err
	}
	return &WebRefreshResult{
		Tokens:           Tokens{AccessToken: access, AccessTokenExpiresAt: exp.UnixMilli(), UserID: userID, SessionID: devSession},
		SessionExpiresAt: expires.UnixMilli(),
		AttemptID:        deref(attempt),
	}, nil
}

// LogoutWebSession signs out the device that owns the web session: the row is deleted and the device is
// revoked, in one transaction. An unknown token is not an error (the caller clears its cookies either
// way). A non-nil session is the sign-in the tab remembers: the device is touched only if that is still
// the device's session, otherwise signedOut is false.
func (s *Service) LogoutWebSession(ctx context.Context, token string, session *uuid.UUID) (signedOut bool, err error) {
	hash := HashWebToken(token)
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		signedOut = true
		var deviceID uuid.UUID
		if err := tx.QueryRow(ctx, `select device_id from web_sessions where token_hash = $1`, hash).Scan(&deviceID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		var current uuid.UUID
		if err := tx.QueryRow(ctx, `select session_id from devices where id = $1 for update`, deviceID).Scan(&current); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		if session != nil && *session != current {
			signedOut = false
			return nil
		}
		var still int
		if err := tx.QueryRow(ctx, `select count(*)::int from web_sessions where token_hash = $1 and device_id = $2`, hash, deviceID).Scan(&still); err != nil {
			return err
		}
		if still == 0 {
			return nil
		}
		return revokeDevice(ctx, tx, deviceID)
	})
	return signedOut, err
}

// RetireWebSession signs out the device owning the web session unless it is keep: the session a
// browser held before another sign-in replaced it. An unknown token is not an error.
func (s *Service) RetireWebSession(ctx context.Context, token string, keep uuid.UUID) error {
	hash := HashWebToken(token)
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var deviceID uuid.UUID
		if err := tx.QueryRow(ctx, `select device_id from web_sessions where token_hash = $1`, hash).Scan(&deviceID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		if deviceID == keep {
			return nil
		}
		var locked uuid.UUID
		if err := tx.QueryRow(ctx, `select id from devices where id = $1 for update`, deviceID).Scan(&locked); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		var still int
		if err := tx.QueryRow(ctx, `select count(*)::int from web_sessions where token_hash = $1 and device_id = $2`, hash, deviceID).Scan(&still); err != nil {
			return err
		}
		if still == 0 {
			return nil
		}
		return revokeDevice(ctx, tx, deviceID)
	})
}

// lockWebDevices takes, before the sign-in claims its device, the row locks of every device the
// transaction is going to change besides the user's: the browser's own device (looked up by its
// sync device id) and the device of the web session the browser holds now. They are locked in one
// statement ordered by id, so two sign-ins that each retire the other's device cannot wait for each
// other (lock order users -> devices by id -> web_sessions).
func (s *Service) lockWebDevices(ctx context.Context, tx pgx.Tx, userID uuid.UUID, info DeviceInfo) error {
	ids := []uuid.UUID{}
	if info.SyncDeviceID != "" {
		var id uuid.UUID
		if err := tx.QueryRow(ctx, `select id from devices where user_id = $1 and sync_device_id = $2`, userID, info.SyncDeviceID).Scan(&id); err == nil {
			ids = append(ids, id)
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	}
	if info.RetireWebToken != "" {
		var id uuid.UUID
		if err := tx.QueryRow(ctx, `select device_id from web_sessions where token_hash = $1`, HashWebToken(info.RetireWebToken)).Scan(&id); err == nil {
			ids = append(ids, id)
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	}
	if len(ids) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `select id from devices where id = any($1) order by id for update`, ids)
	return err
}

// retireWebSession ends the web session with the given token unless it belongs to keep (the device
// signing in), inside the sign-in's transaction: the device is revoked like a sign-out. A failure
// aborts the sign-in. A token that is not there (any more) is not an error.
func (s *Service) retireWebSession(ctx context.Context, tx pgx.Tx, token string, keep uuid.UUID) error {
	if token == "" {
		return nil
	}
	var deviceID uuid.UUID
	if err := tx.QueryRow(ctx, `select device_id from web_sessions where token_hash = $1`, HashWebToken(token)).Scan(&deviceID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	if deviceID == keep {
		return nil
	}
	return revokeDevice(ctx, tx, deviceID)
}
