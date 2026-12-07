package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aluo96078/shinsou_sync_service/internal/apierr"
	"github.com/aluo96078/shinsou_sync_service/internal/mail"
)

// RecoveryTTL is how long an administrator's recovery link works.
const RecoveryTTL = 24 * time.Hour

// RecoveryLink is a freshly issued one-time recovery link.
type RecoveryLink struct {
	Token     string `json:"token"`
	URL       string `json:"url"`
	ExpiresAt int64  `json:"expiresAt"`
}

// RecoveryURL is where the front end redeems a token. The token sits in the fragment so it never
// reaches a server log.
func RecoveryURL(publicURL, token string) string {
	return publicURL + "/recover#token=" + token
}

func hashRecoveryToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// IssueRecoveryToken creates a recovery token for the user (found by id or, when id is nil, by
// username), invalidating any earlier unused one. createdBy is nil for the command line. It is
// a package function so the CLI can use it without a running server.
func IssueRecoveryToken(ctx context.Context, pool *pgxpool.Pool, userID uuid.UUID, username string, createdBy *uuid.UUID) (token string, id uuid.UUID, expires time.Time, err error) {
	var b [32]byte
	_, _ = rand.Read(b[:])
	token = "shrec_" + base64.RawURLEncoding.EncodeToString(b[:])
	expires = time.Now().Add(RecoveryTTL)
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		// Same order as the administrator's user update (admin advisory lock, every active
		// administrator row, then the target): without it this transaction held the target and wanted
		// the actor (the token's created_by foreign key) while an update held the administrators and
		// wanted the target. The actor and the target are then locked together in UUID order.
		if _, err := LockActiveAdmins(ctx, tx); err != nil {
			return err
		}
		q := `select id from users where id = $1`
		arg := any(userID)
		if userID == uuid.Nil {
			q, arg = `select id from users where lower(username) = lower($1)`, username
		}
		if err := tx.QueryRow(ctx, q, arg).Scan(&id); errors.Is(err, pgx.ErrNoRows) {
			return apierr.NotFound("user not found")
		} else if err != nil {
			return err
		}
		ids := []uuid.UUID{id}
		if createdBy != nil && *createdBy != id {
			ids = append(ids, *createdBy)
		}
		if _, err := tx.Exec(ctx, `select 1 from users where id = any($1) order by id for update`, ids); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update account_recovery_tokens set used_at = now() where user_id = $1 and used_at is null`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `insert into account_recovery_tokens (token_hash, user_id, created_by, expires_at) values ($1, $2, $3, $4)`,
			hashRecoveryToken(token), id, createdBy, expires); err != nil {
			return err
		}
		return auditTx(ctx, tx, createdBy, "recovery.create", "user", id.String(), nil)
	})
	return token, id, expires, err
}

// CreateRecoveryLink issues a link for the user on behalf of an administrator.
func (s *Service) CreateRecoveryLink(ctx context.Context, actor, userID uuid.UUID) (*RecoveryLink, error) {
	token, _, exp, err := IssueRecoveryToken(ctx, s.pool, userID, "", &actor)
	if err != nil {
		return nil, err
	}
	return &RecoveryLink{Token: token, URL: RecoveryURL(s.cfg.PublicURL, token), ExpiresAt: exp.UnixMilli()}, nil
}

// RedeemRecovery sets a password with a recovery token, signs the account out everywhere and
// uses the token up. Passkeys are kept; adding one is done after signing in.
func (s *Service) RedeemRecovery(ctx context.Context, token, newPassword string) error {
	if err := validatePassword(newPassword); err != nil {
		return err
	}
	if token == "" {
		return errInvalidToken()
	}
	hash, err := s.hasher.Hash(newPassword)
	if err != nil {
		return err
	}
	var notify uuid.UUID
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var userID uuid.UUID
		err := tx.QueryRow(ctx, `select user_id from account_recovery_tokens where token_hash = $1`, hashRecoveryToken(token)).Scan(&userID)
		if errors.Is(err, pgx.ErrNoRows) {
			return errInvalidToken()
		}
		if err != nil {
			return err
		}
		// Lock the user first, then the token: the order every flow here uses.
		if err := tx.QueryRow(ctx, `select id from users where id = $1 for update`, userID).Scan(&userID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `update account_recovery_tokens set used_at = now()
			where token_hash = $1 and used_at is null and expires_at > now()`, hashRecoveryToken(token))
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errInvalidToken()
		}
		if _, err := tx.Exec(ctx, `update users set password_hash = $2, password_changed_at = now() where id = $1`, userID, hash); err != nil {
			return err
		}
		if err := RevokeUserDevices(ctx, tx, userID); err != nil {
			return err
		}
		notify = userID
		return auditTx(ctx, tx, &userID, "recovery.redeem", "user", userID.String(), nil)
	})
	if err != nil {
		return err
	}
	s.securityMail(ctx, notify, mail.EventRecoveryRedeemed)
	return nil
}
