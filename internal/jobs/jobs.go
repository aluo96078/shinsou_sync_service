// Package jobs runs the periodic maintenance tasks.
package jobs

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Options configure the retention windows. Zero durations are valid and mean "everything
// older than now", which tests rely on.
type Options struct {
	Interval           time.Duration
	TombstoneRetention time.Duration
	BatchRetention     time.Duration
	// EmailTokenRetention is how long an expired mail token is kept (7 days in production).
	EmailTokenRetention time.Duration
	// RefreshGrace is the refresh retry grace: the sealed copy of a refresh token's child is dropped
	// after it.
	RefreshGrace time.Duration
	// WebSessionIdle is the idle limit of a web session; the job deletes sessions past it or past their
	// absolute limit.
	WebSessionIdle time.Duration
	// TransitionRetention is how long a closed E2EE transition stays queryable (30 days in
	// production).
	TransitionRetention time.Duration
}

// Runner executes the jobs.
type Runner struct {
	pool *pgxpool.Pool
	opts Options
	log  *slog.Logger
}

// New creates a Runner.
func New(pool *pgxpool.Pool, opts Options, log *slog.Logger) *Runner {
	return &Runner{pool: pool, opts: opts, log: log}
}

// Run blocks until ctx is cancelled, running every job once per interval.
func (r *Runner) Run(ctx context.Context) {
	if r.opts.Interval <= 0 {
		return
	}
	t := time.NewTicker(r.opts.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = r.RunOnce(ctx)
		}
	}
}

// RunOnce executes every job, logs failures and returns them joined (nil when every job worked),
// so tests and callers that care do not have to read the log.
func (r *Runner) RunOnce(ctx context.Context) error {
	var errs []error
	// Transitions first: a user whose staging transition just expired no longer holds back the
	// tombstone cleanup below.
	if n, err := r.ExpireTransitions(ctx); err != nil {
		r.log.Error("e2ee transition expiry failed", "err", err)
		errs = append(errs, err)
	} else if n > 0 {
		r.log.Info("e2ee transition expiry", "expired", n)
	}
	if n, err := r.GCTransitions(ctx); err != nil {
		r.log.Error("e2ee transition gc failed", "err", err)
		errs = append(errs, err)
	} else if n > 0 {
		r.log.Info("e2ee transition gc", "removed", n)
	}
	if n, err := r.GCTombstones(ctx); err != nil {
		r.log.Error("tombstone gc failed", "err", err)
		errs = append(errs, err)
	} else if n > 0 {
		r.log.Info("tombstone gc", "removed", n)
	}
	if n, err := r.GCBatches(ctx); err != nil {
		r.log.Error("batch gc failed", "err", err)
		errs = append(errs, err)
	} else if n > 0 {
		r.log.Info("batch gc", "removed", n)
	}
	if n, err := r.GCRefreshTokens(ctx); err != nil {
		r.log.Error("refresh token gc failed", "err", err)
		errs = append(errs, err)
	} else if n > 0 {
		r.log.Info("refresh token gc", "removed", n)
	}
	if n, err := r.GCWebSessions(ctx); err != nil {
		r.log.Error("web session gc failed", "err", err)
		errs = append(errs, err)
	} else if n > 0 {
		r.log.Info("web session gc", "removed", n)
	}
	if n, err := r.GCEmailTokens(ctx); err != nil {
		r.log.Error("email token gc failed", "err", err)
		errs = append(errs, err)
	} else if n > 0 {
		r.log.Info("email token gc", "removed", n)
	}
	if n, err := r.GCHandoffs(ctx); err != nil {
		r.log.Error("e2ee handoff gc failed", "err", err)
		errs = append(errs, err)
	} else if n > 0 {
		r.log.Info("e2ee handoff gc", "removed", n)
	}
	if n, err := r.GCPasskeyTables(ctx); err != nil {
		r.log.Error("passkey gc failed", "err", err)
		errs = append(errs, err)
	} else if n > 0 {
		r.log.Info("passkey gc", "removed", n)
	}
	return errors.Join(errs...)
}

func seconds(d time.Duration) float64 { return d.Seconds() }

// GCTombstones permanently removes deleted records unchanged for the retention period and
// raises each affected user's sync_floor_seq to the largest removed seq. Each user is handled in
// its own transaction that first takes the user's row lock, the same order pushes use.
func (r *Runner) GCTombstones(ctx context.Context) (int64, error) {
	// A user with a staging transition is skipped: the source set of the staging area may only grow
	// by pushes, never shrink by cleanup, and sync_floor_seq must not move (docs/spec/e2ee.md
	// section 10.3.10).
	rows, err := r.pool.Query(ctx, `select distinct user_id from sync_records
		where is_deleted and updated_at < now() - make_interval(secs => $1)
		  and not exists (select 1 from e2ee_transitions t where t.user_id = sync_records.user_id and t.state = 'staging')`,
		seconds(r.opts.TombstoneRetention))
	if err != nil {
		return 0, err
	}
	users, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	var total int64
	for _, u := range users {
		var removed int64
		err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `select 1 from users where id = $1 for update`, u); err != nil {
				return err
			}
			// Re-checked under the user lock: a transition may have started since the query above.
			var staging bool
			if err := tx.QueryRow(ctx, `select exists (select 1 from e2ee_transitions where user_id = $1 and state = 'staging')`, u).Scan(&staging); err != nil {
				return err
			}
			if staging {
				return nil
			}
			var maxSeq *int64
			err := tx.QueryRow(ctx, `with gone as (
					delete from sync_records where user_id = $1 and is_deleted
						and updated_at < now() - make_interval(secs => $2)
					returning seq)
				select max(seq), count(*) from gone`, u, seconds(r.opts.TombstoneRetention)).Scan(&maxSeq, &removed)
			if err != nil {
				return err
			}
			if maxSeq != nil {
				_, err = tx.Exec(ctx, `update users set sync_floor_seq = greatest(sync_floor_seq, $2) where id = $1`, u, *maxSeq)
			}
			return err
		})
		if err != nil {
			return total, err
		}
		total += removed
	}
	return total, nil
}

// GCBatches removes idempotency records older than the retention period.
func (r *Runner) GCBatches(ctx context.Context) (int64, error) {
	tag, err := r.pool.Exec(ctx, `delete from sync_batches where created_at < now() - make_interval(secs => $1)`,
		seconds(r.opts.BatchRetention))
	return tag.RowsAffected(), err
}

// GCRefreshTokens removes expired refresh tokens.
func (r *Runner) GCRefreshTokens(ctx context.Context) (int64, error) {
	// The sealed copy of a child token (for the retry grace) is not kept past the grace. Lock order is
	// the one of sign-in, sign-out and refresh (device row, then token rows); a device whose row is
	// locked (a rotation or a sign-out in progress) is skipped and left to the next run, so the job
	// never waits for, or deadlocks with, a rotation. Copies are found through the partial index.
	if _, err := r.pool.Exec(ctx, `with stale as (
			select distinct device_id from refresh_tokens
			where rotated_child is not null and rotated_at < now() - make_interval(secs => $1)
		), free as (
			select d.id from devices d where d.id in (select device_id from stale) for update of d skip locked
		)
		update refresh_tokens set rotated_child = null
		where device_id in (select id from free) and rotated_child is not null
			and rotated_at < now() - make_interval(secs => $1)`, seconds(r.opts.RefreshGrace)); err != nil {
		return 0, err
	}
	// A row that still holds a retry copy is kept (the grace is not bounded by the token's own expiry;
	// the statement above clears the copy once the grace has passed). Expired rows are deleted the same way: the device row first (SKIP LOCKED, the lock order of
	// revoke and logout), then that device's tokens, in one statement. A busy device is left for the
	// next run, so the job neither waits for nor deadlocks with a sign-in, sign-out or rotation.
	tag, err := r.pool.Exec(ctx, `with stale as (
			select distinct device_id from refresh_tokens where expires_at < now() and rotated_child is null
		), free as (
			select d.id from devices d where d.id in (select device_id from stale) for update of d skip locked
		)
		delete from refresh_tokens where device_id in (select id from free) and expires_at < now() and rotated_child is null`)
	return tag.RowsAffected(), err
}

// GCWebSessions deletes web sessions past their absolute limit or idle for longer than the idle
// limit. Whether a session is valid is decided per request; this only tidies the table.
func (r *Runner) GCWebSessions(ctx context.Context) (int64, error) {
	idle := r.opts.WebSessionIdle
	if idle <= 0 {
		idle = 168 * time.Hour
	}
	tag, err := r.pool.Exec(ctx, `delete from web_sessions where expires_at < now() or last_seen_at < now() - make_interval(secs => $1)`, idle.Seconds())
	return tag.RowsAffected(), err
}

// GCEmailTokens removes mail tokens that expired more than the retention period ago.
func (r *Runner) GCEmailTokens(ctx context.Context) (int64, error) {
	tag, err := r.pool.Exec(ctx, `delete from email_tokens where expires_at < now() - make_interval(secs => $1)`,
		seconds(r.opts.EmailTokenRetention))
	return tag.RowsAffected(), err
}

// GCPasskeyTables removes expired WebAuthn ceremonies, expired or used browser hand-off codes
// and expired or used recovery tokens (the last two after the e-mail token retention, so a
// support request about a just-expired link can still be looked into).
func (r *Runner) GCPasskeyTables(ctx context.Context) (int64, error) {
	var total int64
	for _, q := range []string{
		`delete from webauthn_ceremonies where expires_at < now()`,
		`delete from app_auth_codes where expires_at < now() - make_interval(secs => $1)`,
		`delete from account_recovery_tokens where expires_at < now() - make_interval(secs => $1)`,
	} {
		var tag pgconn.CommandTag
		var err error
		if strings.Contains(q, "$1") {
			tag, err = r.pool.Exec(ctx, q, seconds(r.opts.EmailTokenRetention))
		} else {
			tag, err = r.pool.Exec(ctx, q)
		}
		if err != nil {
			return total, err
		}
		total += tag.RowsAffected()
	}
	return total, nil
}

// GCHandoffs removes expired device hand-off requests (10 minute lifetime) so a sealed key never
// lingers on the server.
func (r *Runner) GCHandoffs(ctx context.Context) (int64, error) {
	tag, err := r.pool.Exec(ctx, `delete from e2ee_handoffs where expires_at < now()`)
	return tag.RowsAffected(), err
}

// stagedBatch is the number of staged rows deleted per transaction.
const stagedBatch = 5000

// ExpireTransitions closes staging transitions past their expiry and deletes their staged data in
// batches, one transaction each. It also finishes the deletion for expired transitions that still
// have staged data (one that was expired on the spot by a new start). It returns the number of
// transitions it expired.
//
// The staged rows are addressed by the transition's internal key (pk), which is never reused, so a
// batch can only ever delete rows of the expired transition it was started for, not those of a new
// transition that a user started under the same client-side id in the meantime.
func (r *Runner) ExpireTransitions(ctx context.Context) (int, error) {
	rows, err := r.pool.Query(ctx, `select pk::text, id::text, user_id::text from e2ee_transitions where state = 'staging' and expires_at < clock_timestamp()`)
	if err != nil {
		return 0, err
	}
	type cand struct{ pk, id, user string }
	cands, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (cand, error) {
		var c cand
		return c, row.Scan(&c.pk, &c.id, &c.user)
	})
	if err != nil {
		return 0, err
	}
	expired := 0
	for _, c := range cands {
		var done bool
		// Lock order: users, then the transition row (docs/spec/e2ee.md section 10.3.10). The audit
		// entry references the user, so it must not be written while holding only the transition.
		err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `select 1 from users where id = $1 for update`, c.user); err != nil {
				return err
			}
			var pk string
			err := tx.QueryRow(ctx, `select pk::text from e2ee_transitions where pk = $1 and state = 'staging' and expires_at < clock_timestamp()
				for update skip locked`, c.pk).Scan(&pk)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil // committed, aborted, extended or locked by someone else
			}
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `update e2ee_transitions set state = 'expired', closed_at = now(), updated_at = now() where pk = $1`, c.pk); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `insert into audit_log (actor_id, action, target_type, target_id, detail) values ($1, 'e2ee.transition_expire', 'user', $2, $3)`,
				c.user, c.user, []byte(`{"id":"`+c.id+`"}`)); err != nil {
				return err
			}
			done = true
			return nil
		})
		if err != nil {
			return expired, err
		}
		if done {
			expired++
		}
	}
	// Staged data of every expired transition, in batches.
	rows, err = r.pool.Query(ctx, `select t.pk::text from e2ee_transitions t
		where t.state = 'expired' and (exists (select 1 from e2ee_transition_records s where s.transition_pk = t.pk)
			or exists (select 1 from e2ee_transition_works w where w.transition_pk = t.pk))`)
	if err != nil {
		return expired, err
	}
	pks, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return expired, err
	}
	for _, pk := range pks {
		for _, table := range []string{"e2ee_transition_records", "e2ee_transition_works"} {
			for {
				// Each batch locks the parent row and checks it is still this expired transition
				// before it deletes the child rows.
				var n int64
				err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
					var state string
					if err := tx.QueryRow(ctx, `select state from e2ee_transitions where pk = $1 for share`, pk).Scan(&state); err != nil {
						if errors.Is(err, pgx.ErrNoRows) {
							return nil
						}
						return err
					}
					if state != "expired" {
						return nil
					}
					tag, err := tx.Exec(ctx, `delete from `+table+` where ctid in (
						select ctid from `+table+` where transition_pk = $1 limit $2)`, pk, stagedBatch)
					n = tag.RowsAffected()
					return err
				})
				if err != nil {
					return expired, err
				}
				if n < stagedBatch {
					break
				}
			}
		}
		if _, err := r.pool.Exec(ctx, `update e2ee_transitions set staged_count = 0, omitted_count = 0, omitted_fields = 0, staged_bytes = 0
			where pk = $1 and state = 'expired'`, pk); err != nil {
			return expired, err
		}
	}
	return expired, nil
}

// GCTransitions removes closed transitions (committed, aborted, expired) that were closed longer
// ago than the retention period.
func (r *Runner) GCTransitions(ctx context.Context) (int64, error) {
	// Batches of parent rows, locked in primary key order (skipping any that someone else holds), so
	// the cascade deletes cannot interleave with a reset or an account deletion into a deadlock.
	var total int64
	for {
		tag, err := r.pool.Exec(ctx, `delete from e2ee_transitions where pk in (
				select pk from e2ee_transitions where state <> 'staging' and closed_at < now() - make_interval(secs => $1)
				order by pk limit 500 for update skip locked)`, seconds(r.opts.TransitionRetention))
		if err != nil {
			return total, err
		}
		total += tag.RowsAffected()
		if tag.RowsAffected() < 500 {
			return total, nil
		}
	}
}
