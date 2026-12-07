package settings

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/testutil"
)

// A patch that committed is published to the in-memory copy whatever happens to the request
// afterwards: the policy the server enforces must not stay behind the database because a cancelled
// context broke a reload.
func TestCommittedPatchIsPublishedEvenIfTheRequestIsCancelledAfterwards(t *testing.T) {
	d := testutil.NewDB(t)
	st := New(d.Pool, config.Defaults())
	ctx := context.Background()
	if err := st.Load(ctx); err != nil {
		t.Fatal(err)
	}
	actor := uuid.New()
	if _, err := d.Pool.Exec(ctx, `insert into users (id, username, password_hash) values ($1, 'admin', 'x')`, actor); err != nil {
		t.Fatal(err)
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	st.afterCommit = cancel // the client goes away the moment the transaction committed
	if err := st.Patch(rctx, actor, map[string]json.RawMessage{"e2eeSocial": json.RawMessage(`"disabled"`)}); err != nil {
		t.Fatalf("patch: %v", err)
	}
	if got := st.Get().E2EESocial; got != config.SocialDisabled {
		t.Fatalf("in-memory e2eeSocial = %q after a committed patch", got)
	}
	var v string
	if err := d.Pool.QueryRow(ctx, `select value::text from instance_settings where key = 'e2ee_social'`).Scan(&v); err != nil || v != `"disabled"` {
		t.Fatalf("stored value %q, %v", v, err)
	}
}

// A commit whose answer is an error (the connection broke after the server committed) leaves the
// in-memory policy equal to what the database holds.
func TestUnknownCommitOutcomeIsResolvedFromTheDatabase(t *testing.T) {
	d := testutil.NewDB(t)
	st := New(d.Pool, config.Defaults())
	ctx := context.Background()
	if err := st.Load(ctx); err != nil {
		t.Fatal(err)
	}
	actor := uuid.New()
	if _, err := d.Pool.Exec(ctx, `insert into users (id, username, password_hash) values ($1, 'admin', 'x')`, actor); err != nil {
		t.Fatal(err)
	}
	st.commitResult = func() error { return context.DeadlineExceeded }
	rctx, cancel := context.WithCancel(ctx)
	st.afterCommit = cancel
	err := st.Patch(rctx, actor, map[string]json.RawMessage{"e2eeSocial": json.RawMessage(`"disabled"`)})
	if err == nil {
		t.Fatal("the patch reported success")
	}
	if got := st.Get().E2EESocial; got != config.SocialDisabled {
		t.Fatalf("in-memory e2eeSocial = %q although the database committed it", got)
	}
}

// An error before the commit is a rollback: the cache is untouched.
func TestExplicitRollbackLeavesTheCache(t *testing.T) {
	d := testutil.NewDB(t)
	st := New(d.Pool, config.Defaults())
	ctx := context.Background()
	if err := st.Load(ctx); err != nil {
		t.Fatal(err)
	}
	// the actor does not exist: the audit insert fails before the commit
	if err := st.Patch(ctx, uuid.New(), map[string]json.RawMessage{"e2eeSocial": json.RawMessage(`"disabled"`)}); err == nil {
		t.Fatal("expected a rollback")
	}
	if st.Get().E2EESocial == config.SocialDisabled {
		t.Fatal("a rolled-back patch changed the cache")
	}
}

// A commit that PostgreSQL reports as rolled back (pgx.ErrTxCommitRollback) is a definite result: it
// is not treated as an unknown outcome and the cache is not re-read for it.
func TestDefiniteCommitRollbackIsNotReread(t *testing.T) {
	d := testutil.NewDB(t)
	st := New(d.Pool, config.Defaults())
	ctx := context.Background()
	if err := st.Load(ctx); err != nil {
		t.Fatal(err)
	}
	actor := uuid.New()
	if _, err := d.Pool.Exec(ctx, `insert into users (id, username, password_hash) values ($1, 'admin', 'x')`, actor); err != nil {
		t.Fatal(err)
	}
	st.commitResult = func() error { return pgx.ErrTxCommitRollback }
	if err := st.Patch(ctx, actor, map[string]json.RawMessage{"e2eeSocial": json.RawMessage(`"disabled"`)}); !errors.Is(err, pgx.ErrTxCommitRollback) {
		t.Fatalf("err = %v", err)
	}
	if st.Get().E2EESocial == config.SocialDisabled {
		t.Fatal("the cache was re-read after a definite rollback")
	}
}

// The confirmation checks compare against the settings rows, not against the cache: with a stale
// cache that still says "optional" while the database already says "required", requiring it again
// needs no confirmation (nothing changes), and the other way round it does.
func TestPatchChecksReadTheDatabaseNotTheCache(t *testing.T) {
	d := testutil.NewDB(t)
	st := New(d.Pool, config.Defaults())
	ctx := context.Background()
	if err := st.Load(ctx); err != nil {
		t.Fatal(err)
	}
	actor := uuid.New()
	if _, err := d.Pool.Exec(ctx, `insert into users (id, username, password_hash) values ($1, 'admin', 'x'), (gen_random_uuid(), 'plain', 'x')`, actor); err != nil {
		t.Fatal(err)
	}
	// the database changes behind the cache's back
	if _, err := d.Pool.Exec(ctx, `insert into instance_settings (key, value) values ('e2ee', '"required"')`); err != nil {
		t.Fatal(err)
	}
	if st.Get().E2EE == config.E2EERequired {
		t.Fatal("setup: the cache is not stale")
	}
	if err := st.Patch(ctx, actor, map[string]json.RawMessage{"e2ee": json.RawMessage(`"required"`)}); err != nil {
		t.Fatalf("requiring what is already required needed a confirmation: %v", err)
	}
	// and the reverse: the database says optional, the cache still says required
	if _, err := d.Pool.Exec(ctx, `delete from instance_settings where key = 'e2ee'`); err != nil {
		t.Fatal(err)
	}
	if err := st.Patch(ctx, actor, map[string]json.RawMessage{"e2ee": json.RawMessage(`"required"`)}); err == nil {
		t.Fatal("switching to required without a confirmation was accepted")
	}
}
