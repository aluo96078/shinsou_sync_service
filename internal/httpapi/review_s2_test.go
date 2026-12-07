package httpapi_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// holdUserLock locks the user's row in an open transaction, starts every fn concurrently, waits
// until all of them are blocked behind the lock (so each already took its statement snapshot) and
// then releases it. It returns the results in the order of fns.
func holdUserLock[T any](t *testing.T, e *env, userID string, fns ...func() T) []T {
	t.Helper()
	return holdUserLockDuring(t, e, userID, nil, fns...)
}

// holdUserLockDuring is holdUserLock with a step that runs inside the lock-holding transaction
// once every request is blocked, just before it commits: a transaction that slips in "in the
// middle" of the requests.
func holdUserLockDuring[T any](t *testing.T, e *env, userID string, during func(ctx context.Context, tx pgx.Tx), fns ...func() T) []T {
	t.Helper()
	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `select id from users where id = $1 for update`, userID); err != nil {
		t.Fatal(err)
	}
	out := make([]T, len(fns))
	var wg sync.WaitGroup
	for i, fn := range fns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = fn()
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		var waiting int
		if err := e.pool.QueryRow(ctx, `select count(*)::int from pg_stat_activity where datname = current_database() and wait_event_type = 'Lock'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= len(fns) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d requests are waiting on the user lock", waiting, len(fns))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if during != nil {
		during(ctx, tx)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	return out
}

func statusOf(e *env, method, path, token string) func() int {
	return func() int {
		s, _ := e.call(method, path, token, nil)
		return s
	}
}

// Two requests that each remove one of the account's last two login methods must not both win (S2).
func TestConcurrentRemovalOfLastLoginMethods(t *testing.T) {
	exactlyOne := func(t *testing.T, got []int) {
		t.Helper()
		ok, conflict := 0, 0
		for _, s := range got {
			switch s {
			case 204:
				ok++
			case 409:
				conflict++
			}
		}
		if ok != 1 || conflict != 1 {
			t.Fatalf("statuses %v, want exactly one 204 and one 409", got)
		}
	}
	remaining := func(t *testing.T, e *env, userID string) (hasPassword bool, passkeys int) {
		t.Helper()
		if err := e.pool.QueryRow(context.Background(), `select password_hash is not null, (select count(*)::int from webauthn_credentials where user_id = $1)
			from users where id = $1`, userID).Scan(&hasPassword, &passkeys); err != nil {
			t.Fatal(err)
		}
		return
	}

	t.Run("password versus the only passkey", func(t *testing.T) {
		e := newEnv(t)
		alice := e.register("alice")
		pk := e.addPasskey(alice.AccessToken, newAuthenticator(t), "only")
		got := holdUserLock(t, e, alice.User.ID,
			statusOf(e, "DELETE", "/api/v1/me/password", alice.AccessToken),
			statusOf(e, "DELETE", "/api/v1/me/passkeys/"+pk.ID, alice.AccessToken))
		exactlyOne(t, got)
		if has, n := remaining(t, e, alice.User.ID); !has && n == 0 {
			t.Fatal("the account has no login method left")
		}
	})
	t.Run("the last two passkeys of a passwordless account", func(t *testing.T) {
		e := newEnv(t)
		a, b := newAuthenticator(t), newAuthenticator(t)
		carol := e.signupPasskey("carol", a, nil)
		second := e.addPasskey(carol.AccessToken, b, "second")
		list := expect[struct {
			Passkeys []passkeyResp `json:"passkeys"`
		}](e, 200, "GET", "/api/v1/me/passkeys", carol.AccessToken, nil)
		got := holdUserLock(t, e, carol.User.ID,
			statusOf(e, "DELETE", "/api/v1/me/passkeys/"+list.Passkeys[0].ID, carol.AccessToken),
			statusOf(e, "DELETE", "/api/v1/me/passkeys/"+second.ID, carol.AccessToken))
		exactlyOne(t, got)
		if _, n := remaining(t, e, carol.User.ID); n != 1 {
			t.Fatalf("%d passkeys left, want 1", n)
		}
	})
}
