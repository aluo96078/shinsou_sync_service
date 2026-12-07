package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aluo96078/shinsou_sync_service/internal/e2ee"
)

// Every sensitive write re-checks the caller under the user lock (LockCaller): a revocation that
// committed while the request waited for the lock makes it fail and write nothing.
func TestSensitiveWritesRecheckCallerUnderLock(t *testing.T) {
	revoke := func(t *testing.T, id string) func(context.Context, pgx.Tx) {
		return func(ctx context.Context, tx pgx.Tx) {
			if _, err := tx.Exec(ctx, `update devices set revoked_at = now() where id = $1`, id); err != nil {
				t.Fatal(err)
			}
		}
	}
	type scenario struct {
		name  string
		setup func(e *env, s session) func() int
		check func(t *testing.T, e *env, s session)
	}
	call := func(e *env, method, path, token string, body any) func() int {
		return func() int { st, _ := e.call(method, path, token, body); return st }
	}
	scenarios := []scenario{
		{"passkey register finish", func(e *env, s session) func() int {
			a := newAuthenticator(t)
			oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/me/passkeys/register/options", s.AccessToken, nil)
			return call(e, "POST", "/api/v1/me/passkeys/register/verify", s.AccessToken, map[string]any{"ceremonyId": oc.CeremonyID, "credential": a.Create(oc.PublicKey)})
		}, func(t *testing.T, e *env, s session) {
			if n := passkeyCount(t, e, s.User.ID); n != 1 {
				t.Fatalf("%d passkeys, want 1", n)
			}
		}},
		{"passkey delete", func(e *env, s session) func() int {
			pk := e.addPasskey(s.AccessToken, newAuthenticator(t), "second")
			return call(e, "DELETE", "/api/v1/me/passkeys/"+pk.ID, s.AccessToken, nil)
		}, func(t *testing.T, e *env, s session) {
			if n := passkeyCount(t, e, s.User.ID); n != 2 {
				t.Fatalf("%d passkeys, want 2", n)
			}
		}},
		{"passkey rename", func(e *env, s session) func() int {
			return call(e, "PATCH", "/api/v1/me/passkeys/"+e.passkeyID(s), s.AccessToken, map[string]any{"name": "renamed"})
		}, nil},
		{"password change", func(e *env, s session) func() int {
			return call(e, "PUT", "/api/v1/me/password", s.AccessToken, map[string]any{"currentPassword": "correct horse", "newPassword": "another horse 1"})
		}, func(t *testing.T, e *env, s session) { e.login("alice", "correct horse", "again") }},
		{"password remove", func(e *env, s session) func() int {
			return call(e, "DELETE", "/api/v1/me/password", s.AccessToken, nil)
		}, func(t *testing.T, e *env, s session) { e.login("alice", "correct horse", "again") }},
		{"email change", func(e *env, s session) func() int {
			return call(e, "PUT", "/api/v1/me/email", s.AccessToken, map[string]any{"email": "new@example.com", "currentPassword": "correct horse"})
		}, nil},
		{"account delete", func(e *env, s session) func() int {
			return call(e, "POST", "/api/v1/me/delete", s.AccessToken, map[string]any{"currentPassword": "correct horse"})
		}, func(t *testing.T, e *env, s session) { e.login("alice", "correct horse", "again") }},
		{"e2ee reset", func(e *env, s session) func() int {
			e.enable(s, "e2ee", 0)
			return call(e, "POST", "/api/v1/me/e2ee/reset", s.AccessToken, map[string]any{"confirm": "DELETE-SYNC-DATA", "fromEpoch": 1})
		}, func(t *testing.T, e *env, s session) {
			if got := e.e2eeState(e.login("alice", "correct horse", "again").AccessToken).Encryption; got != "e2ee" {
				t.Fatalf("encryption = %s after a refused reset", got)
			}
		}},
		{"e2ee transition start", func(e *env, s session) func() int {
			k := newKeys(t, s.User.ID, 1, "e2ee")
			return call(e, "POST", transitionsPath, s.AccessToken, startBody(newTransitionID(), "e2ee", 0, k))
		}, func(t *testing.T, e *env, s session) {
			if got := e.e2eeState(e.login("alice", "correct horse", "again").AccessToken); got.Encryption != "none" || got.Transition != nil {
				t.Fatalf("state = %+v after a refused transition start", got)
			}
		}},
		{"e2ee transition commit", func(e *env, s session) func() int {
			k := newKeys(t, s.User.ID, 1, "e2ee")
			id := newTransitionID()
			e.startT(s, id, "e2ee", 0, k)
			return call(e, "POST", transitionsPath+"/"+id+"/commit", s.AccessToken, map[string]any{"omitted": 0, "omittedFields": 0})
		}, func(t *testing.T, e *env, s session) {
			if got := e.e2eeState(e.login("alice", "correct horse", "again").AccessToken).Encryption; got != "none" {
				t.Fatalf("encryption = %s after a refused commit", got)
			}
		}},
		{"e2ee transition abort", func(e *env, s session) func() int {
			id := newTransitionID()
			e.startT(s, id, "e2ee", 0, newKeys(t, s.User.ID, 1, "e2ee"))
			return call(e, "DELETE", transitionsPath+"/"+id, s.AccessToken, nil)
		}, func(t *testing.T, e *env, s session) {
			if got := e.e2eeState(e.login("alice", "correct horse", "again").AccessToken); got.Transition == nil {
				t.Fatal("a refused abort closed the transition")
			}
		}},
		{"e2ee keyring put", func(e *env, s session) func() int {
			k := e.enable(s, "e2ee", 0)
			return func() int {
				st, _ := e.call("PUT", "/api/v1/me/e2ee/keyring", s.AccessToken, k.keyring(), "If-Match", `"1"`)
				return st
			}
		}, nil},
		{"hand-off create", func(e *env, s session) func() int {
			e.enable(s, "e2ee", 0)
			pub, _ := genX25519(t)
			return call(e, "POST", "/api/v1/me/e2ee/handoffs", s.AccessToken, map[string]any{"publicKey": e2ee.B64u(pub)})
		}, nil},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			e := newEnv(t)
			s := e.register("alice")
			e.addPasskey(s.AccessToken, newAuthenticator(t), "first")
			fn := sc.setup(e, s)
			got := holdUserLockDuring(t, e, s.User.ID, revoke(t, s.Device.ID), fn)
			if got[0] != 401 {
				t.Fatalf("status %d, want 401 (the session was revoked while the request waited)", got[0])
			}
			if sc.check != nil {
				sc.check(t, e, s)
			}
		})
	}

	t.Run("a confirmation that expired while waiting is refused", func(t *testing.T) {
		e := newEnv(t)
		s := e.register("alice")
		pk := e.addPasskey(s.AccessToken, newAuthenticator(t), "second")
		got := holdUserLockDuring(t, e, s.User.ID, func(ctx context.Context, tx pgx.Tx) {
			if _, err := tx.Exec(ctx, `update devices set reauth_at = now() - interval '6 minutes' where id = $1`, s.Device.ID); err != nil {
				t.Fatal(err)
			}
		}, call(e, "DELETE", "/api/v1/me/passkeys/"+pk.ID, s.AccessToken, nil))
		if got[0] != 403 {
			t.Fatalf("status %d, want 403 reauth_required", got[0])
		}
		if n := passkeyCount(t, e, s.User.ID); n != 1 {
			t.Fatalf("%d passkeys, want 1", n)
		}
	})
	t.Run("a session replaced while waiting is refused", func(t *testing.T) {
		e := newEnv(t)
		s := e.register("alice")
		got := holdUserLockDuring(t, e, s.User.ID, func(ctx context.Context, tx pgx.Tx) {
			if _, err := tx.Exec(ctx, `update devices set session_id = gen_random_uuid() where id = $1`, s.Device.ID); err != nil {
				t.Fatal(err)
			}
		}, call(e, "PUT", "/api/v1/me/password", s.AccessToken, map[string]any{"currentPassword": "correct horse", "newPassword": "another horse 1"}))
		if got[0] != 401 {
			t.Fatalf("status %d, want 401", got[0])
		}
	})
	t.Run("the password replaced while waiting is not overwritten", func(t *testing.T) {
		e := newEnv(t)
		s := e.register("alice")
		got := holdUserLockDuring(t, e, s.User.ID, func(ctx context.Context, tx pgx.Tx) {
			if _, err := tx.Exec(ctx, `update users set password_hash = '$changed' where id = $1`, s.User.ID); err != nil {
				t.Fatal(err)
			}
		}, call(e, "PUT", "/api/v1/me/password", s.AccessToken, map[string]any{"currentPassword": "correct horse", "newPassword": "another horse 1"}))
		if got[0] != 409 {
			t.Fatalf("status %d, want 409", got[0])
		}
		var h string
		_ = e.pool.QueryRow(context.Background(), `select password_hash from users where id = $1`, s.User.ID).Scan(&h)
		if h != "$changed" {
			t.Fatalf("the replaced password was overwritten: %s", h)
		}
	})
}

func passkeyCount(t *testing.T, e *env, userID string) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), `select count(*)::int from webauthn_credentials where user_id = $1`, userID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *env) passkeyID(s session) string {
	e.t.Helper()
	var id string
	if err := e.pool.QueryRow(context.Background(), `select id::text from webauthn_credentials where user_id = $1 order by created_at limit 1`, s.User.ID).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// Issuing a recovery link and an administrator's user update take their locks in the same order.
func TestRecoveryIssueVersusAdminUpdateDoesNotDeadlock(t *testing.T) {
	e := newEnv(t)
	root := e.registerAdmin("root")
	bob := e.register("bob")
	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// What the administrator's update holds: the admin advisory lock and every active admin row.
	if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1, 1)`, int32(0x53484e53)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `select 1 from users where role = 'admin' and status = 'active' order by id for update`); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var st int
	wg.Add(1)
	go func() {
		defer wg.Done()
		st, _ = e.call("POST", "/api/v1/admin/users/"+bob.User.ID+"/recovery-link", root.AccessToken, nil)
	}()
	waitForLockWaiters(t, e, 1)
	done := make(chan error, 1)
	go func() {
		// ...and then the target. With the old order the issuer holds bob and waits for root: deadlock.
		_, err := tx.Exec(ctx, `select 1 from users where id = $1 for update`, bob.User.ID)
		if err == nil {
			err = tx.Commit(ctx)
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the update failed (deadlock?): %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the update is stuck")
	}
	wg.Wait()
	if st != 201 {
		t.Fatalf("recovery link = %d, want 201", st)
	}
}

// A passkey that vouched for a hand-off code takes the code with it when it is deleted, and a code
// whose passkey vanished some other way is not redeemable.
func TestHandoffCodeDiesWithItsPasskey(t *testing.T) {
	setup := func(t *testing.T) (*env, session, session, string, string) {
		e := newEnv(t)
		alice := e.register("alice")
		a := newAuthenticator(t)
		e.addPasskey(alice.AccessToken, a, "key")
		app := expect[session](e, 200, "POST", "/api/v1/auth/app/token", "", func() tokenBody {
			c, v := e.appComplete(alice.AccessToken, "login", appRedirect, nil)
			return tok(c, v, appRedirect)
		}())
		oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/web/reauth/options", alice.AccessToken, map[string]any{"intent": "app_auth"})
		code, verifier := e.appComplete(alice.AccessToken, "reauth", appRedirect, map[string]any{"ceremonyId": oc.CeremonyID, "credential": a.Get(oc.PublicKey)})
		return e, alice, app, code, verifier
	}
	t.Run("deleting the passkey deletes its codes", func(t *testing.T) {
		e, alice, app, code, verifier := setup(t)
		e.addPasskey(alice.AccessToken, newAuthenticator(t), "second")
		e.expireReauth(alice.User.ID)
		expect[any](e, 204, "POST", "/api/v1/auth/reauth", alice.AccessToken, map[string]any{"password": "correct horse"})
		expect[any](e, 204, "DELETE", "/api/v1/me/passkeys/"+e.passkeyID(alice), alice.AccessToken, nil)
		var n int
		_ = e.pool.QueryRow(context.Background(), `select count(*)::int from app_auth_codes where user_id = $1 and credential_id is not null`, alice.User.ID).Scan(&n)
		if n != 0 {
			t.Fatalf("%d codes of the deleted passkey remain", n)
		}
		e.expectErr(400, "invalid_grant", "POST", "/api/v1/auth/app/token", app.AccessToken, tok(code, verifier, appRedirect))
	})
	t.Run("the passkey gone by other means", func(t *testing.T) {
		e, alice, app, code, verifier := setup(t)
		if _, err := e.pool.Exec(context.Background(), `delete from webauthn_credentials where user_id = $1`, alice.User.ID); err != nil {
			t.Fatal(err)
		}
		e.expectErr(400, "invalid_grant", "POST", "/api/v1/auth/app/token", app.AccessToken, tok(code, verifier, appRedirect))
	})
}

// A tombstone whose clock sits at the counter limit: the server's rewrite carries into the next
// millisecond; one beyond the allowed skew is a clear 409, not a 500.
func TestAcceptShareHLCLimits(t *testing.T) {
	run := func(t *testing.T, ahead time.Duration, counter int) (map[string]any, int) {
		e := newEnv(t)
		alice, bob := e.register("alice"), e.register("bob")
		w := e.addToLibrary(alice, "m1")
		e.addToLibrary(bob, "m1")
		tomb := fmt.Sprintf("%d:%d:%s", time.Now().Add(ahead).UnixMilli(), counter, bob.Device.SyncDeviceID)
		push(e, bob.AccessToken, 0, nil, tombstone("library", w.Hash, fmt.Sprintf("%d:0:%s", time.Now().Add(time.Minute).UnixMilli(), bob.Device.SyncDeviceID)))
		// Then the clock the test wants (a push of one beyond the skew would be refused).
		if _, err := e.pool.Exec(context.Background(), `update sync_records set deleted = jsonb_build_object('value', true, 'clock', $2::text), cleared = $2
			where user_id = $1 and kind = 'library' and key = $3`, bob.User.ID, tomb, w.Hash); err != nil {
			t.Fatal(err)
		}
		sh := e.share(alice, bob, w, "hi")
		st, raw := e.call("POST", "/api/v1/shares/"+sh.ID+"/accept", bob.AccessToken, nil)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return out, st
	}
	t.Run("counter at 2^31-1 carries into the next millisecond", func(t *testing.T) {
		out, st := run(t, time.Minute, 1<<31-1)
		if st != 200 || out["addedToLibrary"] != true || out["inLibrary"] != true {
			t.Fatalf("%d %v", st, out)
		}
	})
	t.Run("beyond the allowed skew is a clear 409", func(t *testing.T) {
		_, st := run(t, 10*time.Minute, 1<<31-1)
		if st != 409 {
			t.Fatalf("status %d, want 409", st)
		}
	})
}
