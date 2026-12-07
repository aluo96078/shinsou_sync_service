package httpapi_test

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/jackc/pgx/v5"

	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/httpapi"
	"github.com/aluo96078/shinsou_sync_service/internal/settings"
)

// R1: a sign-in verified before the user lock is refused when what it relied on changed meanwhile.
func TestSignInRechecksUnderUserLock(t *testing.T) {
	login := func(e *env) func() int {
		return func() int {
			st, _ := e.call("POST", "/api/v1/auth/login", "", map[string]any{"username": "alice", "password": "correct horse", "device": deviceInfo("x")})
			return st
		}
	}
	exec := func(t *testing.T, sql string, args ...any) func(context.Context, pgx.Tx) {
		return func(ctx context.Context, tx pgx.Tx) {
			if _, err := tx.Exec(ctx, sql, args...); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Run("password changed after verification", func(t *testing.T) {
		e := newEnv(t)
		a := e.register("alice")
		got := holdUserLockDuring(t, e, a.User.ID, exec(t, `update users set password_hash = '$other' where id = $1`, a.User.ID), login(e))
		if got[0] != 401 {
			t.Fatalf("login = %d, want 401", got[0])
		}
	})
	t.Run("password removed after verification", func(t *testing.T) {
		e := newEnv(t)
		a := e.register("alice")
		got := holdUserLockDuring(t, e, a.User.ID, exec(t, `update users set password_hash = null where id = $1`, a.User.ID), login(e))
		if got[0] != 401 {
			t.Fatalf("login = %d, want 401", got[0])
		}
	})
	t.Run("suspended after verification", func(t *testing.T) {
		e := newEnv(t)
		a := e.register("alice")
		got := holdUserLockDuring(t, e, a.User.ID, exec(t, `update users set status = 'suspended' where id = $1`, a.User.ID), login(e))
		if got[0] != 403 {
			t.Fatalf("login = %d, want 403", got[0])
		}
	})
	t.Run("passkey deleted after verification", func(t *testing.T) {
		e := newEnv(t)
		a := e.register("alice")
		au := newAuthenticator(t)
		e.addPasskey(a.AccessToken, au, "k")
		oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/auth/passkey/options", "", nil)
		body := map[string]any{"ceremonyId": oc.CeremonyID, "credential": au.Get(oc.PublicKey), "device": deviceInfo("x")}
		got := holdUserLockDuring(t, e, a.User.ID, exec(t, `delete from webauthn_credentials where user_id = $1`, a.User.ID),
			func() int { st, _ := e.call("POST", "/api/v1/auth/passkey/verify", "", body); return st })
		if got[0] != 401 {
			t.Fatalf("passkey login = %d, want 401", got[0])
		}
	})
}

// Sign-ins, revocations and passkey deletions interleave without deadlocks (lock order
// users -> credentials / hand-off codes -> devices).
func TestSignInLockOrderStress(t *testing.T) {
	e := newEnv(t)
	root := e.registerAdmin("root")
	a := e.register("alice")
	au := newAuthenticator(t)
	pk := e.addPasskey(a.AccessToken, au, "k")
	var wg sync.WaitGroup
	var mu, authMu sync.Mutex // authMu: the test authenticator is not goroutine-safe
	bad := []int{}
	note := func(st int) {
		if st >= 500 {
			mu.Lock()
			bad = append(bad, st)
			mu.Unlock()
		}
	}
	for i := 0; i < 6; i++ {
		wg.Add(3)
		go func() { // browser sign-ins (claim the same device, delete its codes)
			defer wg.Done()
			st, _ := e.call("POST", "/api/v1/auth/login", "", map[string]any{"username": "alice", "password": "correct horse",
				"device": map[string]any{"name": "w", "platform": "desktop", "appVersion": "1"}})
			note(st)
		}()
		go func() { // bulk revocation
			defer wg.Done()
			st, _ := e.call("POST", "/api/v1/admin/users/"+a.User.ID+"/sign-out", root.AccessToken, nil)
			note(st)
		}()
		go func() { // passkey login
			defer wg.Done()
			st, raw := e.call("POST", "/api/v1/auth/passkey/options", "", nil)
			if st != 200 {
				note(st)
				return
			}
			var oc ceremonyResp
			mustJSON(t, raw, &oc)
			authMu.Lock()
			cred := au.GetWithCounter(oc.PublicKey, uint32(100+i))
			authMu.Unlock()
			st, _ = e.call("POST", "/api/v1/auth/passkey/verify", "", map[string]any{"ceremonyId": oc.CeremonyID,
				"credential": cred, "device": deviceInfo("p")})
			note(st)
		}()
	}
	wg.Wait()
	_ = pk
	if len(bad) > 0 {
		t.Fatalf("server errors (deadlock?): %v", bad)
	}
}

// A stream dies when its sign-in is replaced.
func TestStreamClosesWhenSessionIsReplaced(t *testing.T) {
	defer httpapi.SetStreamCheckInterval(100 * time.Millisecond)()
	e := newEnv(t)
	reg := e.webRegister("alice")
	var first webSess
	mustJSON(t, reg.Body, &first)
	ctx := context.Background()
	c, _, err := websocket.Dial(ctx, wsURL(e, "/api/v1/sync/stream"), &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + first.AccessToken}}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	readSeq(t, ctx, c)
	again := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "correct horse"}, []*http.Cookie{reg.cookie("shinsou_device")})
	if again.Status != 200 {
		t.Fatalf("relogin %d", again.Status)
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		if _, _, err := c.Read(rctx); err != nil {
			if rctx.Err() != nil {
				t.Fatal("the stream of the replaced session stayed open")
			}
			return
		}
	}
}

// Confirmation is one conditional update: a session replaced meanwhile gets 401, not a stamp.
func TestReauthStampIsAtomic(t *testing.T) {
	e := newEnv(t)
	a := e.register("alice")
	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `select 1 from devices where id = $1 for update`, a.Device.ID); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var st int
	wg.Add(1)
	go func() {
		defer wg.Done()
		st, _ = e.call("POST", "/api/v1/auth/reauth", a.AccessToken, map[string]any{"password": "correct horse"})
	}()
	waitForLockWaiters(t, e, 1)
	if _, err := tx.Exec(ctx, `update devices set session_id = gen_random_uuid() where id = $1`, a.Device.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if st != 401 {
		t.Fatalf("reauth of a replaced session = %d, want 401", st)
	}
}

// All account-creation policies are read once from the database under the lock.
func TestRegisterRechecksPolicyUnderLock(t *testing.T) {
	cases := []struct {
		name, key, val string
		status         int
		code           string
	}{
		{"closed", "registration", `"closed"`, 403, "registration_closed"},
		{"email required", "email_verification", `"required"`, 422, "email_required"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, withMail, func(cfg *config.Config) { cfg.Registration = config.RegistrationOpen })
			ctx := context.Background()
			tx, err := e.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, settings.PasskeyLockKey); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			var st int
			var raw []byte
			wg.Add(1)
			go func() {
				defer wg.Done()
				st, raw = e.call("POST", "/api/v1/auth/register", "", map[string]any{"username": "dave", "password": "correct horse", "device": deviceInfo("x")})
			}()
			waitForLockWaiters(t, e, 1)
			// The fast path passed on the cached policy; the database changes behind it.
			if _, err := tx.Exec(ctx, `insert into instance_settings (key, value) values ($1, $2)`, c.key, c.val); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			wg.Wait()
			var ae apiError
			mustJSON(t, raw, &ae)
			if st != c.status || ae.Error.Code != c.code {
				t.Fatalf("register = %d %s, want %d %s", st, raw, c.status, c.code)
			}
			var n int
			_ = e.pool.QueryRow(ctx, `select count(*)::int from users where username = 'dave'`).Scan(&n)
			if n != 0 {
				t.Fatal("the account was created anyway")
			}
		})
	}
}

// A tombstone with a newer clock does not make accepting a share silently do nothing.
func TestAcceptShareBeatsNewerTombstone(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.register("alice"), e.register("bob")
	w := e.addToLibrary(alice, "m1")
	e.addToLibrary(bob, "m1")
	future := clock(nowMs()+2*60*1000, 0, bob.Device.SyncDeviceID)
	push(e, bob.AccessToken, 0, nil, tombstone("library", w.Hash, future))
	sh := e.share(alice, bob, w, "hi")
	got := expect[map[string]any](e, 200, "POST", "/api/v1/shares/"+sh.ID+"/accept", bob.AccessToken, nil)
	if got["addedToLibrary"] != true || got["inLibrary"] != true {
		t.Fatalf("accept = %v", got)
	}
	var deleted bool
	if err := e.pool.QueryRow(context.Background(), `select coalesce((deleted->>'value')::bool, false) from sync_records where user_id = $1 and kind = 'library'`, bob.User.ID).Scan(&deleted); err != nil || deleted {
		t.Fatalf("library record deleted=%v err=%v", deleted, err)
	}
}
