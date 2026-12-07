package httpapi_test

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"
)

type webSess struct {
	webSession
	UserID    string `json:"userId"`
	SessionID string `json:"sessionId"`
}

// Signing in again on the same device is a new session: the old access token, hand-off codes and
// passkey ceremonies of the earlier sign-in stop working (the device and its sync identity stay).
func TestReloginIsANewSession(t *testing.T) {
	e := newEnv(t)
	reg := e.webRegister("alice")
	var first webSess
	mustJSON(t, reg.Body, &first)
	browser := reg.cookie("shinsou_device")
	a := newAuthenticator(t)
	e.addPasskey(first.AccessToken, a, "key")

	// Something the first sign-in has in flight.
	code, verifier := e.appComplete(first.AccessToken, "login", appRedirect, nil)
	oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/auth/reauth/options", first.AccessToken, nil)
	cred := a.Get(oc.PublicKey)

	again := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "correct horse"}, []*http.Cookie{browser})
	var second webSess
	mustJSON(t, again.Body, &second)
	if again.Status != 200 || second.Device.ID != first.Device.ID {
		t.Fatalf("second sign-in: %d %s", again.Status, again.Body)
	}
	if first.UserID == "" || first.SessionID == "" || second.UserID != first.UserID || second.SessionID == first.SessionID {
		t.Fatalf("user/session ids: first %s/%s second %s/%s", first.UserID, first.SessionID, second.UserID, second.SessionID)
	}
	var syncID string
	_ = e.pool.QueryRow(context.Background(), `select sync_device_id from devices where id = $1`, first.Device.ID).Scan(&syncID)

	// The earlier access token is dead; the new one works, on the same device.
	e.expectErr(401, "unauthorized", "GET", "/api/v1/me", first.AccessToken, nil)
	expect[map[string]any](e, 200, "GET", "/api/v1/me", second.AccessToken, nil)
	// Its hand-off code cannot be exchanged and its ceremony cannot be finished by the new session.
	e.expectErr(400, "invalid_grant", "POST", "/api/v1/auth/app/token", "", tok(code, verifier, appRedirect))
	e.expectErr(400, "bad_request", "POST", "/api/v1/auth/reauth", second.AccessToken, map[string]any{"ceremonyId": oc.CeremonyID, "credential": cred})

	// A refresh keeps the session id and names the user: this is what a client compares.
	csrf := again.csrfCookie().Value
	r := e.rawCall("POST", "/api/v1/web/refresh", nil, again.Cookies, "X-CSRF-Token", csrf)
	var tokens struct {
		AccessToken string `json:"accessToken"`
		UserID      string `json:"userId"`
		SessionID   string `json:"sessionId"`
	}
	mustJSON(t, r.Body, &tokens)
	if r.Status != 200 || tokens.UserID != second.UserID || tokens.SessionID != second.SessionID {
		t.Fatalf("refresh: %d %s", r.Status, r.Body)
	}
	expect[map[string]any](e, 200, "GET", "/api/v1/me", tokens.AccessToken, nil)
	var after string
	_ = e.pool.QueryRow(context.Background(), `select sync_device_id from devices where id = $1`, first.Device.ID).Scan(&after)
	if after != syncID {
		t.Fatalf("the sync identity changed: %s -> %s", syncID, after)
	}
}

// The app's login response carries the same ids the web's does.
func TestAppSessionLoginResponseCarriesIds(t *testing.T) {
	e := newEnv(t)
	s := e.register("alice")
	var out struct {
		UserID    string `json:"userId"`
		SessionID string `json:"sessionId"`
	}
	raw := e.rawCall("POST", "/api/v1/auth/login", map[string]any{"username": "alice", "password": "correct horse", "device": deviceInfo("x")}, nil)
	mustJSON(t, raw.Body, &out)
	if out.UserID != s.User.ID || out.SessionID == "" {
		t.Fatalf("login response: %s", raw.Body)
	}
}

// Redeeming a hand-off code and a bulk revocation (admin sign-out, password reset, recovery) take
// their locks in the same order, users -> app_auth_codes -> devices: no deadlock.
func TestAppCodeExchangeVersusBulkRevocationDoesNotDeadlock(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	code, verifier := e.appComplete(alice.AccessToken, "login", appRedirect, nil)
	ctx := context.Background()

	// The revoker holds the user row, as RevokeUserDevices' callers do.
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `select 1 from users where id = $1 for update`, alice.User.ID); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var status int
	wg.Add(1)
	go func() {
		defer wg.Done()
		status, _ = e.call("POST", "/api/v1/auth/app/token", "", tok(code, verifier, appRedirect))
	}()
	waitForLockWaiters(t, e, 1)
	// With the old order the exchange already holds the code row here, and this delete deadlocks.
	done := make(chan error, 1)
	go func() {
		_, err := tx.Exec(ctx, `delete from app_auth_codes where user_id = $1`, alice.User.ID)
		if err == nil {
			_, err = tx.Exec(ctx, `update devices set revoked_at = now() where user_id = $1 and revoked_at is null`, alice.User.ID)
		}
		if err == nil {
			err = tx.Commit(ctx)
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the revocation failed (deadlock?): %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the revocation is stuck")
	}
	wg.Wait()
	if status != 400 {
		t.Fatalf("exchange after the revocation = %d, want 400 invalid_grant", status)
	}
}

func waitForLockWaiters(t *testing.T, e *env, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var waiting int
		if err := e.pool.QueryRow(context.Background(), `select count(*)::int from pg_stat_activity where datname = current_database() and wait_event_type = 'Lock'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d requests are waiting on a lock", waiting, n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
