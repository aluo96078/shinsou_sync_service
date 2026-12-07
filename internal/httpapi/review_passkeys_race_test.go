package httpapi_test

import (
	"context"
	"sync"
	"testing"

	"github.com/aluo96078/shinsou_sync_service/internal/settings"
)

// startAfterBlocked runs the functions one after another, each one only once the previous one is
// blocked behind the held advisory lock, then releases the lock; so the lock queue order is the
// order of fns.
func holdPasskeyLock(t *testing.T, e *env, fns ...func()) {
	t.Helper()
	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, settings.PasskeyLockKey); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i, fn := range fns {
		wg.Add(1)
		go func() { defer wg.Done(); fn() }()
		waitForLockWaiters(t, e, i+1)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
}

func passkeyOnlyAccounts(t *testing.T, e *env) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), `select count(*)::int from users where password_hash is null`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func passkeysEnabled(t *testing.T, e *env) bool {
	t.Helper()
	return expect[struct {
		Features struct {
			Passkeys bool `json:"passkeys"`
		} `json:"features"`
	}](e, 200, "GET", "/.well-known/shinsou", "", nil).Features.Passkeys
}

// Disabling passkeys counts the accounts without a password; a passkey-only registration or a
// password removal that commits in between must not slip past the count (the lock serialises them).
func TestDisablingPasskeysVersusPasskeyOnlyAccounts(t *testing.T) {
	type outcome struct{ patch, other int }
	run := func(t *testing.T, patchFirst bool, other func(e *env) (func(), *int)) outcome {
		e := newEnv(t)
		admin := e.adminToken()
		act, otherStatus := other(e)
		var patchStatus int
		patch := func() {
			patchStatus, _ = e.call("PATCH", "/api/v1/admin/settings", admin, map[string]any{"passkeys": "disabled"})
		}
		if patchFirst {
			holdPasskeyLock(t, e, patch, act)
		} else {
			holdPasskeyLock(t, e, act, patch)
		}
		// The invariant: passkeys are never off while a passkey-only account exists.
		if !passkeysEnabled(t, e) && passkeyOnlyAccounts(t, e) > 0 {
			t.Fatalf("passkeys are disabled and a passkey-only account exists (patch %d, other %d)", patchStatus, *otherStatus)
		}
		return outcome{patchStatus, *otherStatus}
	}

	signup := func(e *env) (func(), *int) {
		a := newAuthenticator(t)
		oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/auth/register/passkey/options", "", map[string]any{"username": "dave"})
		body := map[string]any{"username": "dave", "ceremonyId": oc.CeremonyID, "credential": a.Create(oc.PublicKey), "device": deviceInfo("phone")}
		st := new(int)
		return func() { *st, _ = e.call("POST", "/api/v1/auth/register/passkey/verify", "", body) }, st
	}
	removePassword := func(e *env) (func(), *int) {
		carol := e.register("carol")
		e.addPasskey(carol.AccessToken, newAuthenticator(t), "k")
		st := new(int)
		return func() { *st, _ = e.call("DELETE", "/api/v1/me/password", carol.AccessToken, nil) }, st
	}

	t.Run("signup first: the patch sees the account and asks for force", func(t *testing.T) {
		if o := run(t, false, signup); o.other != 201 || o.patch != 409 {
			t.Fatalf("%+v", o)
		}
	})
	t.Run("patch first: the signup is refused", func(t *testing.T) {
		if o := run(t, true, signup); o.patch != 200 || o.other != 403 {
			t.Fatalf("%+v", o)
		}
	})
	t.Run("password removal first: the patch asks for force", func(t *testing.T) {
		if o := run(t, false, removePassword); o.other != 204 || o.patch != 409 {
			t.Fatalf("%+v", o)
		}
	})
	t.Run("patch first: the password stays", func(t *testing.T) {
		if o := run(t, true, removePassword); o.patch != 200 || o.other != 403 {
			t.Fatalf("%+v", o)
		}
	})
}
