package httpapi_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aluo96078/shinsou_sync_service/internal/e2ee"
	"github.com/aluo96078/shinsou_sync_service/internal/lww"
	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

// --- 1, 2: every number is measured as jsonb stores it ---

func TestNumberBoundariesAndEquivalentSpellings(t *testing.T) {
	long := func(n int) string { return strings.Repeat("9", n) }
	for lit, want := range map[string]bool{
		long(400): true, long(401): false, // integers, no exponent
		"0." + strings.Repeat("1", 398): true, // 400 characters
		"0." + strings.Repeat("1", 399): false,
		"-0e-398":                       true, // PostgreSQL prints 0.000...0 (400 characters, no sign)
		"-0e-399":                       false,
		"0e999999":                      false,
		"0e99999999999999999999":        false,
		"0e1000":                        true,
		"0e1001":                        false,
		"1e1001":                        false,
		"1e300":                         true,
		"1e-324":                        true,
		"0e-1000":                       false, // 1002 characters
	} {
		if _, ok := lww.NumericText(lit); ok != want {
			t.Errorf("%.40s (%d chars): ok = %v, want %v", lit, len(lit), ok, want)
		}
	}
	for _, c := range []struct{ in, want string }{{"-0e-398", "0." + strings.Repeat("0", 398)}, {"-0", "0"}, {"1.0e1", "10"}, {"1e2", "100"}, {"0.0100", "0.0100"}, {"12e-3", "0.012"}, {"1.50e1", "15.0"}} {
		if got, ok := lww.NumericText(c.in); !ok || got != c.want {
			t.Errorf("%s -> %q (%v), want %q", c.in, got, ok, c.want)
		}
	}
	// Nested values; strings are left alone.
	if out, ok := lww.NormalizeJSONNumbers([]byte(`{"a":[1.0e1,{"b":2e1}],"s":"1e999999 and \"3e5\""}`)); !ok || string(out) != `{"a":[10,{"b":20}],"s":"1e999999 and \"3e5\""}` {
		t.Errorf("nested = %s (%v)", out, ok)
	}
	if _, ok := lww.NormalizeJSONNumbers([]byte(`{"a":[{"b":[1e5000]}]}`)); ok {
		t.Error("a nested out-of-range number was accepted")
	}
	if _, ok := lww.NormalizeJSONNumbers([]byte(`"1e5000"`)); !ok {
		t.Error("a number inside a string was judged")
	}
}

func TestOutOfRangeNumbersAreRejectedNotA500(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
	for _, v := range []string{`0e999999`, `0e99999999999999999`, `{"x":[1e999999]}`, strings.Repeat("9", 401), `0.` + strings.Repeat("1", 399)} {
		r := rec("setting", "n", "value", 1, cx)
		r.Fields["value"] = json.RawMessage(v)
		if got := push(e, alice.AccessToken, 0, nil, r).Results[0].Result; got != "rejected:invalid_record" {
			t.Errorf("%.30s: %s", v, got)
		}
	}
	// Ordinary and string-held numbers are untouched, and what is stored is what jsonb prints.
	r := rec("setting", "ok", "value", 1, cx)
	r.Fields["value"] = json.RawMessage(`{"n":[-0e-398,1.0e1],"s":"1e999999"}`)
	if got := push(e, alice.AccessToken, 0, nil, r).Results[0].Result; got != "applied" {
		t.Fatalf("%s", got)
	}
}

func TestEquivalentNumberSpellingsSizeTheSame(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := e.enable(alice, "e2ee", 0)
	e2eePush(e, alice.AccessToken, 0,
		k.record("setting", "a", map[string]any{"value": 1}, clock(nowMs(), 0, "d")),
		k.record("setting", "b", map[string]any{"value": 1}, clock(nowMs(), 1, "d")))
	id := newTransitionID()
	e.startT(alice, id, "none", 1, nil)
	var recs []syncsvc.StagedRecord
	for i, r := range e.source(alice, id, 0, 10, true).Records {
		sr, _ := stagedFrom(t, alice.User.ID, r, k, nil)
		if i == 0 {
			sr.Fields["value"] = json.RawMessage(`[1.0e1,2e2,100e-2]`)
		} else {
			sr.Fields["value"] = json.RawMessage(`[10,200,1.00]`)
		}
		recs = append(recs, sr)
	}
	a := e.stage(alice, id, nil, recs[0])
	b := e.stage(alice, id, nil, recs[1])
	if a.outcomes()[0] != "staged" || b.outcomes()[0] != "staged" {
		t.Fatalf("%v %v", a.outcomes(), b.outcomes())
	}
	var sizes []int
	rows, err := e.pool.Query(context.Background(), `select bytes from e2ee_transition_records order by source_key`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var n int
		_ = rows.Scan(&n)
		sizes = append(sizes, n)
	}
	rows.Close()
	if len(sizes) != 2 || sizes[0] != sizes[1] {
		t.Fatalf("staged sizes of equivalent spellings: %v", sizes)
	}
}

// --- 3: the mode check and the library read are one snapshot ---

func TestLibraryReadsAnswerE2EEAccountFromTheirOwnSnapshot(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	e.addToLibrary(alice, "w1")
	for _, path := range []string{"/api/v1/library", "/api/v1/categories", "/api/v1/library/" + strings.Repeat("a", 64)} {
		// The account turns encrypted (the records vanish) while the request waits for its snapshot.
		ctx := context.Background()
		tx, err := e.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `lock table users in access exclusive mode`); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var st int
		var raw []byte
		wg.Add(1)
		go func() { defer wg.Done(); st, raw = e.call("GET", path, alice.AccessToken, nil) }()
		waitForLockWaiters(t, e, 1)
		_ = tx.Rollback(ctx)
		wg.Wait()
		if st != 200 && st != 404 {
			t.Fatalf("%s before the switch: %d %s", path, st, raw)
		}
		if _, err := e.pool.Exec(ctx, `update users set encryption = 'e2ee', sync_epoch = 1 where id = $1`, alice.User.ID); err != nil {
			t.Fatal(err)
		}
		e.expectErr(409, "e2ee_account", "GET", path, alice.AccessToken, nil)
		if _, err := e.pool.Exec(ctx, `update users set encryption = 'none', sync_epoch = 0 where id = $1`, alice.User.ID); err != nil {
			t.Fatal(err)
		}
	}
}

// --- 4: an old sign-out does not end the new sign-in ---

func TestOldLogoutDoesNotEndTheNewSignIn(t *testing.T) {
	e := newEnv(t)
	first := e.register("alice")
	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `select id from devices where id = $1 for update`, first.Device.ID); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var st int
	wg.Add(1)
	go func() { defer wg.Done(); st, _ = e.call("POST", "/api/v1/auth/logout", first.AccessToken, nil) }()
	waitForLockWaiters(t, e, 1)
	// Meanwhile the same device signs in again: a new session id.
	if _, err := tx.Exec(ctx, `update devices set session_id = gen_random_uuid() where id = $1`, first.Device.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	var revoked bool
	if err := e.pool.QueryRow(ctx, `select revoked_at is not null from devices where id = $1`, first.Device.ID).Scan(&revoked); err != nil || revoked {
		t.Fatalf("the old logout revoked the newer sign-in (%v, %v), status %d", revoked, err, st)
	}
}

func TestOldWebLogoutDoesNotEndTheNewSignIn(t *testing.T) {
	e := newEnv(t)
	reg := e.webRegister("alice")
	var s webSess
	mustJSON(t, reg.Body, &s)
	csrf := reg.csrfCookie().Value
	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `select id from devices where id = $1 for update`, s.Device.ID); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var st int
	wg.Add(1)
	go func() {
		defer wg.Done()
		st = e.rawCall("POST", "/api/v1/web/logout", nil, reg.Cookies, "X-CSRF-Token", csrf).Status
	}()
	waitForLockWaiters(t, e, 1)
	// The same browser signs in again meanwhile: new session, the old web session is gone.
	if _, err := tx.Exec(ctx, `update devices set session_id = gen_random_uuid() where id = $1`, s.Device.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `delete from web_sessions where device_id = $1`, s.Device.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	var revoked bool
	if err := e.pool.QueryRow(ctx, `select revoked_at is not null from devices where id = $1`, s.Device.ID).Scan(&revoked); err != nil || revoked {
		t.Fatalf("the old web logout revoked the newer sign-in (%v, %v), status %d", revoked, err, st)
	}
}

// --- 6: a push whose account is deleted while it waits ---

func TestPushOfADeletedAccountIs401(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
	req := pushBody(0, nil, []syncsvc.PushRecord{rec("setting", "a", "value", 1, cx)}, newBatchID())
	got := holdUserLockDuring(t, e, alice.User.ID, func(ctx context.Context, tx pgx.Tx) {
		if _, err := tx.Exec(ctx, `delete from users where id = $1`, alice.User.ID); err != nil {
			t.Fatal(err)
		}
	}, func() int {
		st, _ := e.call("POST", "/api/v1/sync/push", alice.AccessToken, req)
		return st
	})
	if got[0] != 401 {
		t.Fatalf("push of a deleted account = %d, want 401", got[0])
	}
}

// --- 7: NUL in a keyring ---

func TestKeyringWithNULIsRefused(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	kr := k.keyring()
	kr.Wraps[0].Label = "bad\x00label"
	body, _ := json.Marshal(map[string]any{"id": newTransitionID(), "to": "e2ee", "fromEpoch": 0, "keyring": kr})
	e.expectErr(422, "invalid_keyring", "POST", transitionsPath, alice.AccessToken, body)

	// ...and through the keyring update.
	k2 := e.enable(alice, "e2ee", 0)
	bad := k2.keyring()
	bad.Wraps[0].Label = "x\x00"
	e.expectErr(422, "invalid_keyring", "PUT", "/api/v1/me/e2ee/keyring", alice.AccessToken, bad, "If-Match", `"1"`)
}

var _ = e2ee.WrapRecovery
