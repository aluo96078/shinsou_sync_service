package httpapi_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

// secretFor is the installation secret the test app of an installation keeps: 32 bytes, base64url.
func secretFor(installation string) string {
	sum := sha256.Sum256([]byte("secret|" + installation))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (e *env) loginInstall(username, installation, name string) session {
	e.t.Helper()
	dev := deviceInfo(name)
	if installation != "" {
		dev["installationId"] = installation
		dev["installationSecret"] = secretFor(installation)
	}
	return expect[session](e, 200, "POST", "/api/v1/auth/login", "", map[string]any{"username": username, "password": "correct horse", "device": dev})
}

// --- 10: the app's installation identity ---

func TestInstallationIDClaimsTheSameDevice(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	bob := e.register("bob")
	inst := uuid.NewString()

	first := e.loginInstall("alice", inst, "pixel")
	second := e.loginInstall("alice", inst, "pixel")
	if first.Device.ID != second.Device.ID || first.Device.SyncDeviceID != second.Device.SyncDeviceID {
		t.Fatalf("device %s/%s then %s/%s", first.Device.ID, first.Device.SyncDeviceID, second.Device.ID, second.Device.SyncDeviceID)
	}
	// the earlier sign-in's tokens are dead, the new ones work
	e.expectErr(401, "unauthorized", "GET", "/api/v1/me", first.AccessToken, nil)
	expect[map[string]any](e, 200, "GET", "/api/v1/me", second.AccessToken, nil)
	if n := countWhere(t, e, `select count(*) from devices where user_id = $1 and installation_id = $2`, alice.User.ID, inst); n != 1 {
		t.Fatalf("%d rows for the installation", n)
	}
	// another account, same installation: its own device
	other := e.loginInstall("bob", inst, "pixel")
	if other.Device.ID == first.Device.ID || other.User.ID != bob.User.ID {
		t.Fatalf("bob's device = %s", other.Device.ID)
	}
	// without the field: the old behaviour, a new device per sign-in
	a, b := e.login("alice", "correct horse", "x"), e.login("alice", "correct horse", "x")
	if a.Device.ID == b.Device.ID || a.Device.ID == second.Device.ID {
		t.Fatal("sign-ins without installationId shared a device")
	}
	// an invalid value is 400
	for _, bad := range []string{"nope", "123", strings.Repeat("a", 36), "{" + uuid.NewString() + "}"} {
		e.expectErr(400, "bad_request", "POST", "/api/v1/auth/login", "", map[string]any{"username": "alice", "password": "correct horse",
			"device": map[string]any{"name": "p", "platform": "android", "installationId": bad}})
	}
	// the sync device id is random, not derived from the installation
	if strings.Contains(first.Device.SyncDeviceID, inst) || first.Device.SyncDeviceID != second.Device.SyncDeviceID {
		t.Fatalf("sync device id %q", first.Device.SyncDeviceID)
	}
}

func TestInstallationTransitionSurvivesRelogin(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedPlain(t, e, alice)
	inst := uuid.NewString()
	d1 := e.loginInstall("alice", inst, "pixel")
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(d1, id, "e2ee", 0, k)
	recs := mustStage(t, e, d1, id, nil, k)
	e.stage(d1, id, nil, recs[:2]...)

	// the app signs in again (token expiry, restart): same device, the transition is still its own
	d2 := e.loginInstall("alice", inst, "pixel")
	if d2.Device.ID != d1.Device.ID {
		t.Fatal("a new device")
	}
	if v := e.getT(d2, id); v.State != "staging" || v.Progress.Staged != 2 {
		t.Fatalf("transition = %+v", v)
	}
	e.stage(d2, id, nil, recs[2:]...)
	e.commit(d2, id, 0, 0)
	if st := e.e2eeState(d2.AccessToken); st.Encryption != "e2ee" {
		t.Fatalf("state = %+v", st)
	}
}

func TestDeletedInstallationDeviceIsNotReclaimed(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	inst := uuid.NewString()
	d1 := e.loginInstall("alice", inst, "pixel")
	other := e.login("alice", "correct horse", "tablet")
	e.do(204, "DELETE", "/api/v1/devices/"+d1.Device.ID, other.AccessToken)
	e.expectErr(401, "unauthorized", "GET", "/api/v1/me", d1.AccessToken, nil)
	d2 := e.loginInstall("alice", inst, "pixel")
	if d2.Device.ID == d1.Device.ID {
		t.Fatal("the deleted device was claimed again")
	}
	expect[map[string]any](e, 200, "GET", "/api/v1/me", d2.AccessToken, nil)
	e.expectErr(401, "unauthorized", "GET", "/api/v1/me", d1.AccessToken, nil)
}

func TestParallelInstallationLoginsMakeOneDevice(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	inst := uuid.NewString()
	var wg sync.WaitGroup
	ids := make([]string, 6)
	for i := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dev := deviceInfo("pixel")
			dev["installationId"] = inst
			dev["installationSecret"] = secretFor(inst)
			st, raw := e.call("POST", "/api/v1/auth/login", "", map[string]any{"username": "alice", "password": "correct horse", "device": dev})
			var s session
			_ = json.Unmarshal(raw, &s)
			if st == 200 {
				ids[i] = s.Device.ID
			}
		}()
	}
	wg.Wait()
	if n := countWhere(t, e, `select count(*) from devices where user_id = $1 and installation_id = $2`, alice.User.ID, inst); n != 1 {
		t.Fatalf("%d device rows for one installation", n)
	}
	for _, id := range ids {
		if id != "" && id != ids[0] && ids[0] != "" {
			t.Fatalf("different device ids: %v", ids)
		}
	}
}

// --- 1: device management races ---

func TestSignOutDeviceDoesNotEndANewerSignIn(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	inst := uuid.NewString()
	target := e.loginInstall("alice", inst, "pixel")
	caller := e.login("alice", "correct horse", "tablet")
	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `select id from devices where id = $1 for update`, target.Device.ID); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var st int
	wg.Add(1)
	go func() {
		defer wg.Done()
		st, _ = e.call("DELETE", "/api/v1/devices/"+target.Device.ID, caller.AccessToken, nil)
	}()
	waitForLockWaiters(t, e, 1)
	// the target signs in again while the sign-out waits
	if _, err := tx.Exec(ctx, `update devices set session_id = gen_random_uuid() where id = $1`, target.Device.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	var revoked bool
	if err := e.pool.QueryRow(ctx, `select revoked_at is not null from devices where id = $1`, target.Device.ID).Scan(&revoked); err != nil || revoked || st != 409 {
		t.Fatalf("the newer sign-in was ended: revoked %v, status %d (%v)", revoked, st, err)
	}
}

func TestSignOutDeviceChecksTheCallersSessionUnderLock(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	target := e.login("alice", "correct horse", "pixel")
	caller := e.login("alice", "correct horse", "tablet")
	got := holdUserLockDuring(t, e, caller.User.ID, func(ctx context.Context, tx pgx.Tx) {
		if _, err := tx.Exec(ctx, `update devices set revoked_at = now() where id = $1`, caller.Device.ID); err != nil {
			t.Fatal(err)
		}
	}, func() int {
		st, _ := e.call("DELETE", "/api/v1/devices/"+target.Device.ID, caller.AccessToken, nil)
		return st
	})
	if got[0] != 401 {
		t.Fatalf("status %d, want 401", got[0])
	}
	expect[map[string]any](e, 200, "GET", "/api/v1/me", target.AccessToken, nil)
}

// --- 2: web logout names its sign-in ---

func TestWebLogoutWithAnotherSessionDoesNothing(t *testing.T) {
	e := newEnv(t)
	reg := e.webRegister("alice")
	var s webSess
	mustJSON(t, reg.Body, &s)
	csrf := reg.csrfCookie().Value
	stale := e.rawCall("POST", "/api/v1/web/logout", map[string]any{"sessionId": uuid.NewString()}, reg.Cookies, "X-CSRF-Token", csrf)
	if stale.Status != 204 || len(stale.Cookies) != 0 {
		t.Fatalf("stale logout: %d, cookies touched: %v", stale.Status, stale.Cookies)
	}
	expect[map[string]any](e, 200, "GET", "/api/v1/me", s.AccessToken, nil)
	ok := e.rawCall("POST", "/api/v1/web/logout", map[string]any{"sessionId": s.SessionID}, reg.Cookies, "X-CSRF-Token", csrf)
	if ok.Status != 204 || !ok.cleared("__Host-shinsou_session") {
		t.Fatalf("matching logout: %d", ok.Status)
	}
	e.expectErr(401, "unauthorized", "GET", "/api/v1/me", s.AccessToken, nil)
}

// --- 4, 5: one encoding for size, storage and quota ---

func TestEquivalentSpellingsStoreAndBillTheSame(t *testing.T) {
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
			sr.Fields["value"] = json.RawMessage(`{"k":1.0e1,"k":[2E2, 100e-2],"s":"<&>"}`)
		} else {
			sr.Fields["value"] = json.RawMessage(`{"k":[200,1.00],"s":"<&>"}`)
		}
		recs = append(recs, sr)
	}
	for _, r := range recs {
		if got := e.stage(alice, id, nil, r).outcomes()[0]; got != "staged" {
			t.Fatalf("%s", got)
		}
	}
	rows, err := e.pool.Query(context.Background(), `select bytes, fields = '{"value":{"k":[200,1.00],"s":"<&>"}}'::jsonb from e2ee_transition_records order by source_key`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var sizes []int
	for rows.Next() {
		var n int
		var equal bool
		if err := rows.Scan(&n, &equal); err != nil {
			t.Fatal(err)
		}
		if !equal {
			t.Fatalf("the stored value is not the canonical one")
		}
		sizes = append(sizes, n)
	}
	if len(sizes) != 2 || sizes[0] != sizes[1] {
		t.Fatalf("billed sizes %v", sizes)
	}
	if p := e.getT(alice, id).Progress; p.StagedBytes < int64(sizes[0]*2) {
		t.Fatalf("stagedBytes %d", p.StagedBytes)
	}
}

// --- 6: a progression too small for a float8 ---

func TestTinyProgressionDoesNotBreakTheLibrary(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	w := e.addToLibrary(alice, "tiny")
	cx := clock(nowMs(), 5, alice.Device.SyncDeviceID)
	for _, v := range []string{`1e-324`, `-1e-324`, `4.9e-324`} {
		r := rec("progress", w.Hash, "progression", 1, cx)
		r.Fields["progression"] = json.RawMessage(v)
		cx = clock(nowMs()+1000, 6, alice.Device.SyncDeviceID)
		r.Clocks["progression"] = cx
		if got := push(e, alice.AccessToken, 0, nil, r).Results[0].Result; got != "applied" {
			t.Fatalf("%s: %s", v, got)
		}
		expect[map[string]any](e, 200, "GET", "/api/v1/library", alice.AccessToken, nil)
		expect[map[string]any](e, 200, "GET", "/api/v1/library/"+w.Hash, alice.AccessToken, nil)
	}
}

// --- 7: keys the database cannot hold ---

func TestStagedKeyWithNULIsAnswerPerRecord(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedPlain(t, e, alice)
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)
	src := e.source(alice, id, 0, 500, true).Records
	good, _ := stagedFrom(t, alice.User.ID, src[0], nil, k)
	badSource := good
	badSource.Source.Key = "a\x00b"
	badKey := good
	badKey.Key = "x\x00y"
	badKind := good
	badKind.Source.Kind = "li\x00brary"
	bad2 := good
	bad2.Source.Key = string([]byte{0xff, 0xfe})
	got := e.stage(alice, id, nil, badSource, badKey, badKind, bad2, good).outcomes()
	if got[0] != "source_missing" || got[1] != "rejected:invalid_key" || got[2] != "source_missing" || got[3] != "source_missing" || got[4] != "staged" {
		t.Fatalf("results = %v", got)
	}
	// the same in a plain push: a per-record answer, not a 500
	r := rec("repository", "u\x00rl", "name", 1, clock(nowMs(), 0, alice.Device.SyncDeviceID))
	if got := push(e, alice.AccessToken, 0, nil, r).Results[0].Result; !strings.HasPrefix(got, "rejected:") {
		t.Fatalf("push of a NUL key = %s", got)
	}
}

// --- the installation secret ---

func TestInstallationClaimNeedsTheSecret(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	inst := uuid.NewString()
	first := e.loginInstall("alice", inst, "pixel")
	login := func(dev map[string]any) session {
		return expect[session](e, 200, "POST", "/api/v1/auth/login", "", map[string]any{"username": "alice", "password": "correct horse", "device": dev})
	}
	mk := func(secret string) map[string]any {
		d := deviceInfo("pixel")
		d["installationId"] = inst
		if secret != "" {
			d["installationSecret"] = secret
		}
		return d
	}
	hashBefore := func() string {
		var h string
		if err := e.pool.QueryRow(context.Background(), `select encode(installation_secret_hash, 'hex') from devices where id = $1`, first.Device.ID).Scan(&h); err != nil {
			t.Fatal(err)
		}
		return h
	}
	before := hashBefore()
	// no secret, and a wrong one: a new device, the original untouched and still signed in
	noSecret := login(mk(""))
	wrong := login(mk(secretFor("another")))
	for _, d := range []session{noSecret, wrong} {
		if d.Device.ID == first.Device.ID {
			t.Fatal("claimed without the secret")
		}
	}
	expect[map[string]any](e, 200, "GET", "/api/v1/me", first.AccessToken, nil)
	if hashBefore() != before {
		t.Fatal("the stored hash changed")
	}
	// an installation id nobody has seen, with a secret, and a wrong secret for a known id look the same
	unknown := e.loginInstall("alice", uuid.NewString(), "pixel")
	if unknown.Device.ID == "" || unknown.Device.ID == first.Device.ID {
		t.Fatal("unknown installation")
	}
	// the right secret claims it
	again := login(mk(secretFor(inst)))
	if again.Device.ID != first.Device.ID {
		t.Fatalf("the right secret did not claim: %s vs %s", again.Device.ID, first.Device.ID)
	}
	// malformed secrets are 422; a secret without an installation id is ignored
	for _, bad := range []string{"short", strings.Repeat("A", 44), base64.StdEncoding.EncodeToString(make([]byte, 32)), base64.RawURLEncoding.EncodeToString(make([]byte, 31))} {
		e.expectErr(422, "validation_failed", "POST", "/api/v1/auth/login", "", map[string]any{"username": "alice", "password": "correct horse", "device": mk(bad)})
	}
	d := deviceInfo("pixel")
	d["installationSecret"] = secretFor(inst)
	if x := login(d); x.Device.ID == first.Device.ID {
		t.Fatal("a secret without an installation id claimed a device")
	}
	// a legacy row without a hash is never claimed
	if _, err := e.pool.Exec(context.Background(), `update devices set installation_secret_hash = null where id = $1`, first.Device.ID); err != nil {
		t.Fatal(err)
	}
	if x := e.loginInstall("alice", inst, "pixel"); x.Device.ID == first.Device.ID {
		t.Fatal("claimed a row with no hash")
	}
	_ = alice
}
