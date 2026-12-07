package httpapi_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

// --- 9: the refresh grace: an idempotent retry bound to the installation ---

type rtokens struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
	GraceSeconds int    `json:"refreshGraceSeconds"`
}

func (e *env) refreshWith(token, secret string) (int, rtokens, string) {
	e.t.Helper()
	body := map[string]any{"refreshToken": token}
	if secret != "" {
		body["installationSecret"] = secret
	}
	st, raw := e.call("POST", "/api/v1/auth/refresh", "", body)
	var t rtokens
	_ = json.Unmarshal(raw, &t)
	return st, t, string(raw)
}

func (e *env) refreshCall(token string) (int, rtokens, string) { return e.refreshWith(token, "") }

func TestRefreshRetryReturnsTheSameChildEveryTime(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	inst := uuid.NewString()
	app := e.loginInstall("alice", inst, "pixel")
	if app.GraceSeconds != 60 {
		t.Fatalf("refreshGraceSeconds at login = %d, want 60", app.GraceSeconds)
	}
	sec := secretFor(inst)
	st, first, body := e.refreshWith(app.RefreshToken, sec)
	if st != 200 || first.GraceSeconds != 60 {
		t.Fatalf("refresh = %d %s", st, body)
	}
	for i := 0; i < 3; i++ { // the answer was lost: retried as often as needed, always the same child
		st, again, body := e.refreshWith(app.RefreshToken, sec)
		if st != 200 || again.RefreshToken != first.RefreshToken || again.AccessToken == "" || again.GraceSeconds != 60 {
			t.Fatalf("retry %d = %d %s (want child %s)", i, st, body, first.RefreshToken)
		}
		expect[map[string]any](e, 200, "GET", "/api/v1/me", again.AccessToken, nil)
	}
	// the child works, and the device is still signed in
	if st, _, body := e.refreshWith(first.RefreshToken, sec); st != 200 {
		t.Fatalf("child = %d %s", st, body)
	}
}

// The attacker and the client hold the same token: both retries return the same child, and whoever
// uses it second is found out: the old token presented after the child was used revokes the device.
func TestRefreshRetryByTwoHoldersThenFirstUseRevokes(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	inst := uuid.NewString()
	app := e.loginInstall("alice", inst, "pixel")
	sec := secretFor(inst)
	e.refreshWith(app.RefreshToken, sec)              // T -> C (the answer is lost)
	_, atk, _ := e.refreshWith(app.RefreshToken, sec) // attacker retries first
	_, usr, _ := e.refreshWith(app.RefreshToken, sec) // the client retries after
	if atk.RefreshToken != usr.RefreshToken {
		t.Fatal("the two retries got different children")
	}
	// one of them uses the child: C -> D
	if st, _, body := e.refreshWith(atk.RefreshToken, sec); st != 200 {
		t.Fatalf("child use = %d %s", st, body)
	}
	// the other presents the old token again: reuse. The device is revoked.
	e.expectErr(401, "refresh_token_reused", "POST", "/api/v1/auth/refresh", "", map[string]any{"refreshToken": app.RefreshToken, "installationSecret": sec})
	e.expectErr(401, "unauthorized", "GET", "/api/v1/me", usr.AccessToken, nil)
}

func TestRefreshRetryAfterTheChildWasRotatedRevokes(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	inst := uuid.NewString()
	app := e.loginInstall("alice", inst, "pixel")
	sec := secretFor(inst)
	_, c, _ := e.refreshWith(app.RefreshToken, sec)
	if st, _, _ := e.refreshWith(app.RefreshToken, sec); st != 200 { // a retry first
		t.Fatal("retry")
	}
	e.refreshWith(c.RefreshToken, sec) // then the child is used
	e.expectErr(401, "refresh_token_reused", "POST", "/api/v1/auth/refresh", "", map[string]any{"refreshToken": app.RefreshToken, "installationSecret": sec})
	sum := sha256.Sum256([]byte(app.RefreshToken))
	if n := countWhere(t, e, `select count(*) from refresh_tokens where token_hash = $1 and rotated_child is not null`, sum[:]); n != 0 {
		t.Fatalf("the sealed copy survived the first use of the child (%d)", n)
	}
}

func TestRefreshGraceNeedsTheInstallationSecret(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	inst := uuid.NewString()
	for name, secret := range map[string]string{"missing": "", "wrong": secretFor("another")} {
		a := e.loginInstall("alice", inst, "pixel")
		e.refreshWith(a.RefreshToken, secretFor(inst))
		e.expectErr(401, "refresh_token_reused", "POST", "/api/v1/auth/refresh", "", func() map[string]any {
			b := map[string]any{"refreshToken": a.RefreshToken}
			if secret != "" {
				b["installationSecret"] = secret
			}
			return b
		}())
		_ = name
		inst = uuid.NewString()
	}
	// a device without a secret hash (an older app) never gets the grace, and is told so
	plain := e.login("alice", "correct horse", "old app")
	if plain.GraceSeconds != 0 {
		t.Fatalf("refreshGraceSeconds for a device without a hash = %d", plain.GraceSeconds)
	}
	e.refreshCall(plain.RefreshToken)
	e.expectErr(401, "refresh_token_reused", "POST", "/api/v1/auth/refresh", "", map[string]any{"refreshToken": plain.RefreshToken})
	// a malformed secret is 422, not a silent no-grace
	e.expectErr(422, "validation_failed", "POST", "/api/v1/auth/refresh", "", map[string]any{"refreshToken": "x", "installationSecret": "short"})
	e.expectErr(422, "validation_failed", "POST", "/api/v1/auth/refresh", "", map[string]any{"refreshToken": "x", "installationSecret": 5})
}

func TestRefreshRetryIsNotServedAfterTheGraceAndAWaitedLockCountsAsTime(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.RefreshGrace = time.Second })
	e.register("alice")
	inst := uuid.NewString()
	app := e.loginInstall("alice", inst, "pixel")
	if app.GraceSeconds != 1 {
		t.Fatalf("grace seconds = %d", app.GraceSeconds)
	}
	sec := secretFor(inst)
	e.refreshWith(app.RefreshToken, sec)
	// the retry waits for the device lock until the grace is over: it is judged by the clock after the wait
	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `select id from devices where id = $1 for update`, app.Device.ID); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var st int
	wg.Add(1)
	go func() { defer wg.Done(); st, _, _ = e.refreshWith(app.RefreshToken, sec) }()
	waitForLockWaiters(t, e, 1)
	time.Sleep(1300 * time.Millisecond)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if st != 401 {
		t.Fatalf("a retry that waited past the grace = %d, want 401 (reuse)", st)
	}
}

func TestRefreshConcurrentRetriesAllGetTheSameChild(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	inst := uuid.NewString()
	app := e.loginInstall("alice", inst, "pixel")
	sec := secretFor(inst)
	_, c, _ := e.refreshWith(app.RefreshToken, sec)
	var wg sync.WaitGroup
	got := make([]rtokens, 4)
	sts := make([]int, 4)
	for i := range got {
		wg.Add(1)
		go func() { defer wg.Done(); sts[i], got[i], _ = e.refreshWith(app.RefreshToken, sec) }()
	}
	wg.Wait()
	for i := range got {
		if sts[i] != 200 || got[i].RefreshToken != c.RefreshToken {
			t.Fatalf("retry %d = %d %s (want %s)", i, sts[i], got[i].RefreshToken, c.RefreshToken)
		}
	}
}

func TestRefreshOfAnEarlierGenerationStillRevokes(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	inst := uuid.NewString()
	app := e.loginInstall("alice", inst, "pixel")
	sec := secretFor(inst)
	_, t2, _ := e.refreshWith(app.RefreshToken, sec)
	e.refreshWith(t2.RefreshToken, sec) // the client moved on: its child was used
	e.expectErr(401, "refresh_token_reused", "POST", "/api/v1/auth/refresh", "", map[string]any{"refreshToken": app.RefreshToken, "installationSecret": sec})
	e.expectErr(401, "unauthorized", "GET", "/api/v1/me", t2.AccessToken, nil) // the device is revoked
}

func TestRefreshGraceCanBeTurnedOff(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.RefreshGrace = 0 })
	e.register("alice")
	inst := uuid.NewString()
	app := e.loginInstall("alice", inst, "pixel")
	if app.GraceSeconds != 0 {
		t.Fatalf("grace seconds with the grace off = %d", app.GraceSeconds)
	}
	sec := secretFor(inst)
	e.refreshWith(app.RefreshToken, sec)
	e.expectErr(401, "refresh_token_reused", "POST", "/api/v1/auth/refresh", "", map[string]any{"refreshToken": app.RefreshToken, "installationSecret": sec})
}

// --- 2, 6: installation lookup and fields ---

func TestInstallationFieldsAreCheckedStrictly(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	login := func(dev map[string]any) (int, []byte) {
		return e.call("POST", "/api/v1/auth/login", "", map[string]any{"username": "alice", "password": "correct horse", "device": dev})
	}
	inst := uuid.NewString()
	ok := func(secret any) map[string]any {
		d := deviceInfo("p")
		d["installationId"] = inst
		if secret != nil {
			d["installationSecret"] = secret
		}
		return d
	}
	if st, raw := login(ok(nil)); st != 200 {
		t.Fatalf("absent secret: %d %s", st, raw)
	}
	if st, _ := login(ok(secretFor(inst))); st != 200 {
		t.Fatal("good secret")
	}
	for name, bad := range map[string]string{"empty": "", "42": strings.Repeat("A", 42), "44": strings.Repeat("A", 44), "padded": strings.Repeat("A", 42) + "=", "std alphabet": strings.Repeat("+", 43), "non-canonical tail": strings.Repeat("A", 42) + "B"} {
		if st, raw := login(ok(bad)); st != 422 {
			t.Errorf("%s: %d %s", name, st, raw)
		}
	}
	empty := deviceInfo("p")
	empty["installationId"] = ""
	if st, _ := login(empty); st != 400 {
		t.Errorf("empty installationId = %d", st)
	}
}

// Different secrets of one installation id are different devices that never touch each other, and a
// wrong secret changes nothing about the real one.
func TestDifferentSecretsOfOneInstallationDoNotInterfere(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	inst := uuid.NewString()
	login := func(secret string) session {
		d := deviceInfo("p")
		d["installationId"] = inst
		d["installationSecret"] = secret
		return expect[session](e, 200, "POST", "/api/v1/auth/login", "", map[string]any{"username": "alice", "password": "correct horse", "device": d})
	}
	a := login(secretFor("a"))
	b := login(secretFor("b"))
	if a.Device.ID == b.Device.ID {
		t.Fatal("two secrets shared a device")
	}
	// each is claimed by its own secret only, and neither was signed out by the other
	expect[map[string]any](e, 200, "GET", "/api/v1/me", a.AccessToken, nil)
	expect[map[string]any](e, 200, "GET", "/api/v1/me", b.AccessToken, nil)
	if x := login(secretFor("a")); x.Device.ID != a.Device.ID {
		t.Fatal("secret a did not claim its device")
	}
	if x := login(secretFor("b")); x.Device.ID != b.Device.ID {
		t.Fatal("secret b did not claim its device")
	}
	if n := countWhere(t, e, `select count(*) from devices where installation_id = $1`, inst); n != 2 {
		t.Fatalf("%d rows", n)
	}
}

func TestParallelInstallationLoginsAreAll200AndInvalidateTheOldRefresh(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	inst := uuid.NewString()
	first := e.loginInstall("alice", inst, "pixel")
	var wg sync.WaitGroup
	sts := make([]int, 6)
	ids := make([]string, 6)
	for i := range sts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := deviceInfo("pixel")
			d["installationId"] = inst
			d["installationSecret"] = secretFor(inst)
			st, raw := e.call("POST", "/api/v1/auth/login", "", map[string]any{"username": "alice", "password": "correct horse", "device": d})
			var s session
			_ = json.Unmarshal(raw, &s)
			sts[i], ids[i] = st, s.Device.ID
		}()
	}
	wg.Wait()
	for i, st := range sts {
		if st != 200 || ids[i] != first.Device.ID {
			t.Fatalf("login %d: %d, device %s (want %s)", i, st, ids[i], first.Device.ID)
		}
	}
	e.expectErr(401, "unauthorized", "POST", "/api/v1/auth/refresh", "", map[string]any{"refreshToken": first.RefreshToken})
	if n := countWhere(t, e, `select count(*) from devices where installation_id = $1`, inst); n != 1 {
		t.Fatalf("%d rows", n)
	}
}

// --- 7: revoking a device ends its staging transition ---

func TestRevokingTheDeviceAbortsItsStagingTransition(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedPlain(t, e, alice)
	inst := uuid.NewString()
	app := e.loginInstall("alice", inst, "pixel")
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(app, id, "e2ee", 0, k)
	e.stage(app, id, nil, mustStage(t, e, app, id, nil, k)[:2]...)
	e.do(204, "DELETE", "/api/v1/devices/"+app.Device.ID, alice.AccessToken)
	if v := e.getT(alice, id); v.State != "aborted" || v.Progress != nil {
		t.Fatalf("transition = %+v", v)
	}
	if n := countWhere(t, e, `select count(*) from e2ee_transition_records`); n != 0 {
		t.Fatalf("%d staged rows left", n)
	}
	// the slot is free
	expect[any](e, 204, "POST", "/api/v1/auth/reauth", alice.AccessToken, map[string]any{"password": "correct horse"})
	e.startT(alice, newTransitionID(), "e2ee", 0, newKeys(t, alice.User.ID, 1, "e2ee"))
}

// --- 5: valid values between 128 KiB and 1 MiB are too large, not invalid ---

func TestLargeValidValueIsTooLargeNotInvalid(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := e.enable(alice, "e2ee", 0)
	e2eePush(e, alice.AccessToken, 0, k.record("setting", "n", map[string]any{"value": 1}, clock(nowMs(), 0, "d")))
	k2 := newKeys(t, alice.User.ID, 2, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 1, k2)
	src := e.source(alice, id, 0, 10, true).Records[0]
	rec, _ := stagedFrom(t, alice.User.ID, src, k, k2)
	var envelope string
	_ = json.Unmarshal(rec.Fields["value"], &envelope)
	for _, n := range []int{200 << 10, 900 << 10} {
		big := rec
		big.Fields = map[string]json.RawMessage{"value": json.RawMessage(`"` + envelope + strings.Repeat("A", n) + `"`)}
		if got := e.stage(alice, id, nil, big).outcomes()[0]; got != "rejected:too_large" {
			t.Fatalf("%d KiB envelope = %s", n>>10, got)
		}
	}
	// repeated members collapse before anything is counted: the same record either way
	dup := rec
	dup.Fields = map[string]json.RawMessage{"value": rec.Fields["value"]}
	if got := e.stage(alice, id, nil, dup).outcomes()[0]; got != "staged" {
		t.Fatalf("faithful record = %s", got)
	}
}

// --- 3: lock order, mode and session re-read under the locks ---

func TestDiscloseRechecksModeAndSessionUnderTheLocks(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	e.enable(alice, "e2ee_blinded", 0)
	w := mkWork("disc")
	ctx := context.Background()
	// the session ends while the request waits for the locks
	got := holdUserLockDuring(t, e, alice.User.ID, func(ctx context.Context, tx pgx.Tx) {
		if _, err := tx.Exec(ctx, `update devices set revoked_at = now() where id = $1`, alice.Device.ID); err != nil {
			t.Fatal(err)
		}
	}, func() int {
		st, _ := e.call("POST", "/api/v1/works/disclose", alice.AccessToken, map[string]any{"work": w})
		return st
	})
	if got[0] != 401 {
		t.Fatalf("disclose after the session ended = %d", got[0])
	}
	if n := countWhere(t, e, `select count(*) from work_disclosures`); n != 0 {
		t.Fatalf("%d disclosures", n)
	}
	_ = ctx
}

func TestAcceptRechecksTheSessionAndTheModeUnderTheLocks(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.register("alice"), e.register("bob")
	w := e.addToLibrary(alice, "acc")
	sh := e.share(alice, bob, w, "hi")
	// the session ends while the accept waits
	got := holdUserLockDuring(t, e, bob.User.ID, func(ctx context.Context, tx pgx.Tx) {
		if _, err := tx.Exec(ctx, `update devices set revoked_at = now() where id = $1`, bob.Device.ID); err != nil {
			t.Fatal(err)
		}
	}, func() int {
		st, _ := e.call("POST", "/api/v1/shares/"+sh.ID+"/accept", bob.AccessToken, nil)
		return st
	})
	if got[0] != 401 {
		t.Fatalf("accept after the session ended = %d", got[0])
	}
	if recordCount(t, e, bob.User.ID) != 0 {
		t.Fatal("a library record was written for an ended session")
	}
	// the account turns blinded while the accept waits: the library is not written (no plaintext)
	bob2 := e.login("bob", "correct horse", "again")
	res := holdUserLockDuring(t, e, bob.User.ID, func(ctx context.Context, tx pgx.Tx) {
		if _, err := tx.Exec(ctx, `update users set encryption = 'e2ee_blinded', sync_epoch = 1 where id = $1`, bob.User.ID); err != nil {
			t.Fatal(err)
		}
	}, func() map[string]any {
		return expect[map[string]any](e, 200, "POST", "/api/v1/shares/"+sh.ID+"/accept", bob2.AccessToken, nil)
	})
	if res[0]["addedToLibrary"] != false || recordCount(t, e, bob.User.ID) != 0 {
		t.Fatalf("accept = %v, %d records", res[0], recordCount(t, e, bob.User.ID))
	}
}

// --- accept: the library write succeeded, the share update fails: everything rolls back ---

func TestAcceptRollsBackTheLibraryWriteWhenTheShareUpdateFails(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.register("alice"), e.register("bob")
	w := e.addToLibrary(alice, "rb")
	sh := e.share(alice, bob, w, "hi")
	// A trigger that makes the share's update fail after the library record was written.
	if _, err := e.pool.Exec(context.Background(), `create function fail_accept() returns trigger language plpgsql as $$ begin raise exception 'no accepting today'; end $$;
		create trigger fail_accept before update on shares for each row execute function fail_accept();`); err != nil {
		t.Fatal(err)
	}
	st, _ := e.call("POST", "/api/v1/shares/"+sh.ID+"/accept", bob.AccessToken, nil)
	if st < 500 {
		t.Fatalf("status %d, want a failure", st)
	}
	if recordCount(t, e, bob.User.ID) != 0 {
		t.Fatal("the library record survived the failed accept")
	}
	if seq := userSeq(t, e, bob.User.ID); seq != 0 {
		t.Fatalf("sync_seq moved to %d", seq)
	}
	if n := countWhere(t, e, `select count(*) from sync_batches where user_id = $1`, bob.User.ID); n != 0 {
		t.Fatalf("%d push batches survived", n)
	}
}

var _ = time.Second
var _ syncsvc.PushRequest

// --- revocations end the device's staging transition, whichever comes first ---

func TestEveryRevocationPathAbortsTheStagingTransition(t *testing.T) {
	setup := func(t *testing.T) (*env, session, session, string) {
		e := newEnv(t)
		alice := e.register("alice")
		seedPlain(t, e, alice)
		app := e.loginInstall("alice", uuid.NewString(), "pixel")
		id := newTransitionID()
		k := newKeys(t, alice.User.ID, 1, "e2ee")
		e.startT(app, id, "e2ee", 0, k)
		e.stage(app, id, nil, mustStage(t, e, app, id, nil, k)[:2]...)
		return e, alice, app, id
	}
	t.Run("logout of the device", func(t *testing.T) {
		e, alice, app, id := setup(t)
		e.do(204, "POST", "/api/v1/auth/logout", app.AccessToken)
		if v := e.getT(alice, id); v.State != "aborted" {
			t.Fatalf("%+v", v)
		}
		if n := countWhere(t, e, `select count(*) from e2ee_transition_records`); n != 0 {
			t.Fatalf("%d staged rows", n)
		}
	})
	t.Run("a password change signs the other devices out", func(t *testing.T) {
		e, alice, _, id := setup(t)
		expect[any](e, 204, "POST", "/api/v1/me/password", alice.AccessToken, map[string]any{"currentPassword": "correct horse", "newPassword": "another horse 1"})
		if v := e.getT(alice, id); v.State != "aborted" {
			t.Fatalf("%+v", v)
		}
		if n := countWhere(t, e, `select count(*) from e2ee_transition_records`) + countWhere(t, e, `select count(*) from e2ee_transition_works`); n != 0 {
			t.Fatalf("%d staged rows", n)
		}
	})
	t.Run("revoked first, then a commit: closed, nothing changes", func(t *testing.T) {
		e, alice, app, id := setup(t)
		e.do(204, "DELETE", "/api/v1/devices/"+app.Device.ID, alice.AccessToken)
		e.expectErr(401, "unauthorized", "POST", transitionsPath+"/"+id+"/commit", app.AccessToken, map[string]any{"omitted": 0, "omittedFields": 0})
		if st := e.e2eeState(alice.AccessToken); st.Encryption != "none" {
			t.Fatalf("state %+v", st)
		}
	})
	t.Run("a commit first, then the revocation: the committed result stands", func(t *testing.T) {
		e := newEnv(t)
		alice := e.register("alice")
		app := e.loginInstall("alice", uuid.NewString(), "pixel")
		id := newTransitionID()
		k := newKeys(t, alice.User.ID, 1, "e2ee")
		e.startT(app, id, "e2ee", 0, k)
		e.commit(app, id, 0, 0)
		e.do(204, "DELETE", "/api/v1/devices/"+app.Device.ID, alice.AccessToken)
		if v := e.getT(alice, id); v.State != "committed" {
			t.Fatalf("a committed transition was changed by the revocation: %+v", v)
		}
		if st := e.e2eeState(alice.AccessToken); st.Encryption != "e2ee" {
			t.Fatalf("state %+v", st)
		}
	})
	t.Run("the revocation and the commit race", func(t *testing.T) {
		for i := 0; i < 5; i++ {
			e, alice, app, id := setup(t)
			var wg sync.WaitGroup
			var cst, dst int
			wg.Add(2)
			go func() {
				defer wg.Done()
				cst, _ = e.call("POST", transitionsPath+"/"+id+"/commit", app.AccessToken, map[string]any{"omitted": 0, "omittedFields": 0})
			}()
			go func() {
				defer wg.Done()
				dst, _ = e.call("DELETE", "/api/v1/devices/"+app.Device.ID, alice.AccessToken, nil)
			}()
			wg.Wait()
			st := e.e2eeState(alice.AccessToken)
			v := e.getT(alice, id)
			if cst >= 500 || dst >= 500 || (st.Encryption == "e2ee") != (v.State == "committed") || (v.State != "committed" && v.State != "aborted") {
				t.Fatalf("commit %d, delete %d, state %+v, transition %+v", cst, dst, st, v)
			}
		}
	})
}

// --- the size budget: too large vs invalid, and duplicates before the budget ---

func TestStagedNumbersTooLargeAndDuplicatesCollapsed(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := e.enable(alice, "e2ee", 0)
	e2eePush(e, alice.AccessToken, 0, k.record("setting", "n", map[string]any{"value": 1}, clock(nowMs(), 0, "d")))
	id := newTransitionID()
	e.startT(alice, id, "none", 1, nil)
	src := e.source(alice, id, 0, 10, true).Records[0]
	rec, _ := stagedFrom(t, alice.User.ID, src, k, nil)
	// 100 numbers of 301 characters each: valid one by one, over the 16 KiB plaintext limit together
	rec.Fields["value"] = json.RawMessage("[" + strings.TrimSuffix(strings.Repeat("1e300,", 100), ",") + "]")
	if got := e.stage(alice, id, nil, rec).outcomes()[0]; got != "rejected:too_large" {
		t.Fatalf("expanded over the limit = %s", got)
	}
	// 2000 repeats of one member are over the limit before they collapse and tiny after
	rec.Fields["value"] = json.RawMessage("{" + strings.TrimSuffix(strings.Repeat(`"k":1e300,`, 2000), ",") + "}")
	if got := e.stage(alice, id, nil, rec).outcomes()[0]; got != "staged" {
		t.Fatalf("repeats that collapse = %s", got)
	}
	// a number that cannot be stored at all stays invalid
	rec.Fields["value"] = json.RawMessage("1e5000")
	if got := e.stage(alice, id, nil, rec).outcomes()[0]; got != "rejected:invalid_record" {
		t.Fatalf("unstorable number = %s", got)
	}
}

// --- field types of the hand-off ---

func TestHandoffSecretFieldTypes(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	inst := uuid.NewString()
	// complete: an installationSecret member of any type is ignored, never an error
	for _, v := range []any{"x", 5, nil, []any{1}, map[string]any{"a": 1}, true, strings.Repeat("A", 43)} {
		dev := appDevice()
		dev["installationId"] = inst
		dev["installationSecret"] = v
		e.appComplete(alice.AccessToken, "login", appRedirect, map[string]any{"device": dev})
	}
	dev := appDevice()
	dev["installationId"] = inst
	exchange := func(secret json.RawMessage, set bool) (int, []byte) {
		code, verifier := e.appComplete(alice.AccessToken, "login", appRedirect, map[string]any{"device": dev})
		b := map[string]any{"code": code, "code_verifier": verifier, "redirect_uri": appRedirect}
		if set {
			b["installationSecret"] = secret
		}
		return e.call("POST", "/api/v1/auth/app/token", "", b)
	}
	first := func(raw []byte) session { var s session; _ = json.Unmarshal(raw, &s); return s }
	st, raw := exchange(json.RawMessage(`"`+secretFor(inst)+`"`), true)
	if st != 200 {
		t.Fatalf("string: %d %s", st, raw)
	}
	claimed := first(raw)
	// absent and null are the same: no secret, a new installation
	for name, tc := range map[string]struct {
		raw json.RawMessage
		set bool
	}{"absent": {nil, false}, "null": {json.RawMessage("null"), true}} {
		st, raw := exchange(tc.raw, tc.set)
		if st != 200 || first(raw).Device.ID == claimed.Device.ID {
			t.Fatalf("%s: %d, claimed the device again (%v)", name, st, first(raw).Device.ID == claimed.Device.ID)
		}
	}
	// any other type is 422, and the code is not burned
	for _, bad := range []string{`5`, `true`, `[]`, `{}`, `""`, `"short"`} {
		st, raw := exchange(json.RawMessage(bad), true)
		if st != 422 {
			t.Fatalf("%s: %d %s", bad, st, raw)
		}
	}
}
