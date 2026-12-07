package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aluo96078/shinsou_sync_service/internal/e2ee"
	"github.com/aluo96078/shinsou_sync_service/internal/settings"
	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

// --- 1: a push is judged by the committed policy ---

func TestPushWaitsForAPolicyChangeAndObeysIt(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	// A PATCH of the policy in flight: it holds the exclusive policy lock and has written the row.
	if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, settings.E2EEPolicyLockKey); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `insert into instance_settings (key, value) values ('e2ee', '"required"') on conflict (key) do update set value = excluded.value`); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var st int
	var raw []byte
	req := pushBody(0, nil, []syncsvc.PushRecord{rec("setting", "a", "value", 1, clock(nowMs(), 0, alice.Device.SyncDeviceID))}, newBatchID())
	wg.Add(1)
	go func() { defer wg.Done(); st, raw = e.call("POST", "/api/v1/sync/push", alice.AccessToken, req) }()
	waitForLockWaiters(t, e, 1)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if b := bodyOf(t, raw); st != 409 || b["code"] != "e2ee_setup_required" {
		t.Fatalf("a push that waited for the committed change: %d %s", st, raw)
	}
	if recordCount(t, e, alice.User.ID) != 0 {
		t.Fatal("the push wrote under the old policy")
	}
	// And the other way round: a request after the commit never sees the old value, whatever the
	// cache holds (it is bypassed: the cache is only refreshed by the request that follows).
	if _, err := e.pool.Exec(ctx, `delete from instance_settings where key = 'e2ee'`); err != nil {
		t.Fatal(err)
	}
	expect[syncsvc.PushResponse](e, 200, "POST", "/api/v1/sync/push", alice.AccessToken, pushBody(0, nil, []syncsvc.PushRecord{rec("setting", "b", "value", 1, clock(nowMs(), 1, "d"))}, newBatchID()))
}

// --- 2: the browser hand-off keeps the installation ---

func TestBrowserHandoffTwiceClaimsTheSameDevice(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedPlain(t, e, alice)
	inst := uuid.NewString()
	dev := appDevice()
	dev["installationId"] = inst // the address carries the id only; the secret goes to the exchange
	exchange := func(secret any) session {
		code, verifier := e.appComplete(alice.AccessToken, "login", appRedirect, map[string]any{"device": dev})
		body := tok(code, verifier, appRedirect)
		if secret != nil {
			body["installationSecret"] = secret
		}
		return expect[session](e, 200, "POST", "/api/v1/auth/app/token", "", body)
	}
	first := exchange(secretFor(inst))
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(first, id, "e2ee", 0, k)
	recs := mustStage(t, e, first, id, nil, k)
	e.stage(first, id, nil, recs[:2]...)

	second := exchange(secretFor(inst))
	if second.Device.ID != first.Device.ID || first.Device.ID == alice.Device.ID {
		t.Fatalf("devices: %s then %s", first.Device.ID, second.Device.ID)
	}
	e.expectErr(401, "unauthorized", "GET", "/api/v1/me", first.AccessToken, nil)
	e.stage(second, id, nil, recs[2:]...)
	e.commit(second, id, 0, 0)
	// no secret, or a wrong one, at the exchange: a new installation
	if x := exchange(nil); x.Device.ID == first.Device.ID {
		t.Fatal("claimed without the secret")
	}
	if x := exchange(secretFor("other")); x.Device.ID == first.Device.ID {
		t.Fatal("claimed with another secret")
	}
	// a malformed secret is 422 and does not burn the code
	code, verifier := e.appComplete(alice.AccessToken, "login", appRedirect, map[string]any{"device": dev})
	for _, bad := range []any{"", "short", strings.Repeat("A", 44)} {
		b := tok(code, verifier, appRedirect)
		b["installationSecret"] = bad
		e.expectErr(422, "validation_failed", "POST", "/api/v1/auth/app/token", "", b)
	}
	expect[session](e, 200, "POST", "/api/v1/auth/app/token", "", tok(code, verifier, appRedirect))
	// a secret in the address's device is ignored, not stored: the claim still needs the exchange's
	leaky := appDevice()
	leaky["installationId"] = inst
	leaky["installationSecret"] = secretFor(inst)
	c2, v2 := e.appComplete(alice.AccessToken, "login", appRedirect, map[string]any{"device": leaky})
	if x := expect[session](e, 200, "POST", "/api/v1/auth/app/token", "", tok(c2, v2, appRedirect)); x.Device.ID == second.Device.ID {
		t.Fatal("a secret in the address claimed a device")
	}
	// a bad id is refused at the page endpoint
	bad := appDevice()
	bad["installationId"] = "nope"
	_, challenge := pkcePair(t)
	e.expectErr(400, "bad_request", "POST", "/api/v1/web/app-auth/complete", alice.AccessToken,
		map[string]any{"intent": "login", "redirectUri": appRedirect, "codeChallenge": challenge, "state": "st4te", "device": bad})
}

// --- 3: what is checked is what is stored and answered ---

func TestPushStoresAndAnswersTheCanonicalForm(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
	batch := newBatchID()
	r := rec("setting", "n", "value", 1, cx)
	r.Fields["value"] = json.RawMessage(`{"a": {"k": 1, "k": 2.0e0}, "b":  [1.0e1]}`)
	req := pushBody(0, nil, []syncsvc.PushRecord{r}, batch)
	first := expect[syncsvc.PushResponse](e, 200, "POST", "/api/v1/sync/push", alice.AccessToken, req)
	again := expect[syncsvc.PushResponse](e, 200, "POST", "/api/v1/sync/push", alice.AccessToken, req)
	a, _ := json.Marshal(first)
	b, _ := json.Marshal(again)
	if !bytes.Equal(a, b) {
		t.Fatalf("first answer %s, replay %s", a, b)
	}
	if got := first.Results[0].Record.Fields["value"]; string(got) != `{"a":{"k":2.0},"b":[10]}` && string(got) != `{"a":{"k":2},"b":[10]}` {
		t.Fatalf("answered %s", got)
	}
	var ok bool
	if err := e.pool.QueryRow(context.Background(), `select fields = '{"value":{"a":{"k":2},"b":[10]}}'::jsonb from sync_records where key = 'n'`).Scan(&ok); err != nil || !ok {
		t.Fatalf("stored value differs (%v, %v)", ok, err)
	}
}

func TestInvalidUTF8InOneRecordDoesNotFailTheBatch(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
	body := []byte(`{"batchId":"` + newBatchID() + `","since":0,"records":[` +
		`{"kind":"setting","key":"bad","fields":{"value":"x` + "\xff\xfe" + `y"},"clocks":{"value":"` + cx + `"}},` +
		`{"kind":"setting","key":"good","fields":{"value":"fine"},"clocks":{"value":"` + cx + `"}}]}`)
	st, raw := e.call("POST", "/api/v1/sync/push", alice.AccessToken, body)
	var out syncsvc.PushResponse
	if err := json.Unmarshal(raw, &out); err != nil || st != 200 {
		t.Fatalf("%d %s", st, raw)
	}
	if out.Results[0].Result != "rejected:invalid_record" || out.Results[1].Result != "applied" {
		t.Fatalf("results = %+v", out.Results)
	}
}

// --- 4: works looked up from staged records ---

func TestStagedWorkReferencesThatAreNotHashesAreAnsweredPerRecord(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k1 := e.enable(alice, "e2ee_blinded", 0)
	w1, w2 := mkWork("one"), mkWork("two")
	cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
	e2eePush(e, alice.AccessToken, 0,
		k1.record("library", w1.Hash, map[string]any{"addedAt": 1, "ident": map[string]any{"v": 1, "key": w1.Hash, "work": w1}}, cx),
		k1.record("library", w2.Hash, map[string]any{"addedAt": 2, "ident": map[string]any{"v": 1, "key": w2.Hash, "work": w2}}, clock(nowMs(), 1, alice.Device.SyncDeviceID)))
	k2 := newKeys(t, alice.User.ID, 2, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 1, k2)
	var recs []syncsvc.StagedRecord
	var works []syncsvc.Work
	for _, r := range e.source(alice, id, 0, 10, true).Records {
		sr, ws := stagedFrom(t, alice.User.ID, r, k1, k2)
		recs = append(recs, sr)
		works = append(works, ws...)
	}
	bad := recs[0]
	bad.Key = "a\x00b"
	bad.Work = "w\x00"
	bad2 := recs[0]
	bad2.Key = strings.Repeat("Z", 64)
	got := e.stage(alice, id, works, bad, bad2, recs[0], recs[1]).outcomes()
	if got[2] != "staged" || got[3] != "staged" || !strings.HasPrefix(got[0], "rejected:") || !strings.HasPrefix(got[1], "rejected:") {
		t.Fatalf("results = %v", got)
	}
}

// --- 5: web logout answers ---

func TestWebLogoutWithoutABodyStillWorksForOldClients(t *testing.T) {
	e := newEnv(t)
	reg := e.webRegister("alice")
	var s webSess
	mustJSON(t, reg.Body, &s)
	csrf := reg.csrfCookie().Value
	r := e.rawCall("POST", "/api/v1/web/logout", nil, reg.Cookies, "X-CSRF-Token", csrf)
	if r.Status != 204 || !r.cleared("__Host-shinsou_session") {
		t.Fatalf("%d", r.Status)
	}
	e.expectErr(401, "unauthorized", "GET", "/api/v1/me", s.AccessToken, nil)
}

// --- 6: the hand-off poll checks the session under the device lock ---

func TestHandoffPollRechecksTheSession(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	e.enable(alice, "e2ee", 0)
	inst := uuid.NewString()
	newDev := e.loginInstall("alice", inst, "pixel")
	pub, _ := genX25519(t)
	created := expect[struct {
		ID string `json:"id"`
	}](e, 201, "POST", "/api/v1/me/e2ee/handoffs", newDev.AccessToken, map[string]any{"publicKey": e2ee.B64u(pub)})
	// the old device answers
	expect[any](e, 204, "POST", "/api/v1/me/e2ee/handoffs/"+created.ID+"/deliver", alice.AccessToken, map[string]any{"sealed": e2ee.B64u(randBytes(100))})

	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `select id from devices where id = $1 for update`, newDev.Device.ID); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var st int
	wg.Add(1)
	go func() {
		defer wg.Done()
		st, _ = e.call("GET", "/api/v1/me/e2ee/handoffs/"+created.ID, newDev.AccessToken, nil)
	}()
	waitForLockWaiters(t, e, 1)
	// the same installation signs in again while the poll waits
	if _, err := tx.Exec(ctx, `update devices set session_id = gen_random_uuid() where id = $1`, newDev.Device.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if st != 401 {
		t.Fatalf("the old session's poll = %d, want 401", st)
	}
	if n := countWhere(t, e, `select count(*) from e2ee_handoffs where id = $1`, created.ID); n != 1 {
		t.Fatal("the old session took the sealed key")
	}
	// the new session of the same device gets it
	relogin := e.loginInstall("alice", inst, "pixel")
	got := expect[struct {
		Status string `json:"status"`
	}](e, 200, "GET", "/api/v1/me/e2ee/handoffs/"+created.ID, relogin.AccessToken, nil)
	if got.Status != "delivered" {
		t.Fatalf("status %q", got.Status)
	}
}

// --- 7: accepting a share does not overwrite what the user has ---

func TestAcceptShareKeepsAnExistingLibraryEntry(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.register("alice"), e.register("bob")
	w := e.addToLibrary(alice, "shared")
	sh := e.share(alice, bob, w, "hi")

	got := holdUserLockDuring(t, e, bob.User.ID, func(ctx context.Context, tx pgx.Tx) {
		// Bob's other device adds the work (pinned) while the accept waits for the user lock.
		if _, err := tx.Exec(ctx, `insert into works (hash, key_version, package_id, source_id, remote_id, title, content_kind, updated_by)
			values ($1, 1, $2, $3, $4, $5, 'novel', $6) on conflict (hash) do nothing`, w.Hash, w.PackageID, w.SourceID, w.RemoteID, w.Title, alice.User.ID); err != nil {
			t.Fatal(err)
		}
		clk := clock(nowMs(), 0, "other")
		if _, err := tx.Exec(ctx, `insert into sync_records (user_id, kind, key, work_id, fields, clocks, seq)
			select $1, 'library', $2, w.id, '{"pinned":true,"archived":true}'::jsonb, jsonb_build_object('pinned', $3::text, 'archived', $3::text), 1
			from works w where w.hash = $2`, bob.User.ID, w.Hash, clk); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `update users set sync_seq = 1 where id = $1`, bob.User.ID); err != nil {
			t.Fatal(err)
		}
	}, func() map[string]any {
		return expect[map[string]any](e, 200, "POST", "/api/v1/shares/"+sh.ID+"/accept", bob.AccessToken, nil)
	})
	if got[0]["addedToLibrary"] != false {
		t.Fatalf("accept = %v", got[0])
	}
	var fields string
	if err := e.pool.QueryRow(context.Background(), `select fields::text from sync_records where user_id = $1 and kind = 'library' and key = $2`, bob.User.ID, w.Hash).Scan(&fields); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fields, `"pinned": true`) || !strings.Contains(fields, `"archived": true`) || strings.Contains(fields, "categoryIds") {
		t.Fatalf("the accept overwrote the entry: %s", fields)
	}
}

// --- 10: results are matched by position ---

func TestPushResultsAreMatchedByPositionEvenWhenKeysCollide(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
	mk := func(key string) syncsvc.PushRecord {
		return syncsvc.PushRecord{Kind: "repository", Key: key, Fields: map[string]json.RawMessage{"name": json.RawMessage(`"x"`)}, Clocks: map[string]string{"name": cx}}
	}
	req := pushBody(0, nil, []syncsvc.PushRecord{mk("a\x00"), mk("a\ufffd"), mk("fine")}, newBatchID())
	first := expect[syncsvc.PushResponse](e, 200, "POST", "/api/v1/sync/push", alice.AccessToken, req)
	if len(first.Results) != 3 || !strings.HasPrefix(first.Results[0].Result, "rejected:") || first.Results[1].Result != "applied" || first.Results[2].Result != "applied" {
		t.Fatalf("results = %+v", first.Results)
	}
	if first.Results[0].Key != first.Results[1].Key || first.Results[2].Key != "fine" {
		t.Fatalf("echoed keys %q %q %q: the rejected key and the real one that collides with its replacement should both read a\ufffd", first.Results[0].Key, first.Results[1].Key, first.Results[2].Key)
	}
	again := expect[syncsvc.PushResponse](e, 200, "POST", "/api/v1/sync/push", alice.AccessToken, req)
	a, _ := json.Marshal(first)
	b, _ := json.Marshal(again)
	if !bytes.Equal(a, b) {
		t.Fatalf("replay differs: %s vs %s", a, b)
	}
}

// --- round 10 ---

// An accept is one transaction: when the library write fails (no room), the share stays pending.
func TestAcceptShareIsAtomic(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.register("alice"), e.register("bob")
	w := e.addToLibrary(alice, "atomic")
	e.addToLibrary(bob, "other")
	sh := e.share(alice, bob, w, "hi")
	if _, err := e.pool.Exec(context.Background(), `update users set record_quota = 1 where id = $1`, bob.User.ID); err != nil {
		t.Fatal(err)
	}
	e.expectErr(409, "quota_exceeded", "POST", "/api/v1/shares/"+sh.ID+"/accept", bob.AccessToken, nil)
	var status string
	if err := e.pool.QueryRow(context.Background(), `select status from shares where id = $1`, sh.ID).Scan(&status); err != nil || status == "accepted" {
		t.Fatalf("share status %q (%v) after a failed library write", status, err)
	}
	if _, err := e.pool.Exec(context.Background(), `update users set record_quota = null where id = $1`, bob.User.ID); err != nil {
		t.Fatal(err)
	}
	got := expect[map[string]any](e, 200, "POST", "/api/v1/shares/"+sh.ID+"/accept", bob.AccessToken, nil)
	if got["addedToLibrary"] != true {
		t.Fatalf("accept = %v", got)
	}
}

// Values that were stored before the number rules (or by an older server) do not make later pushes
// to the same record fail.
func TestStoredOutOfRangeNumbersDoNotBlockLaterPushes(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	if _, err := e.pool.Exec(context.Background(), `insert into sync_records (user_id, kind, key, fields, clocks, seq)
		values ($1, 'setting', 'old', '{"huge": 1e5000}'::jsonb, jsonb_build_object('huge', '1:0:d'), 1)`, alice.User.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(context.Background(), `update users set sync_seq = 1 where id = $1`, alice.User.ID); err != nil {
		t.Fatal(err)
	}
	r := rec("setting", "old", "other", 1, clock(nowMs(), 0, "d"))
	if got := push(e, alice.AccessToken, 0, nil, r).Results[0].Result; got != "applied" {
		t.Fatalf("push to a record with an old out-of-range value: %s", got)
	}
	// a NEW out-of-range value is still refused
	bad := rec("setting", "fresh", "value", 1, clock(nowMs(), 1, "d"))
	bad.Fields["value"] = json.RawMessage(`1e5000`)
	if got := push(e, alice.AccessToken, 0, nil, bad).Results[0].Result; got != "rejected:invalid_record" {
		t.Fatalf("new value: %s", got)
	}
}

// A staged value whose text is over 1 MiB is too_large, not invalid.
func TestStagedValueOverTheScanLimitIsTooLarge(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := e.enable(alice, "e2ee", 0)
	e2eePush(e, alice.AccessToken, 0, k.record("setting", "n", map[string]any{"value": 1}, clock(nowMs(), 0, "d")))
	id := newTransitionID()
	e.startT(alice, id, "none", 1, nil)
	src := e.source(alice, id, 0, 10, true).Records[0]
	rec, _ := stagedFrom(t, alice.User.ID, src, k, nil)
	rec.Fields["value"] = json.RawMessage(`"PLACEHOLDER"`)
	raw, _ := json.Marshal(syncsvc.StageRequest{Records: []syncsvc.StagedRecord{rec}})
	// the padding is put in after marshalling: the encoder would compact it away
	body := bytes.Replace(raw, []byte(`"PLACEHOLDER"`), []byte("["+strings.Repeat(" ", 1<<20+10)+"1]"), 1)
	var resp tStageResp
	st, out := e.call("POST", transitionsPath+"/"+id+"/records", alice.AccessToken, body)
	if err := json.Unmarshal(out, &resp); err != nil || st != 200 || resp.outcomes()[0] != "rejected:too_large" {
		t.Fatalf("over the scan limit: %d %s", st, out)
	}
}
