package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

// --- 2: deleting expired tokens takes the device lock first and skips a busy device ---

func TestExpiredTokenCleanupSkipsABusyDevice(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	app := e.loginInstall("alice", uuid.NewString(), "pixel")
	ctx := context.Background()
	if _, err := e.pool.Exec(ctx, `update refresh_tokens set expires_at = now() - interval '1 hour' where device_id = $1`, app.Device.ID); err != nil {
		t.Fatal(err)
	}
	left := func() int {
		return countWhere(t, e, `select count(*) from refresh_tokens where device_id = $1`, app.Device.ID)
	}
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `select id from devices where id = $1 for update`, app.Device.ID); err != nil {
		t.Fatal(err)
	}
	r := jobsWithRefreshGrace(e, time.Minute)
	done := make(chan error, 1)
	go func() { _, err := r.GCRefreshTokens(ctx); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the cleanup waited for a locked device")
	}
	if left() != 1 {
		t.Fatal("the cleanup deleted a busy device's token")
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := r.GCRefreshTokens(ctx); err != nil {
		t.Fatal(err)
	}
	if left() != 0 {
		t.Fatal("the expired token was not deleted once the device was free")
	}
}

// --- 3, 4: duplicate keys in a record object; an invalid number before the envelope check ---

func TestDuplicateRecordMembersAreInvalidRecords(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
	pushBodyRaw := func(record string) string {
		body := `{"batchId":"` + newBatchID() + `","since":0,"records":[` + record + `]}`
		st, raw := e.call("POST", "/api/v1/sync/push", alice.AccessToken, []byte(body))
		if st != 200 {
			t.Fatalf("%s: %d %s", record, st, raw)
		}
		var r syncsvc.PushResponse
		_ = json.Unmarshal(raw, &r)
		return r.Results[0].Result
	}
	one := `"kind":"setting","key":"a","fields":{"value":1},"clocks":{"value":"` + cx + `"}`
	for name, rec := range map[string]string{
		"differently cased key":   `{` + one + `,"Key":"b"}`,
		"differently cased kind":  `{"KIND":"setting","kind":"setting","key":"a","fields":{"value":1},"clocks":{"value":"` + cx + `"}}`,
		"repeated field name":     `{"kind":"setting","key":"a","fields":{"value":1,"value":2},"clocks":{"value":"` + cx + `"}}`,
		"repeated clock name":     `{"kind":"setting","key":"a","fields":{"value":1},"clocks":{"value":"` + cx + `","value":"` + cx + `"}}`,
		"repeated deleted member": `{"kind":"setting","key":"a","fields":{"value":1},"clocks":{"value":"` + cx + `"},"deleted":{"value":true,"value":false,"clock":"` + cx + `"}}`,
		"wrong type":              `{"kind":"setting","key":"a","fields":[1],"clocks":{"value":"` + cx + `"}}`,
		"not an object":           `7`,
		"duplicate fields":        `{` + one + `,"fields":{"value":2}}`,
		"duplicate key":           `{` + one + `,"key":"b"}`,
		"duplicate clocks":        `{` + one + `,"clocks":{"value":"` + cx + `"}}`,
		"duplicate kind":          `{` + one + `,"kind":"setting"}`,
	} {
		if got := pushBodyRaw(rec); got != "rejected:invalid_record" {
			t.Errorf("push, %s: %s", name, got)
		}
	}
	if got := pushBodyRaw(`{` + one + `}`); got != "applied" {
		t.Errorf("the same record without repeats: %s", got)
	}
	// a bad record answers for itself: the good one next to it is applied, the request is not a 400
	mixed := `{"batchId":"` + newBatchID() + `","since":0,"records":[{"kind":"setting","key":"x","fields":"nope"},{"kind":"setting","key":"y","fields":{"value":1},"clocks":{"value":"` + cx + `"}}]}`
	st, raw := e.call("POST", "/api/v1/sync/push", alice.AccessToken, []byte(mixed))
	var mr syncsvc.PushResponse
	_ = json.Unmarshal(raw, &mr)
	if st != 200 || len(mr.Results) != 2 || mr.Results[0].Result != "rejected:invalid_record" || mr.Results[1].Result != "applied" {
		t.Errorf("mixed batch: %d %s", st, raw)
	}

	// an encrypted account: a number that cannot be stored is invalid_record, not an envelope error
	k := e.enable(alice, "e2ee", 0)
	cy := clock(nowMs(), 1, alice.Device.SyncDeviceID)
	body := `{"batchId":"` + newBatchID() + `","since":0,"records":[{"kind":"setting","key":"n","fields":{"value":1e5000,"value":1},"clocks":{"value":"` + cy + `"}}]}`
	st, raw = e.call("POST", "/api/v1/sync/push", alice.AccessToken, []byte(body), e2eeHdr, "1", epochHdr, e.stateHeader(alice.AccessToken))
	var pr syncsvc.PushResponse
	_ = json.Unmarshal(raw, &pr)
	if st != 200 || pr.Results[0].Result != "rejected:invalid_record" {
		t.Fatalf("encrypted account, invalid number: %d %s", st, raw)
	}

	// staging: a transition back to plaintext, records with repeated members
	e2eePush(e, alice.AccessToken, 0, k.record("setting", "m", map[string]any{"value": 1}, clock(nowMs(), 2, "d")))
	id := newTransitionID()
	e.startT(alice, id, "none", 1, nil)
	src := e.source(alice, id, 0, 10, true).Records[0]
	rec, _ := stagedFrom(t, alice.User.ID, src, k, nil)
	rec.Fields["value"] = json.RawMessage(`"@@"`)
	enc, err := json.Marshal(syncsvc.StageRequest{Records: []syncsvc.StagedRecord{rec}})
	if err != nil {
		t.Fatal(err)
	}
	// repeat the outer fields / key members of the record object
	dupFields := bytes.Replace(enc, []byte(`"fields":{`), []byte(`"fields":{"value":1},"fields":{`), 1)
	dupKey := bytes.Replace(enc, []byte(`"clocks":{`), []byte(`"clocks":{"value":"x"},"clocks":{`), 1)
	dupSource := bytes.Replace(enc, []byte(`"source":{`), []byte(`"source":{"kind":"setting","Kind":"setting",`), 1)
	dupCase := bytes.Replace(enc, []byte(`"fields":{`), []byte(`"Fields":{"value":1},"fields":{`), 1)
	wrong := bytes.Replace(enc, []byte(`"clocks":{`), []byte(`"clocks":[],"x":{`), 1)
	for name, body := range map[string][]byte{"duplicate fields": dupFields, "duplicate clocks": dupKey, "repeated source member": dupSource,
		"differently cased fields": dupCase, "wrong type": wrong} {
		var out tStageResp
		st, resp := e.call("POST", transitionsPath+"/"+id+"/records", alice.AccessToken, bytes.Replace(body, []byte(`"@@"`), []byte(`1`), 1))
		_ = json.Unmarshal(resp, &out)
		if st != 200 || len(out.Results) == 0 || out.outcomes()[0] != "rejected:invalid_record" {
			t.Errorf("staging, %s: %d %s", name, st, resp)
		}
	}
}

// --- 6: the grace is not bounded by the parent's expiry; refreshGraceSeconds is floor(grace) ---

func TestGraceIgnoresTheParentsExpiryAndAnnouncesTheFloor(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.RefreshGrace = 1500 * time.Millisecond })
	e.register("alice")
	inst := uuid.NewString()
	app := e.loginInstall("alice", inst, "pixel")
	if app.GraceSeconds != 1 {
		t.Fatalf("refreshGraceSeconds = %d for a grace of 1.5s, want 1", app.GraceSeconds)
	}
	sec := secretFor(inst)
	st, child, body := e.refreshWith(app.RefreshToken, sec)
	if st != 200 {
		t.Fatalf("%d %s", st, body)
	}
	// the parent expired right after it was rotated: a retry inside the grace still gets the same child
	if _, err := e.pool.Exec(context.Background(), `update refresh_tokens set expires_at = now() - interval '1 second' where token_hash = $1`, sha256Of(app.RefreshToken)); err != nil {
		t.Fatal(err)
	}
	st, again, body := e.refreshWith(app.RefreshToken, sec)
	if st != 200 || again.RefreshToken != child.RefreshToken {
		t.Fatalf("retry of an expired-after-rotation parent = %d %s", st, body)
	}
	// and the cleanup does not delete it while its copy is still needed
	if _, err := jobsWithRefreshGrace(e, 1500*time.Millisecond).GCRefreshTokens(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := e.refreshWith(app.RefreshToken, sec); st != 200 {
		t.Fatalf("after the cleanup = %d", st)
	}
}

func TestGraceUnderOneSecondIsAnnouncedAsZero(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.RefreshGrace = 500 * time.Millisecond })
	e.register("alice")
	app := e.loginInstall("alice", uuid.NewString(), "pixel")
	if app.GraceSeconds != 0 {
		t.Fatalf("refreshGraceSeconds = %d", app.GraceSeconds)
	}
}

// Rejected records answer for themselves: the result carries their kind and key, and the results
// stay in the order of the request (docs/spec/sync-semantics.md section 3).
func TestRefusedRecordsEchoKindAndKeyInRequestOrder(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
	body := `{"batchId":"` + newBatchID() + `","since":0,"records":[` +
		`{"kind":"setting","key":"first","fields":{"value":1,"value":2},"clocks":{"value":"` + cx + `"}},` +
		`{"kind":"setting","key":"second","fields":{"value":1},"clocks":{"value":"` + cx + `"}},` +
		`{"kind":"setting","Key":"third","key":"third2","fields":{"value":1},"clocks":{"value":"` + cx + `"}},` +
		`{"kind":"setting","key":"fourth","fields":{"value":1},"clocks":{"value":5}},` +
		`{"kind":"setting","key":"fifth","deleted":{"value":true,"clock":7}},` +
		`{"kind":"setting","key":"sixth","fields":{"value":1},"clocks":{"value":null}}]}`
	st, raw := e.call("POST", "/api/v1/sync/push", alice.AccessToken, []byte(body))
	var r syncsvc.PushResponse
	_ = json.Unmarshal(raw, &r)
	want := []struct{ key, result string }{
		{"first", "rejected:invalid_record"},
		{"second", "applied"},
		{"third2", "rejected:invalid_record"}, // the last of the repeated members is what is echoed
		{"fourth", "rejected:invalid_clock"},
		{"fifth", "rejected:invalid_clock"},
		{"sixth", "rejected:invalid_clock"},
	}
	if st != 200 || len(r.Results) != len(want) {
		t.Fatalf("%d %s", st, raw)
	}
	for i, w := range want {
		g := r.Results[i]
		if g.Kind != "setting" || g.Key != w.key || g.Result != w.result {
			t.Errorf("result %d = %+v, want %s %s", i, g, w.key, w.result)
		}
	}
}
