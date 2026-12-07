package httpapi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

func channelOf(t *testing.T, e *env, token string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	var c *string
	if err := e.pool.QueryRow(context.Background(), `select channel from refresh_tokens where token_hash = $1`, sum[:]).Scan(&c); err != nil {
		t.Fatal(err)
	}
	if c == nil {
		return "<null>"
	}
	return *c
}

// --- 5: the channel comes from the endpoint, not from the client's platform ---

func TestRefreshChannelIsDecidedByTheIssuingEndpoint(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	// the native endpoint does not accept a device that calls itself "web" (it would get native
	// credentials for a browser device); the browser endpoints give their devices that platform
	dev := map[string]any{"name": "liar", "platform": "web"}
	e.expectErr(422, "validation_failed", "POST", "/api/v1/auth/login", "", map[string]any{"username": "alice", "password": "correct horse", "device": dev})
	s := e.login("alice", "correct horse", "pixel")
	if c := channelOf(t, e, s.RefreshToken); c != "native" {
		t.Fatalf("native login = %s", c)
	}
	st, child, body := e.refreshWith(s.RefreshToken, "")
	if st != 200 {
		t.Fatalf("native refresh of it = %d %s", st, body)
	}
	if c := channelOf(t, e, child.RefreshToken); c != "native" {
		t.Fatalf("the child = %s", c)
	}
	// the web endpoints create a web session, not a refresh token
	reg := e.webRegister("bob")
	if n := countWhere(t, e, `select count(*) from refresh_tokens where channel = 'web'`); n != 0 {
		t.Fatalf("web register left %d refresh tokens", n)
	}
	if n := countWhere(t, e, `select count(*) from web_sessions`); n != 1 {
		t.Fatalf("web sessions = %d", n)
	}
	r := e.rawCall("POST", "/api/v1/web/refresh", nil, reg.Cookies, "X-CSRF-Token", reg.csrfCookie().Value)
	if r.Status != 200 {
		t.Fatalf("web refresh = %d", r.Status)
	}
	// a rotation keeps the locked parent row's channel, not the device's platform: flip the row of a
	// native device to web (as an upgrade of the data might) and its child follows the row
	if _, err := e.pool.Exec(context.Background(), `update refresh_tokens set channel = null where token_hash = $1`, sha256Of(child.RefreshToken)); err != nil {
		t.Fatal(err)
	}
	st, grand, body := e.refreshWith(child.RefreshToken, "")
	if st != 200 || channelOf(t, e, grand.RefreshToken) != "native" {
		t.Fatalf("legacy parent: %d %s %s", st, body, channelOf(t, e, grand.RefreshToken))
	}
}

func sha256Of(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

// --- 12: access tokens are distinct strings ---

func TestEveryAccessTokenIsDistinct(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	seen := map[string]bool{}
	inst := uuid.NewString()
	for range 4 {
		s := e.loginInstall("alice", inst, "pixel") // same device, same session second: only the jti differs
		if seen[s.AccessToken] {
			t.Fatal("a reissued access token repeated an earlier one")
		}
		seen[s.AccessToken] = true
		parts := strings.Split(s.AccessToken, ".")
		var claims struct {
			JTI string `json:"jti"`
		}
		raw, err := decodeSegment(parts[1])
		if err != nil || json.Unmarshal(raw, &claims) != nil || claims.JTI == "" {
			t.Fatalf("no jti in %s", parts[1])
		}
	}
}

// --- 6: the cleanup and a rotation do not wait for each other ---

func TestCleanupSkipsABusyDeviceAndRotationWritesItsTimeLast(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.RefreshGrace = time.Second })
	e.register("alice")
	inst := uuid.NewString()
	app := e.loginInstall("alice", inst, "pixel")
	sec := secretFor(inst)
	ctx := context.Background()
	_, c1, _ := e.refreshWith(app.RefreshToken, sec)
	sealed := func() int {
		return countWhere(t, e, `select count(*) from refresh_tokens where rotated_child is not null and device_id = $1`, app.Device.ID)
	}
	if sealed() != 1 {
		t.Fatal("setup: no sealed copy")
	}
	if _, err := e.pool.Exec(ctx, `update refresh_tokens set rotated_at = now() - interval '5 minutes' where device_id = $1 and rotated_child is not null`, app.Device.ID); err != nil {
		t.Fatal(err)
	}
	// a rotation (or sign-out) holds the device row: the job does not wait for it and leaves the copy
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `select id from devices where id = $1 for update`, app.Device.ID); err != nil {
		t.Fatal(err)
	}
	r := jobsWithRefreshGrace(e, time.Second)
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
	if sealed() != 1 {
		t.Fatal("the cleanup touched a busy device")
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := r.GCRefreshTokens(ctx); err != nil {
		t.Fatal(err)
	}
	if sealed() != 0 {
		t.Fatal("the copy past the grace was not cleared once the device was free")
	}

	// A rotation that has to wait for the parent's row (another writer holds it) writes rotated_at after
	// the wait, so the retry right after it is inside the grace.
	_, c2, _ := e.refreshWith(c1.RefreshToken, sec) // c1 -> c2 ; c1 has the copy
	_ = c2
	tx2, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx2.Rollback(ctx)
	// the row the next rotation clears first: c1's copy (the grandparent of c3)
	if _, err := tx2.Exec(ctx, `select 1 from refresh_tokens where token_hash = $1 for update`, sha256Of(c1.RefreshToken)); err != nil {
		t.Fatal(err)
	}
	var (
		wg  sync.WaitGroup
		st  int
		c3  rtokens
		out string
	)
	wg.Add(1)
	go func() { defer wg.Done(); st, c3, out = e.refreshWith(c2.RefreshToken, sec) }()
	waitForLockWaiters(t, e, 1)
	time.Sleep(1300 * time.Millisecond)
	if err := tx2.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if st != 200 {
		t.Fatalf("rotation = %d %s", st, out)
	}
	st2, again, body := e.refreshWith(c2.RefreshToken, sec)
	if st2 != 200 || again.RefreshToken != c3.RefreshToken {
		t.Fatalf("retry after the wait = %d %s", st2, body)
	}
}

// --- 8: every member of fields is checked, repeated ones too ---

func TestRepeatedFieldMembersAreCheckedBeforeTheyAreDropped(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	dev := alice.Device.SyncDeviceID
	cx := clock(nowMs(), 0, dev)
	pushRawFields := func(key, fields string) string {
		body := `{"batchId":"` + newBatchID() + `","since":0,"records":[{"kind":"setting","key":"` + key + `","fields":` + fields +
			`,"clocks":{"value":"` + cx + `"}}]}`
		st, raw := e.call("POST", "/api/v1/sync/push", alice.AccessToken, []byte(body))
		if st != 200 {
			t.Fatalf("%s: %d %s", fields, st, raw)
		}
		var r syncsvc.PushResponse
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		return r.Results[0].Result
	}
	for name, f := range map[string]string{
		"invalid then valid": `{"value":1e5000,"value":1}`,
		"valid then invalid": `{"value":1,"value":1e5000}`,
		"between":            `{"value":1e5000,"value":2,"value":3}`,
	} {
		if got := pushRawFields("k"+strings.ReplaceAll(name, " ", ""), f); got != "rejected:invalid_record" {
			t.Errorf("push, %s: %s", name, got)
		}
	}
	// repeats inside a field VALUE keep the spec's handling (the last one wins); a repeated
	// field NAME in `fields` is a protocol error
	if got := pushRawFields("ok", `{"value":{"a":1,"a":2}}`); got != "applied" {
		t.Errorf("a value with repeated members: %s", got)
	}
	if got := pushRawFields("okbad", `{"value":{"k":1e5000,"k":1}}`); got != "rejected:invalid_record" {
		t.Errorf("an overwritten invalid number in a value: %s", got)
	}
	if got := pushRawFields("okdup", `{"value":1,"value":2}`); got != "rejected:invalid_record" {
		t.Errorf("a repeated field name: %s", got)
	}

	// the staging upload applies the same rule
	k := e.enable(alice, "e2ee", 0)
	e2eePush(e, alice.AccessToken, 0, k.record("setting", "n", map[string]any{"value": 1}, clock(nowMs(), 0, "d")))
	id := newTransitionID()
	e.startT(alice, id, "none", 1, nil)
	src := e.source(alice, id, 0, 10, true).Records[0]
	rec, _ := stagedFrom(t, alice.User.ID, src, k, nil)
	rec.Fields["value"] = json.RawMessage(`"@@"`)
	raw, err := json.Marshal(syncsvc.StageRequest{Records: []syncsvc.StagedRecord{rec}})
	if err != nil {
		t.Fatal(err)
	}
	for name, repl := range map[string]string{
		"invalid then valid": `1e5000,"value":1`,
		"valid then invalid": `1,"value":1e5000`,
	} {
		body := bytes.Replace(raw, []byte(`"@@"`), []byte(repl), 1)
		var out tStageResp
		st, resp := e.call("POST", transitionsPath+"/"+id+"/records", alice.AccessToken, body)
		if st != 200 {
			t.Fatalf("%s: %d %s", name, st, resp)
		}
		_ = json.Unmarshal(resp, &out)
		if got := out.outcomes()[0]; got != "rejected:invalid_record" {
			t.Errorf("staging, %s: %s", name, got)
		}
	}
	body := bytes.Replace(raw, []byte(`"@@"`), []byte(`{"a":1,"a":2}`), 1)
	st, resp := e.call("POST", transitionsPath+"/"+id+"/records", alice.AccessToken, body)
	var out tStageResp
	_ = json.Unmarshal(resp, &out)
	if st != 200 || out.outcomes()[0] != "staged" {
		t.Errorf("a value with repeated members: %d %s", st, resp)
	}
}

func decodeSegment(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
