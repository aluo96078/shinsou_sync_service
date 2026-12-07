package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/e2ee"
	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

func genX25519(t *testing.T) (pub, secret []byte) {
	t.Helper()
	secret = randBytes(32)
	pub, err := e2ee.PublicKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	return pub, secret
}

func TestE2EEHandoffLifecycle(t *testing.T) {
	e := newEnv(t)
	phone := e.register("alice")
	laptop := e.login("alice", "correct horse", "laptop")
	bob := e.register("bob")
	npk, nsk := genX25519(t)
	pubArg := map[string]any{"publicKey": e2ee.B64u(npk)}
	e.expectErr(409, "e2ee_not_enabled", "POST", "/api/v1/me/e2ee/handoffs", laptop.AccessToken, pubArg)
	k := e.enable(phone, "e2ee", 0)

	// The old device's stream hears about the request.
	ctx := context.Background()
	c, _, err := websocket.Dial(ctx, wsURL(e, "/api/v1/sync/stream"), &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + phone.AccessToken}}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	readSeq(t, ctx, c)

	e.expectErr(422, "validation_failed", "POST", "/api/v1/me/e2ee/handoffs", laptop.AccessToken, map[string]any{"publicKey": "AAAA"})
	created := expect[struct {
		ID        string `json:"id"`
		SAS       string `json:"sas"`
		ExpiresAt int64  `json:"expiresAt"`
	}](e, 201, "POST", "/api/v1/me/e2ee/handoffs", laptop.AccessToken, pubArg)
	if created.SAS != e2ee.SAS(npk) || created.ExpiresAt < time.Now().Add(9*time.Minute).UnixMilli() || created.ExpiresAt > time.Now().Add(11*time.Minute).UnixMilli() {
		t.Fatalf("created = %+v", created)
	}
	if got := readSeq(t, ctx, c); got != `{"event":"e2ee_handoff"}` {
		t.Fatalf("stream message = %s", got)
	}

	type listResp struct {
		Handoffs []struct {
			ID         string `json:"id"`
			PublicKey  string `json:"publicKey"`
			DeviceName string `json:"deviceName"`
		} `json:"handoffs"`
	}
	list := expect[listResp](e, 200, "GET", "/api/v1/me/e2ee/handoffs", phone.AccessToken, nil)
	if len(list.Handoffs) != 1 || list.Handoffs[0].ID != created.ID || list.Handoffs[0].PublicKey != e2ee.B64u(npk) || list.Handoffs[0].DeviceName != "laptop" {
		t.Fatalf("list = %+v", list)
	}
	// Another account cannot see, answer or poll it.
	if l := expect[listResp](e, 200, "GET", "/api/v1/me/e2ee/handoffs", bob.AccessToken, nil); len(l.Handoffs) != 0 {
		t.Fatalf("bob sees %+v", l)
	}
	path := "/api/v1/me/e2ee/handoffs/" + created.ID
	e.expectErr(404, "not_found", "POST", path+"/deliver", bob.AccessToken, map[string]any{"sealed": e2ee.B64u(randBytes(100))})
	if p := expect[map[string]any](e, 200, "GET", path, bob.AccessToken, nil); p["status"] != "expired" {
		t.Fatalf("foreign poll = %v", p)
	}
	if p := expect[map[string]any](e, 200, "GET", path, laptop.AccessToken, nil); p["status"] != "pending" || p["sealed"] != nil {
		t.Fatalf("poll = %v", p)
	}

	e.expectErr(422, "validation_failed", "POST", path+"/deliver", phone.AccessToken, map[string]any{"sealed": "AA"})
	sealed, err := e2ee.SealHandoff(phone.User.ID, 1, k.amk, npk)
	if err != nil {
		t.Fatal(err)
	}
	expect[any](e, 204, "POST", path+"/deliver", phone.AccessToken, map[string]any{"sealed": sealed})
	e.expectErr(409, "handoff_delivered", "POST", path+"/deliver", phone.AccessToken, map[string]any{"sealed": sealed})
	if l := expect[listResp](e, 200, "GET", "/api/v1/me/e2ee/handoffs", phone.AccessToken, nil); len(l.Handoffs) != 0 {
		t.Fatalf("a delivered request is still listed: %+v", l)
	}
	got := expect[struct {
		Status string `json:"status"`
		Sealed string `json:"sealed"`
	}](e, 200, "GET", path, laptop.AccessToken, nil)
	if got.Status != "delivered" || got.Sealed != sealed {
		t.Fatalf("poll = %+v", got)
	}
	uid, epoch, amk, err := e2ee.OpenHandoff(got.Sealed, npk, nsk)
	if err != nil || uid != phone.User.ID || epoch != 1 || string(amk) != string(k.amk) {
		t.Fatalf("the new device cannot open the hand-off: %v", err)
	}
	// The row is gone after the key was handed out.
	if p := expect[map[string]any](e, 200, "GET", path, laptop.AccessToken, nil); p["status"] != "expired" {
		t.Fatalf("second poll = %v", p)
	}

	// At most three open requests; expired ones are not listed and the job removes them.
	ids := []string{}
	for range 3 {
		ids = append(ids, expect[struct {
			ID string `json:"id"`
		}](e, 201, "POST", "/api/v1/me/e2ee/handoffs", laptop.AccessToken, pubArg).ID)
	}
	e.expectErr(409, "handoff_limit", "POST", "/api/v1/me/e2ee/handoffs", laptop.AccessToken, pubArg)
	if _, err := e.pool.Exec(ctx, `update e2ee_handoffs set expires_at = now() - interval '1 minute' where id = $1`, ids[0]); err != nil {
		t.Fatal(err)
	}
	if l := expect[listResp](e, 200, "GET", "/api/v1/me/e2ee/handoffs", phone.AccessToken, nil); len(l.Handoffs) != 2 {
		t.Fatalf("expired request listed: %+v", l)
	}
	e.expectErr(404, "not_found", "POST", "/api/v1/me/e2ee/handoffs/"+ids[0]+"/deliver", phone.AccessToken, map[string]any{"sealed": sealed})
	if p := expect[map[string]any](e, 200, "GET", "/api/v1/me/e2ee/handoffs/"+ids[0], laptop.AccessToken, nil); p["status"] != "expired" {
		t.Fatalf("expired poll = %v", p)
	}
	if _, err := e.pool.Exec(ctx, `update e2ee_handoffs set expires_at = now() - interval '1 minute' where id = $1`, ids[1]); err != nil {
		t.Fatal(err)
	}
	if n, err := e.jobs.GCHandoffs(ctx); err != nil || n != 1 {
		t.Fatalf("GCHandoffs = %d, %v", n, err)
	}
	// A transition drops the open requests: they carried a key of the old epoch.
	e.enable(phone, "e2ee_blinded", 1)
	if l := expect[listResp](e, 200, "GET", "/api/v1/me/e2ee/handoffs", phone.AccessToken, nil); len(l.Handoffs) != 0 {
		t.Fatalf("requests survived a transition: %+v", l)
	}
}

func TestE2EEDisclosureAndSocial(t *testing.T) {
	e := newEnv(t, noNewAccountCap)
	alice, bob, carl := e.register("alice"), e.register("bob"), e.register("carl")
	e.enable(alice, "e2ee_blinded", 0)
	w := mkWork("disclosed")
	shareBody := map[string]any{"recipientId": bob.User.ID, "work": w.Hash, "message": "read this"}

	// Not disclosed yet: the server does not know that alice holds the work.
	e.expectErr(422, "unknown_work", "POST", "/api/v1/shares", alice.AccessToken, shareBody)
	// Only blinded accounts disclose.
	e.expectErr(409, "e2ee_not_blinded", "POST", "/api/v1/works/disclose", carl.AccessToken, map[string]any{"work": w})
	e.expectErr(409, "e2ee_not_blinded", "GET", "/api/v1/me/disclosures", carl.AccessToken, nil)
	e.expectErr(409, "e2ee_not_blinded", "DELETE", "/api/v1/me/disclosures/"+w.Hash, carl.AccessToken, nil)
	// Invalid descriptors are refused like on push.
	badWork := w
	badWork.Hash = strings.Repeat("0", 64)
	e.expectErr(422, "work_hash_mismatch", "POST", "/api/v1/works/disclose", alice.AccessToken, map[string]any{"work": badWork})
	e.expectErr(422, "validation_failed", "POST", "/api/v1/works/disclose", alice.AccessToken, map[string]any{})

	got := expect[map[string]string](e, 200, "POST", "/api/v1/works/disclose", alice.AccessToken, map[string]any{"work": w})
	if got["hash"] != w.Hash {
		t.Fatalf("disclose = %v", got)
	}
	expect[map[string]string](e, 200, "POST", "/api/v1/works/disclose", alice.AccessToken, map[string]any{"work": w}) // idempotent
	type disclosures struct {
		Disclosures []struct {
			Work        struct{ Hash, Title string } `json:"work"`
			DisclosedAt int64                        `json:"disclosedAt"`
		} `json:"disclosures"`
	}
	l := expect[disclosures](e, 200, "GET", "/api/v1/me/disclosures", alice.AccessToken, nil)
	if len(l.Disclosures) != 1 || l.Disclosures[0].Work.Hash != w.Hash || l.Disclosures[0].DisclosedAt == 0 {
		t.Fatalf("disclosures = %+v", l)
	}

	// Disclosure is the permission for sharing and reviewing.
	expect[map[string]any](e, 201, "POST", "/api/v1/shares", alice.AccessToken, shareBody)
	e.review(alice, w, 4, "good")

	// Withdrawing keeps the review but forbids more edits and further shares.
	e.do(204, "DELETE", "/api/v1/me/disclosures/"+w.Hash, alice.AccessToken)
	e.expectErr(404, "not_found", "DELETE", "/api/v1/me/disclosures/"+w.Hash, alice.AccessToken, nil)
	if l := expect[disclosures](e, 200, "GET", "/api/v1/me/disclosures", alice.AccessToken, nil); len(l.Disclosures) != 0 {
		t.Fatalf("disclosures = %+v", l)
	}
	if page := e.reviewsOf(bob.AccessToken, w, ""); len(page.Reviews) != 1 {
		t.Fatalf("the review did not survive: %+v", page)
	}
	e.expectErr(422, "unknown_work", "PUT", "/api/v1/works/"+w.Hash+"/review", alice.AccessToken, map[string]any{"rating": 1})
	e.expectErr(422, "unknown_work", "POST", "/api/v1/shares", alice.AccessToken, map[string]any{"recipientId": carl.User.ID, "work": w.Hash})
	// The server never wrote a library record for the blinded account.
	var n int
	if err := e.pool.QueryRow(context.Background(), `select count(*) from sync_records where user_id = $1`, alice.User.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("records = %d, %v", n, err)
	}
	// Leaving blinded mode drops the disclosures.
	expect[map[string]string](e, 200, "POST", "/api/v1/works/disclose", alice.AccessToken, map[string]any{"work": w})
	e.enable(alice, "e2ee", 1)
	if err := e.pool.QueryRow(context.Background(), `select count(*) from work_disclosures where user_id = $1`, alice.User.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("disclosures after leaving blinded mode = %d, %v", n, err)
	}
}

func TestE2EESocialDisabled(t *testing.T) {
	e := newEnv(t, noNewAccountCap, func(c *config.Config) { c.E2EESocial = config.SocialDisabled })
	blinded, std, plain := e.register("blinded"), e.register("standard"), e.register("plain")
	e.enable(blinded, "e2ee_blinded", 0)
	ks := e.enable(std, "e2ee", 0)
	w := e.addToLibrary(plain, "w1")
	wStd := mkWork("std")
	r := expect[syncsvc.PushResponse](e, 200, "POST", "/api/v1/sync/push", std.AccessToken,
		pushBody(0, []syncsvc.Work{wStd}, []syncsvc.PushRecord{ks.record("library", wStd.Hash, map[string]any{"addedAt": 1}, clock(nowMs(), 0, "d"))}, newBatchID()), e2eeHdr, "1", epochHdr, e.stateHeader(std.AccessToken))
	if r.Results[0].Result != "applied" {
		t.Fatalf("push = %+v", r)
	}

	// Writes of a blinded account are refused.
	body := map[string]any{"recipientId": plain.User.ID, "work": w.Hash}
	e.expectErr(403, "e2ee_social_disabled", "POST", "/api/v1/shares", blinded.AccessToken, body)
	e.expectErr(403, "e2ee_social_disabled", "PUT", "/api/v1/works/"+w.Hash+"/review", blinded.AccessToken, map[string]any{"rating": 3})
	e.expectErr(403, "e2ee_social_disabled", "POST", "/api/v1/works/disclose", blinded.AccessToken, map[string]any{"work": w})
	e.expectErr(403, "e2ee_social_disabled", "DELETE", "/api/v1/works/"+w.Hash+"/review", blinded.AccessToken, nil)
	e.expectErr(403, "e2ee_social_disabled", "POST", "/api/v1/shares/00000000-0000-4000-8000-000000000001/accept", blinded.AccessToken, nil)
	// Standard and plaintext accounts are not affected.
	expect[map[string]any](e, 201, "POST", "/api/v1/shares", std.AccessToken, map[string]any{"recipientId": plain.User.ID, "work": wStd.Hash})
	expect[map[string]any](e, 201, "POST", "/api/v1/shares", plain.AccessToken, map[string]any{"recipientId": std.User.ID, "work": w.Hash})
	e.review(plain, w, 5, "fine")
	e.review(std, wStd, 5, "fine")
	// Reading stays possible.
	e.workPage(blinded.AccessToken, w)
	info := expect[struct {
		Features struct {
			E2EE struct{ Social string } `json:"e2ee"`
		} `json:"features"`
	}](e, 200, "GET", "/.well-known/shinsou", "", nil)
	if info.Features.E2EE.Social != "disabled" {
		t.Fatalf("features = %+v", info)
	}
}

func TestE2EEShareAccept(t *testing.T) {
	e := newEnv(t)
	alice, plain, enc := e.register("alice"), e.register("plain"), e.register("enc")
	e.enable(enc, "e2ee_blinded", 0)
	w := e.addToLibrary(alice, "w1")

	a := expect[map[string]any](e, 200, "POST", "/api/v1/shares/"+e.share(alice, plain, w, "hi").ID+"/accept", plain.AccessToken, nil)
	if a["addedToLibrary"] != true || a["status"] != "accepted" || a["inLibrary"] != true {
		t.Fatalf("plain accept = %v", a)
	}
	b := expect[map[string]any](e, 200, "POST", "/api/v1/shares/"+e.share(alice, enc, w, "hi").ID+"/accept", enc.AccessToken, nil)
	if b["addedToLibrary"] != false || b["status"] != "accepted" || b["inLibrary"] != false {
		t.Fatalf("encrypted accept = %v", b)
	}
	var n int
	if err := e.pool.QueryRow(context.Background(), `select count(*) from sync_records where user_id = $1`, enc.User.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("the server wrote %d records for an encrypted account (%v)", n, err)
	}
	// Repeating is harmless.
	again := expect[map[string]any](e, 200, "POST", "/api/v1/shares/"+b["id"].(string)+"/accept", enc.AccessToken, nil)
	if again["addedToLibrary"] != false {
		t.Fatalf("repeat = %v", again)
	}
}

func TestE2EELibraryEndpoints(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	e.addToLibrary(alice, "w1")
	expect[map[string]any](e, 200, "GET", "/api/v1/library", alice.AccessToken, nil)
	e.enable(alice, "e2ee", 0)
	for _, p := range []string{"/api/v1/library", "/api/v1/library/" + strings.Repeat("a", 64), "/api/v1/categories"} {
		e.expectErr(409, "e2ee_account", "GET", p, alice.AccessToken, nil)
	}
	e.transition(alice, "none", 1, nil)
	expect[map[string]any](e, 200, "GET", "/api/v1/library", alice.AccessToken, nil)
}

func TestE2EEExport(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	none := expect[map[string]json.RawMessage](e, 200, "GET", "/api/v1/me/export", alice.AccessToken, nil)
	if string(none["encryption"]) != `"none"` || string(none["epoch"]) != "0" || string(none["keyring"]) != "null" {
		t.Fatalf("export of a plaintext account: %s %s %s", none["encryption"], none["epoch"], none["keyring"])
	}
	k := e.enable(alice, "e2ee_blinded", 0)
	e2eePush(e, alice.AccessToken, 0, k.record("setting", "theme", map[string]any{"value": "dark"}, clock(nowMs(), 0, "d")))
	out := expect[map[string]json.RawMessage](e, 200, "GET", "/api/v1/me/export", alice.AccessToken, nil)
	if string(out["encryption"]) != `"e2ee_blinded"` || string(out["epoch"]) != "1" || !strings.Contains(string(out["keyring"]), `"recovery"`) {
		t.Fatalf("export: %s %s %s", out["encryption"], out["epoch"], out["keyring"])
	}
	if strings.Contains(string(out["records"]), "dark") {
		t.Fatalf("export leaks plaintext: %s", out["records"])
	}
	var user struct {
		Encryption string `json:"encryption"`
		Epoch      int    `json:"epoch"`
	}
	_ = json.Unmarshal(out["user"], &user)
	if user.Encryption != "e2ee_blinded" || user.Epoch != 1 {
		t.Fatalf("export user = %+v", user)
	}
}

type e2eeVals struct{ E2EE, E2EEBlinding, E2EESocial string }

type e2eeSettings struct {
	Values, Defaults e2eeVals
	Overridden       []string
}

func TestAdminE2EESettings(t *testing.T) {
	e := newEnv(t)
	admin := e.registerAdmin("root")
	e.register("alice")
	get := func() e2eeSettings {
		return expect[e2eeSettings](e, 200, "GET", "/api/v1/admin/settings", admin.AccessToken, nil)
	}
	patch := func(status int, body map[string]any) []byte {
		t.Helper()
		st, raw := e.call("PATCH", "/api/v1/admin/settings", admin.AccessToken, body)
		if st != status {
			t.Fatalf("PATCH %v = %d %s, want %d", body, st, raw, status)
		}
		return raw
	}
	if s := get(); s.Values != (e2eeVals{"optional", "user", "disclose"}) {
		t.Fatalf("defaults = %+v", s)
	}
	patch(422, map[string]any{"e2ee": "sometimes"})
	patch(422, map[string]any{"e2eeBlinding": "yes"})
	patch(422, map[string]any{"e2eeSocial": "maybe"})
	patch(422, map[string]any{"confirm": "yes", "e2ee": "disabled"})
	patch(200, map[string]any{"e2ee": "disabled", "e2eeBlinding": "required", "e2eeSocial": "disabled"})
	if s := get(); s.Values != (e2eeVals{"disabled", "required", "disabled"}) {
		t.Fatalf("patched = %+v", s)
	}
	patch(200, map[string]any{"e2ee": nil, "e2eeBlinding": nil, "e2eeSocial": nil})
	if s := get(); s.Values != (e2eeVals{"optional", "user", "disclose"}) || len(s.Overridden) != 0 {
		t.Fatalf("reset = %+v", s)
	}

	// Switching to required warns first (alice and root have no encryption) and is audited.
	var warn struct {
		Error struct {
			Code          string `json:"code"`
			AffectedUsers int    `json:"affectedUsers"`
		} `json:"error"`
	}
	if err := json.Unmarshal(patch(409, map[string]any{"e2ee": "required"}), &warn); err != nil {
		t.Fatal(err)
	}
	if warn.Error.Code != "confirmation_required" || warn.Error.AffectedUsers != 2 {
		t.Fatalf("warning = %+v", warn)
	}
	patch(409, map[string]any{"e2ee": "required", "confirm": false})
	if s := get(); s.Values.E2EE != "optional" {
		t.Fatal("the unconfirmed change was applied")
	}
	patch(200, map[string]any{"e2ee": "required", "confirm": true})
	var detail string
	if err := e.pool.QueryRow(context.Background(), `select detail::text from audit_log where action = 'settings.e2ee_required' and actor_id = $1`, admin.User.ID).Scan(&detail); err != nil || !strings.Contains(detail, `"affectedUsers": 2`) {
		t.Fatalf("audit = %q, %v", detail, err)
	}
	// Already required: changing something else needs no confirmation.
	patch(200, map[string]any{"e2eeSocial": "disabled"})
	// Raising to required from disabled needs it again.
	patch(200, map[string]any{"e2ee": "disabled"})
	patch(409, map[string]any{"e2ee": "required"})
}

func TestAdminPasskeysDisableGuard(t *testing.T) {
	e := newEnv(t)
	admin := e.registerAdmin("root")
	patch := func(status int, body map[string]any) []byte {
		t.Helper()
		st, raw := e.call("PATCH", "/api/v1/admin/settings", admin.AccessToken, body)
		if st != status {
			t.Fatalf("PATCH %v = %d %s, want %d", body, st, raw, status)
		}
		return raw
	}
	// No passkey-only accounts: allowed.
	patch(200, map[string]any{"passkeys": "disabled"})
	patch(200, map[string]any{"passkeys": "enabled"})

	e.signupPasskey("pk1", newAuthenticator(t), nil)
	e.signupPasskey("pk2", newAuthenticator(t), nil)
	var body struct {
		Error struct {
			Code  string `json:"code"`
			Count int    `json:"count"`
		} `json:"error"`
	}
	if err := json.Unmarshal(patch(409, map[string]any{"passkeys": "disabled"}), &body); err != nil {
		t.Fatal(err)
	}
	if body.Error.Code != "passkey_only_users_exist" || body.Error.Count != 2 {
		t.Fatalf("body = %+v", body)
	}
	patch(409, map[string]any{"passkeys": "disabled", "force": false})
	patch(200, map[string]any{"passkeys": "disabled", "force": true})
	var detail string
	if err := e.pool.QueryRow(context.Background(), `select detail::text from audit_log where action = 'settings.update' order by id desc limit 1`).Scan(&detail); err != nil || !strings.Contains(detail, "passkeysForced") {
		t.Fatalf("audit = %q, %v", detail, err)
	}
	// Other settings are unaffected while passkeys stay disabled.
	patch(200, map[string]any{"name": "x"})
}
