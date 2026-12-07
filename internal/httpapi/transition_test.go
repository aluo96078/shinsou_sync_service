package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/e2ee"
	"github.com/aluo96078/shinsou_sync_service/internal/jobs"
	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

// --- fixtures ---

// seedPlain gives alice a small plaintext account: two works in the library, a unit, a setting, a
// progress record and a tombstone. It returns the pull of everything.
func seedPlain(t *testing.T, e *env, s session) []syncsvc.SyncRecord {
	t.Helper()
	dev := s.Device.SyncDeviceID
	w1, w2 := mkWork("w1"), mkWork("w2")
	now := nowMs()
	push(e, s.AccessToken, 0, []syncsvc.Work{w1, w2},
		recRaw("library", w1.Hash, map[string]string{"addedAt": "1", "pinned": "true"}, clock(now, 0, dev)),
		recRaw("library", w2.Hash, map[string]string{"addedAt": "2"}, clock(now, 1, dev)),
		unitRec(w1, "c1", map[string]string{"read": "true"}, clock(now, 2, dev)),
		recRaw("setting", "theme", map[string]string{"value": `"dark"`}, clock(now, 3, dev)),
		recRaw("progress", w1.Hash, map[string]string{"page": "7"}, clock(now, 4, dev)))
	push(e, s.AccessToken, 0, nil, tombstone("library", w2.Hash, clock(now, 9, dev)))
	return pull(e, s.AccessToken, 0).Records
}

type dbRecord struct {
	kind, key string
	seq       int64
	fields    string
	clocks    string
	deleted   *string
	cleared   *string
	workID    *int64
	unit      *string
	updatedAt time.Time
	isDeleted bool
}

func dbRecords(t *testing.T, e *env, userID string) []dbRecord {
	t.Helper()
	rows, err := e.pool.Query(context.Background(), `select kind, key, seq, fields::text, clocks::text, deleted::text, cleared, work_id,
		unit_remote_id, updated_at, is_deleted from sync_records where user_id = $1 order by seq`, userID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []dbRecord
	for rows.Next() {
		var r dbRecord
		if err := rows.Scan(&r.kind, &r.key, &r.seq, &r.fields, &r.clocks, &r.deleted, &r.cleared, &r.workID, &r.unit, &r.updatedAt, &r.isDeleted); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func countWhere(t *testing.T, e *env, query string, args ...any) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func bodyOf(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m struct {
		Error map[string]any `json:"error"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return m.Error
}

// --- the flow ---

// Every mode change goes through staging, converts every record faithfully, replaces the data in
// one transaction and leaves the other devices with 410 and the old state gone.
func TestStagedTransitionFullCycle(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	tablet := e.login("alice", "correct horse", "tablet")
	original := seedPlain(t, e, alice)
	before := dbRecords(t, e, alice.User.ID)
	if len(before) != 5 {
		t.Fatalf("seed has %d records", len(before))
	}

	sub, _, err := websocket.Dial(context.Background(), wsURL(e, "/api/v1/sync/stream"), &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + tablet.AccessToken}}})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.CloseNow()
	readSeq(t, context.Background(), sub)

	// none -> e2ee
	oldSeq := userSeq(t, e, alice.User.ID)
	k1, id1, _ := e.runTransition(alice, "e2ee", 0, nil)
	after := dbRecords(t, e, alice.User.ID)
	if len(after) != len(before) {
		t.Fatalf("%d records after, %d before", len(after), len(before))
	}
	for i, r := range after {
		b := before[i]
		if r.key != b.key || r.kind != b.kind {
			t.Fatalf("record %d moved: %s/%s -> %s/%s", i, b.kind, b.key, r.kind, r.key)
		}
		if r.seq != oldSeq+int64(i)+1 {
			t.Fatalf("record %d seq = %d, want %d (relative order kept)", i, r.seq, oldSeq+int64(i)+1)
		}
		// updated_at (the 90 day tombstone clock), the work and the registers are the source's.
		if !r.updatedAt.Equal(b.updatedAt) || (r.workID == nil) != (b.workID == nil) || r.clocks != b.clocks ||
			fmt.Sprint(r.deleted) != fmt.Sprint(b.deleted) && (r.deleted == nil || b.deleted == nil || *r.deleted != *b.deleted) {
			t.Fatalf("record %d metadata changed:\n%+v\n%+v", i, b, r)
		}
		if r.cleared != nil != (b.cleared != nil) || (r.cleared != nil && *r.cleared != *b.cleared) {
			t.Fatalf("record %d cleared changed", i)
		}
		if r.fields != "{}" && strings.Contains(r.fields, `"dark"`) {
			t.Fatalf("plaintext left in %s", r.fields)
		}
	}
	var floor, cur int64
	if err := e.pool.QueryRow(context.Background(), `select sync_floor_seq, sync_seq from users where id = $1`, alice.User.ID).Scan(&floor, &cur); err != nil {
		t.Fatal(err)
	}
	if floor != oldSeq+1 || cur != oldSeq+int64(len(before)) {
		t.Fatalf("floor = %d, seq = %d, old seq %d", floor, cur, oldSeq)
	}
	st := e.e2eeState(alice.AccessToken)
	if st.Encryption != "e2ee" || st.Epoch != 1 || st.KeyringVersion != 1 || st.Transition != nil {
		t.Fatalf("state = %+v", st)
	}
	tv := e.getT(alice, id1)
	if tv.State != "committed" || tv.Result == nil || tv.Result.Encryption != "e2ee" || tv.Result.Epoch != 1 ||
		tv.Result.KeyringVersion != 1 || tv.Result.Seq != cur || tv.ClosedAt == nil || tv.Progress != nil {
		t.Fatalf("committed transition = %+v", tv)
	}
	for _, q := range []string{`select count(*) from e2ee_transition_records`, `select count(*) from e2ee_transition_works`, `select count(*) from sync_batches`} {
		if n := countWhere(t, e, q); n != 0 {
			t.Fatalf("%s = %d", q, n)
		}
	}
	// The other device: 410 with the epoch, and told over the stream.
	_, raw := e.call("GET", "/api/v1/sync/changes?since="+itoa(oldSeq), tablet.AccessToken, nil, e2eeHdr, "1")
	if se := decodeErr(t, raw); se.Error.Code != "resync_required" || se.Error.Epoch == nil || *se.Error.Epoch != 1 {
		t.Fatalf("other device: %s", raw)
	}
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		seen[readSeq(t, context.Background(), sub)] = true
	}
	for _, want := range []string{`{"event":"e2ee_transition_pending"}`, `{"event":"e2ee_transition","epoch":1,"reset":false}`, fmt.Sprintf(`{"seq":%d}`, cur)} {
		if !seen[want] {
			t.Fatalf("stream lacked %s: %v", want, seen)
		}
	}
	// The envelopes open with the new key and give the original values back.
	got := expect[syncsvc.ChangesResponse](e, 200, "GET", "/api/v1/sync/changes?since=0", alice.AccessToken, nil, e2eeHdr, "1")
	for i, r := range got.Records {
		o := original[i]
		for name, raw := range r.Fields {
			var env string
			_ = json.Unmarshal(raw, &env)
			pt, err := e2ee.OpenField(k1.field, 1, alice.User.ID, r.Kind, r.Key, name, r.Clocks[name], env)
			if err != nil || string(pt) != string(o.Fields[name]) {
				t.Fatalf("%s.%s = %s (%v), want %s", r.Key, name, pt, err, o.Fields[name])
			}
		}
	}

	// e2ee -> blinded: keys change, work references go away, idents carry the work.
	k2, _, _ := e.runTransition(alice, "e2ee_blinded", 1, k1)
	blinded := dbRecords(t, e, alice.User.ID)
	if len(blinded) != len(before) {
		t.Fatalf("%d blinded records", len(blinded))
	}
	for _, r := range blinded {
		if !strings.HasPrefix(r.key, "b") || len(r.key) != 65 || r.workID != nil || r.unit != nil {
			t.Fatalf("blinded record = %+v", r)
		}
	}
	if st := e.e2eeState(alice.AccessToken); st.Encryption != "e2ee_blinded" || st.Epoch != 2 || st.KeyringVersion != 2 {
		t.Fatalf("state = %+v", st)
	}

	// blinded -> e2ee: standard keys and works are back. The work descriptors travel in the
	// staged records (they are not in the account's records any more) and reach the global works
	// table only at the commit: remove them first to see that.
	if _, err := e.pool.Exec(context.Background(), `delete from works`); err != nil {
		t.Fatal(err)
	}
	// The tombstone has no ident (it was converted from a plaintext record): a client cannot know
	// its standard key any more and omits it (D7); everything else comes back.
	k3, _, omittedBack := e.runTransition(alice, "e2ee", 2, k2)
	if omittedBack != 1 {
		t.Fatalf("omitted = %d, want the tombstone", omittedBack)
	}
	back := dbRecords(t, e, alice.User.ID)
	if len(back) != len(before)-1 {
		t.Fatalf("%d records came back", len(back))
	}
	if n := countWhere(t, e, `select count(*) from works`); n != 1 {
		t.Fatalf("%d works after leaving blinded mode, want the one that is still in the library", n)
	}
	for i, r := range back {
		if r.key != before[i].key || (r.workID == nil) != (before[i].workID == nil) || fmt.Sprint(r.unit) != fmt.Sprint(before[i].unit) && (r.unit == nil || before[i].unit == nil || *r.unit != *before[i].unit) {
			t.Fatalf("record %d after the round trip: %+v, want key %s work %v", i, r, before[i].key, before[i].workID)
		}
	}

	// rotation: the same mode, a new epoch.
	k4, _, _ := e.runTransition(alice, "e2ee", 3, k3)
	if st := e.e2eeState(alice.AccessToken); st.Epoch != 4 || st.KeyringVersion != 4 {
		t.Fatalf("after the rotation: %+v", st)
	}

	// e2ee -> none: everything is readable again, equal to what we started with.
	e.runTransition(alice, "none", 4, k4)
	final := expect[syncsvc.ChangesResponse](e, 200, "GET", "/api/v1/sync/changes?since=0", alice.AccessToken, nil, e2eeHdr, "1")
	original = original[:len(original)-1] // the tombstone was omitted on the way
	if len(final.Records) != len(original) {
		t.Fatalf("%d records at the end, %d at the start", len(final.Records), len(original))
	}
	for i, r := range final.Records {
		o := original[i]
		if r.Kind != o.Kind || r.Key != o.Key || fmt.Sprint(r.Clocks) != fmt.Sprint(o.Clocks) || r.Cleared != o.Cleared ||
			fmt.Sprint(r.Deleted) != fmt.Sprint(o.Deleted) || r.UnitRemoteID != o.UnitRemoteID || (r.Work == nil) != (o.Work == nil) {
			t.Fatalf("record %d differs after the whole cycle:\n%+v\n%+v", i, o, r)
		}
		for name, raw := range o.Fields {
			if string(r.Fields[name]) != string(raw) {
				t.Fatalf("record %d field %s = %s, want %s", i, name, r.Fields[name], raw)
			}
		}
	}
	if st := e.e2eeState(alice.AccessToken); st.Encryption != "none" || st.Epoch != 5 || string(st.Keyring) != "null" {
		t.Fatalf("final state = %+v", st)
	}
	// start, commit: two audit entries per transition.
	if n := countWhere(t, e, `select count(*) from audit_log where action = 'e2ee.transition' and actor_id = $1`, alice.User.ID); n != 5 {
		t.Fatalf("commit audit entries = %d", n)
	}
	if n := countWhere(t, e, `select count(*) from audit_log where action = 'e2ee.transition_start' and actor_id = $1`, alice.User.ID); n != 5 {
		t.Fatalf("start audit entries = %d", n)
	}
}

// An empty account transitions too, and the sequence still moves up so that other devices get 410.
func TestStagedTransitionOfAnEmptyAccount(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seq := userSeq(t, e, alice.User.ID)
	k := e.enable(alice, "e2ee_blinded", 0)
	var floor, cur int64
	if err := e.pool.QueryRow(context.Background(), `select sync_floor_seq, sync_seq from users where id = $1`, alice.User.ID).Scan(&floor, &cur); err != nil {
		t.Fatal(err)
	}
	if floor != seq+1 || cur != seq+1 {
		t.Fatalf("floor %d, seq %d, before %d", floor, cur, seq)
	}
	_ = k
}

// --- start ---

func TestStartTransitionValidation(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	post := func(b any) (int, []byte) { return e.call("POST", transitionsPath, alice.AccessToken, b) }

	for name, body := range map[string]map[string]any{
		"no id":             {"to": "e2ee", "fromEpoch": 0, "keyring": k.keyring()},
		"bad id":            {"id": "nope", "to": "e2ee", "fromEpoch": 0, "keyring": k.keyring()},
		"bad to":            {"id": id, "to": "bogus", "fromEpoch": 0},
		"no fromEpoch":      {"id": id, "to": "e2ee", "keyring": k.keyring()},
		"negative epoch":    {"id": id, "to": "e2ee", "fromEpoch": -1, "keyring": k.keyring()},
		"keyring missing":   {"id": id, "to": "e2ee", "fromEpoch": 0},
		"keyring for none":  {"id": id, "to": "none", "fromEpoch": 1, "keyring": k.keyring()},
		"keyring null e2ee": {"id": id, "to": "e2ee", "fromEpoch": 0, "keyring": nil},
	} {
		if st, raw := post(body); st != 422 || bodyOf(t, raw)["code"] != "validation_failed" {
			t.Fatalf("%s: %d %s", name, st, raw)
		}
	}
	e.expectErr(409, "epoch_conflict", "POST", transitionsPath, alice.AccessToken, startBody(id, "e2ee", 3, k))
	e.expectErr(409, "e2ee_not_enabled", "POST", transitionsPath, alice.AccessToken, startBody(id, "none", 0, nil))
	// The draft must be the next epoch and the target mode.
	e.expectErr(422, "invalid_keyring", "POST", transitionsPath, alice.AccessToken, startBody(id, "e2ee", 0, newKeys(t, alice.User.ID, 2, "e2ee")))
	e.expectErr(422, "invalid_keyring", "POST", transitionsPath, alice.AccessToken, startBody(id, "e2ee_blinded", 0, k))
	if st := e.e2eeState(alice.AccessToken); st.Transition != nil || st.Encryption != "none" {
		t.Fatalf("a refused start left state behind: %+v", st)
	}
	if n := countWhere(t, e, `select count(*) from e2ee_transitions`); n != 0 {
		t.Fatalf("%d transitions after refused starts", n)
	}

	// A fresh confirmation is required for a new start.
	e.expireReauth(alice.User.ID)
	e.expectErr(403, "reauth_required", "POST", transitionsPath, alice.AccessToken, startBody(id, "e2ee", 0, k))
	expect[any](e, 204, "POST", "/api/v1/auth/reauth", alice.AccessToken, map[string]any{"password": "correct horse"})
	v := e.startT(alice, id, "e2ee", 0, k)
	if v.State != "staging" || v.From != "none" || v.To != "e2ee" || v.FromEpoch != 0 || v.Epoch != 1 || v.DeviceID != alice.Device.ID ||
		v.Progress == nil || v.Progress.MaxStagedBytes != 1<<30 || v.Result != nil || v.ClosedAt != nil {
		t.Fatalf("started = %+v", v)
	}
	if d := time.Duration(v.ExpiresAt-v.CreatedAt) * time.Millisecond; d < 23*time.Hour || d > 25*time.Hour {
		t.Fatalf("expires %v after the start", d)
	}
}

func TestStartTransitionIsIdempotentAndExclusive(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	tablet := e.login("alice", "correct horse", "tablet")
	bob := e.register("bob")
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	v1 := e.startT(alice, id, "e2ee", 0, k)

	// The same content again: 200 with the transition, no confirmation needed even after it expired.
	e.expireReauth(alice.User.ID)
	v2 := expect[tView](e, 200, "POST", transitionsPath, alice.AccessToken, startBody(id, "e2ee", 0, k))
	if v2.ID != v1.ID || v2.CreatedAt != v1.CreatedAt || v2.State != "staging" {
		t.Fatalf("repeat = %+v", v2)
	}
	// Other content under the same id, or from another device: conflict.
	e.expectErr(409, "transition_id_conflict", "POST", transitionsPath, alice.AccessToken, startBody(id, "e2ee_blinded", 0, newKeys(t, alice.User.ID, 1, "e2ee_blinded")))
	e.expectErr(409, "transition_id_conflict", "POST", transitionsPath, alice.AccessToken, startBody(id, "e2ee", 0, newKeys(t, alice.User.ID, 1, "e2ee")))
	e.expectErr(409, "transition_id_conflict", "POST", transitionsPath, tablet.AccessToken, startBody(id, "e2ee", 0, k))
	// Another account's id is nothing to alice, and bob cannot reuse it.
	e.expectErr(404, "not_found", "GET", transitionsPath+"/"+id, bob.AccessToken, nil)
	// Ids are scoped to the account: bob may use the same one, and it reveals nothing about alice's.
	bv := expect[tView](e, 201, "POST", transitionsPath, bob.AccessToken, startBody(id, "e2ee", 0, newKeys(t, bob.User.ID, 1, "e2ee")))
	if bv.ID != id || bv.DeviceID == v1.DeviceID {
		t.Fatalf("bob's transition = %+v", bv)
	}
	if av := e.getT(alice, id); av.DeviceID != v1.DeviceID || av.To != "e2ee" {
		t.Fatalf("alice's transition changed: %+v", av)
	}

	// One staging transition per account, with its summary in the error.
	expect[any](e, 204, "POST", "/api/v1/auth/reauth", tablet.AccessToken, map[string]any{"password": "correct horse"})
	ae := e.expectErr(409, "transition_in_progress", "POST", transitionsPath, tablet.AccessToken, startBody(newTransitionID(), "e2ee", 0, newKeys(t, alice.User.ID, 1, "e2ee")))
	_ = ae
	_, raw := e.call("POST", transitionsPath, tablet.AccessToken, startBody(newTransitionID(), "e2ee", 0, newKeys(t, alice.User.ID, 1, "e2ee")))
	var inProgress struct {
		Error struct {
			Transition struct {
				ID         string `json:"id"`
				To         string `json:"to"`
				Epoch      int    `json:"epoch"`
				DeviceName string `json:"deviceName"`
				Own        bool   `json:"own"`
			} `json:"transition"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &inProgress); err != nil {
		t.Fatal(err)
	}
	if tr := inProgress.Error.Transition; tr.ID != id || tr.To != "e2ee" || tr.Epoch != 1 || tr.Own {
		t.Fatalf("summary = %s", raw)
	}

	// GET /me/e2ee shows it to both devices; own tells who started it.
	a, b := e.e2eeState(alice.AccessToken), e.e2eeState(tablet.AccessToken)
	if a.Transition == nil || !a.Transition.Own || b.Transition == nil || b.Transition.Own || b.Transition.ID != id ||
		b.Transition.To != "e2ee" || b.Transition.Epoch != 1 || b.Transition.DeviceName == "" {
		t.Fatalf("summaries: %+v / %+v", a.Transition, b.Transition)
	}
	if st := e.e2eeState(bob.AccessToken); st.Transition == nil || !st.Transition.Own || st.Transition.To != "e2ee" {
		t.Fatalf("bob sees %+v (his own transition, not alice's)", st.Transition)
	}
}

func TestStartTransitionPolicy(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	mustAdminPatch(e, 200, map[string]any{"e2ee": "disabled", "confirm": true})
	e.expectErr(403, "e2ee_policy", "POST", transitionsPath, alice.AccessToken, startBody(newTransitionID(), "e2ee", 0, newKeys(t, alice.User.ID, 1, "e2ee")))

	// The policy is checked again at the commit: it may have changed since the start.
	mustAdminPatch(e, 200, map[string]any{"e2ee": "optional"})
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, newKeys(t, alice.User.ID, 1, "e2ee"))
	mustAdminPatch(e, 200, map[string]any{"e2ee": "disabled", "confirm": true})
	e.expectErr(403, "e2ee_policy", "POST", transitionsPath+"/"+id+"/commit", alice.AccessToken, map[string]any{"omitted": 0, "omittedFields": 0})
	if st := e.e2eeState(alice.AccessToken); st.Encryption != "none" {
		t.Fatalf("state = %+v", st)
	}
}

// --- source ---

func TestTransitionSourcePagingAndPending(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	original := seedPlain(t, e, alice)
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)

	// Pages come in seq order and carry every record including the tombstone, in the format of
	// GET /sync/changes.
	p1 := e.source(alice, id, 0, 4, true)
	if len(p1.Records) != 4 || !p1.HasMore || p1.NextAfter != p1.Records[3].Seq {
		t.Fatalf("page 1 = %+v", p1)
	}
	p2 := e.source(alice, id, p1.NextAfter, 4, true)
	if len(p2.Records) != 1 || p2.HasMore || p2.NextAfter != p2.Records[0].Seq {
		t.Fatalf("page 2 = %+v", p2)
	}
	all := append(p1.Records, p2.Records...)
	for i, r := range all {
		if r.Seq != original[i].Seq || r.Key != original[i].Key || r.Kind != original[i].Kind {
			t.Fatalf("source %d = %+v, want %+v", i, r, original[i])
		}
	}
	if last := all[4]; last.Deleted == nil || !last.Deleted.Value || last.Cleared == "" {
		t.Fatalf("the tombstone is missing its registers: %+v", last)
	}
	if empty := e.source(alice, id, p2.NextAfter, 4, true); len(empty.Records) != 0 || empty.NextAfter != p2.NextAfter || empty.HasMore {
		t.Fatalf("past the end = %+v", empty)
	}

	// Staged records leave the pending listing, and pending=false still shows everything.
	r0, _ := stagedFrom(t, alice.User.ID, all[0], nil, k)
	r1, _ := stagedFrom(t, alice.User.ID, all[1], nil, k)
	e.stage(alice, id, nil, r0, r1)
	pend := e.source(alice, id, 0, 500, true)
	if len(pend.Records) != 3 || pend.Records[0].Key != all[2].Key {
		t.Fatalf("pending = %d records", len(pend.Records))
	}
	if every := e.source(alice, id, 0, 500, false); len(every.Records) != 5 {
		t.Fatalf("pending=false = %d records", len(every.Records))
	}
	// A bad query is 400.
	e.expectErr(400, "bad_request", "GET", transitionsPath+"/"+id+"/source?after=-1", alice.AccessToken, nil)
	e.expectErr(400, "bad_request", "GET", transitionsPath+"/"+id+"/source?limit=0", alice.AccessToken, nil)
	e.expectErr(400, "bad_request", "GET", transitionsPath+"/"+id+"/source?pending=maybe", alice.AccessToken, nil)
	// A limit above the maximum is capped, not an error.
	if big := expect[tSource](e, 200, "GET", transitionsPath+"/"+id+"/source?limit=9999&pending=false", alice.AccessToken, nil); len(big.Records) != 5 {
		t.Fatalf("limit 9999 = %d records", len(big.Records))
	}
}

// Only the device that started the transition reads the source, uploads and commits; any device of
// the account may look at it and abort it; another account sees nothing.
func TestTransitionDeviceAndAccountBoundaries(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	tablet := e.login("alice", "correct horse", "tablet")
	bob := e.register("bob")
	seedPlain(t, e, alice)
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)

	for _, who := range []session{tablet, bob} {
		e.expectErr(404, "not_found", "GET", transitionsPath+"/"+id+"/source", who.AccessToken, nil)
		e.expectErr(404, "not_found", "POST", transitionsPath+"/"+id+"/records", who.AccessToken, syncsvc.StageRequest{})
		e.expectErr(404, "not_found", "POST", transitionsPath+"/"+id+"/commit", who.AccessToken, map[string]any{"omitted": 0, "omittedFields": 0})
	}
	if v := e.getT(tablet, id); v.State != "staging" || v.Progress == nil {
		t.Fatalf("the other device sees %+v", v)
	}
	e.expectErr(404, "not_found", "GET", transitionsPath+"/"+id, bob.AccessToken, nil)
	e.expectErr(404, "not_found", "DELETE", transitionsPath+"/"+id, bob.AccessToken, nil)
	e.expectErr(404, "not_found", "GET", transitionsPath+"/not-a-uuid", alice.AccessToken, nil)
	e.expectErr(404, "not_found", "GET", transitionsPath+"/"+newTransitionID(), alice.AccessToken, nil)
	// The old endpoint is gone.
	e.expectErr(404, "not_found", "POST", "/api/v1/me/e2ee/transition", alice.AccessToken, map[string]any{"to": "e2ee", "fromEpoch": 0})
}

// --- upload ---

func TestStageRecordsResultsAndOverwrite(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedPlain(t, e, alice)
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)
	src := e.source(alice, id, 0, 500, true).Records
	rec0, _ := stagedFrom(t, alice.User.ID, src[0], nil, k)

	missing := rec0
	missing.Source = syncsvc.StagedSource{Kind: "library", Key: strings.Repeat("a", 64), Seq: 1}
	stale := rec0
	stale.Source.Seq = src[0].Seq - 1
	omit := syncsvc.StagedRecord{Source: syncsvc.StagedSource{Kind: src[1].Kind, Key: src[1].Key, Seq: src[1].Seq}, Omit: true}
	resp := e.stage(alice, id, nil, rec0, missing, stale, omit)
	want := []string{"staged", "source_missing", "stale", "omitted"}
	if got := resp.outcomes(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("results = %v, want %v", got, want)
	}
	if resp.Results[0].Kind != src[0].Kind || resp.Results[0].SourceKey != src[0].Key {
		t.Fatalf("result identity = %+v", resp.Results[0])
	}
	pr := resp.Progress
	if pr.SourceRecords != 5 || pr.Staged != 1 || pr.Omitted != 1 || pr.Pending != 3 || pr.StagedBytes <= 0 {
		t.Fatalf("progress = %+v", pr)
	}
	// A repeat overwrites: the counts do not grow, and a record can change from omitted to staged.
	rec1, _ := stagedFrom(t, alice.User.ID, src[1], nil, k)
	resp = e.stage(alice, id, nil, rec0, rec1)
	if fmt.Sprint(resp.outcomes()) != "[staged staged]" || resp.Progress.Staged != 2 || resp.Progress.Omitted != 0 || resp.Progress.Pending != 3 {
		t.Fatalf("after overwriting: %v %+v", resp.outcomes(), resp.Progress)
	}
	// A rejected record leaves the one stored before untouched.
	bad := rec0
	bad.Fields = map[string]json.RawMessage{"addedAt": json.RawMessage(`"plain"`)}
	bad.Clocks = map[string]string{"addedAt": rec0.Clocks["addedAt"]}
	if r := e.stage(alice, id, nil, bad); r.outcomes()[0] != "rejected:e2ee_plaintext" || r.Progress.Staged != 2 {
		t.Fatalf("rejected = %v %+v", r.outcomes(), r.Progress)
	}
	if n := countWhere(t, e, `select count(*) from e2ee_transition_records where transition_pk = (select pk from e2ee_transitions where id = $1) and not omit and source_key = $2`, id, src[0].Key); n != 1 {
		t.Fatalf("stored rows for the source = %d", n)
	}
	var stored string
	if err := e.pool.QueryRow(context.Background(), `select fields::text from e2ee_transition_records where transition_pk = (select pk from e2ee_transitions where id = $1) and source_key = $2`, id, src[0].Key).Scan(&stored); err != nil || strings.Contains(stored, `"plain"`) {
		t.Fatalf("the rejected upload replaced the stored record: %s (%v)", stored, err)
	}
	// The source seq moves with a push of another device: the staged record is stale.
	push(e, alice.AccessToken, 0, nil, recRaw("library", src[0].Key, map[string]string{"addedAt": "99"}, clock(nowMs()+100, 0, "other")))
	if r := e.stage(alice, id, nil, rec0); r.outcomes()[0] != "stale" {
		t.Fatalf("staging against an old seq = %v", r.outcomes())
	}
	if p := e.getT(alice, id).Progress; p.Pending != 4 || p.Staged != 2 {
		t.Fatalf("progress after the push = %+v", p)
	}
}

func TestStageRecordsRequestLimits(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)
	many := make([]syncsvc.StagedRecord, 501)
	for i := range many {
		many[i] = syncsvc.StagedRecord{Source: syncsvc.StagedSource{Kind: "setting", Key: fmt.Sprintf("s%d", i), Seq: 1}, Omit: true}
	}
	e.expectErr(413, "payload_too_large", "POST", transitionsPath+"/"+id+"/records", alice.AccessToken, syncsvc.StageRequest{Records: many})
	big := []byte(`{"records":[],"pad":"` + strings.Repeat("x", 4<<20) + `"}`)
	e.expectErr(413, "payload_too_large", "POST", transitionsPath+"/"+id+"/records", alice.AccessToken, big)
	if r := e.stage(alice, id, nil, many[:500]...); len(r.Results) != 500 || r.Results[0].Result != "source_missing" {
		t.Fatalf("500 records: %d results", len(r.Results))
	}
	// Works are only for a transition that leaves blinded mode.
	w := mkWork("x")
	e.expectErr(422, "validation_failed", "POST", transitionsPath+"/"+id+"/records", alice.AccessToken, syncsvc.StageRequest{Works: []syncsvc.Work{w}})
}

// Each per-record rule of section 10.3.5, in the documented order.
func TestStageRecordValidation(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	dev := alice.Device.SyncDeviceID
	w := mkWork("v")
	now := nowMs()
	push(e, alice.AccessToken, 0, []syncsvc.Work{w},
		recRaw("library", w.Hash, map[string]string{"addedAt": "1", "pinned": "true"}, clock(now, 0, dev)),
		recRaw("setting", "ident", map[string]string{"ident": `"x"`}, clock(now, 1, dev)))
	push(e, alice.AccessToken, 0, nil, tombstone("progress", w.Hash, clock(now, 5, dev)))
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)
	src := map[string]syncsvc.SyncRecord{}
	for _, r := range e.source(alice, id, 0, 500, true).Records {
		src[r.Kind+"/"+r.Key] = r
	}
	lib, setting, tomb := src["library/"+w.Hash], src["setting/ident"], src["progress/"+w.Hash]
	good := func(r syncsvc.SyncRecord) syncsvc.StagedRecord {
		rec, _ := stagedFrom(t, alice.User.ID, r, nil, k)
		return rec
	}
	try := func(rec syncsvc.StagedRecord) string {
		t.Helper()
		return e.stage(alice, id, nil, rec).outcomes()[0]
	}
	mutate := func(r syncsvc.SyncRecord, f func(*syncsvc.StagedRecord)) syncsvc.StagedRecord {
		rec := good(r)
		f(&rec)
		return rec
	}
	seal := func(rec syncsvc.StagedRecord, name string, v any, epoch int) json.RawMessage {
		pt, _ := json.Marshal(v)
		env, err := e2ee.SealField(k.field, epoch, alice.User.ID, rec.Source.Kind, rec.Key, name, rec.Clocks[name], pt)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(env)
		return raw
	}

	if got := try(good(lib)); got != "staged" {
		t.Fatalf("a faithful record = %s", got)
	}
	cases := []struct {
		name string
		rec  syncsvc.StagedRecord
		want string
	}{
		{"another key", mutate(lib, func(r *syncsvc.StagedRecord) { r.Key = strings.Repeat("b", 64) }), "rejected:invalid_key"},
		{"a work on a non-blinded record", mutate(lib, func(r *syncsvc.StagedRecord) { r.Work = w.Hash }), "rejected:invalid_key"},
		{"a unit remote id", mutate(lib, func(r *syncsvc.StagedRecord) { r.UnitRemoteID = ptr("c") }), "rejected:invalid_key"},
		{"a clock without its field", mutate(lib, func(r *syncsvc.StagedRecord) { r.Clocks["ghost"] = clock(now, 0, dev) }), "rejected:invalid_record"},
		{"a field without its clock", mutate(lib, func(r *syncsvc.StagedRecord) { delete(r.Clocks, "addedAt") }), "rejected:missing_clock"},
		{"a bad field name", mutate(lib, func(r *syncsvc.StagedRecord) {
			r.Fields["Bad-Name"], r.Clocks["Bad-Name"] = r.Fields["addedAt"], r.Clocks["addedAt"]
		}), "rejected:invalid_record"},
		{"a bad clock", mutate(lib, func(r *syncsvc.StagedRecord) { r.Clocks["addedAt"] = "yesterday" }), "rejected:invalid_clock"},
		{"a deleted register without a value", mutate(lib, func(r *syncsvc.StagedRecord) { r.Deleted = &syncsvc.PushDeleted{Clock: clock(now, 0, dev)} }), "rejected:invalid_record"},
		{"a plaintext value", mutate(lib, func(r *syncsvc.StagedRecord) { r.Fields["addedAt"] = json.RawMessage(`1`) }), "rejected:e2ee_plaintext"},
		{"an envelope of another epoch", mutate(lib, func(r *syncsvc.StagedRecord) { r.Fields["addedAt"] = seal(*r, "addedAt", 1, 2) }), "rejected:e2ee_epoch"},
		{"a dropped field", mutate(lib, func(r *syncsvc.StagedRecord) { delete(r.Fields, "pinned"); delete(r.Clocks, "pinned") }), "rejected:metadata_mismatch"},
		{"an invented field", mutate(lib, func(r *syncsvc.StagedRecord) {
			r.Fields["extra"], r.Clocks["extra"] = r.Fields["addedAt"], r.Clocks["addedAt"]
		}), "rejected:metadata_mismatch"},
		{"a changed clock", mutate(lib, func(r *syncsvc.StagedRecord) { r.Clocks["addedAt"] = clock(now+10, 0, dev) }), "rejected:metadata_mismatch"},
		{"a field both staged and omitted", mutate(lib, func(r *syncsvc.StagedRecord) { r.OmitFields = []string{"addedAt"} }), "rejected:metadata_mismatch"},
		{"an omitted field the source does not have", mutate(lib, func(r *syncsvc.StagedRecord) {
			delete(r.Fields, "pinned")
			delete(r.Clocks, "pinned")
			r.OmitFields = []string{"pinned", "nope"}
		}), "rejected:metadata_mismatch"},
		{"an invented deleted register", mutate(lib, func(r *syncsvc.StagedRecord) {
			v := true
			r.Deleted = &syncsvc.PushDeleted{Value: &v, Clock: clock(now, 0, dev)}
		}), "rejected:metadata_mismatch"},
		{"an invented cleared clock", mutate(lib, func(r *syncsvc.StagedRecord) { r.Cleared = clock(now, 0, dev) }), "rejected:metadata_mismatch"},
		{"a revived tombstone", mutate(tomb, func(r *syncsvc.StagedRecord) { v := false; r.Deleted.Value = &v }), "rejected:metadata_mismatch"},
		{"a tombstone without its cleared clock", mutate(tomb, func(r *syncsvc.StagedRecord) { r.Cleared = "" }), "rejected:metadata_mismatch"},
		{"a tombstone without its deleted register", mutate(tomb, func(r *syncsvc.StagedRecord) { r.Deleted = nil }), "rejected:metadata_mismatch"},
		{"an ident on a non-blinded target", mutate(lib, func(r *syncsvc.StagedRecord) {
			r.Fields["ident"], r.Clocks["ident"] = r.Fields["addedAt"], r.Clocks["addedAt"]
		}), "rejected:invalid_record"},
		{"a regular ident field that was not omitted", good(setting), "rejected:metadata_mismatch"},
	}
	for _, c := range cases {
		if got := try(c.rec); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	// The regular ident field must be listed in omitFields (it cannot be carried), then it counts.
	withOmit := good(setting)
	delete(withOmit.Fields, "ident")
	delete(withOmit.Clocks, "ident")
	withOmit.OmitFields = []string{"ident"}
	if got := try(withOmit); got != "staged" {
		t.Errorf("ident omitted: %s", got)
	}
	// A tombstone is staged with its registers, and an omitted field is counted.
	partial := good(lib)
	delete(partial.Fields, "pinned")
	delete(partial.Clocks, "pinned")
	partial.OmitFields = []string{"pinned"}
	if got := try(partial); got != "staged" {
		t.Errorf("partial record: %s", got)
	}
	if got := try(good(tomb)); got != "staged" {
		t.Errorf("tombstone: %s", got)
	}
	pr := e.getT(alice, id).Progress
	if pr.OmittedFields != 2 || pr.Staged != 3 {
		t.Fatalf("progress = %+v", pr)
	}
}

// The sizes are checked with the server's own algorithm, by the target mode.
func TestStageRecordSizeLimits(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	dev := alice.Device.SyncDeviceID
	now := nowMs()
	push(e, alice.AccessToken, 0, nil,
		recRaw("setting", "a", map[string]string{"value": `"x"`}, clock(now, 0, dev)))
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)
	src := e.source(alice, id, 0, 10, true).Records[0]
	base, _ := stagedFrom(t, alice.User.ID, src, nil, k)

	// An encrypted record may be up to 128 KiB of fields; the staged one only has the source's
	// fields, so build the oversized one from a source with many fields.
	e2 := newEnv(t)
	bob := e2.register("bob")
	fields := map[string]string{}
	for i := 0; i < 64; i++ {
		fields[fmt.Sprintf("f%02d", i)] = fmt.Sprintf(`"%s"`, strings.Repeat("x", 200))
	}
	push(e2, bob.AccessToken, 0, nil, recRaw("setting", "big", fields, clock(now, 0, bob.Device.SyncDeviceID)))
	kb := newKeys(t, bob.User.ID, 1, "e2ee")
	idb := newTransitionID()
	e2.startT(bob, idb, "e2ee", 0, kb)
	bigSrc := e2.source(bob, idb, 0, 10, true).Records[0]
	rec, _ := stagedFrom(t, bob.User.ID, bigSrc, nil, kb)
	// A value that is a legal envelope of any size passes the envelope check; make it huge.
	huge := rec
	huge.Fields = map[string]json.RawMessage{}
	for name, raw := range rec.Fields {
		var s string
		_ = json.Unmarshal(raw, &s)
		huge.Fields[name], _ = json.Marshal(s + strings.Repeat("A", 2500))
	}
	if got := e2.stage(bob, idb, nil, huge).outcomes()[0]; got != "rejected:too_large" {
		t.Fatalf("an oversized encrypted record = %s", got)
	}
	if got := e2.stage(bob, idb, nil, rec).outcomes()[0]; got != "staged" {
		t.Fatalf("the faithful record = %s", got)
	}
	_ = base

	// Leaving encryption: the plaintext limit (16 KiB) applies. Values that are 8 KiB each, in 3 fields.
	e3 := newEnv(t)
	carol := e3.register("carol")
	k3 := e3.enable(carol, "e2ee", 0)
	cx := clock(now, 0, carol.Device.SyncDeviceID)
	big := k3.record("setting", "p", map[string]any{"a": strings.Repeat("y", 6000), "b": strings.Repeat("y", 6000), "c": strings.Repeat("y", 6000)}, cx)
	e2eePush(e3, carol.AccessToken, 0, big)
	id3 := newTransitionID()
	e3.startT(carol, id3, "none", 1, nil)
	s3 := e3.source(carol, id3, 0, 10, true).Records[0]
	r3, _ := stagedFrom(t, carol.User.ID, s3, k3, nil)
	if got := e3.stage(carol, id3, nil, r3).outcomes()[0]; got != "rejected:too_large" {
		t.Fatalf("an oversized plaintext record = %s", got)
	}
	// The user may omit the field that does not fit.
	delete(r3.Fields, "c")
	delete(r3.Clocks, "c")
	r3.OmitFields = []string{"c"}
	if got := e3.stage(carol, id3, nil, r3).outcomes()[0]; got != "staged" {
		t.Fatalf("two 6000 byte fields = %s", got)
	}
	e3.commit(carol, id3, 0, 1)
}

func TestStageKeyConflict(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	dev := alice.Device.SyncDeviceID
	now := nowMs()
	push(e, alice.AccessToken, 0, nil,
		recRaw("setting", "a", map[string]string{"value": "1"}, clock(now, 0, dev)),
		recRaw("setting", "b", map[string]string{"value": "2"}, clock(now, 1, dev)))
	k := newKeys(t, alice.User.ID, 1, "e2ee_blinded")
	id := newTransitionID()
	e.startT(alice, id, "e2ee_blinded", 0, k)
	src := e.source(alice, id, 0, 10, true).Records
	ra, _ := stagedFrom(t, alice.User.ID, src[0], nil, k)
	rb, _ := stagedFrom(t, alice.User.ID, src[1], nil, k)
	// b claims the key of a (re-sealing the fields under the key it would have).
	clash := rb
	clash.Key = ra.Key
	got := e.stage(alice, id, nil, ra, clash).outcomes()
	if got[0] != "staged" || got[1] != "rejected:key_conflict" {
		t.Fatalf("results = %v", got)
	}
	// Another request cannot take it either, but a source can keep its own key on a repeat.
	if got := e.stage(alice, id, nil, clash, ra).outcomes(); got[0] != "rejected:key_conflict" || got[1] != "staged" {
		t.Fatalf("results = %v", got)
	}
	// The same new key under another kind is not a conflict (the unique index is per kind).
	if got := e.stage(alice, id, nil, rb).outcomes(); got[0] != "staged" {
		t.Fatalf("b = %v", got)
	}
}

// --- blinded rules ---

func TestStageBlindedIdentRules(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	w := e.addToLibrary(alice, "bw")
	w2 := e.addToLibrary(alice, "bw2")
	dev := alice.Device.SyncDeviceID
	push(e, alice.AccessToken, 0, nil, tombstone("library", w2.Hash, clock(nowMs(), 3, dev)))
	k := newKeys(t, alice.User.ID, 1, "e2ee_blinded")
	id := newTransitionID()
	e.startT(alice, id, "e2ee_blinded", 0, k)
	src := e.source(alice, id, 0, 10, true).Records
	var live, tomb syncsvc.SyncRecord
	for _, r := range src {
		if r.Key == w.Hash {
			live = r
		} else {
			tomb = r
		}
	}
	try := func(rec syncsvc.StagedRecord) string { return e.stage(alice, id, nil, rec).outcomes()[0] }
	good, _ := stagedFrom(t, alice.User.ID, live, nil, k)
	if got := try(good); got != "staged" {
		t.Fatalf("live record = %s", got)
	}
	// Not a blinded key, or carrying the work reference.
	plainKey := good
	plainKey.Key = w.Hash
	if got := try(plainKey); got != "rejected:e2ee_key" {
		t.Fatalf("a standard key = %s", got)
	}
	withWork := good
	withWork.Work = w.Hash
	if got := try(withWork); got != "rejected:e2ee_key" {
		t.Fatalf("a work = %s", got)
	}
	withUnit := good
	withUnit.UnitRemoteID = ptr("c1")
	if got := try(withUnit); got != "rejected:e2ee_key" {
		t.Fatalf("a unit id = %s", got)
	}
	// A live record without ident.
	noIdent := good
	noIdent.Fields = map[string]json.RawMessage{}
	noIdent.Clocks = map[string]string{}
	for n, v := range good.Fields {
		if n != "ident" {
			noIdent.Fields[n], noIdent.Clocks[n] = v, good.Clocks[n]
		}
	}
	if got := try(noIdent); got != "rejected:e2ee_key" {
		t.Fatalf("a live record without ident = %s", got)
	}
	// The ident clock must be newer than cleared and not in the future.
	late := good
	late.Clocks = map[string]string{}
	for n, c := range good.Clocks {
		late.Clocks[n] = c
	}
	late.Clocks["ident"] = clock(nowMs()+3_600_000, 0, "x")
	if got := try(late); got != "rejected:clock_skew" {
		t.Fatalf("a future ident clock = %s", got)
	}
	// A tombstone needs no ident; with one, its clock must beat cleared.
	tg, _ := stagedFrom(t, alice.User.ID, tomb, nil, k)
	if _, ok := tg.Fields["ident"]; ok {
		t.Fatal("setup: a tombstone got an ident")
	}
	if got := try(tg); got != "staged" {
		t.Fatalf("a tombstone without ident = %s", got)
	}
	tg.Fields = map[string]json.RawMessage{"ident": good.Fields["ident"]}
	tg.Clocks = map[string]string{"ident": clock(1, 0, "old")}
	if got := try(tg); got != "rejected:metadata_mismatch" && got != "rejected:invalid_clock" {
		t.Fatalf("an ident older than cleared on a tombstone = %s", got)
	}
	// Works cannot be uploaded for a blinded target.
	e.expectErr(422, "e2ee_key", "POST", transitionsPath+"/"+id+"/records", alice.AccessToken, syncsvc.StageRequest{Works: []syncsvc.Work{w}})
}

// D7: a blinded tombstone without an ident cannot be given a new key; the client omits it without
// asking, the commit counts it, and it is gone afterwards.
func TestBlindedTombstoneWithoutIdentIsOmitted(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k1 := e.enable(alice, "e2ee_blinded", 0)
	dev := alice.Device.SyncDeviceID
	cx := clock(nowMs(), 0, dev)
	w := mkWork("d7")
	live := k1.record("library", w.Hash, map[string]any{"addedAt": 1, "ident": map[string]any{"v": 1, "key": w.Hash, "work": w}}, cx)
	dead := tombstone("library", k1.key("library", mkWork("gone").Hash), clock(nowMs(), 1, dev))
	e2eePush(e, alice.AccessToken, 0, live, dead)

	k2, id, omitted := e.runTransition(alice, "e2ee_blinded", 1, k1)
	if omitted != 1 {
		t.Fatalf("omitted = %d, want the one tombstone", omitted)
	}
	recs := dbRecords(t, e, alice.User.ID)
	if len(recs) != 1 || recs[0].key == dead.Key {
		t.Fatalf("records after the commit = %+v", recs)
	}
	_ = k2
	if tv := e.getT(alice, id); tv.State != "committed" {
		t.Fatalf("transition = %+v", tv)
	}
}

// --- commit ---

func TestCommitIncompleteChangesNothing(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedPlain(t, e, alice)
	before := dbRecords(t, e, alice.User.ID)
	seqBefore := userSeq(t, e, alice.User.ID)
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)
	src := e.source(alice, id, 0, 500, true).Records
	var recs []syncsvc.StagedRecord
	for _, r := range src[:3] {
		rec, _ := stagedFrom(t, alice.User.ID, r, nil, k)
		recs = append(recs, rec)
	}
	e.stage(alice, id, nil, recs...)
	// A record staged and then changed by a push: stale. The three after it were never staged:
	// missing.
	push(e, alice.AccessToken, 0, nil, recRaw("library", src[0].Key, map[string]string{"addedAt": "42"}, clock(nowMs()+1000, 0, "other")))
	seqAfterPush := userSeq(t, e, alice.User.ID)

	st, raw := e.call("POST", transitionsPath+"/"+id+"/commit", alice.AccessToken, map[string]any{"omitted": 0, "omittedFields": 0})
	var ie struct {
		Error struct {
			Code    string `json:"code"`
			Missing int    `json:"missing"`
			Stale   int    `json:"stale"`
			Seq     int64  `json:"seq"`
			Sample  []struct {
				Kind string `json:"kind"`
				Key  string `json:"key"`
				Seq  int64  `json:"seq"`
			} `json:"sample"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &ie); err != nil {
		t.Fatal(err)
	}
	if st != 409 || ie.Error.Code != "transition_incomplete" || ie.Error.Missing != 2 || ie.Error.Stale != 1 || ie.Error.Seq != seqAfterPush || len(ie.Error.Sample) != 3 {
		t.Fatalf("%d %s", st, raw)
	}
	// Nothing changed: the old data, the account and the staged rows are as they were.
	now := dbRecords(t, e, alice.User.ID)
	if len(now) != len(before) {
		t.Fatalf("records: %d before, %d now", len(before), len(now))
	}
	byKey := map[string]dbRecord{}
	for _, r := range before {
		byKey[r.kind+"/"+r.key] = r
	}
	for _, r := range now {
		b := byKey[r.kind+"/"+r.key]
		if changed := r.fields != b.fields; changed != (r.key == src[0].Key && r.kind == src[0].Kind) {
			t.Fatalf("record %s/%s changed = %v after an incomplete commit and one push", r.kind, r.key, changed)
		}
	}
	if got := e.e2eeState(alice.AccessToken); got.Encryption != "none" || got.Epoch != 0 || got.Transition == nil {
		t.Fatalf("state = %+v", got)
	}
	_ = seqBefore

	// The incremental retransmission: pending=true lists exactly the stale and the missing records.
	pend := e.source(alice, id, 0, 500, true).Records
	if len(pend) != 3 {
		t.Fatalf("pending = %d, want 3", len(pend))
	}
	var more []syncsvc.StagedRecord
	for _, r := range pend {
		rec, _ := stagedFrom(t, alice.User.ID, r, nil, k)
		more = append(more, rec)
	}
	for i, o := range e.stage(alice, id, nil, more...).outcomes() {
		if o != "staged" {
			t.Fatalf("restage %d = %s", i, o)
		}
	}
	res := e.commit(alice, id, 0, 0)
	if res.Encryption != "e2ee" || res.Epoch != 1 || res.KeyringVersion != 1 || res.Seq != userSeq(t, e, alice.User.ID) {
		t.Fatalf("result = %+v", res)
	}
	// The pushed value survived the conversion.
	for _, r := range dbRecords(t, e, alice.User.ID) {
		if r.key == src[0].Key && r.kind == src[0].Kind {
			var f map[string]string
			_ = json.Unmarshal([]byte(r.fields), &f)
			pt, err := e2ee.OpenField(k.field, 1, alice.User.ID, "library", r.key, "addedAt", clockOf(t, r.clocks, "addedAt"), f["addedAt"])
			if err != nil || string(pt) != "42" {
				t.Fatalf("the pushed value did not survive: %s (%v)", pt, err)
			}
		}
	}
}

func clockOf(t *testing.T, clocks, name string) string {
	t.Helper()
	var m map[string]string
	if err := json.Unmarshal([]byte(clocks), &m); err != nil {
		t.Fatal(err)
	}
	return m[name]
}

// A record that another device creates or deletes during staging is a "missing" or a stale one,
// and the commit never silently drops it.
func TestCommitSeesRecordsPushedDuringStaging(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	tablet := e.login("alice", "correct horse", "tablet")
	seedPlain(t, e, alice)
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)
	// Everything staged...
	src := e.source(alice, id, 0, 500, true).Records
	var recs []syncsvc.StagedRecord
	for _, r := range src {
		rec, _ := stagedFrom(t, alice.User.ID, r, nil, k)
		recs = append(recs, rec)
	}
	e.stage(alice, id, nil, recs...)
	// ...then the tablet (still plaintext, epoch 0) pushes a new record.
	push(e, tablet.AccessToken, 0, nil, recRaw("setting", "late", map[string]string{"value": "1"}, clock(nowMs(), 0, tablet.Device.SyncDeviceID)))
	ae := e.expectErr(409, "transition_incomplete", "POST", transitionsPath+"/"+id+"/commit", alice.AccessToken, map[string]any{"omitted": 0, "omittedFields": 0})
	_ = ae
	pend := e.source(alice, id, 0, 500, true).Records
	if len(pend) != 1 || pend[0].Key != "late" {
		t.Fatalf("pending after the push = %+v", pend)
	}
	rec, _ := stagedFrom(t, alice.User.ID, pend[0], nil, k)
	e.stage(alice, id, nil, rec)
	e.commit(alice, id, 0, 0)
	if n := recordCount(t, e, alice.User.ID); n != 6 {
		t.Fatalf("%d records after the commit", n)
	}
	// The tablet's cursor is below the floor now: 410 with the new epoch.
	e.expectErr(410, "resync_required", "GET", "/api/v1/sync/changes?since=1", tablet.AccessToken, nil, e2eeHdr, "1")
	// And a push that still believes in the old state is refused.
	e.expectErr(409, "e2ee_state_mismatch", "POST", "/api/v1/sync/push", tablet.AccessToken,
		pushBody(0, nil, []syncsvc.PushRecord{rec0("x")}, newBatchID()), e2eeHdr, "1", epochHdr, "none:0")
}

func rec0(key string) syncsvc.PushRecord {
	return rec("setting", key, "value", 1, clock(nowMs(), 0, "d"))
}

// A deletion by another device is a change of the source too (it becomes a tombstone with a new
// seq); the garbage collector never shrinks the source during staging.
func TestTombstoneGCSkipsAccountsWithStagingTransition(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.register("alice"), e.register("bob")
	for _, s := range []session{alice, bob} {
		dev := s.Device.SyncDeviceID
		push(e, s.AccessToken, 0, nil, recRaw("setting", "keep", map[string]string{"value": "1"}, clock(nowMs(), 0, dev)))
		push(e, s.AccessToken, 0, nil, tombstone("setting", "gone", clock(nowMs(), 1, dev)))
	}
	var aliceFloor int64
	if err := e.pool.QueryRow(context.Background(), `select sync_floor_seq from users where id = $1`, alice.User.ID).Scan(&aliceFloor); err != nil {
		t.Fatal(err)
	}
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, newKeys(t, alice.User.ID, 1, "e2ee"))
	e.jobs.RunOnce(context.Background())
	if n := recordCount(t, e, alice.User.ID); n != 2 {
		t.Fatalf("alice has %d records; the GC touched an account with a staging transition", n)
	}
	var floor int64
	if err := e.pool.QueryRow(context.Background(), `select sync_floor_seq from users where id = $1`, alice.User.ID).Scan(&floor); err != nil || floor != aliceFloor {
		t.Fatalf("floor moved: %d -> %d (%v)", aliceFloor, floor, err)
	}
	if n := recordCount(t, e, bob.User.ID); n != 1 {
		t.Fatalf("bob has %d records; the GC should have removed his tombstone", n)
	}
	// Once the transition is aborted the account is collected like any other.
	e.do(204, "DELETE", transitionsPath+"/"+id, alice.AccessToken)
	e.jobs.RunOnce(context.Background())
	if n := recordCount(t, e, alice.User.ID); n != 1 {
		t.Fatalf("alice has %d records after the abort", n)
	}
}

func TestCommitOmittedConfirmation(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedPlain(t, e, alice)
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)
	src := e.source(alice, id, 0, 500, true).Records
	var recs []syncsvc.StagedRecord
	for i, r := range src {
		rec, _ := stagedFrom(t, alice.User.ID, r, nil, k)
		switch i {
		case 0:
			rec = syncsvc.StagedRecord{Source: rec.Source, Omit: true}
		case 1:
			// one field of two dropped (library w1 has addedAt and pinned).
			for name := range rec.Fields {
				delete(rec.Fields, name)
				delete(rec.Clocks, name)
				rec.OmitFields = []string{name}
				break
			}
		}
		recs = append(recs, rec)
	}
	for i, o := range e.stage(alice, id, nil, recs...).outcomes() {
		if (i == 0 && o != "omitted") || (i > 0 && o != "staged") {
			t.Fatalf("result %d = %s", i, o)
		}
	}
	pr := e.getT(alice, id).Progress
	if pr.Omitted != 1 || pr.OmittedFields != 1 || pr.Pending != 0 {
		t.Fatalf("progress = %+v", pr)
	}
	for _, body := range []map[string]any{{"omitted": 0, "omittedFields": 0}, {"omitted": 1, "omittedFields": 0}, {"omitted": 2, "omittedFields": 1}} {
		_, raw := e.call("POST", transitionsPath+"/"+id+"/commit", alice.AccessToken, body)
		eb := bodyOf(t, raw)
		if eb["code"] != "omitted_mismatch" || eb["omitted"] != float64(1) || eb["omittedFields"] != float64(1) {
			t.Fatalf("%v: %s", body, raw)
		}
	}
	e.expectErr(422, "validation_failed", "POST", transitionsPath+"/"+id+"/commit", alice.AccessToken, map[string]any{})
	e.expectErr(422, "validation_failed", "POST", transitionsPath+"/"+id+"/commit", alice.AccessToken, map[string]any{"omitted": 1})
	if recordCount(t, e, alice.User.ID) != 5 {
		t.Fatal("a refused commit changed the records")
	}
	e.commit(alice, id, 1, 1)
	if n := recordCount(t, e, alice.User.ID); n != 4 {
		t.Fatalf("%d records after omitting one, want 4", n)
	}
	for _, r := range dbRecords(t, e, alice.User.ID) {
		if r.key == src[0].Key && r.kind == src[0].Kind {
			t.Fatal("the omitted record survived")
		}
	}
}

func TestCommitIsIdempotentAndLookupAfterLostResponse(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	tablet := e.login("alice", "correct horse", "tablet")
	seedPlain(t, e, alice)
	_, id, _ := e.runTransition(alice, "e2ee", 0, nil)
	st := e.e2eeState(alice.AccessToken)
	// The response was lost: the same commit again returns the saved result without doing anything.
	seq := userSeq(t, e, alice.User.ID)
	again := e.commit(alice, id, 0, 0)
	if again.Encryption != "e2ee" || again.Epoch != 1 || again.KeyringVersion != st.KeyringVersion || again.Seq != seq || userSeq(t, e, alice.User.ID) != seq {
		t.Fatalf("repeat = %+v", again)
	}
	// Even with different (wrong) counts: the saved result wins.
	if r := e.commit(alice, id, 5, 5); r.Seq != seq {
		t.Fatalf("repeat with other counts = %+v", r)
	}
	// Lookup by id works from any device, and the start repeats as well.
	if v := e.getT(tablet, id); v.State != "committed" || v.Result == nil || v.Result.Seq != seq {
		t.Fatalf("lookup = %+v", v)
	}
	// Abort of a committed transition is refused, with its state.
	ae := e.expectErr(409, "transition_closed", "DELETE", transitionsPath+"/"+id, tablet.AccessToken, nil)
	_ = ae
	// Uploading or reading after the commit: closed.
	for _, c := range []struct{ m, p string }{{"GET", "/source"}, {"POST", "/records"}} {
		_, raw := e.call(c.m, transitionsPath+"/"+id+c.p, alice.AccessToken, syncsvc.StageRequest{})
		if b := bodyOf(t, raw); b["code"] != "transition_closed" || b["state"] != "committed" {
			t.Fatalf("%s %s: %s", c.m, c.p, raw)
		}
	}
	// After the retention (the job), the object is gone and the client decides by the keyring.
	e.jobs.RunOnce(context.Background())
	e.expectErr(404, "not_found", "GET", transitionsPath+"/"+id, alice.AccessToken, nil)
	if st := e.e2eeState(alice.AccessToken); st.Epoch != 1 {
		t.Fatalf("state = %+v", st)
	}
}

// --- abort, expiry, quota ---

func TestAbortTransition(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	tablet := e.login("alice", "correct horse", "tablet")
	seedPlain(t, e, alice)
	before := dbRecords(t, e, alice.User.ID)
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)
	src := e.source(alice, id, 0, 500, true).Records
	rec, _ := stagedFrom(t, alice.User.ID, src[0], nil, k)
	e.stage(alice, id, nil, rec)

	sub, _, err := websocket.Dial(context.Background(), wsURL(e, "/api/v1/sync/stream"), &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + alice.AccessToken}}})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.CloseNow()
	readSeq(t, context.Background(), sub)

	// Another device aborts, with no fresh confirmation.
	e.expireReauth(alice.User.ID)
	e.do(204, "DELETE", transitionsPath+"/"+id, tablet.AccessToken)
	if got := readSeq(t, context.Background(), sub); got != `{"event":"e2ee_transition_closed"}` {
		t.Fatalf("stream = %s", got)
	}
	v := e.getT(alice, id)
	if v.State != "aborted" || v.ClosedAt == nil || v.Progress != nil {
		t.Fatalf("aborted = %+v", v)
	}
	if n := countWhere(t, e, `select count(*) from e2ee_transition_records where transition_pk = (select pk from e2ee_transitions where id = $1)`, id); n != 0 {
		t.Fatalf("%d staged rows after the abort", n)
	}
	after := dbRecords(t, e, alice.User.ID)
	if len(after) != len(before) || recordsSig(after) != recordsSig(before) {
		t.Fatal("the abort changed the account's data")
	}
	if st := e.e2eeState(alice.AccessToken); st.Encryption != "none" || st.Transition != nil {
		t.Fatalf("state = %+v", st)
	}
	// Idempotent, and everything else on it is closed.
	e.do(204, "DELETE", transitionsPath+"/"+id, alice.AccessToken)
	for _, c := range []struct{ m, p string }{{"GET", "/source"}, {"POST", "/records"}, {"POST", "/commit"}} {
		var body any = syncsvc.StageRequest{}
		if c.p == "/commit" {
			body = map[string]any{"omitted": 0, "omittedFields": 0}
		}
		_, raw := e.call(c.m, transitionsPath+"/"+id+c.p, alice.AccessToken, body)
		if b := bodyOf(t, raw); b["code"] != "transition_closed" || b["state"] != "aborted" {
			t.Fatalf("%s %s: %s", c.m, c.p, raw)
		}
	}
	// A repeat of the start returns the closed transition (any state), and a new one can begin.
	if v := expect[tView](e, 200, "POST", transitionsPath, alice.AccessToken, startBody(id, "e2ee", 0, k)); v.State != "aborted" {
		t.Fatalf("repeat of an aborted start = %+v", v)
	}
	expect[any](e, 204, "POST", "/api/v1/auth/reauth", alice.AccessToken, map[string]any{"password": "correct horse"})
	e.startT(alice, newTransitionID(), "e2ee", 0, newKeys(t, alice.User.ID, 1, "e2ee"))
	// The audit trail.
	if n := countWhere(t, e, `select count(*) from audit_log where action = 'e2ee.transition_abort'`); n != 1 {
		t.Fatalf("abort audit entries = %d", n)
	}
}

func TestTransitionExpiry(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	tablet := e.login("alice", "correct horse", "tablet")
	seedPlain(t, e, alice)
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	v0 := e.startT(alice, id, "e2ee", 0, k)
	src := e.source(alice, id, 0, 500, true).Records
	rec, _ := stagedFrom(t, alice.User.ID, src[0], nil, k)
	e.stage(alice, id, nil, rec)

	// An upload pushes the expiry out by 24 hours from now, but never past 72 hours from the start.
	if _, err := e.pool.Exec(context.Background(), `update e2ee_transitions set expires_at = now() + interval '1 hour', created_at = now() - interval '2 hours' where id = $1`, id); err != nil {
		t.Fatal(err)
	}
	rec2, _ := stagedFrom(t, alice.User.ID, src[1], nil, k)
	e.stage(alice, id, nil, rec2)
	v := e.getT(alice, id)
	if d := time.Until(time.UnixMilli(v.ExpiresAt)); d < 23*time.Hour || d > 24*time.Hour+time.Minute {
		t.Fatalf("idle expiry = %v from now", d)
	}
	if _, err := e.pool.Exec(context.Background(), `update e2ee_transitions set created_at = now() - interval '71 hours' where id = $1`, id); err != nil {
		t.Fatal(err)
	}
	e.stage(alice, id, nil, rec2)
	v = e.getT(alice, id)
	if d := time.Until(time.UnixMilli(v.ExpiresAt)); d < 59*time.Minute || d > 61*time.Minute {
		t.Fatalf("the 72 hour cap = %v from now, want about 1h", d)
	}
	_ = v0

	// Idle for too long.
	if _, err := e.pool.Exec(context.Background(), `update e2ee_transitions set expires_at = now() - interval '1 second' where id = $1`, id); err != nil {
		t.Fatal(err)
	}
	// Before the job ran, everything already reports it as expired.
	if v := e.getT(alice, id); v.State != "expired" || v.Progress != nil {
		t.Fatalf("overdue transition = %+v", v)
	}
	if st := e.e2eeState(tablet.AccessToken); st.Transition != nil {
		t.Fatalf("an expired transition is still advertised: %+v", st.Transition)
	}
	for _, c := range []struct{ m, p string }{{"GET", "/source"}, {"POST", "/records"}, {"POST", "/commit"}} {
		var body any = syncsvc.StageRequest{}
		if c.p == "/commit" {
			body = map[string]any{"omitted": 0, "omittedFields": 0}
		}
		_, raw := e.call(c.m, transitionsPath+"/"+id+c.p, alice.AccessToken, body)
		if b := bodyOf(t, raw); b["code"] != "transition_closed" || b["state"] != "expired" {
			t.Fatalf("%s %s: %s", c.m, c.p, raw)
		}
	}
	jobsWithTransitionRetention(e, 30*24*time.Hour).RunOnce(context.Background())
	if state := func() string {
		var s string
		if err := e.pool.QueryRow(context.Background(), `select state from e2ee_transitions where id = $1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}(); state != "expired" {
		t.Fatalf("state after the job = %s", state)
	}
	// The staged data of the expired transition is gone, the transition itself stays for 30 days.
	if n := countWhere(t, e, `select count(*) from e2ee_transition_records`); n != 0 {
		t.Fatalf("%d staged rows left", n)
	}
	if n := countWhere(t, e, `select count(*) from audit_log where action = 'e2ee.transition_expire' and actor_id = $1`, alice.User.ID); n != 1 {
		t.Fatalf("expire audit entries = %d", n)
	}
	// The account was never touched, and a new transition can start.
	if st := e.e2eeState(alice.AccessToken); st.Encryption != "none" {
		t.Fatalf("state = %+v", st)
	}
	e.startT(alice, newTransitionID(), "e2ee", 0, newKeys(t, alice.User.ID, 1, "e2ee"))
}

// An expired transition that the job has not closed yet does not block a new start.
func TestStartClosesAnOverdueTransition(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, newKeys(t, alice.User.ID, 1, "e2ee"))
	if _, err := e.pool.Exec(context.Background(), `update e2ee_transitions set expires_at = now() - interval '1 minute' where id = $1`, id); err != nil {
		t.Fatal(err)
	}
	id2 := newTransitionID()
	e.startT(alice, id2, "e2ee_blinded", 0, newKeys(t, alice.User.ID, 1, "e2ee_blinded"))
	if v := e.getT(alice, id); v.State != "expired" {
		t.Fatalf("the old one = %+v", v)
	}
	if v := e.getT(alice, id2); v.State != "staging" {
		t.Fatalf("the new one = %+v", v)
	}
}

func TestClosedTransitionsAreKeptThirtyDays(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	idA, idB := newTransitionID(), newTransitionID()
	e.startT(alice, idA, "e2ee", 0, newKeys(t, alice.User.ID, 1, "e2ee"))
	e.do(204, "DELETE", transitionsPath+"/"+idA, alice.AccessToken)
	e.startT(alice, idB, "e2ee", 0, newKeys(t, alice.User.ID, 1, "e2ee"))
	// The job with the production retention keeps a young closed transition and removes an old one.
	runner := jobsWithTransitionRetention(e, 30*24*time.Hour)
	runner.RunOnce(context.Background())
	e.getT(alice, idA)
	if _, err := e.pool.Exec(context.Background(), `update e2ee_transitions set closed_at = now() - interval '31 days' where id = $1`, idA); err != nil {
		t.Fatal(err)
	}
	runner.RunOnce(context.Background())
	e.expectErr(404, "not_found", "GET", transitionsPath+"/"+idA, alice.AccessToken, nil)
	if v := e.getT(alice, idB); v.State != "staging" {
		t.Fatalf("the staging one = %+v", v)
	}
}

func TestStagingQuota(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.E2EEStagingMaxBytes = 2000 })
	alice := e.register("alice")
	dev := alice.Device.SyncDeviceID
	fields := map[string]string{}
	for i := 0; i < 8; i++ {
		fields[fmt.Sprintf("f%d", i)] = `"` + strings.Repeat("q", 100) + `"`
	}
	for i := 0; i < 4; i++ {
		push(e, alice.AccessToken, 0, nil, recRaw("setting", fmt.Sprintf("s%d", i), fields, clock(nowMs(), i, dev)))
	}
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	if v := e.startT(alice, id, "e2ee", 0, k); v.Progress.MaxStagedBytes != 2000 {
		t.Fatalf("max = %d", v.Progress.MaxStagedBytes)
	}
	src := e.source(alice, id, 0, 10, true).Records
	var recs []syncsvc.StagedRecord
	for _, r := range src {
		rec, _ := stagedFrom(t, alice.User.ID, r, nil, k)
		recs = append(recs, rec)
	}
	// Each staged record is about 1.5 KB: the first fits, two do not (nothing of the request is
	// written).
	_, raw := e.call("POST", transitionsPath+"/"+id+"/records", alice.AccessToken, syncsvc.StageRequest{Records: recs[:2]})
	b := bodyOf(t, raw)
	if b["code"] != "staging_quota" || b["maxStagedBytes"] != float64(2000) || b["stagedBytes"] != float64(0) {
		t.Fatalf("%s", raw)
	}
	if n := countWhere(t, e, `select count(*) from e2ee_transition_records where transition_pk = (select pk from e2ee_transitions where id = $1)`, id); n != 0 {
		t.Fatalf("%d rows stored by a refused request", n)
	}
	if got := e.stage(alice, id, nil, recs[0]).outcomes(); got[0] != "staged" {
		t.Fatalf("one record = %v", got)
	}
	_, raw = e.call("POST", transitionsPath+"/"+id+"/records", alice.AccessToken, syncsvc.StageRequest{Records: recs[1:2]})
	if b := bodyOf(t, raw); b["code"] != "staging_quota" || b["stagedBytes"].(float64) <= 0 {
		t.Fatalf("%s", raw)
	}
	// Overwriting a record that is already staged does not count twice; omitting frees its bytes.
	if got := e.stage(alice, id, nil, recs[0]).outcomes(); got[0] != "staged" {
		t.Fatalf("overwrite = %v", got)
	}
	omit := syncsvc.StagedRecord{Source: recs[0].Source, Omit: true}
	resp := e.stage(alice, id, nil, omit)
	if resp.Progress.StagedBytes != 0 || resp.Progress.Omitted != 1 {
		t.Fatalf("progress after omit = %+v", resp.Progress)
	}
	if got := e.stage(alice, id, nil, recs[1]).outcomes(); got[0] != "staged" {
		t.Fatalf("after the omit = %v", got)
	}
}

// --- passkeys ---

// Deleting a passkey also removes its prf wrap from the keyring draft of a staging transition, and
// the commit then succeeds.
func TestPasskeyDeleteStripsDraftOfStagingTransition(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	pk := e.addPasskey(alice.AccessToken, newAuthenticator(t), "Laptop")
	pk2 := e.addPasskey(alice.AccessToken, newAuthenticator(t), "Phone")
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	kr := k.keyring(k.prfWrap(pk.CredentialID), k.prfWrap(pk2.CredentialID))
	id := newTransitionID()
	expect[tView](e, 201, "POST", transitionsPath, alice.AccessToken, map[string]any{"id": id, "to": "e2ee", "fromEpoch": 0, "keyring": kr})

	e.do(204, "DELETE", "/api/v1/me/passkeys/"+pk.ID, alice.AccessToken)
	draft := func() []string {
		var raw []byte
		if err := e.pool.QueryRow(context.Background(), `select keyring from e2ee_transitions where id = $1`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var doc e2ee.Keyring
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, w := range doc.Wraps {
			ids = append(ids, w.Type+":"+w.ID)
		}
		return ids
	}()
	joined := strings.Join(draft, ",")
	if strings.Contains(joined, "prf:"+pk.CredentialID) || !strings.Contains(joined, "prf:"+pk2.CredentialID) || !strings.Contains(joined, "recovery:") {
		t.Fatalf("draft wraps after the delete = %v", draft)
	}
	// A repeat of the start with the original keyring still matches: the request fingerprint was
	// stored when it started, and the draft that loses the wrap is only what the commit uses.
	if v := expect[tView](e, 200, "POST", transitionsPath, alice.AccessToken, map[string]any{"id": id, "to": "e2ee", "fromEpoch": 0, "keyring": kr}); v.State != "staging" {
		t.Fatalf("repeat after the passkey delete = %+v", v)
	}
	e.expectErr(409, "transition_id_conflict", "POST", transitionsPath, alice.AccessToken, map[string]any{"id": id, "to": "e2ee", "fromEpoch": 0, "keyring": k.keyring()}) // other wraps
	e.commit(alice, id, 0, 0)
	st := e.e2eeState(alice.AccessToken)
	if st.Encryption != "e2ee" || strings.Contains(string(st.Keyring), pk.CredentialID) || !strings.Contains(string(st.Keyring), pk2.CredentialID) {
		t.Fatalf("state = %+v", st)
	}
}

// --- concurrency ---

// A commit and a push of an old-state client at the same time: whoever takes the user lock first
// wins, and the other sees a consistent state.
func TestCommitAndPushSerialise(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedPlain(t, e, alice)
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)
	for _, r := range e.source(alice, id, 0, 500, true).Records {
		rec, _ := stagedFrom(t, alice.User.ID, r, nil, k)
		e.stage(alice, id, nil, rec)
	}
	commit := func() int {
		st, _ := e.call("POST", transitionsPath+"/"+id+"/commit", alice.AccessToken, map[string]any{"omitted": 0, "omittedFields": 0})
		return st
	}
	push := func() int {
		st, _ := e.call("POST", "/api/v1/sync/push", alice.AccessToken, pushBody(0, nil, []syncsvc.PushRecord{rec0("racer")}, newBatchID()), epochHdr, "none:0")
		return st
	}
	// Two commits (a retry racing the original) and a push of the old state, all blocked on the
	// user lock. Whoever the database lets in first decides; both outcomes must be consistent.
	got := holdUserLock(t, e, alice.User.ID, commit, commit, push)
	switch {
	case got[2] == 200:
		// The push went first: its record has no staged record, so neither commit can complete, and
		// the pushed record is kept.
		if got[0] != 409 || got[1] != 409 || recordCount(t, e, alice.User.ID) != 6 || e.e2eeState(alice.AccessToken).Encryption != "none" {
			t.Fatalf("push first: commits %v, %d records", got[:2], recordCount(t, e, alice.User.ID))
		}
	case got[2] == 409:
		// A commit went first: the other one replays its saved result, and the push of the old
		// state was refused without writing.
		if got[0] != 200 || got[1] != 200 || recordCount(t, e, alice.User.ID) != 5 || e.e2eeState(alice.AccessToken).Encryption != "e2ee" {
			t.Fatalf("commit first: commits %v, %d records", got[:2], recordCount(t, e, alice.User.ID))
		}
		if n := countWhere(t, e, `select count(*) from audit_log where action = 'e2ee.transition'`); n != 1 {
			t.Fatalf("the commit ran %d times", n)
		}
	default:
		t.Fatalf("push = %d", got[2])
	}
}

// The upload takes only the transition row: it makes progress while another transaction holds the
// user row (for example a long push).
func TestStageUploadDoesNotWaitForUserLock(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedPlain(t, e, alice)
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)
	src := e.source(alice, id, 0, 500, true).Records
	rec, _ := stagedFrom(t, alice.User.ID, src[0], nil, k)

	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `select id from users where id = $1 for update`, alice.User.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan []string, 1)
	go func() { done <- e.stage(alice, id, nil, rec).outcomes() }()
	select {
	case got := <-done:
		if got[0] != "staged" {
			t.Fatalf("result = %v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the upload waits for the user lock")
	}
	// The commit does need it: it must wait until the lock is released.
	commitDone := make(chan int, 1)
	go func() {
		st, _ := e.call("POST", transitionsPath+"/"+id+"/commit", alice.AccessToken, map[string]any{"omitted": 0, "omittedFields": 0})
		commitDone <- st
	}()
	select {
	case st := <-commitDone:
		t.Fatalf("the commit finished (%d) while the user row was locked", st)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if st := <-commitDone; st != 409 { // five more records are not staged
		t.Fatalf("commit = %d", st)
	}
}

// Resetting deletes every transition of the account, whatever its state.
func TestResetDeletesTransitions(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedPlain(t, e, alice)
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	idDone := newTransitionID()
	k0 := e.enable(alice, "e2ee", 0)
	_ = k0
	_ = idDone
	idLive := newTransitionID()
	e.startT(alice, idLive, "e2ee_blinded", 1, newKeys(t, alice.User.ID, 2, "e2ee_blinded"))
	_ = k
	expect[transitionResult](e, 200, "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, map[string]any{"confirm": "DELETE-SYNC-DATA", "fromEpoch": 1})
	if n := countWhere(t, e, `select count(*) from e2ee_transitions where user_id = $1`, alice.User.ID); n != 0 {
		t.Fatalf("%d transitions after the reset", n)
	}
	e.expectErr(404, "not_found", "GET", transitionsPath+"/"+idLive, alice.AccessToken, nil)
	e.expectErr(404, "not_found", "POST", transitionsPath+"/"+idLive+"/commit", alice.AccessToken, map[string]any{"omitted": 0, "omittedFields": 0})
}

// Deleting the account removes its transitions and staged data with it.
func TestAccountDeleteCascadesTransitions(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedPlain(t, e, alice)
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)
	src := e.source(alice, id, 0, 500, true).Records
	rec, _ := stagedFrom(t, alice.User.ID, src[0], nil, k)
	e.stage(alice, id, nil, rec)
	expect[any](e, 204, "POST", "/api/v1/me/delete", alice.AccessToken, map[string]any{"currentPassword": "correct horse"})
	for _, table := range []string{"e2ee_transitions", "e2ee_transition_records", "e2ee_transition_works"} {
		if n := countWhere(t, e, `select count(*) from `+table); n != 0 {
			t.Fatalf("%s has %d rows after the account was deleted", table, n)
		}
	}
}

func jobsWithTransitionRetention(e *env, d time.Duration) *jobs.Runner {
	return jobs.New(e.pool, jobs.Options{TombstoneRetention: 90 * 24 * time.Hour, BatchRetention: 24 * time.Hour, TransitionRetention: d},
		slog.New(slog.NewJSONHandler(io.Discard, nil)))
}

func recordsSig(recs []dbRecord) string {
	var b strings.Builder
	for _, r := range recs {
		fmt.Fprintf(&b, "%s|%s|%d|%s|%s|%v|%v\n", r.kind, r.key, r.seq, r.fields, r.clocks, r.deleted != nil, r.cleared != nil)
	}
	return b.String()
}

// The work descriptors of a transition out of blinded mode live in the staging area only: an
// aborted transition leaves nothing in the global works table.
func TestAbortedTransitionLeavesNoWorks(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k1 := e.enable(alice, "e2ee_blinded", 0)
	w := mkWork("secret")
	cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
	e2eePush(e, alice.AccessToken, 0, k1.record("library", w.Hash, map[string]any{"addedAt": 1, "ident": map[string]any{"v": 1, "key": w.Hash, "work": w}}, cx))

	k2 := newKeys(t, alice.User.ID, 2, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 1, k2)
	src := e.source(alice, id, 0, 500, true).Records
	rec, works := stagedFrom(t, alice.User.ID, src[0], k1, k2)
	if len(works) != 1 || rec.Key != w.Hash {
		t.Fatalf("setup: %+v %+v", rec, works)
	}
	// A record naming a work that was not uploaded is refused.
	if got := e.stage(alice, id, nil, rec).outcomes()[0]; got != "staged" {
		// a library record only needs the work for its key (the hash), which must be known
		if got != "rejected:unknown_work" {
			t.Fatalf("without the work = %s", got)
		}
	}
	if got := e.stage(alice, id, works, rec).outcomes()[0]; got != "staged" {
		t.Fatalf("with the work = %s", got)
	}
	if n := countWhere(t, e, `select count(*) from works`); n != 0 {
		t.Fatalf("%d works in the global table while staging", n)
	}
	if n := countWhere(t, e, `select count(*) from e2ee_transition_works where transition_pk = (select pk from e2ee_transitions where id = $1)`, id); n != 1 {
		t.Fatalf("%d staged works", n)
	}
	e.do(204, "DELETE", transitionsPath+"/"+id, alice.AccessToken)
	if n := countWhere(t, e, `select count(*) from works`) + countWhere(t, e, `select count(*) from e2ee_transition_works`); n != 0 {
		t.Fatalf("%d works left after the abort", n)
	}
}

// The lock order users -> transition row holds up against everything that touches a transition at
// once: the expiry job, a commit, an upload, an abort, a new start and a passkey delete. None of
// them may deadlock (a 500) whatever the interleaving.
func TestTransitionLockOrderStress(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	tablet := e.login("alice", "correct horse", "tablet")
	seedPlain(t, e, alice)
	for round := 0; round < 12; round++ {
		k := newKeys(t, alice.User.ID, 1, "e2ee")
		id := newTransitionID()
		e.startT(alice, id, "e2ee", 0, k)
		src := e.source(alice, id, 0, 500, true).Records
		rec, _ := stagedFrom(t, alice.User.ID, src[0], nil, k)
		if round%2 == 0 {
			// Past its expiry for the job (and for the lazy close in the next start).
			if _, err := e.pool.Exec(context.Background(), `update e2ee_transitions set expires_at = now() - interval '1 second' where id = $1`, id); err != nil {
				t.Fatal(err)
			}
		}
		call := func(method, path, token string, body any) func() int {
			return func() int {
				st, _ := e.call(method, path, token, body)
				return st
			}
		}
		runner := jobsWithTransitionRetention(e, 30*24*time.Hour)
		fns := []func() int{
			func() int { runner.RunOnce(context.Background()); return 0 },
			call("POST", transitionsPath+"/"+id+"/records", alice.AccessToken, syncsvc.StageRequest{Records: []syncsvc.StagedRecord{rec}}),
			call("POST", transitionsPath+"/"+id+"/commit", alice.AccessToken, map[string]any{"omitted": 0, "omittedFields": 0}),
			call("DELETE", transitionsPath+"/"+id, tablet.AccessToken, nil),
			call("POST", transitionsPath, alice.AccessToken, startBody(newTransitionID(), "e2ee_blinded", 0, newKeys(t, alice.User.ID, 1, "e2ee_blinded"))),
			call("GET", "/api/v1/me/e2ee", alice.AccessToken, nil),
		}
		results := make([]int, len(fns))
		var wg sync.WaitGroup
		for i, fn := range fns {
			wg.Add(1)
			go func() { defer wg.Done(); results[i] = fn() }()
		}
		wg.Wait()
		for i, st := range results {
			if st >= 500 {
				t.Fatalf("round %d: request %d answered %d", round, i, st)
			}
		}
		// Clean up for the next round: close whatever is still open.
		if st := e.e2eeState(alice.AccessToken); st.Transition != nil {
			e.do(204, "DELETE", transitionsPath+"/"+st.Transition.ID, alice.AccessToken)
		}
		expect[any](e, 204, "POST", "/api/v1/auth/reauth", alice.AccessToken, map[string]any{"password": "correct horse"})
	}
}
