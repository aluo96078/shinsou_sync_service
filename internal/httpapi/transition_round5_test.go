package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/settings"
	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

func goStatus(wg *sync.WaitGroup, out *int, f func() int) {
	wg.Add(1)
	go func() { defer wg.Done(); *out = f() }()
}

func resetBody(fromEpoch int) map[string]any {
	return map[string]any{"confirm": "DELETE-SYNC-DATA", "fromEpoch": fromEpoch}
}

// --- A: the reset contract ---

func TestResetFromEpochAndReplay(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	tablet := e.login("alice", "correct horse", "tablet")
	k := e.enable(alice, "e2ee", 0)
	e2eePush(e, alice.AccessToken, 0, k.record("setting", "a", map[string]any{"value": 1}, clock(nowMs(), 0, "d")))
	if st := e.e2eeState(alice.AccessToken); st.LastResetEpoch != 0 {
		t.Fatalf("lastResetEpoch before any reset = %d", st.LastResetEpoch)
	}
	sub, _, err := websocket.Dial(context.Background(), wsURL(e, "/api/v1/sync/stream"), &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + tablet.AccessToken}}})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.CloseNow()
	readSeq(t, context.Background(), sub)

	// fromEpoch is required, and a wrong one deletes nothing.
	e.expectErr(422, "validation_failed", "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, map[string]any{"confirm": "DELETE-SYNC-DATA"})
	e.expectErr(422, "validation_failed", "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, resetBody(-1))
	_, raw := e.call("POST", "/api/v1/me/e2ee/reset", alice.AccessToken, resetBody(7))
	if b := bodyOf(t, raw); b["code"] != "epoch_conflict" || b["epoch"] != float64(1) {
		t.Fatalf("%s", raw)
	}
	if recordCount(t, e, alice.User.ID) != 1 {
		t.Fatal("a refused reset deleted data")
	}

	r1 := expect[transitionResult](e, 200, "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, resetBody(1))
	if r1.Encryption != "none" || r1.Epoch != 2 || r1.LastResetEpoch != 2 || r1.Seq != userSeq(t, e, alice.User.ID) {
		t.Fatalf("reset = %+v", r1)
	}
	st := e.e2eeState(alice.AccessToken)
	if st.LastResetEpoch != 2 || st.Epoch != 2 {
		t.Fatalf("state = %+v", st)
	}
	// The event says it was a reset; the 410 body carries the reset epoch.
	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		seen[readSeq(t, context.Background(), sub)] = true
	}
	if !seen[`{"event":"e2ee_transition","epoch":2,"reset":true}`] {
		t.Fatalf("stream = %v", seen)
	}
	_, raw = e.call("GET", "/api/v1/sync/changes?since=1", tablet.AccessToken, nil, e2eeHdr, "1")
	if b := bodyOf(t, raw); b["code"] != "resync_required" || b["epoch"] != float64(2) || b["lastResetEpoch"] != float64(2) {
		t.Fatalf("410 body = %s", raw)
	}

	// The response was lost: the same request again is answered with the saved result, even after
	// the confirmation expired, and deletes nothing.
	e.expireReauth(alice.User.ID)
	r2 := expect[transitionResult](e, 200, "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, resetBody(1))
	if r2 != r1 {
		t.Fatalf("repeat = %+v, want %+v", r2, r1)
	}
	if st := e.e2eeState(alice.AccessToken); st.Epoch != 2 {
		t.Fatalf("a repeated reset moved the epoch: %+v", st)
	}

	// Another device sets the account up again and uploads data; the repeat is now stale: 409, and
	// the new data is untouched.
	expect[any](e, 204, "POST", "/api/v1/auth/reauth", tablet.AccessToken, map[string]any{"password": "correct horse"})
	k2 := e.enable(tablet, "e2ee", 2)
	e2eePush(e, tablet.AccessToken, 0, k2.record("setting", "fresh", map[string]any{"value": 2}, clock(nowMs(), 1, "d")))
	expect[any](e, 204, "POST", "/api/v1/auth/reauth", alice.AccessToken, map[string]any{"password": "correct horse"})
	_, raw = e.call("POST", "/api/v1/me/e2ee/reset", alice.AccessToken, resetBody(1))
	if b := bodyOf(t, raw); b["code"] != "epoch_conflict" || b["epoch"] != float64(3) {
		t.Fatalf("stale repeat = %s", raw)
	}
	st = e.e2eeState(alice.AccessToken)
	if st.Epoch != 3 || st.Encryption != "e2ee" || st.LastResetEpoch != 2 || recordCount(t, e, alice.User.ID) != 1 {
		t.Fatalf("the new data was touched: %+v, %d records", st, recordCount(t, e, alice.User.ID))
	}
	// A commit result carries lastResetEpoch too.
	id := newTransitionID()
	k3 := newKeys(t, alice.User.ID, 4, "e2ee")
	e.startT(alice, id, "e2ee", 3, k3)
	e.stage(alice, id, nil, mustStage(t, e, alice, id, k2, k3)...)
	if res := e.commit(alice, id, 0, 0); res.LastResetEpoch != 2 || res.Epoch != 4 {
		t.Fatalf("commit = %+v", res)
	}
	// A second reset after the epoch moved works from the new epoch and moves lastResetEpoch.
	expect[any](e, 204, "POST", "/api/v1/auth/reauth", alice.AccessToken, map[string]any{"password": "correct horse"})
	if r3 := expect[transitionResult](e, 200, "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, resetBody(4)); r3.LastResetEpoch != 5 || r3.Epoch != 5 {
		t.Fatalf("second reset = %+v", r3)
	}
}

// mustStage converts the pending source of a transition with real envelopes.
func mustStage(t *testing.T, e *env, s session, id string, from, to *keys) []syncsvc.StagedRecord {
	t.Helper()
	var out []syncsvc.StagedRecord
	for _, r := range e.source(s, id, 0, 500, true).Records {
		rec, _ := stagedFrom(t, s.User.ID, r, from, to)
		out = append(out, rec)
	}
	return out
}

// A reset that deleted a staging transition leaves its client with 404s, while sync answers 409
// setup-required on an instance that requires encryption; a new setup from the empty source works.
func TestResetDuringStagingOnRequiredInstance(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedPlain(t, e, alice)
	mustAdminPatch(e, 200, map[string]any{"e2ee": "required", "confirm": true})
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)
	e.stage(alice, id, nil, mustStage(t, e, alice, id, nil, k)[:2]...)

	expect[transitionResult](e, 200, "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, resetBody(0))
	e.expectErr(404, "not_found", "GET", transitionsPath+"/"+id+"/source", alice.AccessToken, nil)
	e.expectErr(404, "not_found", "POST", transitionsPath+"/"+id+"/records", alice.AccessToken, syncsvc.StageRequest{})
	e.expectErr(404, "not_found", "POST", transitionsPath+"/"+id+"/commit", alice.AccessToken, map[string]any{"omitted": 0, "omittedFields": 0})
	e.expectErr(404, "not_found", "GET", transitionsPath+"/"+id, alice.AccessToken, nil)
	e.expectErr(409, "e2ee_setup_required", "GET", "/api/v1/sync/changes?since=0", alice.AccessToken, nil, e2eeHdr, "1")
	e.expectErr(409, "e2ee_setup_required", "POST", "/api/v1/sync/push", alice.AccessToken, pushBody(0, nil, nil, newBatchID()), e2eeHdr, "1")

	// A new setup starts from the empty source.
	k2 := newKeys(t, alice.User.ID, 2, "e2ee_blinded")
	id2 := newTransitionID()
	e.startT(alice, id2, "e2ee_blinded", 1, k2)
	if src := e.source(alice, id2, 0, 500, true); len(src.Records) != 0 {
		t.Fatalf("source after the reset = %d records", len(src.Records))
	}
	e.commit(alice, id2, 0, 0)
	if st := e.e2eeState(alice.AccessToken); st.Encryption != "e2ee_blinded" || st.Epoch != 2 || st.LastResetEpoch != 1 {
		t.Fatalf("state = %+v", st)
	}
}

// --- B2: pushes across an epoch switch ---

func TestPushNeedsStateHeaderOnceTheEpochMoved(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)

	// Epoch 0 (never switched): the header stays optional, old clients keep working.
	push(e, alice.AccessToken, 0, nil, rec("setting", "a", "value", 1, cx))

	k := e.enable(alice, "e2ee", 0)
	e2eePush(e, alice.AccessToken, 0, k.record("setting", "b", map[string]any{"value": 2}, clock(nowMs(), 1, "d")))
	// An old client that does not send the header is refused, before its body is read.
	old := pushBody(0, nil, []syncsvc.PushRecord{rec("setting", "x", "value", 1, cx)}, newBatchID())
	_, raw := e.call("POST", "/api/v1/sync/push", alice.AccessToken, old, e2eeHdr, "1")
	if b := bodyOf(t, raw); b["code"] != "e2ee_state_mismatch" || b["encryption"] != "e2ee" || b["epoch"] != float64(1) {
		t.Fatalf("%s", raw)
	}

	// Back to none (epoch 2): an old client that still sends envelopes of epoch 1, or plaintext, with
	// since=0 and no header, must not be merged into the plaintext account.
	e.transition(alice, "none", 1, k)
	before := dbRecords(t, e, alice.User.ID)
	stale := k.record("setting", "b", map[string]any{"value": 99}, clock(nowMs()+5000, 0, "old"))
	for _, hdr := range [][]string{nil, {e2eeHdr, "1"}} {
		st, raw := e.call("POST", "/api/v1/sync/push", alice.AccessToken, pushBody(0, nil, []syncsvc.PushRecord{stale}, newBatchID()), hdr...)
		if b := bodyOf(t, raw); st != 409 || b["code"] != "e2ee_state_mismatch" || b["encryption"] != "none" || b["epoch"] != float64(2) {
			t.Fatalf("old client with %v: %d %s", hdr, st, raw)
		}
	}
	if recordsSig(dbRecords(t, e, alice.User.ID)) != recordsSig(before) {
		t.Fatal("an old-epoch push changed the account")
	}
	// A client that knows the state pushes normally, and the full re-pull needs no header.
	expect[syncsvc.PushResponse](e, 200, "POST", "/api/v1/sync/push", alice.AccessToken,
		pushBody(0, nil, []syncsvc.PushRecord{rec("setting", "c", "value", 3, cx)}, newBatchID()), epochHdr, "none:2")
	expect[syncsvc.ChangesResponse](e, 200, "GET", "/api/v1/sync/changes?since=0", alice.AccessToken, nil)
}

// --- B1: staged works are counted and bounded ---

func TestStagedWorksCountTowardTheQuota(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.E2EEStagingMaxBytes = 3000 })
	alice := e.register("alice")
	k1 := e.enable(alice, "e2ee_blinded", 0)
	cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
	w := mkWork("kept")
	e2eePush(e, alice.AccessToken, 0, k1.record("library", w.Hash, map[string]any{"addedAt": 1, "ident": map[string]any{"v": 1, "key": w.Hash, "work": w}}, cx))

	k2 := newKeys(t, alice.User.ID, 2, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 1, k2)
	src := e.source(alice, id, 0, 10, true).Records
	rec, works := stagedFrom(t, alice.User.ID, src[0], k1, k2)

	resp := e.stage(alice, id, works, rec)
	withWork := resp.Progress.StagedBytes
	descr, _ := json.Marshal(works[0])
	if withWork <= int64(len(descr)) {
		t.Fatalf("stagedBytes = %d, descriptor alone is %d", withWork, len(descr))
	}
	// Overwriting the same descriptor adds nothing.
	if again := e.stage(alice, id, works, rec); again.Progress.StagedBytes != withWork {
		t.Fatalf("overwrite changed the bytes: %d -> %d", withWork, again.Progress.StagedBytes)
	}
	// Works alone can fill it: bigger descriptors are refused with 413 and nothing is stored.
	var many []syncsvc.Work
	for i := 0; i < 20; i++ {
		x := mkWork(fmt.Sprintf("filler-%d", i))
		x.Title = strings.Repeat("t", 200)
		many = append(many, x)
	}
	_, raw := e.call("POST", transitionsPath+"/"+id+"/records", alice.AccessToken, syncsvc.StageRequest{Works: many})
	if b := bodyOf(t, raw); b["code"] != "staging_quota" || b["stagedBytes"] != float64(withWork) {
		t.Fatalf("%s", raw)
	}
	if n := countWhere(t, e, `select count(*) from e2ee_transition_works`); n != 1 {
		t.Fatalf("%d works stored by a refused request", n)
	}
	// A small unreferenced one fits; the commit only writes the referenced work.
	extra := mkWork("unused")
	e.stage(alice, id, []syncsvc.Work{extra})
	if _, err := e.pool.Exec(context.Background(), `delete from works`); err != nil {
		t.Fatal(err)
	}
	e.commit(alice, id, 0, 0)
	if n := countWhere(t, e, `select count(*) from works`); n != 1 {
		t.Fatalf("%d works after the commit, want only the referenced one", n)
	}
	if n := countWhere(t, e, `select count(*) from works where hash = $1`, extra.Hash); n != 0 {
		t.Fatal("an unreferenced staged work reached the works table")
	}
}

func TestStagedWorksCountIsCapped(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k1 := e.enable(alice, "e2ee_blinded", 0)
	k2 := newKeys(t, alice.User.ID, 2, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 1, k2)
	_ = k1
	// 100000 descriptors already staged (inserted directly: the point is the cap, not the upload).
	if _, err := e.pool.Exec(context.Background(), `insert into e2ee_transition_works (transition_pk, hash, descriptor, bytes)
		select (select pk from e2ee_transitions where id = $1), encode(sha256(i::text::bytea), 'hex'), '{}', 2 from generate_series(1, 100000) i`, id); err != nil {
		t.Fatal(err)
	}
	_, raw := e.call("POST", transitionsPath+"/"+id+"/records", alice.AccessToken, syncsvc.StageRequest{Works: []syncsvc.Work{mkWork("one-more")}})
	if b := bodyOf(t, raw); b["code"] != "staging_quota" {
		t.Fatalf("%s", raw)
	}
}

// --- B4: the source page is one snapshot ---

func TestTransitionSourceIsOneSnapshot(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedPlain(t, e, alice)
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)

	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	// The source request takes its snapshot, then waits for the records table. Meanwhile a commit's
	// worth of changes lands: the transition closes, the epoch moves and the records are replaced.
	if _, err := tx.Exec(ctx, `lock table sync_records in access exclusive mode`); err != nil {
		t.Fatal(err)
	}
	var (
		wg     sync.WaitGroup
		status int
		page   tSource
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		st, raw := e.call("GET", transitionsPath+"/"+id+"/source?pending=false", alice.AccessToken, nil)
		status = st
		_ = json.Unmarshal(raw, &page)
	}()
	waitForLockWaiters(t, e, 1)
	for _, q := range []struct {
		sql string
		arg any
	}{
		{`delete from sync_records where user_id = $1`, alice.User.ID},
		{`update e2ee_transitions set state = 'committed', closed_at = now(), result = '{}' where id = $1`, id},
		{`update users set encryption = 'e2ee', sync_epoch = 1 where id = $1`, alice.User.ID},
	} {
		if _, err := tx.Exec(ctx, q.sql, q.arg); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if status != 200 || len(page.Records) != 5 {
		t.Fatalf("the page of a snapshot taken before the commit: %d, %d records", status, len(page.Records))
	}
	// A page asked for after it sees the closed transition.
	e.expectErr(409, "transition_closed", "GET", transitionsPath+"/"+id+"/source", alice.AccessToken, nil)
}

// --- B5: sessions that ended while a request waited ---

func TestTransitionWritesRecheckTheSessionUnderLock(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedPlain(t, e, alice)
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)
	src := e.source(alice, id, 0, 500, true).Records
	rec, _ := stagedFrom(t, alice.User.ID, src[0], nil, k)

	// A transaction holds the device row, revokes it and commits while the request waits.
	revokedWhileWaiting := func(call func() int) int {
		ctx := context.Background()
		tx, err := e.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, `select id from devices where id = $1 for update`, alice.Device.ID); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var st int
		goStatus(&wg, &st, call)
		waitForLockWaiters(t, e, 1)
		if _, err := tx.Exec(ctx, `update devices set revoked_at = now() where id = $1`, alice.Device.ID); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		if _, err := e.pool.Exec(ctx, `update devices set revoked_at = null where id = $1`, alice.Device.ID); err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := revokedWhileWaiting(func() int {
		s, _ := e.call("POST", transitionsPath+"/"+id+"/records", alice.AccessToken, syncsvc.StageRequest{Records: []syncsvc.StagedRecord{rec}})
		return s
	}); st != 401 {
		t.Fatalf("upload by a revoked session = %d", st)
	}
	if n := countWhere(t, e, `select count(*) from e2ee_transition_records`); n != 0 {
		t.Fatalf("%d staged rows written by a revoked session", n)
	}
	if st := revokedWhileWaiting(func() int {
		s, _ := e.call("POST", transitionsPath+"/"+id+"/commit", alice.AccessToken, map[string]any{"omitted": 0, "omittedFields": 0})
		return s
	}); st != 401 {
		t.Fatalf("commit by a revoked session = %d", st)
	}
	if st := revokedWhileWaiting(func() int {
		s, _ := e.call("POST", transitionsPath, alice.AccessToken, startBody(newTransitionID(), "e2ee_blinded", 0, newKeys(t, alice.User.ID, 1, "e2ee_blinded")))
		return s
	}); st != 401 {
		t.Fatalf("start by a revoked session = %d", st)
	}
	if st := e.e2eeState(alice.AccessToken); st.Encryption != "none" || st.Transition == nil || st.Transition.ID != id {
		t.Fatalf("state = %+v", st)
	}
}

// --- B7: the expiry cleanup stays within its own transition ---

func TestExpiryCleanupDoesNotTouchAnotherAccountsTransition(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.register("alice"), e.register("bob")
	for _, s := range []session{alice, bob} {
		seedPlain(t, e, s)
	}
	id := newTransitionID() // the same client-side id, in two accounts
	for _, s := range []session{alice, bob} {
		k := newKeys(t, s.User.ID, 1, "e2ee")
		e.startT(s, id, "e2ee", 0, k)
		e.stage(s, id, nil, mustStage(t, e, s, id, nil, k)...)
	}
	if _, err := e.pool.Exec(context.Background(), `update e2ee_transitions set expires_at = now() - interval '1 minute' where user_id = $1`, alice.User.ID); err != nil {
		t.Fatal(err)
	}
	jobsWithTransitionRetention(e, 30*24*time.Hour).RunOnce(context.Background())
	count := func(user string) int {
		return countWhere(t, e, `select count(*) from e2ee_transition_records r join e2ee_transitions t on t.pk = r.transition_pk where t.user_id = $1`, user)
	}
	if count(alice.User.ID) != 0 || count(bob.User.ID) != 5 {
		t.Fatalf("staged rows: alice %d, bob %d", count(alice.User.ID), count(bob.User.ID))
	}
	if v := e.getT(bob, id); v.State != "staging" || v.Progress.Staged != 5 {
		t.Fatalf("bob's transition = %+v", v)
	}
}

// --- B8: waiting for a lock across the deadline ---

func TestUploadThatWaitsPastTheDeadlineIsRefused(t *testing.T) {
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
	if _, err := tx.Exec(ctx, `select pk from e2ee_transitions where id = $1 for update`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `update e2ee_transitions set expires_at = clock_timestamp() + interval '700 milliseconds' where id = $1`, id); err != nil {
		t.Fatal(err)
	}
	var (
		wg sync.WaitGroup
		st int
	)
	var raw []byte
	wg.Add(1)
	go func() {
		defer wg.Done()
		st, raw = e.call("POST", transitionsPath+"/"+id+"/records", alice.AccessToken, syncsvc.StageRequest{Records: []syncsvc.StagedRecord{rec}})
	}()
	waitForLockWaiters(t, e, 1)
	time.Sleep(1100 * time.Millisecond) // the deadline passes while the request waits
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if b := bodyOf(t, raw); st != 409 || b["code"] != "transition_closed" || b["state"] != "expired" {
		t.Fatalf("%d %s", st, raw)
	}
	if n := countWhere(t, e, `select count(*) from e2ee_transition_records`); n != 0 {
		t.Fatalf("%d rows written after the deadline", n)
	}
}

// Aborting a transition that is past its deadline ends it as expired, the state GET shows for it.
func TestAbortOfAnOverdueTransitionEndsAsExpired(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, newKeys(t, alice.User.ID, 1, "e2ee"))
	if _, err := e.pool.Exec(context.Background(), `update e2ee_transitions set expires_at = now() - interval '1 second' where id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if v := e.getT(alice, id); v.State != "expired" {
		t.Fatalf("overdue = %+v", v)
	}
	e.do(204, "DELETE", transitionsPath+"/"+id, alice.AccessToken)
	var state string
	if err := e.pool.QueryRow(context.Background(), `select state from e2ee_transitions where id = $1`, id).Scan(&state); err != nil || state != "expired" {
		t.Fatalf("stored state = %q, %v", state, err)
	}
	if v := e.getT(alice, id); v.State != "expired" || v.ClosedAt == nil {
		t.Fatalf("after the abort = %+v", v)
	}
	// An abort in time is still aborted.
	id2 := newTransitionID()
	e.startT(alice, id2, "e2ee", 0, newKeys(t, alice.User.ID, 1, "e2ee"))
	e.do(204, "DELETE", transitionsPath+"/"+id2, alice.AccessToken)
	if v := e.getT(alice, id2); v.State != "aborted" {
		t.Fatalf("in-time abort = %+v", v)
	}
}

// --- B10: the keyring's size is the canonical encoding's ---

func TestKeyringSizeIsTheCanonicalEncodings(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	kr := k.keyring()
	label := strings.Repeat("<&>", 21)
	kr.Wraps[0].Label = label // the standard encoder writes 6 bytes per character
	compact, _ := json.Marshal(kr)
	// Whitespace padding beyond 16 KiB is not content: the limit is on the canonical encoding.
	padded := strings.Replace(string(compact), "{", "{"+strings.Repeat(" ", 18*1024), 1)
	if len(padded) <= 16*1024 {
		t.Fatal("setup: not padded")
	}
	id := newTransitionID()
	body := []byte(`{"id":"` + id + `","to":"e2ee","fromEpoch":0,"keyring":` + padded + `}`)
	if st, raw := e.call("POST", transitionsPath, alice.AccessToken, body); st != 201 {
		t.Fatalf("padded keyring: %d %s", st, raw)
	}
	// Far beyond the request guard it is refused.
	huge := strings.Replace(string(compact), "{", "{"+strings.Repeat(" ", 40*1024), 1)
	e.expectErr(413, "payload_too_large", "POST", transitionsPath, alice.AccessToken,
		[]byte(`{"id":"`+newTransitionID()+`","to":"e2ee_blinded","fromEpoch":0,"keyring":`+huge+`}`))
	e.expectErr(409, "transition_in_progress", "POST", transitionsPath, alice.AccessToken,
		[]byte(`{"id":"`+newTransitionID()+`","to":"e2ee","fromEpoch":0,"keyring":`+string(compact)+`}`))

	// The commit stores the same document the start validated: the characters stay one byte each
	// through the draft's jsonb and into the account's keyring.
	e.commit(alice, id, 0, 0)
	stored := e.e2eeState(alice.AccessToken)
	var doc struct {
		Wraps []struct {
			Label string `json:"label"`
		} `json:"wraps"`
	}
	if err := json.Unmarshal(stored.Keyring, &doc); err != nil || doc.Wraps[0].Label != label {
		t.Fatalf("label after the round trip: %q (%v)", doc.Wraps[0].Label, err)
	}
	var body2 string
	if err := e.pool.QueryRow(context.Background(), `select body::text from user_keyrings where user_id = $1`, alice.User.ID).Scan(&body2); err != nil || strings.Contains(body2, `\u003c`) {
		t.Fatalf("stored keyring is HTML-escaped: %v %s", err, body2)
	}
}

// --- B11: policy changes and transitions share a lock ---

func TestPolicyChangeWaitsForTransitionsAndCommitReadsTheDatabase(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, k)

	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	// An administrator's change is in flight: it holds the policy lock and has written the setting,
	// but it has not committed, so the in-memory policy is still the old one.
	if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, settings.E2EEPolicyLockKey); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `insert into instance_settings (key, value) values ('e2ee', '"disabled"') on conflict (key) do update set value = excluded.value`); err != nil {
		t.Fatal(err)
	}
	var (
		wg sync.WaitGroup
		st int
	)
	var raw []byte
	wg.Add(1)
	go func() {
		defer wg.Done()
		st, raw = e.call("POST", transitionsPath+"/"+id+"/commit", alice.AccessToken, map[string]any{"omitted": 0, "omittedFields": 0})
	}()
	waitForLockWaiters(t, e, 1)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	// The commit waited for the change and then judged by it, although the in-memory copy of the
	// settings was never refreshed.
	if b := bodyOf(t, raw); st != 403 || b["code"] != "e2ee_policy" {
		t.Fatalf("%d %s", st, raw)
	}
	if st := e.e2eeState(alice.AccessToken); st.Encryption != "none" {
		t.Fatalf("state = %+v", st)
	}
}

// --- 13: one JSON value per body ---

func TestBodyMustBeOneJSONValue(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	id := newTransitionID()
	e.startT(alice, id, "e2ee", 0, newKeys(t, alice.User.ID, 1, "e2ee"))
	for name, body := range map[string]string{
		"two values":   `{"omitted":0,"omittedFields":0}{"omitted":0,"omittedFields":0}`,
		"garbage":      `{"omitted":0,"omittedFields":0} x`,
		"second array": `{"omitted":0,"omittedFields":0}[]`,
	} {
		_, raw := e.call("POST", transitionsPath+"/"+id+"/commit", alice.AccessToken, []byte(body))
		if b := bodyOf(t, raw); b["code"] != "bad_request" {
			t.Errorf("%s: %s", name, raw)
		}
	}
	// Whitespace after the value is fine, and a malformed body is the same 400.
	expect[transitionResult](e, 200, "POST", transitionsPath+"/"+id+"/commit", alice.AccessToken, []byte("{\"omitted\":0,\"omittedFields\":0}\n  \n"))
}
