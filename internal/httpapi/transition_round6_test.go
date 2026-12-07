package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/lww"
	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

// --- 1: numbers are measured as jsonb stores them ---

func TestNumberLiteralsAreSizedAsJSONBStoresThem(t *testing.T) {
	e := newEnv(t)
	for _, lit := range []string{"1e300", "1.5e3", "1E+5", "-2.5e-7", "0.000001", "123456789012345678901234567890", "1e-324",
		"12.50e1", "5e0", "-1e2", "1.0e1", "100e-2", "0.5E-3", "9007199254740993", "1e308", "-0e-398", "-0", "0e999", "0.00e2", "-0.0", "1.0e1", "100", "0.0100", "12e-3"} {
		var got string
		if err := e.pool.QueryRow(context.Background(), `select ($1::text)::jsonb::text`, lit).Scan(&got); err != nil {
			t.Fatal(err)
		}
		txt, ok := lww.NumericText(lit)
		if !ok || txt != got {
			t.Errorf("%s: computed %q (ok %v), PostgreSQL prints %q", lit, txt, ok, got)
		}
	}
}

func TestNumberExpansionCannotBypassTheSizeLimits(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	dev := alice.Device.SyncDeviceID
	cx := clock(nowMs(), 0, dev)
	raw := func(v string) syncsvc.PushRecord {
		r := rec("setting", "n", "value", 1, cx)
		r.Fields["value"] = json.RawMessage(v)
		return r
	}
	// 7 bytes on the wire, 20001 digits in jsonb (or an overflow error of the database): refused.
	for _, v := range []string{`1e20000`, `1e-20000`, `[1e500]`, `{"a":1e999999999}`} {
		if got := push(e, alice.AccessToken, 0, nil, raw(v)).Results[0].Result; got != "rejected:invalid_record" {
			t.Errorf("%s: %s", v, got)
		}
	}
	// 3000 * 1e300 is 21 KB on the wire... too small to matter, but 300 chars each in jsonb: over the
	// 16 KiB limit once expanded, although the request text is only about 15 KB.
	nums := strings.TrimSuffix(strings.Repeat("1e300,", 2800), ",")
	if got := push(e, alice.AccessToken, 0, nil, raw("["+nums+"]")).Results[0].Result; got != "rejected:invalid_record" {
		t.Errorf("expanded size not counted: %s", got)
	}
	// A reasonable number is fine and comes back as stored.
	r := push(e, alice.AccessToken, 0, nil, raw(`[1e300, 2.5e-5]`))
	if r.Results[0].Result != "applied" {
		t.Fatalf("%+v", r.Results[0])
	}
	var stored string
	if err := e.pool.QueryRow(context.Background(), `select length(fields::text) from sync_records where key = 'n'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
}

// Leaving encryption, a staged number is measured as jsonb stores it.
func TestStagedNumbersUseTheExpandedSize(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := e.enable(alice, "e2ee", 0)
	e2eePush(e, alice.AccessToken, 0, k.record("setting", "n", map[string]any{"value": 1}, clock(nowMs(), 0, "d")))
	id := newTransitionID()
	e.startT(alice, id, "none", 1, nil)
	src := e.source(alice, id, 0, 10, true).Records[0]
	rec, _ := stagedFrom(t, alice.User.ID, src, k, nil)
	nums := strings.TrimSuffix(strings.Repeat("1e300,", 60), ",")
	rec.Fields["value"] = json.RawMessage("[" + nums + "]")
	if got := e.stage(alice, id, nil, rec).outcomes()[0]; got != "rejected:too_large" {
		t.Fatalf("expanded numbers = %s", got)
	}
	rec.Fields["value"] = json.RawMessage(`1e20000`)
	if got := e.stage(alice, id, nil, rec).outcomes()[0]; got != "rejected:invalid_record" {
		t.Fatalf("1e20000 = %s", got)
	}
}

// --- 2: the push session is checked under the lock ---

func TestPushRecheckesTheSessionUnderTheUserLock(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
	req := pushBody(0, nil, []syncsvc.PushRecord{rec("setting", "a", "value", 1, cx)}, newBatchID())
	got := holdUserLockDuring(t, e, alice.User.ID, func(ctx context.Context, tx pgx.Tx) {
		if _, err := tx.Exec(ctx, `update devices set revoked_at = now() where id = $1`, alice.Device.ID); err != nil {
			t.Fatal(err)
		}
	}, func() int {
		st, _ := e.call("POST", "/api/v1/sync/push", alice.AccessToken, req)
		return st
	})
	if got[0] != 401 {
		t.Fatalf("push of a session revoked while it waited = %d, want 401", got[0])
	}
	if n := recordCount(t, e, alice.User.ID); n != 0 {
		t.Fatalf("%d records written by a revoked session", n)
	}
}

// --- 4: stale resets ---

func TestStaleResetIsConflictNotReauth(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := e.enable(alice, "e2ee", 0)
	e2eePush(e, alice.AccessToken, 0, k.record("setting", "a", map[string]any{"value": 1}, clock(nowMs(), 0, "d")))
	r1 := expect[transitionResult](e, 200, "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, resetBody(1))

	// The confirmation of the first call has expired. A repeat is 200 and a stale request 409, not 403.
	e.expireReauth(alice.User.ID)
	if r2 := expect[transitionResult](e, 200, "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, resetBody(1)); r2 != r1 {
		t.Fatalf("repeat = %+v", r2)
	}
	e.expectErr(409, "epoch_conflict", "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, resetBody(0))
	e.expectErr(409, "epoch_conflict", "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, resetBody(5))

	// The same epoch (none) is refilled with plaintext data: the repeat still deletes nothing.
	hdr := epochHdr
	expect[syncsvc.PushResponse](e, 200, "POST", "/api/v1/sync/push", alice.AccessToken,
		pushBody(0, nil, []syncsvc.PushRecord{rec("setting", "refill", "value", 2, clock(nowMs(), 1, "d"))}, newBatchID()), hdr, "none:2")
	if r3 := expect[transitionResult](e, 200, "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, resetBody(1)); r3 != r1 {
		t.Fatalf("repeat after a refill = %+v", r3)
	}
	if recordCount(t, e, alice.User.ID) != 1 {
		t.Fatal("the repeat deleted the refilled data")
	}
	// A new reset (the epoch is the one the caller sees) does need the confirmation.
	e.expectErr(403, "reauth_required", "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, resetBody(2))

	// push's 410 carries lastResetEpoch too.
	_, raw := e.call("POST", "/api/v1/sync/push", alice.AccessToken, pushBody(1, nil, nil, newBatchID()), epochHdr, "none:2")
	if b := bodyOf(t, raw); b["code"] != "resync_required" || b["epoch"] != float64(2) || b["lastResetEpoch"] != float64(2) {
		t.Fatalf("push 410 = %s", raw)
	}
}

// --- 5: reset, device deletion, expiry and the cleanup job interleaved ---

func TestResetDeviceDeleteAndCleanupDoNotDeadlock(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	jobsRunner := jobsWithTransitionRetention(e, 0)
	for round := 0; round < 8; round++ {
		tablet := e.login("alice", "correct horse", fmt.Sprintf("tablet-%d", round))
		expect[any](e, 204, "POST", "/api/v1/auth/reauth", tablet.AccessToken, map[string]any{"password": "correct horse"})
		st := e.e2eeState(alice.AccessToken)
		// A closed transition (for the cleanup) and a staging one with data (for the reset).
		closed := newTransitionID()
		e.startT(tablet, closed, "e2ee", st.Epoch, newKeys(t, alice.User.ID, st.Epoch+1, "e2ee"))
		e.do(204, "DELETE", transitionsPath+"/"+closed, tablet.AccessToken)
		open := newTransitionID()
		e.startT(tablet, open, "e2ee", st.Epoch, newKeys(t, alice.User.ID, st.Epoch+1, "e2ee"))
		if _, err := e.pool.Exec(context.Background(), `update e2ee_transitions set expires_at = now() - interval '1 second' where id = $1`, open); err != nil {
			t.Fatal(err)
		}
		epoch := st.Epoch
		var wg sync.WaitGroup
		results := make([]int, 3)
		var jobErr [2]error
		wg.Add(4)
		go func() { defer wg.Done(); jobErr[0] = jobsRunner.RunOnce(context.Background()) }()
		go func() { defer wg.Done(); jobErr[1] = jobsRunner.RunOnce(context.Background()) }()
		go func() {
			defer wg.Done()
			results[0], _ = e.call("POST", "/api/v1/me/e2ee/reset", alice.AccessToken, resetBody(epoch))
		}()
		go func() {
			defer wg.Done()
			// the device row goes away, cascading to its transitions
			if _, err := e.pool.Exec(context.Background(), `delete from devices where id = $1`, tablet.Device.ID); err != nil {
				results[1] = 500
			}
		}()
		wg.Wait()
		for i, err := range jobErr {
			if err != nil {
				t.Fatalf("round %d: the cleanup job %d failed: %v", round, i, err)
			}
		}
		if results[0] >= 500 || results[1] >= 500 {
			t.Fatalf("round %d: statuses %v", round, results)
		}
		expect[any](e, 204, "POST", "/api/v1/auth/reauth", alice.AccessToken, map[string]any{"password": "correct horse"})
	}
	_ = time.Second
}

// --- 7: the quota is judged on the final total of a request ---

func TestStagingQuotaIsJudgedOnTheWholeRequest(t *testing.T) {
	build := func(max int) (e *env, alice session, id string, rec1, rec2 syncsvc.StagedRecord, wBig, wSmall syncsvc.Work) {
		e = newEnv(t, func(c *config.Config) { c.E2EEStagingMaxBytes = max })
		alice = e.register("alice")
		k1 := e.enable(alice, "e2ee_blinded", 0)
		wBig = mkWork("shrink")
		wBig.Title = strings.Repeat("t", 500)
		wSmall = wBig
		wSmall.Title = "tt"
		cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
		e2eePush(e, alice.AccessToken, 0,
			k1.record("library", wBig.Hash, map[string]any{"addedAt": 1, "ident": map[string]any{"v": 1, "key": wBig.Hash, "work": wBig}}, cx),
			k1.record("setting", "theme", map[string]any{"value": 1, "ident": map[string]any{"v": 1, "key": "theme", "work": nil}}, clock(nowMs(), 1, alice.Device.SyncDeviceID)))
		k2 := newKeys(t, alice.User.ID, 2, "e2ee")
		id = newTransitionID()
		e.startT(alice, id, "e2ee", 1, k2)
		for _, r := range e.source(alice, id, 0, 10, true).Records {
			sr, _ := stagedFrom(t, alice.User.ID, r, k1, k2)
			if r.Kind == "library" {
				rec1 = sr
			} else {
				rec2 = sr
			}
		}
		return
	}
	// Measure with room to spare, then set the cap to exactly what record 1 and the big work take.
	e0, a0, id0, r1, _, wBig0, _ := build(1 << 20)
	used := e0.stage(a0, id0, []syncsvc.Work{wBig0}, r1).Progress.StagedBytes

	e, alice, id, rec1, rec2, wBig, wSmall := build(int(used))
	if p := e.stage(alice, id, []syncsvc.Work{wBig}, rec1).Progress; p.StagedBytes != used {
		t.Fatalf("staged %d bytes, measured %d", p.StagedBytes, used)
	}
	// Record 2 alone does not fit...
	_, raw := e.call("POST", transitionsPath+"/"+id+"/records", alice.AccessToken, syncsvc.StageRequest{Records: []syncsvc.StagedRecord{rec2}})
	if b := bodyOf(t, raw); b["code"] != "staging_quota" {
		t.Fatalf("%s", raw)
	}
	// ...but together with a descriptor that shrinks by more than the record adds, it does.
	resp := e.stage(alice, id, []syncsvc.Work{wSmall}, rec2)
	if resp.outcomes()[0] != "staged" || resp.Progress.StagedBytes >= used {
		t.Fatalf("%v, staged bytes %d (cap %d)", resp.outcomes(), resp.Progress.StagedBytes, used)
	}
}
