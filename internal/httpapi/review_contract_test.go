package httpapi_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

const epochHdr = "Shinsou-E2EE-Epoch"

type stateErr struct {
	Error struct {
		Code       string `json:"code"`
		Encryption string `json:"encryption"`
		Epoch      *int   `json:"epoch"`
		Seq        *int64 `json:"seq"`
	} `json:"error"`
}

func decodeErr(t *testing.T, raw []byte) stateErr {
	t.Helper()
	var s stateErr
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return s
}

func userSeq(t *testing.T, e *env, userID string) int64 {
	t.Helper()
	var n int64
	if err := e.pool.QueryRow(context.Background(), `select sync_seq from users where id = $1`, userID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Contract 1: Shinsou-E2EE-Epoch on push and changes.
func TestSyncStatePrecondition(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
	body := func() syncsvc.PushRequest {
		return pushBody(0, nil, []syncsvc.PushRecord{rec("setting", "a", "value", 1, cx)}, newBatchID())
	}

	t.Run("matching state is accepted, an absent header keeps the old behaviour", func(t *testing.T) {
		expect[any](e, 200, "POST", "/api/v1/sync/push", alice.AccessToken, body(), epochHdr, "none:0")
		expect[any](e, 200, "POST", "/api/v1/sync/push", alice.AccessToken, body())
		expect[any](e, 200, "GET", "/api/v1/sync/changes?since=0", alice.AccessToken, nil, epochHdr, "none:0")
	})
	t.Run("malformed header is 400", func(t *testing.T) {
		for _, h := range []string{"", "none", "none:", ":0", "none:-1", "none:1x", "bogus:1", "NONE:0", "e2ee:1:2", "none: 0", "none:12345678901"} {
			e.expectErr(400, "bad_request", "POST", "/api/v1/sync/push", alice.AccessToken, body(), epochHdr, h)
			e.expectErr(400, "bad_request", "GET", "/api/v1/sync/changes?since=0", alice.AccessToken, nil, epochHdr, h)
		}
	})
	t.Run("mismatch is 409 e2ee_state_mismatch with the current state and writes nothing", func(t *testing.T) {
		before, seqBefore := recordCount(t, e, alice.User.ID), userSeq(t, e, alice.User.ID)
		for _, h := range []string{"e2ee:1", "none:1", "e2ee_blinded:0"} {
			st, raw := e.call("POST", "/api/v1/sync/push", alice.AccessToken, body(), epochHdr, h)
			se := decodeErr(t, raw)
			if st != 409 || se.Error.Code != "e2ee_state_mismatch" || se.Error.Encryption != "none" || se.Error.Epoch == nil || *se.Error.Epoch != 0 {
				t.Fatalf("%s: %d %s", h, st, raw)
			}
			st, raw = e.call("GET", "/api/v1/sync/changes?since=0", alice.AccessToken, nil, epochHdr, h)
			if se = decodeErr(t, raw); st != 409 || se.Error.Code != "e2ee_state_mismatch" {
				t.Fatalf("changes %s: %d %s", h, st, raw)
			}
		}
		if recordCount(t, e, alice.User.ID) != before || userSeq(t, e, alice.User.ID) != seqBefore {
			t.Fatal("a rejected push wrote something")
		}
	})
}

// Order of the checks and the 410 body (contract 1 and 3), on an encrypted account.
func TestSyncStateOrderAndGoneEpoch(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := e.enable(alice, "e2ee", 0)
	cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
	rec1 := k.record("setting", "s", map[string]any{"value": 1}, cx)
	req := func(since int64) syncsvc.PushRequest {
		return pushBody(since, nil, []syncsvc.PushRecord{rec1}, newBatchID())
	}

	// Retained history starts after seq 1, so since=1 is behind the floor.
	if _, err := e.pool.Exec(context.Background(), `update users set sync_seq = 5, sync_floor_seq = 5 where id = $1`, alice.User.ID); err != nil {
		t.Fatal(err)
	}
	// e2ee_client_required comes before the state check.
	e.expectErr(409, "e2ee_client_required", "POST", "/api/v1/sync/push", alice.AccessToken, req(0), epochHdr, "none:0")
	e.expectErr(409, "e2ee_client_required", "GET", "/api/v1/sync/changes?since=0", alice.AccessToken, nil, epochHdr, "none:0")
	// The state check comes before the 410: a cursor behind the floor with a stale state is a mismatch.
	e.expectErr(409, "e2ee_state_mismatch", "POST", "/api/v1/sync/push", alice.AccessToken, req(1), e2eeHdr, "1", epochHdr, "none:0")
	e.expectErr(409, "e2ee_state_mismatch", "GET", "/api/v1/sync/changes?since=1", alice.AccessToken, nil, e2eeHdr, "1", epochHdr, "none:0")
	// With the right state the stale cursor is 410, and both endpoints carry the epoch.
	for _, call := range []func() (int, []byte){
		func() (int, []byte) {
			return e.call("POST", "/api/v1/sync/push", alice.AccessToken, req(1), e2eeHdr, "1", epochHdr, "e2ee:1")
		},
		func() (int, []byte) {
			return e.call("GET", "/api/v1/sync/changes?since=1", alice.AccessToken, nil, e2eeHdr, "1", epochHdr, "e2ee:1")
		},
	} {
		st, raw := call()
		se := decodeErr(t, raw)
		if st != 410 || se.Error.Code != "resync_required" || se.Error.Epoch == nil || *se.Error.Epoch != 1 {
			t.Fatalf("%d %s", st, raw)
		}
	}
	expect[any](e, 200, "POST", "/api/v1/sync/push", alice.AccessToken, req(0), e2eeHdr, "1", epochHdr, "e2ee:1")
}

// A push that carries the old state while a transition commits is refused and writes nothing.
func TestPushWithStaleStateAcrossTransition(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
	req := pushBody(0, nil, []syncsvc.PushRecord{rec("setting", "a", "value", 1, cx)}, newBatchID())

	got := holdUserLockDuring(t, e, alice.User.ID, func(ctx context.Context, tx pgx.Tx) {
		// What the transition's transaction does to the account while the push waits for its lock.
		if _, err := tx.Exec(ctx, `update users set encryption = 'e2ee', sync_epoch = 1, sync_seq = sync_seq + 1, sync_floor_seq = sync_seq + 1 where id = $1`, alice.User.ID); err != nil {
			t.Fatal(err)
		}
	}, func() int {
		st, _ := e.call("POST", "/api/v1/sync/push", alice.AccessToken, req, e2eeHdr, "1", epochHdr, "none:0")
		return st
	})
	if got[0] != 409 {
		t.Fatalf("push with the old state = %d, want 409", got[0])
	}
	if n := recordCount(t, e, alice.User.ID); n != 0 {
		t.Fatalf("%d records written under the old state", n)
	}
}

// The same through the API: a commit and pushes that still carry the old state, started together.
// Whatever the interleaving, a push never writes the old state after the commit, and a commit never
// loses a record a push wrote before it.
func TestPushAndCommitRace(t *testing.T) {
	for i := 0; i < 5; i++ {
		e := newEnv(t)
		alice := e.register("alice")
		cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
		push(e, alice.AccessToken, 0, nil, rec("setting", "base", "value", 1, cx))
		k := newKeys(t, alice.User.ID, 1, "e2ee")
		id := newTransitionID()
		e.startT(alice, id, "e2ee", 0, k)
		src := e.source(alice, id, 0, 500, true)
		staged, _ := stagedFrom(t, alice.User.ID, src.Records[0], nil, k)
		e.stage(alice, id, nil, staged)

		pushes := make([]func() int, 4)
		for j := range pushes {
			req := pushBody(0, nil, []syncsvc.PushRecord{rec("setting", "k"+itoa(int64(j)), "value", 1, cx)}, newBatchID())
			pushes[j] = func() int {
				st, _ := e.call("POST", "/api/v1/sync/push", alice.AccessToken, req, epochHdr, "none:0")
				return st
			}
		}
		fns := append([]func() int{func() int {
			st, _ := e.call("POST", transitionsPath+"/"+id+"/commit", alice.AccessToken, map[string]any{"omitted": 0, "omittedFields": 0})
			return st
		}}, pushes...)
		got := holdUserLock(t, e, alice.User.ID, fns...)
		pushed := 0
		for _, st := range got[1:] {
			switch st {
			case 200:
				pushed++
			case 409:
			default:
				t.Fatalf("push = %d", st)
			}
		}
		n := recordCount(t, e, alice.User.ID)
		switch got[0] {
		case 200:
			// The commit won the lock before any push that succeeded: nothing but the staged record
			// exists, and every old-state push after it was refused.
			if pushed != 0 || n != 1 || e.e2eeState(alice.AccessToken).Encryption != "e2ee" {
				t.Fatalf("commit 200 but %d pushes succeeded and %d records remain", pushed, n)
			}
		case 409:
			// A push went first: its record has no staged record, so the commit is incomplete, and
			// the pushed data is kept.
			if pushed == 0 || n != 1+pushed || e.e2eeState(alice.AccessToken).Encryption != "none" {
				t.Fatalf("commit 409 with %d pushed, %d records", pushed, n)
			}
		default:
			t.Fatalf("commit = %d", got[0])
		}
	}
}
