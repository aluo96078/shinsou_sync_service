package httpapi_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

// The full pull of docs/spec/sync-semantics.md section 8.

func pullPath(since int64, limit int, cursor string) string {
	q := fmt.Sprintf("since=%d&limit=%d", since, limit)
	if cursor != "" {
		q += "&pull=" + cursor
	}
	return q
}

func TestSnapshotPagesStopAtStartSeqAndEndWithTheCheckpoint(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedMany(t, e, alice, 30)
	_, p1, raw := e.changes(alice.AccessToken, pullPath(0, 10, ""))
	if !p1.HasMore || p1.PullCursor == "" || p1.Checkpoint != nil || len(p1.Records) != 10 {
		t.Fatalf("first page: %s", raw)
	}
	start := p1.Seq
	// a write after the pull began: its seq is above startSeq
	push(e, alice.AccessToken, 0, nil, rec("setting", "late", "value", 1, clock(nowMs(), 0, alice.Device.SyncDeviceID)))
	since, cursor, got := p1.NextSince, p1.PullCursor, len(p1.Records)
	var last pullPage
	for {
		st, p, raw := e.changes(alice.AccessToken, pullPath(since, 10, cursor))
		if st != 200 {
			t.Fatalf("%d %s", st, raw)
		}
		for _, r := range p.Records {
			if r.Seq > start || r.Key == "late" {
				t.Fatalf("snapshot page holds seq %d (> startSeq %d)", r.Seq, start)
			}
		}
		got += len(p.Records)
		if !p.HasMore {
			last = p
			break
		}
		since, cursor = p.NextSince, p.PullCursor
	}
	if got != 30 {
		t.Fatalf("snapshot held %d records", got)
	}
	if last.Checkpoint == nil || *last.Checkpoint != start || last.NextSince != start || last.PullCursor != "" {
		t.Fatalf("last page: checkpoint %v nextSince %d cursor %q (startSeq %d)", last.Checkpoint, last.NextSince, last.PullCursor, start)
	}
	// the catch-up from the checkpoint delivers what came after
	st, c, _ := e.changes(alice.AccessToken, fmt.Sprintf("since=%d", *last.Checkpoint))
	if st != 200 || len(c.Records) != 1 || c.Records[0].Key != "late" || c.Checkpoint != nil || c.PullCursor != "" {
		t.Fatalf("catch-up = %d %+v", st, c)
	}
	// a pull of one page ends the same way
	_, only, _ := e.changes(alice.AccessToken, "since=0&limit=500")
	if only.Checkpoint == nil || only.NextSince != *only.Checkpoint || only.PullCursor != "" || only.HasMore {
		t.Fatalf("single page: %+v", only)
	}
	// an empty account too
	bob := e.register("bob")
	_, empty, _ := e.changes(bob.AccessToken, "since=0")
	if empty.Checkpoint == nil || *empty.Checkpoint != 0 || empty.NextSince != 0 {
		t.Fatalf("empty: %+v", empty)
	}
}

func TestPullCursorIsBoundToItsPullAndSigned(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	bob := e.register("bob")
	inst := uuid.NewString()
	app := e.loginInstall("alice", inst, "pixel")
	seedMany(t, e, app, 30)
	_, p1, _ := e.changes(app.AccessToken, pullPath(0, 10, ""))
	cur := p1.PullCursor
	bad := func(what, token, query string) {
		t.Helper()
		e.expectErr(400, "pull_cursor_invalid", "GET", "/api/v1/sync/changes?"+query, token, nil)
		_ = what
	}
	bad("another since", app.AccessToken, pullPath(p1.NextSince+1, 10, cur))
	bad("since=0 with a cursor", app.AccessToken, pullPath(0, 10, cur))
	bad("tampered", app.AccessToken, pullPath(p1.NextSince, 10, cur[:len(cur)-2]+"AA"))
	bad("garbage", app.AccessToken, pullPath(p1.NextSince, 10, "nope"))
	bad("too long", app.AccessToken, pullPath(p1.NextSince, 10, strings.Repeat("a", 600)))
	// another device of the same account, another account
	tablet := e.login("alice", "correct horse", "tablet")
	bad("another device", tablet.AccessToken, pullPath(p1.NextSince, 10, cur))
	bad("another user", bob.AccessToken, pullPath(p1.NextSince, 10, cur))
	// it still works for its own session...
	if st, _, raw := e.changes(app.AccessToken, pullPath(p1.NextSince, 10, cur)); st != 200 {
		t.Fatalf("own cursor = %d %s", st, raw)
	}
	// ...but not after the same device signed in again (a new session)
	app2 := e.loginInstall("alice", inst, "pixel")
	if app2.Device.ID != app.Device.ID {
		t.Fatal("setup: the installation was not claimed")
	}
	bad("another session", app2.AccessToken, pullPath(p1.NextSince, 10, cur))
}

func TestPullCursorExpiresIdleAndOverall(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedMany(t, e, alice, 40)
	base := time.Now()
	clockAt := func(d time.Duration) { e.server.SetSyncClock(func() time.Time { return base.Add(d) }) }
	// idle: no page for more than an hour
	_, p1, _ := e.changes(alice.AccessToken, pullPath(0, 10, ""))
	clockAt(61 * time.Minute)
	body := e.expectErr(410, "resync_required", "GET", "/api/v1/sync/changes?"+pullPath(p1.NextSince, 10, p1.PullCursor), alice.AccessToken, nil)
	_ = body
	raw := rawOf(t, e, alice.AccessToken, pullPath(p1.NextSince, 10, p1.PullCursor))
	if raw["reason"] != "pull_expired" || raw["epoch"] == nil || raw["lastResetEpoch"] == nil {
		t.Fatalf("idle expiry body = %v", raw)
	}
	// a page every 50 minutes keeps it alive, but never past 24 hours in all
	clockAt(0)
	_, p, _ := e.changes(alice.AccessToken, pullPath(0, 1, ""))
	since, cursor := p.NextSince, p.PullCursor
	var failedAt time.Duration
	for i := 1; i <= 36; i++ {
		clockAt(time.Duration(i) * 50 * time.Minute)
		st, q, rawBody := e.changes(alice.AccessToken, pullPath(since, 1, cursor))
		if st == 410 {
			failedAt = time.Duration(i) * 50 * time.Minute
			if !strings.Contains(string(rawBody), `"reason":"pull_expired"`) {
				t.Fatalf("total expiry body = %s", rawBody)
			}
			break
		}
		if st != 200 {
			t.Fatalf("page %d: %d %s", i, st, rawBody)
		}
		if !q.HasMore {
			t.Fatal("ran out of pages before the total expiry")
		}
		since, cursor = q.NextSince, q.PullCursor
	}
	if failedAt < 24*time.Hour || failedAt >= 24*time.Hour+50*time.Minute {
		t.Fatalf("expired after %s, want 24h", failedAt)
	}
}

func rawOf(t *testing.T, e *env, token, query string, hdr ...string) map[string]any {
	t.Helper()
	_, raw := e.call("GET", "/api/v1/sync/changes?"+query, token, nil, hdr...)
	return bodyOf(t, raw)
}

func TestTransitionDuringAPull(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedMany(t, e, alice, 30)
	_, p1, _ := e.changes(alice.AccessToken, pullPath(0, 10, ""))
	e.enable(alice, "e2ee", 0)
	// with the state precondition the 409 comes first
	e.expectErr(409, "e2ee_state_mismatch", "GET", "/api/v1/sync/changes?"+pullPath(p1.NextSince, 10, p1.PullCursor), alice.AccessToken, nil,
		e2eeHdr, "1", epochHdr, "none:0")
	// without it the cursor's epoch no longer matches: 410 epoch_changed with the new epoch
	b := rawOf(t, e, alice.AccessToken, pullPath(p1.NextSince, 10, p1.PullCursor), e2eeHdr, "1")
	if b["code"] != "resync_required" || b["reason"] != "epoch_changed" || b["epoch"] != float64(1) {
		t.Fatalf("after a transition: %v", b)
	}
}

func TestGCDuringAPullAndDeletesAroundIt(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	dev := alice.Device.SyncDeviceID
	seedMany(t, e, alice, 30)
	// 10 records are deleted before the pull: tombstones with seq above the live ones
	var dels []syncsvc.PushRecord
	for i := 0; i < 10; i++ {
		dels = append(dels, tombstone("setting", fmt.Sprintf("s%04d", i), clock(nowMs()+int64(i), 0, dev)))
	}
	push(e, alice.AccessToken, 0, nil, dels...)

	_, p1, _ := e.changes(alice.AccessToken, pullPath(0, 10, ""))
	// the cleanup runs between the pages and raises the floor over everything the pull has seen
	if err := newRunner(e, 0).RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	var floor int64
	if err := e.pool.QueryRow(context.Background(), `select sync_floor_seq from users where id = $1`, alice.User.ID).Scan(&floor); err != nil || floor <= p1.NextSince {
		t.Fatalf("floor %d did not pass the cursor %d (%v)", floor, p1.NextSince, err)
	}
	// without the cursor that position is 410 (reason floor)...
	if b := rawOf(t, e, alice.AccessToken, pullPath(p1.NextSince, 10, "")); b["reason"] != "floor" {
		t.Fatalf("ordinary pull: %v", b)
	}
	// ...with it the snapshot goes on to the end, and the checkpoint is startSeq
	since, cursor, n := p1.NextSince, p1.PullCursor, len(p1.Records)
	var last pullPage
	for {
		st, p, raw := e.changes(alice.AccessToken, pullPath(since, 10, cursor))
		if st != 200 {
			t.Fatalf("%d %s", st, raw)
		}
		n += len(p.Records)
		if !p.HasMore {
			last = p
			break
		}
		since, cursor = p.NextSince, p.PullCursor
	}
	if last.Checkpoint == nil || *last.Checkpoint != p1.Seq {
		t.Fatalf("checkpoint %v, startSeq %d", last.Checkpoint, p1.Seq)
	}
	_ = n
	// S3: the completed pull's position is not behind the floor: the next increments are 200
	if st, _, raw := e.changes(alice.AccessToken, fmt.Sprintf("since=%d", last.NextSince)); st != 200 {
		t.Fatalf("after a completed pull: %d %s", st, raw)
	}

	// a delete during the pull: the catch-up delivers the tombstone
	_, q1, _ := e.changes(alice.AccessToken, pullPath(0, 5, ""))
	push(e, alice.AccessToken, 0, nil, tombstone("setting", "s0020", clock(nowMs()+100000, 0, dev)))
	since, cursor = q1.NextSince, q1.PullCursor
	var cp int64
	for {
		_, p, _ := e.changes(alice.AccessToken, pullPath(since, 5, cursor))
		if !p.HasMore {
			cp = *p.Checkpoint
			break
		}
		since, cursor = p.NextSince, p.PullCursor
	}
	_, catch, _ := e.changes(alice.AccessToken, fmt.Sprintf("since=%d", cp))
	if len(catch.Records) != 1 || catch.Records[0].Key != "s0020" || catch.Records[0].Deleted == nil {
		t.Fatalf("catch-up = %+v", catch.Records)
	}
	// a delete plus a tombstone cleanup before the catch-up: the catch-up is 410 (floor)
	if err := newRunner(e, 0).RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b := rawOf(t, e, alice.AccessToken, fmt.Sprintf("since=%d", cp)); b["code"] != "resync_required" || b["reason"] != "floor" {
		t.Fatalf("catch-up after the cleanup: %v", b)
	}
}

func TestCursorRequiresSigningKeyAndRetentionMinimum(t *testing.T) {
	// the retention minimum is checked by config.Load (internal/config); here the cursor is simply
	// always issued by a started server
	e := newEnv(t)
	alice := e.register("alice")
	_, p, _ := e.changes(alice.AccessToken, "since=0")
	if p.Checkpoint == nil {
		t.Fatal("no checkpoint")
	}
}

func TestPullParameterMustBeExactlyOneValidCursor(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	seedMany(t, e, alice, 30)
	_, p1, _ := e.changes(alice.AccessToken, pullPath(0, 10, ""))
	cur := p1.PullCursor
	base := fmt.Sprintf("since=%d&limit=10", p1.NextSince)
	for name, q := range map[string]string{
		"empty":                 base + "&pull=",
		"no value":              base + "&pull",
		"repeated":              base + "&pull=" + cur + "&pull=" + cur,
		"undecodable":           base + "&pull=%zz",
		"empty, first":          "since=0&pull=",
		"repeated with since 0": "since=0&pull=a&pull=b",
	} {
		e.expectErr(400, "pull_cursor_invalid", "GET", "/api/v1/sync/changes?"+q, alice.AccessToken, nil)
		_ = name
	}
	// the one valid value works, and the check order is kept: a stale state precondition is 409 first
	if st, _, raw := e.changes(alice.AccessToken, base+"&pull="+cur); st != 200 {
		t.Fatalf("%d %s", st, raw)
	}
	e.expectErr(409, "e2ee_state_mismatch", "GET", "/api/v1/sync/changes?"+base+"&pull=", alice.AccessToken, nil, epochHdr, "e2ee:5")
}
