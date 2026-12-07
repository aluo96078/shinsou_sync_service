package httpapi_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/jobs"
	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

// --- 1: the channel of a token family ---

func TestRefreshChannelIsCheckedOnEveryRefresh(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	inst := uuid.NewString()
	app := e.loginInstall("alice", inst, "pixel")
	sec := secretFor(inst)
	chan0 := func(token string) *string {
		sum := sha256.Sum256([]byte(token))
		var c *string
		if err := e.pool.QueryRow(context.Background(), `select channel from refresh_tokens where token_hash = $1`, sum[:]).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	if c := chan0(app.RefreshToken); c == nil || *c != "native" {
		t.Fatalf("an app's family is recorded as %v", c)
	}
	// a browser has no refresh token any more; its session token is not one, and the native endpoint
	// refuses it without revoking anything
	reg := e.webRegister("bob")
	webCookie := reg.sessionCookie().Value
	if n := countWhere(t, e, `select count(*) from refresh_tokens where channel = 'web'`); n != 0 {
		t.Fatalf("%d web refresh tokens", n)
	}
	e.expectErr(401, "unauthorized", "POST", "/api/v1/auth/refresh", "", map[string]any{"refreshToken": webCookie})
	var s webSession
	mustJSON(t, reg.Body, &s)
	expect[map[string]any](e, 200, "GET", "/api/v1/me", s.AccessToken, nil)
	// an app's token marked web is refused by the native endpoint, and one marked native works
	sum := sha256.Sum256([]byte(app.RefreshToken))
	if _, err := e.pool.Exec(context.Background(), `update refresh_tokens set channel = 'web' where token_hash = $1`, sum[:]); err != nil {
		t.Fatal(err)
	}
	e.expectErr(401, "unauthorized", "POST", "/api/v1/auth/refresh", "", map[string]any{"refreshToken": app.RefreshToken, "installationSecret": sec})
	// legacy rows without a channel count as native
	if _, err := e.pool.Exec(context.Background(), `update refresh_tokens set channel = null where token_hash = $1`, sum[:]); err != nil {
		t.Fatal(err)
	}
	st, child, body := e.refreshWith(app.RefreshToken, sec)
	if st != 200 {
		t.Fatalf("legacy row = %d %s", st, body)
	}
	// the child inherits the channel; a grace retry is checked too
	if c := chan0(child.RefreshToken); c == nil || *c != "native" {
		t.Fatalf("the child's channel = %v", c)
	}
	if st, _, _ := e.refreshWith(app.RefreshToken, sec); st != 200 {
		t.Fatalf("retry = %d", st)
	}
	if _, err := e.pool.Exec(context.Background(), `update refresh_tokens set channel = 'web' where token_hash = $1`, sum[:]); err != nil {
		t.Fatal(err)
	}
	e.expectErr(401, "unauthorized", "POST", "/api/v1/auth/refresh", "", map[string]any{"refreshToken": app.RefreshToken, "installationSecret": sec})
}

// --- 2: rotated_at is the moment of the rotation ---

func TestRotationThatWaitedForTheLockStillHasItsWholeGrace(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.RefreshGrace = time.Second })
	e.register("alice")
	inst := uuid.NewString()
	app := e.loginInstall("alice", inst, "pixel")
	sec := secretFor(inst)
	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `select id from devices where id = $1 for update`, app.Device.ID); err != nil {
		t.Fatal(err)
	}
	var (
		wg    sync.WaitGroup
		first rtokens
		st    int
	)
	wg.Add(1)
	go func() { defer wg.Done(); st, first, _ = e.refreshWith(app.RefreshToken, sec) }()
	waitForLockWaiters(t, e, 1)
	time.Sleep(1200 * time.Millisecond) // longer than the grace: with the transaction's start time the rotation would begin already expired
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if st != 200 {
		t.Fatalf("first rotation = %d", st)
	}
	// the retry right away is inside the grace: the same child
	st2, again, body := e.refreshWith(app.RefreshToken, sec)
	if st2 != 200 || again.RefreshToken != first.RefreshToken {
		t.Fatalf("retry = %d %s (want %s)", st2, body, first.RefreshToken)
	}
}

// --- 5, 6: cleanup uses an index; revoking clears the ciphertext ---

func TestSealedCopyCleanupUsesIndexes(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `set local enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	for name, q := range map[string]string{
		"clear the parent's copy on first use": `explain update refresh_tokens p set rotated_child = null from refresh_tokens c
			where c.token_hash = '\x01' and p.token_hash = c.rotated_from and p.rotated_child is not null`,
		"find copies past the grace": `explain with stale as (select distinct device_id from refresh_tokens
				where rotated_child is not null and rotated_at < now() - interval '60 seconds'),
			free as (select d.id from devices d where d.id in (select device_id from stale) for update of d skip locked)
			update refresh_tokens set rotated_child = null where device_id in (select id from free) and rotated_child is not null
				and rotated_at < now() - interval '60 seconds'`,
		"clear on revoke": `explain update refresh_tokens set rotated_child = null where device_id = '00000000-0000-4000-8000-000000000001' and rotated_child is not null`,
	} {
		rows, err := tx.Query(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for rows.Next() {
			var l string
			_ = rows.Scan(&l)
			plan = append(plan, l)
		}
		rows.Close()
		if joined := strings.Join(plan, "\n"); strings.Contains(joined, "Seq Scan") {
			t.Errorf("%s: sequential scan in\n%s", name, joined)
		}
	}
}

func TestRevokingClearsTheSealedChild(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	inst := uuid.NewString()
	app := e.loginInstall("alice", inst, "pixel")
	e.refreshWith(app.RefreshToken, secretFor(inst))
	count := func() int {
		return countWhere(t, e, `select count(*) from refresh_tokens where rotated_child is not null and device_id = $1`, app.Device.ID)
	}
	if count() != 1 {
		t.Fatal("setup: no sealed copy")
	}
	// logout, device delete and the reuse revocation all clear it
	other := e.login("alice", "correct horse", "tablet")
	e.do(204, "DELETE", "/api/v1/devices/"+app.Device.ID, other.AccessToken)
	if count() != 0 {
		t.Fatal("deleting the device left the ciphertext")
	}
	a2 := e.loginInstall("alice", uuid.NewString(), "pixel2")
	e.refreshWith(a2.RefreshToken, secretFor("x"))
	_ = a2
	b := e.loginInstall("alice", inst+"", "pixel")
	_ = b
	c := e.loginInstall("alice", uuid.NewString(), "p3")
	sec := "" // logout path
	_ = sec
	e.refreshWith(c.RefreshToken, "")
	e.do(204, "POST", "/api/v1/auth/logout", c.AccessToken)
	if n := countWhere(t, e, `select count(*) from refresh_tokens where rotated_child is not null and device_id = $1`, c.Device.ID); n != 0 {
		t.Fatal("logout left the ciphertext")
	}
	// the job removes copies past the grace
	cc := e.loginInstall("alice", uuid.NewString(), "p4")
	e.refreshWith(cc.RefreshToken, "")
	if _, err := e.pool.Exec(context.Background(), `update refresh_tokens set rotated_at = now() - interval '2 minutes' where device_id = $1 and rotated_child is not null`, cc.Device.ID); err != nil {
		t.Fatal(err)
	}
	r := jobsWithRefreshGrace(e, time.Minute)
	if err := r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := countWhere(t, e, `select count(*) from refresh_tokens where rotated_child is not null and device_id = $1`, cc.Device.ID); n != 0 {
		t.Fatal("the job left a copy past the grace")
	}
}

func jobsWithRefreshGrace(e *env, grace time.Duration) *jobs.Runner {
	return jobs.New(e.pool, jobs.Options{TombstoneRetention: 90 * 24 * time.Hour, BatchRetention: 24 * time.Hour, RefreshGrace: grace},
		slogTo(new(syncBuf)))
}

// --- 9: the full-pull cursor ---

type pullPage struct {
	Records    []syncsvc.SyncRecord `json:"records"`
	NextSince  int64                `json:"nextSince"`
	HasMore    bool                 `json:"hasMore"`
	PullCursor string               `json:"pullCursor"`
	Checkpoint *int64               `json:"pullCheckpoint"`
	Seq        int64                `json:"seq"`
}

func (e *env) changes(token, query string, hdr ...string) (int, pullPage, []byte) {
	st, raw := e.call("GET", "/api/v1/sync/changes?"+query, token, nil, hdr...)
	var p pullPage
	_ = json.Unmarshal(raw, &p)
	return st, p, raw
}

func seedMany(t *testing.T, e *env, s session, n int) {
	t.Helper()
	dev := s.Device.SyncDeviceID
	for from := 0; from < n; from += 400 {
		var recs []syncsvc.PushRecord
		for i := from; i < from+400 && i < n; i++ {
			recs = append(recs, rec("setting", fmt.Sprintf("s%04d", i), "value", i, clock(nowMs(), i, dev)))
		}
		push(e, s.AccessToken, 0, nil, recs...)
	}
}
