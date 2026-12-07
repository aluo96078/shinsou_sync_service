package httpapi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// docs/spec/passkey.md section 16, "嘗試識別碼與晚到的重送".

func attemptID(n string) string { return "attempt-" + strings.Repeat(n, 20) } // 28 characters

// refreshAttempt is refreshWith that also sends refreshAttemptId (empty: none).
func (e *env) refreshAttempt(token, secret, attempt string) (int, map[string]any) {
	e.t.Helper()
	body := map[string]any{"refreshToken": token}
	if secret != "" {
		body["installationSecret"] = secret
	}
	if attempt != "" {
		body["refreshAttemptId"] = attempt
	}
	st, raw := e.call("POST", "/api/v1/auth/refresh", "", body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return st, m
}

func errCodeOf(m map[string]any) string {
	if e, ok := m["error"].(map[string]any); ok {
		s, _ := e["code"].(string)
		return s
	}
	return ""
}

func (e *env) ageRotation(token string, ago time.Duration) {
	e.t.Helper()
	sum := sha256.Sum256([]byte(token))
	if _, err := e.pool.Exec(context.Background(), `update refresh_tokens set rotated_at = now() - make_interval(secs => $2) where token_hash = $1`, sum[:], ago.Seconds()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) deviceRevoked(id string) bool {
	e.t.Helper()
	return countWhere(e.t, e, `select count(*) from devices where id = $1 and revoked_at is not null`, id) == 1
}

func setupApp(t *testing.T) (*env, session, string) {
	e := newEnv(t)
	e.register("alice")
	inst := uuid.NewString()
	app := e.loginInstall("alice", inst, "pixel")
	return e, app, secretFor(inst)
}

func TestRefreshAttemptIDsAreAnnounced(t *testing.T) {
	e, app, sec := setupApp(t)
	if !app.AttemptIDs {
		t.Fatal("login does not announce refreshAttemptIds")
	}
	st, m := e.refreshAttempt(app.RefreshToken, sec, attemptID("a"))
	if st != 200 || m["refreshAttemptIds"] != true {
		t.Fatalf("refresh: %d %v", st, m)
	}
}

func TestSameAttemptInsideTheGraceGetsTheSameChildAndKeepsTheFirstID(t *testing.T) {
	e, app, sec := setupApp(t)
	_, first := e.refreshAttempt(app.RefreshToken, sec, attemptID("a"))
	for _, id := range []string{attemptID("a"), "", attemptID("b")} { // the first id is the one recorded
		st, again := e.refreshAttempt(app.RefreshToken, sec, id)
		if st != 200 || again["refreshToken"] != first["refreshToken"] {
			t.Fatalf("retry with %q: %d %v", id, st, again)
		}
	}
	sum := sha256.Sum256([]byte(attemptID("a")))
	var got []byte
	h := sha256.Sum256([]byte(app.RefreshToken))
	if err := e.pool.QueryRow(context.Background(), `select rotated_attempt from refresh_tokens where token_hash = $1`, h[:]).Scan(&got); err != nil || !bytes.Equal(got, sum[:]) {
		t.Fatalf("recorded %x (%v), want the hash of the first id", got, err)
	}
}

func TestLateRepeatOfTheSameAttemptIsNotReuse(t *testing.T) {
	e, app, sec := setupApp(t)
	_, first := e.refreshAttempt(app.RefreshToken, sec, attemptID("a"))
	child, _ := first["refreshToken"].(string)
	e.ageRotation(app.RefreshToken, time.Hour) // far past the grace
	st, m := e.refreshAttempt(app.RefreshToken, sec, attemptID("a"))
	if st != 401 || errCodeOf(m) != "refresh_retry_expired" || m["accessToken"] != nil || m["refreshToken"] != nil {
		t.Fatalf("late repeat: %d %v", st, m)
	}
	if e.deviceRevoked(app.Device.ID) {
		t.Fatal("the device was revoked")
	}
	expect[map[string]any](e, 200, "GET", "/api/v1/me", app.AccessToken, nil) // same session
	if st, _, _ := e.refreshWith(child, sec); st != 200 {
		t.Fatalf("the chain the first attempt made is broken: %d", st)
	}
}

func TestRepeatAfterTheChildWasUsedIsNotReuseEvenInsideTheGrace(t *testing.T) {
	e, app, sec := setupApp(t)
	_, first := e.refreshAttempt(app.RefreshToken, sec, attemptID("a"))
	child, _ := first["refreshToken"].(string)
	if st, _, _ := e.refreshWith(child, sec); st != 200 { // C is used
		t.Fatal(st)
	}
	st, m := e.refreshAttempt(app.RefreshToken, sec, attemptID("a"))
	if st != 401 || errCodeOf(m) != "refresh_retry_expired" || e.deviceRevoked(app.Device.ID) {
		t.Fatalf("%d %v revoked=%v", st, m, e.deviceRevoked(app.Device.ID))
	}
}

func TestOtherOrMissingAttemptIDIsReuse(t *testing.T) {
	for name, id := range map[string]string{"other id": attemptID("b"), "no id": ""} {
		e, app, sec := setupApp(t)
		e.refreshAttempt(app.RefreshToken, sec, attemptID("a"))
		e.ageRotation(app.RefreshToken, time.Hour)
		st, m := e.refreshAttempt(app.RefreshToken, sec, id)
		if st != 401 || errCodeOf(m) != "refresh_token_reused" || !e.deviceRevoked(app.Device.ID) {
			t.Errorf("%s: %d %v revoked=%v", name, st, m, e.deviceRevoked(app.Device.ID))
		}
	}
}

func TestAttackerRotatesFirstThenTheOwnerIsRevoked(t *testing.T) {
	e, app, sec := setupApp(t)
	e.refreshAttempt(app.RefreshToken, sec, attemptID("x")) // the thief's attempt
	e.ageRotation(app.RefreshToken, time.Hour)
	st, m := e.refreshAttempt(app.RefreshToken, sec, attemptID("a")) // the owner's, with another id
	if st != 401 || errCodeOf(m) != "refresh_token_reused" || !e.deviceRevoked(app.Device.ID) {
		t.Fatalf("%d %v", st, m)
	}
}

func TestSameAttemptNeedsTheInstallationSecretWhenTheDeviceHasOne(t *testing.T) {
	for name, secret := range map[string]string{"wrong secret": secretFor("another"), "no secret": ""} {
		e, app, sec := setupApp(t)
		e.refreshAttempt(app.RefreshToken, sec, attemptID("a"))
		e.ageRotation(app.RefreshToken, time.Hour)
		st, m := e.refreshAttempt(app.RefreshToken, secret, attemptID("a"))
		if st != 401 || errCodeOf(m) != "refresh_token_reused" || !e.deviceRevoked(app.Device.ID) {
			t.Errorf("%s: %d %v", name, st, m)
		}
	}
}

func TestSameAttemptOfADeviceWithoutASecretHash(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	app := e.login("alice", "correct horse", "pixel") // no installation identity: no hash
	_, first := e.refreshAttempt(app.RefreshToken, "", attemptID("a"))
	if first["refreshToken"] == nil {
		t.Fatal("first refresh failed")
	}
	st, m := e.refreshAttempt(app.RefreshToken, "", attemptID("a")) // no grace without a hash: row 2 only
	if st != 401 || errCodeOf(m) != "refresh_retry_expired" || e.deviceRevoked(app.Device.ID) {
		t.Fatalf("%d %v", st, m)
	}
	st, m = e.refreshAttempt(app.RefreshToken, "", attemptID("b"))
	if st != 401 || errCodeOf(m) != "refresh_token_reused" {
		t.Fatalf("another id: %d %v", st, m)
	}
}

func TestRefreshAttemptIDFormat(t *testing.T) {
	e, app, sec := setupApp(t)
	for name, v := range map[string]any{"short": "abc", "21 chars": strings.Repeat("a", 21), "65 chars": strings.Repeat("a", 65), "bad characters": strings.Repeat("a", 21) + "!", "number": 5, "object": map[string]any{}} {
		body := map[string]any{"refreshToken": app.RefreshToken, "installationSecret": sec, "refreshAttemptId": v}
		if st, raw := e.call("POST", "/api/v1/auth/refresh", "", body); st != 422 {
			t.Errorf("%s: %d %s", name, st, raw)
		}
	}
	// the token was not spent by the refused requests, and null is the same as absent
	body := map[string]any{"refreshToken": app.RefreshToken, "installationSecret": sec, "refreshAttemptId": nil}
	if st, raw := e.call("POST", "/api/v1/auth/refresh", "", body); st != 200 {
		t.Fatalf("null: %d %s", st, raw)
	}
	sum := sha256.Sum256([]byte(app.RefreshToken))
	var attempt []byte
	if err := e.pool.QueryRow(context.Background(), `select rotated_attempt from refresh_tokens where token_hash = $1`, sum[:]).Scan(&attempt); err != nil || attempt != nil {
		t.Fatalf("null recorded %x (%v)", attempt, err)
	}
	// without a recorded id the late repeat is reuse (the old rule)
	e.ageRotation(app.RefreshToken, time.Hour)
	if st, m := e.refreshAttempt(app.RefreshToken, sec, attemptID("a")); st != 401 || errCodeOf(m) != "refresh_token_reused" {
		t.Fatalf("%d %v", st, m)
	}
}

func TestAttemptSurvivesTheSealedCopyAndDiesWithTheRow(t *testing.T) {
	e, app, sec := setupApp(t)
	e.refreshAttempt(app.RefreshToken, sec, attemptID("a"))
	e.ageRotation(app.RefreshToken, time.Hour)
	if _, err := jobsWithRefreshGrace(e, time.Minute).GCRefreshTokens(context.Background()); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(app.RefreshToken))
	if n := countWhere(t, e, `select count(*) from refresh_tokens where token_hash = $1 and rotated_child is null and rotated_attempt is not null`, sum[:]); n != 1 {
		t.Fatal("the cleanup must clear the copy and keep the attempt id")
	}
	if st, m := e.refreshAttempt(app.RefreshToken, sec, attemptID("a")); st != 401 || errCodeOf(m) != "refresh_retry_expired" {
		t.Fatalf("after the copy was cleared: %d %v", st, m)
	}
	// the row goes with the token's expiry
	if _, err := e.pool.Exec(context.Background(), `update refresh_tokens set expires_at = now() - interval '1 hour' where token_hash = $1`, sum[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := jobsWithRefreshGrace(e, time.Minute).GCRefreshTokens(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st, m := e.refreshAttempt(app.RefreshToken, sec, attemptID("a")); st != 401 || errCodeOf(m) != "unauthorized" || e.deviceRevoked(app.Device.ID) {
		t.Fatalf("after the row was deleted: %d %v", st, m)
	}
}

func TestSigningInAgainMakesTheOldTokenUnknownNotReuse(t *testing.T) {
	e := newEnv(t)
	e.register("alice")
	inst := uuid.NewString()
	app := e.loginInstall("alice", inst, "pixel")
	sec := secretFor(inst)
	e.refreshAttempt(app.RefreshToken, sec, attemptID("a"))
	again := e.loginInstall("alice", inst, "pixel") // the same installation claims its device: old rows go
	st, m := e.refreshAttempt(app.RefreshToken, sec, attemptID("a"))
	if st != 401 || errCodeOf(m) != "unauthorized" || e.deviceRevoked(again.Device.ID) {
		t.Fatalf("%d %v", st, m)
	}
	expect[map[string]any](e, 200, "GET", "/api/v1/me", again.AccessToken, nil)
}

func TestParallelRequestsOfOneAttempt(t *testing.T) {
	e, app, sec := setupApp(t)
	var wg sync.WaitGroup
	out := make([]map[string]any, 6)
	for i := range out {
		wg.Add(1)
		go func() { defer wg.Done(); _, out[i] = e.refreshAttempt(app.RefreshToken, sec, attemptID("a")) }()
	}
	wg.Wait()
	child := ""
	for _, m := range out {
		c, _ := m["refreshToken"].(string)
		if c == "" || (child != "" && c != child) {
			t.Fatalf("parallel results differ: %v", out)
		}
		child = c
	}
	if e.deviceRevoked(app.Device.ID) {
		t.Fatal("revoked")
	}
}

// A first rotation that did not prove the installation secret records no attempt id: the owner's late
// repeat is then reuse, not a free pass planted by someone without the secret.
func TestFirstRotationWithoutTheSecretRecordsNoAttemptID(t *testing.T) {
	for name, secret := range map[string]string{"no secret": "", "wrong secret": secretFor("another")} {
		e, app, sec := setupApp(t)
		if st, _ := e.refreshAttempt(app.RefreshToken, secret, attemptID("x")); st != 200 {
			t.Fatalf("%s: the rotation itself is unchanged, got %d", name, st)
		}
		h := sha256.Sum256([]byte(app.RefreshToken))
		if n := countWhere(t, e, `select count(*) from refresh_tokens where token_hash = $1 and rotated_attempt is null`, h[:]); n != 1 {
			t.Fatalf("%s: an attempt id was recorded", name)
		}
		e.ageRotation(app.RefreshToken, time.Hour)
		st, m := e.refreshAttempt(app.RefreshToken, sec, attemptID("x")) // the thief's own id, with the real secret
		if st != 401 || errCodeOf(m) != "refresh_token_reused" || !e.deviceRevoked(app.Device.ID) {
			t.Errorf("%s: %d %v", name, st, m)
		}
	}
}
