package httpapi_test

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/aluo96078/shinsou_sync_service/internal/config"
)

// docs/spec/web.md section 1.9.

func (e *env) webRefresh(r rawResp) rawResp {
	e.t.Helper()
	return e.rawCall("POST", "/api/v1/web/refresh", nil, r.Cookies, "X-CSRF-Token", r.csrfCookie().Value)
}

func (e *env) webSessionRows(t *testing.T, userID string) int {
	return countWhere(t, e, `select count(*) from web_sessions where user_id = $1`, userID)
}

func TestWebLoginAnswersSessionExpiresAt(t *testing.T) {
	e := newEnv(t)
	reg := e.webRegister("alice")
	var s struct {
		SessionExpiresAt int64 `json:"sessionExpiresAt"`
	}
	mustJSON(t, reg.Body, &s)
	want := time.Now().Add(e.cfg.WebSessionMax).UnixMilli()
	if s.SessionExpiresAt < want-10_000 || s.SessionExpiresAt > want+10_000 {
		t.Fatalf("sessionExpiresAt = %d, want about %d", s.SessionExpiresAt, want)
	}
	r := e.webRefresh(reg)
	var t2 struct {
		SessionExpiresAt int64 `json:"sessionExpiresAt"`
	}
	mustJSON(t, r.Body, &t2)
	if t2.SessionExpiresAt != s.SessionExpiresAt {
		t.Fatalf("refresh sessionExpiresAt = %d, login %d", t2.SessionExpiresAt, s.SessionExpiresAt)
	}
}

func TestWebRefreshChecksSiteAndCSRF(t *testing.T) {
	e := newEnv(t)
	reg := e.webRegister("alice")
	csrf := reg.csrfCookie().Value
	for name, hdr := range map[string][]string{
		"cross-site, no Origin":  {"X-CSRF-Token", csrf, "Sec-Fetch-Site", "cross-site"},
		"same-site, no Origin":   {"X-CSRF-Token", csrf, "Sec-Fetch-Site", "same-site"},
		"foreign Origin":         {"X-CSRF-Token", csrf, "Origin", "https://evil.example"},
		"no token":               nil,
		"token of another value": {"X-CSRF-Token", csrf + "x"},
	} {
		r := e.rawCall("POST", "/api/v1/web/refresh", nil, reg.Cookies, hdr...)
		if r.Status != 403 || r.errCode() != "csrf_failed" {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	for name, hdr := range map[string][]string{
		"same-origin fetch": {"X-CSRF-Token", csrf, "Sec-Fetch-Site", "same-origin"},
		"no fetch metadata": {"X-CSRF-Token", csrf},
		"public origin":     {"X-CSRF-Token", csrf, "Origin", "https://sync.test"},
	} {
		if r := e.rawCall("POST", "/api/v1/web/refresh", nil, reg.Cookies, hdr...); r.Status != 200 {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
	}
}

func TestWebSessionIdleAndAbsoluteLimits(t *testing.T) {
	e := newEnv(t)
	reg := e.webRegister("alice")
	var s webSess
	mustJSON(t, reg.Body, &s)
	ctx := context.Background()
	lastSeen := func() time.Time {
		var ts time.Time
		if err := e.pool.QueryRow(ctx, `select last_seen_at from web_sessions where user_id = $1`, s.UserID).Scan(&ts); err != nil {
			t.Fatal(err)
		}
		return ts
	}
	// within the throttle interval a refresh only reads
	before := lastSeen()
	for i := 0; i < 3; i++ {
		if r := e.webRefresh(reg); r.Status != 200 {
			t.Fatal(r.Status)
		}
	}
	if !lastSeen().Equal(before) {
		t.Fatal("a refresh inside the throttle interval wrote last_seen_at")
	}
	// older than the interval (min(5m, idle/4) = 5m): the next refresh writes it, once
	old := time.Now().Add(-10 * time.Minute)
	if _, err := e.pool.Exec(ctx, `update web_sessions set last_seen_at = $2 where user_id = $1`, s.UserID, old); err != nil {
		t.Fatal(err)
	}
	if r := e.webRefresh(reg); r.Status != 200 {
		t.Fatal(r.Status)
	}
	touched := lastSeen()
	if touched.Before(time.Now().Add(-time.Minute)) {
		t.Fatalf("last_seen_at = %v: not written after the interval", touched)
	}
	e.webRefresh(reg)
	if !lastSeen().Equal(touched) {
		t.Fatal("the second refresh wrote it again")
	}
	// idle for longer than the idle limit: 401 session_expired, cookies cleared, the row is gone
	if _, err := e.pool.Exec(ctx, `update web_sessions set last_seen_at = $2 where user_id = $1`, s.UserID, time.Now().Add(-e.cfg.WebSessionIdle-time.Minute)); err != nil {
		t.Fatal(err)
	}
	r := e.webRefresh(reg)
	if r.Status != 401 || r.errCode() != "session_expired" || len(r.Cookies) != 0 {
		t.Fatalf("idle: %d %s %+v", r.Status, r.Body, r.Cookies)
	}
	if e.webSessionRows(t, s.UserID) != 0 {
		t.Fatal("the expired row was not deleted")
	}
	// the absolute limit ends it however recently it was used
	reg2 := e.webLogin("alice")
	if reg2.Status != 200 {
		t.Fatalf("login: %d", reg2.Status)
	}
	if _, err := e.pool.Exec(ctx, `update web_sessions set expires_at = $2 where user_id = $1`, s.UserID, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if r := e.webRefresh(reg2); r.Status != 401 || r.errCode() != "session_expired" {
		t.Fatalf("absolute: %d %s", r.Status, r.Body)
	}
}

func TestWebSessionCleanupJobDeletesExpiredRows(t *testing.T) {
	e := newEnv(t)
	a, b := e.webRegister("alice"), e.webRegister("bob")
	var sa, sb webSess
	mustJSON(t, a.Body, &sa)
	mustJSON(t, b.Body, &sb)
	ctx := context.Background()
	if _, err := e.pool.Exec(ctx, `update web_sessions set expires_at = now() - interval '1 minute' where user_id = $1`, sa.UserID); err != nil {
		t.Fatal(err)
	}
	if n, err := jobsWithRefreshGrace(e, time.Minute).GCWebSessions(ctx); err != nil || n != 1 {
		t.Fatalf("removed %d (%v)", n, err)
	}
	if e.webSessionRows(t, sa.UserID) != 0 || e.webSessionRows(t, sb.UserID) != 1 {
		t.Fatal("the wrong rows were removed")
	}
}

func TestWebSessionRevocations(t *testing.T) {
	// logout
	t.Run("logout", func(t *testing.T) {
		e := newEnv(t)
		reg := e.webRegister("alice")
		var s webSess
		mustJSON(t, reg.Body, &s)
		r := e.rawCall("POST", "/api/v1/web/logout", nil, reg.Cookies, "X-CSRF-Token", reg.csrfCookie().Value)
		if r.Status != 204 || e.webSessionRows(t, s.UserID) != 0 {
			t.Fatalf("%d, rows %d", r.Status, e.webSessionRows(t, s.UserID))
		}
		if again := e.webRefresh(reg); again.Status != 401 {
			t.Fatal(again.Status)
		}
	})
	// signing in again from the same browser replaces the row and keeps the device
	t.Run("sign in again", func(t *testing.T) {
		e := newEnv(t)
		reg := e.webRegister("alice")
		var s webSess
		mustJSON(t, reg.Body, &s)
		again := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "correct horse"}, []*http.Cookie{reg.cookie("shinsou_device")})
		var s2 webSess
		mustJSON(t, again.Body, &s2)
		if again.Status != 200 || s2.Device.ID != s.Device.ID || e.webSessionRows(t, s.UserID) != 1 {
			t.Fatalf("%d rows %d", again.Status, e.webSessionRows(t, s.UserID))
		}
		if old := e.webRefresh(reg); old.Status != 401 || old.errCode() != "unauthorized" {
			t.Fatalf("the replaced session: %d %s", old.Status, old.Body)
		}
		if cur := e.webRefresh(again); cur.Status != 200 {
			t.Fatalf("the new session: %d", cur.Status)
		}
	})
	// another browser signs in while holding the first one's cookie: that device is signed out
	t.Run("replaced by another browser's sign-in", func(t *testing.T) {
		e := newEnv(t)
		a := e.webRegister("alice")
		var sa webSess
		mustJSON(t, a.Body, &sa)
		cookie := a.sessionCookie()
		b := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "correct horse"}, []*http.Cookie{cookie})
		if b.Status != 200 {
			t.Fatalf("%d", b.Status)
		}
		var sb webSess
		mustJSON(t, b.Body, &sb)
		if sb.Device.ID == sa.Device.ID {
			t.Fatal("setup: the same device")
		}
		e.expectErr(401, "unauthorized", "GET", "/api/v1/me", sa.AccessToken, nil)
		if r := e.webRefresh(a); r.Status != 401 {
			t.Fatalf("the replaced browser: %d", r.Status)
		}
	})
	// DELETE /devices/{id} and a password change from another device
	t.Run("device delete and password change", func(t *testing.T) {
		e := newEnv(t)
		reg := e.webRegister("alice")
		var s webSess
		mustJSON(t, reg.Body, &s)
		app := e.login("alice", "correct horse", "pixel")
		e.do(204, "DELETE", "/api/v1/devices/"+s.Device.ID, app.AccessToken)
		if e.webSessionRows(t, s.UserID) != 0 || e.webRefresh(reg).Status != 401 {
			t.Fatal("the deleted device kept its web session")
		}
		reg2 := e.webLogin("alice")
		var s2 webSess
		mustJSON(t, reg2.Body, &s2)
		expect[any](e, 204, "POST", "/api/v1/me/password", app.AccessToken,
			map[string]any{"currentPassword": "correct horse", "newPassword": "brand new pass"})
		if e.webSessionRows(t, s.UserID) != 0 || e.webRefresh(reg2).Status != 401 {
			t.Fatal("a password change from another device must end the web session")
		}
		// a password change from the web device itself keeps its own row
		reg3 := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "brand new pass"}, nil)
		var s3 webSess
		mustJSON(t, reg3.Body, &s3)
		expect[any](e, 204, "POST", "/api/v1/me/password", s3.AccessToken,
			map[string]any{"currentPassword": "brand new pass", "newPassword": "another pass 1"})
		if r := e.webRefresh(reg3); r.Status != 200 {
			t.Fatalf("the caller's own web session after a password change: %d", r.Status)
		}
	})
	// an administrator suspends the account
	t.Run("suspended", func(t *testing.T) {
		e := newEnv(t)
		admin := e.registerAdmin("root")
		reg := e.webRegister("bob")
		var s webSess
		mustJSON(t, reg.Body, &s)
		expect[adminUser](e, 200, "PATCH", "/api/v1/admin/users/"+s.UserID, admin.AccessToken, map[string]any{"status": "suspended"})
		if e.webSessionRows(t, s.UserID) != 0 || e.webRefresh(reg).Status != 401 {
			t.Fatal("a suspended account kept its web session")
		}
	})
	// passkeys and E2EE do not sign the browser out
	t.Run("e2ee changes do not end it", func(t *testing.T) {
		e := newEnv(t)
		reg := e.webRegister("alice")
		var s webSess
		mustJSON(t, reg.Body, &s)
		e.enable(session{AccessToken: s.AccessToken}, "e2ee", 0)
		if r := e.webRefresh(reg); r.Status != 200 {
			t.Fatalf("after an E2EE transition: %d %s", r.Status, r.Body)
		}
	})
}

func TestWebAndNativeTokensAreNotInterchangeable(t *testing.T) {
	e := newEnv(t)
	reg := e.webRegister("alice")
	var s webSess
	mustJSON(t, reg.Body, &s)
	app := e.login("alice", "correct horse", "pixel")
	// the web session token at /auth/refresh: 401, nothing revoked
	e.expectErr(401, "unauthorized", "POST", "/api/v1/auth/refresh", "", map[string]any{"refreshToken": reg.sessionCookie().Value})
	if e.webRefresh(reg).Status != 200 {
		t.Fatal("the web session was touched")
	}
	// a refresh token in the web session cookie: 401, nothing revoked
	forged := []*http.Cookie{{Name: "__Host-shinsou_session", Value: app.RefreshToken}}
	r := e.rawCall("POST", "/api/v1/web/refresh", nil, forged, "X-CSRF-Token", "x")
	if r.Status != 401 && r.Status != 403 {
		t.Fatalf("refresh token as a cookie: %d", r.Status)
	}
	expect[map[string]any](e, 200, "GET", "/api/v1/me", app.AccessToken, nil)
	if _, child, _ := e.refreshWith(app.RefreshToken, ""); child.RefreshToken == "" {
		t.Fatal("the app's refresh token was spent or revoked")
	}
}

// After the upgrade a browser holds only the old refresh cookie: it is told to sign in again, its cookie
// is cleared, its device is kept.
func TestLegacyRefreshCookieAsksForANewSignIn(t *testing.T) {
	e := newEnv(t)
	reg := e.webRegister("alice")
	var s webSess
	mustJSON(t, reg.Body, &s)
	legacy := []*http.Cookie{{Name: "shinsou_refresh", Value: "legacy-token-value"}, reg.cookie("shinsou_device")}
	r := e.rawCall("POST", "/api/v1/web/refresh", nil, legacy, "X-CSRF-Token", "anything")
	if r.Status != 401 || r.errCode() != "session_expired" || !r.cleared("shinsou_refresh") {
		t.Fatalf("%d %s %+v", r.Status, r.Body, r.Cookies)
	}
	// without any cookie it is a plain 401
	none := e.rawCall("POST", "/api/v1/web/refresh", nil, nil, "X-CSRF-Token", "anything")
	if none.Status != 401 || none.errCode() != "unauthorized" {
		t.Fatalf("no cookie: %d %s", none.Status, none.Body)
	}
	// signing in again reuses the browser's device and its sync identity
	again := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "correct horse"}, []*http.Cookie{reg.cookie("shinsou_device")})
	var s2 webSess
	mustJSON(t, again.Body, &s2)
	if again.Status != 200 || s2.Device.ID != s.Device.ID {
		t.Fatalf("the device changed: %s -> %s", s.Device.ID, s2.Device.ID)
	}
}

// Refresh and logout at the same time: the outcome is "refreshed, then signed out" or "refresh refused",
// never a token from a session that was already signed out.
func TestWebRefreshAgainstLogoutRace(t *testing.T) {
	for i := 0; i < 8; i++ {
		e := newEnv(t, func(c *config.Config) {})
		reg := e.webRegister("alice" + uuid.NewString()[:4])
		var s webSess
		mustJSON(t, reg.Body, &s)
		var wg sync.WaitGroup
		var refreshes [5]rawResp
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.rawCall("POST", "/api/v1/web/logout", nil, reg.Cookies, "X-CSRF-Token", reg.csrfCookie().Value)
		}()
		for k := range refreshes {
			wg.Add(1)
			go func() { defer wg.Done(); refreshes[k] = e.webRefresh(reg) }()
		}
		wg.Wait()
		for _, r := range refreshes {
			if r.Status != 200 && r.Status != 401 {
				t.Fatalf("status %d %s", r.Status, r.Body)
			}
		}
		// after the logout every further refresh is refused, and nothing is left
		if r := e.webRefresh(reg); r.Status != 401 || e.webSessionRows(t, s.UserID) != 0 {
			t.Fatalf("after the race: %d, rows %d", r.Status, e.webSessionRows(t, s.UserID))
		}
	}
}

// --- round 18 ---

// Over TLS only the __Host- cookie counts: a plain-named cookie planted from a parent domain is not a session.
func TestOverTLSOnlyTheHostCookieIsASession(t *testing.T) {
	e := newEnv(t)
	reg := e.webRegister("alice")
	token, csrf := reg.sessionCookie().Value, reg.csrfCookie().Value
	planted := []*http.Cookie{{Name: "shinsou_session", Value: token}}
	r := e.rawCall("POST", "/api/v1/web/refresh", nil, planted, "X-CSRF-Token", csrf)
	if r.Status != 401 || r.errCode() != "unauthorized" {
		t.Fatalf("a plain cookie over TLS: %d %s", r.Status, r.Body)
	}
	// a plain cookie next to the real one does not replace it
	both := []*http.Cookie{{Name: "shinsou_session", Value: "x" + token[1:]}, {Name: "__Host-shinsou_session", Value: token}}
	if r := e.rawCall("POST", "/api/v1/web/refresh", nil, both, "X-CSRF-Token", csrf); r.Status != 200 {
		t.Fatalf("both: %d %s", r.Status, r.Body)
	}
	// and it does not sign out through logout either
	e.rawCall("POST", "/api/v1/web/logout", nil, planted, "X-CSRF-Token", csrf)
	if e.webRefresh(reg).Status != 200 {
		t.Fatal("a planted cookie signed the real session out")
	}
	// without TLS the plain name is the one that counts (and the prefixed one is not read)
	e2 := newEnv(t, func(c *config.Config) { c.PublicURL = "http://localhost:8080" })
	r2 := e2.webRegister("bob")
	plain := r2.cookie("shinsou_session").Value
	if x := e2.rawCall("POST", "/api/v1/web/refresh", nil, []*http.Cookie{{Name: "__Host-shinsou_session", Value: plain}}, "X-CSRF-Token", r2.cookie("shinsou_csrf").Value); x.Status != 401 {
		t.Fatalf("prefixed cookie without TLS: %d", x.Status)
	}
}

// A refresh answer never writes or clears the session cookies, whatever it says.
func TestRefreshAnswersNeverTouchTheSessionCookies(t *testing.T) {
	e := newEnv(t)
	reg := e.webRegister("alice")
	var s webSess
	mustJSON(t, reg.Body, &s)
	csrf := reg.csrfCookie().Value
	check := func(name string, r rawResp, status int) {
		t.Helper()
		if r.Status != status {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
		for _, c := range r.Cookies {
			if c.Name != "shinsou_refresh" {
				t.Errorf("%s: wrote or cleared %s", name, c.Name)
			}
		}
	}
	check("ok", e.webRefresh(reg), 200)
	check("csrf failure", e.rawCall("POST", "/api/v1/web/refresh", nil, reg.Cookies, "X-CSRF-Token", "nope"), 403)
	// a token that differs from the real one in its first character (always a different character,
	// whatever the real one is), with the csrf token of the real session: refused, no cookie written
	real := reg.sessionCookie().Value
	other := "A"
	if real[0] == 'A' {
		other = "B"
	}
	check("unknown token", e.rawCall("POST", "/api/v1/web/refresh", nil, []*http.Cookie{{Name: "__Host-shinsou_session", Value: other + real[1:]}}, "X-CSRF-Token", csrf), 403) // the csrf token of another session does not fit
	if _, err := e.pool.Exec(context.Background(), `update web_sessions set expires_at = now() - interval '1 second' where user_id = $1`, s.UserID); err != nil {
		t.Fatal(err)
	}
	check("expired", e.webRefresh(reg), 401)
	// the sign-in that happened meanwhile is not wiped by a slow answer to the old session's refresh:
	// nothing in a refresh answer can touch cookies, so the new cookies stay what the login set
	again := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "correct horse"}, []*http.Cookie{reg.cookie("shinsou_device")})
	if again.Status != 200 || again.sessionCookie() == nil {
		t.Fatalf("login: %d", again.Status)
	}
	if e.webRefresh(again).Status != 200 {
		t.Fatal("the new session does not work")
	}
	// the old design's cookie is cleared (it is not a session cookie)
	legacy := e.rawCall("POST", "/api/v1/web/refresh", nil, []*http.Cookie{{Name: "shinsou_refresh", Value: "old"}}, "X-CSRF-Token", "x")
	if legacy.Status != 401 || legacy.errCode() != "session_expired" || !legacy.cleared("shinsou_refresh") {
		t.Fatalf("legacy: %d %+v", legacy.Status, legacy.Cookies)
	}
	// the only Set-Cookie it may send is the deletion of shinsou_refresh (the plain csrf name is cleared too
	// over TLS, being the old design's csrf cookie): never a session or csrf cookie of the new design
	for _, c := range legacy.Cookies {
		if c.Name != "shinsou_refresh" && c.Name != "shinsou_csrf" || c.Value != "" || c.MaxAge >= 0 {
			t.Errorf("unexpected Set-Cookie on the legacy case: %+v", c)
		}
	}
}

func TestSignInAttemptIDIsKeptAndAnswered(t *testing.T) {
	e := newEnv(t)
	attempt := "attempt-aaaaaaaaaaaaaaaa"
	reg := e.rawCall("POST", "/api/v1/web/register", map[string]any{"username": "alice", "password": "correct horse", "attemptId": attempt}, nil)
	var s struct {
		AttemptID string `json:"attemptId"`
	}
	mustJSON(t, reg.Body, &s)
	if reg.Status != 201 || s.AttemptID != attempt {
		t.Fatalf("register: %d %s", reg.Status, reg.Body)
	}
	r := e.webRefresh(reg)
	var tk struct {
		AttemptID string `json:"attemptId"`
	}
	mustJSON(t, r.Body, &tk)
	if r.Status != 200 || tk.AttemptID != attempt {
		t.Fatalf("refresh: %d %s", r.Status, r.Body)
	}
	// a session made without one answers none; another sign-in has its own id
	plain := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "correct horse"}, []*http.Cookie{reg.cookie("shinsou_device")})
	var tk2 struct {
		AttemptID string `json:"attemptId"`
	}
	mustJSON(t, e.webRefresh(plain).Body, &tk2)
	if tk2.AttemptID != "" {
		t.Fatalf("a session without an attempt id answers %q", tk2.AttemptID)
	}
	other := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "correct horse", "attemptId": "attempt-bbbbbbbbbbbbbbbb"}, []*http.Cookie{reg.cookie("shinsou_device")})
	var tk3 struct {
		AttemptID string `json:"attemptId"`
	}
	mustJSON(t, e.webRefresh(other).Body, &tk3)
	if tk3.AttemptID != "attempt-bbbbbbbbbbbbbbbb" || tk3.AttemptID == attempt {
		t.Fatalf("second attempt: %q", tk3.AttemptID)
	}
	for _, bad := range []string{"short", "has spaces in it 12345", "x\u0000yyyyyyyyyyyyyyyy"} {
		if r := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "correct horse", "attemptId": bad}, nil); r.Status != 422 {
			t.Errorf("attemptId %q: %d", bad, r.Status)
		}
	}
}

// Signing in under another account ends the session the browser held in the same transaction: when the
// ending fails, the sign-in does not happen.
func TestReplacingASessionIsOneTransaction(t *testing.T) {
	e := newEnv(t)
	a := e.webRegister("alice")
	var sa webSess
	mustJSON(t, a.Body, &sa)
	e.register("bob")
	ctx := context.Background()
	// make revoking alice's device fail
	if _, err := e.pool.Exec(ctx, `create function refuse_revoke() returns trigger language plpgsql as $$ begin raise exception 'refused'; end $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, `create trigger refuse_revoke before update of revoked_at on devices for each row when (new.revoked_at is not null) execute function refuse_revoke()`); err != nil {
		t.Fatal(err)
	}
	devices := countWhere(t, e, `select count(*) from devices`)
	r := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "bob", "password": "correct horse"}, []*http.Cookie{a.sessionCookie()})
	if r.Status < 500 {
		t.Fatalf("the sign-in went through although the old session could not be ended: %d %s", r.Status, r.Body)
	}
	if got := countWhere(t, e, `select count(*) from devices`); got != devices {
		t.Fatalf("a device was created by the failed sign-in (%d -> %d)", devices, got)
	}
	if e.webSessionRows(t, sa.UserID) != 1 || e.webRefresh(a).Status != 200 {
		t.Fatal("alice's session was touched")
	}
	if _, err := e.pool.Exec(ctx, `drop trigger refuse_revoke on devices`); err != nil {
		t.Fatal(err)
	}
	// without the fault the same sign-in ends alice's session
	ok := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "bob", "password": "correct horse"}, []*http.Cookie{a.sessionCookie()})
	if ok.Status != 200 || e.webRefresh(a).Status != 401 {
		t.Fatalf("after the fault: %d", ok.Status)
	}
}

// Two browsers that each sign in while holding the other's session cookie do not deadlock.
func TestCrossSignInsDoNotDeadlock(t *testing.T) {
	for i := 0; i < 6; i++ {
		e := newEnv(t)
		a := e.webRegister("alice")
		bReg := e.webRegister("bob")
		var wg sync.WaitGroup
		results := make([]int, 2)
		wg.Add(2)
		go func() {
			defer wg.Done()
			results[0] = e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "correct horse"}, []*http.Cookie{a.cookie("shinsou_device"), bReg.sessionCookie()}).Status
		}()
		go func() {
			defer wg.Done()
			results[1] = e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "bob", "password": "correct horse"}, []*http.Cookie{bReg.cookie("shinsou_device"), a.sessionCookie()}).Status
		}()
		wg.Wait()
		for _, st := range results {
			if st != 200 && st != 500 && st != 409 {
				t.Fatalf("status %d", st)
			}
			if st == 500 {
				t.Fatalf("a failed sign-in (deadlock?): %v", results)
			}
		}
	}
}
