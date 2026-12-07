package httpapi_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/aluo96078/shinsou_sync_service/internal/config"
)

type webSession struct {
	AccessToken string `json:"accessToken"`
	ExpiresAt   int64  `json:"accessTokenExpiresAt"`
	User        struct {
		Username string `json:"username"`
		Role     string `json:"role"`
	} `json:"user"`
	Device struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Platform string `json:"platform"`
	} `json:"device"`
}

const chromeMac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"

func (e *env) webRegister(username string, headers ...string) rawResp {
	return e.rawCall("POST", "/api/v1/web/register", map[string]any{"username": username, "password": "correct horse"}, nil, headers...)
}

func (e *env) webLogin(username string, headers ...string) rawResp {
	return e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": username, "password": "correct horse"}, nil, headers...)
}

func TestWebRegisterSetsCookiesAndHidesRefreshToken(t *testing.T) {
	e := newEnv(t)
	r := e.webRegister("alice", "User-Agent", chromeMac)
	if r.Status != 201 {
		t.Fatalf("status %d: %s", r.Status, r.Body)
	}
	refresh, csrf := r.sessionCookie(), r.csrfCookie()
	if refresh == nil || csrf == nil {
		t.Fatalf("cookies missing: %+v", r.Cookies)
	}
	if strings.Contains(string(r.Body), "refreshToken") || strings.Contains(string(r.Body), refresh.Value) {
		t.Fatalf("the refresh token must not be in the body: %s", r.Body)
	}
	if refresh.Name != "__Host-shinsou_session" || csrf.Name != "__Host-shinsou_csrf" {
		t.Errorf("over TLS the cookies carry the __Host- prefix: %s %s", refresh.Name, csrf.Name)
	}
	max := int(e.cfg.WebSessionMax.Seconds())
	if !refresh.HttpOnly || refresh.SameSite != http.SameSiteStrictMode || refresh.Path != "/" || !refresh.Secure || refresh.Domain != "" || refresh.MaxAge > max || refresh.MaxAge < max-10 {
		t.Errorf("session cookie attributes wrong: %+v", refresh)
	}
	if csrf.HttpOnly || csrf.SameSite != http.SameSiteStrictMode || csrf.Path != "/" || !csrf.Secure || csrf.Domain != "" || csrf.MaxAge != refresh.MaxAge || csrf.Value == "" {
		t.Errorf("csrf cookie attributes wrong: %+v", csrf)
	}
	if !r.cleared("shinsou_refresh") {
		t.Errorf("the old design's cookie is cleared: %+v", r.Cookies)
	}
	if len(refresh.Value) != 43 {
		t.Errorf("session token = %q", refresh.Value)
	}
	var s webSession
	mustJSON(t, r.Body, &s)
	if s.Device.Platform != "web" || s.Device.Name != "Chrome on macOS" || s.User.Username != "alice" || s.AccessToken == "" {
		t.Fatalf("unexpected session: %+v", s)
	}
	expect[map[string]any](e, 200, "GET", "/api/v1/me", s.AccessToken, nil)

	// An explicit device name wins; an unknown User-Agent falls back to a generic label.
	r2 := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "correct horse", "deviceName": "Reading room"}, nil)
	var s2 webSession
	mustJSON(t, r2.Body, &s2)
	if r2.Status != 200 || s2.Device.Name != "Reading room" {
		t.Fatalf("login: %d %s", r2.Status, r2.Body)
	}
	r3 := e.webLogin("alice")
	var s3 webSession
	mustJSON(t, r3.Body, &s3)
	if s3.Device.Name != "Web browser" {
		t.Fatalf("default device name = %q", s3.Device.Name)
	}
	if e.webLogin("alice", "Origin", "https://evil.example").Status != 403 {
		t.Fatal("cross-origin login must be refused")
	}
	bad := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "nope nope"}, nil)
	if bad.Status != 401 || bad.errCode() != "invalid_credentials" {
		t.Fatalf("bad password: %d %s", bad.Status, bad.Body)
	}
	if e.rawCall("POST", "/api/v1/web/register", map[string]any{"username": "al", "password": "correct horse"}, nil).Status != 422 {
		t.Fatal("validation errors keep their status")
	}
}

func TestWebCookiesFallBackToPlainNamesWithoutTLS(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.PublicURL = "http://localhost:8080" })
	r := e.webRegister("alice")
	if r.Status != 201 {
		t.Fatalf("status %d: %s", r.Status, r.Body)
	}
	sess, csrf := r.cookie("shinsou_session"), r.cookie("shinsou_csrf")
	if sess == nil || csrf == nil || r.cookie("__Host-shinsou_session") != nil || r.cookie("__Host-shinsou_csrf") != nil {
		t.Fatalf("plain names only: %+v", r.Cookies)
	}
	if sess.Secure || csrf.Secure || sess.Path != "/api/v1/web" || csrf.Path != "/" || !sess.HttpOnly || csrf.HttpOnly || sess.SameSite != http.SameSiteStrictMode {
		t.Fatalf("fallback attributes: %+v %+v", sess, csrf)
	}
	// they work: the server accepts the plain names
	rr := e.rawCall("POST", "/api/v1/web/refresh", nil, r.Cookies, "X-CSRF-Token", csrf.Value)
	if rr.Status != 200 {
		t.Fatalf("refresh with the plain names: %d %s", rr.Status, rr.Body)
	}
}

// With both names present the __Host- one wins.
func TestHostCookieWinsOverThePlainName(t *testing.T) {
	e := newEnv(t)
	a, b := e.webRegister("alice"), e.webRegister("bob")
	cookies := []*http.Cookie{
		{Name: "__Host-shinsou_session", Value: a.sessionCookie().Value},
		{Name: "shinsou_session", Value: b.sessionCookie().Value},
	}
	r := e.rawCall("POST", "/api/v1/web/refresh", nil, cookies, "X-CSRF-Token", a.csrfCookie().Value)
	var tok struct {
		AccessToken string `json:"accessToken"`
	}
	mustJSON(t, r.Body, &tok)
	if r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if me := expect[struct {
		Username string `json:"username"`
	}](e, 200, "GET", "/api/v1/me", tok.AccessToken, nil); me.Username != "alice" {
		t.Fatalf("the plain name won: %s", me.Username)
	}
}

func TestWebRefreshDoesNotRotateAndCanRunInParallel(t *testing.T) {
	e := newEnv(t)
	reg := e.webRegister("alice")
	var s0 webSession
	mustJSON(t, reg.Body, &s0)
	csrf := reg.csrfCookie().Value
	one := func() (rawResp, string) {
		r := e.rawCall("POST", "/api/v1/web/refresh", nil, reg.Cookies, "X-CSRF-Token", csrf)
		var tok struct {
			AccessToken string `json:"accessToken"`
			UserID      string `json:"userId"`
			SessionID   string `json:"sessionId"`
			ExpiresAt   int64  `json:"sessionExpiresAt"`
		}
		mustJSON(t, r.Body, &tok)
		if r.Status == 200 && (tok.AccessToken == "" || tok.UserID == "" || tok.SessionID == "" || tok.ExpiresAt == 0 || strings.Contains(string(r.Body), "refresh")) {
			t.Errorf("unexpected body: %s", r.Body)
		}
		return r, tok.AccessToken
	}
	seen := map[string]bool{s0.AccessToken: true}
	for i := 0; i < 20; i++ {
		r, tok := one()
		if r.Status != 200 || len(r.Cookies) != 0 || r.Header.Get("Set-Cookie") != "" {
			t.Fatalf("refresh %d: %d %s (cookies %v)", i, r.Status, r.Body, r.Cookies)
		}
		if seen[tok] {
			t.Fatalf("refresh %d repeated an access token", i)
		}
		seen[tok] = true
	}
	// 20 at once
	type res struct {
		r   rawResp
		tok string
	}
	out := make(chan res, 20)
	for i := 0; i < 20; i++ {
		go func() { r, tok := one(); out <- res{r, tok} }()
	}
	parallel := map[string]bool{}
	for i := 0; i < 20; i++ {
		x := <-out
		if x.r.Status != 200 || len(x.r.Cookies) != 0 || parallel[x.tok] || seen[x.tok] {
			t.Fatalf("parallel refresh: %d %s", x.r.Status, x.r.Body)
		}
		parallel[x.tok] = true
	}
	// the device is not revoked, and every access token issued earlier still works
	for tok := range seen {
		expect[map[string]any](e, 200, "GET", "/api/v1/me", tok, nil)
	}
	for tok := range parallel {
		expect[map[string]any](e, 200, "GET", "/api/v1/me", tok, nil)
	}
	if n := countWhere(t, e, `select count(*) from devices where id = $1 and revoked_at is null`, s0.Device.ID); n != 1 {
		t.Fatal("the device was revoked")
	}
}

func TestWebRefreshNeedsCookieAndCSRF(t *testing.T) {
	e := newEnv(t)
	a := e.webRegister("alice")
	b := e.webRegister("bob")
	acookies, acsrf := a.Cookies, a.csrfCookie().Value
	bcsrf := b.csrfCookie().Value

	noCookie := e.rawCall("POST", "/api/v1/web/refresh", nil, nil, "X-CSRF-Token", acsrf)
	if noCookie.Status != 401 || len(noCookie.Cookies) != 0 { // a refresh never writes or clears the session cookies
		t.Fatalf("no cookie: %d %s", noCookie.Status, noCookie.Body)
	}
	for name, hdr := range map[string][]string{
		"missing header":  nil,
		"wrong token":     {"X-CSRF-Token", "AAAA"},
		"other sessions":  {"X-CSRF-Token", bcsrf},
		"empty":           {"X-CSRF-Token", ""},
		"origin mismatch": {"X-CSRF-Token", acsrf, "Origin", "https://evil.example"},
		"null origin":     {"X-CSRF-Token", acsrf, "Origin", "null"},
	} {
		r := e.rawCall("POST", "/api/v1/web/refresh", nil, acookies, hdr...)
		if r.Status != 403 || r.errCode() != "csrf_failed" {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
		if len(r.Cookies) != 0 {
			t.Errorf("%s: a CSRF failure must not touch the cookies", name)
		}
	}
	// The token still works after all the failures, from either allowed origin.
	for _, origin := range []string{"", "https://sync.test", e.srv.URL} {
		hdr := []string{"X-CSRF-Token", acsrf}
		if origin != "" {
			hdr = append(hdr, "Origin", origin)
		}
		r := e.rawCall("POST", "/api/v1/web/refresh", nil, acookies, hdr...)
		if r.Status != 200 {
			t.Fatalf("origin %q: %d %s", origin, r.Status, r.Body)
		}
		if len(r.Cookies) != 0 {
			t.Fatalf("a refresh must not write cookies: %+v", r.Cookies)
		}
	}
}

func TestWebLogout(t *testing.T) {
	e := newEnv(t)
	reg := e.webRegister("alice")
	var s webSession
	mustJSON(t, reg.Body, &s)
	csrf := reg.csrfCookie().Value

	if r := e.rawCall("POST", "/api/v1/web/logout", nil, reg.Cookies); r.Status != 403 || r.errCode() != "csrf_failed" {
		t.Fatalf("logout without csrf: %d %s", r.Status, r.Body)
	}
	if r := e.rawCall("POST", "/api/v1/web/logout", nil, reg.Cookies, "X-CSRF-Token", csrf, "Origin", "https://evil.example"); r.Status != 403 {
		t.Fatalf("logout with a foreign origin: %d", r.Status)
	}
	expect[map[string]any](e, 200, "GET", "/api/v1/me", s.AccessToken, nil)

	r := e.rawCall("POST", "/api/v1/web/logout", nil, reg.Cookies, "X-CSRF-Token", csrf)
	if r.Status != 204 || !r.cleared("__Host-shinsou_session") || !r.cleared("__Host-shinsou_csrf") || !r.cleared("shinsou_session") {
		t.Fatalf("logout: %d %+v", r.Status, r.Cookies)
	}
	e.expectErr(401, "unauthorized", "GET", "/api/v1/me", s.AccessToken, nil)
	if again := e.rawCall("POST", "/api/v1/web/refresh", nil, reg.Cookies, "X-CSRF-Token", csrf); again.Status != 401 {
		t.Fatalf("refresh after logout: %d", again.Status)
	}
	// Without a cookie there is nothing to protect: still 204 and the cookies are cleared.
	if r := e.rawCall("POST", "/api/v1/web/logout", nil, nil); r.Status != 204 || !r.cleared("__Host-shinsou_session") {
		t.Fatalf("anonymous logout: %d", r.Status)
	}
}

func TestWebAndAppEndpointsCoexist(t *testing.T) {
	e := newEnv(t)
	reg := e.webRegister("alice")
	if reg.Status != 201 {
		t.Fatal(reg.Status)
	}
	app := e.login("alice", "correct horse", "phone") // /auth/login still returns the refresh token in the body
	if app.RefreshToken == "" {
		t.Fatal("the app endpoints keep returning the refresh token")
	}
	tok := expect[map[string]any](e, 200, "POST", "/api/v1/auth/refresh", "", map[string]any{"refreshToken": app.RefreshToken})
	if tok["refreshToken"] == nil {
		t.Fatal("/auth/refresh keeps returning a rotated refresh token")
	}
}

func TestWebAndAuthEndpointsShareTheIPLimiter(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.AuthRatePerMinute, c.AuthRateBurst = 1, 3 })
	bad := map[string]any{"username": "nobody", "password": "whatever1", "device": deviceInfo("p")}
	if st, _ := e.call("POST", "/api/v1/auth/login", "", bad); st != 401 {
		t.Fatalf("first: %d", st)
	}
	if r := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "nobody", "password": "whatever1"}, nil); r.Status != 401 {
		t.Fatalf("second: %d", r.Status)
	}
	if r := e.rawCall("POST", "/api/v1/web/refresh", nil, nil); r.Status != 401 {
		t.Fatalf("third: %d", r.Status)
	}
	r := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "nobody", "password": "whatever1"}, nil)
	if r.Status != 429 || r.errCode() != "rate_limited" || r.Header.Get("Retry-After") == "" {
		t.Fatalf("limited: %d %s", r.Status, r.Body)
	}
	if st, _ := e.call("POST", "/api/v1/auth/login", "", bad); st != 429 {
		t.Fatalf("the app endpoint shares the bucket: %d", st)
	}
}

// webDevices lists the signed-in devices of the session's account.
func (e *env) webDevices(token string) []struct {
	ID       string `json:"id"`
	Platform string `json:"platform"`
	Current  bool   `json:"current"`
} {
	e.t.Helper()
	out := expect[struct {
		Devices []struct {
			ID       string `json:"id"`
			Platform string `json:"platform"`
			Current  bool   `json:"current"`
		} `json:"devices"`
	}](e, 200, "GET", "/api/v1/devices", token, nil)
	return out.Devices
}

func TestWebSigningInAgainFromTheSameBrowserKeepsOneDevice(t *testing.T) {
	e := newEnv(t)
	reg := e.webRegister("alice")
	var first webSession
	mustJSON(t, reg.Body, &first)
	browser := reg.cookie("shinsou_device")
	if browser == nil || !browser.HttpOnly || browser.Path != "/api/v1/web" || browser.MaxAge <= 0 {
		t.Fatalf("device cookie: %+v", browser)
	}
	csrf := reg.csrfCookie().Value

	// The session is lost without a sign-out (cookies expired, storage cleared by hand): only the
	// device cookie comes back.
	again := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "correct horse"},
		[]*http.Cookie{browser})
	var second webSession
	mustJSON(t, again.Body, &second)
	if again.Status != 200 || second.Device.ID != first.Device.ID {
		t.Fatalf("second sign-in: %d device %s, want %s", again.Status, second.Device.ID, first.Device.ID)
	}
	if c := again.cookie("shinsou_device"); c == nil || c.Value != browser.Value {
		t.Fatalf("device cookie changed: %+v", c)
	}
	if got := e.webDevices(second.AccessToken); len(got) != 1 || !got[0].Current {
		t.Fatalf("devices after the second sign-in: %+v", got)
	}
	// The session it replaced is over.
	if r := e.rawCall("POST", "/api/v1/web/refresh", nil, reg.Cookies, "X-CSRF-Token", csrf); r.Status != 401 {
		t.Fatalf("refresh with the replaced session: %d", r.Status)
	}
	if got := e.webDevices(second.AccessToken); len(got) != 1 {
		t.Fatalf("devices after the stale refresh: %+v", got)
	}

	// Signing out and in again is still one device, and what was issued before the sign-out stays dead.
	out := e.rawCall("POST", "/api/v1/web/logout", nil, again.Cookies, "X-CSRF-Token", again.csrfCookie().Value)
	if out.Status != 204 || out.cookie("shinsou_device") != nil {
		t.Fatalf("logout: %d %+v", out.Status, out.Cookies)
	}
	third := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "correct horse"},
		[]*http.Cookie{browser})
	var s3 webSession
	mustJSON(t, third.Body, &s3)
	if got := e.webDevices(s3.AccessToken); len(got) != 1 {
		t.Fatalf("devices after signing out and in: %+v", got)
	}
	e.expectErr(401, "unauthorized", "GET", "/api/v1/me", second.AccessToken, nil)

	// Another browser is another device.
	other := e.webLogin("alice")
	var s4 webSession
	mustJSON(t, other.Body, &s4)
	if other.cookie("shinsou_device").Value == browser.Value || len(e.webDevices(s4.AccessToken)) != 2 {
		t.Fatalf("a second browser did not get its own device")
	}
}

func TestWebSignInEndsTheSessionTheBrowserHeld(t *testing.T) {
	e := newEnv(t)
	// A session from before browsers had a device cookie: the refresh cookie alone identifies it.
	reg := e.webRegister("alice")
	var old webSession
	mustJSON(t, reg.Body, &old)
	legacy := []*http.Cookie{reg.sessionCookie(), reg.csrfCookie()}

	again := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "correct horse"}, legacy)
	var s webSession
	mustJSON(t, again.Body, &s)
	if again.Status != 200 || s.Device.ID == old.Device.ID {
		t.Fatalf("sign-in over a legacy session: %d", again.Status)
	}
	if got := e.webDevices(s.AccessToken); len(got) != 1 || got[0].ID != s.Device.ID {
		t.Fatalf("devices: %+v", got)
	}
	e.expectErr(401, "unauthorized", "GET", "/api/v1/me", old.AccessToken, nil)

	// The same browser, two accounts: each account sees its own device only.
	bob := e.rawCall("POST", "/api/v1/web/register", map[string]any{"username": "bob", "password": "correct horse"}, again.Cookies)
	var sb webSession
	mustJSON(t, bob.Body, &sb)
	if bob.Status != 201 || len(e.webDevices(sb.AccessToken)) != 1 {
		t.Fatalf("second account in the same browser: %d", bob.Status)
	}
	// Alice's session in this browser ended when bob's replaced it.
	e.expectErr(401, "unauthorized", "GET", "/api/v1/me", s.AccessToken, nil)

	// A malformed device cookie is ignored and replaced.
	bad := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "correct horse"},
		[]*http.Cookie{{Name: "shinsou_device", Value: "x"}})
	if c := bad.cookie("shinsou_device"); bad.Status != 200 || c == nil || len(c.Value) != 43 {
		t.Fatalf("malformed device cookie: %d %+v", bad.Status, c)
	}
}

func TestWebConcurrentSignInsFromOneBrowserShareOneDevice(t *testing.T) {
	e := newEnv(t)
	reg := e.webRegister("alice")
	browser := []*http.Cookie{reg.cookie("shinsou_device")}
	csrf := reg.csrfCookie().Value
	if r := e.rawCall("POST", "/api/v1/web/logout", nil, reg.Cookies, "X-CSRF-Token", csrf); r.Status != 204 {
		t.Fatalf("logout: %d", r.Status)
	}
	const n = 6
	tokens := make(chan string, n)
	for range n {
		go func() {
			r := e.rawCall("POST", "/api/v1/web/login", map[string]any{"username": "alice", "password": "correct horse"}, browser)
			var s webSession
			if r.Status == 200 {
				mustJSON(t, r.Body, &s)
			}
			tokens <- s.AccessToken
		}()
	}
	var token string
	for range n {
		if got := <-tokens; got == "" {
			t.Error("a concurrent sign-in failed")
		} else {
			token = got
		}
	}
	if got := e.webDevices(token); len(got) != 1 {
		t.Fatalf("devices after concurrent sign-ins: %+v", got)
	}
}
