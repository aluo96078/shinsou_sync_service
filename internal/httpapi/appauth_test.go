package httpapi_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func pkcePair(t *testing.T) (verifier, challenge string) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	verifier = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

const appRedirect = "shinsou://auth/callback"

func appDevice() map[string]any {
	return map[string]any{"name": "Pixel 9", "platform": "android", "appVersion": "2.0.0"}
}

// appComplete asks the page endpoint for a code and returns it with the PKCE verifier.
func (e *env) appComplete(token, intent, redirect string, extra map[string]any) (code, verifier string) {
	e.t.Helper()
	verifier, challenge := pkcePair(e.t)
	body := map[string]any{"intent": intent, "redirectUri": redirect, "codeChallenge": challenge, "state": "st4te", "device": appDevice()}
	for k, v := range extra {
		body[k] = v
	}
	out := expect[struct {
		RedirectURL string `json:"redirectUrl"`
	}](e, 200, "POST", "/api/v1/web/app-auth/complete", token, body)
	u, err := url.Parse(out.RedirectURL)
	if err != nil || !strings.HasPrefix(out.RedirectURL, redirect+"?") || u.Query().Get("state") != "st4te" {
		e.t.Fatalf("redirect url %q: %v", out.RedirectURL, err)
	}
	return u.Query().Get("code"), verifier
}

type tokenBody = map[string]any

func tok(code, verifier, redirect string) tokenBody {
	return tokenBody{"code": code, "code_verifier": verifier, "redirect_uri": redirect}
}

func TestAppAuthLoginExchange(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	code, verifier := e.appComplete(alice.AccessToken, "login", appRedirect, nil)

	s := expect[struct {
		session
		Intent       string  `json:"intent"`
		SealedPRF    *string `json:"sealedPrf"`
		CredentialID *string `json:"credentialId"`
	}](e, 200, "POST", "/api/v1/auth/app/token", "", tok(code, verifier, appRedirect))
	if s.AccessToken == "" || s.RefreshToken == "" || s.User.Username != "alice" || s.Intent != "login" || s.SealedPRF != nil {
		t.Fatalf("unexpected exchange result %+v", s)
	}
	if s.Device.ID == alice.Device.ID {
		t.Fatal("the app must get its own device")
	}
	// The new session works, and it is the device described by the page.
	devs := expect[struct {
		Devices []struct {
			Name string `json:"name"`
		} `json:"devices"`
	}](e, 200, "GET", "/api/v1/devices", s.AccessToken, nil)
	found := false
	for _, d := range devs.Devices {
		found = found || d.Name == "Pixel 9"
	}
	if !found {
		t.Fatalf("device Pixel 9 missing: %+v", devs)
	}
	// A code works once.
	e.expectErr(400, "invalid_grant", "POST", "/api/v1/auth/app/token", "", tok(code, verifier, appRedirect))
}

func TestAppAuthGrantFailures(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")

	t.Run("wrong verifier burns the code", func(t *testing.T) {
		code, verifier := e.appComplete(alice.AccessToken, "login", appRedirect, nil)
		other, _ := pkcePair(t)
		e.expectErr(400, "invalid_grant", "POST", "/api/v1/auth/app/token", "", tok(code, other, appRedirect))
		e.expectErr(400, "invalid_grant", "POST", "/api/v1/auth/app/token", "", tok(code, verifier, appRedirect))
	})
	t.Run("malformed verifier", func(t *testing.T) {
		code, _ := e.appComplete(alice.AccessToken, "login", appRedirect, nil)
		e.expectErr(400, "invalid_grant", "POST", "/api/v1/auth/app/token", "", tok(code, "short", appRedirect))
	})
	t.Run("wrong redirect", func(t *testing.T) {
		code, verifier := e.appComplete(alice.AccessToken, "login", appRedirect, nil)
		e.expectErr(400, "invalid_grant", "POST", "/api/v1/auth/app/token", "", tok(code, verifier, "http://127.0.0.1:5555/callback"))
		e.expectErr(400, "invalid_grant", "POST", "/api/v1/auth/app/token", "", tok(code, verifier, appRedirect))
	})
	t.Run("unknown code", func(t *testing.T) {
		_, verifier := pkcePair(t)
		e.expectErr(400, "invalid_grant", "POST", "/api/v1/auth/app/token", "", tok("nope", verifier, appRedirect))
	})
	t.Run("expired", func(t *testing.T) {
		code, verifier := e.appComplete(alice.AccessToken, "login", appRedirect, nil)
		if _, err := e.pool.Exec(context.Background(), `update app_auth_codes set expires_at = now() - interval '1 second'`); err != nil {
			t.Fatal(err)
		}
		e.expectErr(400, "invalid_grant", "POST", "/api/v1/auth/app/token", "", tok(code, verifier, appRedirect))
	})
	t.Run("suspended account", func(t *testing.T) {
		code, verifier := e.appComplete(alice.AccessToken, "register", appRedirect, nil)
		if _, err := e.pool.Exec(context.Background(), `update users set status = 'suspended' where username = 'alice'`); err != nil {
			t.Fatal(err)
		}
		defer e.pool.Exec(context.Background(), `update users set status = 'active' where username = 'alice'`)
		e.expectErr(403, "forbidden", "POST", "/api/v1/auth/app/token", "", tok(code, verifier, appRedirect))
	})
}

func TestAppAuthCompleteValidation(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	_, challenge := pkcePair(t)
	base := func() map[string]any {
		return map[string]any{"intent": "login", "redirectUri": appRedirect, "codeChallenge": challenge, "state": "s", "device": appDevice()}
	}
	for _, mutate := range map[string]func(map[string]any){
		"bad intent":        func(b map[string]any) { b["intent"] = "root" },
		"other scheme":      func(b map[string]any) { b["redirectUri"] = "https://evil.test/callback" },
		"extra path":        func(b map[string]any) { b["redirectUri"] = "shinsou://auth/callback/x" },
		"query":             func(b map[string]any) { b["redirectUri"] = "shinsou://auth/callback?a=1" },
		"localhost name":    func(b map[string]any) { b["redirectUri"] = "http://localhost:5555/callback" },
		"privileged port":   func(b map[string]any) { b["redirectUri"] = "http://127.0.0.1:80/callback" },
		"port 1023":         func(b map[string]any) { b["redirectUri"] = "http://127.0.0.1:1023/callback" },
		"port too large":    func(b map[string]any) { b["redirectUri"] = "http://127.0.0.1:65536/callback" },
		"https loopback":    func(b map[string]any) { b["redirectUri"] = "https://127.0.0.1:5555/callback" },
		"userinfo":          func(b map[string]any) { b["redirectUri"] = "http://a@127.0.0.1:5555/callback" },
		"short challenge":   func(b map[string]any) { b["codeChallenge"] = "abc" },
		"empty state":       func(b map[string]any) { b["state"] = "" },
		"state with spaces": func(b map[string]any) { b["state"] = "a b" },
		"web device": func(b map[string]any) {
			b["device"] = map[string]any{"name": "x", "platform": "web", "appVersion": "1"}
		},
		"no device":         func(b map[string]any) { delete(b, "device") },
		"sealed w/o assert": func(b map[string]any) { b["sealedPrf"] = base64.RawURLEncoding.EncodeToString(make([]byte, 100)) },
		"enroll w/o assert": func(b map[string]any) { b["intent"] = "enroll" },
		"prf w/o assert":    func(b map[string]any) { b["intent"] = "prf" },
	} {
		b := base()
		mutate(b)
		e.expectErr(422, "validation_failed", "POST", "/api/v1/web/app-auth/complete", alice.AccessToken, b)
	}
	for _, ok := range []string{"http://127.0.0.1:1024/callback", "http://127.0.0.1:65535/callback", "http://127.0.0.1:49152/callback"} {
		b := base()
		b["redirectUri"] = ok
		e.call("POST", "/api/v1/web/app-auth/complete", alice.AccessToken, b)
	}
	// Needs a signed-in browser session, a same-origin request, and a recent confirmation.
	e.expectErr(401, "unauthorized", "POST", "/api/v1/web/app-auth/complete", "", base())
	e.expectErr(403, "csrf_failed", "POST", "/api/v1/web/app-auth/complete", alice.AccessToken, base(), "Origin", "https://evil.test")
	e.expireReauth(alice.User.ID)
	e.expectErr(403, "reauth_required", "POST", "/api/v1/web/app-auth/complete", alice.AccessToken, base())
}

func TestAppAuthPRFIntents(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	bob := e.register("bob")
	a := newAuthenticator(t)
	a.PRF = true
	pk := e.addPasskey(alice.AccessToken, a, "key")
	if !pk.PRFCapable {
		t.Fatal("passkey should be prf capable")
	}

	assertion := func(token string, auth interface {
		Get(json.RawMessage) json.RawMessage
	}) map[string]any {
		oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/web/reauth/options", token, map[string]any{"intent": "app_auth"})
		var opts struct {
			Extensions struct {
				PRF struct {
					Eval struct {
						First string `json:"first"`
					} `json:"eval"`
				} `json:"prf"`
			} `json:"extensions"`
		}
		if err := json.Unmarshal(oc.PublicKey, &opts); err != nil {
			t.Fatal(err)
		}
		salt := sha256.Sum256([]byte("shinsou-e2ee-prf-v1|" + base64.RawURLEncoding.EncodeToString(a.UserHandle)))
		if opts.Extensions.PRF.Eval.First != base64.RawURLEncoding.EncodeToString(salt[:]) {
			t.Fatalf("prf eval salt %q does not match the spec salt", opts.Extensions.PRF.Eval.First)
		}
		return map[string]any{"ceremonyId": oc.CeremonyID, "credential": auth.Get(oc.PublicKey)}
	}
	sealed := base64.RawURLEncoding.EncodeToString(make([]byte, 120))

	for _, intent := range []string{"prf", "enroll"} {
		t.Run(intent, func(t *testing.T) {
			extra := assertion(alice.AccessToken, a)
			extra["sealedPrf"] = sealed
			code, verifier := e.appComplete(alice.AccessToken, intent, appRedirect, extra)

			// No bearer token: 401, and the code is still good.
			e.expectErr(401, "unauthorized", "POST", "/api/v1/auth/app/token", "", tok(code, verifier, appRedirect))
			// Someone else's token: refused, and the code is spent.
			e.expectErr(400, "invalid_grant", "POST", "/api/v1/auth/app/token", bob.AccessToken, tok(code, verifier, appRedirect))
			e.expectErr(400, "invalid_grant", "POST", "/api/v1/auth/app/token", alice.AccessToken, tok(code, verifier, appRedirect))

			code, verifier = e.appComplete(alice.AccessToken, intent, appRedirect, func() map[string]any {
				x := assertion(alice.AccessToken, a)
				x["sealedPrf"] = sealed
				return x
			}())
			var devicesBefore int
			_ = e.pool.QueryRow(context.Background(), `select count(*) from devices where user_id = $1`, alice.User.ID).Scan(&devicesBefore)
			raw := expect[map[string]any](e, 200, "POST", "/api/v1/auth/app/token", alice.AccessToken, tok(code, verifier, appRedirect))
			if raw["sealedPrf"] != sealed || raw["credentialId"] != pk.CredentialID || raw["intent"] != intent {
				t.Fatalf("result %v", raw)
			}
			if _, ok := raw["accessToken"]; ok {
				t.Fatalf("enroll/prf must not create a session: %v", raw)
			}
			var devicesAfter int
			_ = e.pool.QueryRow(context.Background(), `select count(*) from devices where user_id = $1`, alice.User.ID).Scan(&devicesAfter)
			if devicesAfter != devicesBefore {
				t.Fatalf("devices %d -> %d", devicesBefore, devicesAfter)
			}
		})
	}

	t.Run("prf needs the sealed value", func(t *testing.T) {
		e.expectErr(422, "validation_failed", "POST", "/api/v1/web/app-auth/complete", alice.AccessToken,
			func() map[string]any {
				_, ch := pkcePair(t)
				x := assertion(alice.AccessToken, a)
				x["intent"], x["redirectUri"], x["codeChallenge"], x["state"], x["device"] = "prf", appRedirect, ch, "s", appDevice()
				return x
			}())
	})

	t.Run("login hands PRF over with an assertion", func(t *testing.T) {
		extra := assertion(alice.AccessToken, a)
		extra["sealedPrf"] = sealed
		e.expireReauth(alice.User.ID) // the assertion itself is the fresh confirmation
		code, verifier := e.appComplete(alice.AccessToken, "login", appRedirect, extra)
		s := expect[map[string]any](e, 200, "POST", "/api/v1/auth/app/token", "", tok(code, verifier, appRedirect))
		if s["accessToken"] == nil || s["sealedPrf"] != sealed || s["credentialId"] != pk.CredentialID {
			t.Fatalf("result %v", s)
		}
	})

	t.Run("the assertion must belong to the caller", func(t *testing.T) {
		oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/web/reauth/options", alice.AccessToken, map[string]any{"intent": "app_auth"})
		_, ch := pkcePair(t)
		e.expectErr(400, "bad_request", "POST", "/api/v1/web/app-auth/complete", bob.AccessToken, map[string]any{
			"intent": "prf", "redirectUri": appRedirect, "codeChallenge": ch, "state": "s", "device": appDevice(),
			"sealedPrf": sealed, "ceremonyId": oc.CeremonyID, "credential": a.Get(oc.PublicKey)})
	})
}

func TestAppAuthInstanceInfo(t *testing.T) {
	e := newEnv(t)
	info := expect[struct {
		AppAuth struct {
			AuthorizePath string `json:"authorizePath"`
			TokenPath     string `json:"tokenPath"`
		} `json:"appAuth"`
	}](e, 200, "GET", "/.well-known/shinsou", "", nil)
	if info.AppAuth.AuthorizePath != "/app-auth" || info.AppAuth.TokenPath != "/api/v1/auth/app/token" {
		t.Fatalf("%+v", info)
	}
}

// reauth 交接：Passkey 斷言即確認；兌換時只更新 Bearer 裝置的 reauth_at，不建立工作階段。
func TestAppAuthReauthIntent(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	bob := e.register("bob")
	a := newAuthenticator(t)
	e.addPasskey(alice.AccessToken, a, "key")
	pk := expect[struct {
		Passkeys []struct {
			CredentialID string `json:"credentialId"`
		} `json:"passkeys"`
	}](e, 200, "GET", "/api/v1/me/passkeys", alice.AccessToken, nil).Passkeys[0]

	assertion := func() map[string]any {
		oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/web/reauth/options", alice.AccessToken, map[string]any{"intent": "app_auth"})
		return map[string]any{"ceremonyId": oc.CeremonyID, "credential": a.Get(oc.PublicKey)}
	}
	// App 先用 login 交接取得自己的裝置與權杖。
	loginCode, loginVerifier := e.appComplete(alice.AccessToken, "login", appRedirect, nil)
	app := expect[session](e, 200, "POST", "/api/v1/auth/app/token", "", tok(loginCode, loginVerifier, appRedirect))
	reauthAt := func(id string) *string {
		var s *string
		if err := e.pool.QueryRow(context.Background(), `select reauth_at::text from devices where id = $1::uuid`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if _, err := e.pool.Exec(context.Background(), `update devices set reauth_at = null where id = $1::uuid`, app.Device.ID); err != nil {
		t.Fatal(err)
	}
	webBefore := reauthAt(alice.Device.ID)

	t.Run("complete validation", func(t *testing.T) {
		_, ch := pkcePair(t)
		base := func() map[string]any {
			return map[string]any{"intent": "reauth", "redirectUri": appRedirect, "codeChallenge": ch, "state": "s", "device": appDevice()}
		}
		// 沒有斷言（即使網頁工作階段剛確認過）。
		e.expectErr(422, "validation_failed", "POST", "/api/v1/web/app-auth/complete", alice.AccessToken, base())
		// 不接受 sealedPrf。
		b := base()
		for k, v := range assertion() {
			b[k] = v
		}
		b["sealedPrf"] = base64.RawURLEncoding.EncodeToString(make([]byte, 100))
		e.expectErr(422, "validation_failed", "POST", "/api/v1/web/app-auth/complete", alice.AccessToken, b)
	})

	t.Run("bearer rules", func(t *testing.T) {
		code, verifier := e.appComplete(alice.AccessToken, "reauth", appRedirect, assertion())
		e.expectErr(401, "unauthorized", "POST", "/api/v1/auth/app/token", "", tok(code, verifier, appRedirect))
		e.expectErr(400, "invalid_grant", "POST", "/api/v1/auth/app/token", bob.AccessToken, tok(code, verifier, appRedirect))
		e.expectErr(400, "invalid_grant", "POST", "/api/v1/auth/app/token", app.AccessToken, tok(code, verifier, appRedirect))
		if reauthAt(app.Device.ID) != nil {
			t.Fatal("a refused exchange must not touch reauth_at")
		}
	})

	t.Run("success", func(t *testing.T) {
		var devicesBefore int
		_ = e.pool.QueryRow(context.Background(), `select count(*) from devices where user_id = $1`, alice.User.ID).Scan(&devicesBefore)
		// 斷言本身就是確認：網頁工作階段過期也能完成。
		e.expireReauth(alice.User.ID)
		webBefore = reauthAt(alice.Device.ID)
		code, verifier := e.appComplete(alice.AccessToken, "reauth", appRedirect, assertion())
		raw := expect[map[string]any](e, 200, "POST", "/api/v1/auth/app/token", app.AccessToken, tok(code, verifier, appRedirect))
		if raw["intent"] != "reauth" || raw["ok"] != true || raw["credentialId"] != pk.CredentialID {
			t.Fatalf("result %v", raw)
		}
		for _, k := range []string{"accessToken", "sealedPrf"} {
			if _, ok := raw[k]; ok {
				t.Fatalf("reauth must not return %s: %v", k, raw)
			}
		}
		if reauthAt(app.Device.ID) == nil {
			t.Fatal("the app device's reauth_at was not set")
		}
		if got := reauthAt(alice.Device.ID); (got == nil) != (webBefore == nil) || (got != nil && *got != *webBefore) {
			t.Fatal("the web device's reauth_at must stay untouched")
		}
		var devicesAfter int
		_ = e.pool.QueryRow(context.Background(), `select count(*) from devices where user_id = $1`, alice.User.ID).Scan(&devicesAfter)
		if devicesAfter != devicesBefore {
			t.Fatalf("devices %d -> %d", devicesBefore, devicesAfter)
		}
	})
}
