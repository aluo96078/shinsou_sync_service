package httpapi_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/aluo96078/shinsou_sync_service/internal/auth"
	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/instance"
	"github.com/aluo96078/shinsou_sync_service/internal/testutil"
)

const (
	rpOrigin = "https://sync.test"
	rpID     = "sync.test"
)

type ceremonyResp struct {
	CeremonyID string          `json:"ceremonyId"`
	PublicKey  json.RawMessage `json:"publicKey"`
}

type passkeyResp struct {
	ID           string   `json:"id"`
	CredentialID string   `json:"credentialId"`
	Name         string   `json:"name"`
	PRFCapable   bool     `json:"prfCapable"`
	Transports   []string `json:"transports"`
	LastUsedAt   *int64   `json:"lastUsedAt"`
}

func newAuthenticator(t *testing.T) *testutil.Authenticator {
	return testutil.NewAuthenticator(t, rpOrigin, rpID)
}

// expireReauth pretends the device last confirmed the account long ago.
func (e *env) expireReauth(userID string) {
	e.t.Helper()
	if _, err := e.pool.Exec(context.Background(), `update devices set reauth_at = now() - interval '6 minutes' where user_id = $1`, userID); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) addPasskey(token string, a *testutil.Authenticator, name string) passkeyResp {
	e.t.Helper()
	oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/me/passkeys/register/options", token, nil)
	return expect[passkeyResp](e, 201, "POST", "/api/v1/me/passkeys/register/verify", token,
		map[string]any{"ceremonyId": oc.CeremonyID, "credential": a.Create(oc.PublicKey), "name": name})
}

func (e *env) appPasskeyLogin(a *testutil.Authenticator, device string) session {
	e.t.Helper()
	oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/auth/passkey/options", "", nil)
	return expect[session](e, 200, "POST", "/api/v1/auth/passkey/verify", "",
		map[string]any{"ceremonyId": oc.CeremonyID, "credential": a.Get(oc.PublicKey), "device": deviceInfo(device)})
}

// signupPasskey creates a passkey-only account through the app endpoints.
func (e *env) signupPasskey(username string, a *testutil.Authenticator, extra map[string]any) session {
	e.t.Helper()
	body := map[string]any{"username": username}
	for k, v := range extra {
		body[k] = v
	}
	oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/auth/register/passkey/options", "", body)
	body["ceremonyId"], body["credential"], body["device"] = oc.CeremonyID, a.Create(oc.PublicKey), deviceInfo("phone")
	return expect[session](e, 201, "POST", "/api/v1/auth/register/passkey/verify", "", body)
}

func TestPasskeyRegisterAndLogin(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	a := newAuthenticator(t)

	// A fresh sign-in counts as a recent confirmation.
	pk := e.addPasskey(alice.AccessToken, a, "Laptop")
	if pk.Name != "Laptop" || !pk.PRFCapable || pk.CredentialID == "" {
		t.Fatalf("unexpected passkey %+v", pk)
	}
	// After the window the sensitive endpoints refuse until the device confirms again.
	e.expireReauth(alice.User.ID)
	e.expectErr(403, "reauth_required", "POST", "/api/v1/me/passkeys/register/options", alice.AccessToken, nil)
	e.expectErr(403, "reauth_required", "DELETE", "/api/v1/me/passkeys/"+pk.ID, alice.AccessToken, nil)
	e.expectErr(401, "invalid_credentials", "POST", "/api/v1/auth/reauth", alice.AccessToken, map[string]any{"password": "wrong password"})
	expect[any](e, 204, "POST", "/api/v1/auth/reauth", alice.AccessToken, map[string]any{"password": "correct horse"})
	b := newAuthenticator(t)
	e.addPasskey(alice.AccessToken, b, "") // default name

	list := expect[struct {
		Passkeys []passkeyResp `json:"passkeys"`
	}](e, 200, "GET", "/api/v1/me/passkeys", alice.AccessToken, nil)
	if len(list.Passkeys) != 2 || list.Passkeys[1].Name != "Passkey 2" {
		t.Fatalf("unexpected list %+v", list.Passkeys)
	}
	renamed := expect[passkeyResp](e, 200, "PATCH", "/api/v1/me/passkeys/"+pk.ID, alice.AccessToken, map[string]any{"name": "Work laptop"})
	if renamed.Name != "Work laptop" {
		t.Fatalf("rename: %+v", renamed)
	}

	// The passkey signs in an app client: tokens and a device, no username.
	s := e.appPasskeyLogin(a, "tablet")
	if s.User.Username != "alice" || s.AccessToken == "" || s.RefreshToken == "" || s.Device.ID == "" {
		t.Fatalf("unexpected session %+v", s)
	}
	expect[any](e, 200, "GET", "/api/v1/me", s.AccessToken, nil)
	me := expect[struct {
		HasPassword  bool `json:"hasPassword"`
		PasskeyCount int  `json:"passkeyCount"`
	}](e, 200, "GET", "/api/v1/me", s.AccessToken, nil)
	if !me.HasPassword || me.PasskeyCount != 2 {
		t.Fatalf("me flags %+v", me)
	}
	again := e.appPasskeyLogin(a, "tablet2") // the counter moved forward, so this works
	if again.Device.ID == s.Device.ID {
		t.Fatal("a second app sign-in should be a new device")
	}
	list = expect[struct {
		Passkeys []passkeyResp `json:"passkeys"`
	}](e, 200, "GET", "/api/v1/me/passkeys", s.AccessToken, nil)
	if list.Passkeys[0].LastUsedAt == nil {
		t.Fatal("last use was not recorded")
	}

	// The same options cannot be answered twice (the ceremony is single-use).
	oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/auth/passkey/options", "", nil)
	cred := a.Get(oc.PublicKey)
	body := map[string]any{"ceremonyId": oc.CeremonyID, "credential": cred, "device": deviceInfo("x")}
	expect[session](e, 200, "POST", "/api/v1/auth/passkey/verify", "", body)
	e.expectErr(400, "bad_request", "POST", "/api/v1/auth/passkey/verify", "", body)

	// An expired ceremony is refused.
	oc = expect[ceremonyResp](e, 200, "POST", "/api/v1/auth/passkey/options", "", nil)
	if _, err := e.pool.Exec(context.Background(), `update webauthn_ceremonies set expires_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	e.expectErr(400, "bad_request", "POST", "/api/v1/auth/passkey/verify", "",
		map[string]any{"ceremonyId": oc.CeremonyID, "credential": a.Get(oc.PublicKey), "device": deviceInfo("x")})
	if n, err := e.jobs.GCPasskeyTables(context.Background()); err != nil || n < 1 {
		t.Fatalf("gc removed %d, err %v", n, err)
	}

	// An unknown credential is refused.
	stranger := newAuthenticator(t)
	stranger.UserHandle = a.UserHandle
	oc = expect[ceremonyResp](e, 200, "POST", "/api/v1/auth/passkey/options", "", nil)
	e.expectErr(401, "passkey_invalid", "POST", "/api/v1/auth/passkey/verify", "",
		map[string]any{"ceremonyId": oc.CeremonyID, "credential": stranger.Get(oc.PublicKey), "device": deviceInfo("x")})

	// A passkey that skipped user verification is refused.
	nouv := newAuthenticator(t)
	e.addPasskey(alice.AccessToken, nouv, "no uv")
	nouv.SkipUV = true
	oc = expect[ceremonyResp](e, 200, "POST", "/api/v1/auth/passkey/options", "", nil)
	e.expectErr(401, "passkey_invalid", "POST", "/api/v1/auth/passkey/verify", "",
		map[string]any{"ceremonyId": oc.CeremonyID, "credential": nouv.Get(oc.PublicKey), "device": deviceInfo("x")})
}

func TestPasskeyWebLoginUsesSessionCookies(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	a := newAuthenticator(t)
	e.addPasskey(alice.AccessToken, a, "Laptop")

	opt := e.rawCall("POST", "/api/v1/web/passkey/options", nil, nil, "Origin", rpOrigin)
	if opt.Status != 200 {
		t.Fatalf("options: %d %s", opt.Status, opt.Body)
	}
	var oc ceremonyResp
	mustJSON(t, opt.Body, &oc)
	body := map[string]any{"ceremonyId": oc.CeremonyID, "credential": a.Get(oc.PublicKey)}

	// Another site cannot drive the web endpoint.
	evil := e.rawCall("POST", "/api/v1/web/passkey/verify", body, nil, "Origin", "https://evil.test")
	if evil.Status != 403 || evil.errCode() != "csrf_failed" {
		t.Fatalf("cross-origin: %d %s", evil.Status, evil.Body)
	}
	oc = ceremonyResp{}
	mustJSON(t, e.rawCall("POST", "/api/v1/web/passkey/options", nil, nil, "Origin", rpOrigin).Body, &oc)
	body = map[string]any{"ceremonyId": oc.CeremonyID, "credential": a.Get(oc.PublicKey)}
	ok := e.rawCall("POST", "/api/v1/web/passkey/verify", body, nil, "Origin", rpOrigin)
	if ok.Status != 200 {
		t.Fatalf("verify: %d %s", ok.Status, ok.Body)
	}
	if ok.sessionCookie() == nil || ok.csrfCookie() == nil || ok.cookie("shinsou_device") == nil {
		t.Fatalf("missing session cookies: %v", ok.Cookies)
	}
	var ws struct {
		AccessToken  string `json:"accessToken"`
		RefreshToken string `json:"refreshToken"`
		Device       struct {
			Platform string `json:"platform"`
		} `json:"device"`
	}
	mustJSON(t, ok.Body, &ws)
	if ws.AccessToken == "" || ws.RefreshToken != "" || ws.Device.Platform != "web" {
		t.Fatalf("unexpected web session: %s", ok.Body)
	}
}

func TestPasskeyCounterRegression(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	a := newAuthenticator(t)
	e.addPasskey(alice.AccessToken, a, "k")
	login := func(get func(json.RawMessage) json.RawMessage) (int, string) {
		oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/auth/passkey/options", "", nil)
		status, raw := e.call("POST", "/api/v1/auth/passkey/verify", "",
			map[string]any{"ceremonyId": oc.CeremonyID, "credential": get(oc.PublicKey), "device": deviceInfo("p")})
		var ae apiError
		_ = json.Unmarshal(raw, &ae)
		return status, ae.Error.Code
	}
	if st, _ := login(a.Get); st != 200 { // counter 1
		t.Fatalf("first login: %d", st)
	}
	if st, _ := login(func(pk json.RawMessage) json.RawMessage { return a.GetWithCounter(pk, 5) }); st != 200 {
		t.Fatalf("counter 5: %d", st)
	}
	for _, c := range []uint32{5, 3} { // equal and lower both count as regression
		if st, code := login(func(pk json.RawMessage) json.RawMessage { return a.GetWithCounter(pk, c) }); st != 401 || code != "passkey_invalid" {
			t.Fatalf("counter %d: %d %s", c, st, code)
		}
	}
	var n int
	_ = e.pool.QueryRow(context.Background(), `select count(*) from audit_log where action = 'passkey.counter_regression'`).Scan(&n)
	if n != 2 {
		t.Fatalf("counter regressions audited: %d", n)
	}
	// The stored counter did not move back.
	if st, _ := login(func(pk json.RawMessage) json.RawMessage { return a.GetWithCounter(pk, 6) }); st != 200 {
		t.Fatalf("counter 6: %d", st)
	}

	// Synced passkeys always report 0: both zero is fine.
	z := newAuthenticator(t)
	z.ZeroCounter = true
	bob := e.register("bob")
	e.addPasskey(bob.AccessToken, z, "synced")
	for range 3 {
		if st, code := login(z.Get); st != 200 {
			t.Fatalf("zero counter: %d %s", st, code)
		}
	}
	// A counter that appears after being 0 is fine, going back to 0 afterwards is not.
	if st, _ := login(func(pk json.RawMessage) json.RawMessage { return z.GetWithCounter(pk, 2) }); st != 200 {
		t.Fatalf("counter 2 after zeros: %d", st)
	}
	if st, code := login(func(pk json.RawMessage) json.RawMessage { return z.GetWithCounter(pk, 0) }); st != 401 || code != "passkey_invalid" {
		t.Fatalf("back to 0: %d %s", st, code)
	}
}

func TestPasskeySuspendedAccountRejected(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	a := newAuthenticator(t)
	e.addPasskey(alice.AccessToken, a, "k")
	if _, err := e.pool.Exec(context.Background(), `update users set status = 'suspended'`); err != nil {
		t.Fatal(err)
	}
	oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/auth/passkey/options", "", nil)
	e.expectErr(403, "forbidden", "POST", "/api/v1/auth/passkey/verify", "",
		map[string]any{"ceremonyId": oc.CeremonyID, "credential": a.Get(oc.PublicKey), "device": deviceInfo("x")})
}

func TestPasskeyOnlySignupAndLastLoginMethod(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Registration = config.RegistrationInvite })
	a := newAuthenticator(t)

	// The registration policy applies: invite instance, no code.
	e.expectErr(403, "invite_required", "POST", "/api/v1/auth/register/passkey/options", "", map[string]any{"username": "carol"})
	e.expectErr(403, "invite_required", "POST", "/api/v1/auth/register/passkey/options", "",
		map[string]any{"username": "carol", "inviteCode": "NOPE-NOPE-NOPE-NOPE"})
	code, err := e.invite()
	if err != nil {
		t.Fatal(err)
	}
	e.expectErr(422, "validation_failed", "POST", "/api/v1/auth/register/passkey/options", "", map[string]any{"username": "X", "inviteCode": code})

	carol := e.signupPasskey("carol", a, map[string]any{"inviteCode": code})
	if carol.User.Username != "carol" || carol.AccessToken == "" {
		t.Fatalf("unexpected %+v", carol)
	}
	// The invite was used up.
	e.expectErr(403, "invite_required", "POST", "/api/v1/auth/register/passkey/options", "",
		map[string]any{"username": "dave", "inviteCode": code})
	me := expect[struct {
		HasPassword  bool `json:"hasPassword"`
		PasskeyCount int  `json:"passkeyCount"`
	}](e, 200, "GET", "/api/v1/me", carol.AccessToken, nil)
	if me.HasPassword || me.PasskeyCount != 1 {
		t.Fatalf("flags %+v", me)
	}

	// Password login of a passkey-only account is just a wrong password.
	e.expectErr(401, "invalid_credentials", "POST", "/api/v1/auth/login", "",
		map[string]any{"username": "carol", "password": "anything at all", "device": deviceInfo("x")})
	e.expectErr(401, "invalid_credentials", "POST", "/api/v1/auth/reauth", carol.AccessToken, map[string]any{"password": "anything at all"})

	// Signing in with the passkey works.
	if s := e.appPasskeyLogin(a, "tablet"); s.User.Username != "carol" {
		t.Fatalf("login as %q", s.User.Username)
	}

	// The last passkey of an account without password cannot go.
	list := expect[struct {
		Passkeys []passkeyResp `json:"passkeys"`
	}](e, 200, "GET", "/api/v1/me/passkeys", carol.AccessToken, nil)
	first := list.Passkeys[0].ID
	e.expectErr(409, "last_login_method", "DELETE", "/api/v1/me/passkeys/"+first, carol.AccessToken, nil)
	// ...nor can a password be removed from an account that has none.
	e.expectErr(409, "conflict", "DELETE", "/api/v1/me/password", carol.AccessToken, nil)

	// With a second passkey the first can go; the second is then the last one again.
	b := newAuthenticator(t)
	second := e.addPasskey(carol.AccessToken, b, "second")
	expect[any](e, 204, "DELETE", "/api/v1/me/passkeys/"+first, carol.AccessToken, nil)
	e.expectErr(409, "last_login_method", "DELETE", "/api/v1/me/passkeys/"+second.ID, carol.AccessToken, nil)
	e.expectErr(404, "not_found", "DELETE", "/api/v1/me/passkeys/"+first, carol.AccessToken, nil)

	// A passkey-only account sets a password after a recent confirmation (a passkey one).
	e.expireReauth(carol.User.ID)
	e.expectErr(403, "reauth_required", "PUT", "/api/v1/me/password", carol.AccessToken, map[string]any{"newPassword": "a new password"})
	oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/auth/reauth/options", carol.AccessToken, nil)
	expect[any](e, 204, "POST", "/api/v1/auth/reauth", carol.AccessToken, map[string]any{"ceremonyId": oc.CeremonyID, "credential": b.Get(oc.PublicKey)})
	expect[any](e, 204, "PUT", "/api/v1/me/password", carol.AccessToken, map[string]any{"newPassword": "a new password"})
	e.login("carol", "a new password", "laptop")

	// Now the last passkey may go (the password remains) ...
	expect[any](e, 204, "DELETE", "/api/v1/me/passkeys/"+second.ID, carol.AccessToken, nil)
	// ... and with no passkey left the password cannot be removed.
	e.expectErr(409, "last_login_method", "DELETE", "/api/v1/me/password", carol.AccessToken, nil)
	// With one, it can: back to passkey-only.
	c := newAuthenticator(t)
	e.addPasskey(carol.AccessToken, c, "third")
	expect[any](e, 204, "DELETE", "/api/v1/me/password", carol.AccessToken, nil)
	e.expectErr(401, "invalid_credentials", "POST", "/api/v1/auth/login", "",
		map[string]any{"username": "carol", "password": "a new password", "device": deviceInfo("x")})

	// Changing the password of a password account still needs the current one.
	e.expectErr(409, "conflict", "DELETE", "/api/v1/me/password", carol.AccessToken, nil)
}

func TestPasskeySignupSetupCodeAndConflicts(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Registration = config.RegistrationClosed })
	a := newAuthenticator(t)
	// Closed registration blocks the passkey path too ...
	e.expectErr(403, "registration_closed", "POST", "/api/v1/web/register/passkey/options", "", map[string]any{"username": "root"})
	// ... except for the first administrator with the setup code.
	code := e.setupCode()
	e.expectErr(403, "forbidden", "POST", "/api/v1/auth/register/passkey/options", "", map[string]any{"username": "root", "setupCode": "WRON-GWRO-NGWR-ONGX"})
	root := e.signupPasskey("root", a, map[string]any{"setupCode": code})
	if root.User.Role != "admin" {
		t.Fatalf("role %q", root.User.Role)
	}
}

func TestPasskeySignupWeb(t *testing.T) {
	e := newEnv(t)
	a := newAuthenticator(t)
	email := "w@example.com"
	opt := e.rawCall("POST", "/api/v1/web/register/passkey/options", map[string]any{"username": "webby", "email": email}, nil, "Origin", rpOrigin)
	if opt.Status != 200 {
		t.Fatalf("options %d %s", opt.Status, opt.Body)
	}
	var oc ceremonyResp
	mustJSON(t, opt.Body, &oc)
	ok := e.rawCall("POST", "/api/v1/web/register/passkey/verify",
		map[string]any{"ceremonyId": oc.CeremonyID, "credential": a.Create(oc.PublicKey), "name": "Phone"}, nil, "Origin", rpOrigin)
	if ok.Status != 201 || ok.sessionCookie() == nil {
		t.Fatalf("verify %d %s", ok.Status, ok.Body)
	}
	e.expectErr(409, "username_taken", "POST", "/api/v1/web/register/passkey/options", "", map[string]any{"username": "webby"}, "Origin", rpOrigin)
	e.expectErr(409, "email_taken", "POST", "/api/v1/web/register/passkey/options", "", map[string]any{"username": "other", "email": "W@example.com"}, "Origin", rpOrigin)
}

func TestPasskeySettingsAndDiscovery(t *testing.T) {
	e := newEnv(t)
	type info struct {
		Features struct {
			Passkeys     bool `json:"passkeys"`
			Passwordless bool `json:"passwordless"`
		} `json:"features"`
		AuthMethods []string `json:"authMethods"`
	}
	i := expect[info](e, 200, "GET", "/.well-known/shinsou", "", nil)
	if !i.Features.Passkeys || !i.Features.Passwordless || strings.Join(i.AuthMethods, ",") != "password,passkey" {
		t.Fatalf("defaults: %+v", i)
	}
	status, _ := e.call("GET", "/.well-known/assetlinks.json", "", nil)
	if status != http.StatusNotFound {
		t.Fatalf("assetlinks without fingerprints: %d", status)
	}

	root := e.registerAdmin("root")
	patch := func(m map[string]any) {
		expect[any](e, 200, "PATCH", "/api/v1/admin/settings", root.AccessToken, m)
	}
	patch(map[string]any{"passwordless": "disabled"})
	i = expect[info](e, 200, "GET", "/.well-known/shinsou", "", nil)
	if !i.Features.Passkeys || i.Features.Passwordless {
		t.Fatalf("passwordless off: %+v", i)
	}
	e.expectErr(403, "feature_disabled", "POST", "/api/v1/auth/register/passkey/options", "", map[string]any{"username": "zed"})
	a := newAuthenticator(t)
	e.addPasskey(root.AccessToken, a, "k")
	e.expectErr(403, "feature_disabled", "DELETE", "/api/v1/me/password", root.AccessToken, nil)

	patch(map[string]any{"passkeys": "disabled"})
	i = expect[info](e, 200, "GET", "/.well-known/shinsou", "", nil)
	if i.Features.Passkeys || strings.Join(i.AuthMethods, ",") != "password" {
		t.Fatalf("passkeys off: %+v", i)
	}
	e.expectErr(403, "feature_disabled", "POST", "/api/v1/auth/passkey/options", "", nil)
	e.expectErr(403, "feature_disabled", "POST", "/api/v1/me/passkeys/register/options", root.AccessToken, nil)
	// Managing existing passkeys still works.
	expect[any](e, 200, "GET", "/api/v1/me/passkeys", root.AccessToken, nil)
	e.expectErr(422, "validation_failed", "PATCH", "/api/v1/admin/settings", root.AccessToken, map[string]any{"passkeys": "maybe"})
	patch(map[string]any{"passkeys": nil, "passwordless": nil})
	i = expect[info](e, 200, "GET", "/.well-known/shinsou", "", nil)
	if !i.Features.Passkeys {
		t.Fatalf("reset: %+v", i)
	}
}

func TestPasskeyAdminOverviewRPID(t *testing.T) {
	e := newEnv(t)
	root := e.registerAdmin("root")
	type overview struct {
		Passkeys struct {
			Enabled     bool   `json:"enabled"`
			Available   bool   `json:"available"`
			RPID        string `json:"rpId"`
			StoredRPID  string `json:"storedRpId"`
			RPIDChanged bool   `json:"rpIdChanged"`
			Credentials int    `json:"credentials"`
		} `json:"passkeys"`
	}
	o := expect[overview](e, 200, "GET", "/api/v1/admin/overview", root.AccessToken, nil)
	if !o.Passkeys.Enabled || !o.Passkeys.Available || o.Passkeys.RPID != rpID || o.Passkeys.StoredRPID != rpID || o.Passkeys.RPIDChanged {
		t.Fatalf("overview %+v", o.Passkeys)
	}
	// Simulate the operator having moved PUBLIC_URL after passkeys were registered.
	if _, err := e.pool.Exec(context.Background(), `update instance_settings set value = '"old.example"' where key = 'webauthn_rp_id'`); err != nil {
		t.Fatal(err)
	}
	o = expect[overview](e, 200, "GET", "/api/v1/admin/overview", root.AccessToken, nil)
	if !o.Passkeys.RPIDChanged || o.Passkeys.StoredRPID != "old.example" {
		t.Fatalf("changed overview %+v", o.Passkeys)
	}
	expect[any](e, 204, "POST", "/api/v1/admin/passkeys/rp-id/accept", root.AccessToken, nil)
	o = expect[overview](e, 200, "GET", "/api/v1/admin/overview", root.AccessToken, nil)
	if o.Passkeys.RPIDChanged {
		t.Fatalf("still changed %+v", o.Passkeys)
	}
	var n int
	_ = e.pool.QueryRow(context.Background(), `select count(*) from audit_log where action = 'passkey.rp_id_accept'`).Scan(&n)
	if n != 1 {
		t.Fatalf("audit rows %d", n)
	}
}

func TestPasskeyPublicURLUnavailable(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.PublicURL = "" })
	e.expectErr(403, "feature_disabled", "POST", "/api/v1/auth/passkey/options", "", nil)
	i := expect[struct {
		Features struct {
			Passkeys bool `json:"passkeys"`
		} `json:"features"`
	}](e, 200, "GET", "/.well-known/shinsou", "", nil)
	if i.Features.Passkeys {
		t.Fatal("passkeys must be unavailable without a public URL")
	}
}

func TestAssetLinksAndAndroidOrigin(t *testing.T) {
	fp := func(seed string) string {
		sum := sha256.Sum256([]byte(seed))
		parts := make([]string, len(sum))
		for i, b := range sum {
			parts[i] = fmt.Sprintf("%02X", b)
		}
		return strings.Join(parts, ":")
	}
	f1 := fp("release")
	cfg := config.Config{AndroidAppFingerprints: []string{f1}}
	e := newEnv(t, func(c *config.Config) { c.AndroidAppFingerprints = []string{f1} })

	links := expect[[]struct {
		Relation []string `json:"relation"`
		Target   struct {
			Namespace    string   `json:"namespace"`
			PackageName  string   `json:"package_name"`
			Fingerprints []string `json:"sha256_cert_fingerprints"`
		} `json:"target"`
	}](e, 200, "GET", "/.well-known/assetlinks.json", "", nil)
	if len(links) != 1 || links[0].Target.Namespace != "android_app" || links[0].Target.PackageName != config.AndroidAppPackage ||
		len(links[0].Target.Fingerprints) != 1 || links[0].Target.Fingerprints[0] != f1 {
		t.Fatalf("assetlinks %+v", links)
	}

	// A native Android client reports an android:apk-key-hash origin; the server accepts it for
	// the configured certificate and not for another one.
	alice := e.register("alice")
	web := newAuthenticator(t)
	e.addPasskey(alice.AccessToken, web, "browser")
	native := newAuthenticator(t)
	native.Origin = cfg.AndroidOrigins()[0]
	e.addPasskey(alice.AccessToken, native, "native")
	if s := e.appPasskeyLogin(native, "android"); s.User.Username != "alice" {
		t.Fatalf("native login as %q", s.User.Username)
	}
	foreign := newAuthenticator(t)
	foreign.Origin = config.Config{AndroidAppFingerprints: []string{fp("other")}}.AndroidOrigins()[0]
	oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/me/passkeys/register/options", alice.AccessToken, nil)
	e.expectErr(400, "passkey_invalid", "POST", "/api/v1/me/passkeys/register/verify", alice.AccessToken,
		map[string]any{"ceremonyId": oc.CeremonyID, "credential": foreign.Create(oc.PublicKey)})
}

func TestRecoveryLink(t *testing.T) {
	e := newEnv(t)
	root := e.registerAdmin("root")
	carol := e.signupPasskey("carol", newAuthenticator(t), nil)

	// Only administrators issue links.
	e.expectErr(403, "forbidden", "POST", "/api/v1/admin/users/"+carol.User.ID+"/recovery-link", carol.AccessToken, nil)
	e.expectErr(404, "not_found", "POST", "/api/v1/admin/users/00000000-0000-0000-0000-000000000000/recovery-link", root.AccessToken, nil)

	type link struct {
		Token     string `json:"token"`
		URL       string `json:"url"`
		ExpiresAt int64  `json:"expiresAt"`
	}
	l1 := expect[link](e, 201, "POST", "/api/v1/admin/users/"+carol.User.ID+"/recovery-link", root.AccessToken, nil)
	if !strings.HasPrefix(l1.URL, "https://sync.test/recover#token=") || l1.ExpiresAt <= nowMs() {
		t.Fatalf("link %+v", l1)
	}
	l2 := expect[link](e, 201, "POST", "/api/v1/admin/users/"+carol.User.ID+"/recovery-link", root.AccessToken, nil)

	// A newer link replaces the older one.
	e.expectErr(400, "invalid_token", "POST", "/api/v1/auth/recovery/redeem", "", map[string]any{"token": l1.Token, "newPassword": "brand new password"})
	e.expectErr(400, "invalid_token", "POST", "/api/v1/auth/recovery/redeem", "", map[string]any{"token": "nope", "newPassword": "brand new password"})
	e.expectErr(422, "validation_failed", "POST", "/api/v1/auth/recovery/redeem", "", map[string]any{"token": l2.Token, "newPassword": "short"})

	expect[any](e, 204, "POST", "/api/v1/auth/recovery/redeem", "", map[string]any{"token": l2.Token, "newPassword": "brand new password"})
	// Single use.
	e.expectErr(400, "invalid_token", "POST", "/api/v1/auth/recovery/redeem", "", map[string]any{"token": l2.Token, "newPassword": "another password"})
	// Every device was signed out and the new password works.
	e.expectErr(401, "unauthorized", "GET", "/api/v1/me", carol.AccessToken, nil)
	s := e.login("carol", "brand new password", "laptop")
	me := expect[struct {
		PasskeyCount int `json:"passkeyCount"`
	}](e, 200, "GET", "/api/v1/me", s.AccessToken, nil)
	if me.PasskeyCount != 1 {
		t.Fatalf("the passkey must survive, got %d", me.PasskeyCount)
	}
	var audited int
	_ = e.pool.QueryRow(context.Background(), `select count(*) from audit_log where action in ('recovery.create', 'recovery.redeem')`).Scan(&audited)
	if audited != 3 {
		t.Fatalf("audit rows %d", audited)
	}

	// An expired link is refused.
	l3 := expect[link](e, 201, "POST", "/api/v1/admin/users/"+carol.User.ID+"/recovery-link", root.AccessToken, nil)
	if _, err := e.pool.Exec(context.Background(), `update account_recovery_tokens set expires_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	e.expectErr(400, "invalid_token", "POST", "/api/v1/auth/recovery/redeem", "", map[string]any{"token": l3.Token, "newPassword": "brand new password"})

	// The command-line path issues a working token without a server.
	tok, _, _, err := auth.IssueRecoveryToken(context.Background(), e.pool, uuid.Nil, "CAROL", nil)
	if err != nil {
		t.Fatal(err)
	}
	expect[any](e, 204, "POST", "/api/v1/auth/recovery/redeem", "", map[string]any{"token": tok, "newPassword": "cli password 1"})
	if _, _, _, err := auth.IssueRecoveryToken(context.Background(), e.pool, uuid.Nil, "ghost", nil); err == nil {
		t.Fatal("an unknown user must be refused")
	}
}

func TestPasskeyNotificationMailAndForgotPassword(t *testing.T) {
	e := newEnv(t, withMail, withVerification(config.EmailDisabled))
	carol := e.signupPasskey("carol", newAuthenticator(t), map[string]any{"email": "carol@example.com"})
	_ = carol
	// A passkey-only account recovers by mail: the reset link sets a password.
	expect[any](e, 204, "POST", "/api/v1/auth/password/forgot", "", map[string]any{"email": "carol@example.com"})
	tok := tokenOf(t, e.lastMail("carol@example.com"))
	expect[any](e, 204, "POST", "/api/v1/auth/password/reset", "", map[string]any{"token": tok, "newPassword": "mailed password"})
	e.login("carol", "mailed password", "laptop")
	last := e.lastMail("carol@example.com")
	if !strings.Contains(last.Body, "重設") && !strings.Contains(last.Body, "reset") {
		t.Fatalf("expected a password-reset notice, got:\n%s", last.Body)
	}

	// Adding and removing a passkey, and the password changes, tell the owner.
	before := e.mailCount("carol@example.com")
	s := e.login("carol", "mailed password", "tablet")
	b := newAuthenticator(t)
	pk := e.addPasskey(s.AccessToken, b, "second")
	expect[any](e, 204, "DELETE", "/api/v1/me/passkeys/"+pk.ID, s.AccessToken, nil)
	c := newAuthenticator(t)
	e.addPasskey(s.AccessToken, c, "third")
	expect[any](e, 204, "DELETE", "/api/v1/me/password", s.AccessToken, nil)
	expect[any](e, 204, "PUT", "/api/v1/me/password", s.AccessToken, map[string]any{"newPassword": "second password"})
	if got := e.mailCount("carol@example.com") - before; got != 5 {
		t.Fatalf("security notices sent: %d, want 5", got)
	}
}

func (e *env) invite() (string, error) {
	return instance.CreateInvite(context.Background(), e.pool, 1, 0)
}

func (e *env) setupCode() string {
	e.t.Helper()
	code, err := instance.ResetSetupCode(context.Background(), e.pool)
	if err != nil {
		e.t.Fatal(err)
	}
	return code
}
