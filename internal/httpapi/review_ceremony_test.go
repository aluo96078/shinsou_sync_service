package httpapi_test

import "testing"

// A reauth or registration ceremony belongs to the session and the intent that began it.
func TestReauthCeremonyBoundToSessionAndIntent(t *testing.T) {
	e := newEnv(t)
	phone := e.register("alice")
	laptop := e.login("alice", "correct horse", "laptop")
	a := newAuthenticator(t)
	e.addPasskey(phone.AccessToken, a, "key")
	e.expireReauth(phone.User.ID)

	e.expectErr(422, "validation_failed", "POST", "/api/v1/auth/reauth/options", phone.AccessToken, map[string]any{"intent": "nope"})
	e.expectErr(400, "bad_request", "POST", "/api/v1/auth/reauth/options", phone.AccessToken, []byte(`{"intent":`))

	t.Run("another session of the account cannot finish it, and cannot burn it", func(t *testing.T) {
		oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/auth/reauth/options", phone.AccessToken, nil)
		cred := a.Get(oc.PublicKey)
		e.expectErr(400, "bad_request", "POST", "/api/v1/auth/reauth", laptop.AccessToken, map[string]any{"ceremonyId": oc.CeremonyID, "credential": cred})
		e.expectErr(403, "reauth_required", "POST", "/api/v1/me/passkeys/register/options", laptop.AccessToken, nil)
		expect[any](e, 204, "POST", "/api/v1/auth/reauth", phone.AccessToken, map[string]any{"ceremonyId": oc.CeremonyID, "credential": cred})
		expect[any](e, 200, "POST", "/api/v1/me/passkeys/register/options", phone.AccessToken, nil)
	})

	t.Run("a reauth ceremony is not an app hand-off assertion, nor the other way round", func(t *testing.T) {
		_, ch := pkcePair(t)
		complete := func(token string, oc ceremonyResp) (int, string) {
			status, raw := e.call("POST", "/api/v1/web/app-auth/complete", token, map[string]any{
				"intent": "reauth", "redirectUri": appRedirect, "codeChallenge": ch, "state": "s", "device": appDevice(),
				"ceremonyId": oc.CeremonyID, "credential": a.Get(oc.PublicKey)})
			return status, string(raw)
		}
		plain := expect[ceremonyResp](e, 200, "POST", "/api/v1/web/reauth/options", phone.AccessToken, nil)
		if status, body := complete(phone.AccessToken, plain); status != 400 {
			t.Fatalf("reauth-intent ceremony accepted for the hand-off: %d %s", status, body)
		}
		hand := expect[ceremonyResp](e, 200, "POST", "/api/v1/web/reauth/options", phone.AccessToken, map[string]any{"intent": "app_auth"})
		e.expectErr(400, "bad_request", "POST", "/api/v1/auth/reauth", phone.AccessToken, map[string]any{"ceremonyId": hand.CeremonyID, "credential": a.Get(hand.PublicKey)})
		hand2 := expect[ceremonyResp](e, 200, "POST", "/api/v1/web/reauth/options", phone.AccessToken, map[string]any{"intent": "app_auth"})
		if status, body := complete(laptop.AccessToken, hand2); status != 400 {
			t.Fatalf("another session finished the hand-off ceremony: %d %s", status, body)
		}
		if status, body := complete(phone.AccessToken, hand2); status != 200 {
			t.Fatalf("the owner could not finish its ceremony after a foreign attempt: %d %s", status, body)
		}
	})

	t.Run("passkey registration ceremony", func(t *testing.T) {
		e.pool.Exec(t.Context(), `update devices set reauth_at = now() where user_id = $1`, phone.User.ID)
		oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/me/passkeys/register/options", phone.AccessToken, nil)
		b := newAuthenticator(t)
		e.expectErr(400, "bad_request", "POST", "/api/v1/me/passkeys/register/verify", laptop.AccessToken,
			map[string]any{"ceremonyId": oc.CeremonyID, "credential": b.Create(oc.PublicKey)})
	})
}
