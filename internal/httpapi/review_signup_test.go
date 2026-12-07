package httpapi_test

import (
	"context"
	"testing"

	"github.com/aluo96078/shinsou_sync_service/internal/config"
)

// The instance policy is applied again when a passkey-only registration finishes: the ceremony
// may have started before an administrator tightened it.
func TestPasskeySignupFinishRechecksPolicy(t *testing.T) {
	cases := []struct {
		name    string
		patch   map[string]any
		restore map[string]any
		status  int
		code    string
	}{
		{"registration closed", map[string]any{"registration": "closed"}, map[string]any{"registration": "open"}, 403, "registration_closed"},
		{"email now required", map[string]any{"emailVerification": "required"}, map[string]any{"emailVerification": "disabled"}, 422, "email_required"},
		{"passwordless disabled", map[string]any{"passwordless": "disabled"}, map[string]any{"passwordless": nil}, 403, "feature_disabled"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, withMail, func(cfg *config.Config) { cfg.Registration = config.RegistrationOpen })
			e.adminToken()
			a := newAuthenticator(t)
			oc := expect[ceremonyResp](e, 200, "POST", "/api/v1/auth/register/passkey/options", "", map[string]any{"username": "dave"})
			mustAdminPatch(e, 200, c.patch)
			e.expectErr(c.status, c.code, "POST", "/api/v1/auth/register/passkey/verify", "", map[string]any{
				"username": "dave", "ceremonyId": oc.CeremonyID, "credential": a.Create(oc.PublicKey), "device": deviceInfo("phone")})
			var n int
			if err := e.pool.QueryRow(context.Background(), `select count(*)::int from users where username = 'dave'`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("the account was created anyway: %d, %v", n, err)
			}
			// Once the policy allows it again a fresh ceremony works.
			mustAdminPatch(e, 200, c.restore)
			e.signupPasskey("dave", a, nil)
		})
	}
}
