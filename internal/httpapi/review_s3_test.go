package httpapi_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/aluo96078/shinsou_sync_service/internal/auth"
)

// An unredeemed app hand-off code dies with the browser session that issued it (S3).
func TestAppAuthCodeDiesWithSourceSession(t *testing.T) {
	ctx := context.Background()
	type scenario struct {
		name string
		end  func(e *env, source, other session)
	}
	cases := []scenario{
		{"logout", func(e *env, source, _ session) {
			expect[any](e, 204, "POST", "/api/v1/auth/logout", source.AccessToken, nil)
		}},
		{"device revoked from another session", func(e *env, source, other session) {
			expect[any](e, 204, "DELETE", "/api/v1/devices/"+source.Device.ID, other.AccessToken, nil)
		}},
		{"password change signs the other sessions out", func(e *env, source, other session) {
			expect[any](e, 204, "POST", "/api/v1/me/password", other.AccessToken,
				map[string]any{"currentPassword": "correct horse", "newPassword": "another horse 1"})
		}},
		{"account recovery", func(e *env, source, _ session) {
			tok, _, _, err := auth.IssueRecoveryToken(ctx, e.pool, uuid.MustParse(source.User.ID), "", nil)
			if err != nil {
				t.Fatal(err)
			}
			expect[any](e, 204, "POST", "/api/v1/auth/recovery/redeem", "", map[string]any{"token": tok, "newPassword": "brand new password"})
		}},
		{"session ended without any cleanup hook (revoked row only)", func(e *env, source, _ session) {
			if _, err := e.pool.Exec(ctx, `update devices set revoked_at = now() where id = $1`, source.Device.ID); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			source := e.register("alice")
			other := e.login("alice", "correct horse", "laptop")
			code, verifier := e.appComplete(source.AccessToken, "login", appRedirect, nil)
			c.end(e, source, other)
			e.expectErr(400, "invalid_grant", "POST", "/api/v1/auth/app/token", "", tok(code, verifier, appRedirect))
		})
	}

	t.Run("a live source still redeems, and an unrelated session's end does not matter", func(t *testing.T) {
		e := newEnv(t)
		source := e.register("alice")
		other := e.login("alice", "correct horse", "laptop")
		code, verifier := e.appComplete(source.AccessToken, "login", appRedirect, nil)
		expect[any](e, 204, "POST", "/api/v1/auth/logout", other.AccessToken, nil)
		expect[map[string]any](e, 200, "POST", "/api/v1/auth/app/token", "", tok(code, verifier, appRedirect))
	})
}
