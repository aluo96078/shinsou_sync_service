package httpapi_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

func recordCount(t *testing.T, e *env, userID string) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), `select count(*)::int from sync_records where user_id = $1`, userID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Accepting a share never makes the server write a plaintext library record into an account that
// is (or becomes) encrypted, or on a server that requires encryption.
func TestAcceptShareNeverWritesPlaintextIntoEncryptedAccount(t *testing.T) {
	t.Run("the account turns encrypted while the accept is in flight", func(t *testing.T) {
		e := newEnv(t)
		alice, bob := e.register("alice"), e.register("bob")
		w := e.addToLibrary(alice, "m1")
		sh := e.share(alice, bob, w, "hi")
		got := holdUserLockDuring(t, e, bob.User.ID, func(ctx context.Context, tx pgx.Tx) {
			// A transition lands between the accept's first read of the account and its write.
			if _, err := tx.Exec(ctx, `update users set encryption = 'e2ee', sync_epoch = 1 where id = $1`, bob.User.ID); err != nil {
				t.Fatal(err)
			}
		}, func() map[string]any {
			return expect[map[string]any](e, 200, "POST", "/api/v1/shares/"+sh.ID+"/accept", bob.AccessToken, nil)
		})
		if got[0]["status"] != "accepted" || got[0]["addedToLibrary"] != false {
			t.Fatalf("accept = %v", got[0])
		}
		if n := recordCount(t, e, bob.User.ID); n != 0 {
			t.Fatalf("%d plaintext records written into an encrypted account", n)
		}
	})
	t.Run("the instance requires encryption", func(t *testing.T) {
		e := newEnv(t)
		alice, bob := e.register("alice"), e.register("bob")
		w := e.addToLibrary(alice, "m1")
		sh := e.share(alice, bob, w, "hi")
		mustAdminPatch(e, 200, map[string]any{"e2ee": "required", "confirm": true})
		got := expect[map[string]any](e, 200, "POST", "/api/v1/shares/"+sh.ID+"/accept", bob.AccessToken, nil)
		if got["status"] != "accepted" || got["addedToLibrary"] != false {
			t.Fatalf("accept = %v", got)
		}
		if n := recordCount(t, e, bob.User.ID); n != 0 {
			t.Fatalf("%d plaintext records written on a server that requires encryption", n)
		}
	})
}
