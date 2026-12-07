package httpapi_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aluo96078/shinsou_sync_service/internal/e2ee"
)

// S1: duplicate or case-variant members cannot make the validated keyring differ from the stored
// one, and the stored document is the re-serialised validated structure.
func TestKeyringAmbiguousJSONRefused(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := e.enable(alice, "e2ee", 0)
	stored := func() string {
		var body string
		if err := e.pool.QueryRow(context.Background(), `select body::text from user_keyrings where user_id = $1`, alice.User.ID).Scan(&body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	put := func(raw string) (int, []byte) {
		return e.call("PUT", "/api/v1/me/e2ee/keyring", alice.AccessToken, []byte(raw), "If-Match", `"1"`)
	}
	before := stored()

	pass := k.wrapEntry(e2ee.WrapPassphrase, e2ee.B64u(randBytes(8)), randBytes(32))
	pass.KDF = &e2ee.KDF{Alg: "argon2id13", T: 2, M: 65536, P: 1, Salt: e2ee.B64u(randBytes(16))}
	full, _ := json.Marshal(k.keyring(pass))
	recoveryOnly, _ := json.Marshal(k.keyring().Wraps)
	open := strings.TrimSuffix(string(full), "}")

	// A valid-looking first "wraps" and a second member that differs: whichever parser picks the
	// other one would validate one document and store another.
	for name, raw := range map[string]string{
		"duplicate wraps": open + `,"wraps":` + string(recoveryOnly) + `}`,
		"case variant":    open + `,"Wraps":` + string(recoveryOnly) + `}`,
	} {
		if st, body := put(raw); st != 422 || !strings.Contains(string(body), "invalid_keyring") {
			t.Fatalf("%s: %d %s", name, st, body)
		}
	}
	if stored() != before {
		t.Fatal("a refused keyring changed the stored one")
	}

	// An unknown member is ignored and not stored.
	if st, body := put(open + `,"future":{"x":1}}`); st != 200 {
		t.Fatalf("keyring with an unknown member: %d %s", st, body)
	}
	if got := stored(); strings.Contains(got, "future") {
		t.Fatalf("unknown member stored: %s", got)
	}
	var got e2ee.Keyring
	if err := json.Unmarshal(e.e2eeState(alice.AccessToken).Keyring, &got); err != nil || len(got.Wraps) != 2 {
		t.Fatalf("keyring over the API: %+v (%v)", got, err)
	}
}

// The same document through a transition: duplicates are refused before anything is staged.
func TestTransitionKeyringAmbiguousJSONRefused(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	e.addToLibrary(alice, "w1")
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	full, _ := json.Marshal(k.keyring())
	raw := strings.TrimSuffix(string(full), "}") + `,"wraps":[]}`
	e.expectErr(422, "invalid_keyring", "POST", transitionsPath, alice.AccessToken,
		[]byte(`{"id":"`+newTransitionID()+`","to":"e2ee","fromEpoch":0,"keyring":`+raw+`}`))
	if recordCount(t, e, alice.User.ID) != 1 || e.e2eeState(alice.AccessToken).Encryption != "none" {
		t.Fatal("a refused transition changed the account")
	}
}
