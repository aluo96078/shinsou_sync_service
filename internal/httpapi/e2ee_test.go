package httpapi_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/e2ee"
	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

const e2eeHdr = "Shinsou-E2EE"

// keys holds the client-side key material of one account at one epoch.
type keys struct {
	t      *testing.T
	userID string
	epoch  int
	mode   string
	amk    []byte
	field  []byte
	index  []byte
	check  []byte
	recID  string
	kRec   []byte
	rec    *e2ee.WrapEntry // the recovery wrap, made once so later keyrings keep it unchanged
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func newKeys(t *testing.T, userID string, epoch int, mode string) *keys {
	t.Helper()
	k := &keys{t: t, userID: userID, epoch: epoch, mode: mode, amk: randBytes(32), recID: e2ee.B64u(randBytes(8))}
	var err error
	if k.field, err = e2ee.Subkey(k.amk, e2ee.CtxField, 1); err != nil {
		t.Fatal(err)
	}
	if k.index, err = e2ee.Subkey(k.amk, e2ee.CtxIndex, 1); err != nil {
		t.Fatal(err)
	}
	if k.check, err = e2ee.Subkey(k.amk, e2ee.CtxCheck, 1); err != nil {
		t.Fatal(err)
	}
	if k.kRec, err = e2ee.Subkey(randBytes(32), e2ee.CtxRecovery, 1); err != nil {
		t.Fatal(err)
	}
	return k
}

func (k *keys) wrapEntry(typ, id string, kWrap []byte) e2ee.WrapEntry {
	nonce, ct, err := e2ee.Wrap(kWrap, k.amk, k.userID, k.epoch, typ, id)
	if err != nil {
		k.t.Fatal(err)
	}
	return e2ee.WrapEntry{Type: typ, ID: id, Nonce: e2ee.B64u(nonce), CT: e2ee.B64u(ct), CreatedAt: time.Now().UTC().Format(time.RFC3339)}
}

// keyring builds a valid keyring with the recovery wrap plus extra.
func (k *keys) keyring(extra ...e2ee.WrapEntry) e2ee.Keyring {
	check, err := e2ee.Check(k.check, k.userID, k.epoch)
	if err != nil {
		k.t.Fatal(err)
	}
	if k.rec == nil {
		w := k.wrapEntry(e2ee.WrapRecovery, k.recID, k.kRec)
		k.rec = &w
	}
	return e2ee.Keyring{V: 1, Epoch: k.epoch, Mode: k.mode, Check: check, Wraps: append([]e2ee.WrapEntry{*k.rec}, extra...)}
}

// prfWrap is a prf wrap for the passkey with the given b64u credential id.
func (k *keys) prfWrap(credID string) e2ee.WrapEntry {
	return k.wrapEntry(e2ee.WrapPRF, credID, randBytes(32))
}

// key is the key a record has on the wire.
func (k *keys) key(kind, standard string) string {
	if k.mode != "e2ee_blinded" {
		return standard
	}
	b, err := e2ee.BlindKey(k.index, kind, standard)
	if err != nil {
		k.t.Fatal(err)
	}
	return b
}

// record builds a pushed record whose field values are envelopes of plaintext values.
func (k *keys) record(kind, standard string, fields map[string]any, clk string) syncsvc.PushRecord {
	k.t.Helper()
	wire := k.key(kind, standard)
	r := syncsvc.PushRecord{Kind: kind, Key: wire, Fields: map[string]json.RawMessage{}, Clocks: map[string]string{}}
	for name, v := range fields {
		pt, err := json.Marshal(v)
		if err != nil {
			k.t.Fatal(err)
		}
		env, err := e2ee.SealField(k.field, k.epoch, k.userID, kind, wire, name, clk, pt)
		if err != nil {
			k.t.Fatal(err)
		}
		raw, _ := json.Marshal(env)
		r.Fields[name], r.Clocks[name] = raw, clk
	}
	return r
}

type e2eeState struct {
	Encryption     string          `json:"encryption"`
	Epoch          int             `json:"epoch"`
	Keyring        json.RawMessage `json:"keyring"`
	KeyringVersion int             `json:"keyringVersion"`
	LastResetEpoch int             `json:"lastResetEpoch"`
	Policy         struct {
		Mode, Blinding, Social string
	} `json:"policy"`
	Transition *struct {
		ID         string `json:"id"`
		To         string `json:"to"`
		Epoch      int    `json:"epoch"`
		DeviceName string `json:"deviceName"`
		Own        bool   `json:"own"`
		CreatedAt  int64  `json:"createdAt"`
		ExpiresAt  int64  `json:"expiresAt"`
	} `json:"transition"`
}

func (e *env) e2eeState(token string) e2eeState {
	e.t.Helper()
	return expect[e2eeState](e, 200, "GET", "/api/v1/me/e2ee", token, nil)
}

type transitionResult struct {
	Encryption     string `json:"encryption"`
	Epoch          int    `json:"epoch"`
	KeyringVersion int    `json:"keyringVersion"`
	Seq            int64  `json:"seq"`
	LastResetEpoch int    `json:"lastResetEpoch"`
}

// enable switches an account without encrypted records to mode (a staged transition with whatever
// plaintext records it has) and returns the new keys. The account must be at fromEpoch.
func (e *env) enable(s session, mode string, fromEpoch int) *keys {
	e.t.Helper()
	k := e.transition(s, mode, fromEpoch, nil)
	st := e.e2eeState(s.AccessToken)
	if st.Encryption != mode || st.Epoch != fromEpoch+1 || st.KeyringVersion < 1 {
		e.t.Fatalf("state after the transition = %+v", st)
	}
	return k
}

func e2eePush(e *env, token string, since int64, records ...syncsvc.PushRecord) syncsvc.PushResponse {
	e.t.Helper()
	return expect[syncsvc.PushResponse](e, 200, "POST", "/api/v1/sync/push", token,
		pushBody(since, nil, records, newBatchID()), e2eeHdr, "1", epochHdr, e.stateHeader(token))
}

// stateHeader is the Shinsou-E2EE-Epoch value of the account's current state. A push into an
// account whose epoch is above 0 must carry it.
func (e *env) stateHeader(token string) string {
	e.t.Helper()
	st := e.e2eeState(token)
	return st.Encryption + ":" + strconv.Itoa(st.Epoch)
}

func resultOf(r syncsvc.PushResponse, i int) string { return r.Results[i].Result }

func mustAdminPatch(e *env, status int, body map[string]any) []byte {
	e.t.Helper()
	st, raw := e.call("PATCH", "/api/v1/admin/settings", e.adminToken(), body)
	if st != status {
		e.t.Fatalf("PATCH settings %v = %d %s, want %d", body, st, raw, status)
	}
	return raw
}

func TestE2EEStateAndWellKnown(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	if alice.User.Epoch != 0 || alice.User.Encryption != "none" {
		t.Fatalf("register user = %+v", alice.User)
	}
	info := expect[struct {
		Features struct {
			E2EE struct{ Mode, Blinding, Social string } `json:"e2ee"`
		} `json:"features"`
	}](e, 200, "GET", "/.well-known/shinsou", "", nil)
	if f := info.Features.E2EE; f.Mode != "optional" || f.Blinding != "user" || f.Social != "disclose" {
		t.Fatalf("features.e2ee = %+v", f)
	}
	status, _ := e.call("GET", "/api/v1/me/e2ee", "", nil)
	if status != 401 {
		t.Fatalf("anonymous state = %d", status)
	}
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/me/e2ee", nil)
	req.Header.Set("Authorization", "Bearer "+alice.AccessToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("ETag") != "" {
		t.Fatalf("ETag without a keyring: %q", resp.Header.Get("ETag"))
	}
	st := e.e2eeState(alice.AccessToken)
	if st.Encryption != "none" || st.Epoch != 0 || string(st.Keyring) != "null" || st.KeyringVersion != 0 || st.Policy.Mode != "optional" {
		t.Fatalf("state = %+v", st)
	}

	e.enable(alice, "e2ee_blinded", 0)
	req.Header.Set("Authorization", "Bearer "+alice.AccessToken)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("ETag") != `"1"` {
		t.Fatalf("ETag = %q", resp.Header.Get("ETag"))
	}
	st = e.e2eeState(alice.AccessToken)
	if st.Encryption != "e2ee_blinded" || st.Epoch != 1 || st.KeyringVersion != 1 || !strings.Contains(string(st.Keyring), `"recovery"`) {
		t.Fatalf("state after enabling = %+v", st)
	}
	me := expect[struct {
		Encryption string `json:"encryption"`
		Epoch      int    `json:"epoch"`
	}](e, 200, "GET", "/api/v1/me", alice.AccessToken, nil)
	if me.Encryption != "e2ee_blinded" || me.Epoch != 1 {
		t.Fatalf("me = %+v", me)
	}
	again := e.login("alice", "correct horse", "tablet")
	if again.User.Encryption != "e2ee_blinded" || again.User.Epoch != 1 {
		t.Fatalf("login user = %+v", again.User)
	}
}

func TestE2EEBlindedPush(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := e.enable(alice, "e2ee_blinded", 0)
	dev := alice.Device.SyncDeviceID
	cx := clock(nowMs(), 0, dev)

	// Header requirement.
	e.expectErr(409, "e2ee_client_required", "POST", "/api/v1/sync/push", alice.AccessToken, pushBody(0, nil, nil, newBatchID()))
	e.expectErr(409, "e2ee_client_required", "GET", "/api/v1/sync/changes?since=0", alice.AccessToken, nil)
	e.expectErr(409, "e2ee_client_required", "GET", "/api/v1/sync/changes?since=0", alice.AccessToken, nil, e2eeHdr, "0")

	w := mkWork("secret")
	std := w.Hash
	good := k.record("library", std, map[string]any{"addedAt": 1, "ident": map[string]any{"v": 1, "key": std, "work": w}}, cx)
	plain := recRaw("library", k.key("library", std), map[string]string{"addedAt": "1"}, cx)
	wrongEpoch := newKeys(t, alice.User.ID, 2, "e2ee_blinded")
	wrongEpoch.field = k.field
	stale := wrongEpoch.record("library", std, map[string]any{"addedAt": 1}, cx)
	unblinded := k.record("library", std, map[string]any{"addedAt": 1}, cx)
	unblinded.Key = std
	withWork := k.record("library", std, map[string]any{"addedAt": 1}, cx)
	withWork.Work = std
	withUnit := k.record("unit", unitKey(w, "c1"), map[string]any{"read": true}, cx)
	withUnit.UnitRemoteID = ptr("c1")
	del := tombstone("library", k.key("library", "other"), cx)
	bareDeleted := tombstone("progress", "not-blinded", cx)

	r := e2eePush(e, alice.AccessToken, 0, good, plain, stale, unblinded, withWork, withUnit, del, bareDeleted)
	want := []string{"applied", syncsvc.ResultE2EEPlaintext, syncsvc.ResultE2EEEpoch, syncsvc.ResultE2EEKey, syncsvc.ResultE2EEKey,
		syncsvc.ResultE2EEKey, "applied", syncsvc.ResultE2EEKey}
	for i, w := range want {
		if resultOf(r, i) != w {
			t.Fatalf("result[%d] = %s, want %s (all %+v)", i, resultOf(r, i), w, r.Results)
		}
	}

	// Top-level works are refused outright.
	body := pushBody(r.Seq, []syncsvc.Work{w}, nil, newBatchID())
	e.expectErr(422, "e2ee_key", "POST", "/api/v1/sync/push", alice.AccessToken, body, e2eeHdr, "1", epochHdr, e.stateHeader(alice.AccessToken))

	// The database holds ciphertext only: no plaintext key, title or work row.
	var dump string
	if err := e.pool.QueryRow(context.Background(), `select coalesce(string_agg(kind || key || fields::text || clocks::text || coalesce(unit_remote_id, ''), ' '), '')
		from sync_records where user_id = $1`, alice.User.ID).Scan(&dump); err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{std, "Title secret", "zh.wenku8", `"addedAt":1`} {
		if strings.Contains(dump, leak) {
			t.Fatalf("plaintext %q found in the database: %s", leak, dump)
		}
	}
	var works, linked int
	if err := e.pool.QueryRow(context.Background(), `select (select count(*) from works), (select count(*) from sync_records where work_id is not null)`).Scan(&works, &linked); err != nil {
		t.Fatal(err)
	}
	if works != 0 || linked != 0 {
		t.Fatalf("works = %d, linked records = %d; want none", works, linked)
	}

	// A pull returns the envelopes; the owner's key opens them.
	got := expect[syncsvc.ChangesResponse](e, 200, "GET", "/api/v1/sync/changes?since=0", alice.AccessToken, nil, e2eeHdr, "1")
	if len(got.Records) != 2 {
		t.Fatalf("pull = %+v", got.Records)
	}
	for _, rec := range got.Records {
		if rec.Work != nil || rec.UnitRemoteID != "" {
			t.Fatalf("blinded record carries a work: %+v", rec)
		}
		if f, ok := rec.Fields["ident"]; ok {
			var env string
			_ = json.Unmarshal(f, &env)
			pt, err := e2ee.OpenField(k.field, k.epoch, k.userID, "library", rec.Key, "ident", rec.Clocks["ident"], env)
			if err != nil || !strings.Contains(string(pt), std) {
				t.Fatalf("ident does not open: %v %s", err, pt)
			}
		}
	}
}

func TestE2EEStandardPush(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := e.enable(alice, "e2ee", 0)
	cx := clock(nowMs(), 0, alice.Device.SyncDeviceID)
	w := mkWork("std")

	// Plain values are refused, unknown works too: the standard mode keeps the work checks.
	plain := recRaw("library", w.Hash, map[string]string{"addedAt": "1"}, cx)
	known := k.record("library", w.Hash, map[string]any{"addedAt": 1}, cx)
	unit := k.record("unit", unitKey(w, "c1"), map[string]any{"read": true}, cx)
	unit.Work, unit.UnitRemoteID = w.Hash, ptr("c1")
	setting := k.record("setting", "theme", map[string]any{"value": "dark"}, cx)
	resp := expect[syncsvc.PushResponse](e, 200, "POST", "/api/v1/sync/push", alice.AccessToken,
		pushBody(0, []syncsvc.Work{w}, []syncsvc.PushRecord{plain, known, unit, setting}, newBatchID()), e2eeHdr, "1", epochHdr, e.stateHeader(alice.AccessToken))
	for i, want := range []string{syncsvc.ResultE2EEPlaintext, "applied", "applied", "applied"} {
		if resultOf(resp, i) != want {
			t.Fatalf("result[%d] = %s, want %s", i, resultOf(resp, i), want)
		}
	}
	// Standard keys and the plaintext work descriptor stay readable to the server, so social works.
	var n int
	if err := e.pool.QueryRow(context.Background(), `select count(*) from sync_records where user_id = $1 and kind = 'library' and key = $2`, alice.User.ID, w.Hash).Scan(&n); err != nil || n != 1 {
		t.Fatalf("library record count = %d, %v", n, err)
	}
	// A value that is only almost an envelope is plaintext; so is a non-string.
	bad := k.record("setting", "x", map[string]any{"value": 1}, cx)
	bad.Fields["value"] = json.RawMessage(`"e1.1.short"`)
	num := k.record("setting", "y", map[string]any{"value": 1}, cx)
	num.Fields["value"] = json.RawMessage(`42`)
	r := e2eePush(e, alice.AccessToken, resp.Seq, bad, num)
	if resultOf(r, 0) != syncsvc.ResultE2EEPlaintext || resultOf(r, 1) != syncsvc.ResultE2EEPlaintext {
		t.Fatalf("results = %+v", r.Results)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestE2EEPolicyMatrix(t *testing.T) {
	type tc struct {
		name        string
		mode, blind string
		to          string
		wantStatus  int
		wantCode    string
	}
	cases := []tc{
		{"disabled forbids e2ee", "disabled", "user", "e2ee", 403, "e2ee_policy"},
		{"disabled forbids blinded", "disabled", "user", "e2ee_blinded", 403, "e2ee_policy"},
		{"optional allows e2ee", "optional", "user", "e2ee", 200, ""},
		{"optional allows blinded", "optional", "user", "e2ee_blinded", 200, ""},
		{"required allows e2ee", "required", "user", "e2ee", 200, ""},
		{"blinding required forbids e2ee", "optional", "required", "e2ee", 403, "e2ee_policy"},
		{"blinding required allows blinded", "optional", "required", "e2ee_blinded", 200, ""},
		{"blinding disabled forbids blinded", "optional", "disabled", "e2ee_blinded", 403, "e2ee_policy"},
		{"blinding disabled allows e2ee", "optional", "disabled", "e2ee", 200, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, func(cfg *config.Config) { cfg.E2EE, cfg.E2EEBlinding = c.mode, c.blind })
			alice := e.register("alice")
			k := newKeys(t, alice.User.ID, 1, c.to)
			body := startBody(newTransitionID(), c.to, 0, k)
			if c.wantStatus == 200 {
				expect[tView](e, 201, "POST", transitionsPath, alice.AccessToken, body)
			} else {
				e.expectErr(c.wantStatus, c.wantCode, "POST", transitionsPath, alice.AccessToken, body)
			}
		})
	}

	t.Run("required forbids none; a none account cannot sync at all", func(t *testing.T) {
		e := newEnv(t, func(cfg *config.Config) { cfg.E2EE = config.E2EERequired })
		alice := e.register("alice")
		e.expectErr(409, "e2ee_setup_required", "POST", "/api/v1/sync/push", alice.AccessToken, pushBody(0, nil, nil, newBatchID()), e2eeHdr, "1")
		// There is no read-only exception any more: the snapshot comes from the transition's source.
		e.expectErr(409, "e2ee_setup_required", "GET", "/api/v1/sync/changes?since=0", alice.AccessToken, nil)
		e.expectErr(409, "e2ee_setup_required", "GET", "/api/v1/sync/changes?since=0", alice.AccessToken, nil, e2eeHdr, "1")
		k := e.enable(alice, "e2ee", 0)
		e2eePush(e, alice.AccessToken, 0, k.record("setting", "a", map[string]any{"value": 1}, clock(nowMs(), 0, "d")))
		e.expectErr(403, "e2ee_policy", "POST", transitionsPath, alice.AccessToken, startBody(newTransitionID(), "none", 1, nil))
	})

	t.Run("disabled still lets an encrypted account go back", func(t *testing.T) {
		e := newEnv(t)
		alice, bob := e.register("alice"), e.register("bob")
		e.enable(alice, "e2ee", 0)
		kb := e.enable(bob, "e2ee", 0)
		mustAdminPatch(e, 200, map[string]any{"e2ee": "disabled"})
		e.transition(alice, "none", 1, nil)
		if st := e.e2eeState(alice.AccessToken); st.Encryption != "none" {
			t.Fatalf("state %+v", st)
		}
		// An encrypted account keeps syncing while the instance disables new setups.
		e2eePush(e, bob.AccessToken, 0, kb.record("setting", "a", map[string]any{"value": 1}, clock(nowMs(), 0, "d")))
	})
}

func TestE2EEKeyring(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	none := e.register("nina")
	body := newKeys(t, none.User.ID, 1, "e2ee").keyring()
	e.expectErr(409, "e2ee_not_enabled", "PUT", "/api/v1/me/e2ee/keyring", none.AccessToken, body, "If-Match", `"0"`)

	k := e.enable(alice, "e2ee_blinded", 0)
	put := func(kr e2ee.Keyring, ifMatch string) (int, []byte) {
		return e.call("PUT", "/api/v1/me/e2ee/keyring", alice.AccessToken, kr, "If-Match", ifMatch)
	}
	// If-Match semantics.
	e.expectErr(428, "precondition_required", "PUT", "/api/v1/me/e2ee/keyring", alice.AccessToken, k.keyring())
	if st, _ := put(k.keyring(), `"7"`); st != 412 {
		t.Fatalf("stale If-Match = %d", st)
	}
	if st, _ := put(k.keyring(), `1`); st != 400 {
		t.Fatalf("unquoted If-Match = %d", st)
	}
	// Invalid structure.
	bad := k.keyring()
	bad.Wraps = nil
	if st, raw := put(bad, `"1"`); st != 422 || !strings.Contains(string(raw), "invalid_keyring") {
		t.Fatalf("invalid keyring = %d %s", st, raw)
	}
	noRecovery := k.keyring(k.wrapEntry(e2ee.WrapPassphrase, e2ee.B64u(randBytes(8)), randBytes(32)))
	noRecovery.Wraps = noRecovery.Wraps[1:]
	if st, _ := put(noRecovery, `"1"`); st != 422 {
		t.Fatalf("keyring without recovery wrap = %d", st)
	}
	// An unknown prf credential is refused.
	if st, _ := put(k.keyring(k.prfWrap(e2ee.B64u(randBytes(16)))), `"1"`); st != 422 {
		t.Fatalf("prf wrap for an unknown credential = %d", st)
	}
	// Adding a wrap (a passphrase wrap here) needs no reauth, even with a stale one.
	pass := k.wrapEntry(e2ee.WrapPassphrase, e2ee.B64u(randBytes(8)), randBytes(32))
	pass.KDF = &e2ee.KDF{Alg: "argon2id13", T: 2, M: 65536, P: 1, Salt: e2ee.B64u(randBytes(16))}
	e.expireReauth(alice.User.ID)
	withPass := k.keyring(pass)
	st, raw := put(withPass, `"1"`)
	if st != 200 || !strings.Contains(string(raw), `"keyringVersion":2`) {
		t.Fatalf("adding a wrap = %d %s", st, raw)
	}
	// A prf wrap for a real prf-capable passkey is accepted.
	a := newAuthenticator(t)
	expect[any](e, 204, "POST", "/api/v1/auth/reauth", alice.AccessToken, map[string]any{"password": "correct horse"})
	pk := e.addPasskey(alice.AccessToken, a, "Laptop")
	prf := k.prfWrap(pk.CredentialID)
	withPRF := k.keyring(pass, prf)
	if st, raw := put(withPRF, `"2"`); st != 200 {
		t.Fatalf("adding a prf wrap = %d %s", st, raw)
	}
	// Removing a wrap, or altering one, needs a recent reauth.
	e.expireReauth(alice.User.ID)
	if st, raw := put(withPass, `"3"`); st != 403 || !strings.Contains(string(raw), "reauth_required") {
		t.Fatalf("removing a wrap without reauth = %d %s", st, raw)
	}
	tampered := k.keyring(pass, prf)
	tampered.Wraps[0].CT = e2ee.B64u(randBytes(48))
	if st, _ := put(tampered, `"3"`); st != 403 {
		t.Fatalf("altering a wrap without reauth = %d", st)
	}
	expect[any](e, 204, "POST", "/api/v1/auth/reauth", alice.AccessToken, map[string]any{"password": "correct horse"})
	if st, raw := put(withPass, `"3"`); st != 200 {
		t.Fatalf("removing a wrap after reauth = %d %s", st, raw)
	}
	got := e.e2eeState(alice.AccessToken)
	if got.KeyringVersion != 4 {
		t.Fatalf("version = %d", got.KeyringVersion)
	}
}

func TestE2EEPasskeyDeleteStripsPRFWrap(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := e.enable(alice, "e2ee", 0)
	a := newAuthenticator(t)
	pk := e.addPasskey(alice.AccessToken, a, "Laptop")
	b := newAuthenticator(t)
	pk2 := e.addPasskey(alice.AccessToken, b, "Phone")
	kr := k.keyring(k.prfWrap(pk.CredentialID), k.prfWrap(pk2.CredentialID))
	expect[map[string]int](e, 200, "PUT", "/api/v1/me/e2ee/keyring", alice.AccessToken, kr, "If-Match", `"1"`)

	e.do(204, "DELETE", "/api/v1/me/passkeys/"+pk.ID, alice.AccessToken)
	st := e.e2eeState(alice.AccessToken)
	if st.KeyringVersion != 3 {
		t.Fatalf("keyring version after delete = %d", st.KeyringVersion)
	}
	var doc e2ee.Keyring
	if err := json.Unmarshal(st.Keyring, &doc); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, w := range doc.Wraps {
		ids = append(ids, w.Type+":"+w.ID)
	}
	if strings.Contains(strings.Join(ids, ","), "prf:"+pk.CredentialID) || !strings.Contains(strings.Join(ids, ","), "prf:"+pk2.CredentialID) ||
		!strings.Contains(strings.Join(ids, ","), "recovery:") {
		t.Fatalf("wraps after delete = %v", ids)
	}
}

func TestE2EEReset(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := e.enable(alice, "e2ee", 0)
	e2eePush(e, alice.AccessToken, 0, k.record("setting", "a", map[string]any{"value": 1}, clock(nowMs(), 0, "d")))
	mustAdminPatch(e, 409, map[string]any{"e2ee": "required"})
	mustAdminPatch(e, 200, map[string]any{"e2ee": "required", "confirm": true})

	e.expectErr(422, "validation_failed", "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, map[string]any{"confirm": "yes"})
	e.expireReauth(alice.User.ID)
	e.expectErr(422, "validation_failed", "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, map[string]any{"confirm": "DELETE-SYNC-DATA"})
	e.expectErr(403, "reauth_required", "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, map[string]any{"confirm": "DELETE-SYNC-DATA", "fromEpoch": 1})
	// A wrong epoch is refused before anything is deleted (after the confirmation).
	expect[any](e, 204, "POST", "/api/v1/auth/reauth", alice.AccessToken, map[string]any{"password": "correct horse"})
	ee := e.expectErr(409, "epoch_conflict", "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, map[string]any{"confirm": "DELETE-SYNC-DATA", "fromEpoch": 0})
	_ = ee
	if n := recordCount(t, e, alice.User.ID); n != 1 {
		t.Fatalf("a refused reset deleted records: %d", n)
	}
	e.expireReauth(alice.User.ID)
	expect[any](e, 204, "POST", "/api/v1/auth/reauth", alice.AccessToken, map[string]any{"password": "correct horse"})
	// Required forbids the transition to none, but the reset (lost keys) is allowed.
	e.expectErr(403, "e2ee_policy", "POST", transitionsPath, alice.AccessToken, startBody(newTransitionID(), "none", 1, nil))
	r := expect[transitionResult](e, 200, "POST", "/api/v1/me/e2ee/reset", alice.AccessToken, map[string]any{"confirm": "DELETE-SYNC-DATA", "fromEpoch": 1})
	if r.Encryption != "none" || r.Epoch != 2 || r.KeyringVersion != 0 || r.Seq != userSeq(t, e, alice.User.ID) || r.LastResetEpoch != 2 {
		t.Fatalf("reset = %+v", r)
	}
	if st := e.e2eeState(alice.AccessToken); string(st.Keyring) != "null" {
		t.Fatalf("keyring survived the reset: %s", st.Keyring)
	}
	e.expectErr(409, "e2ee_setup_required", "POST", "/api/v1/sync/push", alice.AccessToken, pushBody(0, nil, nil, newBatchID()), e2eeHdr, "1")
	// Setting up again works.
	e.enable(alice, "e2ee_blinded", 2)
}
