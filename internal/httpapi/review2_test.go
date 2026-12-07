package httpapi_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

type changesPage struct {
	Records   []syncsvc.SyncRecord `json:"records"`
	NextSince int64                `json:"nextSince"`
	HasMore   bool                 `json:"hasMore"`
	Seq       int64                `json:"seq"`
}

// C1: GET /sync/changes carries the account's sync_seq of the page's snapshot (informational).
func TestChangesCarriesSeq(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	dev := alice.Device.SyncDeviceID
	for i := 0; i < 3; i++ {
		push(e, alice.AccessToken, 0, nil, rec("setting", fmt.Sprintf("s%d", i), "value", i, clock(nowMs(), i, dev)))
	}
	page := func(since int64, limit int) changesPage {
		return expect[changesPage](e, 200, "GET", fmt.Sprintf("/api/v1/sync/changes?since=%d&limit=%d", since, limit), alice.AccessToken, nil)
	}
	p1 := page(0, 2)
	if !p1.HasMore || p1.Seq != userSeq(t, e, alice.User.ID) {
		t.Fatalf("page 1: %+v, sync_seq %d", p1, userSeq(t, e, alice.User.ID))
	}
	// A push lands between the pages: the next page reads it, and its seq moves with it, so the
	// last page's seq covers everything the client has seen.
	push(e, alice.AccessToken, p1.NextSince, nil, rec("setting", "late", "value", 1, clock(nowMs(), 9, dev)))
	p2 := page(p1.NextSince, 10)
	if p2.HasMore || p2.Seq != userSeq(t, e, alice.User.ID) || p2.Seq <= p1.Seq {
		t.Fatalf("page 2: %+v", p2)
	}
	seen := map[string]bool{}
	for _, r := range append(p1.Records, p2.Records...) {
		seen[r.Key] = true
	}
	if len(seen) != 4 || p2.NextSince != p2.Seq {
		t.Fatalf("records seen %v, nextSince %d, seq %d", seen, p2.NextSince, p2.Seq)
	}
	// An empty last page still has it (since beyond everything).
	if p3 := page(p2.NextSince, 10); p3.Seq != p2.Seq || len(p3.Records) != 0 {
		t.Fatalf("empty page: %+v", p3)
	}
}

// C2: an account that waits for its setup on a server that requires encryption cannot sync at all
// (push and changes are both 409 e2ee_setup_required); the plaintext snapshot for the migration is
// read through the transition's source endpoint.
func TestSetupRequiredAccountReadsSourceNotChanges(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	dev := alice.Device.SyncDeviceID
	push(e, alice.AccessToken, 0, nil, rec("setting", "a", "value", 1, clock(nowMs(), 0, dev)))
	mustAdminPatch(e, 200, map[string]any{"e2ee": "required", "confirm": true})

	e.expectErr(409, "e2ee_setup_required", "POST", "/api/v1/sync/push", alice.AccessToken, pushBody(0, nil, nil, newBatchID()))
	e.expectErr(409, "e2ee_setup_required", "POST", "/api/v1/sync/push", alice.AccessToken, pushBody(0, nil, nil, newBatchID()), e2eeHdr, "1")
	for _, hdr := range [][]string{nil, {e2eeHdr, "1"}, {epochHdr, "none:0"}} {
		e.expectErr(409, "e2ee_setup_required", "GET", "/api/v1/sync/changes?since=0", alice.AccessToken, nil, hdr...)
	}
	// The migration: the source endpoint serves the snapshot, then the transition commits.
	id := newTransitionID()
	k := newKeys(t, alice.User.ID, 1, "e2ee")
	e.startT(alice, id, "e2ee", 0, k)
	src := e.source(alice, id, 0, 500, true)
	if len(src.Records) != 1 || src.Records[0].Key != "a" {
		t.Fatalf("source = %+v", src)
	}
	rec, _ := stagedFrom(t, alice.User.ID, src.Records[0], nil, k)
	e.stage(alice, id, nil, rec)
	e.commit(alice, id, 0, 0)
	// An encrypted account still needs the client header to pull.
	e.expectErr(409, "e2ee_client_required", "GET", "/api/v1/sync/changes?since=0", alice.AccessToken, nil)
}

// C3: the record size limit of an encrypted account is larger than the plaintext one, large enough
// for any legal plaintext record once encrypted (docs/spec/e2ee.md section 4.2).
func TestEncryptedRecordSizeLimit(t *testing.T) {
	// 64 fields of the longest legal plaintext record (16384 bytes of encoded fields), with the
	// shortest names: the worst case of the derivation in the spec.
	names := make([]string, 64)
	for i := range names {
		if i < 26 {
			names[i] = string(rune('a' + i))
		} else {
			names[i] = fmt.Sprintf("a%d", i-26)
		}
	}
	plainSize := func(m int) int {
		n := 2 + 63
		for _, name := range names {
			n += len(name) + 3 + m + 2
		}
		return n
	}
	m := 0
	for plainSize(m+1) <= 16384 {
		m++
	}
	values := func() map[string]any {
		out := map[string]any{}
		for _, n := range names {
			out[n] = strings.Repeat("a", m)
		}
		return out
	}
	extra := 16384 - plainSize(m) // bytes left over: put them into the first field

	t.Run("plaintext account keeps 16 KiB", func(t *testing.T) {
		e := newEnv(t)
		alice := e.register("alice")
		clk := clock(nowMs(), 0, alice.Device.SyncDeviceID)
		raws := map[string]string{}
		for n, v := range values() {
			b, _ := json.Marshal(v)
			raws[n] = string(b)
		}
		ok := e.pushRaw(alice, recRaw("setting", "big", raws, clk))
		if r := ok.Results[0].Result; r != "applied" {
			t.Fatalf("a 16 KiB plaintext record: %s", r)
		}
		raws["a"] = `"` + strings.Repeat("a", m+extra+1) + `"` // one byte over
		over := e.pushRaw(alice, recRaw("setting", "big2", raws, clk))
		if r := over.Results[0].Result; r != "rejected:invalid_record" {
			t.Fatalf("a plaintext record over 16 KiB: %s", r)
		}
	})
	for _, mode := range []string{"e2ee", "e2ee_blinded"} {
		t.Run(mode+" accepts the encrypted worst case", func(t *testing.T) {
			e := newEnv(t)
			alice := e.register("alice")
			k := e.enable(alice, mode, 0)
			clk := clock(nowMs(), 0, alice.Device.SyncDeviceID)
			fields := values() // 64 ordinary fields, the plaintext maximum
			if mode == "e2ee_blinded" {
				// plus the ident at its documented plaintext maximum (49152 bytes): 64 + ident
				fields["ident"] = strings.Repeat("i", 49152-2)
			}
			r := k.record("setting", "big", fields, clk)
			size, _ := json.Marshal(r.Fields)
			t.Logf("%s: %d encoded bytes", mode, len(size))
			if len(size) <= 16*1024 || len(size) > 128*1024 {
				t.Fatalf("test record has %d encoded bytes", len(size))
			}
			if got := e2eePush(e, alice.AccessToken, 0, r).Results[0].Result; got != "applied" {
				t.Fatalf("%d encoded bytes: %s", len(size), got)
			}
			// 65 ordinary fields are over the count limit, ident or not.
			more := values()
			more["zz"] = "x"
			over := k.record("setting", "many", more, clk)
			if mode == "e2ee_blinded" {
				over = k.record("setting", "many", withIdent(more), clk)
			}
			if got := e2eePush(e, alice.AccessToken, 0, over).Results[0].Result; got != "rejected:invalid_record" {
				t.Fatalf("65 fields: %s", got)
			}
			// One value of 100 000 bytes is over 128 KiB once encrypted (133 400 bytes).
			huge := k.record("setting", "huge", withIdentIf(mode, map[string]any{"v": strings.Repeat("x", 100000)}), clk)
			if got := e2eePush(e, alice.AccessToken, 0, huge).Results[0].Result; got != "rejected:invalid_record" {
				t.Fatalf("over 128 KiB: %s", got)
			}
		})
	}
}

func withIdent(m map[string]any) map[string]any {
	m["ident"] = "i"
	return m
}

func withIdentIf(mode string, m map[string]any) map[string]any {
	if mode == "e2ee_blinded" {
		m["ident"] = "i"
	}
	return m
}

// K2: a live blinded record needs its encrypted ident, on first push and on revival.
func TestBlindedRecordNeedsIdent(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	k := e.enable(alice, "e2ee_blinded", 0)
	dev := alice.Device.SyncDeviceID
	c := func(n int) string { return clock(nowMs(), n, dev) }
	key := k.key("library", strings.Repeat("a", 64))
	_ = key
	std := strings.Repeat("a", 64)
	res := func(r syncsvc.PushRecord) string { return e2eePush(e, alice.AccessToken, 0, r).Results[0].Result }

	noIdent := k.record("library", std, map[string]any{"pinned": true}, c(0))
	if got := res(noIdent); got != "rejected:e2ee_key" {
		t.Fatalf("first push without ident: %s", got)
	}
	withID := k.record("library", std, map[string]any{"pinned": true, "ident": "x"}, c(1))
	if got := res(withID); got != "applied" {
		t.Fatalf("with ident: %s", got)
	}
	// An update of one field later needs no ident (it is already there).
	if got := res(k.record("library", std, map[string]any{"pinned": false}, c(2))); got != "applied" {
		t.Fatalf("update: %s", got)
	}
	// Tombstone: allowed without ident. Revival (deleted true -> false) without a fresh ident is not.
	tomb := tombstone("library", k.key("library", std), c(3))
	if got := res(tomb); got != "applied" {
		t.Fatalf("tombstone: %s", got)
	}
	no := false
	revive := k.record("library", std, map[string]any{"pinned": true}, c(4))
	revive.Deleted = &syncsvc.PushDeleted{Value: &no, Clock: c(4)}
	if got := res(revive); got != "rejected:e2ee_key" {
		t.Fatalf("revival without ident: %s", got)
	}
	revive2 := k.record("library", std, map[string]any{"pinned": true, "ident": "x"}, c(5))
	revive2.Deleted = &syncsvc.PushDeleted{Value: &no, Clock: c(5)}
	if got := res(revive2); got != "applied" {
		t.Fatalf("revival with ident: %s", got)
	}
}

// K3: a stale Shinsou-E2EE-Epoch is answered before the body is read.
func TestPushStateCheckedBeforeBody(t *testing.T) {
	e := newEnv(t)
	alice := e.register("alice")
	// Malformed JSON would be 400 if the body were read first.
	e.expectErr(409, "e2ee_state_mismatch", "POST", "/api/v1/sync/push", alice.AccessToken, []byte(`{not json`), epochHdr, "e2ee:1")
	// With the right state the body is read (and refused as malformed).
	e.expectErr(400, "bad_request", "POST", "/api/v1/sync/push", alice.AccessToken, []byte(`{not json`), epochHdr, "none:0")
}

func (e *env) pushRaw(s session, records ...syncsvc.PushRecord) syncsvc.PushResponse {
	e.t.Helper()
	return expect[syncsvc.PushResponse](e, 200, "POST", "/api/v1/sync/push", s.AccessToken, pushBody(0, nil, records, newBatchID()))
}

// Accepting a share of a work that is already in the library does not claim to have added it.
func TestAcceptShareAlreadyInLibrary(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("e2ee required=%v", required), func(t *testing.T) {
			e := newEnv(t)
			alice, bob := e.register("alice"), e.register("bob")
			w := e.addToLibrary(alice, "m1")
			e.addToLibrary(bob, "m1")
			sh := e.share(alice, bob, w, "hi")
			if required {
				mustAdminPatch(e, 200, map[string]any{"e2ee": "required", "confirm": true})
			}
			got := expect[map[string]any](e, 200, "POST", "/api/v1/shares/"+sh.ID+"/accept", bob.AccessToken, nil)
			if got["status"] != "accepted" || got["inLibrary"] != true || got["addedToLibrary"] != false {
				t.Fatalf("accept = %v", got)
			}
		})
	}
}
