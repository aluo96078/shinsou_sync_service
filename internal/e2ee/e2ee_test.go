package e2ee

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestB64uStrict(t *testing.T) {
	for _, bad := range []string{"AA==", "AA\n", "A+A", "A/A", " AA", "AB"} { // "AB": 尾端位元非零
		if _, err := DecodeB64u(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if b, err := DecodeB64u(B64u([]byte{0xfb, 0xff})); err != nil || !bytes.Equal(b, []byte{0xfb, 0xff}) {
		t.Errorf("roundtrip: %v", err)
	}
}

func TestSubkeyRejectsBadKey(t *testing.T) {
	if _, err := Subkey(make([]byte, 31), CtxField, 1); !errors.Is(err, ErrFormat) {
		t.Fatalf("err = %v", err)
	}
	a, _ := Subkey(seq(0, 32), CtxField, 1)
	b, _ := Subkey(seq(0, 32), CtxIndex, 1)
	if bytes.Equal(a, b) {
		t.Fatal("different ctx must give different keys")
	}
}

func TestBlindKeyFormat(t *testing.T) {
	k, err := BlindKey(seq(1, 32), "unit", vUnitHash)
	if err != nil || len(k) != 65 || k[0] != 'b' {
		t.Fatalf("k = %q err %v", k, err)
	}
	k2, _ := BlindKey(seq(1, 32), "library", vUnitHash)
	if k == k2 {
		t.Fatal("kind must affect key")
	}
	if _, err := BlindKey(nil, "unit", "x"); err == nil {
		t.Fatal("bad key accepted")
	}
}

func TestFieldRoundtripRandomNonce(t *testing.T) {
	k := seq(9, 32)
	a, err := SealField(k, 2, vUserID, "library", "key", "title", vClock, []byte(`"x"`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := SealField(k, 2, vUserID, "library", "key", "title", vClock, []byte(`"x"`))
	if a == b {
		t.Fatal("nonce must be random")
	}
	if !EnvelopeRe.MatchString(a) {
		t.Fatalf("envelope %q fails regex", a)
	}
	pt, err := OpenField(k, 2, vUserID, "library", "key", "title", vClock, a)
	if err != nil || string(pt) != `"x"` {
		t.Fatalf("pt = %q err %v", pt, err)
	}
	if _, err := OpenField(k, 3, vUserID, "library", "key", "title", vClock, a); !errors.Is(err, ErrAuth) {
		t.Fatalf("epoch mismatch err = %v", err)
	}
	if _, err := OpenField(seq(10, 32), 2, vUserID, "library", "key", "title", vClock, a); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong key err = %v", err)
	}
	if _, err := SealField(k, 0, vUserID, "k", "k", "f", "c", []byte("1")); err == nil {
		t.Fatal("epoch 0 accepted")
	}
	if _, err := SealField(k, 1, vUserID, "k", "k", "f", "c", nil); err == nil {
		t.Fatal("empty plaintext accepted")
	}
}

func TestParseEnvelope(t *testing.T) {
	s, _ := SealField(seq(9, 32), 12, vUserID, "k", "k", "f", "c", []byte("1"))
	e, raw, err := ParseEnvelope(s)
	if err != nil || e != 12 || len(raw) != NonceSize+1+16 {
		t.Fatalf("e=%d len=%d err=%v", e, len(raw), err)
	}
	if _, _, err := ParseEnvelope("e1.4294967296." + s[strings.LastIndexByte(s, '.')+1:]); err == nil {
		t.Fatal("epoch overflow accepted")
	}
}

func TestWrapRoundtrip(t *testing.T) {
	k, amk := seq(3, 32), seq(4, 32)
	n, ct, err := Wrap(k, amk, vUserID, 1, WrapRecovery, "id")
	if err != nil || len(ct) != WrapCTSize {
		t.Fatalf("err %v len %d", err, len(ct))
	}
	got, err := Unwrap(k, n, ct, vUserID, 1, WrapRecovery, "id")
	if err != nil || !bytes.Equal(got, amk) {
		t.Fatalf("unwrap: %v", err)
	}
	if _, err := Unwrap(k, n, ct[:47], vUserID, 1, WrapRecovery, "id"); !errors.Is(err, ErrFormat) {
		t.Fatalf("short ct err = %v", err)
	}
	if _, _, err := Wrap(k, amk[:31], vUserID, 1, "t", "i"); err == nil {
		t.Fatal("short amk accepted")
	}
}

func TestPassphraseKeyNFC(t *testing.T) {
	salt := seq(1, 16)
	a, err := PassphraseKey(vPassphraseNFD, salt, 2, 65536)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := PassphraseKey(vPassphraseNFC, salt, 2, 65536)
	if !bytes.Equal(a, b) || len(a) != 32 {
		t.Fatal("NFD and NFC passphrases must derive the same key")
	}
	if _, err := PassphraseKey("x", salt, 0, 65536); err == nil {
		t.Fatal("t=0 accepted")
	}
}

func TestUnlockCheck(t *testing.T) {
	amk := seq(0, 32)
	kc, _ := Subkey(amk, CtxCheck, 1)
	c, _ := Check(kc, vUserID, 3)
	if !UnlockCheck(amk, vUserID, 3, c) || UnlockCheck(amk, vUserID, 4, c) || UnlockCheck(seq(1, 32), vUserID, 3, c) {
		t.Fatal("UnlockCheck wrong")
	}
	if UnlockCheck(amk[:5], vUserID, 3, c) {
		t.Fatal("bad amk accepted")
	}
}

func TestRecoveryKeyRoundtrip(t *testing.T) {
	for i := 0; i < 50; i++ {
		rk := seq(i*3, 32)
		s, err := EncodeRecoveryKey(rk)
		if err != nil || len(s) != 55+10 {
			t.Fatalf("encode: %q %v", s, err)
		}
		got, err := ParseRecoveryKey(s)
		if err != nil || !bytes.Equal(got, rk) {
			t.Fatalf("parse %q: %v", s, err)
		}
	}
	if _, err := EncodeRecoveryKey(make([]byte, 31)); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := ParseRecoveryKey("é" + strings.Repeat("0", 54)); err == nil {
		t.Fatal("non-ascii accepted")
	}
}

func TestPrfRoundtrip(t *testing.T) {
	sk := seq(0x70, 32)
	pk, _ := PublicKey(sk)
	kprf := seq(5, 32)
	s, err := SealPrf([]byte("cred"), kprf, pk)
	if err != nil {
		t.Fatal(err)
	}
	cid, k, err := OpenPrf(s, pk, sk)
	if err != nil || string(cid) != "cred" || !bytes.Equal(k, kprf) {
		t.Fatalf("open: %v", err)
	}
	if _, err := SealPrf(nil, kprf, pk); err == nil {
		t.Fatal("empty credential id accepted")
	}
	// 封入錯誤前綴
	bad, _ := seal("shx-prf/v2|AA|AA", pk, bytes.NewReader(seq(1, 32)))
	if _, _, err := OpenPrf(bad, pk, sk); !errors.Is(err, ErrFormat) {
		t.Fatalf("bad prefix err = %v", err)
	}
}

func TestHandoffRoundtrip(t *testing.T) {
	sk := seq(0x71, 32)
	pk, _ := PublicKey(sk)
	amk := seq(8, 32)
	s, err := SealHandoff(vUserID, 7, amk, pk)
	if err != nil {
		t.Fatal(err)
	}
	uid, e, got, err := OpenHandoff(s, pk, sk)
	if err != nil || uid != vUserID || e != 7 || !bytes.Equal(got, amk) {
		t.Fatalf("open: %v", err)
	}
	if _, err := SealHandoff(vUserID, 0, amk, pk); err == nil {
		t.Fatal("epoch 0 accepted")
	}
	bad, _ := seal("shx-handoff/v1|u|07|"+B64u(amk), pk, bytes.NewReader(seq(1, 32)))
	if _, _, _, err := OpenHandoff(bad, pk, sk); !errors.Is(err, ErrFormat) {
		t.Fatalf("leading-zero epoch err = %v", err)
	}
}

func TestSASFormat(t *testing.T) {
	for i := 0; i < 200; i++ {
		s := SAS(seq(i, 32))
		if len(s) != 6 || strings.Trim(s, "0123456789") != "" {
			t.Fatalf("sas %q", s)
		}
	}
}

// ---- ValidateKeyring ----

func goodKeyring() Keyring {
	n, c := B64u(make([]byte, 24)), B64u(make([]byte, 48))
	now := time.Now().UTC().Format(time.RFC3339)
	return Keyring{V: 1, Epoch: 3, Mode: "e2ee_blinded", Check: B64u(make([]byte, 16)), Wraps: []WrapEntry{
		{Type: WrapRecovery, ID: B64u(seq(1, 8)), Nonce: n, CT: c, CreatedAt: now},
		{Type: WrapPassphrase, ID: B64u(seq(2, 8)), Nonce: n, CT: c, CreatedAt: now,
			KDF: &KDF{Alg: "argon2id13", T: 3, M: 262144, P: 1, Salt: B64u(make([]byte, 16))}},
		{Type: WrapPRF, ID: B64u([]byte("cred-1")), Nonce: n, CT: c, CreatedAt: now, Label: "iCloud 鑰匙圈"},
	}}
}

func prfOK(id string) bool { return id == B64u([]byte("cred-1")) }

func validate(t *testing.T, k Keyring) error {
	t.Helper()
	raw, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	return ValidateKeyring(raw, vUserID, 3, "e2ee_blinded", prfOK)
}

func TestValidateKeyring(t *testing.T) {
	if err := validate(t, goodKeyring()); err != nil {
		t.Fatalf("good keyring rejected: %v", err)
	}
	cases := map[string]func(k *Keyring){
		"v":                 func(k *Keyring) { k.V = 2 },
		"epoch":             func(k *Keyring) { k.Epoch = 4 },
		"mode":              func(k *Keyring) { k.Mode = "e2ee" },
		"check len":         func(k *Keyring) { k.Check = B64u(make([]byte, 15)) },
		"check b64":         func(k *Keyring) { k.Check = "!!" },
		"no wraps":          func(k *Keyring) { k.Wraps = nil },
		"too many wraps":    func(k *Keyring) { k.Wraps = manyWraps(k.Wraps[0], 33) },
		"no recovery":       func(k *Keyring) { k.Wraps = k.Wraps[1:] },
		"bad type":          func(k *Keyring) { k.Wraps[0].Type = "x" },
		"duplicate":         func(k *Keyring) { k.Wraps = append(k.Wraps, k.Wraps[0]) },
		"id len":            func(k *Keyring) { k.Wraps[0].ID = B64u(make([]byte, 7)) },
		"nonce len":         func(k *Keyring) { k.Wraps[0].Nonce = B64u(make([]byte, 23)) },
		"ct len":            func(k *Keyring) { k.Wraps[0].CT = B64u(make([]byte, 47)) },
		"createdAt":         func(k *Keyring) { k.Wraps[0].CreatedAt = "yesterday" },
		"label long":        func(k *Keyring) { k.Wraps[2].Label = strings.Repeat("字", 65) },
		"kdf missing":       func(k *Keyring) { k.Wraps[1].KDF = nil },
		"kdf alg":           func(k *Keyring) { k.Wraps[1].KDF.Alg = "argon2i" },
		"kdf t low":         func(k *Keyring) { k.Wraps[1].KDF.T = 1 },
		"kdf m low":         func(k *Keyring) { k.Wraps[1].KDF.M = 65535 },
		"kdf p":             func(k *Keyring) { k.Wraps[1].KDF.P = 2 },
		"kdf t high":        func(k *Keyring) { k.Wraps[1].KDF.T = KDFMaxT + 1 },
		"kdf m high":        func(k *Keyring) { k.Wraps[1].KDF.M = KDFMaxM + 1 },
		"kdf salt":          func(k *Keyring) { k.Wraps[1].KDF.Salt = B64u(make([]byte, 8)) },
		"prf unknown cred":  func(k *Keyring) { k.Wraps[2].ID = B64u([]byte("other")) },
		"prf empty cred id": func(k *Keyring) { k.Wraps[2].ID = "" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			k := goodKeyring()
			mut(&k)
			if err := validate(t, k); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
	t.Run("label 64 ok", func(t *testing.T) {
		k := goodKeyring()
		k.Wraps[2].Label = strings.Repeat("字", 64)
		if err := validate(t, k); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("nil prf callback", func(t *testing.T) {
		raw, _ := json.Marshal(goodKeyring())
		if err := ValidateKeyring(raw, vUserID, 3, "e2ee_blinded", nil); err == nil {
			t.Fatal("prf wrap accepted without callback")
		}
	})
	t.Run("server mode none", func(t *testing.T) {
		raw, _ := json.Marshal(goodKeyring())
		if err := ValidateKeyring(raw, vUserID, 3, "none", prfOK); err == nil {
			t.Fatal("mode none accepted")
		}
	})
	t.Run("too large", func(t *testing.T) {
		k := goodKeyring()
		k.Wraps[2].Label = ""
		raw, _ := json.Marshal(k)
		// Whitespace is not content: the limit measures the canonical encoding, so padding that
		// stays below the request guard is fine, and padding beyond it is refused.
		padded := append(append([]byte{}, raw...), bytes.Repeat([]byte(" "), MaxKeyringBytes)...)
		if err := ValidateKeyring(padded, vUserID, 3, "e2ee_blinded", prfOK); err != nil {
			t.Fatalf("padded document: %v", err)
		}
		raw = append(raw, bytes.Repeat([]byte(" "), 2*MaxKeyringBytes)...)
		if err := ValidateKeyring(raw, vUserID, 3, "e2ee_blinded", prfOK); err == nil {
			t.Fatal("oversized accepted")
		}
	})
	t.Run("canonical size is measured without html escaping", func(t *testing.T) {
		k := goodKeyring()
		k.Wraps[2].Label = strings.Repeat("<&>", 21)
		raw, _ := json.Marshal(k) // the standard encoder escapes: 6 bytes per character
		_, canon, err := CanonicalKeyring(raw, vUserID, 3, "e2ee_blinded", prfOK)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(canon, []byte(`\u003c`)) || !bytes.Contains(canon, []byte(strings.Repeat("<&>", 21))) {
			t.Fatalf("canonical form is escaped: %s", canon)
		}
		_, again, err := CanonicalKeyring(canon, vUserID, 3, "e2ee_blinded", prfOK)
		if err != nil || !bytes.Equal(again, canon) {
			t.Fatalf("canonical form is not a fixed point: %v", err)
		}
	})
	t.Run("not json", func(t *testing.T) {
		if err := ValidateKeyring([]byte("{"), vUserID, 3, "e2ee_blinded", prfOK); err == nil {
			t.Fatal("garbage accepted")
		}
	})
}

func manyWraps(w WrapEntry, n int) []WrapEntry {
	out := make([]WrapEntry, n)
	for i := range out {
		w.ID = B64u(seq(i, 8))
		out[i] = w
	}
	return out
}

// ---- ambiguous JSON (S1) ----

// spliceKeyring returns the good keyring's JSON with edit applied to its text.
func goodKeyringJSON(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal(goodKeyring())
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestValidateKeyringRejectsAmbiguousJSON(t *testing.T) {
	good := goodKeyringJSON(t)
	// A second "wraps" member, case variants and duplicates at every level: Go's decoder (last wins,
	// case-insensitive) and Postgres jsonb (last wins, case-sensitive) would not agree on them.
	cases := map[string]string{
		"duplicate wraps":        strings.Replace(good, `"wraps":`, `"wraps":[],"wraps":`, 1),
		"duplicate wraps last":   strings.TrimSuffix(good, "}") + `,"wraps":[]}`,
		"case variant wraps":     strings.TrimSuffix(good, "}") + `,"Wraps":[]}`,
		"upper case known":       strings.Replace(good, `"epoch":`, `"EPOCH":`, 1),
		"duplicate top level v":  strings.TrimSuffix(good, "}") + `,"v":2}`,
		"duplicate in wrap":      strings.Replace(good, `"type":"recovery"`, `"type":"recovery","type":"prf"`, 1),
		"case variant in wrap":   strings.Replace(good, `"type":"recovery"`, `"type":"recovery","Type":"prf"`, 1),
		"case variant createdAt": strings.Replace(good, `"createdAt":`, `"createdat":`, 1),
		"duplicate in kdf":       strings.Replace(good, `"alg":"argon2id13"`, `"alg":"argon2id13","alg":"argon2i"`, 1),
		"case variant in kdf":    strings.Replace(good, `"alg":"argon2id13"`, `"Alg":"argon2id13"`, 1),
		"unknown case clash":     strings.TrimSuffix(good, "}") + `,"extra":1,"EXTRA":2}`,
		"duplicate nested value": strings.TrimSuffix(good, "}") + `,"extra":{"a":1,"a":2}}`,
		"trailing data":          good + `{}`,
	}
	for name, raw := range cases {
		if raw == good {
			t.Fatalf("%s: the case did not change the document", name)
		}
		t.Run(name, func(t *testing.T) {
			if err := ValidateKeyring([]byte(raw), vUserID, 3, "e2ee_blinded", prfOK); err == nil {
				t.Fatalf("accepted: %s", raw)
			}
		})
	}
}

func TestCanonicalKeyringDropsUnknownMembersAndIsStable(t *testing.T) {
	good := goodKeyringJSON(t)
	withExtra := strings.TrimSuffix(good, "}") + `,"future":{"x":[1,2]}}`
	k, canon, err := CanonicalKeyring([]byte(withExtra), vUserID, 3, "e2ee_blinded", prfOK)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(canon), "future") {
		t.Fatalf("unknown member kept: %s", canon)
	}
	// What is stored parses to exactly what was validated, and is a fixed point.
	var back Keyring
	if err := json.Unmarshal(canon, &back); err != nil || !reflect.DeepEqual(&back, k) {
		t.Fatalf("canonical form differs from the validated keyring: %v", err)
	}
	if _, again, err := CanonicalKeyring(canon, vUserID, 3, "e2ee_blinded", prfOK); err != nil || !bytes.Equal(again, canon) {
		t.Fatalf("not a fixed point: %v", err)
	}
}
