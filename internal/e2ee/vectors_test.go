package e2ee

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

const vectorPath = "../../api/vectors/e2ee.json"

// ---- 向量檔結構 ----

type vInputs struct {
	UserID         string `json:"userId"`
	Epoch          int    `json:"epoch"`
	AMK            string `json:"amkHex"`
	RecoveryKey    string `json:"recoveryKeyHex"`
	Passphrase     string `json:"passphrase"`
	PassphraseNFC  string `json:"passphraseNFC"`
	PrfOutput      string `json:"prfOutputHex"`
	CredentialID   string `json:"credentialIdHex"`
	UserHandle     string `json:"userHandleHex"`
	RecipientSK    string `json:"recipientSecretKeyHex"`
	RecipientPK    string `json:"recipientPublicKeyHex"`
	NewDeviceSK    string `json:"newDeviceSecretKeyHex"`
	NewDevicePK    string `json:"newDevicePublicKeyHex"`
	PassphraseSalt string `json:"passphraseSaltHex"`
}

type vSubkey struct {
	Name string `json:"name"`
	Key  string `json:"keyHex"`
	Ctx  string `json:"ctx"`
	ID   uint64 `json:"id"`
	Out  string `json:"outHex"`
}

type vBlind struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	StandardKey string `json:"standardKey"`
	Key         string `json:"key"`
}

type vEnvelope struct {
	Name      string `json:"name"`
	Mode      string `json:"mode"`
	Epoch     int    `json:"epoch"`
	Kind      string `json:"kind"`
	Key       string `json:"key"`
	Field     string `json:"field"`
	Clock     string `json:"clock"`
	Plaintext string `json:"plaintext"`
	Nonce     string `json:"nonceHex"`
	Envelope  string `json:"envelope"`
}

type vWrap struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	ID         string `json:"id"`
	Epoch      int    `json:"epoch"`
	WrapKey    string `json:"wrapKeyHex"`
	Nonce      string `json:"nonce"`
	CT         string `json:"ct"`
	KDF        *KDF   `json:"kdf,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
}

type vRecoveryParse struct {
	Name  string `json:"name"`
	Input string `json:"input"`
	Valid bool   `json:"valid"`
}

type vPrf struct {
	UserHandle   string `json:"userHandleHex"`
	Salt         string `json:"saltHex"`
	PrfOutput    string `json:"prfOutputHex"`
	KPrf         string `json:"kPrfHex"`
	CredentialID string `json:"credentialId"`
	SealedPrf    string `json:"sealedPrf"`
}

type vSAS struct {
	NPK string `json:"npk"`
	SAS string `json:"sas"`
}

type vHandoff struct {
	UserID string `json:"userId"`
	Epoch  int    `json:"epoch"`
	NPK    string `json:"npk"`
	Sealed string `json:"sealed"`
}

type vOpenFail struct {
	Name     string `json:"name"`
	Epoch    int    `json:"epoch"`
	UserID   string `json:"userId"`
	Kind     string `json:"kind"`
	Key      string `json:"key"`
	Field    string `json:"field"`
	Clock    string `json:"clock"`
	Envelope string `json:"envelope"`
}

type vWrapFail struct {
	Name   string `json:"name"`
	UserID string `json:"userId"`
	Epoch  int    `json:"epoch"`
	Type   string `json:"type"`
	ID     string `json:"id"`
	Nonce  string `json:"nonce"`
	CT     string `json:"ct"`
}

type vFile struct {
	Spec    string  `json:"spec"`
	Version int     `json:"version"`
	Notes   string  `json:"notes"`
	Inputs  vInputs `json:"inputs"`
	Derived struct {
		KField string `json:"kFieldHex"`
		KIndex string `json:"kIndexHex"`
		KCheck string `json:"kCheckHex"`
		KRec   string `json:"kRecHex"`
	} `json:"derived"`
	Subkeys   []vSubkey   `json:"subkeys"`
	Blind     []vBlind    `json:"blindKeys"`
	Envelopes []vEnvelope `json:"envelopes"`
	Check     struct {
		UserID string `json:"userId"`
		Epoch  int    `json:"epoch"`
		Check  string `json:"check"`
	} `json:"check"`
	Wraps    []vWrap `json:"wraps"`
	Recovery struct {
		Display string           `json:"display"`
		Parse   []vRecoveryParse `json:"parse"`
	} `json:"recovery"`
	Prf      vPrf     `json:"prf"`
	SAS      vSAS     `json:"sas"`
	Handoff  vHandoff `json:"handoff"`
	Negative struct {
		OpenFail           []vOpenFail `json:"openFieldFail"`
		MalformedEnvelopes []string    `json:"malformedEnvelopes"`
		UnwrapFail         []vWrapFail `json:"unwrapFail"`
		Notes              string      `json:"notes"`
	} `json:"negative"`
}

// ---- 固定輸入 ----

func seq(start, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(start + i)
	}
	return b
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func unhex(_ testing.TB, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

const (
	vUserID = "0b7c1a52-3d4e-4f60-8a9b-c1d2e3f40516"
	vEpoch  = 3
	// "cafe" + U+0301（NFD）與 "密語"；NFC 後 e-acute 是單一碼位 U+00E9。
	vPassphraseNFD = "café 密語"
	vPassphraseNFC = "café 密語"
	vWorkHash      = "25528b2ef2f17e8c647befcab185a78c3bdcbf9f6ec5994f11f9243132d69a9a"
	vUnitHash      = "3aaadf8c37b2e9aed9a63769e4428ed17d077eed8e870154c4d975f7ee443a17"
	vLocalKey      = "local:6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f"
	vClock         = "0000019a2b3c4d5e-0001-dev1"
)

type fixed struct {
	amk, rk, prfOut, credID, handle, rsk, rpk, nsk, npk, salt []byte
	kField, kIndex, kCheck, kRec, kPrf                        []byte
}

func fixedInputs() fixed {
	var f fixed
	f.amk = seq(0x00, 32)
	f.rk = seq(0x20, 32)
	f.prfOut = seq(0x40, 32)
	f.credID = seq(0xc0, 20)
	f.handle = seq(0xa0, 16)
	f.rsk = seq(0x60, 32)
	f.nsk = seq(0x80, 32)
	f.salt = seq(0x10, 16)
	f.rpk = must(PublicKey(f.rsk))
	f.npk = must(PublicKey(f.nsk))
	f.kField = must(Subkey(f.amk, CtxField, 1))
	f.kIndex = must(Subkey(f.amk, CtxIndex, 1))
	f.kCheck = must(Subkey(f.amk, CtxCheck, 1))
	f.kRec = must(Subkey(f.rk, CtxRecovery, 1))
	f.kPrf = must(PrfKey(f.prfOut))
	return f
}

// sealRand 提供 crypto_box_seal 的「臨時金鑰」固定位元組，讓產生器可重現。
func sealRand(seed int) *bytes.Reader { return bytes.NewReader(seq(seed, 32)) }

func nonceN(n int) []byte { return seq(n*7+1, NonceSize) }

// ---- 產生器 ----

func buildVectors() vFile {
	f := fixedInputs()
	var v vFile
	v.Spec = "docs/spec/e2ee.md"
	v.Version = 1
	v.Notes = "所有 hex 欄位為小寫十六進位；wire 字串（envelope、nonce、ct、sealed…）為 base64url 無補位。" +
		"crypto_box_seal 每次加密都會用隨機臨時金鑰，因此 sealedPrf 與 handoff 只提供一筆已知密文加上收件者私鑰，" +
		"其他語言只需驗證『解開』得到預期明文，不必重現密文。" +
		"passphrase 欄位為 NFD 輸入（e + U+0301），實作必須先做 NFC 再進 Argon2id；passphraseNFC 是預期的正規化結果。" +
		"向量使用小參數 t=2 m=65536，正式預設是 t=3 m=262144。" +
		"openFieldFail 與 unwrapFail 內的每一筆都必須解密失敗；malformedEnvelopes 都必須被格式檢查拒絕。"

	v.Inputs = vInputs{
		UserID: vUserID, Epoch: vEpoch, AMK: hx(f.amk), RecoveryKey: hx(f.rk),
		Passphrase: vPassphraseNFD, PassphraseNFC: vPassphraseNFC,
		PrfOutput: hx(f.prfOut), CredentialID: hx(f.credID), UserHandle: hx(f.handle),
		RecipientSK: hx(f.rsk), RecipientPK: hx(f.rpk), NewDeviceSK: hx(f.nsk), NewDevicePK: hx(f.npk),
		PassphraseSalt: hx(f.salt),
	}
	v.Derived.KField, v.Derived.KIndex, v.Derived.KCheck, v.Derived.KRec = hx(f.kField), hx(f.kIndex), hx(f.kCheck), hx(f.kRec)

	for _, c := range []vSubkey{
		{Name: "K_field", Key: hx(f.amk), Ctx: CtxField, ID: 1},
		{Name: "K_index", Key: hx(f.amk), Ctx: CtxIndex, ID: 1},
		{Name: "K_check", Key: hx(f.amk), Ctx: CtxCheck, ID: 1},
		{Name: "K_rec", Key: hx(f.rk), Ctx: CtxRecovery, ID: 1},
		{Name: "K_prf", Key: hx(f.prfOut), Ctx: CtxPRF, ID: 1},
		{Name: "id 不補零（id=10）", Key: hx(f.amk), Ctx: CtxField, ID: 10},
	} {
		c.Out = hx(must(Subkey(unhex(nil, c.Key), c.Ctx, c.ID)))
		v.Subkeys = append(v.Subkeys, c)
	}

	blind := []vBlind{
		{Name: "library workHash", Kind: "library", StandardKey: vWorkHash},
		{Name: "progress 同一作品（kind 不同則鍵不同）", Kind: "progress", StandardKey: vWorkHash},
		{Name: "unit unitHash", Kind: "unit", StandardKey: vUnitHash},
		{Name: "library local 條目", Kind: "library", StandardKey: vLocalKey},
		{Name: "history local 條目", Kind: "history", StandardKey: vLocalKey},
	}
	for i := range blind {
		blind[i].Key = must(BlindKey(f.kIndex, blind[i].Kind, blind[i].StandardKey))
	}
	v.Blind = blind

	type env struct {
		name, mode, kind, stdKey, field, pt string
	}
	envs := []env{
		{"e2ee 字串含 unicode", "e2ee", "library", vWorkHash, "title", `"神藏 ✨ café 😀"`},
		{"e2ee 數字", "e2ee", "progress", vWorkHash, "position", `12345.5`},
		{"e2ee 物件", "e2ee", "progress", vWorkHash, "locator", `{"chapter":12,"offset":0.25,"tags":["a","b"]}`},
		{"e2ee null", "e2ee", "library", vWorkHash, "note", `null`},
		{"e2ee 布林", "e2ee", "library", vWorkHash, "favorite", `true`},
		{"e2ee unit 鍵", "e2ee", "unit", vUnitHash, "read", `false`},
		{"e2ee local 鍵", "e2ee", "library", vLocalKey, "title", `"本機書"`},
		{"blinded library 字串", "e2ee_blinded", "library", vWorkHash, "title", `"神藏 ✨ café 😀"`},
		{"blinded unit 布林", "e2ee_blinded", "unit", vUnitHash, "read", `true`},
		{"blinded local 物件", "e2ee_blinded", "library", vLocalKey, "meta", `{"k":null}`},
		{"blinded ident（work 描述）", "e2ee_blinded", "library", vWorkHash, "ident",
			`{"v":1,"key":"` + vWorkHash + `","work":{"keyVersion":1,"packageId":"zh.wenku8","sourceId":"zh.wenku8","remoteId":"1973"},"unitRemoteId":null}`},
		{"blinded ident（unit）", "e2ee_blinded", "unit", vUnitHash, "ident",
			`{"v":1,"key":"` + vUnitHash + `","work":null,"unitRemoteId":"1973/12345"}`},
	}
	for i, e := range envs {
		key := e.stdKey
		if e.mode == "e2ee_blinded" {
			key = must(BlindKey(f.kIndex, e.kind, e.stdKey))
		}
		n := nonceN(i + 1)
		s := must(sealFieldNonce(f.kField, vEpoch, vUserID, e.kind, key, e.field, vClock, []byte(e.pt), n))
		v.Envelopes = append(v.Envelopes, vEnvelope{Name: e.name, Mode: e.mode, Epoch: vEpoch, Kind: e.kind,
			Key: key, Field: e.field, Clock: vClock, Plaintext: e.pt, Nonce: hx(n), Envelope: s})
	}

	v.Check.UserID, v.Check.Epoch = vUserID, vEpoch
	v.Check.Check = must(Check(f.kCheck, vUserID, vEpoch))

	kdf := &KDF{Alg: "argon2id13", T: 2, M: 65536, P: 1, Salt: B64u(f.salt)}
	kPass := must(PassphraseKey(vPassphraseNFD, f.salt, kdf.T, kdf.M))
	rid, pid := B64u(seq(0x50, 8)), B64u(seq(0x58, 8))
	prfID := B64u(f.credID)
	for i, w := range []vWrap{
		{Name: "recovery", Type: WrapRecovery, ID: rid, WrapKey: hx(f.kRec)},
		{Name: "passphrase（NFD 輸入）", Type: WrapPassphrase, ID: pid, WrapKey: hx(kPass), KDF: kdf, Passphrase: vPassphraseNFD},
		{Name: "prf", Type: WrapPRF, ID: prfID, WrapKey: hx(f.kPrf)},
	} {
		n := nonceN(20 + i)
		ct := must(wrapNonce(unhex(nil, w.WrapKey), f.amk, vUserID, vEpoch, w.Type, w.ID, n))
		w.Epoch, w.Nonce, w.CT = vEpoch, B64u(n), B64u(ct)
		v.Wraps = append(v.Wraps, w)
	}

	disp := must(EncodeRecoveryKey(f.rk))
	v.Recovery.Display = disp
	compact := ""
	for _, c := range disp {
		if c != '-' {
			compact += string(c)
		}
	}
	lower := []byte(compact)
	for i := range lower {
		if lower[i] >= 'A' && lower[i] <= 'Z' {
			lower[i] += 32
		}
	}
	// 以 0/1 替換成 O/I/L 的變體（只在原字元是 0 或 1 時有效）
	sub := []byte(disp)
	for i, c := range sub {
		switch c {
		case '0':
			sub[i] = 'O'
		case '1':
			sub[i] = 'l'
		}
	}
	flip := []byte(disp)
	flip[0] = crockford[(bytes.IndexByte([]byte(crockford), flip[0])+1)%32]
	pad := []byte(compact)
	// 最後一個字元的低 3 bits 是補位；設成非零
	last := bytes.IndexByte([]byte(crockford), pad[len(pad)-1])
	pad[len(pad)-1] = crockford[last|1]
	v.Recovery.Parse = []vRecoveryParse{
		{"標準顯示字串", disp, true},
		{"小寫且無連字號", string(lower), true},
		{"空白分隔", compact[:10] + " " + compact[10:], true},
		{"O/I/L 替換（0→O、1→l）", string(sub), true},
		{"檢查碼不符（首字元被改）", string(flip), false},
		{"長度不足", compact[:54], false},
		{"長度過長", compact + "0", false},
		{"補位非零", string(pad), false},
		{"含非法字元 U", "U" + compact[1:], false},
	}

	salt := PrfSalt(f.handle)
	v.Prf = vPrf{UserHandle: hx(f.handle), Salt: hx(salt), PrfOutput: hx(f.prfOut), KPrf: hx(f.kPrf),
		CredentialID: prfID, SealedPrf: must(sealPrf(f.credID, f.kPrf, f.rpk, sealRand(0xe0)))}

	v.SAS = vSAS{NPK: B64u(f.npk), SAS: SAS(f.npk)}
	v.Handoff = vHandoff{UserID: vUserID, Epoch: vEpoch, NPK: B64u(f.npk),
		Sealed: must(sealHandoff(vUserID, vEpoch, f.amk, f.npk, sealRand(0xf0)))}

	base := v.Envelopes[0]
	mk := func(name string) vOpenFail {
		return vOpenFail{Name: name, Epoch: vEpoch, UserID: vUserID, Kind: base.Kind, Key: base.Key,
			Field: base.Field, Clock: base.Clock, Envelope: base.Envelope}
	}
	of := []vOpenFail{mk("欄位名稱不符"), mk("clock 不符"), mk("key 不符"), mk("userId 不符"), mk("kind 不符"), mk("epoch 不符")}
	of[0].Field = "author"
	of[1].Clock = "0000019a2b3c4d5f-0001-dev1"
	of[2].Key = vUnitHash
	of[3].UserID = "0b7c1a52-3d4e-4f60-8a9b-c1d2e3f40517"
	of[4].Kind = "progress"
	of[5].Epoch = vEpoch + 1
	// tag 被竄改：翻轉最後一個字元
	tamp := mk("密文被竄改")
	tamp.Envelope = base.Envelope[:len(base.Envelope)-1] + flipB64(base.Envelope[len(base.Envelope)-1])
	of = append(of, tamp)
	v.Negative.OpenFail = of

	v.Negative.MalformedEnvelopes = []string{
		"",
		"e1.3.",
		"e2." + base.Envelope[3:],
		"e1.0." + base.Envelope[5:],
		"e1.03." + base.Envelope[5:],
		"e1.3" + base.Envelope[5:],
		base.Envelope + "=",
		base.Envelope + "\n",
		"e1.3." + B64u(make([]byte, 40)),
		"e1.3." + B64u(make([]byte, 41))[:50],
		"e1.3.AAAA+AAA" + B64u(make([]byte, 60)),
		"e1.99999999999." + base.Envelope[5:],
	}

	w := v.Wraps[0]
	wf := func(name string) vWrapFail {
		return vWrapFail{Name: name, UserID: vUserID, Epoch: vEpoch, Type: w.Type, ID: w.ID, Nonce: w.Nonce, CT: w.CT}
	}
	uf := []vWrapFail{wf("userId 不符"), wf("epoch 不符"), wf("type 不符"), wf("id 不符"), wf("密文被竄改")}
	uf[0].UserID = "0b7c1a52-3d4e-4f60-8a9b-c1d2e3f40517"
	uf[1].Epoch = vEpoch + 1
	uf[2].Type = WrapPassphrase
	uf[3].ID = pid
	uf[4].CT = w.CT[:len(w.CT)-2] + flipB64(w.CT[len(w.CT)-2]) + w.CT[len(w.CT)-1:]
	v.Negative.UnwrapFail = uf
	v.Negative.Notes = "sealedPrf 與 handoff 以錯誤的收件者私鑰解開時必須失敗（測試端自行以 newDeviceSecretKey 解 sealedPrf 驗證）"
	return v
}

func flipB64(c byte) string {
	if c == 'A' {
		return "B"
	}
	return "A"
}

func marshalVectors(v vFile) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func TestGenerateVectors(t *testing.T) {
	if os.Getenv("E2EE_UPDATE_VECTORS") != "1" {
		t.Skip("set E2EE_UPDATE_VECTORS=1 to regenerate api/vectors/e2ee.json")
	}
	if err := os.WriteFile(vectorPath, marshalVectors(buildVectors()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// ---- 驗證 ----

func loadVectors(t *testing.T) vFile {
	t.Helper()
	raw, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var v vFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Envelopes) == 0 || len(v.Wraps) == 0 {
		t.Fatal("vector file has no cases")
	}
	return v
}

func TestVectors(t *testing.T) {
	v := loadVectors(t)
	in := v.Inputs
	amk, rk := unhex(t, in.AMK), unhex(t, in.RecoveryKey)
	kField := unhex(t, v.Derived.KField)

	t.Run("subkeys", func(t *testing.T) {
		for _, c := range v.Subkeys {
			got, err := Subkey(unhex(t, c.Key), c.Ctx, c.ID)
			if err != nil || hx(got) != c.Out {
				t.Errorf("%s: got %x err %v, want %s", c.Name, got, err, c.Out)
			}
		}
		if hx(must(Subkey(amk, CtxField, 1))) != v.Derived.KField ||
			hx(must(Subkey(amk, CtxIndex, 1))) != v.Derived.KIndex ||
			hx(must(Subkey(amk, CtxCheck, 1))) != v.Derived.KCheck ||
			hx(must(Subkey(rk, CtxRecovery, 1))) != v.Derived.KRec {
			t.Error("derived keys mismatch")
		}
	})
	t.Run("blindKeys", func(t *testing.T) {
		for _, c := range v.Blind {
			got, err := BlindKey(unhex(t, v.Derived.KIndex), c.Kind, c.StandardKey)
			if err != nil || got != c.Key {
				t.Errorf("%s: got %s want %s", c.Name, got, c.Key)
			}
		}
	})
	t.Run("envelopes", func(t *testing.T) {
		for _, c := range v.Envelopes {
			n := unhex(t, c.Nonce)
			got, err := sealFieldNonce(kField, c.Epoch, in.UserID, c.Kind, c.Key, c.Field, c.Clock, []byte(c.Plaintext), n)
			if err != nil || got != c.Envelope {
				t.Errorf("%s: seal = %s (%v), want %s", c.Name, got, err, c.Envelope)
			}
			pt, err := OpenField(kField, c.Epoch, in.UserID, c.Kind, c.Key, c.Field, c.Clock, c.Envelope)
			if err != nil || string(pt) != c.Plaintext {
				t.Errorf("%s: open = %q (%v)", c.Name, pt, err)
			}
			if !EnvelopeRe.MatchString(c.Envelope) {
				t.Errorf("%s: regex rejects valid envelope", c.Name)
			}
		}
	})
	t.Run("check", func(t *testing.T) {
		got, _ := Check(unhex(t, v.Derived.KCheck), v.Check.UserID, v.Check.Epoch)
		if got != v.Check.Check || !UnlockCheck(amk, v.Check.UserID, v.Check.Epoch, v.Check.Check) {
			t.Errorf("check = %s, want %s", got, v.Check.Check)
		}
	})
	t.Run("wraps", func(t *testing.T) {
		for _, w := range v.Wraps {
			key := unhex(t, w.WrapKey)
			if w.Type == WrapPassphrase {
				salt, _ := DecodeB64u(w.KDF.Salt)
				got, err := PassphraseKey(w.Passphrase, salt, w.KDF.T, w.KDF.M)
				if err != nil || hx(got) != w.WrapKey {
					t.Fatalf("passphrase key = %x, want %s", got, w.WrapKey)
				}
				if v.Inputs.PassphraseNFC == w.Passphrase {
					t.Fatal("passphrase vector must be non-NFC")
				}
			}
			nonce, _ := DecodeB64u(w.Nonce)
			ct, _ := DecodeB64u(w.CT)
			got, err := wrapNonce(key, amk, in.UserID, w.Epoch, w.Type, w.ID, nonce)
			if err != nil || !bytes.Equal(got, ct) {
				t.Errorf("%s: wrap mismatch", w.Name)
			}
			out, err := Unwrap(key, nonce, ct, in.UserID, w.Epoch, w.Type, w.ID)
			if err != nil || !bytes.Equal(out, amk) {
				t.Errorf("%s: unwrap failed: %v", w.Name, err)
			}
		}
	})
	t.Run("recovery", func(t *testing.T) {
		if got, _ := EncodeRecoveryKey(rk); got != v.Recovery.Display {
			t.Errorf("display = %s, want %s", got, v.Recovery.Display)
		}
		for _, c := range v.Recovery.Parse {
			got, err := ParseRecoveryKey(c.Input)
			if c.Valid && (err != nil || !bytes.Equal(got, rk)) {
				t.Errorf("%s: parse = %x, %v", c.Name, got, err)
			}
			if !c.Valid && err == nil {
				t.Errorf("%s: parse should fail", c.Name)
			}
		}
	})
	t.Run("prf", func(t *testing.T) {
		handle := unhex(t, v.Prf.UserHandle)
		if hx(PrfSalt(handle)) != v.Prf.Salt {
			t.Error("prf salt mismatch")
		}
		if hx(must(PrfKey(unhex(t, v.Prf.PrfOutput)))) != v.Prf.KPrf {
			t.Error("kPrf mismatch")
		}
		cid, k, err := OpenPrf(v.Prf.SealedPrf, unhex(t, in.RecipientPK), unhex(t, in.RecipientSK))
		if err != nil || B64u(cid) != v.Prf.CredentialID || hx(k) != v.Prf.KPrf {
			t.Errorf("open prf: %v", err)
		}
		if _, _, err := OpenPrf(v.Prf.SealedPrf, unhex(t, in.NewDevicePK), unhex(t, in.NewDeviceSK)); err == nil {
			t.Error("open with wrong recipient key should fail")
		}
	})
	t.Run("sas", func(t *testing.T) {
		npk, _ := DecodeB64u(v.SAS.NPK)
		if SAS(npk) != v.SAS.SAS || len(v.SAS.SAS) != 6 {
			t.Errorf("sas = %s, want %s", SAS(npk), v.SAS.SAS)
		}
	})
	t.Run("handoff", func(t *testing.T) {
		npk, _ := DecodeB64u(v.Handoff.NPK)
		uid, ep, got, err := OpenHandoff(v.Handoff.Sealed, npk, unhex(t, in.NewDeviceSK))
		if err != nil || uid != v.Handoff.UserID || ep != v.Handoff.Epoch || !bytes.Equal(got, amk) {
			t.Errorf("open handoff: %v", err)
		}
		if _, _, _, err := OpenHandoff(v.Handoff.Sealed, unhex(t, in.RecipientPK), unhex(t, in.RecipientSK)); err == nil {
			t.Error("open with wrong recipient key should fail")
		}
	})
	t.Run("negative", func(t *testing.T) {
		for _, c := range v.Negative.OpenFail {
			if _, err := OpenField(kField, c.Epoch, c.UserID, c.Kind, c.Key, c.Field, c.Clock, c.Envelope); err == nil {
				t.Errorf("%s: open should fail", c.Name)
			}
		}
		for _, s := range v.Negative.MalformedEnvelopes {
			if EnvelopeRe.MatchString(s) {
				if _, _, err := ParseEnvelope(s); err == nil {
					t.Errorf("malformed %q accepted", s)
				}
			}
			if _, err := OpenField(kField, vEpoch, in.UserID, "library", "k", "f", "c", s); err == nil {
				t.Errorf("malformed %q opened", s)
			}
		}
		for _, c := range v.Negative.UnwrapFail {
			n, _ := DecodeB64u(c.Nonce)
			ct, _ := DecodeB64u(c.CT)
			if _, err := Unwrap(unhex(t, v.Derived.KRec), n, ct, c.UserID, c.Epoch, c.Type, c.ID); err == nil {
				t.Errorf("%s: unwrap should fail", c.Name)
			}
		}
	})
}

// 確認 committed 檔案與產生器輸出一致（避免手改或產生器漂移）。
func TestVectorsUpToDate(t *testing.T) {
	raw, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, marshalVectors(buildVectors())) {
		t.Fatal("api/vectors/e2ee.json is stale; run E2EE_UPDATE_VECTORS=1 go test ./internal/e2ee -run TestGenerateVectors")
	}
}
