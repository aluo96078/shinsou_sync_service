// Package e2ee 實作 docs/spec/e2ee.md 定義的端對端加密位元組格式。
//
// 純 Go，只依賴 golang.org/x/crypto 與 golang.org/x/text。伺服器本身不解密任何資料，
// 只用到 EnvelopeRe、ParseEnvelope 與 ValidateKeyring；其餘函式供測試、參考實作與
// 產生測試向量使用。Kotlin 與 TypeScript 實作必須與這裡逐位元組一致。
package e2ee

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/text/unicode/norm"
)

const (
	// KeySize 是所有對稱金鑰（AMK、子金鑰、復原金鑰）的長度。
	KeySize = 32
	// NonceSize 是 XChaCha20-Poly1305 的 nonce 長度。
	NonceSize = chacha20poly1305.NonceSizeX
	// CheckSize 是金鑰驗證碼的位元組數。
	CheckSize = 16
	// WrapCTSize 是 wrap 密文長度（AMK 32 + tag 16）。
	WrapCTSize = KeySize + chacha20poly1305.Overhead

	// EnvelopePrefix 是欄位信封的版本前綴。
	EnvelopePrefix = "e1."
)

// 子金鑰 ctx 名稱（spec §1）。
const (
	CtxField    = "field"
	CtxIndex    = "index"
	CtxCheck    = "check"
	CtxRecovery = "recovery"
	CtxPRF      = "prf"
)

// Wrap 類型。
const (
	WrapRecovery   = "recovery"
	WrapPassphrase = "passphrase"
	WrapPRF        = "prf"
)

// EnvelopeRe 是伺服器端的欄位信封格式檢查（spec §4）。
var EnvelopeRe = regexp.MustCompile(`^e1\.[1-9][0-9]{0,9}\.[A-Za-z0-9_-]{55,}$`)

var (
	// ErrFormat 表示輸入的格式不合規格。
	ErrFormat = errors.New("e2ee: malformed input")
	// ErrAuth 表示 AEAD 驗證失敗（金鑰、AD 或密文不符）。
	ErrAuth = errors.New("e2ee: authentication failed")
)

// ---- base64url ----

// B64u 編碼為 base64url，不補 `=`。
func B64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// DecodeB64u 嚴格解碼 base64url：拒絕補位、換行、非字母表字元與非零的尾端位元。
// （Go 標準庫預設會忽略 \r \n，必須自行擋掉。）
func DecodeB64u(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
		if !ok {
			return nil, fmt.Errorf("%w: invalid base64url", ErrFormat)
		}
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64url", ErrFormat)
	}
	return b, nil
}

// ---- 雜湊與子金鑰 ----

// b2b 是 B2b(key, msg)：key 為空時不使用 keyed 模式。
func b2b(key []byte, msg string) []byte {
	if len(key) == 0 {
		s := blake2b.Sum256([]byte(msg))
		return s[:]
	}
	h, err := blake2b.New256(key)
	if err != nil {
		// key 長度 > 64 才會失敗；呼叫端都先檢查過長度。
		panic(err)
	}
	h.Write([]byte(msg))
	return h.Sum(nil)
}

// Subkey 實作 subkey(key, ctx, id)（spec §1）。
func Subkey(key []byte, ctx string, id uint64) ([]byte, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("%w: key must be %d bytes", ErrFormat, KeySize)
	}
	return b2b(key, "shx-kdf/v1|"+ctx+"|"+strconv.FormatUint(id, 10)), nil
}

// BlindKey 計算 e2ee_blinded 模式的盲化記錄鍵（spec §3）。
func BlindKey(kIndex []byte, kind, standardKey string) (string, error) {
	if len(kIndex) != KeySize {
		return "", fmt.Errorf("%w: key must be %d bytes", ErrFormat, KeySize)
	}
	return "b" + hexLower(b2b(kIndex, "shx-key/v1|"+kind+"|"+standardKey)), nil
}

func hexLower(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[2*i] = digits[v>>4]
		out[2*i+1] = digits[v&0x0f]
	}
	return string(out)
}

// Check 計算金鑰驗證碼（spec §5.1）。回傳 b64u 字串。
func Check(kCheck []byte, userID string, epoch int) (string, error) {
	if len(kCheck) != KeySize {
		return "", fmt.Errorf("%w: key must be %d bytes", ErrFormat, KeySize)
	}
	return B64u(b2b(kCheck, "shx-check/v1|"+userID+"|"+strconv.Itoa(epoch))[:CheckSize]), nil
}

// ---- AEAD ----

func aeadSeal(k, nonce, pt, ad []byte) ([]byte, error) {
	a, err := chacha20poly1305.NewX(k)
	if err != nil {
		return nil, fmt.Errorf("%w: bad key", ErrFormat)
	}
	return a.Seal(nil, nonce, pt, ad), nil
}

func aeadOpen(k, nonce, ct, ad []byte) ([]byte, error) {
	a, err := chacha20poly1305.NewX(k)
	if err != nil {
		return nil, fmt.Errorf("%w: bad key", ErrFormat)
	}
	pt, err := a.Open(nil, nonce, ct, ad)
	if err != nil {
		return nil, ErrAuth
	}
	return pt, nil
}

func randomNonce() ([]byte, error) {
	n := make([]byte, NonceSize)
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	return n, nil
}

// ---- 欄位信封 ----

// FieldAD 組出欄位信封的 AD（spec §4）。
func FieldAD(userID, kind, key, field, clock string) []byte {
	return []byte("shx-field/v1|" + userID + "|" + kind + "|" + key + "|" + field + "|" + clock)
}

// SealField 以隨機 nonce 加密欄位值 pt（JSON 文字的 UTF-8 位元組）。
// key 是線上實際送出的鍵，clock 必須與 clocks[field] 相同。
func SealField(kField []byte, epoch int, userID, kind, key, field, clock string, pt []byte) (string, error) {
	nonce, err := randomNonce()
	if err != nil {
		return "", err
	}
	return sealFieldNonce(kField, epoch, userID, kind, key, field, clock, pt, nonce)
}

// sealFieldNonce 是固定 nonce 的內部版本，只給測試向量使用。
func sealFieldNonce(kField []byte, epoch int, userID, kind, key, field, clock string, pt, nonce []byte) (string, error) {
	if epoch < 1 || len(nonce) != NonceSize || len(pt) == 0 {
		return "", ErrFormat
	}
	ct, err := aeadSeal(kField, nonce, pt, FieldAD(userID, kind, key, field, clock))
	if err != nil {
		return "", err
	}
	return EnvelopePrefix + strconv.Itoa(epoch) + "." + B64u(append(append([]byte{}, nonce...), ct...)), nil
}

// ParseEnvelope 檢查信封格式並回傳 epoch 與 nonce||ct 位元組。
func ParseEnvelope(s string) (epoch int, raw []byte, err error) {
	if !EnvelopeRe.MatchString(s) {
		return 0, nil, fmt.Errorf("%w: envelope", ErrFormat)
	}
	rest := s[len(EnvelopePrefix):]
	dot := strings.IndexByte(rest, '.')
	e, err := strconv.ParseInt(rest[:dot], 10, 64)
	if err != nil || e > 1<<31-1 {
		return 0, nil, fmt.Errorf("%w: epoch", ErrFormat)
	}
	raw, err = DecodeB64u(rest[dot+1:])
	if err != nil {
		return 0, nil, err
	}
	if len(raw) < NonceSize+chacha20poly1305.Overhead+1 {
		return 0, nil, fmt.Errorf("%w: envelope too short", ErrFormat)
	}
	return int(e), raw, nil
}

// OpenField 解密欄位信封。epoch 是目前 epoch，信封的 epoch 必須相同。
func OpenField(kField []byte, epoch int, userID, kind, key, field, clock, envelope string) ([]byte, error) {
	e, raw, err := ParseEnvelope(envelope)
	if err != nil {
		return nil, err
	}
	if e != epoch {
		return nil, fmt.Errorf("%w: epoch mismatch", ErrAuth)
	}
	return aeadOpen(kField, raw[:NonceSize], raw[NonceSize:], FieldAD(userID, kind, key, field, clock))
}

// ---- Wrap ----

// WrapAD 組出 wrap 的 AD（spec §5.2）。
func WrapAD(userID string, epoch int, typ, id string) []byte {
	return []byte("shx-wrap/v1|" + userID + "|" + strconv.Itoa(epoch) + "|" + typ + "|" + id)
}

// Wrap 以隨機 nonce 用 kWrap 包起 amk，回傳 nonce 與 ct。
func Wrap(kWrap, amk []byte, userID string, epoch int, typ, id string) (nonce, ct []byte, err error) {
	nonce, err = randomNonce()
	if err != nil {
		return nil, nil, err
	}
	ct, err = wrapNonce(kWrap, amk, userID, epoch, typ, id, nonce)
	return nonce, ct, err
}

// wrapNonce 是固定 nonce 的內部版本，只給測試向量使用。
func wrapNonce(kWrap, amk []byte, userID string, epoch int, typ, id string, nonce []byte) ([]byte, error) {
	if len(amk) != KeySize || len(nonce) != NonceSize {
		return nil, ErrFormat
	}
	return aeadSeal(kWrap, nonce, amk, WrapAD(userID, epoch, typ, id))
}

// Unwrap 解開 wrap 取得 AMK。呼叫端之後還必須用 Check 比對 keyring 的 check。
func Unwrap(kWrap, nonce, ct []byte, userID string, epoch int, typ, id string) ([]byte, error) {
	if len(nonce) != NonceSize || len(ct) != WrapCTSize {
		return nil, ErrFormat
	}
	return aeadOpen(kWrap, nonce, ct, WrapAD(userID, epoch, typ, id))
}

// PassphraseKey 以 Argon2id v1.3 從密語衍生 K_wrap（密語先做 NFC 正規化，p=1，輸出 32 bytes）。
// m 單位為 KiB。
func PassphraseKey(passphrase string, salt []byte, t, m uint32) ([]byte, error) {
	if t < 1 || m < 8 || len(salt) < 8 {
		return nil, ErrFormat
	}
	return argon2.IDKey([]byte(norm.NFC.String(passphrase)), salt, t, m, 1, KeySize), nil
}

// UnlockCheck 驗證 unwrap 得到的 AMK 是否與 keyring 的 check 相符（spec §5.2）。
func UnlockCheck(amk []byte, userID string, epoch int, check string) bool {
	kc, err := Subkey(amk, CtxCheck, 1)
	if err != nil {
		return false
	}
	want, err := Check(kc, userID, epoch)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(want), []byte(check)) == 1
}
