package e2ee

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

// PrfSalt 計算 WebAuthn prf.eval.first 的 salt（spec §7）。
func PrfSalt(userHandle []byte) []byte {
	s := sha256.Sum256([]byte("shinsou-e2ee-prf-v1|" + B64u(userHandle)))
	return s[:]
}

// PrfKey 由認證器的 PRF 輸出衍生 K_prf。
func PrfKey(prfOutput []byte) ([]byte, error) { return Subkey(prfOutput, CtxPRF, 1) }

// PublicKey 由 X25519 私鑰計算公鑰。
func PublicKey(secret []byte) ([]byte, error) {
	if len(secret) != 32 {
		return nil, fmt.Errorf("%w: x25519 key must be 32 bytes", ErrFormat)
	}
	return curve25519.X25519(secret, curve25519.Basepoint)
}

func seal(msg string, pub []byte, r io.Reader) (string, error) {
	if len(pub) != 32 {
		return "", fmt.Errorf("%w: x25519 key must be 32 bytes", ErrFormat)
	}
	var p [32]byte
	copy(p[:], pub)
	out, err := box.SealAnonymous(nil, []byte(msg), &p, r)
	if err != nil {
		return "", err
	}
	return B64u(out), nil
}

func open(sealed string, pub, secret []byte) (string, error) {
	if len(pub) != 32 || len(secret) != 32 {
		return "", fmt.Errorf("%w: x25519 key must be 32 bytes", ErrFormat)
	}
	raw, err := DecodeB64u(sealed)
	if err != nil {
		return "", err
	}
	var p, s [32]byte
	copy(p[:], pub)
	copy(s[:], secret)
	pt, ok := box.OpenAnonymous(nil, raw, &p, &s)
	if !ok {
		return "", ErrAuth
	}
	return string(pt), nil
}

// SealPrf 把 K_prf 封給 App 的一次性公鑰 epk（spec §7）。
func SealPrf(credentialID, kPrf, epk []byte) (string, error) {
	return sealPrf(credentialID, kPrf, epk, rand.Reader)
}

func sealPrf(credentialID, kPrf, epk []byte, r io.Reader) (string, error) {
	if len(kPrf) != KeySize || len(credentialID) == 0 {
		return "", ErrFormat
	}
	return seal("shx-prf/v1|"+B64u(credentialID)+"|"+B64u(kPrf), epk, r)
}

// OpenPrf 解開 sealedPrf，回傳 credentialId 與 K_prf。
// 呼叫端必須確認 credentialId 與授權碼回應中的相同。
func OpenPrf(sealed string, epk, esk []byte) (credentialID, kPrf []byte, err error) {
	pt, err := open(sealed, epk, esk)
	if err != nil {
		return nil, nil, err
	}
	parts := strings.Split(pt, "|")
	if len(parts) != 3 || parts[0] != "shx-prf/v1" {
		return nil, nil, fmt.Errorf("%w: prf payload", ErrFormat)
	}
	if credentialID, err = DecodeB64u(parts[1]); err != nil || len(credentialID) == 0 {
		return nil, nil, fmt.Errorf("%w: credential id", ErrFormat)
	}
	if kPrf, err = DecodeB64u(parts[2]); err != nil || len(kPrf) != KeySize {
		return nil, nil, fmt.Errorf("%w: prf key", ErrFormat)
	}
	return credentialID, kPrf, nil
}

// SAS 計算裝置轉移的 6 位數比對碼（spec §8）。
func SAS(npk []byte) string {
	h := b2b(nil, "shx-sas/v1|"+B64u(npk))
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(h[:4])%1000000)
}

// SealHandoff 由舊裝置把 AMK 封給新裝置的公鑰 npk。
func SealHandoff(userID string, epoch int, amk, npk []byte) (string, error) {
	return sealHandoff(userID, epoch, amk, npk, rand.Reader)
}

func sealHandoff(userID string, epoch int, amk, npk []byte, r io.Reader) (string, error) {
	if len(amk) != KeySize || epoch < 1 {
		return "", ErrFormat
	}
	return seal("shx-handoff/v1|"+userID+"|"+strconv.Itoa(epoch)+"|"+B64u(amk), npk, r)
}

// OpenHandoff 由新裝置解開 handoff。呼叫端必須檢查 userId、epoch，並用 UnlockCheck 驗證 AMK。
func OpenHandoff(sealed string, npk, nsk []byte) (userID string, epoch int, amk []byte, err error) {
	pt, err := open(sealed, npk, nsk)
	if err != nil {
		return "", 0, nil, err
	}
	parts := strings.Split(pt, "|")
	if len(parts) != 4 || parts[0] != "shx-handoff/v1" {
		return "", 0, nil, fmt.Errorf("%w: handoff payload", ErrFormat)
	}
	e, err := strconv.Atoi(parts[2])
	if err != nil || e < 1 || strconv.Itoa(e) != parts[2] {
		return "", 0, nil, fmt.Errorf("%w: handoff epoch", ErrFormat)
	}
	if amk, err = DecodeB64u(parts[3]); err != nil || len(amk) != KeySize {
		return "", 0, nil, fmt.Errorf("%w: handoff amk", ErrFormat)
	}
	return parts[1], e, amk, nil
}
