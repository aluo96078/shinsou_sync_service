package e2ee

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// MaxKeyringBytes 是 keyring 文件大小上限。
	MaxKeyringBytes = 16 * 1024
	maxWraps        = 32
	maxLabelRunes   = 64
	wrapIDSize      = 8
	saltSize        = 16

	// Argon2 參數範圍（spec §5.2）。
	KDFMinT = 2
	KDFMinM = 65536
	KDFMaxT = 10
	KDFMaxM = 1 << 20 // 1 GiB，避免惡意 keyring 讓用戶端耗盡記憶體
)

// KDF 是 passphrase wrap 的 Argon2id 參數。
type KDF struct {
	Alg  string `json:"alg"`
	T    uint32 `json:"t"`
	M    uint32 `json:"m"`
	P    uint32 `json:"p"`
	Salt string `json:"salt"`
}

// WrapEntry 是 keyring 中的一筆 wrap。
type WrapEntry struct {
	Type      string `json:"type"`
	ID        string `json:"id"`
	Nonce     string `json:"nonce"`
	CT        string `json:"ct"`
	CreatedAt string `json:"createdAt"`
	KDF       *KDF   `json:"kdf,omitempty"`
	Label     string `json:"label,omitempty"`
}

// Keyring 是伺服器儲存的不透明 keyring 文件（spec §5）。
type Keyring struct {
	V     int         `json:"v"`
	Epoch int         `json:"epoch"`
	Mode  string      `json:"mode"`
	Check string      `json:"check"`
	Wraps []WrapEntry `json:"wraps"`
}

// ValidateKeyring 實作 spec §5.3 的伺服器端結構驗證（不解密、不驗證 check 內容）。
// epoch、mode 為伺服器上的 users.sync_epoch 與 users.encryption；
// prfCredentialIDs 回報某個 b64u credentialId 是否為該使用者名下 prf_capable 的 Passkey。
func ValidateKeyring(raw []byte, userID string, epoch int, mode string, prfCredentialIDs func(id string) bool) error {
	_, _, err := CanonicalKeyring(raw, userID, epoch, mode, prfCredentialIDs)
	return err
}

// keyNode describes which member names a JSON object may carry. Names that equal a known name
// only up to case, and names that repeat (also up to case), are rejected: Go's decoder and
// Postgres jsonb would disagree about which value counts.
type keyNode struct {
	known    []string
	children map[string]*keyNode // object-valued members
	elem     map[string]*keyNode // array-valued members whose elements are objects
}

var keyringSchema = &keyNode{
	known: []string{"v", "epoch", "mode", "check", "wraps"},
	elem: map[string]*keyNode{"wraps": {
		known:    []string{"type", "id", "nonce", "ct", "createdAt", "kdf", "label"},
		children: map[string]*keyNode{"kdf": {known: []string{"alg", "t", "m", "p", "salt"}}},
	}},
}

func errAmbiguous(what string) error {
	return fmt.Errorf("%w: keyring json: %s", ErrFormat, what)
}

// scanKeys walks one JSON value and rejects ambiguous member names at every level.
func scanKeys(dec *json.Decoder, node *keyNode) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil // scalar
	}
	if d == '[' {
		for dec.More() {
			if err := scanKeys(dec, nil); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	}
	seen := map[string]bool{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		key := kt.(string)
		folded := strings.ToLower(key)
		if seen[folded] {
			return errAmbiguous("duplicate member " + fmt.Sprintf("%q", key))
		}
		seen[folded] = true
		var child *keyNode
		if node != nil {
			for _, k := range node.known {
				if strings.EqualFold(k, key) && k != key {
					return errAmbiguous(fmt.Sprintf("member %q must be spelled %q", key, k))
				}
			}
			if c, ok := node.children[key]; ok {
				child = c
			}
			if e, ok := node.elem[key]; ok {
				if err := scanArrayOf(dec, e); err != nil {
					return err
				}
				continue
			}
		}
		if err := scanKeys(dec, child); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

// scanArrayOf scans a member that must be an array whose elements are objects shaped like node.
func scanArrayOf(dec *json.Decoder, node *keyNode) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		if ok && d == '{' { // not an array: let the struct decoding report it, but keep scanning
			for dec.More() {
				if _, err := dec.Token(); err != nil {
					return err
				}
				if err := scanKeys(dec, nil); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		}
		return nil
	}
	for dec.More() {
		if err := scanKeys(dec, node); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

func checkKeyNames(raw []byte) error {
	if !json.Valid(raw) {
		return errAmbiguous("not valid JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := scanKeys(dec, keyringSchema); err != nil {
		if errors.Is(err, ErrFormat) {
			return err
		}
		return errAmbiguous(err.Error())
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errAmbiguous("trailing data")
	}
	return nil
}

// CanonicalKeyring validates raw like ValidateKeyring and also returns the parsed keyring and its
// canonical re-serialisation. Callers must store and compare those, never the request bytes: the
// canonical form has one value per member by construction, so what was validated is what is stored.
// Members of unknown name are dropped (the server only keeps what it understands).
func CanonicalKeyring(raw []byte, userID string, epoch int, mode string, prfCredentialIDs func(id string) bool) (*Keyring, []byte, error) {
	_ = userID // check 的內容伺服器無法驗證；保留參數供未來使用
	// The size limit applies to the canonical encoding below (the document that is stored and
	// compared), not to the request bytes, whose whitespace and escaping are the client's choice.
	// The request is only bounded generously to keep the parser away from huge input.
	if len(raw) > 2*MaxKeyringBytes {
		return nil, nil, fmt.Errorf("%w: keyring too large", ErrFormat)
	}
	if err := checkKeyNames(raw); err != nil {
		return nil, nil, err
	}
	var k Keyring
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, nil, fmt.Errorf("%w: keyring json: %v", ErrFormat, err)
	}
	if err := validateParsed(&k, epoch, mode, prfCredentialIDs); err != nil {
		return nil, nil, err
	}
	canon, err := canonicalEncoding(&k)
	if err != nil {
		return nil, nil, err
	}
	if len(canon) > MaxKeyringBytes {
		return nil, nil, fmt.Errorf("%w: keyring too large", ErrFormat)
	}
	return &k, canon, nil
}

// canonicalEncoding is the authoritative encoding of a keyring: compact JSON, struct member order,
// and no HTML escaping (<, > and & stay one byte instead of becoming \u003c and friends), so its
// size is the same in every layer that measures it.
func canonicalEncoding(k *Keyring) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(k); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func validateParsed(k *Keyring, epoch int, mode string, prfCredentialIDs func(id string) bool) error {
	if k.V != 1 {
		return fmt.Errorf("%w: keyring v", ErrFormat)
	}
	// jsonb cannot hold NUL (\u0000): refused here, before any storage, for every string.
	strs := []string{k.Mode, k.Check}
	for _, w := range k.Wraps {
		strs = append(strs, w.Type, w.ID, w.Nonce, w.CT, w.CreatedAt, w.Label)
		if w.KDF != nil {
			strs = append(strs, w.KDF.Alg, w.KDF.Salt)
		}
	}
	for _, x := range strs {
		if strings.IndexByte(x, 0) >= 0 {
			return fmt.Errorf("%w: keyring contains a NUL character", ErrFormat)
		}
	}
	if k.Epoch != epoch {
		return fmt.Errorf("%w: keyring epoch", ErrFormat)
	}
	if (mode != "e2ee" && mode != "e2ee_blinded") || k.Mode != mode {
		return fmt.Errorf("%w: keyring mode", ErrFormat)
	}
	if b, err := DecodeB64u(k.Check); err != nil || len(b) != CheckSize {
		return fmt.Errorf("%w: keyring check", ErrFormat)
	}
	if len(k.Wraps) < 1 || len(k.Wraps) > maxWraps {
		return fmt.Errorf("%w: wraps count", ErrFormat)
	}
	seen := map[[2]string]bool{}
	hasRecovery := false
	for i, w := range k.Wraps {
		if err := validateWrap(w, prfCredentialIDs); err != nil {
			return fmt.Errorf("wraps[%d]: %w", i, err)
		}
		id := [2]string{w.Type, w.ID}
		if seen[id] {
			return fmt.Errorf("%w: wraps[%d] duplicate (type,id)", ErrFormat, i)
		}
		seen[id] = true
		hasRecovery = hasRecovery || w.Type == WrapRecovery
	}
	if !hasRecovery {
		return fmt.Errorf("%w: recovery wrap required", ErrFormat)
	}
	return nil
}

func validateWrap(w WrapEntry, prfCredentialIDs func(id string) bool) error {
	switch w.Type {
	case WrapRecovery, WrapPassphrase:
		if b, err := DecodeB64u(w.ID); err != nil || len(b) != wrapIDSize {
			return fmt.Errorf("%w: wrap id", ErrFormat)
		}
	case WrapPRF:
		b, err := DecodeB64u(w.ID)
		if err != nil || len(b) == 0 || len(b) > 1023 {
			return fmt.Errorf("%w: wrap id", ErrFormat)
		}
		if prfCredentialIDs == nil || !prfCredentialIDs(w.ID) {
			return fmt.Errorf("%w: unknown prf credential", ErrFormat)
		}
	default:
		return fmt.Errorf("%w: wrap type", ErrFormat)
	}
	if b, err := DecodeB64u(w.Nonce); err != nil || len(b) != NonceSize {
		return fmt.Errorf("%w: wrap nonce", ErrFormat)
	}
	if b, err := DecodeB64u(w.CT); err != nil || len(b) != WrapCTSize {
		return fmt.Errorf("%w: wrap ct", ErrFormat)
	}
	if _, err := time.Parse(time.RFC3339, w.CreatedAt); err != nil {
		return fmt.Errorf("%w: wrap createdAt", ErrFormat)
	}
	if !utf8.ValidString(w.Label) || utf8.RuneCountInString(w.Label) > maxLabelRunes {
		return fmt.Errorf("%w: wrap label", ErrFormat)
	}
	if w.Type == WrapPassphrase {
		return validateKDF(w.KDF)
	}
	return nil
}

func validateKDF(k *KDF) error {
	if k == nil || k.Alg != "argon2id13" || k.P != 1 ||
		k.T < KDFMinT || k.T > KDFMaxT || k.M < KDFMinM || k.M > KDFMaxM {
		return fmt.Errorf("%w: kdf params", ErrFormat)
	}
	if b, err := DecodeB64u(k.Salt); err != nil || len(b) != saltSize {
		return fmt.Errorf("%w: kdf salt", ErrFormat)
	}
	return nil
}
