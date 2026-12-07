package testutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"
)

// Authenticator is a software WebAuthn authenticator (ES256, attestation "none") for tests: it
// answers PublicKeyCredentialCreationOptions and PublicKeyCredentialRequestOptions the way a
// browser plus platform authenticator would.
type Authenticator struct {
	t      testing.TB
	Origin string
	RPID   string

	key        *ecdsa.PrivateKey
	CredID     []byte
	UserHandle []byte

	// Counter is the signature counter reported by the next assertion (after the increment).
	Counter uint32
	// ZeroCounter keeps the counter at 0 like synced passkeys do.
	ZeroCounter    bool
	BackupEligible bool
	BackupState    bool
	// PRF makes Create report clientExtensionResults.prf.enabled = true.
	PRF bool
	// SkipUV leaves the user-verified flag out of the authenticator data.
	SkipUV bool
}

// NewAuthenticator creates an authenticator with a fresh key pair for origin and rpID.
func NewAuthenticator(t testing.TB, origin, rpID string) *Authenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &Authenticator{t: t, Origin: origin, RPID: rpID, key: key, CredID: id, PRF: true}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (a *Authenticator) clientData(typ, challenge string) []byte {
	raw, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": a.Origin, "crossOrigin": false})
	return raw
}

func (a *Authenticator) flags(attested bool) byte {
	f := byte(0x01) // user present
	if !a.SkipUV {
		f |= 0x04
	}
	if a.BackupEligible {
		f |= 0x08
	}
	if a.BackupState {
		f |= 0x10
	}
	if attested {
		f |= 0x40
	}
	return f
}

func (a *Authenticator) authData(attested bool) []byte {
	h := sha256.Sum256([]byte(a.RPID))
	var buf bytes.Buffer
	buf.Write(h[:])
	buf.WriteByte(a.flags(attested))
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], a.Counter)
	buf.Write(c[:])
	if attested {
		buf.Write(bytes.Repeat([]byte{0xA7}, 16)) // AAGUID
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(a.CredID)))
		buf.Write(l[:])
		buf.Write(a.CredID)
		x, y := a.key.X.FillBytes(make([]byte, 32)), a.key.Y.FillBytes(make([]byte, 32))
		buf.Write([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20})
		buf.Write(x)
		buf.Write([]byte{0x22, 0x58, 0x20})
		buf.Write(y)
	}
	return buf.Bytes()
}

// cbor helpers for the tiny attestation object.
func cborText(s string) []byte { return append([]byte{0x60 | byte(len(s))}, s...) }
func cborBytes(b []byte) []byte {
	if len(b) < 24 {
		return append([]byte{0x40 | byte(len(b))}, b...)
	}
	if len(b) < 256 {
		return append([]byte{0x58, byte(len(b))}, b...)
	}
	return append([]byte{0x59, byte(len(b) >> 8), byte(len(b))}, b...)
}

// Create answers creation options (the "publicKey" object) with a new credential.
func (a *Authenticator) Create(publicKey json.RawMessage) json.RawMessage {
	a.t.Helper()
	var opts struct {
		Challenge string `json:"challenge"`
		User      struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	if err := json.Unmarshal(publicKey, &opts); err != nil {
		a.t.Fatal(err)
	}
	a.UserHandle, _ = base64.RawURLEncoding.DecodeString(opts.User.ID)
	if a.ZeroCounter {
		a.Counter = 0
	}
	var att bytes.Buffer
	att.WriteByte(0xa3)
	att.Write(cborText("fmt"))
	att.Write(cborText("none"))
	att.Write(cborText("attStmt"))
	att.WriteByte(0xa0)
	att.Write(cborText("authData"))
	att.Write(cborBytes(a.authData(true)))
	results := map[string]any{}
	if a.PRF {
		results["prf"] = map[string]any{"enabled": true}
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64(a.CredID), "rawId": b64(a.CredID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64(a.clientData("webauthn.create", opts.Challenge)),
			"attestationObject": b64(att.Bytes()),
			"transports":        []string{"internal", "hybrid"},
		},
		"clientExtensionResults": results,
	})
	return out
}

// Get answers request options (the "publicKey" object) with an assertion. The counter goes up
// by one unless ZeroCounter is set.
func (a *Authenticator) Get(publicKey json.RawMessage) json.RawMessage {
	a.t.Helper()
	var opts struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(publicKey, &opts); err != nil {
		a.t.Fatal(err)
	}
	if !a.ZeroCounter {
		a.Counter++
	}
	return a.sign(opts.Challenge)
}

// GetWithCounter is Get with an explicit counter value (to simulate a regression).
func (a *Authenticator) GetWithCounter(publicKey json.RawMessage, counter uint32) json.RawMessage {
	a.t.Helper()
	var opts struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(publicKey, &opts); err != nil {
		a.t.Fatal(err)
	}
	a.Counter = counter
	return a.sign(opts.Challenge)
}

func (a *Authenticator) sign(challenge string) json.RawMessage {
	cd := a.clientData("webauthn.get", challenge)
	ad := a.authData(false)
	cdh := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		a.t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64(a.CredID), "rawId": b64(a.CredID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64(cd),
			"authenticatorData": b64(ad),
			"signature":         b64(sig),
			"userHandle":        b64(a.UserHandle),
		},
		"clientExtensionResults": map[string]any{},
	})
	return out
}
