package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const jwtIssuer = "shinsou-sync"

// Claims are the access token claims.
type Claims struct {
	DeviceID string `json:"did"`
	// SessionID is devices.session_id at sign-in: signing in again on the same device rotates it,
	// which ends every access token of the earlier sign-in.
	SessionID string `json:"sid"`
	jwt.RegisteredClaims
}

// Issuer signs and verifies access tokens.
type Issuer struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	ttl  time.Duration
}

// NewIssuer creates an Issuer.
func NewIssuer(priv ed25519.PrivateKey, ttl time.Duration) *Issuer {
	return &Issuer{priv: priv, pub: priv.Public().(ed25519.PublicKey), ttl: ttl}
}

// Sign returns a token for the device and its expiry.
func (i *Issuer) Sign(userID, deviceID, sessionID uuid.UUID, now time.Time) (string, time.Time, error) {
	exp := now.Add(i.ttl)
	claims := Claims{
		DeviceID:  deviceID.String(),
		SessionID: sessionID.String(),
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtIssuer,
			ID:        uuid.NewString(), // jti: every access token is a distinct string, even within one second
			Subject:   userID.String(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	}
	s, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(i.priv)
	return s, exp, err
}

// Parse verifies the signature and expiry and returns the user, device and session ids.
func (i *Issuer) Parse(token string, now time.Time) (userID, deviceID, sessionID uuid.UUID, expires time.Time, err error) {
	var c Claims
	_, err = jwt.ParseWithClaims(token, &c, func(*jwt.Token) (any, error) { return i.pub, nil },
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithIssuer(jwtIssuer),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(func() time.Time { return now }),
		jwt.WithLeeway(5*time.Second),
	)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, time.Time{}, err
	}
	userID, err = uuid.Parse(c.Subject)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, time.Time{}, errors.New("bad subject")
	}
	deviceID, err = uuid.Parse(c.DeviceID)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, time.Time{}, errors.New("bad device id")
	}
	sessionID, err = uuid.Parse(c.SessionID)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, time.Time{}, errors.New("bad session id")
	}
	return userID, deviceID, sessionID, c.ExpiresAt.Time, nil
}

// NewRefreshToken returns an opaque token and the hash that is stored.
func NewRefreshToken() (token string, hash []byte) {
	var b [32]byte
	_, _ = rand.Read(b[:])
	token = "shr_" + base64.RawURLEncoding.EncodeToString(b[:])
	return token, HashRefreshToken(token)
}

// HashRefreshToken is how refresh tokens are stored.
func HashRefreshToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}
