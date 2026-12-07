package syncsvc

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/aluo96078/shinsou_sync_service/internal/apierr"
)

// Full pull (docs/spec/sync-semantics.md section 8). A pull is a snapshot bounded by startSeq (the
// account's sync_seq when its first page was read), paged with a per-page cursor, followed by an
// ordinary catch-up from the checkpoint (= startSeq).
const (
	// PullCursorIdleTTL is how long one page's cursor stays valid.
	PullCursorIdleTTL = time.Hour
	// PullCursorMaxAge is the longest a whole pull may take, from its first page.
	PullCursorMaxAge = 24 * time.Hour
	pullVersion      = 2
	maxPullLen       = 512
)

// Reasons of 410 resync_required (diagnostic only; clients treat every 410 alike).
const (
	ReasonFloor        = "floor"
	ReasonPullExpired  = "pull_expired"
	ReasonEpochChanged = "epoch_changed"
)

// pullClaims is the content of a cursor; every field is required.
type pullClaims struct {
	V         int       `json:"v"`
	User      uuid.UUID `json:"u"`
	Device    uuid.UUID `json:"d"`
	Session   uuid.UUID `json:"s"`
	Epoch     int       `json:"e"`
	LastReset int       `json:"r"`
	Top       int64     `json:"top"` // startSeq
	Next      int64     `json:"n"`   // the since the next page must send
	Start     int64     `json:"t0"`  // unix seconds of the first page
	Expires   int64     `json:"x"`   // unix seconds: min(t0 + max age, issue + idle)
}

// SetPullKey installs the key that signs full-pull cursors. It is required: a service without one
// refuses full pulls (the server derives it at start-up and cannot start without it).
func (s *Service) SetPullKey(key []byte) { s.pullKey = key }

func (s *Service) signPull(c pullClaims) string {
	body, _ := json.Marshal(c)
	mac := hmac.New(sha256.New, s.pullKey)
	mac.Write(body)
	return base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func errPullInvalid() *apierr.Error {
	return apierr.New(http.StatusBadRequest, "pull_cursor_invalid", "pull is not a cursor this server issued for this pull; start again from since=0")
}

// parsePull checks signature, version and shape. Who it belongs to and whether it matches the
// request are the caller's checks.
func (s *Service) parsePull(token string) (*pullClaims, error) {
	if len(token) > maxPullLen || len(s.pullKey) == 0 {
		return nil, errPullInvalid()
	}
	a, b, ok := strings.Cut(token, ".")
	if !ok {
		return nil, errPullInvalid()
	}
	body, err1 := base64.RawURLEncoding.Strict().DecodeString(a)
	sig, err2 := base64.RawURLEncoding.Strict().DecodeString(b)
	if err1 != nil || err2 != nil {
		return nil, errPullInvalid()
	}
	mac := hmac.New(sha256.New, s.pullKey)
	mac.Write(body)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return nil, errPullInvalid()
	}
	var c pullClaims
	if json.Unmarshal(body, &c) != nil || c.V != pullVersion || c.Top < 0 || c.Next < 0 || c.Next > c.Top {
		return nil, errPullInvalid()
	}
	return &c, nil
}

// nextPullCursor signs the cursor of the page after one that ended at next.
func (s *Service) nextPullCursor(c pullClaims, next int64) string {
	now := s.now()
	c.V, c.Next = pullVersion, next
	c.Expires = min(c.Start+int64(PullCursorMaxAge/time.Second), now.Add(PullCursorIdleTTL).Unix())
	return s.signPull(c)
}

// SetClock replaces the clock the service reads (tests move time with it).
func (s *Service) SetClock(f func() time.Time) { s.now = f }
