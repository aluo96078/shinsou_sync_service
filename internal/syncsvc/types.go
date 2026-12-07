// Package syncsvc implements push and pull of per-user LWW records.
package syncsvc

import (
	"encoding/json"

	"github.com/aluo96078/shinsou_sync_service/internal/lww"
)

// Limits from the API contract.
const (
	MaxRecordsPerBatch = 500
	MaxWorksPerBatch   = 500
	MaxBodyBytes       = 1 << 20
	MaxChangesLimit    = 500
)

// Work is a work descriptor (docs/spec/records.md section 4).
type Work struct {
	KeyVersion    int     `json:"keyVersion"`
	PackageID     string  `json:"packageId"`
	SourceID      string  `json:"sourceId"`
	RemoteID      string  `json:"remoteId"`
	Hash          string  `json:"hash"`
	Title         string  `json:"title"`
	Author        *string `json:"author,omitempty"`
	CoverURL      *string `json:"coverUrl,omitempty"`
	ContentKind   string  `json:"contentKind"`
	Language      *string `json:"language,omitempty"`
	SourceName    *string `json:"sourceName,omitempty"`
	RepositoryURL *string `json:"repositoryUrl,omitempty"`
}

// PushDeleted is the deleted register as pushed; value is a pointer so a missing value is
// detectable.
type PushDeleted struct {
	Value *bool  `json:"value"`
	Clock string `json:"clock"`
}

// PushRecord is one pushed record.
type PushRecord struct {
	Kind         string            `json:"kind"`
	Key          string            `json:"key"`
	Work         string            `json:"work,omitempty"`
	UnitRemoteID *string           `json:"unitRemoteId,omitempty"`
	Fields       FieldMap          `json:"fields,omitempty"`
	Clocks       map[string]string `json:"clocks,omitempty"`
	Deleted      *PushDeleted      `json:"deleted,omitempty"`
	// Invalid is set while decoding (never read from the request): the record object repeats a member
	// name (the outer `fields` included), or a value in `fields` fails the number rules. Such a record
	// is refused as rejected:invalid_record before any other check.
	Invalid bool `json:"-"`
	// InvalidResult is the result for an Invalid record: invalid_record unless it names a better one.
	InvalidResult string `json:"-"`
}

// PushRequest is the body of POST /sync/push.
type PushRequest struct {
	BatchID string       `json:"batchId"`
	Since   *int64       `json:"since"`
	Works   []Work       `json:"works,omitempty"`
	Records []PushRecord `json:"records"`
}

// SyncRecord is a full record state as returned to clients.
type SyncRecord struct {
	Kind         string                     `json:"kind"`
	Key          string                     `json:"key"`
	Seq          int64                      `json:"seq"`
	Work         *Work                      `json:"work,omitempty"`
	UnitRemoteID string                     `json:"unitRemoteId,omitempty"`
	Fields       map[string]json.RawMessage `json:"fields"`
	Clocks       map[string]string          `json:"clocks"`
	Deleted      *lww.Register              `json:"deleted,omitempty"`
	Cleared      string                     `json:"cleared,omitempty"`
}

// PushResult is the outcome for one pushed record.
type PushResult struct {
	Kind   string      `json:"kind"`
	Key    string      `json:"key"`
	Result string      `json:"result"`
	Record *SyncRecord `json:"record,omitempty"`
}

// Extra per-record outcomes beyond the lww results.
const (
	ResultInvalidKey    = "rejected:invalid_key"
	ResultUnknownWork   = "rejected:unknown_work"
	ResultQuotaExceeded = "rejected:quota_exceeded"

	// E2EE outcomes (docs/spec/e2ee.md section 9).
	ResultE2EEPlaintext = "rejected:e2ee_plaintext"
	ResultE2EEEpoch     = "rejected:e2ee_epoch"
	ResultE2EEKey       = "rejected:e2ee_key"
)

// PushResponse is the body returned by POST /sync/push.
type PushResponse struct {
	Results []PushResult `json:"results"`
	Seq     int64        `json:"seq"`
}

// ChangesResponse is the body returned by GET /sync/changes.
type ChangesResponse struct {
	Records   []SyncRecord `json:"records"`
	NextSince int64        `json:"nextSince"`
	HasMore   bool         `json:"hasMore"`
	// Seq is the user's sync_seq in the snapshot this page was read from. The records of all pages
	// of one pull up to the last one (hasMore false) are exactly those with seq <= the last page's
	// Seq (docs/spec/e2ee.md section 10.8). It is informational.
	Seq int64 `json:"seq"`
	// PullCursor is the cursor of the next snapshot page of a full pull (present on every page of the
	// snapshot that has a successor).
	PullCursor string `json:"pullCursor,omitempty"`
	// PullCheckpoint is startSeq, on the last page of a snapshot only; the catch-up starts there.
	PullCheckpoint *int64 `json:"pullCheckpoint,omitempty"`
}

// FieldMap is the `fields` object of a request record. It decodes as a plain map; what a repeated or
// invalid member means is decided by the record's pre-scan (decode.go) before the typed decode.
type FieldMap map[string]json.RawMessage

// badValue reports a value that is invalid (not valid UTF-8 JSON text, or a number that cannot be
// stored). A value over the scan limit is not "invalid" here: it is refused later as too large, so the
// two answers stay apart.
func badValue(raw []byte) bool {
	return len(raw) <= lww.MaxValueInput && !lww.ValidValue(raw)
}
