package syncsvc

import (
	"context"
	"encoding/json"
	"slices"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aluo96078/shinsou_sync_service/internal/hlc"
	"github.com/aluo96078/shinsou_sync_service/internal/lww"
)

// This file is the record-level half of the staged E2EE transition (docs/spec/e2ee.md section
// 10.3): the per-record validation of an uploaded staged record against its source record, and the
// source listing. The transition object, its quota and its commit live in internal/e2eesvc.

// Per-record outcomes of a staging upload (section 10.3.5), beyond the push results.
const (
	StageStaged        = "staged"
	StageOmitted       = "omitted"
	StageStale         = "stale"
	StageSourceMissing = "source_missing"

	StageMetadataMismatch = "rejected:metadata_mismatch"
	StageKeyConflict      = "rejected:key_conflict"
	StageTooLarge         = "rejected:too_large"
)

// Modes of an account; the strings are the values of users.encryption.
const (
	modeNone    = "none"
	modeBlinded = "e2ee_blinded"
)

// StagedSource names the source record a staged record was made from.
type StagedSource struct {
	Kind string `json:"kind"`
	Key  string `json:"key"`
	Seq  int64  `json:"seq"`
}

// StagedRecord is one record of POST /me/e2ee/transitions/{id}/records: the complete state of a
// source record in the new epoch, or an explicit omission.
type StagedRecord struct {
	Source       StagedSource      `json:"source"`
	Omit         bool              `json:"omit,omitempty"`
	Key          string            `json:"key"`
	Work         string            `json:"work,omitempty"`
	UnitRemoteID *string           `json:"unitRemoteId,omitempty"`
	Fields       FieldMap          `json:"fields"`
	Clocks       map[string]string `json:"clocks"`
	Deleted      *PushDeleted      `json:"deleted,omitempty"`
	Cleared      string            `json:"cleared,omitempty"`
	OmitFields   []string          `json:"omitFields,omitempty"`
	// Invalid: see PushRecord.Invalid.
	Invalid bool `json:"-"`
	// InvalidResult is the result for an Invalid record: invalid_record unless it names a better one.
	InvalidResult string `json:"-"`
}

// StageRequest is the body of POST /me/e2ee/transitions/{id}/records.
type StageRequest struct {
	Works   []Work         `json:"works,omitempty"`
	Records []StagedRecord `json:"records"`
}

// SourceKey identifies a source record.
type SourceKey struct{ Kind, Key string }

// SourceState is a source record as the validator needs it.
type SourceState struct {
	State lww.State
	Seq   int64
}

// Querier is what a pool, a connection or a transaction offers for reading.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// LoadSources reads the current state of the given source records in one query. Records that do
// not exist are missing from the result.
func LoadSources(ctx context.Context, q Querier, userID uuid.UUID, keys []SourceKey) (map[SourceKey]SourceState, error) {
	kinds, ks := make([]string, 0, len(keys)), make([]string, 0, len(keys))
	for _, k := range keys {
		if Storable(k.Kind) && Storable(k.Key) { // a key the database cannot hold names no record
			kinds, ks = append(kinds, k.Kind), append(ks, k.Key)
		}
	}
	states, err := loadStates(ctx, q, userID, kinds, ks)
	if err != nil {
		return nil, err
	}
	out := make(map[SourceKey]SourceState, len(states))
	for sk, e := range states {
		out[SourceKey{sk.kind, sk.key}] = SourceState{State: e.state, Seq: e.seq}
	}
	return out, nil
}

// Storable reports whether s can be stored in a PostgreSQL text column (valid UTF-8, no NUL). A key
// that is not storable cannot name an existing record; putting it into a query parameter would fail
// the whole batch with a database error instead of one per-record answer.
func Storable(s string) bool { return utf8.ValidString(s) && !hasNUL(s) }

// StageContext carries what the validation needs besides the record and its source.
type StageContext struct {
	From, To string // account modes of the transition
	ToEpoch  int    // the epoch the envelopes must carry: fromEpoch + 1
	NowMs    int64  // the server's wall clock, for the clock-skew guard of a new ident
	// Works are the work descriptors uploaded for this transition so far (this request included);
	// only a blinded -> non-blinded record can use them.
	Works map[string]Work
}

// Staged is a validated staged record, ready to be stored.
type Staged struct {
	Omit         bool
	Key          string
	WorkHash     string // blinded -> non-blinded only
	UnitRemoteID *string
	FieldsJSON   []byte
	ClocksJSON   []byte
	DeletedJSON  []byte // nil when the record has no deleted register
	Cleared      string
	OmitFields   []string
	Bytes        int // encoded size of fields and clocks, what the staging quota counts
}

// ValidateStaged applies the per-record checks of section 10.3.5, in order. It returns the
// outcome (StageStaged, StageOmitted, StageStale, StageSourceMissing or a rejected:* result) and,
// for the two successes, the record to store. src is nil when the source record does not exist.
// The one check that needs the other staged records, key_conflict, is the caller's.
func ValidateStaged(c StageContext, rec StagedRecord, src *SourceState) (string, Staged) {
	if rec.Invalid {
		return invalidResult(rec.InvalidResult), Staged{}
	}
	// 1. and 2.: the source.
	if !kinds[rec.Source.Kind] || src == nil || !Storable(rec.Source.Key) {
		return StageSourceMissing, Staged{}
	}
	if rec.Source.Seq != src.Seq {
		return StageStale, Staged{}
	}
	// 3.
	if rec.Omit {
		return StageOmitted, Staged{Omit: true}
	}
	toBlinded, fromBlinded := c.To == modeBlinded, c.From == modeBlinded
	out := Staged{Key: rec.Key}

	// 4. key, work and unitRemoteId.
	switch {
	case toBlinded:
		if r := blindedKeyCheck(PushRecord{Key: rec.Key, Work: rec.Work, UnitRemoteID: rec.UnitRemoteID}); r != "" {
			return r, Staged{}
		}
	case !fromBlinded:
		// none <-> e2ee, rotation: the key does not change and the record keeps its work.
		if rec.Key != rec.Source.Key || rec.Work != "" || rec.UnitRemoteID != nil {
			return ResultInvalidKey, Staged{}
		}
	default:
		// blinded -> non-blinded: the standard key, checked as a push does, against the works
		// uploaded for this transition.
		known := make(map[string]*work, len(c.Works))
		for h, w := range c.Works {
			known[h] = &work{desc: w}
		}
		p := prepared{rec: PushRecord{Kind: rec.Source.Kind, Key: rec.Key, Work: rec.Work, UnitRemoteID: rec.UnitRemoteID}, key: rec.Key}
		(&Service{}).resolveWork(&p, known)
		if p.reject != "" {
			return p.reject, Staged{}
		}
		if p.work != nil {
			out.WorkHash = p.work.desc.Hash
		}
		if p.unit != "" || rec.Source.Kind == "unit" {
			u := p.unit
			out.UnitRemoteID = &u
		}
	}

	// 5. structure.
	if r := stagedStructure(rec); r != "" {
		return r, Staged{}
	}
	// 6. values.
	if c.To != modeNone {
		if r := envelopeCheck(rec.Fields, c.ToEpoch); r != "" {
			return r, Staged{}
		}
	}
	// 7. metadata must match the source.
	if !sameMetadata(c, rec, src) {
		return StageMetadataMismatch, Staged{}
	}
	// 8. ident.
	if r := identCheck(c, rec, src); r != "" {
		return r, Staged{}
	}
	// 9. size and field count, by the target mode.
	limit := lww.MaxFieldsBytes
	if c.To != modeNone {
		limit = lww.MaxEncryptedFieldsBytes
	}
	fields := rec.Fields
	if fields == nil {
		fields = map[string]json.RawMessage{}
	}
	if lww.FieldCount(fields, toBlinded) > lww.MaxFields {
		return StageTooLarge, Staged{}
	}
	// One encoding for the size check, the stored value and the quota (what jsonb will hold).
	enc, encOK := lww.EncodeFields(fields)
	if !encOK || len(enc) > limit {
		return StageTooLarge, Staged{}
	}
	out.FieldsJSON = enc
	var err error
	clocks := rec.Clocks
	if clocks == nil {
		clocks = map[string]string{}
	}
	if out.ClocksJSON, err = json.Marshal(clocks); err != nil {
		return string(lww.InvalidRecord), Staged{}
	}
	if rec.Deleted != nil {
		if out.DeletedJSON, err = json.Marshal(lww.Register{Value: *rec.Deleted.Value, Clock: rec.Deleted.Clock}); err != nil {
			return string(lww.InvalidRecord), Staged{}
		}
	}
	out.Cleared = rec.Cleared
	out.OmitFields = slices.Clone(rec.OmitFields)
	out.Bytes = len(out.FieldsJSON) + len(out.ClocksJSON)
	return StageStaged, out
}

// stagedStructure is step 5: field names, clocks that cover exactly the fields, clock formats, a
// deleted register with a value, and values a jsonb column can hold.
func stagedStructure(rec StagedRecord) string {
	for name, raw := range rec.Fields {
		if len(raw) > lww.MaxValueInput {
			return StageTooLarge // the text of one value is longer than the scan limit, whatever it compacts to
		}
		if !lww.ValidFieldName(name) || !jsonSafe(raw) {
			return string(lww.InvalidRecord)
		}
		if _, ok := rec.Clocks[name]; !ok {
			return string(lww.MissingClock)
		}
	}
	for name := range rec.Clocks {
		if _, ok := rec.Fields[name]; !ok {
			return string(lww.InvalidRecord)
		}
	}
	if rec.Deleted != nil && rec.Deleted.Value == nil {
		return string(lww.InvalidRecord)
	}
	clocks := make([]string, 0, len(rec.Clocks)+2)
	for _, c := range rec.Clocks {
		clocks = append(clocks, c)
	}
	if rec.Deleted != nil {
		clocks = append(clocks, rec.Deleted.Clock)
	}
	if rec.Cleared != "" {
		clocks = append(clocks, rec.Cleared)
	}
	for _, c := range clocks {
		if _, err := hlc.Parse(c); err != nil {
			return string(lww.InvalidClock)
		}
	}
	return ""
}

// sourceFieldNames returns the field names the staged record must account for with its fields and
// omitFields (the reserved ident is not part of the faithful copy, see identCheck).
func sourceFieldNames(c StageContext, src *SourceState) map[string]bool {
	names := make(map[string]bool, len(src.State.Fields))
	for n := range src.State.Fields {
		// A blinded source's ident is reserved metadata, and a record entering blinded mode gets a
		// new one. Between the two non-blinded modes a field named ident is an ordinary field that
		// no staged record may carry (identCheck), so it has to be omitted.
		if n == lww.IdentField && (c.From == modeBlinded || c.To == modeBlinded) {
			continue
		}
		names[n] = true
	}
	return names
}

// sameMetadata is step 7: deleted and cleared are the source's, and the staged fields plus the
// omitted fields are exactly the source's fields with the source's clocks.
func sameMetadata(c StageContext, rec StagedRecord, src *SourceState) bool {
	switch d := src.State.Deleted; {
	case d == nil && rec.Deleted != nil, d != nil && rec.Deleted == nil:
		return false
	case d != nil && (rec.Deleted.Value == nil || *rec.Deleted.Value != d.Value || rec.Deleted.Clock != d.Clock):
		return false
	}
	if rec.Cleared != src.State.Cleared {
		return false
	}
	want := sourceFieldNames(c, src)
	staged := map[string]bool{}
	for n, clock := range rec.Clocks {
		if n == lww.IdentField {
			continue
		}
		if !want[n] || src.State.Clocks[n] != clock {
			return false
		}
		staged[n] = true
	}
	omitted := map[string]bool{}
	for _, n := range rec.OmitFields {
		if n == lww.IdentField && c.To == modeBlinded && c.From != modeBlinded {
			// A regular field named ident of a non-blinded source cannot enter blinded mode
			// (identCheck demands it here); it is not part of the compared set.
			if _, has := src.State.Fields[n]; has && !omitted[n] {
				omitted[n] = true
				continue
			}
			return false
		}
		if !want[n] || staged[n] || omitted[n] {
			return false
		}
		omitted[n] = true
	}
	for n := range want {
		if !staged[n] && !omitted[n] {
			return false
		}
	}
	return true
}

// identCheck is step 8.
func identCheck(c StageContext, rec StagedRecord, src *SourceState) string {
	_, hasIdent := rec.Fields[lww.IdentField]
	if c.To != modeBlinded {
		if hasIdent {
			return string(lww.InvalidRecord)
		}
		return ""
	}
	if c.From != modeBlinded {
		if _, regular := src.State.Fields[lww.IdentField]; regular && !slices.Contains(rec.OmitFields, lww.IdentField) {
			return ResultE2EEKey
		}
	}
	if !hasIdent {
		if rec.Deleted == nil || !*rec.Deleted.Value {
			return ResultE2EEKey
		}
		return "" // a tombstone needs no ident
	}
	clock := rec.Clocks[lww.IdentField]
	if c.From == modeBlinded && src.State.Clocks[lww.IdentField] == clock {
		if _, ok := src.State.Fields[lww.IdentField]; ok {
			return "" // carried over with its own clock
		}
	}
	t, _ := hlc.Parse(clock) // the format was checked in step 5
	if t.Millis > c.NowMs+lww.MaxClockAhead {
		return string(lww.ClockSkew)
	}
	if src.State.Cleared != "" {
		cleared, _ := hlc.Parse(src.State.Cleared)
		if t.Compare(cleared) <= 0 {
			return string(lww.InvalidClock)
		}
	}
	return ""
}

// SourceRecords lists the user's records with seq > after, ascending, in the format of
// GET /sync/changes, read through q (the caller's snapshot transaction). With pendingOnly it leaves out the records that already have a staged record
// of the transition made from their current seq.
func (s *Service) SourceRecords(ctx context.Context, q Querier, userID, transitionPK uuid.UUID, after int64, limit int, pendingOnly bool) (records []SyncRecord, hasMore bool, err error) {
	if limit < 1 || limit > MaxChangesLimit {
		limit = MaxChangesLimit
	}
	rows, err := q.Query(ctx, `select `+recordColumns+`
		from sync_records r left join works w on w.id = r.work_id
		where r.user_id = $1 and r.seq > $2
		  and (not $5 or not exists (select 1 from e2ee_transition_records s
			where s.transition_pk = $3 and s.source_kind = r.kind and s.source_key = r.key and s.source_seq = r.seq))
		order by r.seq limit $4`, userID, after, transitionPK, limit+1, pendingOnly)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	return scanRecords(rows, limit)
}
