// Package lww is the reference implementation of the record merge rules in
// docs/spec/sync-semantics.md section 4.
package lww

import (
	"bytes"
	"encoding/json"
	"maps"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/aluo96078/shinsou_sync_service/internal/hlc"
)

// Limits from the spec.
const (
	MaxFields      = 64
	MaxFieldsBytes = 16 * 1024
	// MaxEncryptedFieldsBytes is the limit for the `fields` of a record of an account with
	// encryption != none: every value is an envelope, which is larger than the plaintext it
	// seals. 64 KiB is above the worst case derived in docs/spec/e2ee.md section 4.2.
	MaxEncryptedFieldsBytes = 128 * 1024
	// IdentField is the reserved encrypted field of a blinded record; it does not count toward
	// MaxFields on an encrypted account.
	IdentField    = "ident"
	MaxClockAhead = 5 * 60 * 1000 // milliseconds
)

// Result of merging one pushed record.
type Result string

const (
	Applied       Result = "applied"
	Unchanged     Result = "unchanged"
	MissingClock  Result = "rejected:missing_clock"
	InvalidClock  Result = "rejected:invalid_clock"
	InvalidRecord Result = "rejected:invalid_record"
	ClockSkew     Result = "rejected:clock_skew"
)

// Rejected reports whether the record was refused without touching the state.
func (r Result) Rejected() bool { return r != Applied && r != Unchanged }

var fieldName = regexp.MustCompile(`^[a-z][A-Za-z0-9]{0,63}$`)

// Register is a single LWW boolean register.
type Register struct {
	Value bool   `json:"value"`
	Clock string `json:"clock"`
}

// State is the stored state of one record.
type State struct {
	Fields  map[string]json.RawMessage `json:"fields"`
	Clocks  map[string]string          `json:"clocks"`
	Deleted *Register                  `json:"deleted,omitempty"`
	Cleared string                     `json:"cleared,omitempty"`
}

// Push is what a client sends for one record.
type Push struct {
	Fields  map[string]json.RawMessage `json:"fields,omitempty"`
	Clocks  map[string]string          `json:"clocks,omitempty"`
	Deleted *Register                  `json:"deleted,omitempty"`
}

// Merge applies p to s. s may be nil for a record that does not exist yet. nowMillis is the
// server's wall clock. The returned state is a new value; s is never modified.
func Merge(s *State, p Push, nowMillis int64) (State, Result) {
	return MergeLimit(s, p, nowMillis, MaxFieldsBytes)
}

// MergeLimit is Merge with an explicit limit for the encoded size of `fields`
// (MaxFieldsBytes, or MaxEncryptedFieldsBytes for an encrypted account).
func MergeLimit(s *State, p Push, nowMillis int64, maxFieldsBytes int) (State, Result) {
	return mergeLimit(s, p, nowMillis, maxFieldsBytes, false)
}

// MergeEncrypted is Merge for an account with encryption != none: the larger size limit, and the
// reserved `ident` field is not counted in the 64 fields.
func MergeEncrypted(s *State, p Push, nowMillis int64) (State, Result) {
	return mergeLimit(s, p, nowMillis, MaxEncryptedFieldsBytes, true)
}

func fieldCount(f map[string]json.RawMessage, identExempt bool) int {
	n := len(f)
	if _, ok := f[IdentField]; identExempt && ok {
		n--
	}
	return n
}

func mergeLimit(s *State, p Push, nowMillis int64, maxFieldsBytes int, identExempt bool) (State, Result) {
	cur := clone(s)
	if r := validate(p, nowMillis, maxFieldsBytes, identExempt); r != "" {
		return cur, r
	}
	next := clone(&cur)

	if p.Deleted != nil {
		in, _ := hlc.Parse(p.Deleted.Clock)
		if next.Deleted == nil || in.Compare(mustParse(next.Deleted.Clock)) > 0 {
			d := *p.Deleted
			next.Deleted = &d
		}
		if p.Deleted.Value && (next.Cleared == "" || in.Compare(mustParse(next.Cleared)) > 0) {
			next.Cleared = p.Deleted.Clock
		}
	}

	for f, v := range p.Fields {
		in := mustParse(p.Clocks[f])
		old, ok := next.Clocks[f]
		if !ok || in.Compare(mustParse(old)) > 0 {
			next.Fields[f] = v
			next.Clocks[f] = p.Clocks[f]
		}
	}

	if next.Cleared != "" {
		cleared := mustParse(next.Cleared)
		for f, c := range next.Clocks {
			if mustParse(c).Compare(cleared) <= 0 {
				delete(next.Fields, f)
				delete(next.Clocks, f)
			}
		}
	}

	if fieldCount(next.Fields, identExempt) > MaxFields || storedSize(next.Fields) > maxFieldsBytes {
		return cur, InvalidRecord
	}
	if equal(cur, next) {
		return cur, Unchanged
	}
	return next, Applied
}

func validate(p Push, nowMillis int64, maxFieldsBytes int, identExempt bool) Result {
	if len(p.Fields) == 0 && p.Deleted == nil {
		return InvalidRecord
	}
	if fieldCount(p.Fields, identExempt) > MaxFields || encodedSize(p.Fields) > maxFieldsBytes {
		return InvalidRecord
	}
	for f := range p.Fields {
		if !fieldName.MatchString(f) {
			return InvalidRecord
		}
		if _, ok := p.Clocks[f]; !ok {
			return MissingClock
		}
	}
	for f := range p.Clocks {
		if _, ok := p.Fields[f]; !ok {
			return InvalidRecord
		}
	}
	var clocks []string
	for _, c := range p.Clocks {
		clocks = append(clocks, c)
	}
	if p.Deleted != nil {
		clocks = append(clocks, p.Deleted.Clock)
	}
	skew := false
	for _, c := range clocks {
		t, err := hlc.Parse(c)
		if err != nil {
			return InvalidClock
		}
		if t.Millis > nowMillis+MaxClockAhead {
			skew = true
		}
	}
	if skew {
		return ClockSkew
	}
	return ""
}

func clone(s *State) State {
	out := State{Fields: map[string]json.RawMessage{}, Clocks: map[string]string{}}
	if s == nil {
		return out
	}
	maps.Copy(out.Fields, s.Fields)
	maps.Copy(out.Clocks, s.Clocks)
	if s.Deleted != nil {
		d := *s.Deleted
		out.Deleted = &d
	}
	out.Cleared = s.Cleared
	return out
}

func equal(a, b State) bool {
	if a.Cleared != b.Cleared || !maps.Equal(a.Clocks, b.Clocks) {
		return false
	}
	if (a.Deleted == nil) != (b.Deleted == nil) || (a.Deleted != nil && *a.Deleted != *b.Deleted) {
		return false
	}
	return maps.EqualFunc(a.Fields, b.Fields, func(x, y json.RawMessage) bool { return bytes.Equal(x, y) })
}

// overBudget is what encodedSize reports for fields that cannot be encoded within the budget (a
// number that does not fit jsonb, or an expansion beyond MaxEncryptedFieldsBytes): larger than any
// limit.
const overBudget = 1 << 30

func encodedSize(fields map[string]json.RawMessage) int {
	b, ok := EncodeFields(fields)
	if !ok {
		return overBudget
	}
	if len(fields) == 0 {
		return 0
	}
	return len(b)
}

// storedSize is the size check of a merged state, which holds values that were stored before the
// number rules existed (or by an older server): a stored value that no longer canonicalises (an
// out-of-range number) counts as the bytes it has instead of failing every later push to its
// record. The rules are applied to what is newly written (encodedSize on the pushed fields).
func storedSize(fields map[string]json.RawMessage) int {
	if len(fields) == 0 {
		return 0
	}
	norm := make(map[string]json.RawMessage, len(fields))
	for k, v := range fields {
		if c, ok := canonicalValue(v, MaxEncryptedFieldsBytes+1); ok {
			v = c
		}
		norm[k] = v
	}
	b, _ := json.Marshal(norm)
	return len(b)
}

// EncodeFields is the one encoding of a record's `fields` that size checks, storage and the staging
// quota share: compact JSON (section 4.2), every number in the form PostgreSQL's jsonb stores
// (NormalizeJSONNumbers), duplicate member names resolved to the last one, no fields as {}. ok is
// false when a value is not valid JSON, a number cannot be stored, or the result would exceed
// MaxEncryptedFieldsBytes (it stops as soon as the budget is spent, so what it builds is bounded).
func EncodeFields(fields map[string]json.RawMessage) (encoded []byte, ok bool) {
	canon := make(map[string]json.RawMessage, len(fields))
	budget := MaxEncryptedFieldsBytes + 1
	for k, v := range fields {
		c, good := canonicalValue(v, budget)
		if !good {
			return nil, false
		}
		budget -= len(c)
		canon[k] = c
	}
	b, err := json.Marshal(canon)
	if err != nil || len(b) > MaxEncryptedFieldsBytes {
		return nil, false
	}
	return b, true
}

// CanonicalValue is the canonical form of one field value (see EncodeFields): numbers as jsonb stores
// them, duplicate member names resolved, no insignificant whitespace. ok is false for a value that
// is not valid UTF-8 JSON or cannot be stored within the budget of one field.
func CanonicalValue(raw json.RawMessage) (json.RawMessage, bool) {
	if !utf8.Valid(raw) {
		return nil, false
	}
	return canonicalValue(raw, MaxEncryptedFieldsBytes)
}

// canonicalValue is the canonical form of one value within budget bytes, in this order: (1) the text is
// checked against the scan limit and every number is validated (within MaxValueInput, the size of
// duplicates not counted yet); (2) the value is decoded, which drops repeated member names but the
// last; (3) only the members that stay are normalised, measured and counted against the budget. So a
// value whose repeated members would have been over budget before they were dropped is judged by what
// it keeps.
func canonicalValue(raw json.RawMessage, budget int) (json.RawMessage, bool) {
	if len(raw) > MaxValueInput {
		return nil, false
	}
	if !validateNumbers(raw) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	used := 0
	if !normalizeTree(&v, &used, budget) {
		return nil, false
	}
	out, err := json.Marshal(v)
	if err != nil || len(out) > budget {
		return nil, false
	}
	return out, true
}

// normalizeTree rewrites the numbers of a decoded value to their stored text and adds the size of
// what it keeps to *used, failing as soon as that is over budget (strings are counted before any
// copy of them is made).
func normalizeTree(v *any, used *int, budget int) bool {
	switch x := (*v).(type) {
	case json.Number:
		t, ok := NumericText(string(x))
		if !ok {
			return false
		}
		*used += len(t)
		*v = json.Number(t)
	case string:
		*used += len(x) + 2
	case map[string]any:
		for k, e := range x {
			*used += len(k) + 4
			if *used > budget {
				return false
			}
			if !normalizeTree(&e, used, budget) {
				return false
			}
			x[k] = e
		}
	case []any:
		for i := range x {
			if !normalizeTree(&x[i], used, budget) {
				return false
			}
		}
		*used += len(x)
	default:
		*used += 5
	}
	return *used <= budget
}

func mustParse(s string) hlc.Timestamp {
	t, err := hlc.Parse(s)
	if err != nil {
		panic("lww: stored clock is invalid: " + s)
	}
	return t
}

// ValidFieldName reports whether name is a legal record field name.
func ValidFieldName(name string) bool { return fieldName.MatchString(name) }

// EncodedSize is the size of the compact JSON encoding of fields in bytes (0 for no fields). It is
// the number the limits MaxFieldsBytes and MaxEncryptedFieldsBytes apply to.
func EncodedSize(fields map[string]json.RawMessage) int { return encodedSize(fields) }

// FieldCount counts the fields toward MaxFields; the reserved IdentField of an encrypted record
// does not count when identExempt is set.
func FieldCount(fields map[string]json.RawMessage, identExempt bool) int {
	return fieldCount(fields, identExempt)
}

// MaxValueInput bounds the text of one field value that is scanned at all, whatever its compact size
// would be (a limit on the work done per value). Longer values are refused: rejected:invalid_record
// on push, rejected:too_large in a staged record.
const MaxValueInput = 1 << 20

// MaxNumberLen is the longest text, in characters, a number may have once PostgreSQL's jsonb
// stores it (jsonb keeps numbers as numeric and prints them without an exponent: 1e300 comes back
// as 301 digits). 400 covers every IEEE double (1e308, 1e-324). It applies to every number, with
// or without an exponent.
const MaxNumberLen = 400

// MaxNumberExponent bounds the exponent of a number literal, zero included (PostgreSQL answers
// 22003 for exponents far out of range, which would fail a whole batch with a 500).
const MaxNumberExponent = 1000

// NumericText returns the text PostgreSQL's numeric (hence jsonb) prints for the JSON number
// literal lit: no exponent, the display scale kept (max(0, fraction digits - exponent)), no leading
// zeros, and no negative zero. ok is false for a malformed literal, an exponent beyond
// MaxNumberExponent, or a result longer than MaxNumberLen.
func NumericText(lit string) (text string, ok bool) {
	i := 0
	neg := false
	if i < len(lit) && lit[i] == '-' {
		neg = true
		i++
	}
	start := i
	for i < len(lit) && lit[i] >= '0' && lit[i] <= '9' {
		i++
	}
	if i == start {
		return "", false
	}
	ip := lit[start:i]
	fp := ""
	if i < len(lit) && lit[i] == '.' {
		i++
		f := i
		for i < len(lit) && lit[i] >= '0' && lit[i] <= '9' {
			i++
		}
		if i == f {
			return "", false
		}
		fp = lit[f:i]
	}
	exp := 0
	if i < len(lit) && (lit[i] == 'e' || lit[i] == 'E') {
		i++
		esign := 1
		if i < len(lit) && (lit[i] == '+' || lit[i] == '-') {
			if lit[i] == '-' {
				esign = -1
			}
			i++
		}
		e := i
		for i < len(lit) && lit[i] >= '0' && lit[i] <= '9' {
			if exp <= MaxNumberExponent {
				exp = exp*10 + int(lit[i]-'0')
			}
			i++
		}
		if i == e || exp > MaxNumberExponent {
			return "", false
		}
		exp *= esign
	}
	if i != len(lit) || len(ip)+len(fp) > MaxNumberLen+MaxNumberExponent+2 {
		return "", false
	}
	scale := len(fp) - exp
	if scale < 0 {
		scale = 0
	}
	digits := strings.TrimLeft(ip+fp, "0")
	var out string
	if digits == "" { // zero: the scale shows, the sign and the exponent do not
		out = "0"
		if scale > 0 {
			out += "." + strings.Repeat("0", scale)
		}
	} else {
		shift := len(fp) - exp // decimal point position counted from the right of digits
		if shift <= 0 {
			out = digits + strings.Repeat("0", -shift)
		} else {
			if len(digits) <= shift {
				digits = strings.Repeat("0", shift-len(digits)+1) + digits
			}
			out = digits[:len(digits)-shift] + "." + digits[len(digits)-shift:]
		}
		if neg {
			out = "-" + out
		}
	}
	if len(out) > MaxNumberLen {
		return "", false
	}
	return out, true
}

// ValidValue reports whether raw is a value that may be stored at all: valid UTF-8, within the scan
// limit (MaxValueInput) and with every number storable. It says nothing about the size budget of a
// record: a valid value between 128 KiB and 1 MiB is valid here and is refused for its size by
// the callers that apply the budget (EncodeFields), so "invalid" and "too large" stay apart.
func ValidValue(raw []byte) bool {
	if len(raw) > MaxValueInput || !utf8.Valid(raw) {
		return false
	}
	return validateNumbers(raw)
}

// NormalizeJSONNumbers rewrites every number of a JSON value (at any depth, strings untouched) to
// the text PostgreSQL's jsonb stores for it, and returns the value otherwise unchanged. ok is false
// when any number is not storable (NumericText), in which case the value must be refused.
func NormalizeJSONNumbers(raw []byte) (out []byte, ok bool) {
	return normalizeJSONNumbers(raw, MaxEncryptedFieldsBytes)
}

// validateNumbers is the raw scan: it checks every number of raw (strings skipped) against the number
// rules and builds nothing, so its work and memory are bounded by the text (MaxValueInput) alone.
// It is the only place validity is decided; what comes after (decoding, dropping repeated members,
// normalising what stays) only measures, so a number that is overwritten by a later repeat of its
// member is still judged here.
func validateNumbers(raw []byte) bool {
	if len(raw) > MaxValueInput {
		return false
	}
	for i := 0; i < len(raw); {
		c := raw[i]
		switch {
		case c == '"':
			i++
			for i < len(raw) && raw[i] != '"' {
				if raw[i] == '\\' {
					i++
				}
				i++
			}
			i++
		case c == '-' || (c >= '0' && c <= '9'):
			j := i + 1
			for j < len(raw) {
				d := raw[j]
				if !(d >= '0' && d <= '9') && d != '.' && d != 'e' && d != 'E' && d != '+' && d != '-' {
					break
				}
				j++
			}
			if _, ok := NumericText(string(raw[i:j])); !ok {
				return false
			}
			i = j
		default:
			i++
		}
	}
	return true
}

// normalizeJSONNumbers is NormalizeJSONNumbers with a budget: it stops, refusing the value, as soon
// as the output (what the numbers expand to included) would be longer than budget bytes, so a value
// of many short numbers with large exponents cannot make it build a huge result first.
func normalizeJSONNumbers(raw []byte, budget int) (out []byte, ok bool) {
	if len(raw) > MaxValueInput {
		return nil, false
	}
	out = make([]byte, 0, min(len(raw), budget)+16)
	for i := 0; i < len(raw); {
		c := raw[i]
		switch {
		case c == '"':
			j := i + 1
			for j < len(raw) && raw[j] != '"' {
				if raw[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(raw) {
				j = len(raw) - 1
			}
			// Checked before the copy: a long string is never appended first and measured after.
			if len(out)+(j+1-i) > budget {
				return nil, false
			}
			out = append(out, raw[i:j+1]...)
			i = j + 1
		case c == '-' || (c >= '0' && c <= '9'):
			j := i + 1
			for j < len(raw) {
				d := raw[j]
				if !(d >= '0' && d <= '9') && d != '.' && d != 'e' && d != 'E' && d != '+' && d != '-' {
					break
				}
				j++
			}
			t, good := NumericText(string(raw[i:j]))
			if !good {
				return nil, false
			}
			out = append(out, t...)
			i = j
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++ // insignificant whitespace is not part of the compact form that is measured
		default:
			out = append(out, c)
			i++
		}
		if len(out) > budget {
			return nil, false
		}
	}
	return out, true
}
