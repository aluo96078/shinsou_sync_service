package syncsvc

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"

	"github.com/aluo96078/shinsou_sync_service/internal/lww"
)

// Request records are checked before they are decoded into their Go types, because encoding/json
// quietly resolves repeated members (the last wins) and matches member names to struct fields
// case-insensitively ("key" and "Key" are one field). For the members of the protocol that would let
// a record say two things at once, so a record object is refused (rejected:invalid_record, for that
// record alone) when
//
//   - any protocol object in it repeats a member, names compared the way encoding/json compares them
//     (an exact match, else case-insensitively); this covers the record, `work`, `deleted`, `source`,
//     and the member names of `fields` and `clocks` (data, compared exactly);
//   - a value in `fields` fails the number rules, whichever of its repeated members it was; or
//   - the typed decode fails (a wrong type), which would otherwise fail the whole request.
//
// The values of fields are arbitrary JSON and keep the spec's own handling of repeated members
// (docs/spec/e2ee.md section 5.4: the last one wins, after every one of them was validated).

// objShape describes what a JSON object may contain, taken from the Go type's json tags.
type objShape struct {
	members map[string]*objShape // protocol members; nil child: a scalar, array or opaque value
	data    bool                 // the member names are data (a map): compared exactly
	values  bool                 // data only: every value is checked by the number rules
}

var rawMessageType = reflect.TypeOf(json.RawMessage(nil))

func shapeOf(t reflect.Type) *objShape {
	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Map:
		return &objShape{data: true, values: t.Elem() == rawMessageType}
	case reflect.Struct:
		sh := &objShape{members: map[string]*objShape{}}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "-" || !f.IsExported() {
				continue
			}
			if name == "" {
				name = f.Name
			}
			sh.members[name] = shapeOf(f.Type)
		}
		return sh
	}
	return nil
}

var (
	pushRecordShape   = shapeOf(reflect.TypeOf(PushRecord{}))
	stagedRecordShape = shapeOf(reflect.TypeOf(StagedRecord{}))
)

// canonical is the protocol member a name in a request stands for: encoding/json prefers an exact
// match and otherwise takes a case-insensitive one. Names that match nothing are compared exactly.
func (sh *objShape) canonical(name string) string {
	if _, ok := sh.members[name]; ok {
		return name
	}
	for m := range sh.members {
		if strings.EqualFold(m, name) {
			return m
		}
	}
	return "\x00" + name
}

// scanProblems walks one record object in b without building anything and reports a repeated
// protocol member or a field value with a number that cannot be stored.
func scanProblems(b []byte, sh *objShape) (bad bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber() // 1e5000 must not be an error of the scanner itself
	return scanValue(dec, b, sh)
}

// scanValue consumes one value and returns true when it found a problem. sh is nil for opaque
// values, which are skipped.
func scanValue(dec *json.Decoder, b []byte, sh *objShape) bool {
	tok, err := dec.Token()
	if err != nil {
		return false // the body was valid JSON already; the typed decode reports shape errors
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return false
	}
	if d == '[' || sh == nil {
		return skipRest(dec) // an array, or an object nobody looks into
	}
	seen := map[string]bool{}
	bad := false
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return bad
		}
		name, _ := kt.(string)
		canon := name
		var child *objShape
		if !sh.data {
			canon = sh.canonical(name)
			child = sh.members[canon]
		}
		if seen[canon] {
			bad = true
		}
		seen[canon] = true
		if sh.data && sh.values {
			start := int(dec.InputOffset())
			skipValue(dec)
			span := bytes.TrimLeft(b[start:int(dec.InputOffset())], " \t\r\n:")
			if badValue(span) {
				bad = true
			}
			continue
		}
		if scanValue(dec, b, child) {
			bad = true
		}
	}
	_, _ = dec.Token() // the closing brace
	return bad
}

// skipValue consumes one whole value.
func skipValue(dec *json.Decoder) {
	tok, err := dec.Token()
	if err != nil {
		return
	}
	if d, ok := tok.(json.Delim); ok && (d == '{' || d == '[') {
		skipRest(dec)
	}
}

// skipRest consumes up to and including the closing delimiter of the container just opened.
func skipRest(dec *json.Decoder) bool {
	for depth := 1; depth > 0; {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if d, ok := tok.(json.Delim); ok {
			if d == '{' || d == '[' {
				depth++
			} else {
				depth--
			}
		}
	}
	return false
}

// UnmarshalJSON decodes a pushed record. A problem in it (see the top of this file) does not fail
// the request: the record is marked Invalid and answered as rejected:invalid_record.
func (r *PushRecord) UnmarshalJSON(b []byte) error {
	*r = PushRecord{}
	if scanProblems(b, pushRecordShape) {
		*r = PushRecord{Invalid: true}
		r.Kind, r.Key = echoKindKey(b)
		return nil
	}
	type plain PushRecord
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		*r = PushRecord{Invalid: true, InvalidResult: decodeFailureResult(b)}
		r.Kind, r.Key = echoKindKey(b)
		return nil
	}
	*r = PushRecord(p)
	return nil
}

// UnmarshalJSON decodes a staged record, with the same rule as PushRecord.
func (r *StagedRecord) UnmarshalJSON(b []byte) error {
	*r = StagedRecord{}
	if scanProblems(b, stagedRecordShape) {
		*r = StagedRecord{Invalid: true}
		r.Source.Kind, r.Source.Key = echoSource(b)
		return nil
	}
	type plain StagedRecord
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		*r = StagedRecord{Invalid: true, InvalidResult: decodeFailureResult(b)}
		r.Source.Kind, r.Source.Key = echoSource(b)
		return nil
	}
	*r = StagedRecord(p)
	return nil
}

// echoKindKey reads what it can of a refused record's `kind` and `key` so that its result names it
// (the results stay in the order of the request either way). Anything that is not a string is left empty.
func echoKindKey(b []byte) (kind, key string) {
	var h struct {
		Kind any `json:"kind"`
		Key  any `json:"key"`
	}
	_ = json.Unmarshal(b, &h)
	kind, _ = h.Kind.(string)
	key, _ = h.Key.(string)
	return kind, key
}

// echoSource is echoKindKey for a staged record's `source`.
func echoSource(b []byte) (kind, key string) {
	var h struct {
		Source struct {
			Kind any `json:"kind"`
			Key  any `json:"key"`
		} `json:"source"`
	}
	_ = json.Unmarshal(b, &h)
	kind, _ = h.Source.Kind.(string)
	key, _ = h.Source.Key.(string)
	return kind, key
}

// decodeFailureResult names why a record failed the typed decode: a clock that is not a string
// (`clocks` member or `deleted.clock`; null is read as an empty clock) is rejected:invalid_clock, as
// any clock that is not in the format of docs/spec/sync-semantics.md section 1; everything else is
// rejected:invalid_record.
func decodeFailureResult(b []byte) string {
	var h struct {
		Clocks  map[string]json.RawMessage `json:"clocks"`
		Deleted *struct {
			Clock json.RawMessage `json:"clock"`
		} `json:"deleted"`
	}
	if json.Unmarshal(b, &h) != nil {
		return string(lww.InvalidRecord)
	}
	notString := func(raw json.RawMessage) bool {
		t := bytes.TrimSpace(raw)
		return len(t) > 0 && t[0] != '"' && string(t) != "null"
	}
	for _, c := range h.Clocks {
		if notString(c) {
			return string(lww.InvalidClock)
		}
	}
	if h.Deleted != nil && notString(h.Deleted.Clock) {
		return string(lww.InvalidClock)
	}
	return string(lww.InvalidRecord)
}
