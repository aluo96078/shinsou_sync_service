package lww

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

func fieldsOf(kv ...string) map[string]json.RawMessage {
	m := map[string]json.RawMessage{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = json.RawMessage(kv[i+1])
	}
	return m
}

func TestEncodeFieldsIsOneCanonicalForm(t *testing.T) {
	same := [][2]map[string]json.RawMessage{
		{fieldsOf("a", `[1.0e1, 2E2]`), fieldsOf("a", `[10,200]`)},
		{fieldsOf("a", `{"k":1,"k":2}`), fieldsOf("a", `{"k":2}`)},
		{fieldsOf("a", `{ "x" : [ true , null ] }`), fieldsOf("a", `{"x":[true,null]}`)},
		{fieldsOf("a", `"<"`), fieldsOf("a", `"<"`)},
	}
	for i, p := range same {
		x, ok1 := EncodeFields(p[0])
		y, ok2 := EncodeFields(p[1])
		if !ok1 || !ok2 || string(x) != string(y) {
			t.Errorf("pair %d: %s (%v) vs %s (%v)", i, x, ok1, y, ok2)
		}
	}
	if b, ok := EncodeFields(nil); !ok || string(b) != "{}" {
		t.Errorf("empty fields = %q %v", b, ok)
	}
	if encodedSize(fieldsOf("a", `1.0e1`)) != encodedSize(fieldsOf("a", `10`)) {
		t.Error("equivalent spellings size differently")
	}
}

// Many short numbers that each expand a lot are refused without building the expansion.
func TestNumberExpansionIsBoundedWhileValidating(t *testing.T) {
	raw := []byte("[" + strings.Repeat("1e300,", 600000) + "1]")
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, ok := NormalizeJSONNumbers(raw); ok {
		t.Fatal("accepted")
	}
	runtime.ReadMemStats(&after)
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 4<<20 {
		t.Fatalf("validation allocated %d bytes for a refused value", grown)
	}
	if _, ok := EncodeFields(map[string]json.RawMessage{"a": raw}); ok {
		t.Fatal("EncodeFields accepted it")
	}
}

// The size is that of the final compact form; the work done per value is bounded by its text.
func TestValueSizeIsTheCompactFormAndScanWorkIsBounded(t *testing.T) {
	// 300 KiB of whitespace around a small value: the compact form is tiny, so it is accepted.
	padded := json.RawMessage(strings.Repeat(" ", 300<<10) + `[1, 2]` + strings.Repeat("\n", 300<<10))
	if b, ok := EncodeFields(map[string]json.RawMessage{"a": padded}); !ok || string(b) != `{"a":[1,2]}` {
		t.Errorf("padded = %q %v", b, ok)
	}
	// Past the scan limit the value is refused whatever it would compact to.
	huge := json.RawMessage(strings.Repeat(" ", MaxValueInput) + `1`)
	if _, ok := EncodeFields(map[string]json.RawMessage{"a": huge}); ok {
		t.Error("a value longer than MaxValueInput was scanned")
	}
	// A string over the budget is refused before it is copied.
	long := json.RawMessage(`"` + strings.Repeat("x", MaxEncryptedFieldsBytes+10) + `"`)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, ok := EncodeFields(map[string]json.RawMessage{"a": long})
	runtime.ReadMemStats(&after)
	if ok {
		t.Error("an over-budget string was accepted")
	}
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 10*uint64(len(long)) {
		t.Errorf("refusing an over-budget string allocated %d bytes for %d of input (work must stay proportional to the scan limit)", grown, len(long))
	}
}

// Repeated members are dropped before anything is measured: a value over budget only because of its
// repeats is accepted, and one that keeps too much is refused.
func TestDuplicatesAreDroppedBeforeTheBudget(t *testing.T) {
	var b strings.Builder
	b.WriteString("{")
	for i := 0; i < 1000; i++ { // 1000 x 301 characters before the repeats are dropped: over 128 KiB
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"k":1e300`)
	}
	b.WriteString("}")
	got, ok := EncodeFields(map[string]json.RawMessage{"a": json.RawMessage(b.String())})
	if !ok || len(got) > 400 {
		t.Fatalf("deduplicated value refused or not collapsed: %d %v", len(got), ok)
	}
	// the same numbers as distinct members are over budget
	b.Reset()
	b.WriteString("[")
	for i := 0; i < 1000; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString("1e300")
	}
	b.WriteString("]")
	if _, ok := EncodeFields(map[string]json.RawMessage{"a": json.RawMessage(b.String())}); ok {
		t.Fatal("301 KiB of kept numbers fitted a 128 KiB budget")
	}
	if !ValidValue([]byte(b.String())) {
		t.Fatal("the same value is valid (it is only too large)")
	}
}

// Validity is decided on the raw scan: a number that a later repeat of its member overwrites is
// still refused, and the scan builds nothing.
func TestOverwrittenInvalidNumberIsStillRejected(t *testing.T) {
	for _, v := range []string{`{"k":1e5000,"k":1}`, `{"k":1,"k":1e5000}`, `[{"a":0e999999},{"a":1}]`} {
		if ValidValue([]byte(v)) {
			t.Errorf("%s was accepted", v)
		}
		if _, ok := EncodeFields(map[string]json.RawMessage{"a": json.RawMessage(v)}); ok {
			t.Errorf("%s was encoded", v)
		}
	}
}
