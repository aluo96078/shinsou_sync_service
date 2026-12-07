package hlc

import "testing"

func TestSuccessor(t *testing.T) {
	a := Timestamp{Millis: 10, Counter: 5, Device: "d"}
	if n, err := Successor(a); err != nil || n.Counter != 6 || n.Millis != 10 || n.Compare(a) <= 0 {
		t.Fatalf("%+v %v", n, err)
	}
	// Counter at the limit carries into the next millisecond.
	top := Timestamp{Millis: 10, Counter: MaxCounter, Device: "d"}
	n, err := Successor(top)
	if err != nil || n.Millis != 11 || n.Counter != 0 || n.Compare(top) <= 0 {
		t.Fatalf("carry: %+v %v", n, err)
	}
	if _, err := Parse(n.String()); err != nil {
		t.Fatalf("successor is not a valid timestamp: %v", err)
	}
	// Nothing above the largest representable value.
	if _, err := Successor(Timestamp{Millis: MaxMillis, Counter: MaxCounter, Device: "d"}); err != ErrOverflow {
		t.Fatalf("overflow: %v", err)
	}
}
