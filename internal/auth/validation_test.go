package auth

import "testing"

type nilAuthTestPointer struct{}

func TestIsNilAuthValue(t *testing.T) {
	var nilPointer *nilAuthTestPointer
	var nonNilPointer = &nilAuthTestPointer{}
	var nilFunction func()
	var nilSlice []byte

	for _, value := range []any{nil, nilPointer, nilFunction, nilSlice} {
		if !isNilAuthValue(value) {
			t.Fatalf("typed nil was not detected: %#v", value)
		}
	}
	for _, value := range []any{nonNilPointer, func() {}, []byte{}, 0, ""} {
		if isNilAuthValue(value) {
			t.Fatalf("non-nil value was rejected: %#v", value)
		}
	}
}
