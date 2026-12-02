package rates

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

func TestEvidenceCanonicalizesSemanticJSONAndOwnsBytes(
	t *testing.T,
) {
	input := []byte(
		` { "b": 1.0, "a": [1e0, -0, {"z": true}], "s": "ok" } `,
	)
	expected := []byte(
		`{"a":[1,0,{"z":true}],"b":1,"s":"ok"}`,
	)
	evidence, err := NewEvidence(input)
	if err != nil {
		t.Fatal(err)
	}
	clear(input)
	if !evidence.Valid() ||
		!bytes.Equal(evidence.JSON(), expected) ||
		evidence.SHA256() != EvidenceHash(sha256.Sum256(expected)) ||
		evidence.SHA256().Hex() == "" {
		t.Fatal("evidence was not canonically hashed")
	}
	equivalent, err := NewEvidence(
		[]byte(`{"s":"ok","a":[1.00,0,{"z":true}],"b":1e0}`),
	)
	if err != nil ||
		equivalent.SHA256() != evidence.SHA256() ||
		!bytes.Equal(equivalent.JSON(), evidence.JSON()) {
		t.Fatalf("equivalent evidence = %#v, %v", equivalent, err)
	}
	returned := evidence.JSON()
	clear(returned)
	if !bytes.Equal(evidence.JSON(), expected) {
		t.Fatal("Evidence.JSON returned mutable internal storage")
	}
	if (Evidence{}).Valid() || (EvidenceHash{}).Valid() {
		t.Fatal("zero evidence or digest is valid")
	}
}

func TestEvidenceRejectsAmbiguousOrUnboundedJSON(t *testing.T) {
	deep := `{"root":` +
		strings.Repeat(`[`, MaxEvidenceDepth+1) +
		`0` +
		strings.Repeat(`]`, MaxEvidenceDepth+1) +
		`}`
	invalidUTF8 := []byte{'{', '"', 'x', '"', ':', '"', 0xff, '"', '}'}
	inputs := [][]byte{
		nil,
		{},
		[]byte(`[]`),
		[]byte(`null`),
		[]byte(`{"a":1}{"b":2}`),
		[]byte(`{"a":1,"a":2}`),
		[]byte(`{"outer":{"a":1,"a":2}}`),
		[]byte(`{"n":1e999999}`),
		[]byte(deep),
		invalidUTF8,
		make([]byte, MaxEvidenceBytes+1),
	}
	for index, input := range inputs {
		evidence, err := NewEvidence(input)
		if err == nil ||
			!errors.Is(err, ErrInvalidEvidence) ||
			evidence.Valid() {
			t.Errorf(
				"NewEvidence(input %d, %d bytes) = %#v, %v",
				index,
				len(input),
				evidence,
				err,
			)
		}
	}
}
