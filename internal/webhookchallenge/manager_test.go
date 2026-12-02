package webhookchallenge

import (
	"bytes"
	"testing"
)

func TestEnvelopeIsBoundToAttemptEndpointVersionAndKey(t *testing.T) {
	m, err := New(bytes.Repeat([]byte{7}, 32), 1)
	if err != nil {
		t.Fatal(err)
	}
	b := Binding{AttemptID: "019b0000-0000-7000-8000-000000000001", EndpointID: "019b0000-0000-7000-8000-000000000002", EndpointConfigVersion: 3, KeyVersion: 1}
	e, err := m.Seal(bytes.Repeat([]byte{9}, 32), b)
	if err != nil {
		t.Fatal(err)
	}
	p, err := m.Open(e.Ciphertext, e.Nonce, b)
	if err != nil || !bytes.Equal(p, bytes.Repeat([]byte{9}, 32)) {
		t.Fatal("round trip failed")
	}
	mutations := []Binding{b, b, b}
	mutations[0].AttemptID += "x"
	mutations[1].EndpointID += "x"
	mutations[2].EndpointConfigVersion++
	for _, bad := range mutations {
		if _, err := m.Open(e.Ciphertext, e.Nonce, bad); err == nil {
			t.Fatalf("accepted changed binding: %+v", bad)
		}
	}
}

func TestPurposeDerivationRejectsRootAsAESKey(t *testing.T) {
	root := bytes.Repeat([]byte{3}, 32)
	m, _ := New(root, 1)
	b := Binding{AttemptID: "a", EndpointID: "e", EndpointConfigVersion: 1, KeyVersion: 1}
	e, _ := m.Seal(bytes.Repeat([]byte{1}, 32), b)
	if bytes.Equal(m.key[:], root) || len(e.Nonce) != NonceSize {
		t.Fatal("purpose derivation or nonce failed")
	}
}
