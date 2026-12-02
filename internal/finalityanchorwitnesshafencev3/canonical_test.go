package finalityanchorwitnesshafencev3

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
)

func TestEnvelopeCanonicalRoundTripAndDefensiveCopyV3(t *testing.T) {
	request := requestFixtureV3(t)
	envelope, err := NewEnvelopeV3("deployment.primary", 12, 19, request)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := envelope.CanonicalCopyV3()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCanonicalEnvelopeV3(raw)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := parsed.FieldsV3()
	if err != nil || fields.ClusterEpoch != 12 || fields.AuthorizationGeneration != 19 {
		t.Fatalf("fields=%+v err=%v", fields, err)
	}
	requestCopy, err := parsed.MutationRequestV2()
	if err != nil || !bytes.Equal(requestCopy, request) {
		t.Fatal("nested request drifted")
	}
	raw[0] ^= 1
	requestCopy[0] ^= 1
	secondRaw, _ := parsed.CanonicalCopyV3()
	secondRequest, _ := parsed.MutationRequestV2()
	if bytes.Equal(raw, secondRaw) || bytes.Equal(requestCopy, secondRequest) {
		t.Fatal("returned bytes aliased sealed envelope")
	}
	if digest, digestErr := parsed.SHA256V3(); digestErr != nil || !digestV3.MatchString(digest) {
		t.Fatalf("digest=%q err=%v", digest, digestErr)
	}
}

func TestEnvelopeRejectsStaleShapeAndTamperV3(t *testing.T) {
	request := requestFixtureV3(t)
	for name, build := range map[string]func() (EnvelopeV3, error){
		"root":       func() (EnvelopeV3, error) { return NewEnvelopeV3("BAD", 1, 1, request) },
		"epoch":      func() (EnvelopeV3, error) { return NewEnvelopeV3("deployment.primary", 0, 1, request) },
		"generation": func() (EnvelopeV3, error) { return NewEnvelopeV3("deployment.primary", 1, 0, request) },
		"request":    func() (EnvelopeV3, error) { return NewEnvelopeV3("deployment.primary", 1, 1, []byte("{}")) },
	} {
		if _, err := build(); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	valid, _ := NewEnvelopeV3("deployment.primary", 12, 19, request)
	raw, _ := valid.CanonicalCopyV3()
	for name, changed := range map[string][]byte{
		"unknown":    bytes.Replace(raw, []byte(`{"schema":`), []byte(`{"unknown":1,"schema":`), 1),
		"whitespace": append(append([]byte(nil), raw...), ' '),
		"digest":     bytes.Replace(raw, []byte(`"mutation_request_sha256":"`), []byte(`"mutation_request_sha256":"x`), 1),
		"base64":     bytes.Replace(raw, []byte(`"mutation_request_base64":"`), []byte(`"mutation_request_base64":"x`), 1),
	} {
		if _, err := ParseCanonicalEnvelopeV3(changed); err == nil {
			t.Fatalf("%s tamper accepted", name)
		}
	}
	valid.raw[0] ^= 1
	if _, err := valid.FieldsV3(); err == nil {
		t.Fatal("seal tamper accepted")
	}
	var zero EnvelopeV3
	if _, err := zero.CanonicalCopyV3(); err == nil {
		t.Fatal("zero envelope canonicalized")
	}
	if _, err := zero.SHA256V3(); err == nil {
		t.Fatal("zero envelope hashed")
	}
	if _, err := zero.MutationRequestV2(); err == nil {
		t.Fatal("zero envelope exposed a request")
	}
	if _, err := ParseCanonicalEnvelopeV3(make([]byte, MaximumEnvelopeV3+1)); err == nil {
		t.Fatal("oversized envelope accepted")
	}
}

func requestFixtureV3(t *testing.T) []byte {
	t.Helper()
	digest := func(value string) string {
		sum := sha256.Sum256([]byte(value))
		return hex.EncodeToString(sum[:])
	}
	evidenceRaw, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(
		finalityanchorexactresultv2.PrepareEvidenceV2{
			Schema:       finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			CurrentEpoch: 41, CurrentFloorSHA256: digest("floor-41"),
			NextEpoch: 42, NextFloorSHA256: digest("floor-42"),
			HandoffReceiptSHA256: digest("handoff"), PendingStateSHA256: digest("pending"),
			TransitionOperation: "commit-bundle",
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	request, err := finalityanchorexactresultv2.CanonicalRequestV2(finalityanchorexactresultv2.RequestV2{
		Schema:    finalityanchorexactresultv2.RequestSchemaV2,
		RequestID: "operation.example.prepare", IdempotencyKey: "idem.example.prepare",
		Operation: finalityanchorexactresultv2.OperationPrepare, StateNamespace: "floor.primary",
		PrincipalBindingSHA256: digest("principal"), ExpectedStateSequence: 41,
		ExpectedCheckpointSHA256: digest("checkpoint"), ExpectedPendingPrepareSHA256: strings.Repeat("0", 64),
		EvidenceSchema: finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		EvidenceSHA256: digest(string(evidenceRaw)), Evidence: json.RawMessage(evidenceRaw),
	})
	if err != nil {
		t.Fatal(err)
	}
	return request
}
