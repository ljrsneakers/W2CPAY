package fundingcompatgate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
)

func fixtureValidationV1(t *testing.T) (ApprovalV1, EvidenceV1, []byte) {
	t.Helper()
	candidate := fixtureCandidateV1()
	memberSHA, err := MemberIdentitySHA256V1(candidate.Facts.Members)
	if err != nil {
		t.Fatal(err)
	}
	factsSHA, err := FactsSHA256V1(candidate.Facts)
	if err != nil {
		t.Fatal(err)
	}
	evidenceSHA, err := CandidateEvidenceSHA256V1(candidate)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"format":"test-only-blocked-approval"}`)
	payloadSHA := fmt.Sprintf("%x", sha256.Sum256(payload))
	actual := EvidenceV1{
		ABI:            EvidenceABIV1,
		Candidate:      candidate,
		MemberSHA256:   memberSHA,
		FactsSHA256:    factsSHA,
		EvidenceSHA256: evidenceSHA,
	}
	approved := ApprovalV1{
		Status:            "APPROVED",
		ApprovalID:        "appr_0123456789abcdef0123456789abcdef",
		SigningKeyID:      "test-key",
		PayloadSHA256:     payloadSHA,
		MemberSHA256:      memberSHA,
		FactsSHA256:       factsSHA,
		EvidenceSHA256:    evidenceSHA,
		Members:           RequiredMembersV1(),
		MinimumCheckpoint: 1,
		Signature:         make([]byte, ed25519.SignatureSize),
	}
	return approved, actual, payload
}

func TestWouldOtherwisePassStillBlocksWithoutExternalTrust(t *testing.T) {
	approved, actual, payload := fixtureValidationV1(t)
	err := Validate(approved, actual, payload)
	if !errors.Is(err, ErrCompatibilityBlocked) || !errors.Is(err, ErrExternalTrustUnavailable) {
		t.Fatalf("got %v", err)
	}
}

func TestValidateHasNoCallerTrustOrBooleanActivationArgument(t *testing.T) {
	typeOfValidate := reflect.TypeOf(Validate)
	if typeOfValidate.NumIn() != 3 || typeOfValidate.NumOut() != 1 || typeOfValidate.Out(0) != reflect.TypeFor[error]() {
		t.Fatalf("unexpected Validate surface: %s", typeOfValidate)
	}
	for index := 0; index < typeOfValidate.NumIn(); index++ {
		input := typeOfValidate.In(index)
		if input.Kind() == reflect.Bool || input == reflect.TypeFor[ed25519.PublicKey]() {
			t.Fatalf("caller activation input exposed: %s", input)
		}
	}
}

func TestValidationMutationsReject(t *testing.T) {
	cases := map[string]func(*ApprovalV1, *EvidenceV1, *[]byte){
		"example status": func(a *ApprovalV1, _ *EvidenceV1, _ *[]byte) { a.Status = "EXAMPLE_NOT_APPROVED" },
		"approval id":    func(a *ApprovalV1, _ *EvidenceV1, _ *[]byte) { a.ApprovalID = "appr_bad" },
		"key id":         func(a *ApprovalV1, _ *EvidenceV1, _ *[]byte) { a.SigningKeyID = "bad key" },
		"checkpoint":     func(a *ApprovalV1, _ *EvidenceV1, _ *[]byte) { a.MinimumCheckpoint = 0 },
		"signature":      func(a *ApprovalV1, _ *EvidenceV1, _ *[]byte) { a.Signature = a.Signature[:63] },
		"payload":        func(_ *ApprovalV1, _ *EvidenceV1, p *[]byte) { *p = []byte(`{"changed":true}`) },
		"abi":            func(_ *ApprovalV1, e *EvidenceV1, _ *[]byte) { e.ABI = EvidenceABIV1 + "_drift" },
		"member hash":    func(_ *ApprovalV1, e *EvidenceV1, _ *[]byte) { e.MemberSHA256 = fmt.Sprintf("%064x", 99) },
		"facts hash":     func(_ *ApprovalV1, e *EvidenceV1, _ *[]byte) { e.FactsSHA256 = fmt.Sprintf("%064x", 99) },
		"evidence hash":  func(_ *ApprovalV1, e *EvidenceV1, _ *[]byte) { e.EvidenceSHA256 = fmt.Sprintf("%064x", 99) },
		"approved member": func(a *ApprovalV1, _ *EvidenceV1, _ *[]byte) {
			a.Members = append([]string(nil), a.Members...)
			a.Members[0] = "FUNCTION|chain.changed_v1()"
		},
		"candidate": func(_ *ApprovalV1, e *EvidenceV1, _ *[]byte) {
			e.Candidate = cloneCandidateV1(e.Candidate)
			e.Candidate.SchemaVersion = 55
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			approved, actual, payload := fixtureValidationV1(t)
			mutate(&approved, &actual, &payload)
			if err := Validate(approved, actual, payload); !errors.Is(err, ErrRejected) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestValidateNeverReturnsNilUnderConcurrentUse(t *testing.T) {
	approved, actual, payload := fixtureValidationV1(t)
	const callers = 32
	var wait sync.WaitGroup
	wait.Add(callers)
	errorsSeen := make(chan error, callers)
	for range callers {
		go func() {
			defer wait.Done()
			errorsSeen <- Validate(approved, actual, payload)
		}()
	}
	wait.Wait()
	close(errorsSeen)
	for err := range errorsSeen {
		if err == nil || !errors.Is(err, ErrCompatibilityBlocked) || !errors.Is(err, ErrExternalTrustUnavailable) {
			t.Fatalf("unexpected result: %v", err)
		}
	}
}

func TestValidationErrorsDoNotEchoUntrustedPayload(t *testing.T) {
	approved, actual, _ := fixtureValidationV1(t)
	payload := []byte(`{"secret":"do-not-echo"}`)
	err := Validate(approved, actual, payload)
	if err == nil || err.Error() == string(payload) {
		t.Fatalf("unsafe validation error: %v", err)
	}
}
