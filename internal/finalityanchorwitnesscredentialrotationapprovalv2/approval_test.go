package finalityanchorwitnesscredentialrotationapprovalv2

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

func TestDualApprovalV2(t *testing.T) {
	securityPublic, securityPrivate, _ := ed25519.GenerateKey(rand.Reader)
	operationsPublic, operationsPrivate, _ := ed25519.GenerateKey(rand.Reader)
	verifier, err := NewVerifierV2(VerifierConfigV2{
		SecurityKeyID: "security.key.1", SecurityPublicKey: securityPublic,
		OperationsKeyID: "operations.key.1", OperationsPublicKey: operationsPublic,
	})
	if err != nil {
		t.Fatal(err)
	}
	fields := CommandFieldsV2{CommandID: "rotation.command.1", ActorID: "admin.operator.1"}
	raw, _, err := CanonicalCommandV2(fields)
	if err != nil {
		t.Fatal(err)
	}
	message, err := SigningMessageV2(fields)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := verifier.VerifyV2(fields,
		ApprovalV2{KeyID: "security.key.1", Signature: ed25519.Sign(securityPrivate, message)},
		ApprovalV2{KeyID: "operations.key.1", Signature: ed25519.Sign(operationsPrivate, message)},
	)
	if err != nil {
		t.Fatal(err)
	}
	view, err := verifier.ViewV2(approved)
	if err != nil || !bytes.Equal(view.CommandRaw, raw) || view.SecurityKeyID == view.OperationsKeyID ||
		view.CommandID != fields.CommandID || view.ActorID != fields.ActorID {
		t.Fatalf("approved view mismatch: %+v %v", view, err)
	}
	view.CommandRaw[0] ^= 0xff
	view2, err := verifier.ViewV2(approved)
	if err != nil || bytes.Equal(view.CommandRaw, view2.CommandRaw) {
		t.Fatal("approved view aliases sealed command")
	}
	if _, err = json.Marshal(approved); !errors.Is(err, ErrApprovalRejectedV2) {
		t.Fatalf("approved rotation serialized: %v", err)
	}
	for _, rendered := range []string{fmt.Sprintf("%v", approved), fmt.Sprintf("%+v", approved), fmt.Sprintf("%#v", approved)} {
		if rendered != "<redacted-approved-credential-rotation>" {
			t.Fatalf("approval log leaked: %q", rendered)
		}
	}
}

func TestApprovalRejectsSubstitutionV2(t *testing.T) {
	securityPublic, securityPrivate, _ := ed25519.GenerateKey(rand.Reader)
	operationsPublic, operationsPrivate, _ := ed25519.GenerateKey(rand.Reader)
	verifier, _ := NewVerifierV2(VerifierConfigV2{
		SecurityKeyID: "security.key.1", SecurityPublicKey: securityPublic,
		OperationsKeyID: "operations.key.1", OperationsPublicKey: operationsPublic,
	})
	fields := CommandFieldsV2{CommandID: "rotation.command.1", ActorID: "admin.operator.1"}
	message, _ := SigningMessageV2(fields)
	security := ApprovalV2{KeyID: "security.key.1", Signature: ed25519.Sign(securityPrivate, message)}
	operations := ApprovalV2{KeyID: "operations.key.1", Signature: ed25519.Sign(operationsPrivate, message)}

	tampered := fields
	tampered.ActorID = "admin.operator.2"
	if _, err := verifier.VerifyV2(tampered, security, operations); !errors.Is(err, ErrApprovalRejectedV2) {
		t.Fatalf("actor substitution accepted: %v", err)
	}
	if _, err := verifier.VerifyV2(fields, operations, security); !errors.Is(err, ErrApprovalRejectedV2) {
		t.Fatalf("approval roles swapped: %v", err)
	}
	operations.Signature[0] ^= 1
	if _, err := verifier.VerifyV2(fields, security, operations); !errors.Is(err, ErrApprovalRejectedV2) {
		t.Fatalf("bad operations signature accepted: %v", err)
	}
}

func TestVerifyCanonicalRawRequiresExactBytesAndBothSignaturesV2(t *testing.T) {
	securityPublic, securityPrivate, _ := ed25519.GenerateKey(rand.Reader)
	operationsPublic, operationsPrivate, _ := ed25519.GenerateKey(rand.Reader)
	verifier, err := NewVerifierV2(VerifierConfigV2{
		SecurityKeyID: "security.key.1", SecurityPublicKey: securityPublic,
		OperationsKeyID: "operations.key.1", OperationsPublicKey: operationsPublic,
	})
	if err != nil {
		t.Fatal(err)
	}
	fields := CommandFieldsV2{CommandID: "rotation.command.raw.1", ActorID: "admin.operator.1"}
	raw, _, err := CanonicalCommandV2(fields)
	if err != nil {
		t.Fatal(err)
	}
	message, err := SigningMessageV2(fields)
	if err != nil {
		t.Fatal(err)
	}
	security := ApprovalV2{KeyID: "security.key.1", Signature: ed25519.Sign(securityPrivate, message)}
	operations := ApprovalV2{KeyID: "operations.key.1", Signature: ed25519.Sign(operationsPrivate, message)}
	approved, err := verifier.VerifyCanonicalRawV2(raw, security, operations)
	if err != nil {
		t.Fatal(err)
	}
	view, err := verifier.ViewV2(approved)
	if err != nil || !bytes.Equal(view.CommandRaw, raw) {
		t.Fatalf("canonical raw view mismatch: %v", err)
	}
	spaced := append([]byte(" "), raw...)
	if _, err = verifier.VerifyCanonicalRawV2(spaced, security, operations); !errors.Is(err, ErrApprovalRejectedV2) {
		t.Fatalf("noncanonical raw accepted: %v", err)
	}
	badOperations := operations
	badOperations.Signature = bytes.Clone(operations.Signature)
	badOperations.Signature[0] ^= 1
	if _, err = verifier.VerifyCanonicalRawV2(raw, security, badOperations); !errors.Is(err, ErrApprovalRejectedV2) {
		t.Fatalf("invalid operations signature accepted: %v", err)
	}
}

func TestIndependentVerifiedAttestationsV2(t *testing.T) {
	securityPublic, securityPrivate, _ := ed25519.GenerateKey(rand.Reader)
	operationsPublic, operationsPrivate, _ := ed25519.GenerateKey(rand.Reader)
	verifier, _ := NewVerifierV2(VerifierConfigV2{SecurityKeyID: "security.key.1", SecurityPublicKey: securityPublic,
		OperationsKeyID: "operations.key.1", OperationsPublicKey: operationsPublic})
	fields := CommandFieldsV2{CommandID: "rotation.command.independent.1", ActorID: "admin.operator.1"}
	message, _ := SigningMessageV2(fields)
	security, err := verifier.VerifyAttestationV2(fields, ApprovalRoleSecurityV2,
		ApprovalV2{KeyID: "security.key.1", Signature: ed25519.Sign(securityPrivate, message)})
	if err != nil {
		t.Fatal(err)
	}
	operations, err := verifier.VerifyAttestationV2(fields, ApprovalRoleOperationsV2,
		ApprovalV2{KeyID: "operations.key.1", Signature: ed25519.Sign(operationsPrivate, message)})
	if err != nil {
		t.Fatal(err)
	}
	securityView, err := verifier.ViewAttestationV2(security)
	if err != nil || securityView.Role != ApprovalRoleSecurityV2 || securityView.KeyID != "security.key.1" {
		t.Fatalf("security attestation mismatch: %+v %v", securityView, err)
	}
	operationsView, err := verifier.ViewAttestationV2(operations)
	if err != nil || operationsView.Role != ApprovalRoleOperationsV2 || operationsView.KeyID != "operations.key.1" ||
		securityView.CommandSHA256 != operationsView.CommandSHA256 {
		t.Fatalf("operations attestation mismatch: %+v %v", operationsView, err)
	}
	if _, err = verifier.VerifyAttestationV2(fields, ApprovalRoleSecurityV2,
		ApprovalV2{KeyID: "operations.key.1", Signature: ed25519.Sign(operationsPrivate, message)}); !errors.Is(err, ErrApprovalRejectedV2) {
		t.Fatalf("cross-role attestation accepted: %v", err)
	}
	if _, err = json.Marshal(security); !errors.Is(err, ErrApprovalRejectedV2) || fmt.Sprintf("%+v", security) != "<redacted-credential-rotation-attestation>" {
		t.Fatalf("attestation serialization/log boundary failed: %v", err)
	}
}

func TestVerifierConfigurationV2(t *testing.T) {
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	for _, config := range []VerifierConfigV2{
		{},
		{SecurityKeyID: "same.key", OperationsKeyID: "same.key", SecurityPublicKey: public, OperationsPublicKey: public},
		{SecurityKeyID: "security.key", OperationsKeyID: "operations.key", SecurityPublicKey: public, OperationsPublicKey: public},
	} {
		if _, err := NewVerifierV2(config); !errors.Is(err, ErrApprovalRejectedV2) {
			t.Fatalf("bad verifier accepted: %+v", config)
		}
	}
	if _, err := SigningMessageV2(CommandFieldsV2{}); !errors.Is(err, ErrApprovalRejectedV2) {
		t.Fatalf("invalid signing command accepted: %v", err)
	}
}
