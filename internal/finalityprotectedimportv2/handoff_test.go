package finalityprotectedimportv2

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityv5fixture"
)

type handoffFixtureV2 struct {
	now       time.Time
	evidence  HandoffEvidenceV2
	authority HandoffAuthorityV2
}

func newHandoffFixtureV2(t *testing.T) handoffFixtureV2 {
	t.Helper()
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	fixture, err := finalityv5fixture.Build(t.TempDir(), now)
	if err != nil {
		t.Fatal(err)
	}
	attestation, err := finalityhandoff.ParseCanonicalAttestationV1(fixture.HandoffAttestationRaw)
	if err != nil {
		t.Fatal(err)
	}
	return handoffFixtureV2{
		now: now,
		evidence: HandoffEvidenceV2{
			Challenge: string(fixture.HandoffChallengeRaw), Attestation: string(fixture.HandoffAttestationRaw),
			Receipt: string(fixture.HandoffReceiptRaw), ComposedReceipt: string(fixture.ReceiptRaw),
		},
		authority: HandoffAuthorityV2{
			TrustStore: string(fixture.HandoffTrustRaw), TrustStoreSHA256: shaHexV2(fixture.HandoffTrustRaw),
			ExpectedChallenge: string(fixture.HandoffChallengeRaw), ExpectedOperation: "commit-bundle",
			ExpectedVerifierBuildSHA256: attestation.VerifierBuildSHA256,
			ExpectedFloorSHA256:         attestation.ExpectedFloorSHA256,
		},
	}
}

func TestVerifyHandoffV2DerivesSealedClaims(t *testing.T) {
	fixture := newHandoffFixtureV2(t)
	attestation, err := finalityhandoff.ParseCanonicalAttestationV1([]byte(fixture.evidence.Attestation))
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyHandoffV2(fixture.evidence, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	claims, ok := verified.Claims()
	if !ok || claims.ChallengeSHA256 != shaHexV2([]byte(fixture.evidence.Challenge)) ||
		claims.AttestationSHA256 != shaHexV2([]byte(fixture.evidence.Attestation)) ||
		claims.ComposedReceiptSHA256 != shaHexV2([]byte(fixture.evidence.ComposedReceipt)) ||
		claims.ReceiptArtifactSHA256 != shaHexV2([]byte(fixture.evidence.Receipt)) ||
		claims.AttestationSignedAt != attestation.SignedAt ||
		claims.ExpectedFloorSHA256 != fixture.authority.ExpectedFloorSHA256 {
		t.Fatalf("claims=%#v valid=%v", claims, ok)
	}
	var zero VerifiedHandoffV2
	if _, ok := zero.Claims(); ok {
		t.Fatal("zero proof accepted")
	}
	verified.claims.KeyID = "key.forged"
	if _, ok := verified.Claims(); ok {
		t.Fatal("mutated proof seal accepted")
	}
	verified, err = VerifyHandoffV2(fixture.evidence, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	verified.claims.AttestationSignedAt = formatTimeV2(fixture.now.Add(-time.Microsecond))
	if _, ok := verified.Claims(); ok {
		t.Fatal("mutated authenticated SignedAt accepted")
	}
}

func TestVerifyHandoffV2RejectsUntrustedEvidence(t *testing.T) {
	tests := []struct {
		name     string
		expected FailureClassV2
		mutate   func(*testing.T, *handoffFixtureV2)
	}{
		{name: "missing challenge", expected: FailureInputV2, mutate: func(_ *testing.T, f *handoffFixtureV2) { f.evidence.Challenge = "" }},
		{name: "wrong journal challenge", expected: FailureBindingV2, mutate: func(_ *testing.T, f *handoffFixtureV2) { f.authority.ExpectedChallenge = `{"other":true}` }},
		{name: "wrong trust pin", expected: FailureTrustV2, mutate: func(_ *testing.T, f *handoffFixtureV2) { f.authority.TrustStoreSHA256 = shaHexV2([]byte("wrong")) }},
		{name: "wrong protected build", expected: FailureBindingV2, mutate: func(_ *testing.T, f *handoffFixtureV2) {
			f.authority.ExpectedVerifierBuildSHA256 = shaHexV2([]byte("wrong-build"))
		}},
		{name: "wrong protected floor", expected: FailureBindingV2, mutate: func(_ *testing.T, f *handoffFixtureV2) {
			f.authority.ExpectedFloorSHA256 = shaHexV2([]byte("wrong-floor"))
		}},
		{name: "changed composed receipt", expected: FailureBindingV2, mutate: func(_ *testing.T, f *handoffFixtureV2) { f.evidence.ComposedReceipt = `{"changed":true}` }},
		{name: "invalid signature", expected: FailureSignatureV2, mutate: corruptAttestationSignatureV2},
		{name: "self-consistent forged carried receipt", expected: FailureBindingV2, mutate: forgeCarriedReceiptV2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newHandoffFixtureV2(t)
			test.mutate(t, &fixture)
			_, err := VerifyHandoffV2(fixture.evidence, fixture.authority, fixture.now)
			if ClassOfV2(err) != test.expected {
				t.Fatalf("got %#v (%s), want %s", err, ClassOfV2(err), test.expected)
			}
		})
	}
	if ClassOfV2(errors.New("plain")) != FailureInternalV2 {
		t.Fatal("plain error classification changed")
	}
}

func TestVerifyHandoffV2StrictValidityMargin(t *testing.T) {
	fixture := newHandoffFixtureV2(t)
	if _, err := VerifyHandoffV2(fixture.evidence, fixture.authority, fixture.now.Add(90*time.Second)); ClassOfV2(err) != FailureTimeV2 {
		t.Fatalf("exact margin got %#v", err)
	}
	if _, err := VerifyHandoffV2(fixture.evidence, fixture.authority, fixture.now.Add(90*time.Second-time.Microsecond)); err != nil {
		t.Fatalf("one microsecond beyond margin rejected: %v", err)
	}
}

func corruptAttestationSignatureV2(t *testing.T, fixture *handoffFixtureV2) {
	t.Helper()
	attestation, err := finalityhandoff.ParseCanonicalAttestationV1([]byte(fixture.evidence.Attestation))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(attestation.Signature)
	if err != nil || len(signature) == 0 {
		t.Fatal("invalid fixture signature")
	}
	signature[0] ^= 1
	attestation.Signature = base64.RawURLEncoding.EncodeToString(signature)
	attestationRaw, err := finalityhandoff.CanonicalAttestationV1(attestation)
	if err != nil {
		t.Fatal(err)
	}
	fixture.evidence.Attestation = string(attestationRaw)
}

func forgeCarriedReceiptV2(t *testing.T, fixture *handoffFixtureV2) {
	t.Helper()
	receipt, err := finalityhandoff.ParseCanonicalReceiptV1([]byte(fixture.evidence.Receipt))
	if err != nil {
		t.Fatal(err)
	}
	receipt.VerifierID = "verifier.forged"
	receipt.ReceiptSHA256 = ""
	payload, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	digestInput := append(append([]byte(finalityhandoff.ReceiptDomainV1), 0), payload...)
	receipt.ReceiptSHA256 = shaHexV2(digestInput)
	receiptRaw, err := finalityhandoff.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	fixture.evidence.Receipt = string(receiptRaw)
}
