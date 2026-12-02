package finalityhandoff

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

type fixture struct {
	now            time.Time
	privateKey     ed25519.PrivateKey
	trust          TrustStoreV1
	trustRaw       []byte
	trustPin       string
	challenge      ChallengeV1
	challengeRaw   []byte
	attestation    AttestationV1
	attestationRaw []byte
	receiptRaw     []byte
	build          string
}

func digest(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func timestamp(value time.Time) string { return value.UTC().Format("2006-01-02T15:04:05.000000Z") }

func newFixture(t *testing.T) fixture {
	t.Helper()
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	seed := sha256.Sum256([]byte("deterministic finality handoff test key"))
	privateKey := ed25519.NewKeyFromSeed(seed[:])
	build := digest("verifier build")
	trust := TrustStoreV1{
		Schema: TrustStoreSchemaV1, VerificationPolicyVersion: 1, Sequence: 7,
		IssuedAt: timestamp(now.Add(-2 * time.Hour)), NotBefore: timestamp(now.Add(-time.Hour)), ExpiresAt: timestamp(now.Add(time.Hour)),
		Keys: []VerifierKeyV1{{KeyID: "key.primary", VerifierID: "verifier.primary", TrustRootID: "root.primary", Algorithm: AlgorithmV1,
			PublicKey:          base64.RawURLEncoding.EncodeToString(privateKey.Public().(ed25519.PublicKey)),
			AllowedBuildSHA256: []string{build}, AllowedOperations: []string{"commit-bundle", "commit-recovery"},
			NotBefore: timestamp(now.Add(-time.Hour)), ExpiresAt: timestamp(now.Add(time.Hour))}},
	}
	trustRaw, _ := json.Marshal(trust)
	challenge := ChallengeV1{Schema: ChallengeSchemaV1, VerificationPolicyVersion: 1, ChallengeID: "challenge.primary",
		Nonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), Operation: "commit-bundle", ExpectedFloorSHA256: digest("floor"),
		IssuedAt: timestamp(now.Add(-time.Minute)), ExpiresAt: timestamp(now.Add(3 * time.Minute))}
	challengeRaw, _ := json.Marshal(challenge)
	receiptRaw := []byte(`{"receipt":"candidate"}`)
	attestation := AttestationV1{Schema: AttestationSchemaV1, VerificationPolicyVersion: 1,
		ChallengeSHA256: shaHex(challengeRaw), ReceiptFileSHA256: shaHex(receiptRaw), Operation: challenge.Operation,
		ExpectedFloorSHA256: challenge.ExpectedFloorSHA256, VerifierBuildSHA256: build, VerifierID: "verifier.primary",
		TrustRootID: "root.primary", KeyID: "key.primary", Algorithm: AlgorithmV1,
		SignedAt: timestamp(now.Add(-30 * time.Second)), ExpiresAt: timestamp(now.Add(2 * time.Minute))}
	signAttestation(t, &attestation, privateKey)
	attestationRaw, _ := json.Marshal(attestation)
	return fixture{now: now, privateKey: privateKey, trust: trust, trustRaw: trustRaw, trustPin: shaHex(trustRaw), challenge: challenge,
		challengeRaw: challengeRaw, attestation: attestation, attestationRaw: attestationRaw, receiptRaw: receiptRaw, build: build}
}

func signAttestation(t *testing.T, value *AttestationV1, key ed25519.PrivateKey) {
	t.Helper()
	message, err := signaturePreimage(*value)
	if err != nil {
		t.Fatal(err)
	}
	value.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, message))
}

func expectClass(t *testing.T, expected FailureClass, err error) {
	t.Helper()
	if err == nil || ClassOf(err) != expected {
		t.Fatalf("expected %s, got %v (%s)", expected, err, ClassOf(err))
	}
}

func TestVerifyAndReceiptRoundTrip(t *testing.T) {
	f := newFixture(t)
	receipt, err := Verify(f.trustRaw, f.trustPin, f.challengeRaw, f.attestationRaw, f.receiptRaw, "commit-bundle", f.build, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.ReceiptFileSHA256 != shaHex(f.receiptRaw) || receipt.ExpectedFloorSHA256 != f.challenge.ExpectedFloorSHA256 {
		t.Fatal("binding lost")
	}
	raw, err := CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCanonicalReceiptV1(raw)
	if err != nil || parsed != receipt {
		t.Fatalf("receipt round trip: %v", err)
	}
	parsed.ReceiptSHA256 = digest("tampered")
	if _, err = CanonicalReceiptV1(parsed); ClassOf(err) != FailureInternal {
		t.Fatalf("expected internal receipt rejection: %v", err)
	}
}

func TestVerifyOversizedRawFailureClasses(t *testing.T) {
	f := newFixture(t)
	oversized := bytes.Repeat([]byte{'x'}, maximumDocument+1)
	tests := []struct {
		name     string
		expected FailureClass
		verify   func() error
	}{
		{name: "trust", expected: FailureTrust, verify: func() error {
			_, err := Verify(oversized, f.trustPin, f.challengeRaw, f.attestationRaw, f.receiptRaw, "commit-bundle", f.build, f.now)
			return err
		}},
		{name: "challenge", expected: FailureChallenge, verify: func() error {
			_, err := Verify(f.trustRaw, f.trustPin, oversized, f.attestationRaw, f.receiptRaw, "commit-bundle", f.build, f.now)
			return err
		}},
		{name: "attestation", expected: FailureAttestation, verify: func() error {
			_, err := Verify(f.trustRaw, f.trustPin, f.challengeRaw, oversized, f.receiptRaw, "commit-bundle", f.build, f.now)
			return err
		}},
		{name: "operation receipt", expected: FailureBinding, verify: func() error {
			_, err := Verify(f.trustRaw, f.trustPin, f.challengeRaw, f.attestationRaw, oversized, "commit-bundle", f.build, f.now)
			return err
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			expectClass(t, test.expected, test.verify())
		})
	}

	receipt, err := Verify(f.trustRaw, f.trustPin, f.challengeRaw, f.attestationRaw, f.receiptRaw, "commit-bundle", f.build, f.now)
	if err != nil {
		t.Fatal(err)
	}
	receiptRaw, err := CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		trust   []byte
		receipt []byte
	}{
		{name: "receipt trust store", trust: oversized, receipt: receiptRaw},
		{name: "derived receipt", trust: f.trustRaw, receipt: oversized},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, verifyErr := VerifyReceiptTrustV1(test.trust, f.trustPin, test.receipt, f.now)
			expectClass(t, FailureTrust, verifyErr)
		})
	}
}

func TestVerifyReceiptDigestsBindInvocationSnapshot(t *testing.T) {
	f := newFixture(t)
	trustSnapshot := bytes.Clone(f.trustRaw)
	challengeSnapshot := bytes.Clone(f.challengeRaw)
	attestationSnapshot := bytes.Clone(f.attestationRaw)
	receiptFileSnapshot := bytes.Clone(f.receiptRaw)

	receipt, err := Verify(f.trustRaw, f.trustPin, f.challengeRaw, f.attestationRaw, f.receiptRaw, "commit-bundle", f.build, f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.trustRaw[0] ^= 0xff
	f.challengeRaw[0] ^= 0xff
	f.attestationRaw[0] ^= 0xff
	f.receiptRaw[0] ^= 0xff

	if receipt.TrustStoreSHA256 != shaHex(trustSnapshot) ||
		receipt.ChallengeSHA256 != shaHex(challengeSnapshot) ||
		receipt.AttestationSHA256 != shaHex(attestationSnapshot) ||
		receipt.ReceiptFileSHA256 != shaHex(receiptFileSnapshot) {
		t.Fatalf("receipt digests do not bind the invocation snapshot: %#v", receipt)
	}
	if receipt.TrustStoreSHA256 == shaHex(f.trustRaw) ||
		receipt.ChallengeSHA256 == shaHex(f.challengeRaw) ||
		receipt.AttestationSHA256 == shaHex(f.attestationRaw) ||
		receipt.ReceiptFileSHA256 == shaHex(f.receiptRaw) {
		t.Fatal("receipt digest followed a caller buffer mutation")
	}
	if _, err = CanonicalReceiptV1(receipt); err != nil {
		t.Fatalf("snapshot-bound receipt lost its valid self digest: %v", err)
	}
}

func TestVerifyReceiptTrustV1ValidityRelationship(t *testing.T) {
	tests := []struct {
		name     string
		mutate   func(*TrustStoreV1, ReceiptV1)
		accepted bool
	}{
		{name: "receipt after selected key", mutate: func(trust *TrustStoreV1, receipt ReceiptV1) {
			receiptUntil, _ := parseTime(receipt.ValidUntil)
			trust.Keys[0].ExpiresAt = timestamp(receiptUntil.Add(-75 * time.Second))
		}},
		{name: "receipt after trust store", mutate: func(trust *TrustStoreV1, receipt ReceiptV1) {
			receiptUntil, _ := parseTime(receipt.ValidUntil)
			until := timestamp(receiptUntil.Add(-75 * time.Second))
			trust.ExpiresAt = until
			trust.Keys[0].ExpiresAt = until
		}},
		{name: "receipt exactly at selected key", accepted: true, mutate: func(trust *TrustStoreV1, receipt ReceiptV1) {
			trust.Keys[0].ExpiresAt = receipt.ValidUntil
		}},
		{name: "receipt exactly at trust store", accepted: true, mutate: func(trust *TrustStoreV1, receipt ReceiptV1) {
			trust.ExpiresAt = receipt.ValidUntil
			trust.Keys[0].ExpiresAt = receipt.ValidUntil
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newFixture(t)
			receipt, err := Verify(fixture.trustRaw, fixture.trustPin, fixture.challengeRaw,
				fixture.attestationRaw, fixture.receiptRaw, "commit-bundle", fixture.build, fixture.now)
			if err != nil {
				t.Fatal(err)
			}
			test.mutate(&fixture.trust, receipt)
			fixture.trustRaw, err = CanonicalTrustStoreV1(fixture.trust)
			if err != nil {
				t.Fatal(err)
			}
			fixture.trustPin = shaHex(fixture.trustRaw)
			receipt.TrustStoreSHA256 = fixture.trustPin
			receipt.ReceiptSHA256 = ""
			receipt.ReceiptSHA256, err = receiptDigest(receipt)
			if err != nil {
				t.Fatal(err)
			}
			receiptRaw, err := CanonicalReceiptV1(receipt)
			if err != nil {
				t.Fatal(err)
			}
			verified, verifyErr := VerifyReceiptTrustV1(fixture.trustRaw, fixture.trustPin, receiptRaw, fixture.now)
			if !test.accepted {
				expectClass(t, FailureTime, verifyErr)
				return
			}
			if verifyErr != nil || verified != receipt {
				t.Fatalf("exact validity boundary rejected: receipt=%#v err=%v", verified, verifyErr)
			}
		})
	}
}

func TestVerifyFailureClasses(t *testing.T) {
	f := newFixture(t)
	t.Run("trust pin", func(t *testing.T) {
		_, err := Verify(f.trustRaw, digest("wrong"), f.challengeRaw, f.attestationRaw, f.receiptRaw, "commit-bundle", f.build, f.now)
		expectClass(t, FailureTrust, err)
	})
	t.Run("challenge duplicate", func(t *testing.T) {
		raw := append(append([]byte(nil), f.challengeRaw[:len(f.challengeRaw)-1]...), []byte(`,"nonce":"x"}`)...)
		_, err := Verify(f.trustRaw, f.trustPin, raw, f.attestationRaw, f.receiptRaw, "commit-bundle", f.build, f.now)
		expectClass(t, FailureChallenge, err)
	})
	t.Run("attestation unknown", func(t *testing.T) {
		raw := append(append([]byte(nil), f.attestationRaw[:len(f.attestationRaw)-1]...), []byte(`,"unknown":1}`)...)
		_, err := Verify(f.trustRaw, f.trustPin, f.challengeRaw, raw, f.receiptRaw, "commit-bundle", f.build, f.now)
		expectClass(t, FailureAttestation, err)
	})
	t.Run("binding receipt", func(t *testing.T) {
		_, err := Verify(f.trustRaw, f.trustPin, f.challengeRaw, f.attestationRaw, []byte("different"), "commit-bundle", f.build, f.now)
		expectClass(t, FailureBinding, err)
	})
	t.Run("binding operation", func(t *testing.T) {
		_, err := Verify(f.trustRaw, f.trustPin, f.challengeRaw, f.attestationRaw, f.receiptRaw, "commit-recovery", f.build, f.now)
		expectClass(t, FailureBinding, err)
	})
	t.Run("binding build", func(t *testing.T) {
		_, err := Verify(f.trustRaw, f.trustPin, f.challengeRaw, f.attestationRaw, f.receiptRaw, "commit-bundle", digest("other build"), f.now)
		expectClass(t, FailureBinding, err)
	})
	t.Run("expired", func(t *testing.T) {
		_, err := Verify(f.trustRaw, f.trustPin, f.challengeRaw, f.attestationRaw, f.receiptRaw, "commit-bundle", f.build, f.now.Add(4*time.Minute))
		expectClass(t, FailureTime, err)
	})
	t.Run("signature", func(t *testing.T) {
		a := f.attestation
		a.Signature = strings.Repeat("A", 86)
		raw, _ := json.Marshal(a)
		_, err := Verify(f.trustRaw, f.trustPin, f.challengeRaw, raw, f.receiptRaw, "commit-bundle", f.build, f.now)
		expectClass(t, FailureSignature, err)
	})
	if got := FailureTrust.ExitCode(); got != 139 {
		t.Fatalf("trust exit %d", got)
	}
	if FailureChallenge.ExitCode() != 140 || FailureAttestation.ExitCode() != 141 || FailureSignature.ExitCode() != 142 || FailureTime.ExitCode() != 143 || FailureBinding.ExitCode() != 144 || FailureInternal.ExitCode() != 145 {
		t.Fatal("unstable exit code")
	}
	if ClassOf(errors.New("plain")) != FailureInternal {
		t.Fatal("plain error classification")
	}
}

func TestTrustAndAuthorizationFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*fixture)
	}{
		{"duplicate allowed build", func(f *fixture) { f.trust.Keys[0].AllowedBuildSHA256 = []string{f.build, f.build} }},
		{"duplicate operation", func(f *fixture) { f.trust.Keys[0].AllowedOperations = []string{"commit-bundle", "commit-bundle"} }},
		{"revoked key", func(f *fixture) { f.trust.Keys[0].RevocationSequence = f.trust.Sequence }},
		{"wrong identity", func(f *fixture) {
			f.attestation.VerifierID = "verifier.other"
			signAttestation(t, &f.attestation, f.privateKey)
		}},
		{"future signed at", func(f *fixture) {
			f.attestation.SignedAt = timestamp(f.now.Add(time.Second))
			f.attestation.ExpiresAt = timestamp(f.now.Add(time.Minute))
			signAttestation(t, &f.attestation, f.privateKey)
		}},
		{"signed before challenge", func(f *fixture) {
			f.attestation.SignedAt = timestamp(f.now.Add(-2 * time.Minute))
			f.attestation.ExpiresAt = timestamp(f.now.Add(time.Minute))
			signAttestation(t, &f.attestation, f.privateKey)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.mutate(&f)
			f.trustRaw, _ = json.Marshal(f.trust)
			f.trustPin = shaHex(f.trustRaw)
			f.attestationRaw, _ = json.Marshal(f.attestation)
			_, err := Verify(f.trustRaw, f.trustPin, f.challengeRaw, f.attestationRaw, f.receiptRaw, "commit-bundle", f.build, f.now)
			if strings.HasPrefix(tc.name, "duplicate") {
				expectClass(t, FailureTrust, err)
			} else if strings.Contains(tc.name, "signed") {
				expectClass(t, FailureTime, err)
			} else {
				expectClass(t, FailureSignature, err)
			}
		})
	}
}

func TestCanonicalAndShapeValidation(t *testing.T) {
	f := newFixture(t)
	if _, err := ParseCanonicalChallengeV1(append(f.challengeRaw, '\n')); ClassOf(err) != FailureChallenge {
		t.Fatal("accepted noncanonical challenge")
	}
	bad := f.challenge
	bad.Nonce = "AB"
	raw, _ := json.Marshal(bad)
	_, err := Verify(f.trustRaw, f.trustPin, raw, f.attestationRaw, f.receiptRaw, "commit-bundle", f.build, f.now)
	expectClass(t, FailureChallenge, err)
	bad = f.challenge
	bad.Nonce = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	raw, _ = json.Marshal(bad)
	_, err = Verify(f.trustRaw, f.trustPin, raw, f.attestationRaw, f.receiptRaw, "commit-bundle", f.build, f.now)
	expectClass(t, FailureChallenge, err)
	bad = f.challenge
	bad.ExpectedFloorSHA256 = strings.Repeat("0", 64)
	raw, _ = json.Marshal(bad)
	_, err = Verify(f.trustRaw, f.trustPin, raw, f.attestationRaw, f.receiptRaw, "commit-bundle", f.build, f.now)
	expectClass(t, FailureChallenge, err)
	if _, err = Verify(f.trustRaw, f.trustPin, f.challengeRaw, f.attestationRaw, f.receiptRaw, "commit-bundle", strings.Repeat("0", 64), f.now); ClassOf(err) != FailureBinding {
		t.Fatal("all-zero build accepted")
	}
	if _, err = Verify(f.trustRaw, f.trustPin, f.challengeRaw, f.attestationRaw, nil, "commit-bundle", f.build, f.now); ClassOf(err) != FailureBinding {
		t.Fatal("empty receipt accepted")
	}
}
