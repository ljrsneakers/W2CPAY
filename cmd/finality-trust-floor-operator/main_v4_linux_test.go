//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

func TestAuthenticatedV4CLIAndProtectedPolicy(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	v3 := operatorState("commit-bundle")
	state := finalitytrustfloor.StateV4{Schema: finalitytrustfloor.SchemaV4, RootSHA256: v3.RootSHA256, EmergencyRootSHA256: v3.EmergencyRootSHA256,
		MinimumBundleSequence: v3.MinimumBundleSequence, CurrentBundleSHA256: v3.CurrentBundleSHA256, RotationSequence: v3.RotationSequence,
		CurrentRotationSHA256: v3.CurrentRotationSHA256, RevocationSequence: v3.RevocationSequence, CurrentRevocationSHA256: v3.CurrentRevocationSHA256,
		RevokedTargets: []finalitytrustfloor.RevokedTargetV3{}, ConsumedHandoffs: []finalitytrustfloor.ConsumedHandoffV4{}}
	floorRaw, err := finalitytrustfloor.CanonicalStateV4(state)
	if err != nil {
		t.Fatal(err)
	}
	floorPath := writeOperatorFile(t, directory, "floor-v4.json", floorRaw)
	expectedPath := writeOperatorFile(t, directory, "expected-v4.json", floorRaw)
	receiptRaw := operatorReceipt("commit-bundle", v3, now)
	receiptPath := writeOperatorFile(t, directory, "operation-receipt.json", receiptRaw)
	trustRaw, challengeRaw, attestationRaw, build := operatorHandoff(t, floorRaw, receiptRaw, now)
	trustPath := writeOperatorFile(t, directory, "handoff-trust.json", trustRaw)
	challengePath := writeOperatorFile(t, directory, "challenge.json", challengeRaw)
	attestationPath := writeOperatorFile(t, directory, "attestation.json", attestationRaw)
	policyRaw, _ := json.Marshal(operatorPolicyV1{Schema: "w2cpay.finality-floor-operator-policy.v1", TrustStorePath: trustPath, TrustStoreSHA256: shaHex(trustRaw), VerifierBuildSHA256: build})
	policyPath := writeOperatorFile(t, directory, "policy.json", policyRaw)
	uid := strconv.Itoa(os.Getuid())

	var stdout, stderr bytes.Buffer
	if exit := realMain([]string{"snapshot-v4", "--floor", floorPath, "--uid", uid}, &stdout, &stderr, dependencies{time.Now}); exit != 0 || !bytes.Equal(bytes.TrimSpace(stdout.Bytes()), floorRaw) {
		t.Fatalf("snapshot exit=%d stderr=%s", exit, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	args := []string{"commit-v4-bundle", "--floor", floorPath, "--uid", uid, "--expected-floor", expectedPath, "--receipt", receiptPath, "--policy", policyPath, "--challenge", challengePath, "--attestation", attestationPath}
	if exit := realMain(args, &stdout, &stderr, dependencies{time.Now}); exit != 0 {
		t.Fatalf("commit exit=%d stderr=%s", exit, stderr.String())
	}
	var output authenticatedCommitOutputV1
	if err = json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &output); err != nil || output.Schema != "w2cpay.finality-floor-operator-authenticated-output.v1" || output.State.MinimumBundleSequence != 8 || len(output.State.ConsumedHandoffs) != 1 || output.HandoffReceipt.Operation != "commit-bundle" {
		t.Fatalf("output=%#v err=%v", output, err)
	}
	canonicalOutput, err := json.Marshal(output)
	if err != nil || !bytes.Equal(canonicalOutput, bytes.TrimSpace(stdout.Bytes())) {
		t.Fatalf("output is not canonical: err=%v output=%q", err, stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if exit := realMain(args, &stdout, &stderr, dependencies{time.Now}); exit != 109 {
		t.Fatalf("replay/stale exit=%d stderr=%s", exit, stderr.String())
	}
}

func TestOperatorPolicyRejectsFlagsAndNonCanonicalInput(t *testing.T) {
	if _, err := parseOperatorPolicy([]byte(`{"schema":"w2cpay.finality-floor-operator-policy.v1","trust_store_path":"relative","trust_store_sha256":"x","verifier_build_sha256":"x"}`)); err == nil {
		t.Fatal("invalid policy accepted")
	}
	valid := operatorPolicyV1{Schema: "w2cpay.finality-floor-operator-policy.v1", TrustStorePath: "/protected/trust.json", TrustStoreSHA256: digest("trust"), VerifierBuildSHA256: digest("build")}
	raw, _ := json.Marshal(valid)
	if _, err := parseOperatorPolicy(append(raw, '\n')); err == nil {
		t.Fatal("noncanonical policy accepted")
	}
	var stdout, stderr bytes.Buffer
	exit := realMain([]string{"commit-v4-bundle", "--floor", "x", "--uid", "1", "--expected-floor", "x", "--receipt", "x", "--policy", "x", "--challenge", "x", "--attestation", "x", "--trust-pin", digest("attacker")}, &stdout, &stderr, dependencies{time.Now})
	if exit != 108 {
		t.Fatalf("unapproved pin flag exit=%d", exit)
	}
	for _, class := range []finalityhandoff.FailureClass{finalityhandoff.FailureTrust, finalityhandoff.FailureChallenge, finalityhandoff.FailureAttestation, finalityhandoff.FailureSignature, finalityhandoff.FailureTime, finalityhandoff.FailureBinding, finalityhandoff.FailureInternal} {
		stderr.Reset()
		if got := emitError(&stderr, &finalityhandoff.Failure{Class: class}); got != class.ExitCode() {
			t.Fatalf("handoff %s=%d", class, got)
		}
	}
}

func operatorHandoff(t *testing.T, floorRaw, receiptRaw []byte, now time.Time) ([]byte, []byte, []byte, string) {
	t.Helper()
	seed := sha256.Sum256([]byte("operator handoff key"))
	private := ed25519.NewKeyFromSeed(seed[:])
	build := digest("build")
	trust := finalityhandoff.TrustStoreV1{Schema: finalityhandoff.TrustStoreSchemaV1, VerificationPolicyVersion: 1, Sequence: 1,
		IssuedAt: operatorTime(now.Add(-2 * time.Hour)), NotBefore: operatorTime(now.Add(-time.Hour)), ExpiresAt: operatorTime(now.Add(time.Hour)),
		Keys: []finalityhandoff.VerifierKeyV1{{KeyID: "key.verifier", VerifierID: "verifier.primary", TrustRootID: "root.verifier", Algorithm: finalityhandoff.AlgorithmV1,
			PublicKey: base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey)), AllowedBuildSHA256: []string{build}, AllowedOperations: []string{"commit-bundle"},
			NotBefore: operatorTime(now.Add(-time.Hour)), ExpiresAt: operatorTime(now.Add(time.Hour))}}}
	trustRaw, _ := json.Marshal(trust)
	challenge := finalityhandoff.ChallengeV1{Schema: finalityhandoff.ChallengeSchemaV1, VerificationPolicyVersion: 1, ChallengeID: "challenge.operator",
		Nonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), Operation: "commit-bundle", ExpectedFloorSHA256: shaHex(floorRaw),
		IssuedAt: operatorTime(now.Add(-time.Minute)), ExpiresAt: operatorTime(now.Add(3 * time.Minute))}
	challengeRaw, _ := json.Marshal(challenge)
	attestation := finalityhandoff.AttestationV1{Schema: finalityhandoff.AttestationSchemaV1, VerificationPolicyVersion: 1, ChallengeSHA256: shaHex(challengeRaw),
		ReceiptFileSHA256: shaHex(receiptRaw), Operation: "commit-bundle", ExpectedFloorSHA256: challenge.ExpectedFloorSHA256, VerifierBuildSHA256: build,
		VerifierID: "verifier.primary", TrustRootID: "root.verifier", KeyID: "key.verifier", Algorithm: finalityhandoff.AlgorithmV1,
		SignedAt: operatorTime(now.Add(-30 * time.Second)), ExpiresAt: operatorTime(now.Add(2 * time.Minute))}
	unsigned, _ := json.Marshal(attestation)
	message := append(append([]byte(finalityhandoff.SignatureDomainV1), 0), unsigned...)
	attestation.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, message))
	attestationRaw, _ := json.Marshal(attestation)
	return trustRaw, challengeRaw, attestationRaw, build
}
