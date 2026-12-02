//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

func TestAnchoredV5CLICommitAndFinalize(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	v3 := operatorState("commit-bundle")
	state := finalitytrustfloor.StateV5{Schema: finalitytrustfloor.SchemaV5, RootSHA256: v3.RootSHA256, EmergencyRootSHA256: v3.EmergencyRootSHA256, MinimumBundleSequence: 7, CurrentBundleSHA256: v3.CurrentBundleSHA256, CurrentRotationSHA256: v3.CurrentRotationSHA256, CurrentRevocationSHA256: v3.CurrentRevocationSHA256, RevokedTargets: []finalitytrustfloor.RevokedTargetV3{}, ConsumedHandoffs: []finalitytrustfloor.ConsumedHandoffV4{}, AnchorEpoch: 1, AnchorCheckpointSHA256: digest("placeholder"), PendingPrepareSHA256: strings.Repeat("0", 64)}
	anchorTrust, anchorPin, anchorKeys := operatorAnchorTrust(now)
	projection, _ := finalitytrustfloor.AnchorFloorSHA256V5(state)
	checkpoint := finalityflooranchor.CheckpointV1{Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", Epoch: 1, FloorSHA256: projection, PreviousCheckpointSHA256: strings.Repeat("0", 64), PrepareSHA256: strings.Repeat("0", 64), IssuedAt: operatorTime(now.Add(-time.Minute)), ExpiresAt: operatorTime(now.Add(30 * time.Minute))}
	signOperatorCheckpoint(&checkpoint, anchorKeys)
	checkpointRaw, _ := json.Marshal(checkpoint)
	state.AnchorCheckpointSHA256 = finalityflooranchor.SHA256(checkpointRaw)
	floorRaw, _ := finalitytrustfloor.CanonicalStateV5(state)
	opRaw := operatorReceipt("commit-bundle", v3, now)
	handoffTrust, challengeRaw, attestationRaw, build := operatorHandoff(t, floorRaw, opRaw, now)
	handoffPin := shaHex(handoffTrust)
	handoffReceipt, err := finalityhandoff.Verify(handoffTrust, handoffPin, challengeRaw, attestationRaw, opRaw, "commit-bundle", build, now)
	if err != nil {
		t.Fatal(err)
	}
	handoffRaw, _ := finalityhandoff.CanonicalReceiptV1(handoffReceipt)
	predicted := state
	predicted.MinimumBundleSequence = 8
	predicted.CurrentBundleSHA256 = digest("bundle-8")
	predicted.AnchorEpoch = 2
	predicted.ConsumedHandoffs = []finalitytrustfloor.ConsumedHandoffV4{{ChallengeSHA256: handoffReceipt.ChallengeSHA256, ExpiresAt: handoffReceipt.ValidUntil}}
	nextProjection, _ := finalitytrustfloor.AnchorFloorSHA256V5(predicted)
	prepare := finalityflooranchor.PrepareV1{Schema: finalityflooranchor.PrepareSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", CurrentCheckpointSHA256: finalityflooranchor.SHA256(checkpointRaw), CurrentEpoch: 1, CurrentFloorSHA256: projection, NextEpoch: 2, NextFloorSHA256: nextProjection, HandoffReceiptSHA256: finalityflooranchor.SHA256(handoffRaw), Operation: "commit-bundle", Nonce: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), IssuedAt: operatorTime(now.Add(-30 * time.Second)), ExpiresAt: operatorTime(now.Add(2 * time.Minute))}
	signOperatorPrepare(&prepare, anchorKeys)
	prepareRaw, _ := json.Marshal(prepare)
	paths := map[string]string{}
	write := func(name string, raw []byte) string {
		path := writeOperatorFile(t, directory, name, raw)
		paths[name] = path
		return path
	}
	floorPath := write("floor.json", floorRaw)
	expectedPath := write("expected.json", floorRaw)
	receiptPath := write("receipt.json", opRaw)
	handoffTrustPath := write("handoff-trust.json", handoffTrust)
	anchorTrustPath := write("anchor-trust.json", anchorTrust)
	challengePath := write("challenge.json", challengeRaw)
	attestationPath := write("attestation.json", attestationRaw)
	checkpointPath := write("checkpoint.json", checkpointRaw)
	preparePath := write("prepare.json", prepareRaw)
	expectedHandoffPath := write("expected-handoff.json", handoffRaw)
	policy := operatorPolicyV2{Schema: "w2cpay.finality-floor-operator-policy.v2", HandoffTrustStorePath: handoffTrustPath, HandoffTrustStoreSHA256: handoffPin, VerifierBuildSHA256: build, AnchorTrustStorePath: anchorTrustPath, AnchorTrustStoreSHA256: anchorPin}
	policyRaw, _ := json.Marshal(policy)
	policyPath := write("policy.json", policyRaw)
	uid := strconv.Itoa(os.Getuid())
	var stdout, stderr bytes.Buffer
	if exit := invokeReleaseOrInProcess([]string{"snapshot-v5", "--floor", floorPath, "--uid", uid}, &stdout, &stderr); exit != 0 {
		t.Fatalf("snapshot=%d %s", exit, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	args := []string{"commit-v5-bundle", "--floor", floorPath, "--uid", uid, "--expected-floor", expectedPath, "--receipt", receiptPath, "--policy", policyPath, "--challenge", challengePath, "--attestation", attestationPath, "--current-checkpoint", checkpointPath, "--prepare", preparePath}
	if exit := invokeReleaseOrInProcess(args, &stdout, &stderr); exit != 0 {
		t.Fatalf("commit=%d %s", exit, stderr.String())
	}
	var output anchoredCommitOutputV1
	if err = json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &output); err != nil || output.State.AnchorEpoch != 2 || output.State.PendingPrepareSHA256 != finalityflooranchor.SHA256(prepareRaw) {
		t.Fatalf("output=%#v %v", output, err)
	}
	derivedHandoffRaw, err := finalityhandoff.CanonicalReceiptV1(output.HandoffReceipt)
	if err != nil || !bytes.Equal(derivedHandoffRaw, handoffRaw) {
		t.Fatalf("derived handoff mismatch: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	recoverCommit := []string{"commit-v5-bundle-or-recover", "--floor", floorPath, "--uid", uid, "--expected-floor", expectedPath, "--expected-handoff-receipt", expectedHandoffPath, "--receipt", receiptPath, "--policy", policyPath, "--challenge", challengePath, "--attestation", attestationPath, "--current-checkpoint", checkpointPath, "--prepare", preparePath}
	if exit := invokeReleaseOrInProcess(recoverCommit, &stdout, &stderr); exit != 0 {
		t.Fatalf("recover commit=%d %s", exit, stderr.String())
	}
	var recovered anchoredCommitOutputV1
	if err = json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &recovered); err != nil {
		t.Fatalf("recovered=%#v err=%v", recovered, err)
	}
	recoveredPendingRaw, _ := finalitytrustfloor.CanonicalStateV5(recovered.State)
	if !bytes.Equal(recoveredPendingRaw, pendingStateRaw(output.State)) {
		t.Fatalf("recovered state differs")
	}
	missingExpectedHandoff := append([]string(nil), recoverCommit[:7]...)
	missingExpectedHandoff = append(missingExpectedHandoff, recoverCommit[9:]...)
	stdout.Reset()
	stderr.Reset()
	if exit := invokeReleaseOrInProcess(missingExpectedHandoff, &stdout, &stderr); exit != 108 {
		t.Fatalf("missing expected handoff exit=%d stderr=%s", exit, stderr.String())
	}
	noncanonicalHandoffPath := write("expected-handoff-noncanonical.json", append(append([]byte(nil), handoffRaw...), '\n'))
	badExpectedHandoff := append([]string(nil), recoverCommit...)
	badExpectedHandoff[8] = noncanonicalHandoffPath
	stdout.Reset()
	stderr.Reset()
	if exit := invokeReleaseOrInProcess(badExpectedHandoff, &stdout, &stderr); exit == 0 {
		t.Fatal("noncanonical expected handoff accepted")
	}
	selfHashPath := write("expected-handoff-self-hash.txt", []byte(handoffReceipt.ReceiptSHA256))
	badExpectedHandoff[8] = selfHashPath
	stdout.Reset()
	stderr.Reset()
	if exit := invokeReleaseOrInProcess(badExpectedHandoff, &stdout, &stderr); exit == 0 {
		t.Fatal("receipt self hash accepted as expected artifact")
	}
	pendingRaw, _ := finalitytrustfloor.CanonicalStateV5(output.State)
	pendingPath := write("pending.json", pendingRaw)
	nextCheckpoint := finalityflooranchor.CheckpointV1{Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", Epoch: 2, FloorSHA256: nextProjection, PreviousCheckpointSHA256: finalityflooranchor.SHA256(checkpointRaw), PrepareSHA256: finalityflooranchor.SHA256(prepareRaw), IssuedAt: operatorTime(now.Add(-10 * time.Second)), ExpiresAt: operatorTime(now.Add(30 * time.Minute))}
	signOperatorCheckpoint(&nextCheckpoint, anchorKeys)
	nextRaw, _ := json.Marshal(nextCheckpoint)
	nextPath := write("next-checkpoint.json", nextRaw)
	stdout.Reset()
	stderr.Reset()
	finalize := []string{"finalize-v5", "--floor", floorPath, "--uid", uid, "--expected-floor", pendingPath, "--policy", policyPath, "--previous-checkpoint", checkpointPath, "--prepare", preparePath, "--next-checkpoint", nextPath}
	if exit := invokeReleaseOrInProcess(finalize, &stdout, &stderr); exit != 0 {
		t.Fatalf("finalize=%d %s", exit, stderr.String())
	}
	finalState, err := finalitytrustfloor.ParseCanonicalStateV5(bytes.TrimSpace(stdout.Bytes()))
	if err != nil || finalState.PendingPrepareSHA256 != strings.Repeat("0", 64) {
		t.Fatalf("final=%#v %v", finalState, err)
	}
	stdout.Reset()
	stderr.Reset()
	finalizeRecover := append([]string(nil), finalize...)
	finalizeRecover[0] = "finalize-v5-or-recover"
	if exit := invokeReleaseOrInProcess(finalizeRecover, &stdout, &stderr); exit != 0 {
		t.Fatalf("recover finalize=%d %s", exit, stderr.String())
	}
	recoveredFinal, err := finalitytrustfloor.ParseCanonicalStateV5(bytes.TrimSpace(stdout.Bytes()))
	recoveredFinalRaw, _ := finalitytrustfloor.CanonicalStateV5(recoveredFinal)
	finalStateRaw, _ := finalitytrustfloor.CanonicalStateV5(finalState)
	if err != nil || !bytes.Equal(recoveredFinalRaw, finalStateRaw) {
		t.Fatalf("recovered final=%#v err=%v", recoveredFinal, err)
	}
}

func pendingStateRaw(state finalitytrustfloor.StateV5) []byte {
	raw, _ := finalitytrustfloor.CanonicalStateV5(state)
	return raw
}

func invokeReleaseOrInProcess(args []string, stdout, stderr *bytes.Buffer) int {
	path := os.Getenv("W2CPAY_RELEASE_FLOOR_OPERATOR")
	if path == "" {
		return realMain(args, stdout, stderr, dependencies{time.Now})
	}
	command := exec.Command(path, args...)
	command.Stdout = stdout
	command.Stderr = stderr
	err := command.Run()
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	return 255
}

func TestOperatorPolicyV2AndAnchorFailureMapping(t *testing.T) {
	if _, err := parseOperatorPolicyV2([]byte(`{}`)); err == nil {
		t.Fatal("empty policy accepted")
	}
	valid := operatorPolicyV2{Schema: "w2cpay.finality-floor-operator-policy.v2", HandoffTrustStorePath: "/protected/handoff", HandoffTrustStoreSHA256: digest("handoff"), VerifierBuildSHA256: digest("build"), AnchorTrustStorePath: "/protected/anchor", AnchorTrustStoreSHA256: digest("anchor")}
	raw, _ := json.Marshal(valid)
	if _, err := parseOperatorPolicyV2(raw); err != nil {
		t.Fatal(err)
	}
	for _, class := range []finalityflooranchor.FailureClass{finalityflooranchor.FailureTrust, finalityflooranchor.FailureCanonical, finalityflooranchor.FailureThreshold, finalityflooranchor.FailureTime, finalityflooranchor.FailureRollback, finalityflooranchor.FailureBinding, finalityflooranchor.FailureTransition, finalityflooranchor.FailureInternal} {
		var stderr bytes.Buffer
		if got := emitError(&stderr, &finalityflooranchor.Failure{Class: class}); got != class.ExitCode() {
			t.Fatalf("%s=%d", class, got)
		}
	}
}

func operatorAnchorTrust(now time.Time) ([]byte, string, []ed25519.PrivateKey) {
	keys := make([]ed25519.PrivateKey, 2)
	entries := make([]finalityflooranchor.WitnessKeyV1, 2)
	for i, name := range []string{"a", "b"} {
		seed := sha256.Sum256([]byte("operator-anchor-" + name))
		keys[i] = ed25519.NewKeyFromSeed(seed[:])
		entries[i] = finalityflooranchor.WitnessKeyV1{KeyID: "key." + name, OperatorID: "operator." + name, TrustRootID: "trust." + name, Algorithm: finalityflooranchor.AlgorithmV1, PublicKey: base64.RawURLEncoding.EncodeToString(keys[i].Public().(ed25519.PublicKey)), NotBefore: operatorTime(now.Add(-time.Hour)), ExpiresAt: operatorTime(now.Add(time.Hour))}
	}
	trust := finalityflooranchor.TrustV1{Schema: finalityflooranchor.TrustSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", Sequence: 1, Threshold: 2, IssuedAt: operatorTime(now.Add(-2 * time.Hour)), NotBefore: operatorTime(now.Add(-time.Hour)), ExpiresAt: operatorTime(now.Add(time.Hour)), Keys: entries}
	raw, _ := json.Marshal(trust)
	return raw, finalityflooranchor.SHA256(raw), keys
}
func signOperatorCheckpoint(v *finalityflooranchor.CheckpointV1, keys []ed25519.PrivateKey) {
	copyValue := *v
	copyValue.Signatures = []finalityflooranchor.SignatureV1{}
	raw, _ := json.Marshal(copyValue)
	v.Signatures = operatorAnchorSign(keys, append(append([]byte(finalityflooranchor.CheckpointDomainV1), 0), raw...))
}
func signOperatorPrepare(v *finalityflooranchor.PrepareV1, keys []ed25519.PrivateKey) {
	copyValue := *v
	copyValue.Signatures = []finalityflooranchor.SignatureV1{}
	raw, _ := json.Marshal(copyValue)
	v.Signatures = operatorAnchorSign(keys, append(append([]byte(finalityflooranchor.PrepareDomainV1), 0), raw...))
}
func operatorAnchorSign(keys []ed25519.PrivateKey, message []byte) []finalityflooranchor.SignatureV1 {
	out := make([]finalityflooranchor.SignatureV1, len(keys))
	for i, key := range keys {
		out[i] = finalityflooranchor.SignatureV1{KeyID: "key." + string(rune('a'+i)), Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, message))}
	}
	return out
}
