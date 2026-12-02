//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityv5fixture"
)

func TestV5InProcessFreshAndRecoverableTransitions(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, recoverable := range []bool{false, true} {
		name := "fresh"
		if recoverable {
			name = "recoverable"
		}
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			if err := os.Chmod(directory, 0o700); err != nil {
				t.Fatal(err)
			}
			fixture, err := finalityv5fixture.Build(directory, now)
			if err != nil {
				t.Fatal(err)
			}
			paths := materializeV5OperatorArtifacts(t, directory, fixture)
			uid := strconv.Itoa(os.Geteuid())

			var stdout, stderr bytes.Buffer
			if exit := realMain([]string{"snapshot-v5", "--floor", fixture.FloorPath, "--uid", uid}, &stdout, &stderr, dependencies{time.Now}); exit != 0 || !bytes.Equal(bytes.TrimSpace(stdout.Bytes()), fixture.FloorRaw) {
				t.Fatalf("snapshot exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
			}

			mode := "commit-v5-bundle"
			if recoverable {
				mode += "-or-recover"
			}
			commit := []string{mode, "--floor", fixture.FloorPath, "--uid", uid, "--expected-floor", paths["expected"], "--receipt", fixture.ReceiptPath, "--policy", fixture.PolicyPath, "--challenge", fixture.ChallengePath, "--attestation", fixture.AttestationPath, "--current-checkpoint", paths["current"], "--prepare", paths["prepare"]}
			if recoverable {
				commit = append(commit, "--expected-handoff-receipt", paths["handoff"])
			}
			stdout.Reset()
			stderr.Reset()
			if exit := realMain(commit, &stdout, &stderr, dependencies{time.Now}); exit != 0 {
				t.Fatalf("commit exit=%d stderr=%q", exit, stderr.String())
			}
			var committed anchoredCommitOutputV1
			if err = json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &committed); err != nil {
				t.Fatal(err)
			}
			canonicalOutput, err := json.Marshal(committed)
			if err != nil || !bytes.Equal(canonicalOutput, bytes.TrimSpace(stdout.Bytes())) {
				t.Fatalf("commit output is not canonical: err=%v output=%q", err, stdout.String())
			}
			if committed.Schema != "w2cpay.finality-floor-operator-anchored-output.v1" || committed.State.AnchorEpoch != 2 || committed.State.PendingPrepareSHA256 == strings.Repeat("0", 64) {
				t.Fatalf("unexpected commit output: %#v", committed)
			}
			if recoverable {
				stdout.Reset()
				stderr.Reset()
				if exit := realMain(commit, &stdout, &stderr, dependencies{time.Now}); exit != 0 {
					t.Fatalf("commit replay exit=%d stderr=%q", exit, stderr.String())
				}
				var replay anchoredCommitOutputV1
				if err = json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &replay); err != nil {
					t.Fatalf("decode commit replay: %v", err)
				}
				replayRaw, replayErr := finalitytrustfloor.CanonicalStateV5(replay.State)
				committedRaw, committedErr := finalitytrustfloor.CanonicalStateV5(committed.State)
				if replayErr != nil || committedErr != nil || !bytes.Equal(replayRaw, committedRaw) {
					t.Fatalf("commit replay mismatch: %#v replay_err=%v committed_err=%v", replay, replayErr, committedErr)
				}
			}

			pendingRaw, err := finalitytrustfloor.CanonicalStateV5(committed.State)
			if err != nil {
				t.Fatal(err)
			}
			pendingPath := writeOperatorFile(t, directory, "pending-floor.json", pendingRaw)
			finalizeMode := "finalize-v5"
			if recoverable {
				finalizeMode += "-or-recover"
			}
			finalize := []string{finalizeMode, "--floor", fixture.FloorPath, "--uid", uid, "--expected-floor", pendingPath, "--policy", fixture.PolicyPath, "--previous-checkpoint", paths["current"], "--prepare", paths["prepare"], "--next-checkpoint", paths["next"]}
			stdout.Reset()
			stderr.Reset()
			if exit := realMain(finalize, &stdout, &stderr, dependencies{time.Now}); exit != 0 {
				t.Fatalf("finalize exit=%d stderr=%q", exit, stderr.String())
			}
			finalizedRaw := bytes.TrimSpace(stdout.Bytes())
			finalized, err := finalitytrustfloor.ParseCanonicalStateV5(finalizedRaw)
			if err != nil || finalized.PendingPrepareSHA256 != strings.Repeat("0", 64) || finalized.AnchorCheckpointSHA256 == committed.State.AnchorCheckpointSHA256 {
				t.Fatalf("unexpected final state: %#v err=%v", finalized, err)
			}
			if recoverable {
				stdout.Reset()
				stderr.Reset()
				if exit := realMain(finalize, &stdout, &stderr, dependencies{time.Now}); exit != 0 || !bytes.Equal(bytes.TrimSpace(stdout.Bytes()), finalizedRaw) {
					t.Fatalf("finalize replay exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
				}
			}
		})
	}
}

func materializeV5OperatorArtifacts(t *testing.T, directory string, fixture finalityv5fixture.Fixture) map[string]string {
	t.Helper()
	return map[string]string{
		"expected": writeOperatorFile(t, directory, "expected-floor.json", fixture.FloorRaw),
		"current":  writeOperatorFile(t, directory, "current-checkpoint.json", fixture.CurrentCheckpointRaw),
		"prepare":  writeOperatorFile(t, directory, "prepare.json", fixture.PrepareRaw),
		"next":     writeOperatorFile(t, directory, "next-checkpoint.json", fixture.NextCheckpointRaw),
		"handoff":  writeOperatorFile(t, directory, "expected-handoff-receipt.json", fixture.HandoffReceiptRaw),
	}
}

func TestV5InProcessRejectsMismatchedPolicyPins(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	fixture, err := finalityv5fixture.Build(directory, now)
	if err != nil {
		t.Fatal(err)
	}
	paths := materializeV5OperatorArtifacts(t, directory, fixture)
	policyRaw, err := os.ReadFile(fixture.PolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	var policy operatorPolicyV2
	if err = json.Unmarshal(policyRaw, &policy); err != nil {
		t.Fatal(err)
	}
	base := []string{"commit-v5-bundle", "--floor", fixture.FloorPath, "--uid", strconv.Itoa(os.Geteuid()), "--expected-floor", paths["expected"], "--receipt", fixture.ReceiptPath, "--policy", "POLICY", "--challenge", fixture.ChallengePath, "--attestation", fixture.AttestationPath, "--current-checkpoint", paths["current"], "--prepare", paths["prepare"]}

	tests := []struct {
		name   string
		mutate func(*operatorPolicyV2)
		exit   int
		class  string
	}{
		{name: "anchor", mutate: func(value *operatorPolicyV2) { value.AnchorTrustStoreSHA256 = digest("wrong-anchor-pin") }, exit: finalityflooranchor.FailureTrust.ExitCode(), class: string(finalityflooranchor.FailureTrust)},
		{name: "handoff", mutate: func(value *operatorPolicyV2) { value.HandoffTrustStoreSHA256 = digest("wrong-handoff-pin") }, exit: finalityhandoff.FailureTrust.ExitCode(), class: string(finalityhandoff.FailureTrust)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mutated := policy
			test.mutate(&mutated)
			raw, marshalErr := json.Marshal(mutated)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			policyPath := writeOperatorFile(t, directory, "policy-"+test.name+".json", raw)
			args := append([]string(nil), base...)
			for i := range args {
				if args[i] == "POLICY" {
					args[i] = policyPath
				}
			}
			assertCLIClass(t, args, dependencies{time.Now}, test.exit, test.class)
		})
	}
}

func TestEveryModeRejectsMissingAndSurplusFlags(t *testing.T) {
	modes := map[string][]string{
		"snapshot":                        {"floor", "uid"},
		"snapshot-v4":                     {"floor", "uid"},
		"snapshot-v5":                     {"floor", "uid"},
		"commit-bundle":                   {"floor", "uid", "expected-floor", "expected-floor-sha256", "receipt"},
		"commit-rotation":                 {"floor", "uid", "expected-floor", "expected-floor-sha256", "receipt"},
		"commit-revocation":               {"floor", "uid", "expected-floor", "expected-floor-sha256", "receipt"},
		"commit-recovery":                 {"floor", "uid", "expected-floor", "expected-floor-sha256", "receipt"},
		"commit-v4-bundle":                {"floor", "uid", "expected-floor", "receipt", "policy", "challenge", "attestation"},
		"commit-v4-rotation":              {"floor", "uid", "expected-floor", "receipt", "policy", "challenge", "attestation"},
		"commit-v4-revocation":            {"floor", "uid", "expected-floor", "receipt", "policy", "challenge", "attestation"},
		"commit-v4-recovery":              {"floor", "uid", "expected-floor", "receipt", "policy", "challenge", "attestation"},
		"commit-v5-bundle":                {"floor", "uid", "expected-floor", "receipt", "policy", "challenge", "attestation", "current-checkpoint", "prepare"},
		"commit-v5-rotation":              {"floor", "uid", "expected-floor", "receipt", "policy", "challenge", "attestation", "current-checkpoint", "prepare"},
		"commit-v5-revocation":            {"floor", "uid", "expected-floor", "receipt", "policy", "challenge", "attestation", "current-checkpoint", "prepare"},
		"commit-v5-recovery":              {"floor", "uid", "expected-floor", "receipt", "policy", "challenge", "attestation", "current-checkpoint", "prepare"},
		"commit-v5-bundle-or-recover":     {"floor", "uid", "expected-floor", "receipt", "policy", "challenge", "attestation", "current-checkpoint", "prepare", "expected-handoff-receipt"},
		"commit-v5-rotation-or-recover":   {"floor", "uid", "expected-floor", "receipt", "policy", "challenge", "attestation", "current-checkpoint", "prepare", "expected-handoff-receipt"},
		"commit-v5-revocation-or-recover": {"floor", "uid", "expected-floor", "receipt", "policy", "challenge", "attestation", "current-checkpoint", "prepare", "expected-handoff-receipt"},
		"commit-v5-recovery-or-recover":   {"floor", "uid", "expected-floor", "receipt", "policy", "challenge", "attestation", "current-checkpoint", "prepare", "expected-handoff-receipt"},
		"finalize-v5":                     {"floor", "uid", "expected-floor", "policy", "previous-checkpoint", "prepare", "next-checkpoint"},
		"finalize-v5-or-recover":          {"floor", "uid", "expected-floor", "policy", "previous-checkpoint", "prepare", "next-checkpoint"},
	}
	for mode, required := range modes {
		t.Run(mode, func(t *testing.T) {
			complete := []string{mode}
			for _, flagName := range required {
				complete = append(complete, "--"+flagName+"=x")
			}
			cases := map[string][]string{
				"missing":  append([]string{mode}, complete[2:]...),
				"surplus":  append(append([]string(nil), complete...), "--unapproved=x"),
				"argument": append(append([]string(nil), complete...), "positional"),
			}
			for label, args := range cases {
				t.Run(label, func(t *testing.T) {
					assertCLIClass(t, args, dependencies{time.Now}, 108, string(finalitytrustfloor.FailureState))
				})
			}
		})
	}
}

func TestProtectedInputFailuresAreClassified(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	valid := writeOperatorFile(t, directory, "valid.json", []byte("{}"))
	uid := uint32(os.Geteuid())

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	assertCLIFailure(t, func() error { _, err := readProtected(cancelled, valid, uid, 16); return err }(), 111, finalitytrustfloor.FailureIO)

	for name, path := range map[string]string{
		"empty path": "",
		"relative":   "relative.json",
		"unclean":    directory + string(os.PathSeparator) + "missing" + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "valid.json",
		"missing":    filepath.Join(directory, "missing.json"),
		"directory":  directory,
		"wrong uid":  valid,
	} {
		t.Run(name, func(t *testing.T) {
			expectedUID := uid
			if name == "wrong uid" {
				expectedUID++
			}
			_, err := readProtected(context.Background(), path, expectedUID, 16)
			assertCLIFailure(t, err, 107, finalitytrustfloor.FailurePath)
		})
	}

	wrongMode := filepath.Join(directory, "wrong-mode.json")
	if err := os.WriteFile(wrongMode, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wrongMode, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := readProtected(context.Background(), wrongMode, uid, 16)
	assertCLIFailure(t, err, 107, finalitytrustfloor.FailurePath)

	symlink := filepath.Join(directory, "link.json")
	if err = os.Symlink(valid, symlink); err != nil {
		t.Fatal(err)
	}
	_, err = readProtected(context.Background(), symlink, uid, 16)
	assertCLIFailure(t, err, 107, finalitytrustfloor.FailurePath)

	empty := writeOperatorFile(t, directory, "empty.json", []byte{})
	_, err = readProtected(context.Background(), empty, uid, 16)
	assertCLIFailure(t, err, 111, finalitytrustfloor.FailureIO)
	oversized := writeOperatorFile(t, directory, "oversized.json", bytes.Repeat([]byte{'x'}, 17))
	_, err = readProtected(context.Background(), oversized, uid, 16)
	assertCLIFailure(t, err, 111, finalitytrustfloor.FailureIO)

	raw, err := readProtected(context.Background(), valid, uid, 16)
	if err != nil || !bytes.Equal(raw, []byte("{}")) {
		t.Fatalf("valid protected input: raw=%q err=%v", raw, err)
	}
}

func TestPolicyPinsPathsAndUIDAreStrict(t *testing.T) {
	uid, err := parseUID(strconv.Itoa(os.Geteuid()))
	if err != nil || uid != uint32(os.Geteuid()) {
		t.Fatalf("current uid rejected: uid=%d err=%v", uid, err)
	}
	for _, value := range []string{"", "-1", "not-a-number", strconv.FormatUint(uint64(uint32(os.Geteuid())+1), 10)} {
		if _, err = parseUID(value); err == nil {
			t.Fatalf("uid %q accepted", value)
		}
	}
	for _, value := range []string{"", "relative", "/protected/../trust.json"} {
		if validPolicyPath(value) {
			t.Fatalf("policy path %q accepted", value)
		}
	}
	if !validPolicyPath("/protected/trust.json") {
		t.Fatal("clean absolute policy path rejected")
	}

	v1 := operatorPolicyV1{Schema: "w2cpay.finality-floor-operator-policy.v1", TrustStorePath: "/protected/trust.json", TrustStoreSHA256: digest("trust"), VerifierBuildSHA256: digest("build")}
	v1Raw, _ := json.Marshal(v1)
	if got, err := parseOperatorPolicy(v1Raw); err != nil || got != v1 {
		t.Fatalf("valid v1 policy rejected: %#v err=%v", got, err)
	}
	v2 := operatorPolicyV2{Schema: "w2cpay.finality-floor-operator-policy.v2", HandoffTrustStorePath: "/protected/handoff.json", HandoffTrustStoreSHA256: digest("handoff"), VerifierBuildSHA256: digest("build"), AnchorTrustStorePath: "/protected/anchor.json", AnchorTrustStoreSHA256: digest("anchor")}
	v2Raw, _ := json.Marshal(v2)
	if got, err := parseOperatorPolicyV2(v2Raw); err != nil || got != v2 {
		t.Fatalf("valid v2 policy rejected: %#v err=%v", got, err)
	}

	invalid := [][]byte{
		nil,
		append(append([]byte(nil), v1Raw...), '\n'),
		append(append([]byte(nil), v2Raw...), '\n'),
		[]byte(`{"schema":"w2cpay.finality-floor-operator-policy.v1","trust_store_path":"/protected/trust.json","trust_store_sha256":"` + digest("trust") + `","verifier_build_sha256":"` + digest("build") + `","unknown":true}`),
		bytes.Repeat([]byte{'x'}, (16<<10)+1),
	}
	for i, raw := range invalid {
		if _, err = parseOperatorPolicy(raw); err == nil {
			t.Fatalf("invalid v1 policy %d accepted", i)
		}
		if _, err = parseOperatorPolicyV2(raw); err == nil {
			t.Fatalf("invalid v2 policy %d accepted", i)
		}
	}
}

func TestMainPanicAndWriterErrorsRemainFailClosed(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	state := operatorState("commit-bundle")
	floorRaw, err := finalitytrustfloor.CanonicalStateV3(state)
	if err != nil {
		t.Fatal(err)
	}
	floor := writeOperatorFile(t, directory, "floor.json", floorRaw)
	expected := writeOperatorFile(t, directory, "expected.json", floorRaw)
	receipt := writeOperatorFile(t, directory, "receipt.json", operatorReceipt("commit-bundle", state, now))
	args := []string{"commit-bundle", "--floor", floor, "--uid", strconv.Itoa(os.Geteuid()), "--expected-floor", expected, "--expected-floor-sha256", shaHex(floorRaw), "--receipt", receipt}
	assertCLIClass(t, args, dependencies{}, 111, string(finalitytrustfloor.FailureIO))

	var stderr bytes.Buffer
	exit := realMain([]string{"snapshot", "--floor", floor, "--uid", strconv.Itoa(os.Geteuid())}, errorWriter{}, &stderr, dependencies{time.Now})
	if exit != 111 {
		t.Fatalf("writer error exit=%d stderr=%q", exit, stderr.String())
	}
}

type errorWriter struct{}

func (errorWriter) Write([]byte) (int, error) { return 0, errors.New("test writer failure") }

func assertCLIClass(t *testing.T, args []string, deps dependencies, expectedExit int, expectedClass string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if exit := realMain(args, &stdout, &stderr, deps); exit != expectedExit {
		t.Fatalf("exit=%d want=%d stdout=%q stderr=%q", exit, expectedExit, stdout.String(), stderr.String())
	}
	var failure map[string]string
	if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &failure); err != nil || failure["class"] != expectedClass {
		t.Fatalf("failure=%q class=%q want=%q err=%v", stderr.String(), failure["class"], expectedClass, err)
	}
}

func assertCLIFailure(t *testing.T, err error, expectedExit int, expectedClass finalitytrustfloor.FailureClass) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s failure", expectedClass)
	}
	var cli *cliFailure
	if !errors.As(err, &cli) || cli.exit != expectedExit || cli.class != string(expectedClass) {
		t.Fatalf("failure=%T %v, want class=%s exit=%d", err, err, expectedClass, expectedExit)
	}
}

var _ io.Writer = errorWriter{}
