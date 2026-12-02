//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrust"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrecovery"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrevocation"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrotation"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSnapshotAndFourIndependentCommits(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	modes := []string{"commit-bundle", "commit-rotation", "commit-revocation", "commit-recovery"}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			state := operatorState(mode)
			directory := t.TempDir()
			_ = os.Chmod(directory, 0o700)
			floorRaw, _ := finalitytrustfloor.CanonicalStateV3(state)
			floorPath := writeOperatorFile(t, directory, "floor.json", floorRaw)
			expectedPath := writeOperatorFile(t, directory, "expected.json", floorRaw)
			receiptPath := writeOperatorFile(t, directory, "receipt.json", operatorReceipt(mode, state, now))
			uid := strconv.Itoa(os.Getuid())
			snapshotArgs := []string{"snapshot", "--floor", floorPath, "--uid", uid}
			var stdout, stderr bytes.Buffer
			if exit := realMain(snapshotArgs, &stdout, &stderr, dependencies{func() time.Time { return now }}); exit != 0 || !bytes.Equal(bytes.TrimSuffix(stdout.Bytes(), []byte{'\n'}), floorRaw) {
				t.Fatalf("snapshot exit=%d stderr=%q", exit, stderr.String())
			}
			stdout.Reset()
			commitArgs := []string{mode, "--floor", floorPath, "--uid", uid, "--expected-floor", expectedPath, "--expected-floor-sha256", shaHex(floorRaw), "--receipt", receiptPath}
			if exit := realMain(commitArgs, &stdout, &stderr, dependencies{func() time.Time { return now }}); exit != 0 {
				t.Fatalf("commit exit=%d stderr=%q", exit, stderr.String())
			}
			next, err := finalitytrustfloor.ParseCanonicalStateV3(bytes.TrimSuffix(stdout.Bytes(), []byte{'\n'}))
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "commit-bundle":
				if next.MinimumBundleSequence != 8 {
					t.Fatal("bundle not advanced")
				}
			case "commit-rotation":
				if next.RotationSequence != 1 || next.RootSHA256 == state.RootSHA256 {
					t.Fatal("rotation not applied")
				}
			case "commit-revocation":
				if next.RevocationSequence != 1 || len(next.RevokedTargets) != 1 {
					t.Fatal("revocation not applied")
				}
			case "commit-recovery":
				if next.RootSHA256 == state.RootSHA256 || next.MinimumBundleSequence != 8 || len(next.RevokedTargets) != 1 {
					t.Fatal("recovery not applied")
				}
			}
			stdout.Reset()
			stderr.Reset()
			if exit := realMain(commitArgs, &stdout, &stderr, dependencies{func() time.Time { return now }}); exit != 109 {
				t.Fatalf("stale exit=%d stderr=%q", exit, stderr.String())
			}
		})
	}
}
func TestCLIInputAndOutputFailures(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if exit := realMain(nil, &stdout, &stderr, dependencies{time.Now}); exit != 108 {
		t.Fatalf("empty=%d", exit)
	}
	stderr.Reset()
	if exit := realMain([]string{"unknown"}, &stdout, &stderr, dependencies{time.Now}); exit != 108 {
		t.Fatalf("unknown=%d", exit)
	}
	if _, err := parseUID("bad"); err == nil {
		t.Fatal("uid accepted")
	}
	if validDigest(digest("x")) == false || validDigest(strings.Repeat("0", 64)) {
		t.Fatal("digest validation")
	}
	if _, err := readProtected(context.Background(), "relative", uint32(os.Getuid()), 8); err == nil {
		t.Fatal("relative accepted")
	}
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	state := operatorState("commit-bundle")
	raw, _ := finalitytrustfloor.CanonicalStateV3(state)
	path := writeOperatorFile(t, directory, "floor.json", raw)
	if exit := realMain([]string{"snapshot", "--floor", path, "--uid", strconv.Itoa(os.Getuid())}, shortWriter{}, &stderr, dependencies{time.Now}); exit != 111 {
		t.Fatalf("short write=%d", exit)
	}
}
func TestStableFloorErrorMappingAndExactFlags(t *testing.T) {
	tests := []struct {
		class finalitytrustfloor.FailureClass
		exit  int
	}{{finalitytrustfloor.FailurePath, 107}, {finalitytrustfloor.FailureState, 108}, {finalitytrustfloor.FailureConflict, 109}, {finalitytrustfloor.FailureRollback, 110}, {finalitytrustfloor.FailureIO, 111}}
	for _, test := range tests {
		var output bytes.Buffer
		if got := emitError(&output, &finalitytrustfloor.Failure{Class: test.class}); got != test.exit || output.Len() == 0 {
			t.Fatalf("%s=%d", test.class, got)
		}
	}
	var output bytes.Buffer
	if got := emitError(&output, io.ErrUnexpectedEOF); got != 108 {
		t.Fatalf("unknown=%d", got)
	}
	valid := []string{"--floor", "x", "--uid", "1"}
	if !exactFlags(valid, []string{"floor", "uid"}) || exactFlags(append(valid, "--uid=2"), []string{"floor", "uid"}) || exactFlags(append(valid, "--other=x"), []string{"floor", "uid"}) {
		t.Fatal("exact flags mismatch")
	}
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, io.ErrShortWrite }
func operatorState(mode string) finalitytrustfloor.StateV3 {
	root := digest("root")
	targets := []finalitytrustfloor.RevokedTargetV3{}
	revSeq := uint64(0)
	revDigest := strings.Repeat("0", 64)
	if mode == "commit-recovery" {
		targets = []finalitytrustfloor.RevokedTargetV3{{Kind: "ROOT", Value: root}}
		revSeq = 1
		revDigest = digest("revocation-1")
	}
	return finalitytrustfloor.StateV3{Schema: finalitytrustfloor.SchemaV3, RootSHA256: root, EmergencyRootSHA256: digest("emergency"), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle-7"), RotationSequence: 0, CurrentRotationSHA256: strings.Repeat("0", 64), RevocationSequence: revSeq, CurrentRevocationSHA256: revDigest, RevokedTargets: targets}
}
func operatorReceipt(mode string, state finalitytrustfloor.StateV3, now time.Time) []byte {
	from := operatorTime(now.Add(-time.Minute))
	until := operatorTime(now.Add(time.Hour))
	switch mode {
	case "commit-bundle":
		v := finalitytrust.ReceiptV1{Schema: finalitytrust.ReceiptSchemaV1, VerificationPolicyVersion: 1, RootSHA256: state.RootSHA256, BundleSHA256: digest("bundle-8"), Sequence: 8, PreviousBundleSHA256: state.CurrentBundleSHA256, ObserverManifestSHA256: digest("manifest"), VerifierBuildSHA256: digest("build"), SignerKeyIDs: []string{"key-a", "key-b"}, ValidUntil: until}
		return hashDocument(v, finalitytrust.ReceiptDomainV1, "receipt_sha256")
	case "commit-rotation":
		v := finalitytrustrotation.ReceiptV1{Schema: finalitytrustrotation.ReceiptSchemaV1, VerificationPolicyVersion: 1, RotationSHA256: digest("rotation"), RotationSequence: 1, PreviousRotationSHA256: state.CurrentRotationSHA256, OldRootSHA256: state.RootSHA256, NewRootSHA256: digest("new-root"), CurrentBundleSHA256: state.CurrentBundleSHA256, MinimumBundleSequence: state.MinimumBundleSequence, OldSignerKeyIDs: []string{"key-a", "key-b"}, NewSignerKeyIDs: []string{"key-c", "key-d"}, EffectiveAt: from, ExpiresAt: until}
		return hashDocument(v, finalitytrustrotation.ReceiptDomainV1, "receipt_sha256")
	case "commit-revocation":
		v := finalitytrustrevocation.ReceiptV1{Schema: finalitytrustrevocation.ReceiptSchemaV1, VerificationPolicyVersion: 1, RevocationSHA256: digest("revocation"), RevocationSequence: 1, PreviousRevocationSHA256: state.CurrentRevocationSHA256, ActiveRootSHA256: state.RootSHA256, EmergencyRootSHA256: state.EmergencyRootSHA256, CurrentBundleSHA256: state.CurrentBundleSHA256, MinimumBundleSequence: state.MinimumBundleSequence, Targets: []finalitytrustrevocation.TargetV1{{Kind: "VERIFIER_BUILD", Value: digest("old-build")}}, SignerKeyIDs: []string{"key-c", "key-d"}, EffectiveAt: from, ExpiresAt: until}
		return hashDocument(v, finalitytrustrevocation.ReceiptDomainV1, "receipt_sha256")
	default:
		v := finalitytrustrecovery.ReceiptV1{Schema: finalitytrustrecovery.ReceiptSchemaV1, VerificationPolicyVersion: 1, RecoverySHA256: digest("recovery"), RotationSequence: 1, PreviousRotationSHA256: state.CurrentRotationSHA256, RevocationSequence: state.RevocationSequence, CurrentRevocationSHA256: state.CurrentRevocationSHA256, CompromisedRootSHA256: state.RootSHA256, EmergencyRootSHA256: state.EmergencyRootSHA256, NewRootSHA256: digest("new-root"), PreviousBundleSHA256: state.CurrentBundleSHA256, PreviousBundleSequence: state.MinimumBundleSequence, NewBundleSHA256: digest("bundle-8"), NewBundleSequence: 8, NewBundleReceiptSHA256: digest("bundle-receipt"), ObserverManifestSHA256: digest("manifest"), VerifierBuildSHA256: digest("build"), EmergencySignerKeyIDs: []string{"key-c", "key-d"}, NewRootSignerKeyIDs: []string{"key-e", "key-f"}, EffectiveAt: from, ExpiresAt: until}
		return hashDocument(v, finalitytrustrecovery.ReceiptDomainV1, "receipt_sha256")
	}
}
func hashDocument(value any, domain, field string) []byte {
	raw, _ := json.Marshal(value)
	sum := sha256.Sum256(append(append([]byte(domain), 0), raw...))
	replacement := `"` + field + `":"` + hex.EncodeToString(sum[:]) + `"`
	return []byte(strings.Replace(string(raw), `"`+field+`":""`, replacement, 1))
}
func writeOperatorFile(t *testing.T, directory, name string, raw []byte) string {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(path, 0o600)
	return path
}
func operatorTime(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
}
func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
