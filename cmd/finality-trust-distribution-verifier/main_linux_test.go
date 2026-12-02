//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrust"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

func TestVerifyThenExplicitAdvance(t *testing.T) {
	now := time.Date(2026, 8, 8, 9, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	uid := uint32(os.Getuid())
	uidText := strconv.FormatUint(uint64(uid), 10)
	root, private := cliRoot(now)
	rootRaw, _ := finalitytrust.CanonicalRootV1(root)
	rootPath := writeCLIFile(t, directory, "root.json", rootRaw)
	rootPin := cliDigestBytes(rootRaw)
	currentBundle := cliDigest("bundle-7")
	floor := finalitytrustfloor.StateV1{Schema: finalitytrustfloor.SchemaV1, RootSHA256: rootPin, MinimumSequence: 7, CurrentBundleSHA256: currentBundle}
	floorRaw, _ := finalitytrustfloor.CanonicalStateV1(floor)
	floorPath := writeCLIFile(t, directory, "floor.json", floorRaw)
	expectedPath := writeCLIFile(t, directory, "expected.json", floorRaw)
	bundle := cliBundle(t, now, 8, currentBundle, private)
	bundleRaw, _ := finalitytrust.CanonicalBundleV1(bundle)
	bundlePath := writeCLIFile(t, directory, "bundle.json", bundleRaw)
	verifyArgs := []string{"verify", "--root", rootPath, "--root-sha256", rootPin, "--bundle", bundlePath, "--floor", floorPath, "--uid", uidText}
	var stdout, stderr bytes.Buffer
	if exit := realMain(verifyArgs, &stdout, &stderr, func() time.Time { return now }); exit != 0 || stderr.Len() != 0 {
		t.Fatalf("verify exit=%d stderr=%q", exit, stderr.String())
	}
	stderr.Reset()
	if exit := realMain(verifyArgs, shortCLIWriter{}, &stderr, func() time.Time { return now }); exit != 106 {
		t.Fatalf("short write=%d stderr=%q", exit, stderr.String())
	}
	stderr.Reset()
	receiptRaw := bytes.TrimSuffix(stdout.Bytes(), []byte{'\n'})
	receipt, err := finalitytrust.ParseCanonicalReceiptV1(receiptRaw)
	if err != nil || receipt.Sequence != 8 {
		t.Fatalf("receipt=%#v err=%v", receipt, err)
	}
	receiptPath := writeCLIFile(t, directory, "receipt.json", receiptRaw)
	advanceArgs := []string{"advance", "--floor", floorPath, "--uid", uidText, "--expected-floor", expectedPath, "--expected-floor-sha256", cliDigestBytes(floorRaw), "--receipt", receiptPath}
	stdout.Reset()
	if exit := realMain(advanceArgs, &stdout, &stderr, time.Now); exit != 0 || stderr.Len() != 0 {
		t.Fatalf("advance exit=%d stderr=%q", exit, stderr.String())
	}
	next, err := finalitytrustfloor.ParseCanonicalStateV1(bytes.TrimSuffix(stdout.Bytes(), []byte{'\n'}))
	if err != nil || next.MinimumSequence != 8 || next.CurrentBundleSHA256 != receipt.BundleSHA256 {
		t.Fatalf("next=%#v err=%v", next, err)
	}
	stdout.Reset()
	stderr.Reset()
	if exit := realMain(advanceArgs, &stdout, &stderr, time.Now); exit != 109 {
		t.Fatalf("stale advance exit=%d stderr=%q", exit, stderr.String())
	}
}

func TestStableFailureMapping(t *testing.T) {
	trust := []struct {
		class finalitytrust.FailureClass
		exit  int
	}{{finalitytrust.FailureRoot, 100}, {finalitytrust.FailureCanonical, 101}, {finalitytrust.FailureSignature, 102}, {finalitytrust.FailureTime, 103}, {finalitytrust.FailureRollback, 104}, {finalitytrust.FailureBinding, 105}, {finalitytrust.FailureInternal, 106}}
	for _, test := range trust {
		var output bytes.Buffer
		if got := emitError(&output, &finalitytrust.Failure{Class: test.class}); got != test.exit || output.Len() == 0 {
			t.Fatalf("%s=%d", test.class, got)
		}
	}
	floors := []struct {
		class finalitytrustfloor.FailureClass
		exit  int
	}{{finalitytrustfloor.FailurePath, 107}, {finalitytrustfloor.FailureState, 108}, {finalitytrustfloor.FailureConflict, 109}, {finalitytrustfloor.FailureRollback, 110}, {finalitytrustfloor.FailureIO, 111}}
	for _, test := range floors {
		var output bytes.Buffer
		if got := emitError(&output, &finalitytrustfloor.Failure{Class: test.class}); got != test.exit || output.Len() == 0 {
			t.Fatalf("%s=%d", test.class, got)
		}
	}
}

func TestCLIRejectsFlagsUIDPinPathAndShortWrite(t *testing.T) {
	var out, errout bytes.Buffer
	if exit := realMain(nil, &out, &errout, time.Now); exit != 101 {
		t.Fatalf("empty=%d", exit)
	}
	errout.Reset()
	if exit := realMain([]string{"unknown"}, &out, &errout, time.Now); exit != 101 {
		t.Fatalf("mode=%d", exit)
	}
	if _, err := parseUID("invalid"); err == nil {
		t.Fatal("invalid uid accepted")
	}
	if validDigest(cliDigest("x")) == false || validDigest(strings.Repeat("0", 64)) {
		t.Fatal("digest validation")
	}
	if _, err := readProtected(context.Background(), "relative", uint32(os.Getuid()), 10); err == nil {
		t.Fatal("relative path accepted")
	}
	if exit := realMain([]string{"verify"}, shortCLIWriter{}, &errout, time.Now); exit != 101 {
		t.Fatalf("invalid args=%d", exit)
	}
}

type shortCLIWriter struct{}

func (shortCLIWriter) Write([]byte) (int, error) { return 0, io.ErrShortWrite }
func cliRoot(now time.Time) (finalitytrust.RootV1, []ed25519.PrivateKey) {
	keys := make([]finalitytrust.RootKeyV1, 2)
	private := make([]ed25519.PrivateKey, 2)
	for i := range keys {
		seed := sha256.Sum256([]byte{byte(i + 20)})
		private[i] = ed25519.NewKeyFromSeed(seed[:])
		suffix := string(rune('a' + i))
		keys[i] = finalitytrust.RootKeyV1{KeyID: "key-" + suffix, OperatorID: "operator-" + suffix, TrustRootID: "root-" + suffix, Algorithm: finalitytrust.AlgorithmV1, PublicKey: base64.RawURLEncoding.EncodeToString(private[i].Public().(ed25519.PublicKey)), NotBefore: cliTime(now.Add(-time.Hour)), ExpiresAt: cliTime(now.Add(24 * time.Hour))}
	}
	return finalitytrust.RootV1{Schema: finalitytrust.RootSchemaV1, VerificationPolicyVersion: 1, RootID: "offline-root", Threshold: 2, Keys: keys}, private
}
func cliBundle(t *testing.T, now time.Time, sequence uint64, previous string, private []ed25519.PrivateKey) finalitytrust.BundleV1 {
	t.Helper()
	statement := finalitytrust.BundleStatementV1{Schema: finalitytrust.BundleSchemaV1, VerificationPolicyVersion: 1, BundleID: "bundle-008", Sequence: sequence, PreviousBundleSHA256: previous, ObserverManifestSHA256: cliDigest("manifest"), VerifierBuildSHA256: cliDigest("build"), IssuedAt: cliTime(now.Add(-time.Minute)), NotBefore: cliTime(now.Add(-time.Minute)), ExpiresAt: cliTime(now.Add(time.Hour))}
	raw, _ := finalitytrust.CanonicalStatementV1(statement)
	preimage := append(append([]byte(finalitytrust.SignatureDomainV1), 0), raw...)
	value := finalitytrust.BundleV1{Statement: statement}
	for i, key := range private {
		value.Signatures = append(value.Signatures, finalitytrust.SignatureV1{KeyID: "key-" + string(rune('a'+i)), Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, preimage))})
	}
	return value
}
func writeCLIFile(t *testing.T, directory, name string, raw []byte) string {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(path, 0o600)
	return path
}
func cliDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
func cliDigestBytes(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}
func cliTime(value time.Time) string { return value.UTC().Format("2006-01-02T15:04:05.000000Z") }
