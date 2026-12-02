package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityegress"
)

func TestStableFailureExits(t *testing.T) {
	classes := []finalityegress.FailureClass{finalityegress.FailureStage2C, finalityegress.FailureTrust, finalityegress.FailureCanonical, finalityegress.FailureSignature, finalityegress.FailureTimeNonce, finalityegress.FailureAddress, finalityegress.FailureCollision, finalityegress.FailureInternal}
	for _, class := range classes {
		var stdout, stderr bytes.Buffer
		exit := realMain(validArgs(), &stdout, &stderr, dependencies{time.Second, func(context.Context, options) ([]byte, error) { return nil, &finalityegress.Failure{Class: class} }})
		if exit != class.ExitCode() || stdout.Len() != 0 || stderr.String() != `{"class":"`+string(class)+`"}`+"\n" {
			t.Fatalf("%s exit=%d stdout=%q stderr=%q", class, exit, stdout.String(), stderr.String())
		}
	}
}
func TestFlagsPanicTimeoutMalformedFailClosed(t *testing.T) {
	tests := []struct {
		name string
		args []string
		deps dependencies
		exit int
	}{{"missing", validArgs()[:len(validArgs())-2], dependencies{time.Second, nil}, 70}, {"duplicate", append(validArgs(), "--stage2c-receipt=x"), dependencies{time.Second, nil}, 70}, {"panic", validArgs(), dependencies{time.Second, func(context.Context, options) ([]byte, error) { panic("secret") }}, 77}, {"timeout", validArgs(), dependencies{time.Millisecond, func(ctx context.Context, _ options) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }}, 77}, {"malformed", validArgs(), dependencies{time.Second, func(context.Context, options) ([]byte, error) { return []byte(`{"wrong":true}`), nil }}, 77}}
	for _, test := range tests {
		var stdout, stderr bytes.Buffer
		exit := realMain(test.args, &stdout, &stderr, test.deps)
		if exit != test.exit || stdout.Len() != 0 || stderr.Len() == 0 || strings.Contains(stderr.String(), "secret") {
			t.Fatalf("%s exit=%d stdout=%q stderr=%q", test.name, exit, stdout.String(), stderr.String())
		}
	}
}
func TestCanonicalSuccessAndShortWrite(t *testing.T) {
	document := validReceiptDocument(t)
	deps := dependencies{time.Second, func(context.Context, options) ([]byte, error) { return document, nil }}
	var stdout, stderr bytes.Buffer
	if exit := realMain(validArgs(), &stdout, &stderr, deps); exit != 0 || !bytes.Equal(stdout.Bytes(), append(append([]byte{}, document...), '\n')) || stderr.Len() != 0 {
		t.Fatalf("exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
	}
	stderr.Reset()
	if exit := realMain(validArgs(), shortWriter{}, &stderr, deps); exit != 77 || stderr.String() != `{"class":"EGRESS_INTERNAL_UNAVAILABLE"}`+"\n" {
		t.Fatalf("exit=%d stderr=%q", exit, stderr.String())
	}
}
func TestReadRegularRejectsRelativeSymlinkDirectoryAndOversize(t *testing.T) {
	directory := t.TempDir()
	regular := filepath.Join(directory, "input.json")
	if err := os.WriteFile(regular, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if raw, err := readRegular(context.Background(), regular, 8); err != nil || string(raw) != "{}" {
		t.Fatalf("regular=%q err=%v", raw, err)
	}
	if _, err := readRegular(context.Background(), "input.json", 8); err == nil {
		t.Fatal("relative accepted")
	}
	if _, err := readRegular(context.Background(), directory, 8); err == nil {
		t.Fatal("directory accepted")
	}
	link := filepath.Join(directory, "link.json")
	if err := os.Symlink(regular, link); err == nil {
		if _, err := readRegular(context.Background(), link, 8); err == nil {
			t.Fatal("symlink accepted")
		}
	}
	if _, err := readRegular(context.Background(), regular, 1); err == nil {
		t.Fatal("oversize accepted")
	}
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, io.ErrShortWrite }
func validArgs() []string {
	return []string{"--stage2c-receipt", `C:\runtime.json`, "--trust-store", `C:\trust.json`, "--trust-store-sha256", strings.Repeat("a", 64), "--verifier-build-sha256", strings.Repeat("b", 64), "--evidence-a1", `C:\a1.json`, "--evidence-a2", `C:\a2.json`, "--evidence-b1", `C:\b1.json`, "--evidence-b2", `C:\b2.json`}
}

func validReceiptDocument(t *testing.T) []byte {
	t.Helper()
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	makeObservation := func(index int, prefix string) finalityegress.ObservationReceiptV1 {
		suffix := string(rune('a' + index))
		return finalityegress.ObservationReceiptV1{EvidenceID: "evidence-" + suffix, ObserverID: "observer-" + suffix, ObserverControlID: "operator-" + suffix, ObserverTrustRootID: "root-" + suffix, KeyID: "key-" + suffix, ChallengeNonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(index + 1)}, 32)), RequestID: "request-" + suffix, TLSListenerIdentitySHA256: testSHA("listener-" + suffix), ObservedPeerHostPrefix: prefix, ConnectionAcceptedAt: testTime(now.Add(-time.Minute)), StatementSHA256: testSHA("statement-" + suffix), SignatureSHA256: testSHA("signature-" + suffix), ValidFrom: testTime(now.Add(-time.Minute)), ValidUntil: testTime(now.Add(time.Minute))}
	}
	receipt := finalityegress.ReceiptV1{Schema: finalityegress.ReceiptSchemaV1, VerificationPolicyVersion: 1, Stage2CReceiptSHA256: testSHA("runtime"), Stage2CTrustStoreSHA256: testSHA("runtime-trust"), Stage2CVerifierBuildSHA256: testSHA("runtime-build"), ObserverTrustStoreSHA256: testSHA("observer-trust"), VerifierBuildSHA256: testSHA("build"), ObservedAt: testTime(now), ValidFrom: testTime(now), ValidUntil: testTime(now.Add(45 * time.Second))}
	receipt.Sources[0] = finalityegress.SourceReceiptV1{SourceSlot: "A", Stage2CSourceSHA256: testSHA("source-a"), ObservedPeerHostPrefix: "8.8.8.8/32", Observations: [2]finalityegress.ObservationReceiptV1{makeObservation(0, "8.8.8.8/32"), makeObservation(1, "8.8.8.8/32")}}
	receipt.Sources[1] = finalityegress.SourceReceiptV1{SourceSlot: "B", Stage2CSourceSHA256: testSHA("source-b"), ObservedPeerHostPrefix: "1.1.1.1/32", Observations: [2]finalityegress.ObservationReceiptV1{makeObservation(2, "1.1.1.1/32"), makeObservation(3, "1.1.1.1/32")}}
	for index := range receipt.Sources {
		receipt.Sources[index].SourceSHA256 = testObjectDigest(finalityegress.SourceDomainV1, receipt.Sources[index], `,"source_sha256":""}`)
	}
	receipt.ReceiptSHA256 = testObjectDigest(finalityegress.ReceiptDomainV1, receipt, `,"receipt_sha256":""}`)
	raw, err := finalityegress.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func testObjectDigest(domain string, value any, suffixText string) string {
	raw, _ := json.Marshal(value)
	suffix := []byte(suffixText)
	raw = append(append([]byte{}, raw[:len(raw)-len(suffix)]...), '}')
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(domain))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(raw)
	return hex.EncodeToString(hasher.Sum(nil))
}
func testSHA(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}
func testTime(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
}
