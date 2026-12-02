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

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityruntime"
)

func TestStableFailureExits(t *testing.T) {
	classes := []finalityruntime.FailureClass{finalityruntime.FailurePredecessor, finalityruntime.FailureTrust, finalityruntime.FailureCanonical, finalityruntime.FailureSignature, finalityruntime.FailureTimeNonce, finalityruntime.FailureClaim, finalityruntime.FailureCollision, finalityruntime.FailureInternal}
	for _, class := range classes {
		var stdout, stderr bytes.Buffer
		exit := realMain(validArgs(), &stdout, &stderr, dependencies{time.Second, func(context.Context, options) ([]byte, error) { return nil, &finalityruntime.Failure{Class: class} }})
		if exit != class.ExitCode() || stdout.Len() != 0 || stderr.String() != `{"class":"`+string(class)+`"}`+"\n" {
			t.Fatalf("%s exit=%d stdout=%q stderr=%q", class, exit, stdout.String(), stderr.String())
		}
	}
}

func TestFlagsPanicTimeoutAndMalformedFailClosed(t *testing.T) {
	tests := []struct {
		name string
		args []string
		deps dependencies
		exit int
	}{
		{"missing", validArgs()[:len(validArgs())-2], dependencies{time.Second, nil}, 60},
		{"duplicate", append(validArgs(), "--bundle=x"), dependencies{time.Second, nil}, 60},
		{"panic", validArgs(), dependencies{time.Second, func(context.Context, options) ([]byte, error) { panic("secret") }}, 67},
		{"timeout", validArgs(), dependencies{time.Millisecond, func(ctx context.Context, _ options) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }}, 67},
		{"malformed", validArgs(), dependencies{time.Second, func(context.Context, options) ([]byte, error) { return []byte(`{"wrong":true}`), nil }}, 67},
	}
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
	if exit := realMain(validArgs(), shortWriter{}, &stderr, deps); exit != finalityruntime.FailureInternal.ExitCode() || stderr.String() != `{"class":"RUNTIME_INTERNAL_UNAVAILABLE"}`+"\n" {
		t.Fatalf("exit=%d stderr=%q", exit, stderr.String())
	}
}

func TestReadRegularRejectsRelativeSymlinkAndOversize(t *testing.T) {
	directory := t.TempDir()
	regular := filepath.Join(directory, "input.json")
	if err := os.WriteFile(regular, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if raw, err := readRegular(context.Background(), regular, 8); err != nil || string(raw) != "{}" {
		t.Fatalf("regular=%q err=%v", raw, err)
	}
	if _, err := readRegular(context.Background(), "input.json", 8); err == nil {
		t.Fatal("relative path accepted")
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
	return []string{"--bundle", `C:\bundle.json`, "--stage2b1-receipt", `C:\network.json`, "--stage2b1b-receipt", `C:\second.json`, "--stage2b2a-receipt", `C:\control.json`, "--trust-store", `C:\trust.json`, "--trust-store-sha256", strings.Repeat("a", 64), "--verifier-build-sha256", strings.Repeat("b", 64), "--evidence-a", `C:\a.json`, "--evidence-b", `C:\b.json`}
}

func validReceiptDocument(t *testing.T) []byte {
	t.Helper()
	nonce := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	makeSource := func(slot, suffix, prefix, server string, port uint16, oid uint32, pid int32) finalityruntime.SourceReceiptV1 {
		value := finalityruntime.SourceReceiptV1{SourceSlot: slot, EvidenceID: "evidence-" + suffix, AttestorID: "attestor-" + suffix, AttestorTrustRootID: "root-" + suffix, KeyID: "key-" + suffix, ChallengeNonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte(suffix), 32)), CollectorHostID: "host-" + suffix, DeploymentControllerID: "controller-" + suffix, ReleaseDeploymentID: "release-" + suffix, ReleaseImageSHA256: testSHA("image"), CollectorBuildSHA256: testSHA("collector"), InfrastructureControlID: "infra-" + suffix, RuntimeNamespaceID: "namespace-" + suffix, OutboundEgressID: "egress-" + suffix, ObservedEgressHostPrefix: prefix, EgressOriginASN: map[string]uint32{"a": 15169, "b": 13335}[suffix], EgressNetworkOwnerID: "rir:example.net:egress-" + suffix, PostgresClusterSystemIdentifier: map[string]string{"a": "7523456789012345678", "b": "7523456789012345679"}[suffix], DatabaseOID: oid, SessionUser: "session-" + suffix, BackendPID: pid, BackendStartedAt: "2026-08-08T07:30:00.000000Z", PostgresTLSServerSPKISHA256: testSHA("spki-" + suffix), ServerAddress: server, ServerPort: port, FinalityAttestationID: "attestation-" + suffix, ProviderObservationSHA256: testSHA("observation-" + suffix), StatementSHA256: testSHA("statement-" + suffix), SignatureSHA256: testSHA("signature-" + suffix), ObservedAt: "2026-08-08T07:59:00.000000Z", ValidFrom: "2026-08-08T07:59:00.000000Z", ValidUntil: "2026-08-08T08:05:00.000000Z"}
		value.SourceSHA256 = testObjectDigest(finalityruntime.SourceDomainV1, value, `,"source_sha256":""}`)
		return value
	}
	receipt := finalityruntime.ReceiptV1{Schema: finalityruntime.ReceiptSchemaV1, VerificationPolicyVersion: 1, Stage1BundleSHA256: testSHA("bundle"), Stage2B1ReceiptSHA256: testSHA("network"), Stage2B1BReceiptSHA256: testSHA("second"), Stage2B2AReceiptSHA256: testSHA("control"), Stage1Nonce: nonce, TrustStoreSHA256: testSHA("trust"), VerifierBuildSHA256: testSHA("build"), CorrelatedReleaseImage: true, CorrelatedCollectorBuild: true, Sources: [2]finalityruntime.SourceReceiptV1{makeSource("A", "a", "8.8.8.8/32", "8.8.4.4", 5432, 100, 1001), makeSource("B", "b", "1.1.1.1/32", "1.0.0.1", 5433, 101, 1002)}, ObservedAt: "2026-08-08T08:00:00.000000Z", ValidFrom: "2026-08-08T08:00:00.000000Z", ValidUntil: "2026-08-08T08:02:00.000000Z"}
	receipt.ReceiptSHA256 = testObjectDigest(finalityruntime.ReceiptDomainV1, receipt, `,"receipt_sha256":""}`)
	raw, err := finalityruntime.CanonicalReceiptV1(receipt)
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
