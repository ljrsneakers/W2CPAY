package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitycontrol"
)

func TestStableFailureExitCodes(t *testing.T) {
	classes := []finalitycontrol.FailureClass{finalitycontrol.FailureStage2B1, finalitycontrol.FailureTrust, finalitycontrol.FailureCanonical, finalitycontrol.FailureSignature, finalitycontrol.FailureTimeNonce, finalitycontrol.FailureClaim, finalitycontrol.FailureCollision, finalitycontrol.FailureInternal}
	for _, class := range classes {
		t.Run(string(class), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			exit := realMain(validArgs(), &stdout, &stderr, dependencies{time.Second, func(context.Context, options) ([]byte, error) { return nil, &finalitycontrol.Failure{Class: class} }})
			if exit != class.ExitCode() || stdout.Len() != 0 || stderr.String() != `{"class":"`+string(class)+`"}`+"\n" {
				t.Fatalf("exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
			}
		})
	}
}

func TestFlagsPanicTimeoutAndMalformedOutputFailClosed(t *testing.T) {
	tests := []struct {
		name string
		args []string
		deps dependencies
		exit int
	}{
		{"missing", validArgs()[:len(validArgs())-2], dependencies{time.Second, unavailable}, 42},
		{"duplicate", append(validArgs(), "--bundle", `C:\other.json`), dependencies{time.Second, unavailable}, 42},
		{"bad pin", replaceArg(validArgs(), "--verifier-build-sha256", "bad"), dependencies{time.Second, unavailable}, 47},
		{"panic", validArgs(), dependencies{time.Second, func(context.Context, options) ([]byte, error) { panic("secret material") }}, 47},
		{"timeout", validArgs(), dependencies{time.Millisecond, func(ctx context.Context, _ options) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }}, 47},
		{"malformed receipt", validArgs(), dependencies{time.Second, func(context.Context, options) ([]byte, error) { return []byte(`{"schema":"wrong"}`), nil }}, 47},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			exit := realMain(test.args, &stdout, &stderr, test.deps)
			if exit != test.exit || stdout.Len() != 0 || stderr.Len() == 0 || stderr.Len() > 128 || strings.Contains(stderr.String(), "secret") {
				t.Fatalf("exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
			}
		})
	}
}

func TestExactFlagsRejectsUnknownReplacementAndDuplicate(t *testing.T) {
	names := []string{"a-legal", "a-cloud", "a-subscription", "a-backend", "b-legal", "b-cloud", "b-subscription", "b-backend"}
	if !exactFlags(validArgs(), names) {
		t.Fatal("valid flag set rejected")
	}
	if exactFlags(append(validArgs(), "--bundle=x"), names) {
		t.Fatal("duplicate accepted")
	}
}

func TestCanonicalSuccessAndShortWrite(t *testing.T) {
	document := validReceiptDocument(t)
	var stdout, stderr bytes.Buffer
	deps := dependencies{time.Second, func(context.Context, options) ([]byte, error) { return document, nil }}
	if exit := realMain(validArgs(), &stdout, &stderr, deps); exit != 0 || !bytes.Equal(stdout.Bytes(), append(append([]byte{}, document...), '\n')) || stderr.Len() != 0 {
		t.Fatalf("exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
	}
	stderr.Reset()
	if exit := realMain(validArgs(), shortWriter{}, &stderr, deps); exit != 47 || stderr.String() != `{"class":"CONTROL_EVIDENCE_INTERNAL_UNAVAILABLE"}`+"\n" {
		t.Fatalf("exit=%d stderr=%q", exit, stderr.String())
	}
}

func TestReadRegularRejectsSymlinkAndOversize(t *testing.T) {
	directory := t.TempDir()
	regular := filepath.Join(directory, "input.json")
	if err := os.WriteFile(regular, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if raw, err := readRegular(context.Background(), regular, 8); err != nil || string(raw) != "{}" {
		t.Fatalf("regular: %q %v", raw, err)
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

func validReceiptDocument(t *testing.T) []byte {
	t.Helper()
	observed := "2026-08-08T08:00:00.000000Z"
	until := "2026-08-08T08:05:00.000000Z"
	makeEvidence := func(dimension string, index int) finalitycontrol.EvidenceReceiptV1 {
		suffix := string(rune('a' + index))
		value := finalitycontrol.EvidenceReceiptV1{EvidenceID: "evidence-" + string(rune('a'+index)), Dimension: dimension, IssuerID: "issuer-1", IssuerTrustRootID: "root-1", KeyID: "key-1", ChallengeNonce: testNonce(byte(index + 1)), SourceEvidenceSHA256: testSHA("source" + string(rune('a'+index))), StatementSHA256: testSHA("statement" + string(rune('a'+index))), SignatureSHA256: testSHA("signature" + string(rune('a'+index))), ObservedAt: observed, ValidFrom: observed, ValidUntil: "2026-08-08T08:20:00.000000Z"}
		switch dimension {
		case finalitycontrol.DimensionLegal:
			value.LegalClaims = &finalitycontrol.LegalClaimsV1{EntityID: "entity-" + suffix, Jurisdiction: "hk", ControllingEntityID: "controller-" + suffix, EvidenceIssuerID: "issuer-1"}
		case finalitycontrol.DimensionCloud:
			value.CloudClaims = &finalitycontrol.CloudClaimsV1{ProviderName: "cloud", AccountOrTenantControlID: "tenant-" + suffix, ControllingAdminID: "admin-" + suffix}
		case finalitycontrol.DimensionSubscription:
			value.SubscriptionClaims = &finalitycontrol.SubscriptionClaimsV1{APISubscriptionID: "subscription-" + suffix, CredentialAdministratorID: "credential-admin-" + suffix, BillingControlID: "billing-" + suffix}
		case finalitycontrol.DimensionBackend:
			value.BackendClaims = &finalitycontrol.BackendClaimsV1{ImplementationID: "java-tron", DeploymentID: "deployment-" + suffix, ClusterOrControlPlaneID: "cluster-" + suffix}
		}
		return value
	}
	dimensions := []string{finalitycontrol.DimensionLegal, finalitycontrol.DimensionCloud, finalitycontrol.DimensionSubscription, finalitycontrol.DimensionBackend}
	makeSource := func(slot string, offset int) finalitycontrol.SourceReceiptV1 {
		value := finalitycontrol.SourceReceiptV1{Slot: slot}
		for index := range dimensions {
			value.Evidence[index] = makeEvidence(dimensions[index], offset+index)
		}
		copyValue := value
		raw, _ := json.Marshal(copyValue)
		value.SourceSHA256 = testDomainSHA(finalitycontrol.SourceDomainV1, removeLastEmpty(raw, `,"source_sha256":""}`))
		return value
	}
	receipt := finalitycontrol.ReceiptV1{Schema: finalitycontrol.ReceiptSchemaV1, VerificationPolicyVersion: 1, Stage1BundleSHA256: testSHA("bundle"), Stage2B1ReceiptSHA256: testSHA("network"), Stage1Nonce: testNonce(90), TrustStoreSHA256: testSHA("trust"), VerifierBuildSHA256: testSHA("build"), CorrelatedIssuer: true, Sources: [2]finalitycontrol.SourceReceiptV1{makeSource("A", 0), makeSource("B", 4)}, ObservedAt: observed, ValidFrom: observed, ValidUntil: until}
	copyValue := receipt
	raw, _ := json.Marshal(copyValue)
	receipt.ReceiptSHA256 = testDomainSHA(finalitycontrol.ReceiptDomainV1, removeLastEmpty(raw, `,"receipt_sha256":""}`))
	document, err := finalitycontrol.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return document
}
func testSHA(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}
func testNonce(value byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32))
}
func testDomainSHA(domain string, raw []byte) string {
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(domain))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(raw)
	return hex.EncodeToString(hasher.Sum(nil))
}
func removeLastEmpty(raw []byte, suffix string) []byte {
	return append(append([]byte{}, raw[:len(raw)-len(suffix)]...), '}')
}

func unavailable(context.Context, options) ([]byte, error) { return nil, errors.New("unavailable") }
func validArgs() []string {
	args := []string{"--bundle", `C:\bundle.json`, "--stage2b1-receipt", `C:\stage2b1.json`, "--issuer-trust-store", `C:\trust.json`, "--issuer-trust-store-sha256", strings.Repeat("a", 64), "--verifier-build-sha256", strings.Repeat("b", 64)}
	for _, name := range []string{"a-legal", "a-cloud", "a-subscription", "a-backend", "b-legal", "b-cloud", "b-subscription", "b-backend"} {
		args = append(args, "--evidence-"+name, `C:\`+name+`.json`)
	}
	return args
}
func replaceArg(args []string, name, value string) []string {
	result := append([]string{}, args...)
	for index := range result {
		if result[index] == name {
			result[index+1] = value
			break
		}
	}
	return result
}
