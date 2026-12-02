package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityegressnetwork"
)

func TestStableFailureExits(t *testing.T) {
	classes := []finalityegressnetwork.FailureClass{finalityegressnetwork.FailurePredecessor, finalityegressnetwork.FailureRIPEStat, finalityegressnetwork.FailureRouteViews, finalityegressnetwork.FailureAmbiguous, finalityegressnetwork.FailureRPKI, finalityegressnetwork.FailureRDAP, finalityegressnetwork.FailureDisagreement, finalityegressnetwork.FailureCollision, finalityegressnetwork.FailureTime, finalityegressnetwork.FailureTrust, finalityegressnetwork.FailureInternal}
	for _, class := range classes {
		var stdout, stderr bytes.Buffer
		exit := realMain(validArgs(), &stdout, &stderr, dependencies{time.Second, func(context.Context, options) ([]byte, error) {
			return nil, &finalityegressnetwork.Failure{Class: class}
		}})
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
	}{{"missing", validArgs()[:len(validArgs())-2], dependencies{time.Second, nil}, 80}, {"duplicate", append(validArgs(), "--stage2c-receipt=x"), dependencies{time.Second, nil}, 80}, {"panic", validArgs(), dependencies{time.Second, func(context.Context, options) ([]byte, error) { panic("secret") }}, 90}, {"timeout", validArgs(), dependencies{time.Millisecond, func(ctx context.Context, _ options) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }}, 90}, {"malformed", validArgs(), dependencies{time.Second, func(context.Context, options) ([]byte, error) { return []byte(`{"wrong":true}`), nil }}, 90}}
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
	if exit := realMain(validArgs(), shortWriter{}, &stderr, deps); exit != 90 || stderr.String() != `{"class":"EGRESS_NETWORK_INTERNAL_UNAVAILABLE"}`+"\n" {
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

func TestValidationHelpersFailClosed(t *testing.T) {
	if !validSHA(strings.Repeat("a", 64)) || validSHA(strings.Repeat("0", 64)) || validSHA(strings.Repeat("A", 64)) || validSHA("bad") {
		t.Fatal("SHA validation mismatch")
	}
	if !exactFlags(validArgs()) || exactFlags(append(validArgs(), "--stage2d1-receipt=x")) {
		t.Fatal("exact flag validation mismatch")
	}
	if _, err := canonicalLine([]byte("{}\n")); err == nil {
		t.Fatal("newline document accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	path := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegular(ctx, path, 8); err == nil {
		t.Fatal("cancelled read accepted")
	}
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, io.ErrShortWrite }
func validArgs() []string {
	return []string{"--stage2c-receipt", `C:\runtime.json`, "--stage2d1-receipt", `C:\egress.json`, "--observer-manifest", `C:\manifest.json`, "--observer-manifest-sha256", strings.Repeat("c", 64), "--routinator-sync-status", `C:\sync.json`, "--routinator-sync-status-sha256", strings.Repeat("a", 64), "--verifier-build-sha256", strings.Repeat("b", 64), "--routinator-origin", "https://routinator.example"}
}

func validReceiptDocument(t *testing.T) []byte {
	t.Helper()
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	makeSource := func(slot, suffix, host, route, owner string, asn uint32) finalityegressnetwork.SourceReceiptV1 {
		value := finalityegressnetwork.SourceReceiptV1{SourceSlot: slot, Stage2CSourceSHA256: testSHA("runtime-source-" + suffix), Stage2D1SourceSHA256: testSHA("egress-source-" + suffix), HostPrefix: host, RoutedPrefix: route, OriginASN: asn, NetworkOwnerID: owner, RIPEStatEvidenceSHA256: testSHA("ripe-" + suffix), RouteViewsEvidenceSHA256: testSHA("views-" + suffix), RouteViewsPeerSetSHA256: testSHA("peers-" + suffix), RoutinatorSyncEvidenceSHA256: testSHA("sync-" + suffix), RoutinatorEvidenceSHA256: testSHA("rpki-" + suffix), RDAPEvidenceSHA256: testSHA("rdap-" + suffix), ObservedAt: testTime(now)}
		value.SourceSHA256 = testObjectDigest(finalityegressnetwork.SourceDomainV1, value, `,"source_sha256":""}`)
		return value
	}
	receipt := finalityegressnetwork.ReceiptV1{Schema: finalityegressnetwork.ReceiptSchemaV1, VerificationPolicyVersion: 1, Stage2CReceiptSHA256: testSHA("runtime"), Stage2D1ReceiptSHA256: testSHA("egress"), ObserverManifestSHA256: testSHA("manifest"), IANAIPv4BootstrapSHA256: testSHA("v4"), IANAIPv6BootstrapSHA256: testSHA("v6"), RoutinatorInstanceID: "routinator-a", RoutinatorBuildSHA256: testSHA("r-build"), RoutinatorTALSetSHA256: testSHA("tal"), RoutinatorSPKISHA256: testSHA("spki"), VerifierBuildSHA256: testSHA("build"), Sources: [2]finalityegressnetwork.SourceReceiptV1{makeSource("A", "a", "8.8.8.8/32", "8.8.8.0/24", "rir:arin.net:net-a", 15169), makeSource("B", "b", "1.1.1.1/32", "1.1.1.0/24", "rir:apnic.net:net-b", 13335)}, ObservedAt: testTime(now), ValidFrom: testTime(now), ValidUntil: testTime(now.Add(time.Minute))}
	receipt.ReceiptSHA256 = testObjectDigest(finalityegressnetwork.ReceiptDomainV1, receipt, `,"receipt_sha256":""}`)
	raw, err := finalityegressnetwork.CanonicalReceiptV1(receipt)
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
