package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitysecondobserver"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestStableFailureExits(t *testing.T) {
	classes := []finalitysecondobserver.FailureClass{finalitysecondobserver.FailureStage2B1, finalitysecondobserver.FailureRouteViews, finalitysecondobserver.FailureAmbiguous, finalitysecondobserver.FailureRoutinator, finalitysecondobserver.FailureDisagreement, finalitysecondobserver.FailureTime, finalitysecondobserver.FailureTrustPin, finalitysecondobserver.FailureInternal}
	for _, class := range classes {
		var stdout, stderr bytes.Buffer
		exit := realMain(validArgs(), &stdout, &stderr, dependencies{time.Second, func(context.Context, options) ([]byte, error) {
			return nil, &finalitysecondobserver.Failure{Class: class}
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
	}{{"missing", validArgs()[:len(validArgs())-2], dependencies{time.Second, nil}, 50}, {"duplicate", append(validArgs(), "--bundle=x"), dependencies{time.Second, nil}, 50}, {"panic", validArgs(), dependencies{time.Second, func(context.Context, options) ([]byte, error) { panic("secret") }}, 57}, {"timeout", validArgs(), dependencies{time.Millisecond, func(ctx context.Context, _ options) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }}, 57}, {"malformed", validArgs(), dependencies{time.Second, func(context.Context, options) ([]byte, error) { return []byte(`{"wrong":true}`), nil }}, 57}}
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
	if exit := realMain(validArgs(), shortWriter{}, &stderr, deps); exit != 57 || stderr.String() != `{"class":"SECOND_OBSERVER_INTERNAL_UNAVAILABLE"}`+"\n" {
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
		t.Fatalf("regular=%q err=%v", raw, err)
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
	makePrefix := func(host, routed string, asn uint32, label string) finalitysecondobserver.PrefixReceiptV1 {
		peers := []finalitysecondobserver.PeerReceiptV1{{PeerASN: 15169, PeerAddress: "8.8.4.4", CollectorID: "rv-a", ASPathSHA256: testSHA("path-a-" + label), ObservedAt: observed}, {PeerASN: 13335, PeerAddress: "1.0.0.1", CollectorID: "rv-b", ASPathSHA256: testSHA("path-b-" + label), ObservedAt: observed}, {PeerASN: 19281, PeerAddress: "9.9.9.9", CollectorID: "rv-b", ASPathSHA256: testSHA("path-c-" + label), ObservedAt: observed}}
		value := finalitysecondobserver.PrefixReceiptV1{HostPrefix: host, RoutedPrefix: routed, OriginASN: asn, ReportingPeerCount: 3, CollectorCount: 2, CollectorIDs: []string{"rv-a", "rv-b"}, PeerSetSHA256: testPeerSetDigest(peers), RouteViewsEvidenceSHA256: testSHA("route-" + label), RoutinatorInstanceID: "routinator-a", RoutinatorBuildSHA256: testSHA("r-build"), RoutinatorTALSetSHA256: testSHA("tal"), RoutinatorSyncEvidenceSHA256: testSHA("sync"), RoutinatorEvidenceSHA256: testSHA("rpki-" + label), RPKIValidity: "valid", Peers: peers, ObservedAt: observed}
		value.PrefixSHA256 = testObjectDigest(finalitysecondobserver.PrefixDomainV1, value, `,"prefix_sha256":""}`)
		return value
	}
	makeSource := func(slot, endpoint string, prefix finalitysecondobserver.PrefixReceiptV1) finalitysecondobserver.SourceReceiptV1 {
		value := finalitysecondobserver.SourceReceiptV1{Slot: slot, EndpointID: endpoint, Prefixes: []finalitysecondobserver.PrefixReceiptV1{prefix}}
		value.SourceSHA256 = testObjectDigest(finalitysecondobserver.SourceDomainV1, value, `,"source_sha256":""}`)
		return value
	}
	receipt := finalitysecondobserver.ReceiptV1{Schema: finalitysecondobserver.ReceiptSchemaV1, VerificationPolicyVersion: 1, Stage1BundleSHA256: testSHA("bundle"), Stage2B1ReceiptSHA256: testSHA("stage2b1"), Stage1Nonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)), RouteViewsOrigin: finalitysecondobserver.RouteViewsOriginV1, Sources: [2]finalitysecondobserver.SourceReceiptV1{makeSource("A", "endpoint-a", makePrefix("8.8.8.8/32", "8.8.8.0/24", 15169, "a")), makeSource("B", "endpoint-b", makePrefix("1.1.1.1/32", "1.1.1.0/24", 13335, "b"))}, RoutingObserversAgree: true, VerifierBuildSHA256: testSHA("build"), ObservedAt: observed, ValidFrom: observed, ValidUntil: "2026-08-08T08:05:00.000000Z"}
	receipt.ReceiptSHA256 = testObjectDigest(finalitysecondobserver.ReceiptDomainV1, receipt, `,"receipt_sha256":""}`)
	raw, err := finalitysecondobserver.CanonicalReceiptV1(receipt)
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
func testPeerSetDigest(peers []finalitysecondobserver.PeerReceiptV1) string {
	var raw []byte
	for _, peer := range peers {
		raw = append(raw, []byte(peer.CollectorID+"\x00"+strconv.FormatUint(uint64(peer.PeerASN), 10)+"\x00"+peer.PeerAddress+"\x00"+peer.ASPathSHA256+"\x00"+peer.ObservedAt+"\n")...)
	}
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(finalitysecondobserver.PeerSetDomainV1))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(raw)
	return hex.EncodeToString(hasher.Sum(nil))
}
func validArgs() []string {
	return []string{"--bundle", `C:\bundle.json`, "--stage2b1-receipt", `C:\network.json`, "--routinator-sync-status", `C:\sync.json`, "--routinator-sync-status-sha256", strings.Repeat("a", 64), "--verifier-build-sha256", strings.Repeat("b", 64), "--routinator-origin", "https://routinator.example"}
}
