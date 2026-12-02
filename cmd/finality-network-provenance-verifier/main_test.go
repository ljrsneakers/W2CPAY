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
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitynetwork"
)

func TestRealMainStableFailureClasses(t *testing.T) {
	tests := []struct {
		class finalitynetwork.FailureClass
		exit  int
	}{
		{finalitynetwork.FailureStage2A, exitStage2A}, {finalitynetwork.FailureBGP, exitBGP},
		{finalitynetwork.FailureRPKI, exitRPKI}, {finalitynetwork.FailureRDAP, exitRDAP},
		{finalitynetwork.FailureMismatch, exitMismatch}, {finalitynetwork.FailureCollision, exitCollision},
		{finalitynetwork.FailureTime, exitTime}, {finalitynetwork.FailureUnavailable, exitUnavailable},
	}
	for _, test := range tests {
		t.Run(string(test.class), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			exit := realMain(validArgs(), &stdout, &stderr, dependencies{time.Second, func(context.Context, options) ([]byte, error) {
				return nil, &finalitynetwork.Failure{Class: test.class}
			}})
			if exit != test.exit || stdout.Len() != 0 || stderr.String() != "{\"class\":\""+string(test.class)+"\"}\n" {
				t.Fatalf("exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
			}
		})
	}
}

func TestRealMainRejectsBadFlagsPinsPanicTimeoutAndMalformedReceipt(t *testing.T) {
	tests := []struct {
		name string
		args []string
		deps dependencies
		exit int
	}{
		{"missing", validArgs()[:len(validArgs())-2], dependencies{time.Second, noResult}, exitStage2A},
		{"duplicate", append(validArgs(), "--bundle", `C:\other.json`), dependencies{time.Second, noResult}, exitStage2A},
		{"bad pin", replaceArgument(validArgs(), "--iana-ipv4-bootstrap-sha256", strings.Repeat("1", 64)), dependencies{time.Second, noResult}, exitUnavailable},
		{"panic", validArgs(), dependencies{time.Second, func(context.Context, options) ([]byte, error) { panic("secret") }}, exitUnavailable},
		{"timeout", validArgs(), dependencies{time.Millisecond, func(ctx context.Context, _ options) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }}, exitUnavailable},
		{"malformed", validArgs(), dependencies{time.Second, func(context.Context, options) ([]byte, error) { return []byte(`{"schema":"wrong"}`), nil }}, exitUnavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if exit := realMain(test.args, &stdout, &stderr, test.deps); exit != test.exit || stdout.Len() != 0 ||
				stderr.Len() == 0 || stderr.Len() > 128 || strings.Contains(stderr.String(), "secret") {
				t.Fatalf("exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
			}
		})
	}
}

func TestRealMainCanonicalSuccessAndShortWrite(t *testing.T) {
	document := validNetworkDocument(t)
	var stdout, stderr bytes.Buffer
	exit := realMain(validArgs(), &stdout, &stderr, dependencies{time.Second, func(context.Context, options) ([]byte, error) {
		return document, nil
	}})
	if exit != exitSuccess || !bytes.Equal(stdout.Bytes(), append(append([]byte(nil), document...), '\n')) || stderr.Len() != 0 {
		t.Fatalf("exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
	}
	stderr.Reset()
	exit = realMain(validArgs(), shortWriter{}, &stderr, dependencies{time.Second, func(context.Context, options) ([]byte, error) {
		return document, nil
	}})
	if exit != exitUnavailable || stderr.String() != "{\"class\":\"NETWORK_INTERNAL_UNAVAILABLE\"}\n" {
		t.Fatalf("exit=%d stderr=%q", exit, stderr.String())
	}
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, io.ErrShortWrite }

func validNetworkDocument(t *testing.T) []byte {
	t.Helper()
	observed := "2026-08-08T08:00:00.000000Z"
	makeSource := func(slot, endpoint, hostname, ip, route string, asn uint32, service, handle, start, end, label string) finalitynetwork.SourceReceiptV1 {
		owner := "rir:" + service + ":" + handle
		source := finalitynetwork.SourceReceiptV1{
			Slot: slot, EndpointID: endpoint, Hostname: hostname, OriginASN: asn, NetworkOwnerID: owner,
			Prefixes: []finalitynetwork.PrefixReceiptV1{{
				IPPrefix: ip, RoutedPrefix: route, OriginASN: asn,
				ASNHolderSHA256: testDigest(label + "-holder"), BGPEvidenceSHA256: testDigest(label + "-bgp"),
				RPKIStatus: "valid", RPKIEvidenceSHA256: testDigest(label + "-rpki"),
				RDAPServiceHost: service, RDAPHandle: handle, NetworkOwnerID: owner,
				RDAPStartAddress: start, RDAPEndAddress: end, RDAPEvidenceSHA256: testDigest(label + "-rdap"),
				BGPObservedAt: observed, RPKIObservedAt: observed, RDAPObservedAt: observed,
			}},
		}
		payload := struct {
			Slot           string                            `json:"slot"`
			EndpointID     string                            `json:"endpoint_id"`
			Hostname       string                            `json:"hostname"`
			OriginASN      uint32                            `json:"origin_asn"`
			NetworkOwnerID string                            `json:"network_owner_id"`
			Prefixes       []finalitynetwork.PrefixReceiptV1 `json:"prefixes"`
		}{source.Slot, source.EndpointID, source.Hostname, source.OriginASN, source.NetworkOwnerID, source.Prefixes}
		source.SourceSHA256 = domainDigest(t, finalitynetwork.SourceDomainV1, payload)
		return source
	}
	receipt := finalitynetwork.ReceiptV1{
		Schema: finalitynetwork.ReceiptSchemaV1, VerificationPolicyVersion: finalitynetwork.PolicyVersionV1,
		Stage1BundleSHA256: testDigest("bundle"), Stage2AReceiptSHA256: testDigest("stage2a"),
		Stage1Nonce:             base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
		ObservationOperator:     finalitynetwork.ObserverRIPEStatV1,
		IANAIPv4BootstrapSHA256: finalitynetwork.IANAIPv4BootstrapSHA256V1,
		IANAIPv6BootstrapSHA256: finalitynetwork.IANAIPv6BootstrapSHA256V1,
		Sources: [2]finalitynetwork.SourceReceiptV1{
			makeSource("A", "11111111-1111-4111-8111-111111111111", "provider-a.com", "8.8.8.8/32", "8.8.8.0/24", 15169, "arin.net", "net-a", "8.8.8.0", "8.8.8.255", "a"),
			makeSource("B", "22222222-2222-4222-8222-222222222222", "provider-b.com", "1.1.1.1/32", "1.1.1.0/24", 13335, "apnic.net", "net-b", "1.1.1.0", "1.1.1.255", "b"),
		},
		SingleRoutingObserverLimit: true, VerifierBuildSHA256: testDigest("build"),
		ObservedAt: observed, ValidFrom: observed, ValidUntil: "2026-08-08T08:05:00.000000Z",
	}
	payload := struct {
		Schema                     string                             `json:"schema"`
		VerificationPolicyVersion  uint64                             `json:"verification_policy_version"`
		Stage1BundleSHA256         string                             `json:"stage1_bundle_sha256"`
		Stage2AReceiptSHA256       string                             `json:"stage2a_receipt_sha256"`
		Stage1Nonce                string                             `json:"stage1_nonce"`
		ObservationOperator        string                             `json:"observation_operator"`
		IANAIPv4BootstrapSHA256    string                             `json:"iana_ipv4_bootstrap_sha256"`
		IANAIPv6BootstrapSHA256    string                             `json:"iana_ipv6_bootstrap_sha256"`
		Sources                    [2]finalitynetwork.SourceReceiptV1 `json:"sources"`
		SingleRoutingObserverLimit bool                               `json:"single_routing_observer_limit"`
		VerifierBuildSHA256        string                             `json:"verifier_build_sha256"`
		ObservedAt                 string                             `json:"observed_at"`
		ValidFrom                  string                             `json:"valid_from"`
		ValidUntil                 string                             `json:"valid_until"`
	}{receipt.Schema, receipt.VerificationPolicyVersion, receipt.Stage1BundleSHA256, receipt.Stage2AReceiptSHA256, receipt.Stage1Nonce, receipt.ObservationOperator, receipt.IANAIPv4BootstrapSHA256, receipt.IANAIPv6BootstrapSHA256, receipt.Sources, receipt.SingleRoutingObserverLimit, receipt.VerifierBuildSHA256, receipt.ObservedAt, receipt.ValidFrom, receipt.ValidUntil}
	receipt.ReceiptSHA256 = domainDigest(t, finalitynetwork.ReceiptDomainV1, payload)
	document, err := finalitynetwork.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return document
}

func domainDigest(t *testing.T, domain string, payload any) string {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(domain))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(raw)
	return hex.EncodeToString(hasher.Sum(nil))
}

func testDigest(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func noResult(context.Context, options) ([]byte, error) { return nil, errors.New("unavailable") }

func validArgs() []string {
	return []string{
		"--bundle", `C:\bundle.json`, "--stage2a-receipt", `C:\stage2a.json`,
		"--verifier-build-sha256", strings.Repeat("a", 64),
		"--iana-ipv4-bootstrap-sha256", finalitynetwork.IANAIPv4BootstrapSHA256V1,
		"--iana-ipv6-bootstrap-sha256", finalitynetwork.IANAIPv6BootstrapSHA256V1,
	}
}

func replaceArgument(args []string, name, value string) []string {
	result := append([]string(nil), args...)
	for index := range result {
		if result[index] == name && index+1 < len(result) {
			result[index+1] = value
			break
		}
	}
	return result
}
