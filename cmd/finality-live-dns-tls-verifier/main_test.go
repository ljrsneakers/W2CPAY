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

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitylive"
)

func TestRealMainStableFailureClasses(t *testing.T) {
	args := validArgs()
	tests := []struct {
		name  string
		err   error
		exit  int
		class finalitylive.FailureClass
	}{
		{"stage1", &finalitylive.Failure{Class: finalitylive.FailureStage1}, exitStage1, finalitylive.FailureStage1},
		{"dns invalid", &finalitylive.Failure{Class: finalitylive.FailureDNSInvalid}, exitDNSInvalid, finalitylive.FailureDNSInvalid},
		{"dns mismatch", &finalitylive.Failure{Class: finalitylive.FailureDNSMismatch}, exitDNSMismatch, finalitylive.FailureDNSMismatch},
		{"tls", &finalitylive.Failure{Class: finalitylive.FailureTLSInvalid}, exitTLSInvalid, finalitylive.FailureTLSInvalid},
		{"collision", &finalitylive.Failure{Class: finalitylive.FailureCollision}, exitCollision, finalitylive.FailureCollision},
		{"time", &finalitylive.Failure{Class: finalitylive.FailureTime}, exitTime, finalitylive.FailureTime},
		{"unknown", errors.New("secret provider detail"), exitUnavailable, finalitylive.FailureUnavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			exit := realMain(args, &stdout, &stderr, dependencies{
				timeout: time.Second,
				verify:  func(context.Context, options) ([]byte, error) { return nil, test.err },
			})
			if exit != test.exit || stdout.Len() != 0 ||
				stderr.String() != "{\"class\":\""+string(test.class)+"\"}\n" ||
				strings.Contains(stderr.String(), "secret") {
				t.Fatalf("exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
			}
		})
	}
}

func TestRealMainRejectsFlagsPanicTimeoutAndMalformedSuccess(t *testing.T) {
	tests := []struct {
		name string
		args []string
		deps dependencies
		exit int
	}{
		{"missing flag", validArgs()[:len(validArgs())-2], dependencies{time.Second, func(context.Context, options) ([]byte, error) { return nil, nil }}, exitStage1},
		{"duplicate flag", append(validArgs(), "--bundle", "C:\\duplicate"), dependencies{time.Second, func(context.Context, options) ([]byte, error) { return nil, nil }}, exitStage1},
		{"panic", validArgs(), dependencies{time.Second, func(context.Context, options) ([]byte, error) { panic("secret") }}, exitUnavailable},
		{"timeout", validArgs(), dependencies{time.Millisecond, func(ctx context.Context, _ options) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }}, exitUnavailable},
		{"malformed receipt", validArgs(), dependencies{time.Second, func(context.Context, options) ([]byte, error) { return []byte(`{"schema":"wrong"}`), nil }}, exitUnavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if exit := realMain(test.args, &stdout, &stderr, test.deps); exit != test.exit || stdout.Len() != 0 || stderr.Len() > 128 {
				t.Fatalf("exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
			}
		})
	}
}

func TestRealMainWritesExactlyOneCanonicalLineAndDetectsShortWrite(t *testing.T) {
	document := validLiveReceiptDocument(t)
	var stdout, stderr bytes.Buffer
	exit := realMain(validArgs(), &stdout, &stderr, dependencies{
		timeout: time.Second,
		verify:  func(context.Context, options) ([]byte, error) { return document, nil },
	})
	if exit != exitSuccess || !bytes.Equal(stdout.Bytes(), append(append([]byte(nil), document...), '\n')) || stderr.Len() != 0 {
		t.Fatalf("exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
	}

	stderr.Reset()
	exit = realMain(validArgs(), shortWriter{}, &stderr, dependencies{
		timeout: time.Second,
		verify:  func(context.Context, options) ([]byte, error) { return document, nil },
	})
	if exit != exitUnavailable || stderr.String() != "{\"class\":\"LIVE_INTERNAL_UNAVAILABLE\"}\n" {
		t.Fatalf("short write exit=%d stderr=%q", exit, stderr.String())
	}
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, io.ErrShortWrite }

func validLiveReceiptDocument(t *testing.T) []byte {
	t.Helper()
	observed := "2026-08-08T08:00:00.000000Z"
	probeTime := observed
	notBefore := "2026-08-08T07:00:00.000000Z"
	notAfter := "2026-08-09T08:00:00.000000Z"
	makeSource := func(slot, endpointID, hostname, cname, prefix, cert, spki, issuer string) finalitylive.SourceReceiptV1 {
		source := finalitylive.SourceReceiptV1{
			Slot: slot, EndpointID: endpointID, EndpointOrigin: "https://" + hostname,
			Hostname: hostname, CNAMEChain: []string{hostname, cname}, PublicPrefixes: []string{prefix},
			Resolvers: [2]finalitylive.ResolverReceiptV1{
				{OperatorID: finalitylive.ResolverCloudflareV1, EvidenceSHA256: strings.Repeat("a", 64), ObservedAt: observed},
				{OperatorID: finalitylive.ResolverGoogleV1, EvidenceSHA256: strings.Repeat("b", 64), ObservedAt: observed},
			},
			TLSProbes: []finalitylive.TLSProbeReceiptV1{{
				IPPrefix: prefix, RemoteIPPrefix: prefix, TLSVersion: "TLS1.3", NegotiatedProtocol: "h2",
				LeafCertificateSHA256: cert, LeafSPKISHA256: spki, IssuerSHA256: issuer,
				NotBefore: notBefore, NotAfter: notAfter, ObservedAt: probeTime,
			}},
		}
		payload := struct {
			Slot           string                            `json:"slot"`
			EndpointID     string                            `json:"endpoint_id"`
			EndpointOrigin string                            `json:"endpoint_origin"`
			Hostname       string                            `json:"hostname"`
			CNAMEChain     []string                          `json:"cname_chain"`
			PublicPrefixes []string                          `json:"public_prefixes"`
			Resolvers      [2]finalitylive.ResolverReceiptV1 `json:"resolvers"`
			TLSProbes      []finalitylive.TLSProbeReceiptV1  `json:"tls_probes"`
		}{source.Slot, source.EndpointID, source.EndpointOrigin, source.Hostname, source.CNAMEChain, source.PublicPrefixes, source.Resolvers, source.TLSProbes}
		source.SourceSHA256 = testDomainDigest(t, finalitylive.SourceDomainV1, payload)
		return source
	}
	receipt := finalitylive.ReceiptV1{
		Schema: finalitylive.ReceiptSchemaV1, VerificationPolicyVersion: finalitylive.PolicyVersionV1,
		Stage1BundleSHA256: strings.Repeat("1", 64), Stage1ReceiptSHA256: strings.Repeat("2", 64),
		Stage1SourceSetSHA256: strings.Repeat("3", 64),
		Stage1Nonce:           base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
		ResolverOperators:     [2]string{finalitylive.ResolverCloudflareV1, finalitylive.ResolverGoogleV1},
		Sources: [2]finalitylive.SourceReceiptV1{
			makeSource("A", "11111111-1111-4111-8111-111111111111", "provider-a.com", "edge-a.net", "8.8.8.8/32", strings.Repeat("4", 64), strings.Repeat("5", 64), strings.Repeat("6", 64)),
			makeSource("B", "22222222-2222-4222-8222-222222222222", "provider-b.com", "edge-b.net", "1.1.1.1/32", strings.Repeat("7", 64), strings.Repeat("8", 64), strings.Repeat("9", 64)),
		},
		VerifierBuildSHA256: strings.Repeat("c", 64), ObservedAt: observed,
		ValidFrom: observed, ValidUntil: "2026-08-08T08:05:00.000000Z",
	}
	payload := struct {
		Schema                    string                          `json:"schema"`
		VerificationPolicyVersion uint64                          `json:"verification_policy_version"`
		Stage1BundleSHA256        string                          `json:"stage1_bundle_sha256"`
		Stage1ReceiptSHA256       string                          `json:"stage1_receipt_sha256"`
		Stage1SourceSetSHA256     string                          `json:"stage1_source_set_sha256"`
		Stage1Nonce               string                          `json:"stage1_nonce"`
		ResolverOperators         [2]string                       `json:"resolver_operators"`
		Sources                   [2]finalitylive.SourceReceiptV1 `json:"sources"`
		VerifierBuildSHA256       string                          `json:"verifier_build_sha256"`
		ObservedAt                string                          `json:"observed_at"`
		ValidFrom                 string                          `json:"valid_from"`
		ValidUntil                string                          `json:"valid_until"`
	}{receipt.Schema, receipt.VerificationPolicyVersion, receipt.Stage1BundleSHA256, receipt.Stage1ReceiptSHA256, receipt.Stage1SourceSetSHA256, receipt.Stage1Nonce, receipt.ResolverOperators, receipt.Sources, receipt.VerifierBuildSHA256, receipt.ObservedAt, receipt.ValidFrom, receipt.ValidUntil}
	receipt.ReceiptSHA256 = testDomainDigest(t, finalitylive.ReceiptDomainV1, payload)
	document, err := finalitylive.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return document
}

func testDomainDigest(t *testing.T, domain string, payload any) string {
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

func validArgs() []string {
	digest := strings.Repeat("1", 64)
	return []string{
		"--bundle", `C:\bundle.json`,
		"--signature-a", `C:\a.json`,
		"--signature-b", `C:\b.json`,
		"--trust-store", `C:\trust.json`,
		"--trust-store-sha256", digest,
		"--stage1-verifier-build-sha256", digest,
		"--live-verifier-build-sha256", digest,
	}
}
