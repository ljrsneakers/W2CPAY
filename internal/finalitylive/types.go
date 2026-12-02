// Package finalitylive implements the isolated H1 Stage 2a live DNS/TLS
// binding candidate. It has no database, payment, queue or deployment write
// capability.
package finalitylive

import (
	"context"
	"errors"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
)

const (
	PolicyVersionV1 uint64 = 1

	ReceiptSchemaV1 = "w2cpay.finality-live-dns-tls-receipt.v1"
	ReceiptDomainV1 = "W2CPAY_FINALITY_LIVE_DNS_TLS_RECEIPT_V1"
	SourceDomainV1  = "W2CPAY_FINALITY_LIVE_DNS_TLS_SOURCE_V1"

	ResolverCloudflareV1 = "cloudflare"
	ResolverGoogleV1     = "google"
)

type FailureClass string

const (
	FailureStage1      FailureClass = "STAGE1_VERIFICATION_INVALID"
	FailureDNSInvalid  FailureClass = "LIVE_DNS_INVALID"
	FailureDNSMismatch FailureClass = "LIVE_DNS_MISMATCH"
	FailureTLSInvalid  FailureClass = "LIVE_TLS_INVALID"
	FailureCollision   FailureClass = "LIVE_CONTROL_COLLISION"
	FailureTime        FailureClass = "LIVE_TIME_INVALID"
	FailureUnavailable FailureClass = "LIVE_INTERNAL_UNAVAILABLE"
)

type ReasonCode string

const (
	ReasonStage1Invalid   ReasonCode = "STAGE1_INVALID"
	ReasonDNSInvalid      ReasonCode = "DNS_INVALID"
	ReasonDNSMismatch     ReasonCode = "DNS_MISMATCH"
	ReasonTLSInvalid      ReasonCode = "TLS_INVALID"
	ReasonControlOverlap  ReasonCode = "CONTROL_OVERLAP"
	ReasonTimeInvalid     ReasonCode = "TIME_INVALID"
	ReasonContextInvalid  ReasonCode = "CONTEXT_INVALID"
	ReasonDependencyPanic ReasonCode = "DEPENDENCY_PANIC"
)

type Failure struct {
	Class  FailureClass
	Reason ReasonCode
}

func (failure *Failure) Error() string {
	if failure == nil {
		return "finality live verification failed"
	}
	return "finality live verification failed: " + string(failure.Class)
}

func fail(class FailureClass, reason ReasonCode) error {
	return &Failure{Class: class, Reason: reason}
}

func ClassOf(err error) FailureClass {
	var failure *Failure
	if errors.As(err, &failure) && failure != nil {
		return failure.Class
	}
	return FailureUnavailable
}

type Config struct {
	VerifierBuildSHA256 string
}

type Stage1Verifier interface {
	Verify(
		context.Context,
		time.Time,
		[]byte,
		[]byte,
		[]byte,
	) (finalityadmission.ReceiptV1, error)
}

type DNSObservation struct {
	OperatorID     string
	Hostname       string
	CNAMEChain     []string
	PublicPrefixes []string
	EvidenceSHA256 string
	ObservedAt     time.Time
}

type DNSResolver interface {
	OperatorID() string
	Resolve(context.Context, string) (DNSObservation, error)
}

type TLSObservation struct {
	IPPrefix              string
	RemoteIPPrefix        string
	TLSVersion            string
	NegotiatedProtocol    string
	LeafCertificateSHA256 string
	LeafSPKISHA256        string
	IssuerSHA256          string
	NotBefore             time.Time
	NotAfter              time.Time
	ObservedAt            time.Time
}

type TLSProber interface {
	Probe(context.Context, string, string) (TLSObservation, error)
}

type ResolverReceiptV1 struct {
	OperatorID     string `json:"operator_id"`
	EvidenceSHA256 string `json:"evidence_sha256"`
	ObservedAt     string `json:"observed_at"`
}

type TLSProbeReceiptV1 struct {
	IPPrefix              string `json:"ip_prefix"`
	RemoteIPPrefix        string `json:"remote_ip_prefix"`
	TLSVersion            string `json:"tls_version"`
	NegotiatedProtocol    string `json:"negotiated_protocol"`
	LeafCertificateSHA256 string `json:"leaf_certificate_sha256"`
	LeafSPKISHA256        string `json:"leaf_spki_sha256"`
	IssuerSHA256          string `json:"issuer_sha256"`
	NotBefore             string `json:"not_before"`
	NotAfter              string `json:"not_after"`
	ObservedAt            string `json:"observed_at"`
}

type SourceReceiptV1 struct {
	Slot           string               `json:"slot"`
	EndpointID     string               `json:"endpoint_id"`
	EndpointOrigin string               `json:"endpoint_origin"`
	Hostname       string               `json:"hostname"`
	CNAMEChain     []string             `json:"cname_chain"`
	PublicPrefixes []string             `json:"public_prefixes"`
	Resolvers      [2]ResolverReceiptV1 `json:"resolvers"`
	TLSProbes      []TLSProbeReceiptV1  `json:"tls_probes"`
	SourceSHA256   string               `json:"source_sha256"`
}

type ReceiptV1 struct {
	Schema                    string             `json:"schema"`
	VerificationPolicyVersion uint64             `json:"verification_policy_version"`
	Stage1BundleSHA256        string             `json:"stage1_bundle_sha256"`
	Stage1ReceiptSHA256       string             `json:"stage1_receipt_sha256"`
	Stage1SourceSetSHA256     string             `json:"stage1_source_set_sha256"`
	Stage1Nonce               string             `json:"stage1_nonce"`
	ResolverOperators         [2]string          `json:"resolver_operators"`
	Sources                   [2]SourceReceiptV1 `json:"sources"`
	VerifierBuildSHA256       string             `json:"verifier_build_sha256"`
	ObservedAt                string             `json:"observed_at"`
	ValidFrom                 string             `json:"valid_from"`
	ValidUntil                string             `json:"valid_until"`
	ReceiptSHA256             string             `json:"receipt_sha256"`
}
