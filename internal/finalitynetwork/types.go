// Package finalitynetwork implements the isolated H1 Stage 2b1 network
// provenance candidate. It has no payment, database, queue or deployment
// capability.
package finalitynetwork

import (
	"context"
	"errors"
	"time"
)

const (
	PolicyVersionV1    uint64 = 1
	ReceiptSchemaV1           = "w2cpay.finality-network-provenance-receipt.v1"
	ReceiptDomainV1           = "W2CPAY_FINALITY_NETWORK_PROVENANCE_RECEIPT_V1"
	SourceDomainV1            = "W2CPAY_FINALITY_NETWORK_PROVENANCE_SOURCE_V1"
	ObserverRIPEStatV1        = "ripe-ncc-ripestat"

	IANAIPv4BootstrapSHA256V1 = "f6ad30d1ebbd16fed6121e1eb54ae7db86edbf5e425345a040aa7893b0447d78"
	IANAIPv6BootstrapSHA256V1 = "3292eb71787b903f7a6798ff31f7f2239fb61ce346be142a3719ffa26deaf080"
)

type FailureClass string

const (
	FailureStage2A     FailureClass = "STAGE2A_RECEIPT_INVALID"
	FailureBGP         FailureClass = "BGP_ORIGIN_INVALID"
	FailureRPKI        FailureClass = "RPKI_INVALID"
	FailureRDAP        FailureClass = "RDAP_REGISTRATION_INVALID"
	FailureMismatch    FailureClass = "NETWORK_PROVENANCE_MISMATCH"
	FailureCollision   FailureClass = "NETWORK_CONTROL_COLLISION"
	FailureTime        FailureClass = "NETWORK_TIME_INVALID"
	FailureUnavailable FailureClass = "NETWORK_INTERNAL_UNAVAILABLE"
)

type ReasonCode string

const (
	ReasonInputInvalid     ReasonCode = "INPUT_INVALID"
	ReasonObservation      ReasonCode = "OBSERVATION_INVALID"
	ReasonClaimMismatch    ReasonCode = "CLAIM_MISMATCH"
	ReasonControlCollision ReasonCode = "CONTROL_COLLISION"
	ReasonTimeInvalid      ReasonCode = "TIME_INVALID"
	ReasonContextInvalid   ReasonCode = "CONTEXT_INVALID"
	ReasonDependencyPanic  ReasonCode = "DEPENDENCY_PANIC"
)

type Failure struct {
	Class  FailureClass
	Reason ReasonCode
}

func (failure *Failure) Error() string {
	if failure == nil {
		return "network provenance verification failed"
	}
	return "network provenance verification failed: " + string(failure.Class)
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
	VerifierBuildSHA256     string
	IANAIPv4BootstrapSHA256 string
	IANAIPv6BootstrapSHA256 string
}

type Observation struct {
	IPPrefix           string
	RoutedPrefix       string
	OriginASN          uint32
	ASNHolderSHA256    string
	BGPEvidenceSHA256  string
	RPKIStatus         string
	RPKIEvidenceSHA256 string
	RDAPServiceHost    string
	RDAPHandle         string
	NetworkOwnerID     string
	RDAPStartAddress   string
	RDAPEndAddress     string
	RDAPEvidenceSHA256 string
	BGPObservedAt      time.Time
	RPKIObservedAt     time.Time
	RDAPObservedAt     time.Time
}

type Observer interface {
	Observe(context.Context, string) (Observation, error)
}

type PrefixReceiptV1 struct {
	IPPrefix           string `json:"ip_prefix"`
	RoutedPrefix       string `json:"routed_prefix"`
	OriginASN          uint32 `json:"origin_asn"`
	ASNHolderSHA256    string `json:"asn_holder_sha256"`
	BGPEvidenceSHA256  string `json:"bgp_evidence_sha256"`
	RPKIStatus         string `json:"rpki_status"`
	RPKIEvidenceSHA256 string `json:"rpki_evidence_sha256"`
	RDAPServiceHost    string `json:"rdap_service_host"`
	RDAPHandle         string `json:"rdap_handle"`
	NetworkOwnerID     string `json:"network_owner_id"`
	RDAPStartAddress   string `json:"rdap_start_address"`
	RDAPEndAddress     string `json:"rdap_end_address"`
	RDAPEvidenceSHA256 string `json:"rdap_evidence_sha256"`
	BGPObservedAt      string `json:"bgp_observed_at"`
	RPKIObservedAt     string `json:"rpki_observed_at"`
	RDAPObservedAt     string `json:"rdap_observed_at"`
}

type SourceReceiptV1 struct {
	Slot           string            `json:"slot"`
	EndpointID     string            `json:"endpoint_id"`
	Hostname       string            `json:"hostname"`
	OriginASN      uint32            `json:"origin_asn"`
	NetworkOwnerID string            `json:"network_owner_id"`
	Prefixes       []PrefixReceiptV1 `json:"prefixes"`
	SourceSHA256   string            `json:"source_sha256"`
}

type ReceiptV1 struct {
	Schema                     string             `json:"schema"`
	VerificationPolicyVersion  uint64             `json:"verification_policy_version"`
	Stage1BundleSHA256         string             `json:"stage1_bundle_sha256"`
	Stage2AReceiptSHA256       string             `json:"stage2a_receipt_sha256"`
	Stage1Nonce                string             `json:"stage1_nonce"`
	ObservationOperator        string             `json:"observation_operator"`
	IANAIPv4BootstrapSHA256    string             `json:"iana_ipv4_bootstrap_sha256"`
	IANAIPv6BootstrapSHA256    string             `json:"iana_ipv6_bootstrap_sha256"`
	Sources                    [2]SourceReceiptV1 `json:"sources"`
	SingleRoutingObserverLimit bool               `json:"single_routing_observer_limit"`
	VerifierBuildSHA256        string             `json:"verifier_build_sha256"`
	ObservedAt                 string             `json:"observed_at"`
	ValidFrom                  string             `json:"valid_from"`
	ValidUntil                 string             `json:"valid_until"`
	ReceiptSHA256              string             `json:"receipt_sha256"`
}
