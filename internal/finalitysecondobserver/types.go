// Package finalitysecondobserver implements the isolated H1 Stage 2b1b
// second routing/RPKI observer candidate. It has no payment, database, queue,
// wallet, or deployment capability.
package finalitysecondobserver

import (
	"context"
	"errors"
	"time"
)

const (
	PolicyVersionV1    uint64 = 1
	ReceiptSchemaV1           = "w2cpay.finality-second-routing-rpki-receipt.v1"
	ReceiptDomainV1           = "W2CPAY_FINALITY_SECOND_ROUTING_RPKI_RECEIPT_V1"
	SourceDomainV1            = "W2CPAY_FINALITY_SECOND_ROUTING_RPKI_SOURCE_V1"
	PrefixDomainV1            = "W2CPAY_FINALITY_SECOND_ROUTING_RPKI_PREFIX_V1"
	PeerSetDomainV1           = "W2CPAY_FINALITY_ROUTEVIEWS_PEER_SET_V1"
	RouteViewsOriginV1        = "https://api.routeviews.org"
)

type FailureClass string

const (
	FailureStage2B1     FailureClass = "STAGE2B1_INPUT_INVALID"
	FailureRouteViews   FailureClass = "ROUTEVIEWS_OBSERVATION_INVALID"
	FailureAmbiguous    FailureClass = "ROUTEVIEWS_ORIGIN_AMBIGUOUS"
	FailureRoutinator   FailureClass = "ROUTINATOR_VALIDATION_INVALID"
	FailureDisagreement FailureClass = "ROUTING_OBSERVER_DISAGREEMENT"
	FailureTime         FailureClass = "SECOND_OBSERVER_TIME_INVALID"
	FailureTrustPin     FailureClass = "SECOND_OBSERVER_TRUST_PIN_INVALID"
	FailureInternal     FailureClass = "SECOND_OBSERVER_INTERNAL_UNAVAILABLE"
)

func (class FailureClass) ExitCode() int {
	switch class {
	case FailureStage2B1:
		return 50
	case FailureRouteViews:
		return 51
	case FailureAmbiguous:
		return 52
	case FailureRoutinator:
		return 53
	case FailureDisagreement:
		return 54
	case FailureTime:
		return 55
	case FailureTrustPin:
		return 56
	default:
		return 57
	}
}

type ReasonCode string

const (
	ReasonInput       ReasonCode = "INPUT_INVALID"
	ReasonObservation ReasonCode = "OBSERVATION_INVALID"
	ReasonAmbiguous   ReasonCode = "ORIGIN_AMBIGUOUS"
	ReasonValidation  ReasonCode = "VALIDATION_INVALID"
	ReasonMismatch    ReasonCode = "OBSERVER_DISAGREEMENT"
	ReasonTime        ReasonCode = "TIME_INVALID"
	ReasonPin         ReasonCode = "TRUST_PIN_INVALID"
	ReasonContext     ReasonCode = "CONTEXT_INVALID"
)

type Failure struct {
	Class  FailureClass
	Reason ReasonCode
}

func (failure *Failure) Error() string {
	return "second routing observer verification failed: " + string(failure.Class)
}
func fail(class FailureClass, reason ReasonCode) error { return &Failure{Class: class, Reason: reason} }
func ClassOf(err error) FailureClass {
	var value *Failure
	if errors.As(err, &value) && value != nil {
		return value.Class
	}
	return FailureInternal
}

type Config struct {
	VerifierBuildSHA256    string
	RoutinatorInstanceID   string
	RoutinatorBuildSHA256  string
	RoutinatorTALSetSHA256 string
	RoutinatorSPKISHA256   string
}
type PeerObservation struct {
	PeerASN     uint32
	PeerAddress string
	CollectorID string
	ASPath      string
	ObservedAt  time.Time
}
type RouteObservation struct {
	HostPrefix     string
	RoutedPrefix   string
	OriginASN      uint32
	Peers          []PeerObservation
	EvidenceSHA256 string
	ObservedAt     time.Time
}
type RPKIObservation struct {
	Prefix             string
	OriginASN          uint32
	Validity           string
	InstanceID         string
	BuildSHA256        string
	TALSetSHA256       string
	SyncEvidenceSHA256 string
	EvidenceSHA256     string
	SynchronizedAt     time.Time
	ObservedAt         time.Time
}
type Observer interface {
	ObserveRoute(context.Context, string) (RouteObservation, error)
	ValidateOrigin(context.Context, string, uint32) (RPKIObservation, error)
}

type RoutinatorSyncStatus struct {
	InstanceID     string
	BuildSHA256    string
	TALSetSHA256   string
	SPKISHA256     string
	EvidenceSHA256 string
	SynchronizedAt time.Time
}
type SyncStatusProvider interface {
	Status(context.Context) (RoutinatorSyncStatus, error)
}

type PeerReceiptV1 struct {
	PeerASN      uint32 `json:"peer_asn"`
	PeerAddress  string `json:"peer_address"`
	CollectorID  string `json:"collector_id"`
	ASPathSHA256 string `json:"as_path_sha256"`
	ObservedAt   string `json:"observed_at"`
}
type PrefixReceiptV1 struct {
	HostPrefix                   string          `json:"host_prefix"`
	RoutedPrefix                 string          `json:"routed_prefix"`
	OriginASN                    uint32          `json:"origin_asn"`
	ReportingPeerCount           uint64          `json:"reporting_peer_count"`
	CollectorCount               uint64          `json:"collector_count"`
	CollectorIDs                 []string        `json:"collector_ids"`
	PeerSetSHA256                string          `json:"peer_set_sha256"`
	RouteViewsEvidenceSHA256     string          `json:"routeviews_evidence_sha256"`
	RoutinatorInstanceID         string          `json:"routinator_instance_id"`
	RoutinatorBuildSHA256        string          `json:"routinator_build_sha256"`
	RoutinatorTALSetSHA256       string          `json:"routinator_tal_set_sha256"`
	RoutinatorSyncEvidenceSHA256 string          `json:"routinator_sync_evidence_sha256"`
	RoutinatorEvidenceSHA256     string          `json:"routinator_evidence_sha256"`
	RPKIValidity                 string          `json:"rpki_validity"`
	Peers                        []PeerReceiptV1 `json:"peers"`
	ObservedAt                   string          `json:"observed_at"`
	PrefixSHA256                 string          `json:"prefix_sha256"`
}
type SourceReceiptV1 struct {
	Slot         string            `json:"slot"`
	EndpointID   string            `json:"endpoint_id"`
	Prefixes     []PrefixReceiptV1 `json:"prefixes"`
	SourceSHA256 string            `json:"source_sha256"`
}
type ReceiptV1 struct {
	Schema                    string             `json:"schema"`
	VerificationPolicyVersion uint64             `json:"verification_policy_version"`
	Stage1BundleSHA256        string             `json:"stage1_bundle_sha256"`
	Stage2B1ReceiptSHA256     string             `json:"stage2b1_receipt_sha256"`
	Stage1Nonce               string             `json:"stage1_nonce"`
	RouteViewsOrigin          string             `json:"routeviews_origin"`
	Sources                   [2]SourceReceiptV1 `json:"sources"`
	RoutingObserversAgree     bool               `json:"routing_observers_agree"`
	VerifierBuildSHA256       string             `json:"verifier_build_sha256"`
	ObservedAt                string             `json:"observed_at"`
	ValidFrom                 string             `json:"valid_from"`
	ValidUntil                string             `json:"valid_until"`
	ReceiptSHA256             string             `json:"receipt_sha256"`
}
