package finalityegressnetwork

import (
	"context"
	"errors"
	"time"
)

const (
	PolicyVersionV1 uint64 = 1
	ReceiptSchemaV1        = "w2cpay.finality-egress-network-provenance-receipt.v1"
	SourceDomainV1         = "W2CPAY_FINALITY_EGRESS_NETWORK_SOURCE_V1"
	ReceiptDomainV1        = "W2CPAY_FINALITY_EGRESS_NETWORK_RECEIPT_V1"
)

type FailureClass string

const (
	FailurePredecessor  FailureClass = "EGRESS_NETWORK_PREDECESSOR_INVALID"
	FailureRIPEStat     FailureClass = "EGRESS_NETWORK_RIPESTAT_INVALID"
	FailureRouteViews   FailureClass = "EGRESS_NETWORK_ROUTEVIEWS_INVALID"
	FailureAmbiguous    FailureClass = "EGRESS_NETWORK_ROUTE_AMBIGUOUS"
	FailureRPKI         FailureClass = "EGRESS_NETWORK_RPKI_INVALID"
	FailureRDAP         FailureClass = "EGRESS_NETWORK_RDAP_INVALID"
	FailureDisagreement FailureClass = "EGRESS_NETWORK_DISAGREEMENT"
	FailureCollision    FailureClass = "EGRESS_NETWORK_CONTROL_COLLISION"
	FailureTime         FailureClass = "EGRESS_NETWORK_TIME_INVALID"
	FailureTrust        FailureClass = "EGRESS_NETWORK_TRUST_PIN_INVALID"
	FailureInternal     FailureClass = "EGRESS_NETWORK_INTERNAL_UNAVAILABLE"
)

func (class FailureClass) ExitCode() int {
	switch class {
	case FailurePredecessor:
		return 80
	case FailureRIPEStat:
		return 81
	case FailureRouteViews:
		return 82
	case FailureAmbiguous:
		return 83
	case FailureRPKI:
		return 84
	case FailureRDAP:
		return 85
	case FailureDisagreement:
		return 86
	case FailureCollision:
		return 87
	case FailureTime:
		return 88
	case FailureTrust:
		return 89
	default:
		return 90
	}
}

type ReasonCode string

const (
	ReasonInput       ReasonCode = "INPUT_INVALID"
	ReasonBinding     ReasonCode = "BINDING_INVALID"
	ReasonUnavailable ReasonCode = "PROVIDER_UNAVAILABLE"
	ReasonAmbiguous   ReasonCode = "ROUTE_AMBIGUOUS"
	ReasonMismatch    ReasonCode = "PROVENANCE_MISMATCH"
	ReasonCollision   ReasonCode = "CONTROL_COLLISION"
	ReasonTime        ReasonCode = "TIME_INVALID"
	ReasonContext     ReasonCode = "CONTEXT_INVALID"
)

type Failure struct {
	Class  FailureClass
	Reason ReasonCode
}

func (value *Failure) Error() string {
	return "egress network verification failed: " + string(value.Class)
}
func fail(class FailureClass, reason ReasonCode) error { return &Failure{class, reason} }
func ClassOf(err error) FailureClass {
	var value *Failure
	if errors.As(err, &value) && value != nil {
		return value.Class
	}
	return FailureInternal
}

type Config struct {
	VerifierBuildSHA256     string
	ObserverManifest        ObserverManifestV1
	ObserverManifestSHA256  string
	IANAIPv4BootstrapSHA256 string
	IANAIPv6BootstrapSHA256 string
	RoutinatorInstanceID    string
	RoutinatorBuildSHA256   string
	RoutinatorTALSetSHA256  string
	RoutinatorSPKISHA256    string
}
type RouteObservation struct {
	HostPrefix     string
	RoutedPrefix   string
	OriginASN      uint32
	EvidenceSHA256 string
	ObservedAt     time.Time
}
type PeerObservation struct {
	PeerASN      uint32
	PeerAddress  string
	CollectorID  string
	ASPathSHA256 string
	ObservedAt   time.Time
}
type RouteViewsObservation struct {
	HostPrefix     string
	RoutedPrefix   string
	OriginASN      uint32
	Peers          []PeerObservation
	EvidenceSHA256 string
	ObservedAt     time.Time
}
type RPKIObservation struct {
	RoutedPrefix       string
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
type RDAPObservation struct {
	HostPrefix      string
	ServiceHost     string
	Handle          string
	NetworkOwnerID  string
	StartAddress    string
	EndAddress      string
	BootstrapSHA256 string
	EvidenceSHA256  string
	ObservedAt      time.Time
}
type Observer interface {
	ObserveRIPEStat(context.Context, string) (RouteObservation, error)
	ObserveRouteViews(context.Context, string) (RouteViewsObservation, error)
	ValidateRPKI(context.Context, string, uint32) (RPKIObservation, error)
	LookupRDAP(context.Context, string) (RDAPObservation, error)
}

type SourceReceiptV1 struct {
	SourceSlot                   string `json:"source_slot"`
	Stage2CSourceSHA256          string `json:"stage2c_source_sha256"`
	Stage2D1SourceSHA256         string `json:"stage2d1_source_sha256"`
	HostPrefix                   string `json:"host_prefix"`
	RoutedPrefix                 string `json:"routed_prefix"`
	OriginASN                    uint32 `json:"origin_asn"`
	NetworkOwnerID               string `json:"network_owner_id"`
	RIPEStatEvidenceSHA256       string `json:"ripestat_evidence_sha256"`
	RouteViewsEvidenceSHA256     string `json:"routeviews_evidence_sha256"`
	RouteViewsPeerSetSHA256      string `json:"routeviews_peer_set_sha256"`
	RoutinatorSyncEvidenceSHA256 string `json:"routinator_sync_evidence_sha256"`
	RoutinatorEvidenceSHA256     string `json:"routinator_evidence_sha256"`
	RDAPEvidenceSHA256           string `json:"rdap_evidence_sha256"`
	ObservedAt                   string `json:"observed_at"`
	SourceSHA256                 string `json:"source_sha256"`
}
type ReceiptV1 struct {
	Schema                    string             `json:"schema"`
	VerificationPolicyVersion uint64             `json:"verification_policy_version"`
	Stage2CReceiptSHA256      string             `json:"stage2c_receipt_sha256"`
	Stage2D1ReceiptSHA256     string             `json:"stage2d1_receipt_sha256"`
	ObserverManifestSHA256    string             `json:"observer_manifest_sha256"`
	IANAIPv4BootstrapSHA256   string             `json:"iana_ipv4_bootstrap_sha256"`
	IANAIPv6BootstrapSHA256   string             `json:"iana_ipv6_bootstrap_sha256"`
	RoutinatorInstanceID      string             `json:"routinator_instance_id"`
	RoutinatorBuildSHA256     string             `json:"routinator_build_sha256"`
	RoutinatorTALSetSHA256    string             `json:"routinator_tal_set_sha256"`
	RoutinatorSPKISHA256      string             `json:"routinator_spki_sha256"`
	VerifierBuildSHA256       string             `json:"verifier_build_sha256"`
	Sources                   [2]SourceReceiptV1 `json:"sources"`
	ObservedAt                string             `json:"observed_at"`
	ValidFrom                 string             `json:"valid_from"`
	ValidUntil                string             `json:"valid_until"`
	ReceiptSHA256             string             `json:"receipt_sha256"`
}
