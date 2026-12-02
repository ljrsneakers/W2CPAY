// Package finalityruntime implements the isolated H1 Stage 2c collector
// runtime-binding candidate. It has no host, database, payment, queue, wallet,
// network-client, or deployment capability.
package finalityruntime

import "errors"

const (
	PolicyVersionV1      uint64 = 1
	TrustStoreSchemaV1          = "w2cpay.finality-runtime-attestor-trust-store.v1"
	EvidenceSchemaV1            = "w2cpay.finality-collector-runtime-evidence.v1"
	ReceiptSchemaV1             = "w2cpay.finality-collector-runtime-receipt.v1"
	SignatureAlgorithmV1        = "Ed25519"
	SignatureDomainV1           = "W2CPAY_FINALITY_COLLECTOR_RUNTIME_EVIDENCE_V1"
	ReceiptDomainV1             = "W2CPAY_FINALITY_COLLECTOR_RUNTIME_RECEIPT_V1"
	SourceDomainV1              = "W2CPAY_FINALITY_COLLECTOR_RUNTIME_SOURCE_V1"
)

type FailureClass string

const (
	FailurePredecessor FailureClass = "RUNTIME_PREDECESSOR_INVALID"
	FailureTrust       FailureClass = "RUNTIME_TRUST_STORE_INVALID"
	FailureCanonical   FailureClass = "RUNTIME_EVIDENCE_CANONICAL_INVALID"
	FailureSignature   FailureClass = "RUNTIME_EVIDENCE_SIGNATURE_INVALID"
	FailureTimeNonce   FailureClass = "RUNTIME_EVIDENCE_TIME_NONCE_INVALID"
	FailureClaim       FailureClass = "RUNTIME_CLAIM_MISMATCH"
	FailureCollision   FailureClass = "RUNTIME_CONTROL_COLLISION"
	FailureInternal    FailureClass = "RUNTIME_INTERNAL_UNAVAILABLE"
)

func (class FailureClass) ExitCode() int {
	switch class {
	case FailurePredecessor:
		return 60
	case FailureTrust:
		return 61
	case FailureCanonical:
		return 62
	case FailureSignature:
		return 63
	case FailureTimeNonce:
		return 64
	case FailureClaim:
		return 65
	case FailureCollision:
		return 66
	default:
		return 67
	}
}

type ReasonCode string

const (
	ReasonInput         ReasonCode = "INPUT_INVALID"
	ReasonBinding       ReasonCode = "BINDING_INVALID"
	ReasonAuthorization ReasonCode = "AUTHORIZATION_INVALID"
	ReasonCrypto        ReasonCode = "CRYPTO_INVALID"
	ReasonTime          ReasonCode = "TIME_INVALID"
	ReasonNonce         ReasonCode = "NONCE_INVALID"
	ReasonMismatch      ReasonCode = "CLAIM_MISMATCH"
	ReasonCollision     ReasonCode = "CONTROL_COLLISION"
	ReasonContext       ReasonCode = "CONTEXT_INVALID"
)

type Failure struct {
	Class  FailureClass
	Reason ReasonCode
}

func (value *Failure) Error() string {
	return "collector runtime verification failed: " + string(value.Class)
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
	PinnedTrustStoreSHA256 string
	VerifierBuildSHA256    string
}
type TrustStoreV1 struct {
	Schema                    string          `json:"schema"`
	VerificationPolicyVersion uint64          `json:"verification_policy_version"`
	Sequence                  uint64          `json:"sequence"`
	IssuedAt                  string          `json:"issued_at"`
	NotBefore                 string          `json:"not_before"`
	ExpiresAt                 string          `json:"expires_at"`
	Keys                      []AttestorKeyV1 `json:"keys"`
}
type AttestorKeyV1 struct {
	KeyID                          string   `json:"key_id"`
	AttestorID                     string   `json:"attestor_id"`
	AttestorTrustRootID            string   `json:"attestor_trust_root_id"`
	AllowedSourceSlots             []string `json:"allowed_source_slots"`
	AllowedDeploymentControllerIDs []string `json:"allowed_deployment_controller_ids"`
	AllowedReleaseImageSHA256      []string `json:"allowed_release_image_sha256"`
	Algorithm                      string   `json:"algorithm"`
	PublicKey                      string   `json:"public_key"`
	NotBefore                      string   `json:"not_before"`
	ExpiresAt                      string   `json:"expires_at"`
	RevocationSequence             uint64   `json:"revocation_sequence"`
	State                          string   `json:"state"`
}

type EvidenceV1 struct {
	Schema                          string `json:"schema"`
	VerificationPolicyVersion       uint64 `json:"verification_policy_version"`
	EvidenceID                      string `json:"evidence_id"`
	SourceSlot                      string `json:"source_slot"`
	ChallengeNonce                  string `json:"challenge_nonce"`
	Stage1BundleSHA256              string `json:"stage1_bundle_sha256"`
	Stage2B1ReceiptSHA256           string `json:"stage2b1_receipt_sha256"`
	Stage2B1BReceiptSHA256          string `json:"stage2b1b_receipt_sha256"`
	Stage2B2AReceiptSHA256          string `json:"stage2b2a_receipt_sha256"`
	ProviderGroupID                 string `json:"provider_group_id"`
	ProviderManifestID              string `json:"provider_manifest_id"`
	ProviderManifestVersion         uint64 `json:"provider_manifest_version"`
	EndpointID                      string `json:"endpoint_id"`
	CollectorBindingID              string `json:"collector_binding_id"`
	CollectorHostID                 string `json:"collector_host_id"`
	DeploymentControllerID          string `json:"deployment_controller_id"`
	ReleaseDeploymentID             string `json:"release_deployment_id"`
	ReleaseImageSHA256              string `json:"release_image_sha256"`
	InfrastructureControlID         string `json:"infrastructure_control_id"`
	ProcessExecutableSHA256         string `json:"process_executable_sha256"`
	CollectorBuildSHA256            string `json:"collector_build_sha256"`
	ProcessStartedAt                string `json:"process_started_at"`
	BootSessionID                   string `json:"boot_session_id"`
	RuntimeNamespaceID              string `json:"runtime_namespace_id"`
	OutboundEgressID                string `json:"outbound_egress_id"`
	ObservedEgressHostPrefix        string `json:"observed_egress_host_prefix"`
	EgressOriginASN                 uint32 `json:"egress_origin_asn"`
	EgressNetworkOwnerID            string `json:"egress_network_owner_id"`
	PostgresTLSServerSPKISHA256     string `json:"postgres_tls_server_spki_sha256"`
	PostgresClusterSystemIdentifier string `json:"postgres_cluster_system_identifier"`
	PostgresTimelineID              uint32 `json:"postgres_timeline_id"`
	DatabaseOID                     uint32 `json:"database_oid"`
	DatabaseName                    string `json:"database_name"`
	SessionUser                     string `json:"session_user"`
	CurrentUser                     string `json:"current_user"`
	ApplicationName                 string `json:"application_name"`
	BackendPID                      int32  `json:"backend_pid"`
	BackendStartedAt                string `json:"backend_started_at"`
	ServerAddress                   string `json:"server_address"`
	ServerPort                      uint16 `json:"server_port"`
	TransactionReadOnly             bool   `json:"transaction_read_only"`
	FinalityAttestationID           string `json:"finality_attestation_id"`
	BlockchainTransactionID         string `json:"blockchain_transaction_id"`
	ProviderObservationSHA256       string `json:"provider_observation_sha256"`
	FinalityObservedAt              string `json:"finality_observed_at"`
	AttestorID                      string `json:"attestor_id"`
	AttestorTrustRootID             string `json:"attestor_trust_root_id"`
	KeyID                           string `json:"key_id"`
	Algorithm                       string `json:"algorithm"`
	IssuedAt                        string `json:"issued_at"`
	NotBefore                       string `json:"not_before"`
	ExpiresAt                       string `json:"expires_at"`
	ObservedAt                      string `json:"observed_at"`
	Signature                       string `json:"signature"`
}

type SourceReceiptV1 struct {
	SourceSlot                      string `json:"source_slot"`
	EvidenceID                      string `json:"evidence_id"`
	AttestorID                      string `json:"attestor_id"`
	AttestorTrustRootID             string `json:"attestor_trust_root_id"`
	KeyID                           string `json:"key_id"`
	ChallengeNonce                  string `json:"challenge_nonce"`
	CollectorHostID                 string `json:"collector_host_id"`
	DeploymentControllerID          string `json:"deployment_controller_id"`
	ReleaseDeploymentID             string `json:"release_deployment_id"`
	ReleaseImageSHA256              string `json:"release_image_sha256"`
	CollectorBuildSHA256            string `json:"collector_build_sha256"`
	InfrastructureControlID         string `json:"infrastructure_control_id"`
	RuntimeNamespaceID              string `json:"runtime_namespace_id"`
	OutboundEgressID                string `json:"outbound_egress_id"`
	ObservedEgressHostPrefix        string `json:"observed_egress_host_prefix"`
	EgressOriginASN                 uint32 `json:"egress_origin_asn"`
	EgressNetworkOwnerID            string `json:"egress_network_owner_id"`
	PostgresClusterSystemIdentifier string `json:"postgres_cluster_system_identifier"`
	DatabaseOID                     uint32 `json:"database_oid"`
	SessionUser                     string `json:"session_user"`
	BackendPID                      int32  `json:"backend_pid"`
	BackendStartedAt                string `json:"backend_started_at"`
	PostgresTLSServerSPKISHA256     string `json:"postgres_tls_server_spki_sha256"`
	ServerAddress                   string `json:"server_address"`
	ServerPort                      uint16 `json:"server_port"`
	FinalityAttestationID           string `json:"finality_attestation_id"`
	ProviderObservationSHA256       string `json:"provider_observation_sha256"`
	StatementSHA256                 string `json:"statement_sha256"`
	SignatureSHA256                 string `json:"signature_sha256"`
	ObservedAt                      string `json:"observed_at"`
	ValidFrom                       string `json:"valid_from"`
	ValidUntil                      string `json:"valid_until"`
	SourceSHA256                    string `json:"source_sha256"`
}
type ReceiptV1 struct {
	Schema                    string             `json:"schema"`
	VerificationPolicyVersion uint64             `json:"verification_policy_version"`
	Stage1BundleSHA256        string             `json:"stage1_bundle_sha256"`
	Stage2B1ReceiptSHA256     string             `json:"stage2b1_receipt_sha256"`
	Stage2B1BReceiptSHA256    string             `json:"stage2b1b_receipt_sha256"`
	Stage2B2AReceiptSHA256    string             `json:"stage2b2a_receipt_sha256"`
	Stage1Nonce               string             `json:"stage1_nonce"`
	TrustStoreSHA256          string             `json:"trust_store_sha256"`
	VerifierBuildSHA256       string             `json:"verifier_build_sha256"`
	CorrelatedReleaseImage    bool               `json:"correlated_release_image"`
	CorrelatedCollectorBuild  bool               `json:"correlated_collector_build"`
	Sources                   [2]SourceReceiptV1 `json:"sources"`
	ObservedAt                string             `json:"observed_at"`
	ValidFrom                 string             `json:"valid_from"`
	ValidUntil                string             `json:"valid_until"`
	ReceiptSHA256             string             `json:"receipt_sha256"`
}
