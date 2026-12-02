package finalityegress

import "errors"

const (
	PolicyVersionV1      uint64 = 1
	TrustStoreSchemaV1          = "w2cpay.finality-egress-observer-trust-store.v1"
	EvidenceSchemaV1            = "w2cpay.finality-live-egress-observation.v1"
	ReceiptSchemaV1             = "w2cpay.finality-live-egress-receipt.v1"
	SignatureAlgorithmV1        = "Ed25519"
	SignatureDomainV1           = "W2CPAY_FINALITY_LIVE_EGRESS_OBSERVATION_V1"
	SourceDomainV1              = "W2CPAY_FINALITY_LIVE_EGRESS_SOURCE_V1"
	ReceiptDomainV1             = "W2CPAY_FINALITY_LIVE_EGRESS_RECEIPT_V1"
)

type FailureClass string

const (
	FailureStage2C   FailureClass = "EGRESS_STAGE2C_INVALID"
	FailureTrust     FailureClass = "EGRESS_TRUST_STORE_INVALID"
	FailureCanonical FailureClass = "EGRESS_EVIDENCE_CANONICAL_INVALID"
	FailureSignature FailureClass = "EGRESS_EVIDENCE_SIGNATURE_INVALID"
	FailureTimeNonce FailureClass = "EGRESS_EVIDENCE_TIME_NONCE_INVALID"
	FailureAddress   FailureClass = "EGRESS_ADDRESS_MISMATCH"
	FailureCollision FailureClass = "EGRESS_OBSERVER_COLLISION"
	FailureInternal  FailureClass = "EGRESS_INTERNAL_UNAVAILABLE"
)

func (class FailureClass) ExitCode() int {
	switch class {
	case FailureStage2C:
		return 70
	case FailureTrust:
		return 71
	case FailureCanonical:
		return 72
	case FailureSignature:
		return 73
	case FailureTimeNonce:
		return 74
	case FailureAddress:
		return 75
	case FailureCollision:
		return 76
	default:
		return 77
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
	ReasonMismatch      ReasonCode = "ADDRESS_MISMATCH"
	ReasonCollision     ReasonCode = "OBSERVER_COLLISION"
	ReasonContext       ReasonCode = "CONTEXT_INVALID"
)

type Failure struct {
	Class  FailureClass
	Reason ReasonCode
}

func (value *Failure) Error() string {
	return "live egress verification failed: " + string(value.Class)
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
	Keys                      []ObserverKeyV1 `json:"keys"`
}
type ObserverKeyV1 struct {
	KeyID               string   `json:"key_id"`
	ObserverID          string   `json:"observer_id"`
	ObserverControlID   string   `json:"observer_control_id"`
	ObserverTrustRootID string   `json:"observer_trust_root_id"`
	AllowedSourceSlots  []string `json:"allowed_source_slots"`
	Algorithm           string   `json:"algorithm"`
	PublicKey           string   `json:"public_key"`
	NotBefore           string   `json:"not_before"`
	ExpiresAt           string   `json:"expires_at"`
	RevocationSequence  uint64   `json:"revocation_sequence"`
	State               string   `json:"state"`
}
type EvidenceV1 struct {
	Schema                    string `json:"schema"`
	VerificationPolicyVersion uint64 `json:"verification_policy_version"`
	EvidenceID                string `json:"evidence_id"`
	SourceSlot                string `json:"source_slot"`
	ChallengeNonce            string `json:"challenge_nonce"`
	Stage2CReceiptSHA256      string `json:"stage2c_receipt_sha256"`
	Stage2CSourceSHA256       string `json:"stage2c_source_sha256"`
	ObserverID                string `json:"observer_id"`
	ObserverControlID         string `json:"observer_control_id"`
	ObserverTrustRootID       string `json:"observer_trust_root_id"`
	KeyID                     string `json:"key_id"`
	RequestID                 string `json:"request_id"`
	TLSListenerIdentitySHA256 string `json:"tls_listener_identity_sha256"`
	ObservedPeerHostPrefix    string `json:"observed_peer_host_prefix"`
	ConnectionAcceptedAt      string `json:"connection_accepted_at"`
	Algorithm                 string `json:"algorithm"`
	IssuedAt                  string `json:"issued_at"`
	NotBefore                 string `json:"not_before"`
	ExpiresAt                 string `json:"expires_at"`
	Signature                 string `json:"signature"`
}

type ObservationReceiptV1 struct {
	EvidenceID                string `json:"evidence_id"`
	ObserverID                string `json:"observer_id"`
	ObserverControlID         string `json:"observer_control_id"`
	ObserverTrustRootID       string `json:"observer_trust_root_id"`
	KeyID                     string `json:"key_id"`
	ChallengeNonce            string `json:"challenge_nonce"`
	RequestID                 string `json:"request_id"`
	TLSListenerIdentitySHA256 string `json:"tls_listener_identity_sha256"`
	ObservedPeerHostPrefix    string `json:"observed_peer_host_prefix"`
	ConnectionAcceptedAt      string `json:"connection_accepted_at"`
	StatementSHA256           string `json:"statement_sha256"`
	SignatureSHA256           string `json:"signature_sha256"`
	ValidFrom                 string `json:"valid_from"`
	ValidUntil                string `json:"valid_until"`
}
type SourceReceiptV1 struct {
	SourceSlot             string                  `json:"source_slot"`
	Stage2CSourceSHA256    string                  `json:"stage2c_source_sha256"`
	ObservedPeerHostPrefix string                  `json:"observed_peer_host_prefix"`
	Observations           [2]ObservationReceiptV1 `json:"observations"`
	SourceSHA256           string                  `json:"source_sha256"`
}
type ReceiptV1 struct {
	Schema                     string             `json:"schema"`
	VerificationPolicyVersion  uint64             `json:"verification_policy_version"`
	Stage2CReceiptSHA256       string             `json:"stage2c_receipt_sha256"`
	Stage2CTrustStoreSHA256    string             `json:"stage2c_trust_store_sha256"`
	Stage2CVerifierBuildSHA256 string             `json:"stage2c_verifier_build_sha256"`
	ObserverTrustStoreSHA256   string             `json:"observer_trust_store_sha256"`
	VerifierBuildSHA256        string             `json:"verifier_build_sha256"`
	Sources                    [2]SourceReceiptV1 `json:"sources"`
	ObservedAt                 string             `json:"observed_at"`
	ValidFrom                  string             `json:"valid_from"`
	ValidUntil                 string             `json:"valid_until"`
	ReceiptSHA256              string             `json:"receipt_sha256"`
}
