// Package finalitycontrol implements the isolated H1 Stage 2b2a signed
// control-evidence candidate. It has no payment, database, queue, network, or
// deployment capability.
package finalitycontrol

import (
	"errors"
	"time"
)

const (
	PolicyVersionV1      uint64 = 1
	TrustStoreSchemaV1          = "w2cpay.finality-control-issuer-trust-store.v1"
	EvidenceSchemaV1            = "w2cpay.finality-control-evidence.v1"
	ReceiptSchemaV1             = "w2cpay.finality-signed-control-receipt.v1"
	SignatureAlgorithmV1        = "Ed25519"
	SignatureDomainV1           = "W2CPAY_FINALITY_CONTROL_EVIDENCE_SIGNATURE_V1"
	ReceiptDomainV1             = "W2CPAY_FINALITY_SIGNED_CONTROL_RECEIPT_V1"
	SourceDomainV1              = "W2CPAY_FINALITY_SIGNED_CONTROL_SOURCE_V1"

	DimensionLegal        = "LEGAL_ENTITY"
	DimensionCloud        = "CLOUD_ACCOUNT"
	DimensionSubscription = "SUBSCRIPTION_CONTROL"
	DimensionBackend      = "BACKEND_DEPLOYMENT"
)

type FailureClass string

const (
	FailureStage2B1  FailureClass = "STAGE2B1_RECEIPT_INVALID"
	FailureTrust     FailureClass = "ISSUER_TRUST_STORE_INVALID"
	FailureCanonical FailureClass = "CONTROL_EVIDENCE_CANONICAL_INVALID"
	FailureSignature FailureClass = "CONTROL_EVIDENCE_SIGNATURE_INVALID"
	FailureTimeNonce FailureClass = "CONTROL_EVIDENCE_TIME_NONCE_INVALID"
	FailureClaim     FailureClass = "CONTROL_EVIDENCE_CLAIM_MISMATCH"
	FailureCollision FailureClass = "CONTROL_EVIDENCE_COLLISION"
	FailureInternal  FailureClass = "CONTROL_EVIDENCE_INTERNAL_UNAVAILABLE"
)

func (class FailureClass) ExitCode() int {
	switch class {
	case FailureStage2B1:
		return 40
	case FailureTrust:
		return 41
	case FailureCanonical:
		return 42
	case FailureSignature:
		return 43
	case FailureTimeNonce:
		return 44
	case FailureClaim:
		return 45
	case FailureCollision:
		return 46
	default:
		return 47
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

func (failure *Failure) Error() string {
	return "signed control evidence verification failed: " + string(failure.Class)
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
	Schema                    string        `json:"schema"`
	VerificationPolicyVersion uint64        `json:"verification_policy_version"`
	StoreID                   string        `json:"store_id"`
	IssuedAt                  string        `json:"issued_at"`
	NotBefore                 string        `json:"not_before"`
	ExpiresAt                 string        `json:"expires_at"`
	Keys                      []IssuerKeyV1 `json:"keys"`
}
type IssuerKeyV1 struct {
	KeyID              string   `json:"key_id"`
	IssuerID           string   `json:"issuer_id"`
	IssuerTrustRootID  string   `json:"issuer_trust_root_id"`
	AllowedDimensions  []string `json:"allowed_dimensions"`
	AllowedSourceSlots []string `json:"allowed_source_slots"`
	Algorithm          string   `json:"algorithm"`
	PublicKey          string   `json:"public_key"`
	NotBefore          string   `json:"not_before"`
	ExpiresAt          string   `json:"expires_at"`
	State              string   `json:"state"`
}

type LegalClaimsV1 struct {
	EntityID            string `json:"entity_id"`
	Jurisdiction        string `json:"jurisdiction"`
	ControllingEntityID string `json:"controlling_entity_id"`
	EvidenceIssuerID    string `json:"evidence_issuer_id"`
}
type CloudClaimsV1 struct {
	ProviderName             string `json:"provider_name"`
	AccountOrTenantControlID string `json:"account_or_tenant_control_id"`
	ControllingAdminID       string `json:"controlling_admin_id"`
}
type SubscriptionClaimsV1 struct {
	APISubscriptionID         string `json:"api_subscription_id"`
	CredentialAdministratorID string `json:"credential_administrator_id"`
	BillingControlID          string `json:"billing_control_id"`
}
type BackendClaimsV1 struct {
	ImplementationID        string `json:"implementation_id"`
	DeploymentID            string `json:"deployment_id"`
	ClusterOrControlPlaneID string `json:"cluster_or_control_plane_id"`
}

type EvidenceV1 struct {
	Schema                    string                `json:"schema"`
	VerificationPolicyVersion uint64                `json:"verification_policy_version"`
	EvidenceID                string                `json:"evidence_id"`
	Dimension                 string                `json:"dimension"`
	SourceSlot                string                `json:"source_slot"`
	ProviderGroupID           string                `json:"provider_group_id"`
	ProviderManifestID        string                `json:"provider_manifest_id"`
	ProviderManifestVersion   uint64                `json:"provider_manifest_version"`
	EndpointID                string                `json:"endpoint_id"`
	Stage1BundleSHA256        string                `json:"stage1_bundle_sha256"`
	Stage2B1ReceiptSHA256     string                `json:"stage2b1_receipt_sha256"`
	IssuerID                  string                `json:"issuer_id"`
	IssuerTrustRootID         string                `json:"issuer_trust_root_id"`
	KeyID                     string                `json:"key_id"`
	Algorithm                 string                `json:"algorithm"`
	IssuedAt                  string                `json:"issued_at"`
	NotBefore                 string                `json:"not_before"`
	ExpiresAt                 string                `json:"expires_at"`
	ObservedAt                string                `json:"observed_at"`
	ChallengeNonce            string                `json:"challenge_nonce"`
	LegalClaims               *LegalClaimsV1        `json:"legal_claims,omitempty"`
	CloudClaims               *CloudClaimsV1        `json:"cloud_claims,omitempty"`
	SubscriptionClaims        *SubscriptionClaimsV1 `json:"subscription_claims,omitempty"`
	BackendClaims             *BackendClaimsV1      `json:"backend_claims,omitempty"`
	SourceEvidenceSHA256      string                `json:"source_evidence_sha256"`
	Signature                 string                `json:"signature"`
}

type EvidenceReceiptV1 struct {
	EvidenceID           string                `json:"evidence_id"`
	Dimension            string                `json:"dimension"`
	IssuerID             string                `json:"issuer_id"`
	IssuerTrustRootID    string                `json:"issuer_trust_root_id"`
	KeyID                string                `json:"key_id"`
	ChallengeNonce       string                `json:"challenge_nonce"`
	LegalClaims          *LegalClaimsV1        `json:"legal_claims,omitempty"`
	CloudClaims          *CloudClaimsV1        `json:"cloud_claims,omitempty"`
	SubscriptionClaims   *SubscriptionClaimsV1 `json:"subscription_claims,omitempty"`
	BackendClaims        *BackendClaimsV1      `json:"backend_claims,omitempty"`
	SourceEvidenceSHA256 string                `json:"source_evidence_sha256"`
	StatementSHA256      string                `json:"statement_sha256"`
	SignatureSHA256      string                `json:"signature_sha256"`
	ObservedAt           string                `json:"observed_at"`
	ValidFrom            string                `json:"valid_from"`
	ValidUntil           string                `json:"valid_until"`
}
type SourceReceiptV1 struct {
	Slot         string               `json:"slot"`
	Evidence     [4]EvidenceReceiptV1 `json:"evidence"`
	SourceSHA256 string               `json:"source_sha256"`
}
type ReceiptV1 struct {
	Schema                    string             `json:"schema"`
	VerificationPolicyVersion uint64             `json:"verification_policy_version"`
	Stage1BundleSHA256        string             `json:"stage1_bundle_sha256"`
	Stage2B1ReceiptSHA256     string             `json:"stage2b1_receipt_sha256"`
	Stage1Nonce               string             `json:"stage1_nonce"`
	TrustStoreSHA256          string             `json:"trust_store_sha256"`
	VerifierBuildSHA256       string             `json:"verifier_build_sha256"`
	CorrelatedIssuer          bool               `json:"correlated_issuer"`
	Sources                   [2]SourceReceiptV1 `json:"sources"`
	ObservedAt                string             `json:"observed_at"`
	ValidFrom                 string             `json:"valid_from"`
	ValidUntil                string             `json:"valid_until"`
	ReceiptSHA256             string             `json:"receipt_sha256"`
}

type verifiedWindow struct {
	notBefore  time.Time
	expiresAt  time.Time
	observedAt time.Time
}
