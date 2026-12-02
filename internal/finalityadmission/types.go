// Package finalityadmission verifies a frozen, offline finality-independence
// evidence ABI. It has no network, database, or payment-state capability.
package finalityadmission

import (
	"errors"
	"fmt"
)

const (
	PolicyVersionV1 uint64 = 1

	BundleSchemaV1            = "w2cpay.finality-independence-bundle.v1"
	SignatureEnvelopeSchemaV1 = "w2cpay.finality-review-signature.v1"
	TrustStoreSchemaV1        = "w2cpay.finality-reviewer-key-allowlist.v1"
	ReceiptSchemaV1           = "w2cpay.finality-signature-verification-receipt.v1"
	SignatureAlgorithmV1      = "Ed25519"

	SignatureDomainV1 = "W2CPAY_FINALITY_INDEPENDENCE_BUNDLE_V1"
	ReceiptDomainV1   = "W2CPAY_FINALITY_SIGNATURE_VERIFICATION_RECEIPT_V1"
)

// FailureClass is the stable, non-secret failure ABI. Its ExitCode method is
// intended for the isolated one-shot verifier CLI.
type FailureClass string

const (
	FailureInput         FailureClass = "INPUT_OR_CANONICALIZATION_INVALID"
	FailureSignature     FailureClass = "SIGNATURE_OR_KEY_INVALID"
	FailureTimeNonce     FailureClass = "TIME_OR_NONCE_INVALID"
	FailureDNSEvidence   FailureClass = "DNS_NETWORK_OR_EVIDENCE_UNVERIFIABLE"
	FailureIndependence  FailureClass = "INDEPENDENCE_NOT_PROVEN"
	FailureTrustedPolicy FailureClass = "TRUSTED_POLICY_OR_BUILD_INVALID"
	FailureInternal      FailureClass = "INTERNAL_OR_DEPENDENCY_UNAVAILABLE"
)

func (c FailureClass) ExitCode() int {
	switch c {
	case FailureInput:
		return 10
	case FailureSignature:
		return 11
	case FailureTimeNonce:
		return 12
	case FailureDNSEvidence:
		return 13
	case FailureIndependence:
		return 14
	case FailureTrustedPolicy:
		return 15
	default:
		return 16
	}
}

// ReasonCode is deliberately coarse. It is safe to log, unlike parsed input
// values, signature bytes, URLs, or public keys.
type ReasonCode string

const (
	ReasonCanonicalInvalid      ReasonCode = "CANONICAL_JSON_INVALID"
	ReasonSchemaInvalid         ReasonCode = "SCHEMA_INVALID"
	ReasonTrustStorePinMismatch ReasonCode = "TRUST_STORE_PIN_MISMATCH"
	ReasonTrustedConfigInvalid  ReasonCode = "TRUSTED_CONFIG_INVALID"
	ReasonSignatureInvalid      ReasonCode = "SIGNATURE_INVALID"
	ReasonReviewerInvalid       ReasonCode = "REVIEWER_OR_KEY_INVALID"
	ReasonTimeInvalid           ReasonCode = "TIME_INVALID"
	ReasonNonceInvalid          ReasonCode = "NONCE_INVALID"
	ReasonDNSInvalid            ReasonCode = "DNS_EVIDENCE_INVALID"
	ReasonNetworkInvalid        ReasonCode = "NETWORK_EVIDENCE_INVALID"
	ReasonControlCollision      ReasonCode = "CONTROL_DIMENSION_COLLISION"
	ReasonContextUnavailable    ReasonCode = "CONTEXT_UNAVAILABLE"
)

// Failure carries only stable classifications and never embeds an underlying
// parser, crypto, URL, or input error that could disclose evidence values.
type Failure struct {
	Class  FailureClass
	Reason ReasonCode
}

func (e *Failure) Error() string {
	if e == nil {
		return "finality admission failure"
	}
	return fmt.Sprintf("finality admission: %s: %s", e.Class, e.Reason)
}

func fail(class FailureClass, reason ReasonCode) error {
	return &Failure{Class: class, Reason: reason}
}

// ClassOf maps unknown errors to the fail-closed internal class.
func ClassOf(err error) FailureClass {
	var failure *Failure
	if errors.As(err, &failure) && failure != nil {
		return failure.Class
	}
	return FailureInternal
}

// Config contains deployment-pinned inputs. Neither value may come from the
// untrusted bundle or signature envelopes.
type Config struct {
	PinnedTrustStoreSHA256 string
	VerifierBuildSHA256    string
}

type BundleV1 struct {
	Schema                    string       `json:"schema"`
	VerificationPolicyVersion uint64       `json:"verification_policy_version"`
	BundleID                  string       `json:"bundle_id"`
	IssuedAt                  string       `json:"issued_at"`
	NotBefore                 string       `json:"not_before"`
	ExpiresAt                 string       `json:"expires_at"`
	Nonce                     string       `json:"nonce"`
	Activation                ActivationV1 `json:"activation"`
	Sources                   [2]SourceV1  `json:"sources"`
}

type ActivationV1 struct {
	RequestID                        string `json:"request_id"`
	RequestFingerprintSHA256         string `json:"request_fingerprint_sha256"`
	AttestationID                    string `json:"attestation_id"`
	ActivationEvidenceSHA256         string `json:"activation_evidence_sha256"`
	SecurityApprovalEvidenceSHA256   string `json:"security_approval_evidence_sha256"`
	OperationsApprovalEvidenceSHA256 string `json:"operations_approval_evidence_sha256"`
	ValidFrom                        string `json:"valid_from"`
	ValidUntil                       string `json:"valid_until"`
	RequiredIndependentGroups        uint64 `json:"required_independent_groups"`
}

type SourceV1 struct {
	Slot                        string                `json:"slot"`
	ProviderGroupID             string                `json:"provider_group_id"`
	ProviderGroupConfigVersion  uint64                `json:"provider_group_config_version"`
	ProviderManifestID          string                `json:"provider_manifest_id"`
	ProviderManifestVersion     uint64                `json:"provider_manifest_version"`
	ProviderManifestSHA256      string                `json:"provider_manifest_sha256"`
	ProviderID                  string                `json:"provider_id"`
	EndpointID                  string                `json:"endpoint_id"`
	EndpointOrigin              string                `json:"endpoint_origin"`
	CollectorBindingID          string                `json:"collector_binding_id"`
	DatabasePrincipal           string                `json:"database_principal"`
	CredentialFingerprintSHA256 string                `json:"credential_fingerprint_sha256"`
	EvidenceIssuedAt            string                `json:"evidence_issued_at"`
	EvidenceNotBefore           string                `json:"evidence_not_before"`
	EvidenceExpiresAt           string                `json:"evidence_expires_at"`
	EvidenceNonce               string                `json:"evidence_nonce"`
	LegalEntity                 LegalEntityV1         `json:"legal_entity"`
	DNS                         DNSV1                 `json:"dns"`
	Network                     NetworkV1             `json:"network"`
	CloudControl                CloudControlV1        `json:"cloud_control"`
	Backend                     BackendV1             `json:"backend"`
	SubscriptionControl         SubscriptionControlV1 `json:"subscription_control"`
	CollectorControl            CollectorControlV1    `json:"collector_control"`
}

type LegalEntityV1 struct {
	EntityID            string `json:"entity_id"`
	Jurisdiction        string `json:"jurisdiction"`
	ControllingEntityID string `json:"controlling_entity_id"`
	EvidenceIssuerID    string `json:"evidence_issuer_id"`
	EvidenceSHA256      string `json:"evidence_sha256"`
}

type DNSV1 struct {
	Hostname             string                  `json:"hostname"`
	CNAMEChain           []string                `json:"cname_chain"`
	TerminalName         string                  `json:"terminal_name"`
	ResolverObservations []ResolverObservationV1 `json:"resolver_observations"`
	ObservedAt           string                  `json:"observed_at"`
	EvidenceSHA256       string                  `json:"evidence_sha256"`
}

type ResolverObservationV1 struct {
	ResolverID         string   `json:"resolver_id"`
	ResolverOperatorID string   `json:"resolver_operator_id"`
	ObservedAt         string   `json:"observed_at"`
	QueryName          string   `json:"query_name"`
	CNAMEChain         []string `json:"cname_chain"`
	PublicIPPrefixes   []string `json:"public_ip_prefixes"`
}

type NetworkV1 struct {
	PublicIPPrefixes []string `json:"public_ip_prefixes"`
	OriginASN        uint32   `json:"origin_asn"`
	NetworkOwnerID   string   `json:"network_owner_id"`
	Region           string   `json:"region"`
	OutboundEgressID string   `json:"outbound_egress_id"`
	EvidenceSHA256   string   `json:"evidence_sha256"`
}

type CloudControlV1 struct {
	ProviderName             string `json:"provider_name"`
	AccountOrTenantControlID string `json:"account_or_tenant_control_id"`
	ControllingAdminID       string `json:"controlling_admin_id"`
	EvidenceSHA256           string `json:"evidence_sha256"`
}

type BackendV1 struct {
	ImplementationID        string `json:"implementation_id"`
	DeploymentID            string `json:"deployment_id"`
	ClusterOrControlPlaneID string `json:"cluster_or_control_plane_id"`
	EvidenceSHA256          string `json:"evidence_sha256"`
}

type SubscriptionControlV1 struct {
	APISubscriptionID         string `json:"api_subscription_id"`
	CredentialAdministratorID string `json:"credential_administrator_id"`
	BillingControlID          string `json:"billing_control_id"`
	EvidenceSHA256            string `json:"evidence_sha256"`
}

type CollectorControlV1 struct {
	CollectorHostID         string `json:"collector_host_id"`
	DeploymentControllerID  string `json:"deployment_controller_id"`
	ReleaseDeploymentID     string `json:"release_deployment_id"`
	ReleaseImageSHA256      string `json:"release_image_sha256"`
	InfrastructureControlID string `json:"infrastructure_control_id"`
	DeploymentControlSHA256 string `json:"deployment_control_sha256"`
	EvidenceSHA256          string `json:"evidence_sha256"`
}

type SignatureEnvelopeV1 struct {
	Schema                    string `json:"schema"`
	VerificationPolicyVersion uint64 `json:"verification_policy_version"`
	BundleSHA256              string `json:"bundle_sha256"`
	ReviewerID                string `json:"reviewer_id"`
	ReviewerDuty              string `json:"reviewer_duty"`
	ReviewerTrustRootID       string `json:"reviewer_trust_root_id"`
	KeyID                     string `json:"key_id"`
	Algorithm                 string `json:"algorithm"`
	Signature                 string `json:"signature"`
	SignedAt                  string `json:"signed_at"`
}

type TrustStoreV1 struct {
	Schema                    string          `json:"schema"`
	VerificationPolicyVersion uint64          `json:"verification_policy_version"`
	Sequence                  uint64          `json:"sequence"`
	IssuedAt                  string          `json:"issued_at"`
	NotBefore                 string          `json:"not_before"`
	ExpiresAt                 string          `json:"expires_at"`
	Keys                      []ReviewerKeyV1 `json:"keys"`
}

type ReviewerKeyV1 struct {
	KeyID               string `json:"key_id"`
	ReviewerID          string `json:"reviewer_id"`
	ReviewerDuty        string `json:"reviewer_duty"`
	ReviewerTrustRootID string `json:"reviewer_trust_root_id"`
	Algorithm           string `json:"algorithm"`
	PublicKey           string `json:"public_key"`
	NotBefore           string `json:"not_before"`
	ExpiresAt           string `json:"expires_at"`
	State               string `json:"state"`
}

type ReceiptReviewerV1 struct {
	ReviewerDuty            string `json:"reviewer_duty"`
	ReviewerID              string `json:"reviewer_id"`
	ReviewerTrustRootID     string `json:"reviewer_trust_root_id"`
	KeyID                   string `json:"key_id"`
	SignatureSHA256         string `json:"signature_sha256"`
	SignatureEnvelopeSHA256 string `json:"signature_envelope_sha256"`
}

// ReceiptV1 proves only offline canonical-bundle and reviewer-signature
// verification. It is not a live-binding or production-admission receipt.
type ReceiptV1 struct {
	Schema                             string               `json:"schema"`
	VerificationPolicyVersion          uint64               `json:"verification_policy_version"`
	BundleSHA256                       string               `json:"bundle_sha256"`
	BundleID                           string               `json:"bundle_id"`
	ActivationRequestID                string               `json:"activation_request_id"`
	ActivationRequestFingerprintSHA256 string               `json:"activation_request_fingerprint_sha256"`
	ActivationAttestationID            string               `json:"activation_attestation_id"`
	ActivationEvidenceSHA256           string               `json:"activation_evidence_sha256"`
	SecurityApprovalEvidenceSHA256     string               `json:"security_approval_evidence_sha256"`
	OperationsApprovalEvidenceSHA256   string               `json:"operations_approval_evidence_sha256"`
	SourceSetSHA256                    string               `json:"source_set_sha256"`
	Reviewers                          [2]ReceiptReviewerV1 `json:"reviewers"`
	TrustStoreSHA256                   string               `json:"trust_store_sha256"`
	VerifierBuildSHA256                string               `json:"verifier_build_sha256"`
	IssuedAt                           string               `json:"issued_at"`
	VerifiedAt                         string               `json:"verified_at"`
	ValidFrom                          string               `json:"valid_from"`
	ValidUntil                         string               `json:"valid_until"`
	Nonce                              string               `json:"nonce"`
	ReceiptSHA256                      string               `json:"receipt_sha256"`
}
