package finalityanchorwitnessrestorev2

import "errors"

const (
	ReconciliationManifestSchemaV2  = "w2cpay.finality-anchor-witness-restore-reconciliation.v2"
	MaximumReconciliationManifestV2 = 64 << 10
	MaximumInteroperableUintV2      = uint64(^uint64(0) >> 1)
	ControllerAttestationSchemaV2   = "w2cpay.finality-anchor-witness-restore-controller-attestation.v2"
	MaximumControllerAttestationV2  = 96 << 10
)

var ErrRestoreManifestV2 = errors.New("witness restore reconciliation manifest invariant")

type RestorePhaseV2 string

const (
	RestoreDisabledV2    RestorePhaseV2 = "DISABLED"
	RestoreReconcilingV2 RestorePhaseV2 = "RECONCILING"
	RestoreReconciledV2  RestorePhaseV2 = "RECONCILED"
	RestoreEnabledV2     RestorePhaseV2 = "ENABLED"
)

// ReconciliationManifestFieldsV2 is comparator evidence only. In particular,
// ExternalIncarnation and WitnessAuthorizationGeneration must be authenticated
// by a protected external controller; syntax validation grants no authority.
type ReconciliationManifestFieldsV2 struct {
	DeploymentRootID               string
	ExternalIncarnation            uint64
	BackupIdentitySHA256           string
	DatabaseClusterIdentitySHA256  string
	PrincipalID                    string
	WitnessAuthorizationGeneration uint64
	WitnessPolicyRevision          uint64
	WitnessPolicySHA256            string
	EndpointManifestSHA256         string
	ServerCAGeneration             uint64
	ServerCABundleSHA256           string
	ClientMappingGeneration        uint64
	ClientCertificateSPKISHA256    string
	UnresolvedIntentsSHA256        string
	DispatchFencesSHA256           string
	AdmissionHighWaterSHA256       string
	WitnessResultsHighWaterSHA256  string
	EvidenceIssuedAtUnixMicros     uint64
	EvidenceValidThroughUnixMicros uint64
}

type reconciliationManifestDocumentV2 struct {
	Schema                         string `json:"schema"`
	DeploymentRootID               string `json:"deployment_root_id"`
	ExternalIncarnation            uint64 `json:"external_incarnation"`
	BackupIdentitySHA256           string `json:"backup_identity_sha256"`
	DatabaseClusterIdentitySHA256  string `json:"database_cluster_identity_sha256"`
	PrincipalID                    string `json:"principal_id"`
	WitnessAuthorizationGeneration uint64 `json:"witness_authorization_generation"`
	WitnessPolicyRevision          uint64 `json:"witness_policy_revision"`
	WitnessPolicySHA256            string `json:"witness_policy_sha256"`
	EndpointManifestSHA256         string `json:"endpoint_manifest_sha256"`
	ServerCAGeneration             uint64 `json:"server_ca_generation"`
	ServerCABundleSHA256           string `json:"server_ca_bundle_sha256"`
	ClientMappingGeneration        uint64 `json:"client_mapping_generation"`
	ClientCertificateSPKISHA256    string `json:"client_certificate_spki_sha256"`
	UnresolvedIntentsSHA256        string `json:"unresolved_intents_sha256"`
	DispatchFencesSHA256           string `json:"dispatch_fences_sha256"`
	AdmissionHighWaterSHA256       string `json:"admission_high_water_sha256"`
	WitnessResultsHighWaterSHA256  string `json:"witness_results_high_water_sha256"`
	EvidenceIssuedAtUnixMicros     uint64 `json:"evidence_issued_at_unix_micros"`
	EvidenceValidThroughUnixMicros uint64 `json:"evidence_valid_through_unix_micros"`
}

type reconciliationManifestBindingV2 struct {
	document reconciliationManifestDocumentV2
	raw      []byte
	digest   string
	seal     string
}

type ReconciliationManifestV2 struct {
	binding *reconciliationManifestBindingV2
}

type ControllerAttestationFieldsV2 struct {
	ControllerKeyID string
	ManifestSHA256  string
	ManifestRaw     []byte
	Signature       []byte
}

type controllerAttestationDocumentV2 struct {
	Schema          string `json:"schema"`
	ControllerKeyID string `json:"controller_key_id"`
	ManifestSHA256  string `json:"manifest_sha256"`
	ManifestBase64  string `json:"manifest_base64"`
	SignatureBase64 string `json:"signature_base64"`
}

type controllerAttestationBindingV2 struct {
	document controllerAttestationDocumentV2
	raw      []byte
	digest   string
	seal     string
}
type ControllerAttestationV2 struct {
	binding *controllerAttestationBindingV2
}
type VerifiedControllerAttestationV2 struct {
	manifest               ReconciliationManifestV2
	controllerKeyID        string
	verifiedAtUnixMicros   uint64
	validThroughUnixMicros uint64
	seal                   string
}
