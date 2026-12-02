// Package finalityprotectedimport implements the isolated, offline validation
// boundary for an H1 protected receipt-import package. It performs no database,
// filesystem, network, payment, or production-admission operation.
package finalityprotectedimport

const (
	SchemaV1    = "w2cpay.finality-protected-import-package.v1"
	OperationV1 = "ACTIVATE_EXTERNAL_RECEIPT"
	DomainV1    = "W2CPAY_FINALITY_PROTECTED_IMPORT_PACKAGE_V1"
)

// PackageV1 is deliberately flat: every canonical artifact has a separately
// frozen byte field and digest field in the contract-defined member order.
type PackageV1 struct {
	Schema                         string `json:"schema"`
	VerificationPolicyVersion      uint64 `json:"verification_policy_version"`
	ImportID                       string `json:"import_id"`
	ImportNonce                    string `json:"import_nonce"`
	Operation                      string `json:"operation"`
	CreatedAt                      string `json:"created_at"`
	NotBefore                      string `json:"not_before"`
	ExpiresAt                      string `json:"expires_at"`
	IndependenceBundle             string `json:"independence_bundle"`
	IndependenceBundleSHA256       string `json:"independence_bundle_sha256"`
	Stage1Receipt                  string `json:"stage1_receipt"`
	Stage1ReceiptSHA256            string `json:"stage1_receipt_sha256"`
	LiveBindingReceipt             string `json:"live_binding_receipt"`
	LiveBindingReceiptSHA256       string `json:"live_binding_receipt_sha256"`
	SignedControlReceipt           string `json:"signed_control_receipt"`
	SignedControlReceiptSHA256     string `json:"signed_control_receipt_sha256"`
	NetworkProvenanceReceipt       string `json:"network_provenance_receipt"`
	NetworkProvenanceReceiptSHA256 string `json:"network_provenance_receipt_sha256"`
	SecondRoutingReceipt           string `json:"second_routing_receipt"`
	SecondRoutingReceiptSHA256     string `json:"second_routing_receipt_sha256"`
	RuntimeBindingReceipt          string `json:"runtime_binding_receipt"`
	RuntimeBindingReceiptSHA256    string `json:"runtime_binding_receipt_sha256"`
	EgressReceipt                  string `json:"egress_receipt"`
	EgressReceiptSHA256            string `json:"egress_receipt_sha256"`
	EgressNetworkReceipt           string `json:"egress_network_receipt"`
	EgressNetworkReceiptSHA256     string `json:"egress_network_receipt_sha256"`
	AdmissionManifest              string `json:"admission_manifest"`
	AdmissionManifestSHA256        string `json:"admission_manifest_sha256"`
	HandoffReceipt                 string `json:"handoff_receipt"`
	HandoffReceiptSHA256           string `json:"handoff_receipt_sha256"`
	ComposedReceiptFile            string `json:"composed_receipt_file"`
	ComposedReceiptFileSHA256      string `json:"composed_receipt_file_sha256"`
	PreviousFloorStateV5           string `json:"previous_floor_state_v5"`
	PreviousFloorStateV5SHA256     string `json:"previous_floor_state_v5_sha256"`
	FloorStateV5                   string `json:"floor_state_v5"`
	FloorStateV5SHA256             string `json:"floor_state_v5_sha256"`
	AnchorPrepare                  string `json:"anchor_prepare"`
	AnchorPrepareSHA256            string `json:"anchor_prepare_sha256"`
	AnchorCheckpoint               string `json:"anchor_checkpoint"`
	AnchorCheckpointSHA256         string `json:"anchor_checkpoint_sha256"`
	AnchorTrustStoreSHA256         string `json:"anchor_trust_store_sha256"`
	HandoffTrustStoreSHA256        string `json:"handoff_trust_store_sha256"`
	VerifierBuildSHA256            string `json:"verifier_build_sha256"`
	ImporterBuildSHA256            string `json:"importer_build_sha256"`
	DatabaseTargetSHA256           string `json:"database_target_sha256"`
	PackageSHA256                  string `json:"package_sha256"`
}

type FailureClass string

const (
	FailureInput     FailureClass = "IMPORT_PACKAGE_INPUT_INVALID"
	FailureCanonical FailureClass = "IMPORT_PACKAGE_CANONICAL_INVALID"
	FailureDigest    FailureClass = "IMPORT_PACKAGE_DIGEST_INVALID"
	FailureTime      FailureClass = "IMPORT_PACKAGE_TIME_INVALID"
	FailureTrust     FailureClass = "IMPORT_PACKAGE_TRUST_INVALID"
	FailureBinding   FailureClass = "IMPORT_PACKAGE_BINDING_INVALID"
)

type Failure struct{ Class FailureClass }

func (f *Failure) Error() string { return "protected import validation failed: " + string(f.Class) }

func fail(class FailureClass) error { return &Failure{Class: class} }
