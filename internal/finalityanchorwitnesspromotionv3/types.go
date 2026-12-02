package finalityanchorwitnesspromotionv3

import "errors"

const (
	AdvanceRequestSchemaV3     = "w2cpay.finality-anchor-witness-generation-advance.v3"
	AdvanceReceiptSchemaV3     = "w2cpay.finality-anchor-witness-generation-advance-receipt.v3"
	MaximumAdvanceDocumentV3   = 32 << 10
	MaximumInteroperableUintV3 = uint64(^uint64(0) >> 1)
)

var ErrPromotionEvidenceV3 = errors.New("witness promotion evidence invariant")

type AdvanceRequestFieldsV3 struct {
	Schema                          string `json:"schema"`
	DeploymentRootID                string `json:"deployment_root_id"`
	PrincipalID                     string `json:"principal_id"`
	ExternalIncarnation             uint64 `json:"external_incarnation"`
	PreviousClusterEpoch            uint64 `json:"previous_cluster_epoch"`
	NewClusterEpoch                 uint64 `json:"new_cluster_epoch"`
	PreviousAuthorizationGeneration uint64 `json:"previous_authorization_generation"`
	NewAuthorizationGeneration      uint64 `json:"new_authorization_generation"`
	RestoreManifestSHA256           string `json:"restore_manifest_sha256"`
	NonceSHA256                     string `json:"nonce_sha256"`
}

type AdvanceReceiptFieldsV3 struct {
	Schema                         string `json:"schema"`
	WitnessKeyID                   string `json:"witness_key_id"`
	AdvanceRequestSHA256           string `json:"advance_request_sha256"`
	AdvanceRequestBase64           string `json:"advance_request_base64"`
	WitnessAppliedAtUnixMicros     uint64 `json:"witness_applied_at_unix_micros"`
	EvidenceValidThroughUnixMicros uint64 `json:"evidence_valid_through_unix_micros"`
	SignatureBase64                string `json:"signature_base64"`
}

type AdvanceRequestV3 struct {
	raw  []byte
	seal [32]byte
}
type AdvanceReceiptV3 struct {
	raw  []byte
	seal [32]byte
}

type VerifiedAdvanceV3 struct {
	request      AdvanceRequestV3
	witnessKeyID string
	verifiedAt   uint64
	validThrough uint64
	receiptSHA   string
	seal         [32]byte
}
