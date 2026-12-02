package finalityprotectedimport

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

const (
	DatabaseProjectionSchemaV1 = "w2cpay.finality-protected-import-database-projection.v1"
	DatabaseProjectionDomainV1 = "W2CPAY_FINALITY_PROTECTED_IMPORT_DATABASE_PROJECTION_V1"
	maximumProjectionBytes     = 256 << 10
)

// DatabaseProjectionV1 is the frozen, flat input to a future protected SQL
// transaction. PostgreSQL persists the exact package separately; it must not
// derive caller-selected trust facts by parsing nested evidence.
type DatabaseProjectionV1 struct {
	Schema                         string `json:"schema"`
	VerificationPolicyVersion      uint64 `json:"verification_policy_version"`
	ImportID                       string `json:"import_id"`
	ImportNonceSHA256              string `json:"import_nonce_sha256"`
	PackageSHA256                  string `json:"package_sha256"`
	DatabaseTargetSHA256           string `json:"database_target_sha256"`
	ImporterBuildSHA256            string `json:"importer_build_sha256"`
	VerifierBuildSHA256            string `json:"verifier_build_sha256"`
	PreviousCheckpointSHA256       string `json:"previous_checkpoint_sha256"`
	CheckpointSHA256               string `json:"checkpoint_sha256"`
	PreviousEpoch                  uint64 `json:"previous_epoch"`
	Epoch                          uint64 `json:"epoch"`
	WitnessSetID                   string `json:"witness_set_id"`
	FloorSHA256                    string `json:"floor_sha256"`
	MinimumBundleSequence          uint64 `json:"minimum_bundle_sequence"`
	CurrentBundleSHA256            string `json:"current_bundle_sha256"`
	RotationSequence               uint64 `json:"rotation_sequence"`
	CurrentRotationSHA256          string `json:"current_rotation_sha256"`
	RevocationSequence             uint64 `json:"revocation_sequence"`
	CurrentRevocationSHA256        string `json:"current_revocation_sha256"`
	RevokedTargetsJSON             string `json:"revoked_targets_json"`
	IndependenceBundleSHA256       string `json:"independence_bundle_sha256"`
	Stage1ReceiptSHA256            string `json:"stage1_receipt_sha256"`
	LiveBindingReceiptSHA256       string `json:"live_binding_receipt_sha256"`
	NetworkProvenanceReceiptSHA256 string `json:"network_provenance_receipt_sha256"`
	SecondRoutingReceiptSHA256     string `json:"second_routing_receipt_sha256"`
	SignedControlReceiptSHA256     string `json:"signed_control_receipt_sha256"`
	RuntimeBindingReceiptSHA256    string `json:"runtime_binding_receipt_sha256"`
	EgressReceiptSHA256            string `json:"egress_receipt_sha256"`
	EgressNetworkReceiptSHA256     string `json:"egress_network_receipt_sha256"`
	AdmissionManifestSHA256        string `json:"admission_manifest_sha256"`
	HandoffReceiptSHA256           string `json:"handoff_receipt_sha256"`
	ComposedReceiptFileSHA256      string `json:"composed_receipt_file_sha256"`
	PreviousFloorStateV5SHA256     string `json:"previous_floor_state_v5_sha256"`
	FloorStateV5SHA256             string `json:"floor_state_v5_sha256"`
	AnchorPrepareSHA256            string `json:"anchor_prepare_sha256"`
	AnchorCheckpointSHA256         string `json:"anchor_checkpoint_sha256"`
	ValidUntil                     string `json:"valid_until"`
	ProjectionSHA256               string `json:"projection_sha256"`
}

// BuildDatabaseProjectionV1 may only be called with the projection returned by
// VerifyCanonicalCoreV1 for the same package. It emits exact canonical JSON.
func BuildDatabaseProjectionV1(value PackageV1, verified VerifiedCoreV1) (DatabaseProjectionV1, []byte, error) {
	var zero DatabaseProjectionV1
	packageWithoutDigest := value
	packageWithoutDigest.PackageSHA256 = ""
	packagePayload, packageMarshalErr := json.Marshal(packageWithoutDigest)
	expectedSeal, sealOK := verifiedCoreSealV1(verified)
	nonce, err := base64.RawURLEncoding.Strict().DecodeString(value.ImportNonce)
	stateRaw, stateDecodeErr := base64.RawURLEncoding.Strict().DecodeString(value.FloorStateV5)
	state, stateErr := finalitytrustfloor.ParseCanonicalStateV5(stateRaw)
	previousStateRaw, previousStateDecodeErr := base64.RawURLEncoding.Strict().DecodeString(value.PreviousFloorStateV5)
	previousState, previousStateErr := finalitytrustfloor.ParseCanonicalStateV5(previousStateRaw)
	checkpointRaw, checkpointDecodeErr := base64.RawURLEncoding.Strict().DecodeString(value.AnchorCheckpoint)
	checkpoint, checkpointErr := finalityflooranchor.ParseCanonicalCheckpointV1(checkpointRaw)
	floorSHA256, floorErr := finalitytrustfloor.AnchorFloorSHA256V5(state)
	revokedTargetsRaw, revokedTargetsErr := json.Marshal(state.RevokedTargets)
	if packageMarshalErr != nil || packageDigest(packagePayload) != value.PackageSHA256 ||
		err != nil || len(nonce) != 32 || base64.RawURLEncoding.EncodeToString(nonce) != value.ImportNonce ||
		!sealOK || expectedSeal == ([sha256.Size]byte{}) || verified.projectionSeal != expectedSeal ||
		value.VerificationPolicyVersion > uint64(math.MaxInt64) ||
		verified.PreviousEpoch > uint64(math.MaxInt64) || verified.Epoch > uint64(math.MaxInt64) ||
		verified.MinimumBundleSequence > uint64(math.MaxInt64) ||
		verified.RotationSequence > uint64(math.MaxInt64) || verified.RevocationSequence > uint64(math.MaxInt64) ||
		stateDecodeErr != nil || stateErr != nil || previousStateDecodeErr != nil || previousStateErr != nil ||
		checkpointDecodeErr != nil || checkpointErr != nil || floorErr != nil || revokedTargetsErr != nil ||
		verified.ImportID != value.ImportID || verified.PackageSHA256 != value.PackageSHA256 ||
		verified.IndependenceBundleSHA256 != value.IndependenceBundleSHA256 ||
		verified.Stage1ReceiptSHA256 != value.Stage1ReceiptSHA256 ||
		verified.CheckpointSHA256 != value.AnchorCheckpointSHA256 || verified.Epoch != verified.PreviousEpoch+1 ||
		verified.WitnessSetID == "" || !validDigest(verified.FloorSHA256) ||
		verified.MinimumBundleSequence == 0 || !validDigest(verified.CurrentBundleSHA256) ||
		!digestPattern.MatchString(verified.CurrentRotationSHA256) || !digestPattern.MatchString(verified.CurrentRevocationSHA256) ||
		verified.PreviousCheckpointSHA256 != previousState.AnchorCheckpointSHA256 ||
		verified.PreviousEpoch != previousState.AnchorEpoch || verified.Epoch != state.AnchorEpoch ||
		verified.Epoch != checkpoint.Epoch ||
		verified.WitnessSetID != checkpoint.WitnessSetID || verified.FloorSHA256 != floorSHA256 ||
		verified.MinimumBundleSequence != state.MinimumBundleSequence || verified.CurrentBundleSHA256 != state.CurrentBundleSHA256 ||
		verified.RotationSequence != state.RotationSequence || verified.CurrentRotationSHA256 != state.CurrentRotationSHA256 ||
		verified.RevocationSequence != state.RevocationSequence || verified.CurrentRevocationSHA256 != state.CurrentRevocationSHA256 ||
		verified.RevokedTargetsJSON != string(revokedTargetsRaw) || verified.ValidUntil.IsZero() {
		return zero, nil, fail(FailureBinding)
	}
	nonceDigest := sha256.Sum256(nonce)
	projection := DatabaseProjectionV1{
		Schema: DatabaseProjectionSchemaV1, VerificationPolicyVersion: value.VerificationPolicyVersion,
		ImportID: value.ImportID, ImportNonceSHA256: hex.EncodeToString(nonceDigest[:]), PackageSHA256: value.PackageSHA256,
		DatabaseTargetSHA256: value.DatabaseTargetSHA256, ImporterBuildSHA256: value.ImporterBuildSHA256,
		VerifierBuildSHA256: value.VerifierBuildSHA256, PreviousCheckpointSHA256: verified.PreviousCheckpointSHA256,
		CheckpointSHA256: verified.CheckpointSHA256, PreviousEpoch: verified.PreviousEpoch, Epoch: verified.Epoch,
		WitnessSetID: verified.WitnessSetID, FloorSHA256: verified.FloorSHA256,
		MinimumBundleSequence: verified.MinimumBundleSequence, CurrentBundleSHA256: verified.CurrentBundleSHA256,
		RotationSequence: verified.RotationSequence, CurrentRotationSHA256: verified.CurrentRotationSHA256,
		RevocationSequence: verified.RevocationSequence, CurrentRevocationSHA256: verified.CurrentRevocationSHA256,
		RevokedTargetsJSON:       verified.RevokedTargetsJSON,
		IndependenceBundleSHA256: value.IndependenceBundleSHA256, Stage1ReceiptSHA256: value.Stage1ReceiptSHA256,
		LiveBindingReceiptSHA256: value.LiveBindingReceiptSHA256, NetworkProvenanceReceiptSHA256: value.NetworkProvenanceReceiptSHA256,
		SecondRoutingReceiptSHA256: value.SecondRoutingReceiptSHA256, SignedControlReceiptSHA256: value.SignedControlReceiptSHA256,
		RuntimeBindingReceiptSHA256: value.RuntimeBindingReceiptSHA256, EgressReceiptSHA256: value.EgressReceiptSHA256,
		EgressNetworkReceiptSHA256: value.EgressNetworkReceiptSHA256, AdmissionManifestSHA256: value.AdmissionManifestSHA256,
		HandoffReceiptSHA256: value.HandoffReceiptSHA256, ComposedReceiptFileSHA256: value.ComposedReceiptFileSHA256,
		PreviousFloorStateV5SHA256: value.PreviousFloorStateV5SHA256, FloorStateV5SHA256: value.FloorStateV5SHA256,
		AnchorPrepareSHA256: value.AnchorPrepareSHA256, AnchorCheckpointSHA256: value.AnchorCheckpointSHA256,
		ValidUntil: formatProjectionTime(verified.ValidUntil),
	}
	payload, err := json.Marshal(projection)
	if err != nil {
		return zero, nil, fail(FailureCanonical)
	}
	projection.ProjectionSHA256 = projectionDigestV1(payload)
	raw, err := json.Marshal(projection)
	if err != nil || len(raw) > maximumProjectionBytes {
		return zero, nil, fail(FailureCanonical)
	}
	return projection, raw, nil
}

func projectionDigestV1(payloadWithEmptyDigest []byte) string {
	suffix := []byte(`,"projection_sha256":""}`)
	if len(payloadWithEmptyDigest) < len(suffix) || string(payloadWithEmptyDigest[len(payloadWithEmptyDigest)-len(suffix):]) != string(suffix) {
		return ""
	}
	payload := append(append([]byte{}, payloadWithEmptyDigest[:len(payloadWithEmptyDigest)-len(suffix)]...), '}')
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(DatabaseProjectionDomainV1))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(payload)
	return hex.EncodeToString(hasher.Sum(nil))
}

func formatProjectionTime(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
}
