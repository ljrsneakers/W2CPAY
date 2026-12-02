package finalityanchorworkflow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorclient"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorjournal"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorrecovery"
)

type RecoveryCoordinator interface {
	Prepare(context.Context, []byte, string) (finalityanchorrecovery.Result, error)
	Finalize(context.Context, []byte, string) (finalityanchorrecovery.Result, error)
}

// RecoveryRemote adapts the ambiguity-safe recovery coordinator to Workflow.Remote.
type RecoveryRemote struct{ coordinator RecoveryCoordinator }

const RemoteArtifactSchemaV1 = "w2cpay.finality-anchor-remote-artifact.v1"

type RemoteArtifactV1 struct {
	ArtifactBase64 string `json:"artifact_base64"`
	ArtifactSHA256 string `json:"artifact_sha256"`
	Schema         string `json:"schema"`
}

func CanonicalRemoteArtifactV1(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, fail(FailureArtifact)
	}
	return json.Marshal(RemoteArtifactV1{ArtifactBase64: base64.RawURLEncoding.EncodeToString(raw), ArtifactSHA256: sha256Hex(raw), Schema: RemoteArtifactSchemaV1})
}

func NewRecoveryRemote(coordinator RecoveryCoordinator) (*RecoveryRemote, error) {
	if coordinator == nil {
		return nil, fail(FailureConfig)
	}
	return &RecoveryRemote{coordinator: coordinator}, nil
}
func (r *RecoveryRemote) PrepareOrRecover(ctx context.Context, raw []byte, recoveryID string) ([]byte, error) {
	if r == nil || r.coordinator == nil || ctx == nil {
		return nil, fail(FailureConfig)
	}
	result, err := r.coordinator.Prepare(ctx, raw, recoveryID)
	if err != nil {
		return nil, err
	}
	return validatedRecoveryResult(result)
}
func (r *RecoveryRemote) FinalizeOrRecover(ctx context.Context, raw []byte, recoveryID string) ([]byte, error) {
	if r == nil || r.coordinator == nil || ctx == nil {
		return nil, fail(FailureConfig)
	}
	result, err := r.coordinator.Finalize(ctx, raw, recoveryID)
	if err != nil {
		return nil, err
	}
	return validatedRecoveryResult(result)
}
func validatedRecoveryResult(result finalityanchorrecovery.Result) ([]byte, error) {
	switch result.Outcome {
	case finalityanchorrecovery.OutcomeDirect, finalityanchorrecovery.OutcomeRetried:
		return validatedResponseEvidence(result.Response)
	case finalityanchorrecovery.OutcomeRecovered:
		// Recovered success is admissible only when a future witness endpoint
		// returns the exact canonical idempotency-result artifact. A /latest
		// WitnessState response or an empty response fails artifact validation.
		// That replay endpoint is not implemented yet; H1 remains open.
		return validatedResponseEvidence(result.Response)
	case finalityanchorrecovery.OutcomePending, finalityanchorrecovery.OutcomeManual:
		return nil, fail(FailureRemote)
	default:
		return nil, fail(FailureRemote)
	}
}
func validatedResponseEvidence(response finalityanchorclient.ResponseV1) ([]byte, error) {
	if response.Schema != finalityanchorclient.ResponseSchemaV1 || response.Status != "OK" || len(response.Evidence) == 0 || digest(response.Evidence) != response.EvidenceSHA256 {
		return nil, fail(FailureArtifact)
	}
	var value any
	if json.Unmarshal(response.Evidence, &value) != nil {
		return nil, fail(FailureArtifact)
	}
	canonical, err := json.Marshal(value)
	if err != nil || string(canonical) != string(response.Evidence) {
		return nil, fail(FailureArtifact)
	}
	var envelope RemoteArtifactV1
	decoder := json.NewDecoder(bytes.NewReader(response.Evidence))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&envelope) != nil || envelope.Schema != RemoteArtifactSchemaV1 {
		return nil, fail(FailureArtifact)
	}
	artifact, err := base64.RawURLEncoding.Strict().DecodeString(envelope.ArtifactBase64)
	if err != nil || base64.RawURLEncoding.EncodeToString(artifact) != envelope.ArtifactBase64 || sha256Hex(artifact) != envelope.ArtifactSHA256 || len(artifact) == 0 {
		return nil, fail(FailureArtifact)
	}
	return artifact, nil
}

// CanonicalFinalizeBuilder binds the local pending floor artifact to the current
// witness checkpoint using the anchor client's canonical request ABI.
type CanonicalFinalizeBuilder struct{}

const FinalizeEvidenceSchemaV1 = "w2cpay.finality-anchor-finalize-evidence.v1"

type FinalizeEvidenceV1 struct {
	ArtifactBase64 string `json:"artifact_base64"`
	ArtifactSHA256 string `json:"artifact_sha256"`
	Schema         string `json:"schema"`
}

func (CanonicalFinalizeBuilder) Build(_ context.Context, record finalityanchorjournal.RecordV1, prepare, pending []byte) ([]byte, error) {
	if record.Phase != finalityanchorjournal.PhaseLocalCommitted || len(prepare) == 0 || len(pending) == 0 || digest(prepare) != record.PrepareSHA256 || digest(pending) != record.PendingFloorSHA256 {
		return nil, fail(FailureArtifact)
	}
	evidence, err := json.Marshal(FinalizeEvidenceV1{ArtifactBase64: base64.RawURLEncoding.EncodeToString(pending), ArtifactSHA256: sha256Hex(pending), Schema: FinalizeEvidenceSchemaV1})
	if err != nil {
		return nil, fail(FailureConfig)
	}
	request := finalityanchorclient.RequestV1{
		Schema:                   finalityanchorclient.RequestSchemaV1,
		RequestID:                record.OperationID + ".finalize",
		IdempotencyKey:           record.IdempotencyKey + ".finalize",
		ExpectedCheckpointSHA256: record.CurrentCheckpointSHA256,
		EvidenceSHA256:           sha256Hex(evidence),
		Evidence:                 evidence,
	}
	raw, err := finalityanchorclient.CanonicalRequestV1(request)
	if err != nil {
		return nil, fail(FailureConfig)
	}
	return raw, nil
}
func sha256Hex(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
