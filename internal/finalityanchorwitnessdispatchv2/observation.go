package finalityanchorwitnessdispatchv2

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessclientv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

type dispatchObservationDocumentV2 struct {
	Schema                        string `json:"schema"`
	DurableIntentSHA256           string `json:"durable_intent_sha256"`
	IntentID                      string `json:"intent_id"`
	EffectID                      string `json:"effect_id"`
	PrincipalID                   string `json:"principal_id"`
	StateNamespace                string `json:"state_namespace"`
	Operation                     string `json:"operation"`
	IdempotencyKey                string `json:"idempotency_key"`
	MutationRequestSHA256         string `json:"mutation_request_sha256"`
	WitnessEndpointManifestSHA256 string `json:"witness_endpoint_manifest_sha256"`
	WitnessPolicyRevision         uint64 `json:"witness_policy_revision"`
	Completion                    string `json:"completion"`
	CanonicalRecordSHA256         string `json:"canonical_record_sha256"`
	CanonicalRecordBase64         string `json:"canonical_record_base64"`
}

func newDispatchObservationV2(
	intent finalityanchorwitnessintentv2.DurableIntentFieldsV2,
	intentSHA string,
	result wireResultV2,
) (DispatchObservationV2, error) {
	if len(result.recordRaw) == 0 || len(result.recordRaw) > finalityanchorwitnessclientv2.MaximumDocumentV2 ||
		(result.completion != finalityanchorwitnessclientv2.CompletionDirectV2 &&
			result.completion != finalityanchorwitnessclientv2.CompletionRecoveredV2) {
		return DispatchObservationV2{}, ErrObservationInvariantV2
	}
	recordRaw := append([]byte(nil), result.recordRaw...)
	if validateObservationRecordV2(intent, recordRaw, intent.CanonicalRequestRaw) != nil {
		return DispatchObservationV2{}, ErrObservationInvariantV2
	}
	document := dispatchObservationDocumentV2{
		Schema: DispatchObservationSchemaV2, DurableIntentSHA256: intentSHA,
		IntentID: intent.IntentID, EffectID: intent.EffectID, PrincipalID: intent.PrincipalID,
		StateNamespace: intent.StateNamespace, Operation: intent.Operation, IdempotencyKey: intent.IdempotencyKey,
		MutationRequestSHA256:         intent.MutationRequestSHA256,
		WitnessEndpointManifestSHA256: intent.WitnessEndpointManifestSHA256,
		WitnessPolicyRevision:         intent.WitnessPolicyRevision, Completion: string(result.completion),
		CanonicalRecordSHA256: sha256HexV2(recordRaw),
		CanonicalRecordBase64: base64.RawURLEncoding.EncodeToString(recordRaw),
	}
	raw, err := json.Marshal(document)
	if err != nil || len(raw) == 0 || len(raw) > MaximumDispatchObservationV2 {
		return DispatchObservationV2{}, ErrObservationInvariantV2
	}
	binding := &dispatchObservationBindingV2{document: document, recordRaw: recordRaw, raw: raw, digest: sha256HexV2(raw)}
	binding.seal = observationSealV2(raw, recordRaw, binding.digest)
	return DispatchObservationV2{binding: binding}, nil
}

func (value DispatchObservationV2) snapshotV2() (DispatchObservationFieldsV2, []byte, error) {
	if value.binding == nil || len(value.binding.raw) == 0 || len(value.binding.raw) > MaximumDispatchObservationV2 ||
		len(value.binding.recordRaw) == 0 || len(value.binding.recordRaw) > finalityanchorwitnessclientv2.MaximumDocumentV2 {
		return DispatchObservationFieldsV2{}, nil, ErrObservationInvariantV2
	}
	document := value.binding.document
	canonical, err := json.Marshal(document)
	recordRaw, decodeErr := strictBase64URLV2.DecodeString(document.CanonicalRecordBase64)
	if err != nil || decodeErr != nil || !bytes.Equal(canonical, value.binding.raw) ||
		!bytes.Equal(recordRaw, value.binding.recordRaw) || document.Schema != DispatchObservationSchemaV2 ||
		!constantStringV2(document.CanonicalRecordSHA256, sha256HexV2(recordRaw)) ||
		!constantStringV2(value.binding.digest, sha256HexV2(value.binding.raw)) ||
		!constantStringV2(value.binding.seal, observationSealV2(value.binding.raw, recordRaw, value.binding.digest)) ||
		(document.Completion != string(finalityanchorwitnessclientv2.CompletionDirectV2) &&
			document.Completion != string(finalityanchorwitnessclientv2.CompletionRecoveredV2)) {
		return DispatchObservationFieldsV2{}, nil, ErrObservationInvariantV2
	}
	intentFields := finalityanchorwitnessintentv2.DurableIntentFieldsV2{
		IntentID: document.IntentID, EffectID: document.EffectID, PrincipalID: document.PrincipalID,
		StateNamespace: document.StateNamespace, Operation: document.Operation,
		IdempotencyKey: document.IdempotencyKey, MutationRequestSHA256: document.MutationRequestSHA256,
		WitnessEndpointManifestSHA256: document.WitnessEndpointManifestSHA256,
		WitnessPolicyRevision:         document.WitnessPolicyRevision,
	}
	if validateObservationRecordV2(intentFields, recordRaw, nil) != nil {
		return DispatchObservationFieldsV2{}, nil, ErrObservationInvariantV2
	}
	return DispatchObservationFieldsV2{
		DurableIntentSHA256: document.DurableIntentSHA256, IntentID: document.IntentID,
		EffectID: document.EffectID, PrincipalID: document.PrincipalID,
		StateNamespace: document.StateNamespace, Operation: document.Operation,
		IdempotencyKey: document.IdempotencyKey, MutationRequestSHA256: document.MutationRequestSHA256,
		WitnessEndpointManifestSHA256: document.WitnessEndpointManifestSHA256,
		WitnessPolicyRevision:         document.WitnessPolicyRevision, Completion: document.Completion,
		CanonicalRecordRaw: append([]byte(nil), recordRaw...),
	}, append([]byte(nil), value.binding.raw...), nil
}

func validateObservationRecordV2(
	intent finalityanchorwitnessintentv2.DurableIntentFieldsV2,
	recordRaw []byte,
	expectedRequestRaw []byte,
) error {
	record, err := finalityanchorexactledgerv2.ParseCanonicalRecordV2(recordRaw)
	if err != nil {
		return ErrObservationInvariantV2
	}
	canonical, err := record.CanonicalCopyV2()
	if err != nil || !bytes.Equal(canonical, recordRaw) {
		return ErrObservationInvariantV2
	}
	key, err := record.KeyV2()
	if err != nil {
		return ErrObservationInvariantV2
	}
	keyFields, err := key.FieldsV2()
	if err != nil || keyFields.PrincipalID != intent.PrincipalID || keyFields.IdempotencyKey != intent.IdempotencyKey {
		return ErrObservationInvariantV2
	}
	operation, operationErr := record.OperationV2()
	requestSHA, requestSHAErr := record.RequestSHA256V2()
	inputs, inputsErr := record.VerificationInputsV2()
	if operationErr != nil || requestSHAErr != nil || inputsErr != nil || operation != intent.Operation ||
		!constantStringV2(requestSHA, intent.MutationRequestSHA256) {
		return ErrObservationInvariantV2
	}
	requestRaw, err := inputs.CanonicalRequestCopyV2()
	if err != nil || (expectedRequestRaw != nil && !bytes.Equal(requestRaw, expectedRequestRaw)) {
		return ErrObservationInvariantV2
	}
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(requestRaw)
	if err != nil || request.StateNamespace != intent.StateNamespace || request.Operation != intent.Operation ||
		request.IdempotencyKey != intent.IdempotencyKey {
		return ErrObservationInvariantV2
	}
	responseRaw, err := record.ResponseCopyV2()
	if err != nil {
		return ErrObservationInvariantV2
	}
	if _, err = finalityanchorexactresultv2.VerifyResponseAgainstRequest(requestRaw, responseRaw); err != nil {
		return ErrObservationInvariantV2
	}
	return nil
}

func (value DispatchObservationV2) FieldsV2() (DispatchObservationFieldsV2, error) {
	fields, _, err := value.snapshotV2()
	return fields, err
}

func (value DispatchObservationV2) CanonicalCopyV2() ([]byte, error) {
	_, raw, err := value.snapshotV2()
	return raw, err
}

func (value DispatchObservationV2) SHA256V2() (string, error) {
	if _, _, err := value.snapshotV2(); err != nil {
		return "", err
	}
	return value.binding.digest, nil
}

func observationSealV2(raw, recordRaw []byte, digest string) string {
	hash := sha256.New()
	writeFramedV2(hash, []byte("W2CPAY_WITNESS_DISPATCH_OBSERVATION_V2"))
	writeFramedV2(hash, raw)
	writeFramedV2(hash, recordRaw)
	writeFramedV2(hash, []byte(digest))
	return hex.EncodeToString(hash.Sum(nil))
}
