package finalityanchorexactledgerv2

import (
	"bytes"
	"math"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorsignedresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
)

func buildTransitionV2(
	key KeyV2,
	before StateV2,
	after StateV2,
	claims finalityanchorsignedresultv2.ClaimsV2,
) (TransitionV2, error) {
	keyFields, err := key.fieldsV2()
	if err != nil {
		return TransitionV2{}, err
	}
	beforeFields, err := before.FieldsV2()
	if err != nil {
		return TransitionV2{}, err
	}
	afterFields, err := after.FieldsV2()
	if err != nil {
		return TransitionV2{}, err
	}
	beforeDigest, _ := before.SHA256V2()
	afterDigest, _ := after.SHA256V2()
	document := transitionDocumentV2{
		Schema: TransitionSchemaV2, PrincipalID: keyFields.PrincipalID, IdempotencyKey: keyFields.IdempotencyKey,
		StateNamespace: beforeFields.StateNamespace, Operation: claims.MutationOperation,
		TransitionOperation:   claims.TransitionOperation,
		MutationRequestSHA256: claims.MutationRequestSHA256, MutationResponseSHA256: claims.MutationResponseSHA256,
		SignedReceiptSHA256: claims.SignedReceiptSHA256, ArtifactType: claims.ArtifactType,
		ArtifactSHA256:                   claims.ArtifactSHA256,
		BeforeStateSequence:              beforeFields.Sequence,
		BeforeCurrentCheckpointSHA256:    beforeFields.CurrentCheckpointSHA256,
		BeforePendingPrepareSHA256:       beforeFields.PendingPrepareSHA256,
		BeforePendingStateSHA256:         beforeFields.PendingStateSHA256,
		BeforePendingTransitionOperation: beforeFields.PendingTransitionOperation,
		AfterStateSequence:               afterFields.Sequence,
		AfterCurrentCheckpointSHA256:     afterFields.CurrentCheckpointSHA256,
		AfterPendingPrepareSHA256:        afterFields.PendingPrepareSHA256,
		AfterPendingStateSHA256:          afterFields.PendingStateSHA256,
		AfterPendingTransitionOperation:  afterFields.PendingTransitionOperation,
		BeforeStateSHA256:                beforeDigest, AfterStateSHA256: afterDigest,
		AuthorizationGeneration: claims.AuthorizationGeneration, CompletedAt: claims.CompletedAt,
	}
	if beforeFields.StateNamespace != afterFields.StateNamespace ||
		validateStateTransitionV2(document.Operation, document.TransitionOperation, beforeFields, afterFields, document.ArtifactSHA256) != nil {
		return TransitionV2{}, fail(FailureInvariant)
	}
	return makeTransitionV2(document)
}

func makeTransitionV2(document transitionDocumentV2) (TransitionV2, error) {
	if validateTransitionDocumentV2(document) != nil {
		return TransitionV2{}, fail(FailureCanonical)
	}
	raw, err := marshalCanonicalV2(document)
	if err != nil {
		return TransitionV2{}, err
	}
	return makeTransitionFromCanonicalV2(document, raw), nil
}

func ParseCanonicalTransitionV2(raw []byte) (TransitionV2, error) {
	document, snapshot, err := parseCanonicalV2[transitionDocumentV2](raw)
	if err != nil || validateTransitionDocumentV2(document) != nil {
		return TransitionV2{}, fail(FailureCanonical)
	}
	return makeTransitionFromCanonicalV2(document, snapshot), nil
}

func makeTransitionFromCanonicalV2(document transitionDocumentV2, raw []byte) TransitionV2 {
	digest := ordinarySHA256V2(raw)
	return TransitionV2{document: document, raw: cloneBytesV2(raw), digest: digest, seal: sealV2(raw)}
}

func validateTransitionDocumentV2(value transitionDocumentV2) error {
	_, completedOK := parseTimeV2(value.CompletedAt)
	before := StateFieldsV2{
		StateNamespace: value.StateNamespace, Sequence: value.BeforeStateSequence,
		CurrentCheckpointSHA256:    value.BeforeCurrentCheckpointSHA256,
		PendingPrepareSHA256:       value.BeforePendingPrepareSHA256,
		PendingStateSHA256:         value.BeforePendingStateSHA256,
		PendingTransitionOperation: value.BeforePendingTransitionOperation,
	}
	after := StateFieldsV2{
		StateNamespace: value.StateNamespace, Sequence: value.AfterStateSequence,
		CurrentCheckpointSHA256:    value.AfterCurrentCheckpointSHA256,
		PendingPrepareSHA256:       value.AfterPendingPrepareSHA256,
		PendingStateSHA256:         value.AfterPendingStateSHA256,
		PendingTransitionOperation: value.AfterPendingTransitionOperation,
	}
	if value.Schema != TransitionSchemaV2 || !validIdentifierV2(value.PrincipalID) ||
		!validIdentifierV2(value.IdempotencyKey) || !validIdentifierV2(value.StateNamespace) ||
		(value.Operation != finalityanchorexactresultv2.OperationPrepare && value.Operation != finalityanchorexactresultv2.OperationFinalize) ||
		!validTransitionOperationV2(value.TransitionOperation) ||
		!validNonzeroDigestV2(value.MutationRequestSHA256) || !validNonzeroDigestV2(value.MutationResponseSHA256) ||
		!validNonzeroDigestV2(value.SignedReceiptSHA256) || !validArtifactTypeV2(value.ArtifactType) ||
		!validNonzeroDigestV2(value.ArtifactSHA256) || !validNonzeroDigestV2(value.BeforeStateSHA256) ||
		!validNonzeroDigestV2(value.AfterStateSHA256) || !validInteroperableCounterV2(value.AuthorizationGeneration) || !completedOK ||
		!validNonzeroDigestV2(value.BeforeCurrentCheckpointSHA256) || !validDigestV2(value.BeforePendingPrepareSHA256) ||
		!validDigestV2(value.BeforePendingStateSHA256) || !validNonzeroDigestV2(value.AfterCurrentCheckpointSHA256) ||
		!validDigestV2(value.AfterPendingPrepareSHA256) || !validDigestV2(value.AfterPendingStateSHA256) ||
		validateStateTransitionV2(value.Operation, value.TransitionOperation, before, after, value.ArtifactSHA256) != nil {
		return fail(FailureCanonical)
	}
	return nil
}

func (value TransitionV2) validateSealV2() error {
	if validateTransitionDocumentV2(value.document) != nil || len(value.raw) == 0 ||
		!constantStringV2(value.digest, ordinarySHA256V2(value.raw)) || !constantStringV2(value.seal, sealV2(value.raw)) {
		return fail(FailureInternal)
	}
	raw, err := marshalCanonicalV2(value.document)
	if err != nil || !bytes.Equal(raw, value.raw) {
		return fail(FailureInternal)
	}
	return nil
}

func (value TransitionV2) CanonicalCopyV2() ([]byte, error) {
	if err := value.validateSealV2(); err != nil {
		return nil, err
	}
	return cloneBytesV2(value.raw), nil
}

func (value TransitionV2) SHA256V2() (string, error) {
	if err := value.validateSealV2(); err != nil {
		return "", err
	}
	return value.digest, nil
}

func buildRecordV2(
	key KeyV2,
	before StateV2,
	after StateV2,
	transition TransitionV2,
	material resultMaterialBindingV2,
	claims finalityanchorsignedresultv2.ClaimsV2,
) (RecordV2, error) {
	keyFields, err := key.fieldsV2()
	if err != nil {
		return RecordV2{}, err
	}
	beforeRaw, err := before.CanonicalCopyV2()
	if err != nil {
		return RecordV2{}, err
	}
	afterRaw, err := after.CanonicalCopyV2()
	if err != nil {
		return RecordV2{}, err
	}
	transitionRaw, err := transition.CanonicalCopyV2()
	if err != nil {
		return RecordV2{}, err
	}
	beforeDigest, _ := before.SHA256V2()
	afterDigest, _ := after.SHA256V2()
	transitionDigest, _ := transition.SHA256V2()
	prepareDigest := zeroDigestV2
	prepareBase64 := ""
	if len(material.beforePrepareRaw) != 0 {
		prepareDigest = ordinarySHA256V2(material.beforePrepareRaw)
		prepareBase64 = encodeBase64V2(material.beforePrepareRaw)
	}
	document := recordDocumentV2{
		Schema: RecordSchemaV2, PrincipalID: keyFields.PrincipalID, IdempotencyKey: keyFields.IdempotencyKey,
		StateNamespace: claims.StateNamespace, Operation: claims.MutationOperation,
		TransitionOperation:   claims.TransitionOperation,
		MutationRequestSHA256: claims.MutationRequestSHA256, MutationRequestBase64: encodeBase64V2(material.requestRaw),
		MutationResponseSHA256: claims.MutationResponseSHA256, MutationResponseBase64: encodeBase64V2(material.responseRaw),
		SignedReceiptSHA256: claims.SignedReceiptSHA256, SignedReceiptBase64: encodeBase64V2(material.receiptRaw),
		ArtifactType: claims.ArtifactType, ArtifactSHA256: claims.ArtifactSHA256, ArtifactBase64: encodeBase64V2(material.artifactRaw),
		BeforeCheckpointSHA256: ordinarySHA256V2(material.beforeCheckpointRaw),
		BeforeCheckpointBase64: encodeBase64V2(material.beforeCheckpointRaw),
		BeforePrepareSHA256:    prepareDigest, BeforePrepareBase64: prepareBase64,
		BeforeStateSHA256: beforeDigest, BeforeStateBase64: encodeBase64V2(beforeRaw),
		AfterStateSHA256: afterDigest, AfterStateBase64: encodeBase64V2(afterRaw),
		TransitionSHA256: transitionDigest, TransitionBase64: encodeBase64V2(transitionRaw),
		AuthorizationGeneration: claims.AuthorizationGeneration, CompletedAt: claims.CompletedAt,
	}
	raw, err := marshalCanonicalV2(document)
	if err != nil {
		return RecordV2{}, err
	}
	return parseRecordSnapshotV2(document, raw)
}

func ParseCanonicalRecordV2(raw []byte) (RecordV2, error) {
	document, snapshot, err := parseCanonicalV2[recordDocumentV2](raw)
	if err != nil {
		return RecordV2{}, err
	}
	return parseRecordSnapshotV2(document, snapshot)
}

func parseRecordSnapshotV2(document recordDocumentV2, raw []byte) (RecordV2, error) {
	if validateRecordDocumentV2(document) != nil {
		return RecordV2{}, fail(FailureCanonical)
	}
	requestRaw, err := decodeStrictBase64V2(document.MutationRequestBase64, false)
	if err != nil {
		return RecordV2{}, err
	}
	responseRaw, err := decodeStrictBase64V2(document.MutationResponseBase64, false)
	if err != nil {
		return RecordV2{}, err
	}
	receiptRaw, err := decodeStrictBase64V2(document.SignedReceiptBase64, false)
	if err != nil {
		return RecordV2{}, err
	}
	artifactRaw, err := decodeStrictBase64V2(document.ArtifactBase64, false)
	if err != nil {
		return RecordV2{}, err
	}
	checkpointRaw, err := decodeStrictBase64V2(document.BeforeCheckpointBase64, false)
	if err != nil {
		return RecordV2{}, err
	}
	prepareRaw, err := decodeStrictBase64V2(document.BeforePrepareBase64, true)
	if err != nil {
		return RecordV2{}, err
	}
	beforeRaw, err := decodeStrictBase64V2(document.BeforeStateBase64, false)
	if err != nil {
		return RecordV2{}, err
	}
	afterRaw, err := decodeStrictBase64V2(document.AfterStateBase64, false)
	if err != nil {
		return RecordV2{}, err
	}
	transitionRaw, err := decodeStrictBase64V2(document.TransitionBase64, false)
	if err != nil {
		return RecordV2{}, err
	}
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(requestRaw)
	if err != nil {
		return RecordV2{}, fail(FailureCanonical)
	}
	response, err := finalityanchorexactresultv2.VerifyResponseAgainstRequest(requestRaw, responseRaw)
	if err != nil {
		return RecordV2{}, fail(FailureBinding)
	}
	receipt, err := finalityanchorsignedresultv2.ParseCanonicalSignedResultReceiptV2(receiptRaw)
	if err != nil {
		return RecordV2{}, fail(FailureCanonical)
	}
	before, err := ParseCanonicalStateV2(beforeRaw)
	if err != nil {
		return RecordV2{}, err
	}
	after, err := ParseCanonicalStateV2(afterRaw)
	if err != nil {
		return RecordV2{}, err
	}
	transition, err := ParseCanonicalTransitionV2(transitionRaw)
	if err != nil {
		return RecordV2{}, err
	}
	beforeFields, _ := before.FieldsV2()
	afterFields, _ := after.FieldsV2()
	requestDigest, _ := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if document.PrincipalID == "" || request.IdempotencyKey != document.IdempotencyKey || request.Operation != document.Operation ||
		request.StateNamespace != document.StateNamespace ||
		document.StateNamespace != beforeFields.StateNamespace || document.StateNamespace != afterFields.StateNamespace ||
		request.ExpectedStateSequence != beforeFields.Sequence ||
		!constantStringV2(request.ExpectedCheckpointSHA256, beforeFields.CurrentCheckpointSHA256) ||
		!constantStringV2(request.ExpectedPendingPrepareSHA256, beforeFields.PendingPrepareSHA256) ||
		!constantStringV2(document.MutationRequestSHA256, requestDigest) ||
		!constantStringV2(document.MutationResponseSHA256, ordinarySHA256V2(responseRaw)) ||
		!constantStringV2(document.SignedReceiptSHA256, ordinarySHA256V2(receiptRaw)) ||
		document.ArtifactType != response.ArtifactType || !constantStringV2(document.ArtifactSHA256, ordinarySHA256V2(artifactRaw)) ||
		!constantStringV2(document.ArtifactSHA256, response.ArtifactSHA256) ||
		!constantStringV2(document.BeforeCheckpointSHA256, ordinarySHA256V2(checkpointRaw)) ||
		!constantStringV2(document.BeforeCheckpointSHA256, beforeFields.CurrentCheckpointSHA256) ||
		!constantStringV2(document.BeforeStateSHA256, ordinarySHA256V2(beforeRaw)) ||
		!constantStringV2(document.AfterStateSHA256, ordinarySHA256V2(afterRaw)) ||
		!constantStringV2(document.TransitionSHA256, ordinarySHA256V2(transitionRaw)) ||
		receipt.StateNamespace != document.StateNamespace ||
		!constantStringV2(receipt.PrincipalBindingSHA256, request.PrincipalBindingSHA256) ||
		receipt.AuthorizationGeneration != document.AuthorizationGeneration ||
		receipt.MutationOperation != document.Operation || receipt.TransitionOperation != document.TransitionOperation ||
		receipt.MutationRequestSHA256 != document.MutationRequestSHA256 ||
		receipt.ArtifactType != document.ArtifactType || receipt.ArtifactSHA256 != document.ArtifactSHA256 ||
		receipt.CompletedAt != document.CompletedAt || receipt.BeforeStateSequence != beforeFields.Sequence ||
		receipt.AfterStateSequence != afterFields.Sequence ||
		receipt.BeforeCurrentCheckpointSHA256 != beforeFields.CurrentCheckpointSHA256 ||
		receipt.BeforePendingPrepareSHA256 != beforeFields.PendingPrepareSHA256 ||
		receipt.BeforePendingStateSHA256 != beforeFields.PendingStateSHA256 ||
		receipt.BeforePendingTransitionOperation != beforeFields.PendingTransitionOperation ||
		receipt.AfterCurrentCheckpointSHA256 != afterFields.CurrentCheckpointSHA256 ||
		receipt.AfterPendingPrepareSHA256 != afterFields.PendingPrepareSHA256 ||
		receipt.AfterPendingStateSHA256 != afterFields.PendingStateSHA256 ||
		receipt.AfterPendingTransitionOperation != afterFields.PendingTransitionOperation ||
		transition.document.PrincipalID != document.PrincipalID || transition.document.IdempotencyKey != document.IdempotencyKey ||
		transition.document.StateNamespace != document.StateNamespace || transition.document.Operation != document.Operation ||
		transition.document.TransitionOperation != document.TransitionOperation ||
		transition.document.MutationRequestSHA256 != document.MutationRequestSHA256 ||
		transition.document.MutationResponseSHA256 != document.MutationResponseSHA256 ||
		transition.document.SignedReceiptSHA256 != document.SignedReceiptSHA256 ||
		transition.document.ArtifactType != document.ArtifactType || transition.document.ArtifactSHA256 != document.ArtifactSHA256 ||
		transition.document.BeforeStateSHA256 != document.BeforeStateSHA256 || transition.document.AfterStateSHA256 != document.AfterStateSHA256 ||
		!transitionStateTupleMatchesV2(transition.document, beforeFields, afterFields) ||
		transition.document.AuthorizationGeneration != document.AuthorizationGeneration || transition.document.CompletedAt != document.CompletedAt ||
		validateStateTransitionV2(document.Operation, document.TransitionOperation, beforeFields, afterFields, document.ArtifactSHA256) != nil {
		return RecordV2{}, fail(FailureBinding)
	}
	decodedArtifact, err := decodeStrictBase64V2(response.ArtifactBase64, false)
	if err != nil || !bytes.Equal(decodedArtifact, artifactRaw) {
		return RecordV2{}, fail(FailureBinding)
	}
	if document.Operation == finalityanchorexactresultv2.OperationPrepare {
		if document.BeforePrepareSHA256 != zeroDigestV2 || len(prepareRaw) != 0 {
			return RecordV2{}, fail(FailureBinding)
		}
		evidence, evidenceErr := finalityanchorexactresultv2.ParseCanonicalPrepareEvidenceV2(request.Evidence)
		if evidenceErr != nil || evidence.PendingStateSHA256 != afterFields.PendingStateSHA256 ||
			evidence.TransitionOperation != afterFields.PendingTransitionOperation {
			return RecordV2{}, fail(FailureBinding)
		}
	} else if document.BeforePrepareSHA256 != beforeFields.PendingPrepareSHA256 ||
		!constantStringV2(document.BeforePrepareSHA256, ordinarySHA256V2(prepareRaw)) {
		return RecordV2{}, fail(FailureBinding)
	} else {
		evidence, evidenceErr := finalityanchorexactresultv2.ParseCanonicalFinalizeEvidenceV2(request.Evidence)
		prepare, prepareErr := finalityflooranchor.ParseCanonicalPrepareV1(prepareRaw)
		if evidenceErr != nil || prepareErr != nil ||
			evidence.PendingStateSHA256 != beforeFields.PendingStateSHA256 ||
			prepare.Operation != beforeFields.PendingTransitionOperation {
			return RecordV2{}, fail(FailureBinding)
		}
	}
	digest := ordinarySHA256V2(raw)
	return RecordV2{document: document, raw: cloneBytesV2(raw), digest: digest, seal: sealV2(raw)}, nil
}

func transitionStateTupleMatchesV2(document transitionDocumentV2, before, after StateFieldsV2) bool {
	return document.StateNamespace == before.StateNamespace && document.StateNamespace == after.StateNamespace &&
		document.BeforeStateSequence == before.Sequence &&
		document.BeforeCurrentCheckpointSHA256 == before.CurrentCheckpointSHA256 &&
		document.BeforePendingPrepareSHA256 == before.PendingPrepareSHA256 &&
		document.BeforePendingStateSHA256 == before.PendingStateSHA256 &&
		document.BeforePendingTransitionOperation == before.PendingTransitionOperation &&
		document.AfterStateSequence == after.Sequence &&
		document.AfterCurrentCheckpointSHA256 == after.CurrentCheckpointSHA256 &&
		document.AfterPendingPrepareSHA256 == after.PendingPrepareSHA256 &&
		document.AfterPendingStateSHA256 == after.PendingStateSHA256 &&
		document.AfterPendingTransitionOperation == after.PendingTransitionOperation
}

func validateRecordDocumentV2(value recordDocumentV2) error {
	_, completedOK := parseTimeV2(value.CompletedAt)
	if value.Schema != RecordSchemaV2 || !validIdentifierV2(value.PrincipalID) || !validIdentifierV2(value.IdempotencyKey) ||
		!validIdentifierV2(value.StateNamespace) ||
		(value.Operation != finalityanchorexactresultv2.OperationPrepare && value.Operation != finalityanchorexactresultv2.OperationFinalize) ||
		!validTransitionOperationV2(value.TransitionOperation) ||
		!validNonzeroDigestV2(value.MutationRequestSHA256) || !validNonzeroDigestV2(value.MutationResponseSHA256) ||
		!validNonzeroDigestV2(value.SignedReceiptSHA256) || !validArtifactTypeV2(value.ArtifactType) ||
		!validNonzeroDigestV2(value.ArtifactSHA256) || !validNonzeroDigestV2(value.BeforeCheckpointSHA256) ||
		!validDigestV2(value.BeforePrepareSHA256) || !validNonzeroDigestV2(value.BeforeStateSHA256) ||
		!validNonzeroDigestV2(value.AfterStateSHA256) || !validNonzeroDigestV2(value.TransitionSHA256) ||
		!validInteroperableCounterV2(value.AuthorizationGeneration) || !completedOK {
		return fail(FailureCanonical)
	}
	return nil
}

func (value RecordV2) validateSealV2() error {
	if validateRecordDocumentV2(value.document) != nil || len(value.raw) == 0 ||
		!constantStringV2(value.digest, ordinarySHA256V2(value.raw)) || !constantStringV2(value.seal, sealV2(value.raw)) {
		return fail(FailureInternal)
	}
	parsed, err := ParseCanonicalRecordV2(value.raw)
	if err != nil || parsed.document != value.document {
		return fail(FailureInternal)
	}
	return nil
}

func (value RecordV2) CanonicalCopyV2() ([]byte, error) {
	if err := value.validateSealV2(); err != nil {
		return nil, err
	}
	return cloneBytesV2(value.raw), nil
}

func (value RecordV2) SHA256V2() (string, error) {
	if err := value.validateSealV2(); err != nil {
		return "", err
	}
	return value.digest, nil
}

func (value RecordV2) KeyV2() (KeyV2, error) {
	if err := value.validateSealV2(); err != nil {
		return KeyV2{}, err
	}
	return NewKeyV2(KeyFieldsV2{PrincipalID: value.document.PrincipalID, IdempotencyKey: value.document.IdempotencyKey})
}

func (value RecordV2) OperationV2() (string, error) {
	if err := value.validateSealV2(); err != nil {
		return "", err
	}
	return value.document.Operation, nil
}

func (value RecordV2) RequestSHA256V2() (string, error) {
	if err := value.validateSealV2(); err != nil {
		return "", err
	}
	return value.document.MutationRequestSHA256, nil
}

// VerificationInputsV2 returns a sealed view over the exact immutable bytes
// retained by this Record. It deliberately does not expose record JSON scalar
// fields or backing slices for a caller to reinterpret as verifier authority.
func (value RecordV2) VerificationInputsV2() (VerificationInputsV2, error) {
	if err := value.validateSealV2(); err != nil {
		return VerificationInputsV2{}, err
	}
	raw, err := value.CanonicalCopyV2()
	if err != nil {
		return VerificationInputsV2{}, err
	}
	binding := &verificationInputsBindingV2{record: value, seal: sealV2(raw)}
	return VerificationInputsV2{binding: binding}, nil
}

func (value VerificationInputsV2) exactMaterialV2() (resultMaterialBindingV2, error) {
	if value.binding == nil {
		return resultMaterialBindingV2{}, fail(FailureInternal)
	}
	raw, err := value.binding.record.CanonicalCopyV2()
	if err != nil || !constantStringV2(value.binding.seal, sealV2(raw)) {
		return resultMaterialBindingV2{}, fail(FailureInternal)
	}
	material, err := value.binding.record.exactMaterialV2()
	if err != nil {
		return resultMaterialBindingV2{}, fail(FailureInternal)
	}
	return material, nil
}

func (value VerificationInputsV2) CanonicalRequestCopyV2() ([]byte, error) {
	material, err := value.exactMaterialV2()
	return cloneBytesV2(material.requestRaw), err
}

func (value VerificationInputsV2) CanonicalResponseCopyV2() ([]byte, error) {
	material, err := value.exactMaterialV2()
	return cloneBytesV2(material.responseRaw), err
}

func (value VerificationInputsV2) SignedReceiptCopyV2() ([]byte, error) {
	material, err := value.exactMaterialV2()
	return cloneBytesV2(material.receiptRaw), err
}

func (value VerificationInputsV2) ArtifactCopyV2() ([]byte, error) {
	material, err := value.exactMaterialV2()
	return cloneBytesV2(material.artifactRaw), err
}

func (value VerificationInputsV2) BeforeCheckpointCopyV2() ([]byte, error) {
	material, err := value.exactMaterialV2()
	return cloneBytesV2(material.beforeCheckpointRaw), err
}

func (value VerificationInputsV2) BeforePrepareCopyV2() ([]byte, error) {
	material, err := value.exactMaterialV2()
	return cloneBytesV2(material.beforePrepareRaw), err
}

func (value VerificationInputsV2) stateCopiesV2() (StateV2, StateV2, error) {
	if value.binding == nil {
		return StateV2{}, StateV2{}, fail(FailureInternal)
	}
	raw, err := value.binding.record.CanonicalCopyV2()
	if err != nil || !constantStringV2(value.binding.seal, sealV2(raw)) {
		return StateV2{}, StateV2{}, fail(FailureInternal)
	}
	return value.binding.record.statesV2()
}

// BeforeStateCopyV2 returns the exact canonical state bytes sealed into the
// Record. The returned slice never aliases Record storage.
func (value VerificationInputsV2) BeforeStateCopyV2() ([]byte, error) {
	before, _, err := value.stateCopiesV2()
	if err != nil {
		return nil, err
	}
	return before.CanonicalCopyV2()
}

// AfterStateCopyV2 returns the exact canonical state bytes sealed into the
// Record. The returned slice never aliases Record storage.
func (value VerificationInputsV2) AfterStateCopyV2() ([]byte, error) {
	_, after, err := value.stateCopiesV2()
	if err != nil {
		return nil, err
	}
	return after.CanonicalCopyV2()
}

func (value RecordV2) exactMaterialV2() (resultMaterialBindingV2, error) {
	if err := value.validateSealV2(); err != nil {
		return resultMaterialBindingV2{}, err
	}
	requestRaw, _ := decodeStrictBase64V2(value.document.MutationRequestBase64, false)
	responseRaw, _ := decodeStrictBase64V2(value.document.MutationResponseBase64, false)
	receiptRaw, _ := decodeStrictBase64V2(value.document.SignedReceiptBase64, false)
	artifactRaw, _ := decodeStrictBase64V2(value.document.ArtifactBase64, false)
	checkpointRaw, _ := decodeStrictBase64V2(value.document.BeforeCheckpointBase64, false)
	prepareRaw, _ := decodeStrictBase64V2(value.document.BeforePrepareBase64, true)
	return resultMaterialBindingV2{
		requestRaw: requestRaw, responseRaw: responseRaw, receiptRaw: receiptRaw, artifactRaw: artifactRaw,
		beforeCheckpointRaw: checkpointRaw, beforePrepareRaw: prepareRaw,
	}, nil
}

func (value RecordV2) statesV2() (StateV2, StateV2, error) {
	if err := value.validateSealV2(); err != nil {
		return StateV2{}, StateV2{}, err
	}
	beforeRaw, _ := decodeStrictBase64V2(value.document.BeforeStateBase64, false)
	afterRaw, _ := decodeStrictBase64V2(value.document.AfterStateBase64, false)
	before, err := ParseCanonicalStateV2(beforeRaw)
	if err != nil {
		return StateV2{}, StateV2{}, err
	}
	after, err := ParseCanonicalStateV2(afterRaw)
	if err != nil {
		return StateV2{}, StateV2{}, err
	}
	return before, after, nil
}

func (value RecordV2) ResponseCopyV2() ([]byte, error) {
	material, err := value.exactMaterialV2()
	return cloneBytesV2(material.responseRaw), err
}

func (value RecordV2) SignedReceiptCopyV2() ([]byte, error) {
	material, err := value.exactMaterialV2()
	return cloneBytesV2(material.receiptRaw), err
}

func (value RecordV2) ArtifactCopyV2() ([]byte, error) {
	material, err := value.exactMaterialV2()
	return cloneBytesV2(material.artifactRaw), err
}

func TombstoneFromRecordV2(record RecordV2) (TombstoneV2, error) {
	if err := record.validateSealV2(); err != nil {
		return TombstoneV2{}, err
	}
	material, err := record.exactMaterialV2()
	if err != nil {
		return TombstoneV2{}, err
	}
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(material.requestRaw)
	if err != nil {
		return TombstoneV2{}, fail(FailureInvariant)
	}
	document := tombstoneDocumentV2{
		Schema: TombstoneSchemaV2, PrincipalID: record.document.PrincipalID, IdempotencyKey: record.document.IdempotencyKey,
		StateNamespace: record.document.StateNamespace, PrincipalBindingSHA256: request.PrincipalBindingSHA256,
		Operation: record.document.Operation, TransitionOperation: record.document.TransitionOperation,
		MutationRequestSHA256:  record.document.MutationRequestSHA256,
		MutationResponseSHA256: record.document.MutationResponseSHA256,
		SignedReceiptSHA256:    record.document.SignedReceiptSHA256, ArtifactType: record.document.ArtifactType,
		ArtifactSHA256: record.document.ArtifactSHA256, BeforeStateSHA256: record.document.BeforeStateSHA256,
		AfterStateSHA256: record.document.AfterStateSHA256, TransitionSHA256: record.document.TransitionSHA256,
		AuthorizationGeneration: record.document.AuthorizationGeneration, CompletedAt: record.document.CompletedAt,
	}
	return makeTombstoneV2(document)
}

func makeTombstoneV2(document tombstoneDocumentV2) (TombstoneV2, error) {
	if validateTombstoneDocumentV2(document) != nil {
		return TombstoneV2{}, fail(FailureCanonical)
	}
	raw, err := marshalCanonicalV2(document)
	if err != nil {
		return TombstoneV2{}, err
	}
	digest := ordinarySHA256V2(raw)
	return TombstoneV2{document: document, raw: raw, digest: digest, seal: sealV2(raw)}, nil
}

func ParseCanonicalTombstoneV2(raw []byte) (TombstoneV2, error) {
	document, snapshot, err := parseCanonicalV2[tombstoneDocumentV2](raw)
	if err != nil || validateTombstoneDocumentV2(document) != nil {
		return TombstoneV2{}, fail(FailureCanonical)
	}
	digest := ordinarySHA256V2(snapshot)
	return TombstoneV2{document: document, raw: snapshot, digest: digest, seal: sealV2(snapshot)}, nil
}

func validateTombstoneDocumentV2(value tombstoneDocumentV2) error {
	_, completedOK := parseTimeV2(value.CompletedAt)
	if value.Schema != TombstoneSchemaV2 || !validIdentifierV2(value.PrincipalID) ||
		!validIdentifierV2(value.IdempotencyKey) || !validIdentifierV2(value.StateNamespace) ||
		!validNonzeroDigestV2(value.PrincipalBindingSHA256) ||
		(value.Operation != finalityanchorexactresultv2.OperationPrepare && value.Operation != finalityanchorexactresultv2.OperationFinalize) ||
		!validTransitionOperationV2(value.TransitionOperation) ||
		!validNonzeroDigestV2(value.MutationRequestSHA256) || !validNonzeroDigestV2(value.MutationResponseSHA256) ||
		!validNonzeroDigestV2(value.SignedReceiptSHA256) || !validArtifactTypeV2(value.ArtifactType) ||
		!validNonzeroDigestV2(value.ArtifactSHA256) || !validNonzeroDigestV2(value.BeforeStateSHA256) ||
		!validNonzeroDigestV2(value.AfterStateSHA256) || !validNonzeroDigestV2(value.TransitionSHA256) ||
		!validInteroperableCounterV2(value.AuthorizationGeneration) || !completedOK {
		return fail(FailureCanonical)
	}
	return nil
}

func (value TombstoneV2) validateSealV2() error {
	if validateTombstoneDocumentV2(value.document) != nil || len(value.raw) == 0 ||
		!constantStringV2(value.digest, ordinarySHA256V2(value.raw)) || !constantStringV2(value.seal, sealV2(value.raw)) {
		return fail(FailureInternal)
	}
	return nil
}

func (value TombstoneV2) CanonicalCopyV2() ([]byte, error) {
	if err := value.validateSealV2(); err != nil {
		return nil, err
	}
	return cloneBytesV2(value.raw), nil
}

func (value TombstoneV2) SHA256V2() (string, error) {
	if err := value.validateSealV2(); err != nil {
		return "", err
	}
	return value.digest, nil
}

func validateStateTransitionV2(operation, transitionOperation string, before, after StateFieldsV2, artifactSHA256 string) error {
	if before.StateNamespace != after.StateNamespace || !validInteroperableCounterV2(before.Sequence) ||
		before.Sequence >= math.MaxInt64 || !validInteroperableCounterV2(after.Sequence) ||
		after.Sequence != before.Sequence+1 || !validNonzeroDigestV2(artifactSHA256) ||
		!validTransitionOperationV2(transitionOperation) {
		return fail(FailureInvariant)
	}
	switch operation {
	case finalityanchorexactresultv2.OperationPrepare:
		if before.PendingPrepareSHA256 != zeroDigestV2 || before.PendingStateSHA256 != zeroDigestV2 ||
			before.PendingTransitionOperation != "" ||
			after.CurrentCheckpointSHA256 != before.CurrentCheckpointSHA256 ||
			after.PendingPrepareSHA256 != artifactSHA256 || !validNonzeroDigestV2(after.PendingStateSHA256) ||
			after.PendingTransitionOperation != transitionOperation {
			return fail(FailureInvariant)
		}
	case finalityanchorexactresultv2.OperationFinalize:
		if before.PendingPrepareSHA256 == zeroDigestV2 || before.PendingStateSHA256 == zeroDigestV2 ||
			before.PendingTransitionOperation != transitionOperation || after.PendingPrepareSHA256 != zeroDigestV2 ||
			after.PendingStateSHA256 != zeroDigestV2 || after.PendingTransitionOperation != "" ||
			after.CurrentCheckpointSHA256 != artifactSHA256 {
			return fail(FailureInvariant)
		}
	default:
		return fail(FailureInvariant)
	}
	return nil
}

func validArtifactTypeV2(value string) bool {
	return value == finalityflooranchor.PrepareSchemaV1 || value == finalityflooranchor.CheckpointSchemaV1
}
