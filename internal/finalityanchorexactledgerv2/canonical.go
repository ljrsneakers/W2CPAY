package finalityanchorexactledgerv2

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"regexp"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorsignedresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
)

var identifierV2 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
var digestV2 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var zeroDigestV2 = string(bytes.Repeat([]byte{'0'}, sha256.Size*2))
var strictBase64URLV2 = base64.RawURLEncoding.Strict()

func NewKeyV2(fields KeyFieldsV2) (KeyV2, error) {
	if !validIdentifierV2(fields.PrincipalID) || !validIdentifierV2(fields.IdempotencyKey) {
		return KeyV2{}, fail(FailureCanonical)
	}
	binding := &keyBindingV2{principalID: fields.PrincipalID, idempotencyKey: fields.IdempotencyKey}
	binding.seal = sealV2([]byte(binding.principalID), []byte(binding.idempotencyKey))
	return KeyV2{binding: binding}, nil
}

func (value KeyV2) fieldsV2() (KeyFieldsV2, error) {
	if value.binding == nil || !validIdentifierV2(value.binding.principalID) ||
		!validIdentifierV2(value.binding.idempotencyKey) ||
		!constantStringV2(value.binding.seal, sealV2([]byte(value.binding.principalID), []byte(value.binding.idempotencyKey))) {
		return KeyFieldsV2{}, fail(FailureInternal)
	}
	return KeyFieldsV2{PrincipalID: value.binding.principalID, IdempotencyKey: value.binding.idempotencyKey}, nil
}

func (value KeyV2) FieldsV2() (KeyFieldsV2, error) { return value.fieldsV2() }

func NewStateV2(fields StateFieldsV2) (StateV2, error) {
	document := stateDocumentV2{
		Schema: StateSchemaV2, StateNamespace: fields.StateNamespace, Sequence: fields.Sequence,
		CurrentCheckpointSHA256: fields.CurrentCheckpointSHA256, PendingPrepareSHA256: fields.PendingPrepareSHA256,
		PendingStateSHA256:         fields.PendingStateSHA256,
		PendingTransitionOperation: fields.PendingTransitionOperation,
	}
	return makeStateV2(document)
}

func ParseCanonicalStateV2(raw []byte) (StateV2, error) {
	document, snapshot, err := parseCanonicalV2[stateDocumentV2](raw)
	if err != nil {
		return StateV2{}, err
	}
	return makeStateFromCanonicalV2(document, snapshot)
}

func makeStateV2(document stateDocumentV2) (StateV2, error) {
	if validateStateDocumentV2(document) != nil {
		return StateV2{}, fail(FailureCanonical)
	}
	raw, err := marshalCanonicalV2(document)
	if err != nil {
		return StateV2{}, err
	}
	return makeStateFromCanonicalV2(document, raw)
}

func makeStateFromCanonicalV2(document stateDocumentV2, raw []byte) (StateV2, error) {
	if validateStateDocumentV2(document) != nil {
		return StateV2{}, fail(FailureCanonical)
	}
	digest := ordinarySHA256V2(raw)
	return StateV2{document: document, raw: cloneBytesV2(raw), digest: digest, seal: sealV2(raw)}, nil
}

func validateStateDocumentV2(value stateDocumentV2) error {
	if value.Schema != StateSchemaV2 || !validIdentifierV2(value.StateNamespace) || !validInteroperableCounterV2(value.Sequence) ||
		!validNonzeroDigestV2(value.CurrentCheckpointSHA256) ||
		!validDigestV2(value.PendingPrepareSHA256) || !validDigestV2(value.PendingStateSHA256) {
		return fail(FailureCanonical)
	}
	if value.PendingPrepareSHA256 == zeroDigestV2 {
		if value.PendingStateSHA256 != zeroDigestV2 || value.PendingTransitionOperation != "" {
			return fail(FailureCanonical)
		}
	} else if !validNonzeroDigestV2(value.PendingStateSHA256) || !validTransitionOperationV2(value.PendingTransitionOperation) {
		return fail(FailureCanonical)
	}
	return nil
}

func (value StateV2) validateSealV2() error {
	if validateStateDocumentV2(value.document) != nil || len(value.raw) == 0 ||
		!constantStringV2(value.digest, ordinarySHA256V2(value.raw)) ||
		!constantStringV2(value.seal, sealV2(value.raw)) {
		return fail(FailureInternal)
	}
	raw, err := marshalCanonicalV2(value.document)
	if err != nil || !bytes.Equal(raw, value.raw) {
		return fail(FailureInternal)
	}
	return nil
}

func (value StateV2) FieldsV2() (StateFieldsV2, error) {
	if err := value.validateSealV2(); err != nil {
		return StateFieldsV2{}, err
	}
	return StateFieldsV2{
		StateNamespace: value.document.StateNamespace, Sequence: value.document.Sequence,
		CurrentCheckpointSHA256:    value.document.CurrentCheckpointSHA256,
		PendingPrepareSHA256:       value.document.PendingPrepareSHA256,
		PendingStateSHA256:         value.document.PendingStateSHA256,
		PendingTransitionOperation: value.document.PendingTransitionOperation,
	}, nil
}

func (value StateV2) CanonicalCopyV2() ([]byte, error) {
	if err := value.validateSealV2(); err != nil {
		return nil, err
	}
	return cloneBytesV2(value.raw), nil
}

func (value StateV2) SHA256V2() (string, error) {
	if err := value.validateSealV2(); err != nil {
		return "", err
	}
	return value.digest, nil
}

func NewProtectedVerificationV2(fields ProtectedVerificationFieldsV2) (ProtectedVerificationV2, error) {
	trustRaw := cloneBytesV2(fields.TrustRaw)
	if !validIdentifierV2(fields.PrincipalID) || !validIdentifierV2(fields.AuthorizedStateNamespace) ||
		!validNonzeroDigestV2(fields.AuthorizedPrincipalBindingSHA256) ||
		!validInteroperableCounterV2(fields.CurrentAuthorizationGeneration) ||
		!validInteroperableCounterV2(fields.MinimumAnchorTrustSequence) ||
		!validInteroperableCounterV2(fields.MinimumStateSequence) ||
		len(trustRaw) == 0 || len(trustRaw) > MaximumDocumentV2 ||
		!validNonzeroDigestV2(fields.TrustPin) || !constantStringV2(ordinarySHA256V2(trustRaw), fields.TrustPin) {
		return ProtectedVerificationV2{}, fail(FailureCanonical)
	}
	if _, err := finalityflooranchor.ParseCanonicalTrustV1(trustRaw); err != nil {
		return ProtectedVerificationV2{}, fail(FailureVerification)
	}
	fields.TrustRaw = nil
	binding := &protectedVerificationBindingV2{fields: fields, trustRaw: trustRaw}
	binding.seal = sealV2(mustJSONV2(fields), trustRaw)
	return ProtectedVerificationV2{binding: binding}, nil
}

func NewAuthenticatedCallV2(fields AuthenticatedCallFieldsV2) (AuthenticatedCallV2, error) {
	if !validIdentifierV2(fields.PrincipalID) {
		return AuthenticatedCallV2{}, fail(FailureCanonical)
	}
	binding := &authenticatedCallBindingV2{fields: fields}
	binding.seal = sealV2(mustJSONV2(fields))
	return AuthenticatedCallV2{binding: binding}, nil
}

func (value AuthenticatedCallV2) snapshotV2() (AuthenticatedCallFieldsV2, error) {
	if value.binding == nil || !constantStringV2(value.binding.seal, sealV2(mustJSONV2(value.binding.fields))) {
		return AuthenticatedCallFieldsV2{}, fail(FailureInternal)
	}
	return value.binding.fields, nil
}

// FieldsV2 returns a validated value copy for Store implementations that must
// bind an authenticated call to a protected, single-principal backend. It does
// not expose the seal or any mutable backing state.
func (value AuthenticatedCallV2) FieldsV2() (AuthenticatedCallFieldsV2, error) {
	return value.snapshotV2()
}

func makeSigningContextV2(startedAt time.Time) (SigningContextV2, error) {
	startedAt = startedAt.UTC().Truncate(time.Microsecond)
	if startedAt.IsZero() {
		return SigningContextV2{}, fail(FailureInvariant)
	}
	binding := &signingContextBindingV2{startedAt: startedAt}
	binding.seal = sealV2([]byte(startedAt.Format("2006-01-02T15:04:05.000000Z")))
	return SigningContextV2{binding: binding}, nil
}

func (value SigningContextV2) StartedAtV2() (time.Time, error) {
	if value.binding == nil {
		return time.Time{}, fail(FailureInternal)
	}
	expected := sealV2([]byte(value.binding.startedAt.Format("2006-01-02T15:04:05.000000Z")))
	if value.binding.startedAt.IsZero() || !constantStringV2(value.binding.seal, expected) {
		return time.Time{}, fail(FailureInternal)
	}
	return value.binding.startedAt, nil
}

func (value ProtectedVerificationV2) snapshotV2() (ProtectedVerificationFieldsV2, []byte, error) {
	if value.binding == nil || !constantStringV2(value.binding.seal, sealV2(mustJSONV2(value.binding.fields), value.binding.trustRaw)) {
		return ProtectedVerificationFieldsV2{}, nil, fail(FailureInternal)
	}
	fields := value.binding.fields
	fields.TrustRaw = nil
	return fields, cloneBytesV2(value.binding.trustRaw), nil
}

func NewResultMaterialV2(fields ResultMaterialFieldsV2) (ResultMaterialV2, error) {
	requestRaw := cloneBytesV2(fields.CanonicalRequestRaw)
	responseRaw := cloneBytesV2(fields.CanonicalResponseRaw)
	receiptRaw := cloneBytesV2(fields.SignedReceiptRaw)
	artifactRaw := cloneBytesV2(fields.ArtifactRaw)
	checkpointRaw := cloneBytesV2(fields.BeforeCheckpointRaw)
	prepareRaw := cloneBytesV2(fields.BeforePrepareRaw)
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(requestRaw)
	if err != nil {
		return ResultMaterialV2{}, fail(FailureCanonical)
	}
	response, err := finalityanchorexactresultv2.VerifyResponseAgainstRequest(requestRaw, responseRaw)
	if err != nil {
		return ResultMaterialV2{}, fail(FailureBinding)
	}
	receipt, err := finalityanchorsignedresultv2.ParseCanonicalSignedResultReceiptV2(receiptRaw)
	if err != nil {
		return ResultMaterialV2{}, fail(FailureCanonical)
	}
	decodedArtifact, err := decodeStrictBase64V2(response.ArtifactBase64, false)
	if err != nil || !bytes.Equal(decodedArtifact, artifactRaw) ||
		!constantStringV2(response.ArtifactSHA256, ordinarySHA256V2(artifactRaw)) ||
		receipt.RequestID != request.RequestID || receipt.IdempotencyKey != request.IdempotencyKey ||
		receipt.MutationOperation != request.Operation || receipt.ArtifactType != response.ArtifactType ||
		!constantStringV2(receipt.ArtifactSHA256, response.ArtifactSHA256) {
		return ResultMaterialV2{}, fail(FailureBinding)
	}
	if len(checkpointRaw) == 0 || len(checkpointRaw) > MaximumDocumentV2 ||
		!constantStringV2(ordinarySHA256V2(checkpointRaw), request.ExpectedCheckpointSHA256) {
		return ResultMaterialV2{}, fail(FailureBinding)
	}
	if request.Operation == finalityanchorexactresultv2.OperationPrepare {
		if len(prepareRaw) != 0 {
			return ResultMaterialV2{}, fail(FailureBinding)
		}
	} else if request.Operation == finalityanchorexactresultv2.OperationFinalize {
		if len(prepareRaw) == 0 || len(prepareRaw) > MaximumDocumentV2 {
			return ResultMaterialV2{}, fail(FailureBinding)
		}
	} else {
		return ResultMaterialV2{}, fail(FailureCanonical)
	}
	binding := &resultMaterialBindingV2{
		requestRaw: requestRaw, responseRaw: responseRaw, receiptRaw: receiptRaw, artifactRaw: artifactRaw,
		beforeCheckpointRaw: checkpointRaw, beforePrepareRaw: prepareRaw,
	}
	binding.seal = sealV2(requestRaw, responseRaw, receiptRaw, artifactRaw, checkpointRaw, prepareRaw)
	return ResultMaterialV2{binding: binding}, nil
}

func (value ResultMaterialV2) snapshotV2() (resultMaterialBindingV2, error) {
	if value.binding == nil || !constantStringV2(value.binding.seal, sealV2(
		value.binding.requestRaw, value.binding.responseRaw, value.binding.receiptRaw,
		value.binding.artifactRaw, value.binding.beforeCheckpointRaw, value.binding.beforePrepareRaw,
	)) {
		return resultMaterialBindingV2{}, fail(FailureInternal)
	}
	return resultMaterialBindingV2{
		requestRaw: cloneBytesV2(value.binding.requestRaw), responseRaw: cloneBytesV2(value.binding.responseRaw),
		receiptRaw: cloneBytesV2(value.binding.receiptRaw), artifactRaw: cloneBytesV2(value.binding.artifactRaw),
		beforeCheckpointRaw: cloneBytesV2(value.binding.beforeCheckpointRaw), beforePrepareRaw: cloneBytesV2(value.binding.beforePrepareRaw),
		seal: value.binding.seal,
	}, nil
}

func MissingSlotV2() SlotV2 { return SlotV2{kind: SlotMissingV2} }

func RecordSlotV2(record RecordV2) (SlotV2, error) {
	if err := record.validateSealV2(); err != nil {
		return SlotV2{}, err
	}
	return SlotV2{kind: SlotRecordV2, record: record}, nil
}

func TombstoneSlotV2(tombstone TombstoneV2) (SlotV2, error) {
	if err := tombstone.validateSealV2(); err != nil {
		return SlotV2{}, err
	}
	return SlotV2{kind: SlotTombstoneV2, tombstone: tombstone}, nil
}

func (value SlotV2) KindV2() SlotKindV2 { return value.kind }

func (value SlotV2) RecordV2() (RecordV2, error) {
	if value.kind != SlotRecordV2 || value.record.validateSealV2() != nil {
		return RecordV2{}, fail(FailureInvariant)
	}
	return value.record, nil
}

func (value SlotV2) TombstoneV2() (TombstoneV2, error) {
	if value.kind != SlotTombstoneV2 || value.tombstone.validateSealV2() != nil {
		return TombstoneV2{}, fail(FailureInvariant)
	}
	return value.tombstone, nil
}

func newOutcomeV2(kind OutcomeKindV2, record RecordV2, tombstone TombstoneV2) ResolveOutcomeV2 {
	recordDigest := ""
	tombstoneDigest := ""
	if kind == OutcomeAppliedV2 || kind == OutcomeReplayV2 {
		recordDigest, _ = record.SHA256V2()
	}
	if kind == OutcomeGoneV2 {
		tombstoneDigest, _ = tombstone.SHA256V2()
	}
	return ResolveOutcomeV2{kind: kind, record: record, tombstone: tombstone, seal: sealV2([]byte(kind), []byte(recordDigest), []byte(tombstoneDigest))}
}

func (value ResolveOutcomeV2) KindV2() OutcomeKindV2 { return value.kind }

func (value ResolveOutcomeV2) RecordV2() (RecordV2, error) {
	if value.kind != OutcomeAppliedV2 && value.kind != OutcomeReplayV2 {
		return RecordV2{}, fail(FailureInvariant)
	}
	digest, err := value.record.SHA256V2()
	if err != nil || !constantStringV2(value.seal, sealV2([]byte(value.kind), []byte(digest), nil)) {
		return RecordV2{}, fail(FailureInternal)
	}
	return value.record, nil
}

func (value ResolveOutcomeV2) TombstoneV2() (TombstoneV2, error) {
	if value.kind != OutcomeGoneV2 {
		return TombstoneV2{}, fail(FailureInvariant)
	}
	digest, err := value.tombstone.SHA256V2()
	if err != nil || !constantStringV2(value.seal, sealV2([]byte(value.kind), nil, []byte(digest))) {
		return TombstoneV2{}, fail(FailureInternal)
	}
	return value.tombstone, nil
}

func parseCanonicalV2[T any](raw []byte) (T, []byte, error) {
	var value T
	snapshot := cloneBytesV2(raw)
	if len(snapshot) == 0 || len(snapshot) > MaximumDocumentV2 {
		return value, nil, fail(FailureCanonical)
	}
	decoder := json.NewDecoder(bytes.NewReader(snapshot))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil {
		return value, nil, fail(FailureCanonical)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return value, nil, fail(FailureCanonical)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(canonical, snapshot) {
		return value, nil, fail(FailureCanonical)
	}
	return value, snapshot, nil
}

func marshalCanonicalV2[T any](value T) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > MaximumDocumentV2 {
		return nil, fail(FailureCanonical)
	}
	return raw, nil
}

func decodeStrictBase64V2(value string, allowEmpty bool) ([]byte, error) {
	if value == "" {
		if allowEmpty {
			return []byte{}, nil
		}
		return nil, fail(FailureCanonical)
	}
	if len(value) > MaximumDocumentV2*2 {
		return nil, fail(FailureCanonical)
	}
	raw, err := strictBase64URLV2.DecodeString(value)
	if err != nil || len(raw) == 0 || len(raw) > MaximumDocumentV2 || strictBase64URLV2.EncodeToString(raw) != value {
		return nil, fail(FailureCanonical)
	}
	return raw, nil
}

func encodeBase64V2(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

func validIdentifierV2(value string) bool           { return identifierV2.MatchString(value) }
func validDigestV2(value string) bool               { return digestV2.MatchString(value) }
func validNonzeroDigestV2(value string) bool        { return validDigestV2(value) && value != zeroDigestV2 }
func validInteroperableCounterV2(value uint64) bool { return value > 0 && value <= math.MaxInt64 }

func validTransitionOperationV2(value string) bool {
	switch value {
	case "commit-bundle", "commit-rotation", "commit-revocation", "commit-recovery":
		return true
	default:
		return false
	}
}

func parseTimeV2(value string) (time.Time, bool) {
	parsed, err := time.Parse("2006-01-02T15:04:05.000000Z", value)
	return parsed, err == nil && parsed.Format("2006-01-02T15:04:05.000000Z") == value
}

func ordinarySHA256V2(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func constantStringV2(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func sealV2(parts ...[]byte) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("W2CPAY_FINALITY_ANCHOR_EXACT_LEDGER_V2"))
	for _, part := range parts {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		_, _ = hash.Write(length[:])
		_, _ = hash.Write(part)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func cloneBytesV2(raw []byte) []byte { return append([]byte(nil), raw...) }

func mustJSONV2(value any) []byte {
	raw, _ := json.Marshal(value)
	return raw
}
