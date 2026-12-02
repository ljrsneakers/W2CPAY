package finalityanchorwitnessworkflowauthorityv2

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"time"
)

var identifierPatternV2 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
var digestPatternV2 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func NewEffectPayloadV2(fields EffectPayloadFieldsV2) (EffectPayloadV2, error) {
	if !validPayloadFieldsV2(fields) {
		return EffectPayloadV2{}, ErrPayloadInvariantV2
	}
	raw, err := json.Marshal(fields)
	if err != nil || len(raw) > MaximumPayloadV2 {
		return EffectPayloadV2{}, ErrPayloadInvariantV2
	}
	return EffectPayloadV2{binding: &payloadBindingV2{
		fields: fields,
		raw:    append([]byte(nil), raw...),
		sha:    digestV2(raw),
	}}, nil
}

func ParseCanonicalEffectPayloadV2(raw []byte) (EffectPayloadV2, error) {
	if len(raw) == 0 || len(raw) > MaximumPayloadV2 {
		return EffectPayloadV2{}, ErrPayloadInvariantV2
	}
	var fields EffectPayloadFieldsV2
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&fields) != nil {
		return EffectPayloadV2{}, ErrPayloadInvariantV2
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return EffectPayloadV2{}, ErrPayloadInvariantV2
	}
	value, err := NewEffectPayloadV2(fields)
	if err != nil || !bytes.Equal(value.binding.raw, raw) {
		return EffectPayloadV2{}, ErrPayloadInvariantV2
	}
	return value, nil
}

func (value EffectPayloadV2) snapshotV2() (EffectPayloadFieldsV2, []byte, string, error) {
	if value.binding == nil || len(value.binding.raw) == 0 || len(value.binding.raw) > MaximumPayloadV2 {
		return EffectPayloadFieldsV2{}, nil, "", ErrPayloadInvariantV2
	}
	rebuilt, err := NewEffectPayloadV2(value.binding.fields)
	if err != nil || !bytes.Equal(rebuilt.binding.raw, value.binding.raw) ||
		subtle.ConstantTimeCompare([]byte(rebuilt.binding.sha), []byte(value.binding.sha)) != 1 {
		return EffectPayloadFieldsV2{}, nil, "", ErrPayloadInvariantV2
	}
	return value.binding.fields, append([]byte(nil), value.binding.raw...), value.binding.sha, nil
}

func (value EffectPayloadV2) FieldsV2() (EffectPayloadFieldsV2, error) {
	fields, _, _, err := value.snapshotV2()
	return fields, err
}

func (value EffectPayloadV2) CanonicalCopyV2() ([]byte, error) {
	_, raw, _, err := value.snapshotV2()
	return raw, err
}

func (value EffectPayloadV2) SHA256V2() (string, error) {
	_, _, sha, err := value.snapshotV2()
	return sha, err
}

func NewEffectHandleV2(businessRootID, effectID string) (EffectHandleV2, error) {
	if !identifierPatternV2.MatchString(businessRootID) || !digestPatternV2.MatchString(effectID) {
		return EffectHandleV2{}, ErrHandleInvariantV2
	}
	return EffectHandleV2{binding: &handleBindingV2{
		businessRootID: businessRootID,
		effectID:       effectID,
		seal:           digestV2([]byte("W2CPAY_WORKFLOW_EFFECT_HANDLE_V2\x00" + businessRootID + "\x00" + effectID)),
	}}, nil
}

func (value EffectHandleV2) FieldsV2() (string, string, error) {
	if value.binding == nil {
		return "", "", ErrHandleInvariantV2
	}
	rebuilt, err := NewEffectHandleV2(value.binding.businessRootID, value.binding.effectID)
	if err != nil || subtle.ConstantTimeCompare([]byte(rebuilt.binding.seal), []byte(value.binding.seal)) != 1 {
		return "", "", ErrHandleInvariantV2
	}
	return value.binding.businessRootID, value.binding.effectID, nil
}

func NewEffectReceiptV2(fields EffectReceiptFieldsV2) (EffectReceiptV2, error) {
	if !validReceiptFieldsV2(fields) {
		return EffectReceiptV2{}, ErrReceiptInvariantV2
	}
	raw, err := json.Marshal(fields)
	if err != nil || len(raw) > MaximumPayloadV2 {
		return EffectReceiptV2{}, ErrReceiptInvariantV2
	}
	return EffectReceiptV2{binding: &receiptBindingV2{
		fields: fields, raw: append([]byte(nil), raw...), sha: digestV2(raw),
	}}, nil
}

func ParseCanonicalEffectReceiptV2(raw []byte) (EffectReceiptV2, error) {
	if len(raw) == 0 || len(raw) > MaximumPayloadV2 {
		return EffectReceiptV2{}, ErrReceiptInvariantV2
	}
	var fields EffectReceiptFieldsV2
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&fields) != nil {
		return EffectReceiptV2{}, ErrReceiptInvariantV2
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return EffectReceiptV2{}, ErrReceiptInvariantV2
	}
	value, err := NewEffectReceiptV2(fields)
	if err != nil || !bytes.Equal(value.binding.raw, raw) {
		return EffectReceiptV2{}, ErrReceiptInvariantV2
	}
	return value, nil
}

func (value EffectReceiptV2) snapshotV2() (EffectReceiptFieldsV2, []byte, string, error) {
	if value.binding == nil || len(value.binding.raw) == 0 || len(value.binding.raw) > MaximumPayloadV2 {
		return EffectReceiptFieldsV2{}, nil, "", ErrReceiptInvariantV2
	}
	rebuilt, err := NewEffectReceiptV2(value.binding.fields)
	if err != nil || !bytes.Equal(rebuilt.binding.raw, value.binding.raw) ||
		subtle.ConstantTimeCompare([]byte(rebuilt.binding.sha), []byte(value.binding.sha)) != 1 {
		return EffectReceiptFieldsV2{}, nil, "", ErrReceiptInvariantV2
	}
	return value.binding.fields, append([]byte(nil), value.binding.raw...), value.binding.sha, nil
}

func (value EffectReceiptV2) FieldsV2() (EffectReceiptFieldsV2, error) {
	fields, _, _, err := value.snapshotV2()
	return fields, err
}

func (value EffectReceiptV2) CanonicalCopyV2() ([]byte, error) {
	_, raw, _, err := value.snapshotV2()
	return raw, err
}

func (value EffectReceiptV2) SHA256V2() (string, error) {
	_, _, sha, err := value.snapshotV2()
	return sha, err
}

func validPayloadFieldsV2(fields EffectPayloadFieldsV2) bool {
	return fields.Schema == EffectPayloadSchemaV2 &&
		identifierPatternV2.MatchString(fields.BusinessRootID) &&
		digestPatternV2.MatchString(fields.EffectID) &&
		identifierPatternV2.MatchString(fields.IntentID) &&
		digestPatternV2.MatchString(fields.DurableIntentSHA256) &&
		digestPatternV2.MatchString(fields.MutationRequestSHA256) &&
		identifierPatternV2.MatchString(fields.OperationID) &&
		fields.OperationKind == EffectOperationV2 &&
		identifierPatternV2.MatchString(fields.TargetAggregateID) &&
		fields.ExpectedAggregateVersion > 0 && fields.ExpectedAggregateVersion < ^uint64(0) &&
		fields.NextAggregateVersion == fields.ExpectedAggregateVersion+1 &&
		digestPatternV2.MatchString(fields.ExpectedAggregateStateSHA256) &&
		digestPatternV2.MatchString(fields.NextAggregateStateSHA256) &&
		fields.ExpectedAggregateStateSHA256 != fields.NextAggregateStateSHA256
}

func validReceiptFieldsV2(fields EffectReceiptFieldsV2) bool {
	appliedAt, err := time.Parse("2006-01-02T15:04:05.000000Z", fields.AppliedAt)
	return err == nil && appliedAt.Format("2006-01-02T15:04:05.000000Z") == fields.AppliedAt &&
		fields.Schema == EffectReceiptSchemaV2 &&
		identifierPatternV2.MatchString(fields.BusinessRootID) && digestPatternV2.MatchString(fields.EffectID) &&
		identifierPatternV2.MatchString(fields.IntentID) && digestPatternV2.MatchString(fields.DurableIntentSHA256) &&
		digestPatternV2.MatchString(fields.MutationRequestSHA256) && digestPatternV2.MatchString(fields.PayloadSHA256) &&
		digestPatternV2.MatchString(fields.RecordSHA256) && digestPatternV2.MatchString(fields.StoredConsumptionOutcomeSHA256) &&
		digestPatternV2.MatchString(fields.ConsumedFenceSHA256) && identifierPatternV2.MatchString(fields.TargetAggregateID) &&
		fields.PreviousAggregateVersion > 0 && fields.PreviousAggregateVersion < ^uint64(0) &&
		fields.AppliedAggregateVersion == fields.PreviousAggregateVersion+1 &&
		digestPatternV2.MatchString(fields.PreviousAggregateStateSHA256) &&
		digestPatternV2.MatchString(fields.AppliedAggregateStateSHA256) &&
		fields.PreviousAggregateStateSHA256 != fields.AppliedAggregateStateSHA256
}

func digestV2(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
