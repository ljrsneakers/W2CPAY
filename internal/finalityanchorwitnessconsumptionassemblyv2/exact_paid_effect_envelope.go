package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"

	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

const (
	exactPaidProtectedEffectEnvelopeDomainV1 = "W2CPAY_V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_V1\x00"
	exactPaidProtectedEffectEnvelopeMaxV1    = workflow.MaximumPayloadV2 + exactPaidProtectedInvoiceLocatorMaxV1 + 1024
)

var errExactPaidProtectedEffectEnvelopeV1 = errors.New("finality authority exact-paid protected effect envelope invariant")

type exactPaidProtectedEffectEnvelopeBindingV1 struct {
	effectPayload workflow.EffectPayloadV2
	locator       exactPaidProtectedInvoiceLocatorV1
	raw           []byte
	sha           string
	effectSHA     string
	locatorSHA    string
}

// exactPaidProtectedEffectEnvelopeV1 is a pure canonical carrier candidate.
// It does not select the durable relation, column, provisioner or cutover that
// may eventually store these bytes. A pure mapper may parse only the copy
// already sealed inside StoredConsumptionV2; until the separate carrier review,
// this value cannot enter a production source or authorize an Invoice mutation.
type exactPaidProtectedEffectEnvelopeV1 struct {
	binding *exactPaidProtectedEffectEnvelopeBindingV1
}

func newExactPaidProtectedEffectEnvelopeV1(
	effectPayload workflow.EffectPayloadV2,
	locator exactPaidProtectedInvoiceLocatorV1,
) (exactPaidProtectedEffectEnvelopeV1, error) {
	effectFields, effectErr := effectPayload.FieldsV2()
	effectRaw, effectRawErr := effectPayload.CanonicalCopyV2()
	effectSHA, effectSHAErr := effectPayload.SHA256V2()
	locatorFields, locatorErr := locator.fieldsV1()
	locatorRaw, locatorRawErr := locator.canonicalCopyV1()
	locatorSHA, locatorSHAErr := locator.sha256V1()
	if effectErr != nil || effectRawErr != nil || effectSHAErr != nil || locatorErr != nil ||
		locatorRawErr != nil || locatorSHAErr != nil || effectFields.IntentID != locatorFields.IntentID {
		return exactPaidProtectedEffectEnvelopeV1{}, errExactPaidProtectedEffectEnvelopeV1
	}
	canonicalEffect, effectParseErr := workflow.ParseCanonicalEffectPayloadV2(effectRaw)
	canonicalLocator, locatorParseErr := parseCanonicalExactPaidProtectedInvoiceLocatorV1(locatorRaw)
	if effectParseErr != nil || locatorParseErr != nil {
		return exactPaidProtectedEffectEnvelopeV1{}, errExactPaidProtectedEffectEnvelopeV1
	}

	var raw bytes.Buffer
	writeExactPaidLocatorFieldV1(&raw, []byte(exactPaidProtectedEffectEnvelopeDomainV1))
	writeExactPaidLocatorFieldV1(&raw, effectRaw)
	writeExactPaidLocatorFieldV1(&raw, locatorRaw)
	if raw.Len() == 0 || raw.Len() > exactPaidProtectedEffectEnvelopeMaxV1 {
		return exactPaidProtectedEffectEnvelopeV1{}, errExactPaidProtectedEffectEnvelopeV1
	}
	canonical := raw.Bytes()
	digest := sha256.Sum256(canonical)
	return exactPaidProtectedEffectEnvelopeV1{binding: &exactPaidProtectedEffectEnvelopeBindingV1{
		effectPayload: canonicalEffect,
		locator:       canonicalLocator,
		raw:           append([]byte(nil), canonical...),
		sha:           hex.EncodeToString(digest[:]),
		effectSHA:     effectSHA,
		locatorSHA:    locatorSHA,
	}}, nil
}

func parseCanonicalExactPaidProtectedEffectEnvelopeV1(
	raw []byte,
) (exactPaidProtectedEffectEnvelopeV1, error) {
	if len(raw) == 0 || len(raw) > exactPaidProtectedEffectEnvelopeMaxV1 {
		return exactPaidProtectedEffectEnvelopeV1{}, errExactPaidProtectedEffectEnvelopeV1
	}
	offset := 0
	domain, domainErr := readExactPaidLocatorFieldV1(raw, &offset)
	effectRaw, effectErr := readExactPaidLocatorFieldV1(raw, &offset)
	locatorRaw, locatorErr := readExactPaidLocatorFieldV1(raw, &offset)
	if domainErr != nil || effectErr != nil || locatorErr != nil || offset != len(raw) ||
		!bytes.Equal(domain, []byte(exactPaidProtectedEffectEnvelopeDomainV1)) {
		return exactPaidProtectedEffectEnvelopeV1{}, errExactPaidProtectedEffectEnvelopeV1
	}
	effectPayload, effectParseErr := workflow.ParseCanonicalEffectPayloadV2(effectRaw)
	locator, locatorParseErr := parseCanonicalExactPaidProtectedInvoiceLocatorV1(locatorRaw)
	if effectParseErr != nil || locatorParseErr != nil {
		return exactPaidProtectedEffectEnvelopeV1{}, errExactPaidProtectedEffectEnvelopeV1
	}
	rebuilt, rebuildErr := newExactPaidProtectedEffectEnvelopeV1(effectPayload, locator)
	if rebuildErr != nil || !bytes.Equal(rebuilt.binding.raw, raw) {
		return exactPaidProtectedEffectEnvelopeV1{}, errExactPaidProtectedEffectEnvelopeV1
	}
	return rebuilt, nil
}

func (value exactPaidProtectedEffectEnvelopeV1) snapshotV1() (
	workflow.EffectPayloadV2,
	exactPaidProtectedInvoiceLocatorV1,
	[]byte,
	string,
	string,
	string,
	error,
) {
	if value.binding == nil {
		return workflow.EffectPayloadV2{}, exactPaidProtectedInvoiceLocatorV1{}, nil, "", "", "",
			errExactPaidProtectedEffectEnvelopeV1
	}
	rebuilt, err := newExactPaidProtectedEffectEnvelopeV1(value.binding.effectPayload, value.binding.locator)
	if err != nil || !bytes.Equal(rebuilt.binding.raw, value.binding.raw) ||
		subtle.ConstantTimeCompare([]byte(rebuilt.binding.sha), []byte(value.binding.sha)) != 1 ||
		subtle.ConstantTimeCompare([]byte(rebuilt.binding.effectSHA), []byte(value.binding.effectSHA)) != 1 ||
		subtle.ConstantTimeCompare([]byte(rebuilt.binding.locatorSHA), []byte(value.binding.locatorSHA)) != 1 {
		return workflow.EffectPayloadV2{}, exactPaidProtectedInvoiceLocatorV1{}, nil, "", "", "",
			errExactPaidProtectedEffectEnvelopeV1
	}
	return rebuilt.binding.effectPayload, rebuilt.binding.locator,
		append([]byte(nil), rebuilt.binding.raw...), rebuilt.binding.sha,
		rebuilt.binding.effectSHA, rebuilt.binding.locatorSHA, nil
}

func (value exactPaidProtectedEffectEnvelopeV1) effectPayloadV1() (workflow.EffectPayloadV2, error) {
	effectPayload, _, _, _, _, _, err := value.snapshotV1()
	return effectPayload, err
}

func (value exactPaidProtectedEffectEnvelopeV1) locatorV1() (exactPaidProtectedInvoiceLocatorV1, error) {
	_, locator, _, _, _, _, err := value.snapshotV1()
	return locator, err
}

func (value exactPaidProtectedEffectEnvelopeV1) canonicalCopyV1() ([]byte, error) {
	_, _, raw, _, _, _, err := value.snapshotV1()
	return raw, err
}

func (value exactPaidProtectedEffectEnvelopeV1) sha256V1() (string, error) {
	_, _, _, digest, _, _, err := value.snapshotV1()
	return digest, err
}

func (value exactPaidProtectedEffectEnvelopeV1) constituentSHA256V1() (string, string, error) {
	_, _, _, _, effectSHA, locatorSHA, err := value.snapshotV1()
	return effectSHA, locatorSHA, err
}
