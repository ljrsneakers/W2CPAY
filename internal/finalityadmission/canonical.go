package finalityadmission

import (
	"bytes"
	"encoding/json"
	"io"
	"unicode/utf8"
)

const (
	maxBundleBytes     = 1 << 20
	maxTrustStoreBytes = 1 << 20
	maxSignatureBytes  = 16 << 10
	maxReceiptBytes    = 128 << 10
	maxJSONDepth       = 32
)

// The V1 ABI uses a schema-specific canonical JSON profile: UTF-8 without a
// BOM, exact struct-member order, encoding/json scalar encoding, and no
// whitespace. Inputs are decoded strictly and then required to be byte-equal
// to the package's canonical encoding. This intentionally does not claim to be
// a general-purpose RFC 8785 implementation.

func ParseCanonicalBundleV1(raw []byte) (BundleV1, error) {
	value, err := parseCanonical[BundleV1](raw, maxBundleBytes)
	if err != nil || !validBundleArrayShapeV1(value) {
		return BundleV1{}, fail(FailureInput, ReasonCanonicalInvalid)
	}
	return value, nil
}

func ParseCanonicalSignatureEnvelopeV1(raw []byte) (SignatureEnvelopeV1, error) {
	return parseCanonical[SignatureEnvelopeV1](raw, maxSignatureBytes)
}

func ParseCanonicalTrustStoreV1(raw []byte) (TrustStoreV1, error) {
	value, err := parseCanonical[TrustStoreV1](raw, maxTrustStoreBytes)
	if err != nil || value.Keys == nil || len(value.Keys) < 2 || len(value.Keys) > 64 {
		return TrustStoreV1{}, fail(FailureInput, ReasonCanonicalInvalid)
	}
	return value, nil
}

// ParseCanonicalReceiptV1 validates one exact Stage 1 receipt. The receipt
// self-hash is integrity-only and does not authenticate its origin.
func ParseCanonicalReceiptV1(raw []byte) (ReceiptV1, error) {
	value, err := parseCanonical[ReceiptV1](raw, maxReceiptBytes)
	if err != nil || validateReceiptV1(value) != nil {
		return ReceiptV1{}, fail(FailureInput, ReasonCanonicalInvalid)
	}
	return value, nil
}

func CanonicalBundleV1(value BundleV1) ([]byte, error) {
	return marshalBounded(value, maxBundleBytes)
}

func CanonicalSignatureEnvelopeV1(value SignatureEnvelopeV1) ([]byte, error) {
	return marshalBounded(value, maxSignatureBytes)
}

func CanonicalTrustStoreV1(value TrustStoreV1) ([]byte, error) {
	return marshalBounded(value, maxTrustStoreBytes)
}

func CanonicalReceiptV1(value ReceiptV1) ([]byte, error) {
	if err := validateReceiptV1(value); err != nil {
		return nil, err
	}
	return marshalBounded(value, maxReceiptBytes)
}

func parseCanonical[T any](raw []byte, limit int) (T, error) {
	var zero T
	if len(raw) == 0 || len(raw) > limit || !utf8.Valid(raw) || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) {
		return zero, fail(FailureInput, ReasonCanonicalInvalid)
	}
	if err := validateJSONShape(raw); err != nil {
		return zero, fail(FailureInput, ReasonCanonicalInvalid)
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	var value T
	if err := decoder.Decode(&value); err != nil {
		return zero, fail(FailureInput, ReasonCanonicalInvalid)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return zero, fail(FailureInput, ReasonCanonicalInvalid)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, fail(FailureInput, ReasonCanonicalInvalid)
	}
	return value, nil
}

func marshalBounded[T any](value T, limit int) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > limit {
		return nil, fail(FailureInput, ReasonCanonicalInvalid)
	}
	return raw, nil
}

func validateJSONShape(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := scanJSONValue(decoder, 1); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fail(FailureInput, ReasonCanonicalInvalid)
	}
	return nil
}

func validBundleArrayShapeV1(value BundleV1) bool {
	for _, source := range value.Sources {
		if source.DNS.CNAMEChain == nil || len(source.DNS.CNAMEChain) < 1 ||
			len(source.DNS.CNAMEChain) > 8 || source.DNS.ResolverObservations == nil ||
			len(source.DNS.ResolverObservations) != 2 ||
			source.Network.PublicIPPrefixes == nil ||
			len(source.Network.PublicIPPrefixes) < 1 ||
			len(source.Network.PublicIPPrefixes) > 32 {
			return false
		}
		for _, observation := range source.DNS.ResolverObservations {
			if observation.CNAMEChain == nil || len(observation.CNAMEChain) < 1 ||
				len(observation.CNAMEChain) > 8 ||
				observation.PublicIPPrefixes == nil ||
				len(observation.PublicIPPrefixes) < 1 ||
				len(observation.PublicIPPrefixes) > 32 {
				return false
			}
		}
	}
	return true
}

func scanJSONValue(decoder *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return fail(FailureInput, ReasonCanonicalInvalid)
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			nameToken, nameErr := decoder.Token()
			if nameErr != nil {
				return nameErr
			}
			name, nameOK := nameToken.(string)
			if !nameOK {
				return fail(FailureInput, ReasonCanonicalInvalid)
			}
			if _, exists := seen[name]; exists {
				return fail(FailureInput, ReasonCanonicalInvalid)
			}
			seen[name] = struct{}{}
			if err := scanJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, endErr := decoder.Token()
		if endErr != nil || end != json.Delim('}') {
			return fail(FailureInput, ReasonCanonicalInvalid)
		}
	case '[':
		for decoder.More() {
			if err := scanJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, endErr := decoder.Token()
		if endErr != nil || end != json.Delim(']') {
			return fail(FailureInput, ReasonCanonicalInvalid)
		}
	default:
		return fail(FailureInput, ReasonCanonicalInvalid)
	}
	return nil
}
