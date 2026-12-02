package finalitycontrol

import (
	"bytes"
	"encoding/json"
	"io"
	"unicode/utf8"
)

const maximumDocumentSize = 256 << 10

func ParseCanonicalTrustStoreV1(raw []byte) (TrustStoreV1, error) {
	return parseCanonical[TrustStoreV1](raw, FailureTrust)
}
func CanonicalTrustStoreV1(value TrustStoreV1) ([]byte, error) { return marshalCanonical(value) }
func ParseCanonicalEvidenceV1(raw []byte) (EvidenceV1, error) {
	return parseCanonical[EvidenceV1](raw, FailureCanonical)
}
func CanonicalEvidenceV1(value EvidenceV1) ([]byte, error) { return marshalCanonical(value) }
func ParseCanonicalReceiptV1(raw []byte) (ReceiptV1, error) {
	value, err := parseCanonical[ReceiptV1](raw, FailureInternal)
	if err != nil || validateReceipt(value) != nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonInput)
	}
	return value, nil
}
func CanonicalReceiptV1(value ReceiptV1) ([]byte, error) {
	if validateReceipt(value) != nil {
		return nil, fail(FailureInternal, ReasonInput)
	}
	return marshalCanonical(value)
}

func parseCanonical[T any](raw []byte, class FailureClass) (T, error) {
	var zero T
	if len(raw) == 0 || len(raw) > maximumDocumentSize || !utf8.Valid(raw) || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) || validateJSONShape(raw) != nil {
		return zero, fail(class, ReasonInput)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	var value T
	if decoder.Decode(&value) != nil {
		return zero, fail(class, ReasonInput)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return zero, fail(class, ReasonInput)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, fail(class, ReasonInput)
	}
	return value, nil
}

func marshalCanonical[T any](value T) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > maximumDocumentSize {
		return nil, fail(FailureInternal, ReasonContext)
	}
	return raw, nil
}

func validateJSONShape(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := scanJSON(decoder, 0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return io.ErrUnexpectedEOF
	}
	return nil
}
func scanJSON(decoder *json.Decoder, depth int) error {
	if depth > 32 {
		return io.ErrUnexpectedEOF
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
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return io.ErrUnexpectedEOF
			}
			if _, duplicate := seen[key]; duplicate {
				return io.ErrUnexpectedEOF
			}
			seen[key] = struct{}{}
			if err := scanJSON(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return io.ErrUnexpectedEOF
		}
	case '[':
		for decoder.More() {
			if err := scanJSON(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return io.ErrUnexpectedEOF
		}
	default:
		return io.ErrUnexpectedEOF
	}
	return nil
}
