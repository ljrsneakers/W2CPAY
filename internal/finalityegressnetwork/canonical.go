package finalityegressnetwork

import (
	"bytes"
	"encoding/json"
	"io"
	"unicode/utf8"
)

const maximumDocumentSize = 256 << 10

func ParseCanonicalReceiptV1(raw []byte) (ReceiptV1, error) {
	value, err := parseCanonical[ReceiptV1](raw)
	if err != nil || validateReceipt(value) != nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonInput)
	}
	return value, nil
}
func CanonicalReceiptV1(value ReceiptV1) ([]byte, error) {
	if validateReceipt(value) != nil {
		return nil, fail(FailureInternal, ReasonInput)
	}
	return json.Marshal(value)
}
func parseCanonical[T any](raw []byte) (T, error) {
	var zero T
	if len(raw) == 0 || len(raw) > maximumDocumentSize || !utf8.Valid(raw) || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) {
		return zero, fail(FailureInternal, ReasonInput)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	var value T
	if decoder.Decode(&value) != nil {
		return zero, fail(FailureInternal, ReasonInput)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return zero, fail(FailureInternal, ReasonInput)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, fail(FailureInternal, ReasonInput)
	}
	return value, nil
}
