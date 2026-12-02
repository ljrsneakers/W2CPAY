package finalitytrustrotation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
)

const maximumDocument = 256 << 10

func parseCanonical[T any](raw []byte, class FailureClass) (T, error) {
	var zero T
	if len(raw) == 0 || len(raw) > maximumDocument || duplicateMember(raw) {
		return zero, fail(class)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&zero) != nil {
		return zero, fail(class)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return zero, fail(class)
	}
	canonical, err := json.Marshal(zero)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, fail(class)
	}
	return zero, nil
}
func ParseCanonicalEnvelopeV1(raw []byte) (EnvelopeV1, error) {
	return parseCanonical[EnvelopeV1](raw, FailureCanonical)
}
func CanonicalEnvelopeV1(v EnvelopeV1) ([]byte, error)   { return json.Marshal(v) }
func CanonicalStatementV1(v StatementV1) ([]byte, error) { return json.Marshal(v) }
func CanonicalReceiptV1(v ReceiptV1) ([]byte, error) {
	if validateReceipt(v) != nil {
		return nil, fail(FailureInternal)
	}
	return json.Marshal(v)
}
func ParseCanonicalReceiptV1(raw []byte) (ReceiptV1, error) {
	v, err := parseCanonical[ReceiptV1](raw, FailureInternal)
	if err != nil || validateReceipt(v) != nil {
		return ReceiptV1{}, fail(FailureInternal)
	}
	return v, nil
}
func shaHex(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func preimage(v StatementV1) ([]byte, error) {
	raw, err := CanonicalStatementV1(v)
	if err != nil {
		return nil, err
	}
	return append(append([]byte(SignatureDomainV1), 0), raw...), nil
}
func receiptDigest(v ReceiptV1) (string, error) {
	v.ReceiptSHA256 = ""
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return shaHex(append(append([]byte(ReceiptDomainV1), 0), raw...)), nil
}
func duplicateMember(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var walk func(int) error
	walk = func(depth int) error {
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
				keyToken, e := decoder.Token()
				if e != nil {
					return e
				}
				key, ok := keyToken.(string)
				if !ok {
					return io.ErrUnexpectedEOF
				}
				if _, exists := seen[key]; exists {
					return io.ErrUnexpectedEOF
				}
				seen[key] = struct{}{}
				if e = walk(depth + 1); e != nil {
					return e
				}
			}
			_, err = decoder.Token()
			return err
		case '[':
			for decoder.More() {
				if e := walk(depth + 1); e != nil {
					return e
				}
			}
			_, err = decoder.Token()
			return err
		default:
			return io.ErrUnexpectedEOF
		}
	}
	if walk(0) != nil {
		return true
	}
	_, err := decoder.Token()
	return err != io.EOF
}
