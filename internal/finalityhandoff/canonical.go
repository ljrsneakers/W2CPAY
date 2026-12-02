package finalityhandoff

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
)

const maximumDocument = 256 << 10

func parseCanonical[T any](raw []byte, class FailureClass) (T, error) {
	var value T
	if len(raw) == 0 || len(raw) > maximumDocument || duplicate(raw) {
		return value, fail(class)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil {
		return value, fail(class)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return value, fail(class)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return value, fail(class)
	}
	return value, nil
}
func ParseCanonicalTrustStoreV1(raw []byte) (TrustStoreV1, error) {
	value, err := parseCanonical[TrustStoreV1](raw, FailureTrust)
	if err != nil || validateTrust(value) != nil {
		return TrustStoreV1{}, fail(FailureTrust)
	}
	return value, nil
}
func CanonicalTrustStoreV1(v TrustStoreV1) ([]byte, error) {
	if validateTrust(v) != nil {
		return nil, fail(FailureTrust)
	}
	return json.Marshal(v)
}
func ParseCanonicalChallengeV1(raw []byte) (ChallengeV1, error) {
	return parseCanonical[ChallengeV1](raw, FailureChallenge)
}
func CanonicalChallengeV1(v ChallengeV1) ([]byte, error) { return json.Marshal(v) }
func ParseCanonicalAttestationV1(raw []byte) (AttestationV1, error) {
	return parseCanonical[AttestationV1](raw, FailureAttestation)
}
func CanonicalAttestationV1(v AttestationV1) ([]byte, error) { return json.Marshal(v) }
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
func signaturePreimage(v AttestationV1) ([]byte, error) {
	v.Signature = ""
	raw, err := json.Marshal(v)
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
func duplicate(raw []byte) bool {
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
func validateReceipt(v ReceiptV1) error {
	if v.Schema != ReceiptSchemaV1 || v.VerificationPolicyVersion != 1 || !allDigests(v.TrustStoreSHA256, v.ChallengeSHA256, v.AttestationSHA256, v.ReceiptFileSHA256, v.ExpectedFloorSHA256, v.VerifierBuildSHA256, v.ReceiptSHA256) || !validOperation(v.Operation) || !idPattern.MatchString(v.VerifierID) || !idPattern.MatchString(v.TrustRootID) || !idPattern.MatchString(v.KeyID) {
		return fail(FailureInternal)
	}
	if _, ok := parseTime(v.ValidUntil); !ok {
		return fail(FailureInternal)
	}
	expected, err := receiptDigest(v)
	if err != nil || subtle.ConstantTimeCompare([]byte(expected), []byte(v.ReceiptSHA256)) != 1 {
		return fail(FailureInternal)
	}
	return nil
}
