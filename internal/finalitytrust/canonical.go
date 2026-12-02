package finalitytrust

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"sort"
)

const maxDocument = 256 << 10

func parseCanonical[T any](raw []byte, class FailureClass) (T, error) {
	var zero T
	if len(raw) == 0 || len(raw) > maxDocument || scanShape(raw) != nil {
		return zero, fail(class)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var value T
	if d.Decode(&value) != nil {
		return zero, fail(class)
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return zero, fail(class)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, fail(class)
	}
	return value, nil
}

func scanShape(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 32 {
			return io.ErrUnexpectedEOF
		}
		token, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]struct{}{}
			for d.More() {
				keyToken, e := d.Token()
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
			end, e := d.Token()
			if e != nil || end != json.Delim('}') {
				return io.ErrUnexpectedEOF
			}
		case '[':
			for d.More() {
				if e := walk(depth + 1); e != nil {
					return e
				}
			}
			end, e := d.Token()
			if e != nil || end != json.Delim(']') {
				return io.ErrUnexpectedEOF
			}
		default:
			return io.ErrUnexpectedEOF
		}
		return nil
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return io.ErrUnexpectedEOF
	}
	return nil
}
func ParseCanonicalRootV1(raw []byte) (RootV1, error) {
	return parseCanonical[RootV1](raw, FailureRoot)
}
func ParseCanonicalBundleV1(raw []byte) (BundleV1, error) {
	return parseCanonical[BundleV1](raw, FailureCanonical)
}
func ParseCanonicalReceiptV1(raw []byte) (ReceiptV1, error) {
	v, err := parseCanonical[ReceiptV1](raw, FailureInternal)
	if err != nil || validateReceipt(v) != nil {
		return ReceiptV1{}, fail(FailureInternal)
	}
	return v, nil
}
func CanonicalRootV1(v RootV1) ([]byte, error)                 { return json.Marshal(v) }
func CanonicalBundleV1(v BundleV1) ([]byte, error)             { return json.Marshal(v) }
func CanonicalStatementV1(v BundleStatementV1) ([]byte, error) { return json.Marshal(v) }
func CanonicalReceiptV1(v ReceiptV1) ([]byte, error) {
	if validateReceipt(v) != nil {
		return nil, fail(FailureInternal)
	}
	return json.Marshal(v)
}
func shaHex(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func signaturePreimage(statement BundleStatementV1) ([]byte, error) {
	raw, err := CanonicalStatementV1(statement)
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
func validateReceipt(v ReceiptV1) error {
	if v.Schema != ReceiptSchemaV1 || v.VerificationPolicyVersion != PolicyVersionV1 || !hexPattern.MatchString(v.RootSHA256) || !hexPattern.MatchString(v.BundleSHA256) || v.Sequence == 0 || !hexPattern.MatchString(v.PreviousBundleSHA256) || !hexPattern.MatchString(v.ObserverManifestSHA256) || !hexPattern.MatchString(v.VerifierBuildSHA256) || len(v.SignerKeyIDs) < 2 || !sort.StringsAreSorted(v.SignerKeyIDs) {
		return fail(FailureInternal)
	}
	seen := map[string]struct{}{}
	for _, id := range v.SignerKeyIDs {
		if !idPattern.MatchString(id) {
			return fail(FailureInternal)
		}
		if _, ok := seen[id]; ok {
			return fail(FailureInternal)
		}
		seen[id] = struct{}{}
	}
	if _, ok := parseTime(v.ValidUntil); !ok || !hexPattern.MatchString(v.ReceiptSHA256) {
		return fail(FailureInternal)
	}
	expected, err := receiptDigest(v)
	if err != nil || subtleCompare(expected, v.ReceiptSHA256) == false {
		return fail(FailureInternal)
	}
	return nil
}
func subtleCompare(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
