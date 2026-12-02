package finalityprotectedimport

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"time"
	"unicode/utf8"
)

const (
	maximumPackageBytes  = 8 << 20
	maximumArtifactBytes = 1 << 20
	maximumJSONDepth     = 32
	minimumValidity      = 30 * time.Second
	maximumClockSkew     = 2 * time.Minute
	maximumPackageAge    = 15 * time.Minute
)

var (
	rawURL          = base64.RawURLEncoding.Strict()
	digestPattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	idPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	canonicalLayout = "2006-01-02T15:04:05.000000Z"
)

// BuildV1 validates all non-self-hash fields and returns the exact canonical
// package with its domain-separated package digest populated.
func BuildV1(value PackageV1, now time.Time) (PackageV1, []byte, error) {
	value.PackageSHA256 = ""
	if err := validateV1(value, now, false); err != nil {
		return PackageV1{}, nil, err
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return PackageV1{}, nil, fail(FailureCanonical)
	}
	value.PackageSHA256 = packageDigest(payload)
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > maximumPackageBytes {
		return PackageV1{}, nil, fail(FailureCanonical)
	}
	return value, raw, nil
}

// ParseCanonicalV1 accepts only the schema-specific exact JSON ABI. It does
// not verify the semantic contents of embedded receipts; that is the next
// verifier layer.
func ParseCanonicalV1(raw []byte, now time.Time) (PackageV1, error) {
	var value PackageV1
	if len(raw) == 0 || len(raw) > maximumPackageBytes || !utf8.Valid(raw) ||
		bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) || scanShape(raw) != nil {
		return value, fail(FailureCanonical)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return PackageV1{}, fail(FailureCanonical)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return PackageV1{}, fail(FailureCanonical)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return PackageV1{}, fail(FailureCanonical)
	}
	if err := validateV1(value, now, true); err != nil {
		return PackageV1{}, err
	}
	withoutDigest := value
	withoutDigest.PackageSHA256 = ""
	payload, err := json.Marshal(withoutDigest)
	if err != nil || value.PackageSHA256 != packageDigest(payload) {
		return PackageV1{}, fail(FailureDigest)
	}
	return value, nil
}

func validateV1(value PackageV1, now time.Time, requireSelfHash bool) error {
	if value.Schema != SchemaV1 || value.VerificationPolicyVersion == 0 ||
		!idPattern.MatchString(value.ImportID) || value.Operation != OperationV1 ||
		!validDigest(value.AnchorTrustStoreSHA256) ||
		!validDigest(value.HandoffTrustStoreSHA256) ||
		!validDigest(value.VerifierBuildSHA256) ||
		!validDigest(value.ImporterBuildSHA256) || !validDigest(value.DatabaseTargetSHA256) ||
		(requireSelfHash && !validDigest(value.PackageSHA256)) {
		return fail(FailureInput)
	}
	nonce, err := rawURL.DecodeString(value.ImportNonce)
	if err != nil || len(nonce) != 32 || !nonzero(nonce) || rawURL.EncodeToString(nonce) != value.ImportNonce {
		return fail(FailureInput)
	}
	created, ok1 := parseTime(value.CreatedAt)
	notBefore, ok2 := parseTime(value.NotBefore)
	expires, ok3 := parseTime(value.ExpiresAt)
	now = now.UTC()
	if !ok1 || !ok2 || !ok3 || created.After(notBefore) || !expires.After(notBefore) ||
		created.Before(now.Add(-maximumPackageAge)) || created.After(now.Add(maximumClockSkew)) ||
		now.Before(notBefore) || !expires.After(now.Add(minimumValidity)) {
		return fail(FailureTime)
	}
	artifacts := [...]struct{ encoded, digest string }{
		{value.IndependenceBundle, value.IndependenceBundleSHA256},
		{value.Stage1Receipt, value.Stage1ReceiptSHA256},
		{value.LiveBindingReceipt, value.LiveBindingReceiptSHA256},
		{value.SignedControlReceipt, value.SignedControlReceiptSHA256},
		{value.NetworkProvenanceReceipt, value.NetworkProvenanceReceiptSHA256},
		{value.SecondRoutingReceipt, value.SecondRoutingReceiptSHA256},
		{value.RuntimeBindingReceipt, value.RuntimeBindingReceiptSHA256},
		{value.EgressReceipt, value.EgressReceiptSHA256},
		{value.EgressNetworkReceipt, value.EgressNetworkReceiptSHA256},
		{value.AdmissionManifest, value.AdmissionManifestSHA256},
		{value.HandoffReceipt, value.HandoffReceiptSHA256},
		{value.ComposedReceiptFile, value.ComposedReceiptFileSHA256},
		{value.PreviousFloorStateV5, value.PreviousFloorStateV5SHA256},
		{value.FloorStateV5, value.FloorStateV5SHA256},
		{value.AnchorPrepare, value.AnchorPrepareSHA256},
		{value.AnchorCheckpoint, value.AnchorCheckpointSHA256},
	}
	for _, artifact := range artifacts {
		decoded, decodeErr := rawURL.DecodeString(artifact.encoded)
		if decodeErr != nil || len(decoded) == 0 || len(decoded) > maximumArtifactBytes ||
			rawURL.EncodeToString(decoded) != artifact.encoded || !validDigest(artifact.digest) {
			return fail(FailureCanonical)
		}
		digest := sha256.Sum256(decoded)
		if hex.EncodeToString(digest[:]) != artifact.digest {
			return fail(FailureDigest)
		}
	}
	return nil
}

func packageDigest(payload []byte) string {
	suffix := []byte(`,"package_sha256":""}`)
	if len(payload) < len(suffix) || !bytes.Equal(payload[len(payload)-len(suffix):], suffix) {
		return ""
	}
	payload = append(append([]byte{}, payload[:len(payload)-len(suffix)]...), '}')
	h := sha256.New()
	h.Write([]byte(DomainV1))
	h.Write([]byte{0})
	h.Write(payload)
	return hex.EncodeToString(h.Sum(nil))
}

func validDigest(value string) bool {
	return digestPattern.MatchString(value) && value != string(bytes.Repeat([]byte{'0'}, 64))
}

func nonzero(value []byte) bool {
	for _, item := range value {
		if item != 0 {
			return true
		}
	}
	return false
}

func parseTime(value string) (time.Time, bool) {
	parsed, err := time.Parse(canonicalLayout, value)
	return parsed, err == nil && parsed.Format(canonicalLayout) == value
}

func scanShape(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := scanValue(decoder, 1); err != nil {
		return err
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return fail(FailureCanonical)
	}
	return nil
}

func scanValue(decoder *json.Decoder, depth int) error {
	if depth > maximumJSONDepth {
		return fail(FailureCanonical)
	}
	token, err := decoder.Token()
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
		for decoder.More() {
			nameToken, nameErr := decoder.Token()
			name, nameOK := nameToken.(string)
			if nameErr != nil || !nameOK {
				return fail(FailureCanonical)
			}
			if _, exists := seen[name]; exists {
				return fail(FailureCanonical)
			}
			seen[name] = struct{}{}
			if err := scanValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, endErr := decoder.Token()
		if endErr != nil || end != json.Delim('}') {
			return fail(FailureCanonical)
		}
	case '[':
		for decoder.More() {
			if err := scanValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, endErr := decoder.Token()
		if endErr != nil || end != json.Delim(']') {
			return fail(FailureCanonical)
		}
	default:
		return fail(FailureCanonical)
	}
	return nil
}
