package finalityanchorwitnesshafencev3

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
)

var identifierV3 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
var digestV3 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func NewEnvelopeV3(
	deploymentRootID string,
	clusterEpoch uint64,
	authorizationGeneration uint64,
	canonicalMutationRequest []byte,
) (EnvelopeV3, error) {
	request := append([]byte(nil), canonicalMutationRequest...)
	if !identifierV3.MatchString(deploymentRootID) || clusterEpoch == 0 || authorizationGeneration == 0 ||
		clusterEpoch > uint64(^uint64(0)>>1) || authorizationGeneration > uint64(^uint64(0)>>1) {
		return EnvelopeV3{}, ErrCanonicalV3
	}
	if _, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(request); err != nil {
		return EnvelopeV3{}, ErrCanonicalV3
	}
	digest, err := finalityanchorexactresultv2.MutationRequestSHA256(request)
	if err != nil {
		return EnvelopeV3{}, ErrCanonicalV3
	}
	fields := EnvelopeFieldsV3{
		Schema: EnvelopeSchemaV3, DeploymentRootID: deploymentRootID,
		ClusterEpoch: clusterEpoch, AuthorizationGeneration: authorizationGeneration,
		MutationRequestSHA256: digest,
		MutationRequestBase64: base64.RawURLEncoding.EncodeToString(request),
	}
	raw, err := json.Marshal(fields)
	if err != nil || len(raw) > MaximumEnvelopeV3 {
		return EnvelopeV3{}, ErrCanonicalV3
	}
	return envelopeFromCanonicalV3(raw), nil
}

func ParseCanonicalEnvelopeV3(raw []byte) (EnvelopeV3, error) {
	snapshot := append([]byte(nil), raw...)
	if len(snapshot) < 2 || len(snapshot) > MaximumEnvelopeV3 || !json.Valid(snapshot) {
		return EnvelopeV3{}, ErrCanonicalV3
	}
	decoder := json.NewDecoder(bytes.NewReader(snapshot))
	decoder.DisallowUnknownFields()
	var fields EnvelopeFieldsV3
	if err := decoder.Decode(&fields); err != nil || decoder.More() {
		return EnvelopeV3{}, ErrCanonicalV3
	}
	request, err := base64.RawURLEncoding.Strict().DecodeString(fields.MutationRequestBase64)
	if err != nil {
		return EnvelopeV3{}, ErrCanonicalV3
	}
	rebuilt, err := NewEnvelopeV3(fields.DeploymentRootID, fields.ClusterEpoch, fields.AuthorizationGeneration, request)
	if err != nil || fields.Schema != EnvelopeSchemaV3 || !digestV3.MatchString(fields.MutationRequestSHA256) {
		return EnvelopeV3{}, ErrCanonicalV3
	}
	if !bytes.Equal(snapshot, rebuilt.raw) {
		return EnvelopeV3{}, ErrCanonicalV3
	}
	return rebuilt, nil
}

func envelopeFromCanonicalV3(raw []byte) EnvelopeV3 {
	domain := append([]byte(EnvelopeDigestDomainV3+":"), raw...)
	return EnvelopeV3{raw: append([]byte(nil), raw...), seal: sha256.Sum256(domain)}
}

func (value EnvelopeV3) FieldsV3() (EnvelopeFieldsV3, error) {
	parsed, err := ParseCanonicalEnvelopeV3(value.raw)
	if err != nil || parsed.seal != value.seal {
		return EnvelopeFieldsV3{}, ErrCanonicalV3
	}
	var fields EnvelopeFieldsV3
	if json.Unmarshal(parsed.raw, &fields) != nil {
		return EnvelopeFieldsV3{}, ErrCanonicalV3
	}
	return fields, nil
}

func (value EnvelopeV3) CanonicalCopyV3() ([]byte, error) {
	if _, err := value.FieldsV3(); err != nil {
		return nil, err
	}
	return append([]byte(nil), value.raw...), nil
}

func (value EnvelopeV3) SHA256V3() (string, error) {
	raw, err := value.CanonicalCopyV3()
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(append([]byte(EnvelopeDigestDomainV3+":"), raw...))
	return hex.EncodeToString(digest[:]), nil
}

func (value EnvelopeV3) MutationRequestV2() ([]byte, error) {
	fields, err := value.FieldsV3()
	if err != nil {
		return nil, err
	}
	request, err := base64.RawURLEncoding.Strict().DecodeString(fields.MutationRequestBase64)
	if err != nil {
		return nil, ErrCanonicalV3
	}
	return append([]byte(nil), request...), nil
}
