package finalityanchorwitnesspromotionv3

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorev2"
)

var identifierV3 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
var digestV3 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var requestDomainV3 = []byte("W2CPAY_WITNESS_GENERATION_ADVANCE_REQUEST_V3")
var receiptDomainV3 = []byte("W2CPAY_WITNESS_GENERATION_ADVANCE_RECEIPT_V3")

func NewAdvanceRequestV3(fields AdvanceRequestFieldsV3) (AdvanceRequestV3, error) {
	fields.Schema = AdvanceRequestSchemaV3
	if !identifierV3.MatchString(fields.DeploymentRootID) || !identifierV3.MatchString(fields.PrincipalID) || !digestV3.MatchString(fields.RestoreManifestSHA256) || !digestV3.MatchString(fields.NonceSHA256) ||
		fields.ExternalIncarnation == 0 || fields.PreviousClusterEpoch == 0 || fields.PreviousAuthorizationGeneration == 0 ||
		fields.NewClusterEpoch <= fields.PreviousClusterEpoch || fields.NewAuthorizationGeneration <= fields.PreviousAuthorizationGeneration ||
		fields.ExternalIncarnation > MaximumInteroperableUintV3 || fields.NewClusterEpoch > MaximumInteroperableUintV3 || fields.NewAuthorizationGeneration > MaximumInteroperableUintV3 {
		return AdvanceRequestV3{}, ErrPromotionEvidenceV3
	}
	raw, err := json.Marshal(fields)
	if err != nil || len(raw) > MaximumAdvanceDocumentV3 {
		return AdvanceRequestV3{}, ErrPromotionEvidenceV3
	}
	return requestFromRawV3(raw), nil
}

func ParseCanonicalAdvanceRequestV3(raw []byte) (AdvanceRequestV3, error) {
	copyRaw := bytes.Clone(raw)
	if len(copyRaw) < 2 || len(copyRaw) > MaximumAdvanceDocumentV3 {
		return AdvanceRequestV3{}, ErrPromotionEvidenceV3
	}
	decoder := json.NewDecoder(bytes.NewReader(copyRaw))
	decoder.DisallowUnknownFields()
	var fields AdvanceRequestFieldsV3
	if decoder.Decode(&fields) != nil || ensureEOFV3(decoder) != nil {
		return AdvanceRequestV3{}, ErrPromotionEvidenceV3
	}
	rebuilt, err := NewAdvanceRequestV3(fields)
	if err != nil || fields.Schema != AdvanceRequestSchemaV3 || !bytes.Equal(copyRaw, rebuilt.raw) {
		return AdvanceRequestV3{}, ErrPromotionEvidenceV3
	}
	return rebuilt, nil
}

func NewAdvanceReceiptV3(request AdvanceRequestV3, witnessKeyID string, appliedAt, validThrough uint64, privateKey ed25519.PrivateKey) (AdvanceReceiptV3, error) {
	raw, err := request.CanonicalCopyV3()
	if err != nil {
		return AdvanceReceiptV3{}, err
	}
	requestSHA, _ := request.SHA256V3()
	if !identifierV3.MatchString(witnessKeyID) || len(privateKey) != ed25519.PrivateKeySize || appliedAt == 0 || validThrough <= appliedAt || validThrough > MaximumInteroperableUintV3 {
		return AdvanceReceiptV3{}, ErrPromotionEvidenceV3
	}
	signature := ed25519.Sign(privateKey, receiptPreimageV3(witnessKeyID, requestSHA, raw, appliedAt, validThrough))
	fields := AdvanceReceiptFieldsV3{Schema: AdvanceReceiptSchemaV3, WitnessKeyID: witnessKeyID, AdvanceRequestSHA256: requestSHA, AdvanceRequestBase64: base64.RawURLEncoding.EncodeToString(raw), WitnessAppliedAtUnixMicros: appliedAt, EvidenceValidThroughUnixMicros: validThrough, SignatureBase64: base64.RawURLEncoding.EncodeToString(signature)}
	doc, err := json.Marshal(fields)
	if err != nil || len(doc) > MaximumAdvanceDocumentV3 {
		return AdvanceReceiptV3{}, ErrPromotionEvidenceV3
	}
	return receiptFromRawV3(doc), nil
}

func ParseCanonicalAdvanceReceiptV3(raw []byte) (AdvanceReceiptV3, error) {
	copyRaw := bytes.Clone(raw)
	if len(copyRaw) < 2 || len(copyRaw) > MaximumAdvanceDocumentV3 {
		return AdvanceReceiptV3{}, ErrPromotionEvidenceV3
	}
	decoder := json.NewDecoder(bytes.NewReader(copyRaw))
	decoder.DisallowUnknownFields()
	var fields AdvanceReceiptFieldsV3
	if decoder.Decode(&fields) != nil || ensureEOFV3(decoder) != nil || fields.Schema != AdvanceReceiptSchemaV3 || !identifierV3.MatchString(fields.WitnessKeyID) || !digestV3.MatchString(fields.AdvanceRequestSHA256) {
		return AdvanceReceiptV3{}, ErrPromotionEvidenceV3
	}
	requestRaw, err := base64.RawURLEncoding.Strict().DecodeString(fields.AdvanceRequestBase64)
	if err != nil {
		return AdvanceReceiptV3{}, ErrPromotionEvidenceV3
	}
	request, err := ParseCanonicalAdvanceRequestV3(requestRaw)
	if err != nil {
		return AdvanceReceiptV3{}, ErrPromotionEvidenceV3
	}
	sha, _ := request.SHA256V3()
	sig, sigErr := base64.RawURLEncoding.Strict().DecodeString(fields.SignatureBase64)
	if subtle.ConstantTimeCompare([]byte(sha), []byte(fields.AdvanceRequestSHA256)) != 1 || sigErr != nil || len(sig) != ed25519.SignatureSize || fields.WitnessAppliedAtUnixMicros == 0 || fields.EvidenceValidThroughUnixMicros <= fields.WitnessAppliedAtUnixMicros {
		return AdvanceReceiptV3{}, ErrPromotionEvidenceV3
	}
	canonical, _ := json.Marshal(fields)
	if !bytes.Equal(canonical, copyRaw) {
		return AdvanceReceiptV3{}, ErrPromotionEvidenceV3
	}
	return receiptFromRawV3(copyRaw), nil
}

func VerifyAdvanceReceiptV3(receipt AdvanceReceiptV3, expectedKeyID string, publicKey ed25519.PublicKey, manifest finalityanchorwitnessrestorev2.ReconciliationManifestV2, verifiedAt uint64) (VerifiedAdvanceV3, error) {
	fields, err := receipt.FieldsV3()
	if err != nil || fields.WitnessKeyID != expectedKeyID || len(publicKey) != ed25519.PublicKeySize || verifiedAt == 0 || verifiedAt >= fields.EvidenceValidThroughUnixMicros || verifiedAt < fields.WitnessAppliedAtUnixMicros {
		return VerifiedAdvanceV3{}, ErrPromotionEvidenceV3
	}
	requestRaw, _ := base64.RawURLEncoding.Strict().DecodeString(fields.AdvanceRequestBase64)
	request, err := ParseCanonicalAdvanceRequestV3(requestRaw)
	if err != nil {
		return VerifiedAdvanceV3{}, ErrPromotionEvidenceV3
	}
	requestSHA, _ := request.SHA256V3()
	signature, _ := base64.RawURLEncoding.Strict().DecodeString(fields.SignatureBase64)
	if !ed25519.Verify(publicKey, receiptPreimageV3(fields.WitnessKeyID, requestSHA, requestRaw, fields.WitnessAppliedAtUnixMicros, fields.EvidenceValidThroughUnixMicros), signature) {
		return VerifiedAdvanceV3{}, ErrPromotionEvidenceV3
	}
	manifestSHA, err := manifest.SHA256V2()
	if err != nil {
		return VerifiedAdvanceV3{}, ErrPromotionEvidenceV3
	}
	manifestFields, err := manifest.FieldsV2()
	requestFields, requestErr := request.FieldsV3()
	if err != nil || requestErr != nil || requestFields.RestoreManifestSHA256 != manifestSHA || requestFields.DeploymentRootID != manifestFields.DeploymentRootID || requestFields.PrincipalID != manifestFields.PrincipalID || requestFields.ExternalIncarnation != manifestFields.ExternalIncarnation || requestFields.NewAuthorizationGeneration != manifestFields.WitnessAuthorizationGeneration {
		return VerifiedAdvanceV3{}, ErrPromotionEvidenceV3
	}
	receiptSHA, _ := receipt.SHA256V3()
	seal := verifiedSealV3(requestSHA, receiptSHA, fields.WitnessKeyID, verifiedAt, fields.EvidenceValidThroughUnixMicros)
	return VerifiedAdvanceV3{request: request, witnessKeyID: fields.WitnessKeyID, verifiedAt: verifiedAt, validThrough: fields.EvidenceValidThroughUnixMicros, receiptSHA: receiptSHA, seal: seal}, nil
}

func (v AdvanceRequestV3) FieldsV3() (AdvanceRequestFieldsV3, error) {
	p, err := ParseCanonicalAdvanceRequestV3(v.raw)
	if err != nil || p.seal != v.seal {
		return AdvanceRequestFieldsV3{}, ErrPromotionEvidenceV3
	}
	var f AdvanceRequestFieldsV3
	if json.Unmarshal(p.raw, &f) != nil {
		return f, ErrPromotionEvidenceV3
	}
	return f, nil
}
func (v AdvanceRequestV3) CanonicalCopyV3() ([]byte, error) {
	if _, err := v.FieldsV3(); err != nil {
		return nil, err
	}
	return bytes.Clone(v.raw), nil
}
func (v AdvanceRequestV3) SHA256V3() (string, error) {
	raw, err := v.CanonicalCopyV3()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append(bytes.Clone(requestDomainV3), raw...))
	return hex.EncodeToString(sum[:]), nil
}
func (v AdvanceReceiptV3) FieldsV3() (AdvanceReceiptFieldsV3, error) {
	p, err := ParseCanonicalAdvanceReceiptV3(v.raw)
	if err != nil || p.seal != v.seal {
		return AdvanceReceiptFieldsV3{}, ErrPromotionEvidenceV3
	}
	var f AdvanceReceiptFieldsV3
	if json.Unmarshal(p.raw, &f) != nil {
		return f, ErrPromotionEvidenceV3
	}
	return f, nil
}
func (v AdvanceReceiptV3) CanonicalCopyV3() ([]byte, error) {
	if _, err := v.FieldsV3(); err != nil {
		return nil, err
	}
	return bytes.Clone(v.raw), nil
}
func (v AdvanceReceiptV3) SHA256V3() (string, error) {
	raw, err := v.CanonicalCopyV3()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append(bytes.Clone(receiptDomainV3), raw...))
	return hex.EncodeToString(sum[:]), nil
}
func (v VerifiedAdvanceV3) SnapshotV3() (AdvanceRequestV3, string, uint64, uint64, error) {
	sha, err := v.request.SHA256V3()
	if err != nil || !digestV3.MatchString(v.receiptSHA) || v.witnessKeyID == "" || v.verifiedAt == 0 || v.validThrough <= v.verifiedAt || v.seal != verifiedSealV3(sha, v.receiptSHA, v.witnessKeyID, v.verifiedAt, v.validThrough) {
		return AdvanceRequestV3{}, "", 0, 0, ErrPromotionEvidenceV3
	}
	return v.request, v.witnessKeyID, v.verifiedAt, v.validThrough, nil
}
func (v VerifiedAdvanceV3) ReceiptSHA256V3() (string, error) {
	if _, _, _, _, err := v.SnapshotV3(); err != nil {
		return "", err
	}
	return v.receiptSHA, nil
}

func requestFromRawV3(raw []byte) AdvanceRequestV3 {
	return AdvanceRequestV3{raw: bytes.Clone(raw), seal: sha256.Sum256(append(bytes.Clone(requestDomainV3), raw...))}
}
func receiptFromRawV3(raw []byte) AdvanceReceiptV3 {
	return AdvanceReceiptV3{raw: bytes.Clone(raw), seal: sha256.Sum256(append(bytes.Clone(receiptDomainV3), raw...))}
}
func receiptPreimageV3(key, sha string, raw []byte, at, through uint64) []byte {
	meta, _ := json.Marshal([]any{key, sha, at, through})
	return bytes.Join([][]byte{receiptDomainV3, meta, raw}, []byte{0})
}
func verifiedSealV3(sha, receiptSHA, key string, at, through uint64) [32]byte {
	raw, _ := json.Marshal([]any{"VERIFIED_ADVANCE_V3", sha, receiptSHA, key, at, through})
	return sha256.Sum256(raw)
}
func ensureEOFV3(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return ErrPromotionEvidenceV3
	}
	return nil
}
