package finalityanchorwitnessrestorev2

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
)

var controllerSignatureDomainV2 = []byte("W2CPAY_WITNESS_RESTORE_CONTROLLER_ATTESTATION_V2")

func NewControllerAttestationV2(keyID string, manifest ReconciliationManifestV2, privateKey ed25519.PrivateKey) (ControllerAttestationV2, error) {
	if !restoreIdentifierV2.MatchString(keyID) || len(privateKey) != ed25519.PrivateKeySize {
		return ControllerAttestationV2{}, ErrRestoreManifestV2
	}
	raw, e := manifest.CanonicalCopyV2()
	if e != nil {
		return ControllerAttestationV2{}, e
	}
	sha, e := manifest.SHA256V2()
	if e != nil {
		return ControllerAttestationV2{}, e
	}
	sig := ed25519.Sign(privateKey, controllerSignaturePreimageV2(keyID, sha, raw))
	return attestationFromDocumentV2(controllerAttestationDocumentV2{Schema: ControllerAttestationSchemaV2, ControllerKeyID: keyID, ManifestSHA256: sha, ManifestBase64: base64.RawURLEncoding.EncodeToString(raw), SignatureBase64: base64.RawURLEncoding.EncodeToString(sig)})
}
func ParseCanonicalControllerAttestationV2(raw []byte) (ControllerAttestationV2, error) {
	if len(raw) < 2 || len(raw) > MaximumControllerAttestationV2 {
		return ControllerAttestationV2{}, ErrRestoreManifestV2
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var doc controllerAttestationDocumentV2
	if d.Decode(&doc) != nil || ensureJSONEOFV2(d) != nil {
		return ControllerAttestationV2{}, ErrRestoreManifestV2
	}
	v, e := attestationFromDocumentV2(doc)
	if e != nil || !bytes.Equal(v.binding.raw, raw) {
		return ControllerAttestationV2{}, ErrRestoreManifestV2
	}
	return v, nil
}
func attestationFromDocumentV2(d controllerAttestationDocumentV2) (ControllerAttestationV2, error) {
	m, e := base64.RawURLEncoding.DecodeString(d.ManifestBase64)
	if e != nil {
		return ControllerAttestationV2{}, ErrRestoreManifestV2
	}
	s, e := base64.RawURLEncoding.DecodeString(d.SignatureBase64)
	if e != nil || len(s) != ed25519.SignatureSize || d.Schema != ControllerAttestationSchemaV2 || !restoreIdentifierV2.MatchString(d.ControllerKeyID) || !restoreDigestV2.MatchString(d.ManifestSHA256) || d.ManifestSHA256 != digestBytesV2(m) {
		return ControllerAttestationV2{}, ErrRestoreManifestV2
	}
	if _, e = ParseCanonicalReconciliationManifestV2(m); e != nil {
		return ControllerAttestationV2{}, ErrRestoreManifestV2
	}
	r, _ := json.Marshal(d)
	h := digestBytesV2(r)
	b := &controllerAttestationBindingV2{document: d, raw: r, digest: h}
	b.seal = digestBytesV2(bytes.Join([][]byte{[]byte("CONTROLLER_ATTESTATION"), r, []byte(h)}, []byte{0}))
	return ControllerAttestationV2{binding: b}, nil
}
func (v ControllerAttestationV2) snapshotV2() (ControllerAttestationFieldsV2, []byte, error) {
	if v.binding == nil {
		return ControllerAttestationFieldsV2{}, nil, ErrRestoreManifestV2
	}
	r, _ := json.Marshal(v.binding.document)
	seal := digestBytesV2(bytes.Join([][]byte{[]byte("CONTROLLER_ATTESTATION"), v.binding.raw, []byte(v.binding.digest)}, []byte{0}))
	if !bytes.Equal(r, v.binding.raw) || subtle.ConstantTimeCompare([]byte(v.binding.digest), []byte(digestBytesV2(v.binding.raw))) != 1 || subtle.ConstantTimeCompare([]byte(v.binding.seal), []byte(seal)) != 1 {
		return ControllerAttestationFieldsV2{}, nil, ErrRestoreManifestV2
	}
	p, e := ParseCanonicalControllerAttestationV2(v.binding.raw)
	if e != nil || p.binding.document != v.binding.document {
		return ControllerAttestationFieldsV2{}, nil, ErrRestoreManifestV2
	}
	m, _ := base64.RawURLEncoding.DecodeString(v.binding.document.ManifestBase64)
	s, _ := base64.RawURLEncoding.DecodeString(v.binding.document.SignatureBase64)
	return ControllerAttestationFieldsV2{ControllerKeyID: v.binding.document.ControllerKeyID, ManifestSHA256: v.binding.document.ManifestSHA256, ManifestRaw: bytes.Clone(m), Signature: bytes.Clone(s)}, bytes.Clone(v.binding.raw), nil
}
func (v ControllerAttestationV2) FieldsV2() (ControllerAttestationFieldsV2, error) {
	f, _, e := v.snapshotV2()
	return f, e
}
func (v ControllerAttestationV2) CanonicalCopyV2() ([]byte, error) {
	_, r, e := v.snapshotV2()
	return r, e
}
func (v ControllerAttestationV2) SHA256V2() (string, error) {
	if _, _, e := v.snapshotV2(); e != nil {
		return "", e
	}
	return v.binding.digest, nil
}
func VerifyControllerAttestationV2(a ControllerAttestationV2, keyID string, pub ed25519.PublicKey, at uint64) (VerifiedControllerAttestationV2, error) {
	f, _, e := a.snapshotV2()
	if e != nil || keyID != f.ControllerKeyID || len(pub) != ed25519.PublicKeySize || at == 0 || at > MaximumInteroperableUintV2 || !ed25519.Verify(pub, controllerSignaturePreimageV2(f.ControllerKeyID, f.ManifestSHA256, f.ManifestRaw), f.Signature) {
		return VerifiedControllerAttestationV2{}, ErrRestoreManifestV2
	}
	m, e := ParseCanonicalReconciliationManifestV2(f.ManifestRaw)
	if e != nil {
		return VerifiedControllerAttestationV2{}, e
	}
	mf, e := m.FieldsV2()
	if e != nil || at < mf.EvidenceIssuedAtUnixMicros || at >= mf.EvidenceValidThroughUnixMicros {
		return VerifiedControllerAttestationV2{}, ErrRestoreManifestV2
	}
	seal := verifiedAttestationSealV2(f.ManifestSHA256, f.ControllerKeyID, at, mf.EvidenceValidThroughUnixMicros)
	return VerifiedControllerAttestationV2{manifest: m, controllerKeyID: f.ControllerKeyID, verifiedAtUnixMicros: at, validThroughUnixMicros: mf.EvidenceValidThroughUnixMicros, seal: seal}, nil
}
func (v VerifiedControllerAttestationV2) SnapshotV2() (ReconciliationManifestV2, string, uint64, uint64, error) {
	sha, e := v.manifest.SHA256V2()
	if e != nil || v.controllerKeyID == "" || v.verifiedAtUnixMicros == 0 || v.validThroughUnixMicros <= v.verifiedAtUnixMicros || subtle.ConstantTimeCompare([]byte(v.seal), []byte(verifiedAttestationSealV2(sha, v.controllerKeyID, v.verifiedAtUnixMicros, v.validThroughUnixMicros))) != 1 {
		return ReconciliationManifestV2{}, "", 0, 0, ErrRestoreManifestV2
	}
	return v.manifest, v.controllerKeyID, v.verifiedAtUnixMicros, v.validThroughUnixMicros, nil
}
func controllerSignaturePreimageV2(keyID, sha string, raw []byte) []byte {
	return bytes.Join([][]byte{controllerSignatureDomainV2, []byte(keyID), []byte(sha), raw}, []byte{0})
}
func verifiedAttestationSealV2(sha, key string, at, through uint64) string {
	r, _ := json.Marshal([]any{"VERIFIED_CONTROLLER_ATTESTATION", sha, key, at, through})
	return digestBytesV2(r)
}
