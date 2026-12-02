package finalityanchorwitnessrestorev2

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
)

var restoreIdentifierV2 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
var restoreDigestV2 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func NewReconciliationManifestV2(fields ReconciliationManifestFieldsV2) (ReconciliationManifestV2, error) {
	d := documentFromFieldsV2(fields)
	d.Schema = ReconciliationManifestSchemaV2
	return manifestFromDocumentV2(d)
}

func ParseCanonicalReconciliationManifestV2(raw []byte) (ReconciliationManifestV2, error) {
	if len(raw) < 2 || len(raw) > MaximumReconciliationManifestV2 {
		return ReconciliationManifestV2{}, ErrRestoreManifestV2
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var d reconciliationManifestDocumentV2
	if err := decoder.Decode(&d); err != nil {
		return ReconciliationManifestV2{}, ErrRestoreManifestV2
	}
	if err := ensureJSONEOFV2(decoder); err != nil {
		return ReconciliationManifestV2{}, ErrRestoreManifestV2
	}
	v, err := manifestFromDocumentV2(d)
	if err != nil || !bytes.Equal(v.binding.raw, raw) {
		return ReconciliationManifestV2{}, ErrRestoreManifestV2
	}
	return v, nil
}

func manifestFromDocumentV2(d reconciliationManifestDocumentV2) (ReconciliationManifestV2, error) {
	if d.Schema != ReconciliationManifestSchemaV2 || !validFieldsV2(fieldsFromDocumentV2(d)) {
		return ReconciliationManifestV2{}, ErrRestoreManifestV2
	}
	raw, err := json.Marshal(d)
	if err != nil || len(raw) > MaximumReconciliationManifestV2 {
		return ReconciliationManifestV2{}, ErrRestoreManifestV2
	}
	digest := digestBytesV2(raw)
	b := &reconciliationManifestBindingV2{document: d, raw: raw, digest: digest}
	b.seal = digestBytesV2(bytes.Join([][]byte{[]byte("RESTORE_RECONCILIATION_V2"), raw, []byte(digest)}, []byte{0}))
	return ReconciliationManifestV2{binding: b}, nil
}

func (v ReconciliationManifestV2) snapshotV2() (ReconciliationManifestFieldsV2, []byte, error) {
	if v.binding == nil {
		return ReconciliationManifestFieldsV2{}, nil, ErrRestoreManifestV2
	}
	raw, _ := json.Marshal(v.binding.document)
	seal := digestBytesV2(bytes.Join([][]byte{[]byte("RESTORE_RECONCILIATION_V2"), v.binding.raw, []byte(v.binding.digest)}, []byte{0}))
	if !bytes.Equal(raw, v.binding.raw) || subtle.ConstantTimeCompare([]byte(v.binding.digest), []byte(digestBytesV2(v.binding.raw))) != 1 || subtle.ConstantTimeCompare([]byte(v.binding.seal), []byte(seal)) != 1 {
		return ReconciliationManifestFieldsV2{}, nil, ErrRestoreManifestV2
	}
	parsed, err := ParseCanonicalReconciliationManifestV2(v.binding.raw)
	if err != nil || parsed.binding.document != v.binding.document {
		return ReconciliationManifestFieldsV2{}, nil, ErrRestoreManifestV2
	}
	return fieldsFromDocumentV2(v.binding.document), bytes.Clone(v.binding.raw), nil
}

func (v ReconciliationManifestV2) FieldsV2() (ReconciliationManifestFieldsV2, error) {
	f, _, err := v.snapshotV2()
	return f, err
}
func (v ReconciliationManifestV2) CanonicalCopyV2() ([]byte, error) {
	_, raw, err := v.snapshotV2()
	return raw, err
}
func (v ReconciliationManifestV2) SHA256V2() (string, error) {
	if _, _, err := v.snapshotV2(); err != nil {
		return "", err
	}
	return v.binding.digest, nil
}

func validFieldsV2(f ReconciliationManifestFieldsV2) bool {
	digests := []string{f.BackupIdentitySHA256, f.DatabaseClusterIdentitySHA256, f.WitnessPolicySHA256, f.EndpointManifestSHA256, f.ServerCABundleSHA256, f.ClientCertificateSPKISHA256, f.UnresolvedIntentsSHA256, f.DispatchFencesSHA256, f.AdmissionHighWaterSHA256, f.WitnessResultsHighWaterSHA256}
	if !restoreIdentifierV2.MatchString(f.DeploymentRootID) || !restoreIdentifierV2.MatchString(f.PrincipalID) {
		return false
	}
	for _, d := range digests {
		if !restoreDigestV2.MatchString(d) {
			return false
		}
	}
	values := []uint64{f.ExternalIncarnation, f.WitnessAuthorizationGeneration, f.WitnessPolicyRevision, f.ServerCAGeneration, f.ClientMappingGeneration, f.EvidenceIssuedAtUnixMicros, f.EvidenceValidThroughUnixMicros}
	for _, n := range values {
		if n == 0 || n > MaximumInteroperableUintV2 {
			return false
		}
	}
	return f.EvidenceIssuedAtUnixMicros < f.EvidenceValidThroughUnixMicros
}

func ensureJSONEOFV2(d *json.Decoder) error {
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		if err == nil {
			return ErrRestoreManifestV2
		}
		return err
	}
	return nil
}
func digestBytesV2(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

func documentFromFieldsV2(f ReconciliationManifestFieldsV2) reconciliationManifestDocumentV2 {
	return reconciliationManifestDocumentV2{DeploymentRootID: f.DeploymentRootID, ExternalIncarnation: f.ExternalIncarnation, BackupIdentitySHA256: f.BackupIdentitySHA256, DatabaseClusterIdentitySHA256: f.DatabaseClusterIdentitySHA256, PrincipalID: f.PrincipalID, WitnessAuthorizationGeneration: f.WitnessAuthorizationGeneration, WitnessPolicyRevision: f.WitnessPolicyRevision, WitnessPolicySHA256: f.WitnessPolicySHA256, EndpointManifestSHA256: f.EndpointManifestSHA256, ServerCAGeneration: f.ServerCAGeneration, ServerCABundleSHA256: f.ServerCABundleSHA256, ClientMappingGeneration: f.ClientMappingGeneration, ClientCertificateSPKISHA256: f.ClientCertificateSPKISHA256, UnresolvedIntentsSHA256: f.UnresolvedIntentsSHA256, DispatchFencesSHA256: f.DispatchFencesSHA256, AdmissionHighWaterSHA256: f.AdmissionHighWaterSHA256, WitnessResultsHighWaterSHA256: f.WitnessResultsHighWaterSHA256, EvidenceIssuedAtUnixMicros: f.EvidenceIssuedAtUnixMicros, EvidenceValidThroughUnixMicros: f.EvidenceValidThroughUnixMicros}
}
func fieldsFromDocumentV2(d reconciliationManifestDocumentV2) ReconciliationManifestFieldsV2 {
	return ReconciliationManifestFieldsV2{DeploymentRootID: d.DeploymentRootID, ExternalIncarnation: d.ExternalIncarnation, BackupIdentitySHA256: d.BackupIdentitySHA256, DatabaseClusterIdentitySHA256: d.DatabaseClusterIdentitySHA256, PrincipalID: d.PrincipalID, WitnessAuthorizationGeneration: d.WitnessAuthorizationGeneration, WitnessPolicyRevision: d.WitnessPolicyRevision, WitnessPolicySHA256: d.WitnessPolicySHA256, EndpointManifestSHA256: d.EndpointManifestSHA256, ServerCAGeneration: d.ServerCAGeneration, ServerCABundleSHA256: d.ServerCABundleSHA256, ClientMappingGeneration: d.ClientMappingGeneration, ClientCertificateSPKISHA256: d.ClientCertificateSPKISHA256, UnresolvedIntentsSHA256: d.UnresolvedIntentsSHA256, DispatchFencesSHA256: d.DispatchFencesSHA256, AdmissionHighWaterSHA256: d.AdmissionHighWaterSHA256, WitnessResultsHighWaterSHA256: d.WitnessResultsHighWaterSHA256, EvidenceIssuedAtUnixMicros: d.EvidenceIssuedAtUnixMicros, EvidenceValidThroughUnixMicros: d.EvidenceValidThroughUnixMicros}
}
