package finalityanchorwitnessdispatchv2

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessclientv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

type protectedEndpointSnapshotV2 struct {
	manifestFields    finalityanchorwitnessintentv2.EndpointManifestFieldsV2
	manifestSHA256    string
	policyRevision    uint64
	policySHA256      string
	caGeneration      uint64
	mappingGeneration uint64
	caPool            *x509.CertPool
	clientCertificate tls.Certificate
}

func NewProtectedCurrentEndpointV2(fields ProtectedCurrentEndpointFieldsV2) (ProtectedCurrentEndpointV2, error) {
	manifest := fields.EndpointManifest
	caRaw := append([]byte(nil), fields.CanonicalServerCABundleRaw...)
	certificate := cloneCertificateV2(fields.ClientCertificate)
	fields.EndpointManifest = finalityanchorwitnessintentv2.EndpointManifestV2{}
	fields.CanonicalServerCABundleRaw = nil
	fields.ClientCertificate = tls.Certificate{}
	binding := &protectedCurrentEndpointBindingV2{
		fields: fields, manifest: manifest, caBundleRaw: caRaw, clientCertificate: certificate,
	}
	value := ProtectedCurrentEndpointV2{binding: binding}
	snapshot, manifestRaw, certificateFingerprint, err := value.validatePartsV2()
	if err != nil {
		return ProtectedCurrentEndpointV2{}, err
	}
	binding.seal = endpointSealV2(snapshot, manifestRaw, caRaw, certificateFingerprint)
	return value, nil
}

func (value ProtectedCurrentEndpointV2) snapshotV2() (protectedEndpointSnapshotV2, error) {
	snapshot, manifestRaw, certificateFingerprint, err := value.validatePartsV2()
	if err != nil || value.binding == nil || !constantStringV2(
		value.binding.seal, endpointSealV2(snapshot, manifestRaw, value.binding.caBundleRaw, certificateFingerprint),
	) {
		return protectedEndpointSnapshotV2{}, ErrEndpointInvariantV2
	}
	return snapshot, nil
}

func (value ProtectedCurrentEndpointV2) validatePartsV2() (
	protectedEndpointSnapshotV2,
	[]byte,
	string,
	error,
) {
	if value.binding == nil {
		return protectedEndpointSnapshotV2{}, nil, "", ErrEndpointInvariantV2
	}
	manifestFields, err := value.binding.manifest.FieldsV2()
	if err != nil {
		return protectedEndpointSnapshotV2{}, nil, "", ErrEndpointInvariantV2
	}
	manifestRaw, err := value.binding.manifest.CanonicalCopyV2()
	if err != nil {
		return protectedEndpointSnapshotV2{}, nil, "", ErrEndpointInvariantV2
	}
	manifestSHA, err := value.binding.manifest.SHA256V2()
	if err != nil {
		return protectedEndpointSnapshotV2{}, nil, "", ErrEndpointInvariantV2
	}
	fields := value.binding.fields
	if finalityanchorwitnessintentv2.RequiredALPNV2 != "http/1.1" ||
		finalityanchorwitnessintentv2.RequiredPreparePathV2 != finalityanchorwitnessclientv2.PreparePathV2 ||
		finalityanchorwitnessintentv2.RequiredFinalizePathV2 != finalityanchorwitnessclientv2.FinalizePathV2 ||
		finalityanchorwitnessintentv2.RequiredResolvePathV2 != finalityanchorwitnessclientv2.ResolvePathV2 {
		return protectedEndpointSnapshotV2{}, nil, "", ErrEndpointInvariantV2
	}
	if fields.CurrentPolicyRevision == 0 || fields.CurrentPolicyRevision > math.MaxInt64 ||
		fields.CurrentServerCAGeneration == 0 || fields.CurrentServerCAGeneration > math.MaxInt64 ||
		fields.CurrentClientSPKIMappingGeneration == 0 || fields.CurrentClientSPKIMappingGeneration > math.MaxInt64 ||
		!constantStringV2(fields.CurrentWitnessPolicySHA256, manifestFields.WitnessPolicySHA256) ||
		fields.CurrentServerCAGeneration != manifestFields.ServerCAGeneration ||
		fields.CurrentClientSPKIMappingGeneration != manifestFields.ClientSPKIMappingGeneration ||
		manifestFields.ALPN != finalityanchorwitnessintentv2.RequiredALPNV2 ||
		manifestFields.PreparePath != finalityanchorwitnessintentv2.RequiredPreparePathV2 ||
		manifestFields.FinalizePath != finalityanchorwitnessintentv2.RequiredFinalizePathV2 ||
		manifestFields.ResolvePath != finalityanchorwitnessintentv2.RequiredResolvePathV2 {
		return protectedEndpointSnapshotV2{}, nil, "", ErrEndpointInvariantV2
	}
	caPool, err := parseCanonicalServerCABundleV2(value.binding.caBundleRaw)
	if err != nil || !constantStringV2(sha256HexV2(value.binding.caBundleRaw), manifestFields.ServerCABundleSHA256) {
		return protectedEndpointSnapshotV2{}, nil, "", ErrEndpointInvariantV2
	}
	certificate, leafSPKI, fingerprint, err := validateClientCertificateV2(value.binding.clientCertificate)
	if err != nil || !constantStringV2(leafSPKI, manifestFields.ClientCertificateSPKISHA256) {
		return protectedEndpointSnapshotV2{}, nil, "", ErrEndpointInvariantV2
	}
	return protectedEndpointSnapshotV2{
		manifestFields: manifestFields, manifestSHA256: manifestSHA,
		policyRevision: fields.CurrentPolicyRevision, policySHA256: fields.CurrentWitnessPolicySHA256,
		caGeneration:      fields.CurrentServerCAGeneration,
		mappingGeneration: fields.CurrentClientSPKIMappingGeneration,
		caPool:            caPool, clientCertificate: certificate,
	}, manifestRaw, fingerprint, nil
}

func (snapshot protectedEndpointSnapshotV2) clientConfigV2() finalityanchorwitnessclientv2.ConfigV2 {
	fields := snapshot.manifestFields
	config := finalityanchorwitnessclientv2.DefaultConfigV2(
		"https://"+fields.HTTPSAuthority,
		fields.ServerName,
		fields.ServerSPKISHA256,
		fields.ClientPrincipalID,
	)
	config.RootCAs = snapshot.caPool.Clone()
	config.ClientCertificate = cloneCertificateV2(snapshot.clientCertificate)
	config.MutationTimeout = ClientMutationBudgetV2
	config.ResolveBudget = ClientResolveBudgetV2
	return config
}

func validateClientCertificateV2(input tls.Certificate) (tls.Certificate, string, string, error) {
	if len(input.Certificate) == 0 || len(input.Certificate) > MaximumClientCertificateChainV2 || input.PrivateKey == nil {
		return tls.Certificate{}, "", "", ErrEndpointInvariantV2
	}
	certificate := cloneCertificateV2(input)
	var total int
	for index, der := range certificate.Certificate {
		total += len(der)
		parsed, err := x509.ParseCertificate(der)
		if err != nil || !bytes.Equal(parsed.Raw, der) || total > MaximumServerCABundleV2 {
			return tls.Certificate{}, "", "", ErrEndpointInvariantV2
		}
		if index == 0 {
			certificate.Leaf = parsed
		}
	}
	leaf := certificate.Leaf
	if leaf == nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !hasClientAuthUsageV2(leaf.ExtKeyUsage) {
		return tls.Certificate{}, "", "", ErrEndpointInvariantV2
	}
	signer, ok := certificate.PrivateKey.(crypto.Signer)
	if !ok || signer == nil || signer.Public() == nil {
		return tls.Certificate{}, "", "", ErrEndpointInvariantV2
	}
	signerSPKI, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(signerSPKI, leaf.RawSubjectPublicKeyInfo) {
		return tls.Certificate{}, "", "", ErrEndpointInvariantV2
	}
	leafSPKI := sha256HexV2(leaf.RawSubjectPublicKeyInfo)
	fingerprint := certificateFingerprintV2(certificate, signerSPKI)
	return certificate, leafSPKI, fingerprint, nil
}

func hasClientAuthUsageV2(usages []x509.ExtKeyUsage) bool {
	for _, usage := range usages {
		if usage == x509.ExtKeyUsageClientAuth {
			return true
		}
	}
	return false
}

func cloneCertificateV2(value tls.Certificate) tls.Certificate {
	cloned := value
	cloned.Certificate = make([][]byte, len(value.Certificate))
	for index := range value.Certificate {
		cloned.Certificate[index] = append([]byte(nil), value.Certificate[index]...)
	}
	cloned.OCSPStaple = append([]byte(nil), value.OCSPStaple...)
	cloned.SignedCertificateTimestamps = make([][]byte, len(value.SignedCertificateTimestamps))
	for index := range value.SignedCertificateTimestamps {
		cloned.SignedCertificateTimestamps[index] = append([]byte(nil), value.SignedCertificateTimestamps[index]...)
	}
	cloned.SupportedSignatureAlgorithms = append([]tls.SignatureScheme(nil), value.SupportedSignatureAlgorithms...)
	cloned.Leaf = nil
	return cloned
}

func certificateFingerprintV2(certificate tls.Certificate, signerSPKI []byte) string {
	hash := sha256.New()
	writeFramedV2(hash, []byte("W2CPAY_WITNESS_DISPATCH_CLIENT_CERTIFICATE_V2"))
	for _, der := range certificate.Certificate {
		writeFramedV2(hash, der)
	}
	writeFramedV2(hash, signerSPKI)
	writeFramedV2(hash, certificate.OCSPStaple)
	for _, value := range certificate.SignedCertificateTimestamps {
		writeFramedV2(hash, value)
	}
	for _, value := range certificate.SupportedSignatureAlgorithms {
		var encoded [2]byte
		binary.BigEndian.PutUint16(encoded[:], uint16(value))
		writeFramedV2(hash, encoded[:])
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func endpointSealV2(snapshot protectedEndpointSnapshotV2, manifestRaw, caRaw []byte, certificateFingerprint string) string {
	fields := struct {
		ManifestSHA256         string `json:"manifest_sha256"`
		PolicyRevision         uint64 `json:"policy_revision"`
		PolicySHA256           string `json:"policy_sha256"`
		CAGeneration           uint64 `json:"ca_generation"`
		MappingGeneration      uint64 `json:"mapping_generation"`
		CertificateFingerprint string `json:"certificate_fingerprint"`
	}{
		ManifestSHA256: snapshot.manifestSHA256, PolicyRevision: snapshot.policyRevision,
		PolicySHA256: snapshot.policySHA256, CAGeneration: snapshot.caGeneration,
		MappingGeneration: snapshot.mappingGeneration, CertificateFingerprint: certificateFingerprint,
	}
	encoded, _ := json.Marshal(fields)
	hash := sha256.New()
	writeFramedV2(hash, []byte("W2CPAY_WITNESS_DISPATCH_PROTECTED_ENDPOINT_V2"))
	writeFramedV2(hash, encoded)
	writeFramedV2(hash, manifestRaw)
	writeFramedV2(hash, caRaw)
	return hex.EncodeToString(hash.Sum(nil))
}

func writeFramedV2(hash interface{ Write([]byte) (int, error) }, value []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = hash.Write(length[:])
	_, _ = hash.Write(value)
}

func sha256HexV2(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

func constantStringV2(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func (ProtectedCurrentEndpointV2) MarshalJSON() ([]byte, error)   { return nil, ErrNotSerializableV2 }
func (*ProtectedCurrentEndpointV2) UnmarshalJSON([]byte) error    { return ErrNotSerializableV2 }
func (ProtectedCurrentEndpointV2) MarshalBinary() ([]byte, error) { return nil, ErrNotSerializableV2 }
func (*ProtectedCurrentEndpointV2) UnmarshalBinary([]byte) error  { return ErrNotSerializableV2 }
func (ProtectedCurrentEndpointV2) MarshalText() ([]byte, error)   { return nil, ErrNotSerializableV2 }
func (*ProtectedCurrentEndpointV2) UnmarshalText([]byte) error    { return ErrNotSerializableV2 }

// Format prevents recursive fmt rendering from exposing certificate or private
// key material. Every verb and flag has one fixed redacted representation.
func (ProtectedCurrentEndpointV2) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<redacted>")
}

func (ProtectedCurrentEndpointV2) String() string { return "<redacted>" }
