package finalityanchorwitnessdispatchfencepgv2

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"math"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

type lockedEndpointRowV2 struct {
	durableIntentSHA256, intentID, effectID, principalID, witnessNamespace   string
	operation, idempotencyKey, mutationRequestSHA256, endpointManifestSHA256 string
	policyRevision                                                           int64
	canonicalIntentRaw, canonicalRequestRaw                                  []byte
	currentWitnessPolicySHA256, currentPrincipalBindingSHA256                string
	httpsAuthority, serverName, alpn, serverSPKISHA256                       string
	serverCABundleSHA256                                                     string
	serverCAGeneration                                                       int64
	clientPrincipalID, clientCertificateSPKISHA256                           string
	clientSPKIMappingGeneration                                              int64
	manifestWitnessNamespace, manifestWitnessPolicySHA256                    string
	preparePath, finalizePath, resolvePath                                   string
	manifestRaw                                                              []byte
	manifestSHA256                                                           string
	canonicalServerCABundleRaw                                               []byte
	credentialLocator, mappingPrincipalID                                    string
	mappingGeneration                                                        int64
	mappingClientSPKISHA256                                                  string
	clientCertificateChainDER                                                [][]byte
}

type lockedArmAuthorityRowV2 struct {
	durableIntentSHA256, intentID, effectID, principalID, witnessNamespace   string
	operation, idempotencyKey, mutationRequestSHA256, endpointManifestSHA256 string
	policyRevision                                                           int64
	canonicalIntentRaw, canonicalRequestRaw                                  []byte
	currentWitnessPolicySHA256, currentPrincipalBindingSHA256                string
}

func scanLockedArmAuthorityV2(row rowScannerV2) (lockedArmAuthorityRowV2, error) {
	var value lockedArmAuthorityRowV2
	err := row.Scan(
		&value.durableIntentSHA256, &value.intentID, &value.effectID, &value.principalID,
		&value.witnessNamespace, &value.operation, &value.idempotencyKey,
		&value.mutationRequestSHA256, &value.endpointManifestSHA256, &value.policyRevision,
		&value.canonicalIntentRaw, &value.canonicalRequestRaw,
		&value.currentWitnessPolicySHA256, &value.currentPrincipalBindingSHA256,
	)
	return value, err
}

func (value lockedArmAuthorityRowV2) matchesSelectorV2(
	selector finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,
) bool {
	return constantStringV2(value.durableIntentSHA256, selector.DurableIntentSHA256) &&
		value.intentID == selector.IntentID && constantStringV2(value.effectID, selector.EffectID) &&
		value.principalID == selector.PrincipalID && value.witnessNamespace == selector.WitnessNamespace &&
		value.operation == selector.Operation && value.idempotencyKey == selector.IdempotencyKey &&
		constantStringV2(value.mutationRequestSHA256, selector.MutationRequestSHA256) &&
		constantStringV2(value.endpointManifestSHA256, selector.WitnessEndpointManifestSHA256) &&
		value.policyRevision > 0 && uint64(value.policyRevision) == selector.WitnessPolicyRevision &&
		matchesCanonicalIntentV2(
			value.canonicalIntentRaw, value.canonicalRequestRaw, value.durableIntentSHA256,
			value.currentPrincipalBindingSHA256, selector,
		)
}

type rowScannerV2 interface{ Scan(...any) error }

func scanLockedEndpointV2(row rowScannerV2) (lockedEndpointRowV2, error) {
	var value lockedEndpointRowV2
	err := row.Scan(lockedEndpointDestinationsV2(&value)...)
	return value, err
}

func lockedEndpointDestinationsV2(value *lockedEndpointRowV2) []any {
	return []any{
		&value.durableIntentSHA256, &value.intentID, &value.effectID, &value.principalID,
		&value.witnessNamespace, &value.operation, &value.idempotencyKey,
		&value.mutationRequestSHA256, &value.endpointManifestSHA256, &value.policyRevision,
		&value.canonicalIntentRaw, &value.canonicalRequestRaw,
		&value.currentWitnessPolicySHA256, &value.currentPrincipalBindingSHA256,
		&value.httpsAuthority, &value.serverName, &value.alpn,
		&value.serverSPKISHA256, &value.serverCABundleSHA256, &value.serverCAGeneration,
		&value.clientPrincipalID, &value.clientCertificateSPKISHA256,
		&value.clientSPKIMappingGeneration, &value.manifestWitnessNamespace,
		&value.manifestWitnessPolicySHA256, &value.preparePath, &value.finalizePath,
		&value.resolvePath, &value.manifestRaw, &value.manifestSHA256,
		&value.canonicalServerCABundleRaw, &value.credentialLocator, &value.mappingPrincipalID,
		&value.mappingGeneration, &value.mappingClientSPKISHA256,
		&value.clientCertificateChainDER,
	}
}

func (value lockedEndpointRowV2) matchesSelectorV2(
	selector finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,
) bool {
	return constantStringV2(value.durableIntentSHA256, selector.DurableIntentSHA256) &&
		value.intentID == selector.IntentID && constantStringV2(value.effectID, selector.EffectID) &&
		value.principalID == selector.PrincipalID && value.witnessNamespace == selector.WitnessNamespace &&
		value.operation == selector.Operation && value.idempotencyKey == selector.IdempotencyKey &&
		constantStringV2(value.mutationRequestSHA256, selector.MutationRequestSHA256) &&
		constantStringV2(value.endpointManifestSHA256, selector.WitnessEndpointManifestSHA256) &&
		value.policyRevision > 0 && uint64(value.policyRevision) == selector.WitnessPolicyRevision &&
		value.matchesCanonicalIntentV2(selector)
}

func (value lockedEndpointRowV2) matchesCanonicalIntentV2(
	selector finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,
) bool {
	return matchesCanonicalIntentV2(
		value.canonicalIntentRaw, value.canonicalRequestRaw, value.durableIntentSHA256,
		value.currentPrincipalBindingSHA256, selector,
	)
}

func matchesCanonicalIntentV2(
	canonicalIntentRaw []byte,
	canonicalRequestRaw []byte,
	durableIntentSHA256 string,
	currentPrincipalBindingSHA256 string,
	selector finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,
) bool {
	intent, err := finalityanchorwitnessintentv2.ParseCanonicalDurableIntentV2(canonicalIntentRaw)
	if err != nil {
		return false
	}
	canonical, canonicalErr := intent.CanonicalCopyV2()
	digest, digestErr := intent.SHA256V2()
	fields, fieldsErr := intent.FieldsV2()
	request, requestErr := finalityanchorexactresultv2.ParseCanonicalRequestV2(canonicalRequestRaw)
	return canonicalErr == nil && digestErr == nil && fieldsErr == nil && requestErr == nil &&
		bytes.Equal(canonical, canonicalIntentRaw) &&
		bytes.Equal(fields.CanonicalRequestRaw, canonicalRequestRaw) &&
		constantStringV2(digest, durableIntentSHA256) &&
		fields.IntentID == selector.IntentID && constantStringV2(fields.EffectID, selector.EffectID) &&
		fields.PrincipalID == selector.PrincipalID && fields.StateNamespace == selector.WitnessNamespace &&
		fields.Operation == selector.Operation && fields.IdempotencyKey == selector.IdempotencyKey &&
		request.StateNamespace == selector.WitnessNamespace && request.Operation == selector.Operation &&
		request.IdempotencyKey == selector.IdempotencyKey &&
		constantStringV2(request.PrincipalBindingSHA256, currentPrincipalBindingSHA256) &&
		constantStringV2(fields.MutationRequestSHA256, selector.MutationRequestSHA256) &&
		constantStringV2(fields.WitnessEndpointManifestSHA256, selector.WitnessEndpointManifestSHA256) &&
		fields.WitnessPolicyRevision == selector.WitnessPolicyRevision &&
		fields.Phase == finalityanchorwitnessintentv2.IntentPhaseResolveOnlyV2
}

func (value lockedEndpointRowV2) credentialSelectorV2() (LockedCredentialLocatorV2, error) {
	if !credentialLocatorV2.MatchString(value.credentialLocator) ||
		value.mappingPrincipalID != value.principalID || value.mappingGeneration <= 0 ||
		value.mappingGeneration > math.MaxInt64 ||
		value.mappingGeneration != value.clientSPKIMappingGeneration ||
		!constantStringV2(value.mappingClientSPKISHA256, value.clientCertificateSPKISHA256) ||
		len(value.clientCertificateChainDER) == 0 ||
		len(value.clientCertificateChainDER) > finalityanchorwitnessdispatchv2.MaximumClientCertificateChainV2 {
		return LockedCredentialLocatorV2{}, ErrStoreInvariantV2
	}
	return LockedCredentialLocatorV2{
		credentialLocator:           value.credentialLocator,
		principalID:                 value.mappingPrincipalID,
		mappingGeneration:           uint64(value.mappingGeneration),
		clientCertificateSPKISHA256: value.mappingClientSPKISHA256,
	}, nil
}

func (value lockedEndpointRowV2) prevalidatePublicMaterialV2() (
	finalityanchorwitnessintentv2.EndpointManifestV2,
	error,
) {
	manifest, err := value.manifestV2()
	if err != nil || len(value.canonicalServerCABundleRaw) == 0 ||
		len(value.canonicalServerCABundleRaw) > finalityanchorwitnessdispatchv2.MaximumServerCABundleV2 ||
		!constantStringV2(sha256HexV2(value.canonicalServerCABundleRaw), value.serverCABundleSHA256) ||
		finalityanchorwitnessdispatchv2.ValidateCanonicalServerCABundleV2(
			value.canonicalServerCABundleRaw,
		) != nil || !validPublicClientCertificateChainV2(
		value.clientCertificateChainDER,
		value.clientCertificateSPKISHA256,
	) {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, ErrStoreInvariantV2
	}
	return manifest, nil
}

func (value lockedEndpointRowV2) manifestV2() (
	finalityanchorwitnessintentv2.EndpointManifestV2,
	error,
) {
	if len(value.manifestRaw) == 0 ||
		len(value.manifestRaw) > finalityanchorwitnessdispatchv2.MaximumServerCABundleV2 ||
		value.policyRevision <= 0 || value.policyRevision > math.MaxInt64 ||
		value.serverCAGeneration <= 0 || value.serverCAGeneration > math.MaxInt64 ||
		value.clientSPKIMappingGeneration <= 0 || value.clientSPKIMappingGeneration > math.MaxInt64 ||
		value.manifestSHA256 != value.endpointManifestSHA256 ||
		value.clientPrincipalID != value.principalID ||
		value.manifestWitnessNamespace != value.witnessNamespace ||
		!constantStringV2(value.manifestWitnessPolicySHA256, value.currentWitnessPolicySHA256) {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, ErrStoreInvariantV2
	}
	manifest, err := finalityanchorwitnessintentv2.NewEndpointManifestV2(
		finalityanchorwitnessintentv2.EndpointManifestFieldsV2{
			HTTPSAuthority: value.httpsAuthority, ServerName: value.serverName, ALPN: value.alpn,
			ServerSPKISHA256:            value.serverSPKISHA256,
			ServerCABundleSHA256:        value.serverCABundleSHA256,
			ServerCAGeneration:          uint64(value.serverCAGeneration),
			ClientPrincipalID:           value.clientPrincipalID,
			ClientCertificateSPKISHA256: value.clientCertificateSPKISHA256,
			ClientSPKIMappingGeneration: uint64(value.clientSPKIMappingGeneration),
			WitnessNamespace:            value.manifestWitnessNamespace,
			WitnessPolicySHA256:         value.manifestWitnessPolicySHA256,
			PreparePath:                 value.preparePath,
			FinalizePath:                value.finalizePath,
			ResolvePath:                 value.resolvePath,
		},
	)
	if err != nil {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, ErrStoreInvariantV2
	}
	canonical, canonicalErr := manifest.CanonicalCopyV2()
	digest, digestErr := manifest.SHA256V2()
	if canonicalErr != nil || digestErr != nil || !bytes.Equal(canonical, value.manifestRaw) ||
		!constantStringV2(digest, value.manifestSHA256) {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, ErrStoreInvariantV2
	}
	return manifest, nil
}

func (value lockedEndpointRowV2) protectedEndpointV2(
	manifest finalityanchorwitnessintentv2.EndpointManifestV2,
	certificate tls.Certificate,
) (endpoint finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2, err error) {
	defer func() {
		if recover() != nil {
			endpoint = finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2{}
			err = ErrStoreInvariantV2
		}
	}()
	endpoint, err = finalityanchorwitnessdispatchv2.NewProtectedCurrentEndpointV2(
		finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointFieldsV2{
			CurrentPolicyRevision:              uint64(value.policyRevision),
			CurrentWitnessPolicySHA256:         value.currentWitnessPolicySHA256,
			CurrentServerCAGeneration:          uint64(value.serverCAGeneration),
			CurrentClientSPKIMappingGeneration: uint64(value.clientSPKIMappingGeneration),
			EndpointManifest:                   manifest,
			CanonicalServerCABundleRaw:         append([]byte(nil), value.canonicalServerCABundleRaw...),
			ClientCertificate:                  certificate,
		},
	)
	if err != nil {
		return finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2{}, ErrStoreInvariantV2
	}
	return endpoint, nil
}

func validPublicClientCertificateChainV2(chain [][]byte, expectedLeafSPKI string) bool {
	if len(chain) == 0 || len(chain) > finalityanchorwitnessdispatchv2.MaximumClientCertificateChainV2 {
		return false
	}
	total := 0
	for index, der := range chain {
		total += len(der)
		if len(der) == 0 || total > finalityanchorwitnessdispatchv2.MaximumServerCABundleV2 {
			return false
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil || !bytes.Equal(certificate.Raw, der) {
			return false
		}
		if index == 0 && (certificate.IsCA || certificate.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
			!hasClientAuthV2(certificate.ExtKeyUsage) ||
			!constantStringV2(sha256HexV2(certificate.RawSubjectPublicKeyInfo), expectedLeafSPKI)) {
			return false
		}
	}
	return true
}

func hasClientAuthV2(usages []x509.ExtKeyUsage) bool {
	for _, usage := range usages {
		if usage == x509.ExtKeyUsageClientAuth {
			return true
		}
	}
	return false
}

func selectorFromFenceSpecV2(
	fields finalityanchorwitnessdispatchfencev2.FenceSpecFieldsV2,
) finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2 {
	return finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2{
		DurableIntentSHA256: fields.DurableIntentSHA256,
		IntentID:            fields.IntentID, EffectID: fields.EffectID, PrincipalID: fields.PrincipalID,
		WitnessNamespace: fields.WitnessNamespace, Operation: fields.Operation,
		IdempotencyKey: fields.IdempotencyKey, MutationRequestSHA256: fields.MutationRequestSHA256,
		WitnessEndpointManifestSHA256: fields.WitnessEndpointManifestSHA256,
		WitnessPolicyRevision:         fields.WitnessPolicyRevision,
	}
}

func sha256HexV2(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

func constantStringV2(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func cloneDERChainV2(value [][]byte) [][]byte {
	cloned := make([][]byte, len(value))
	for index := range value {
		cloned[index] = append([]byte(nil), value[index]...)
	}
	return cloned
}
