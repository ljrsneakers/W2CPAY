package finalityanchorwitnessintentv2

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
)

var identifierV2 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
var digestV2 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var zeroDigestV2 = strings.Repeat("0", sha256.Size*2)
var strictBase64URLV2 = base64.RawURLEncoding.Strict()

type intentSpecSnapshotV2 struct {
	IntentID               string
	EffectID               string
	PrincipalID            string
	StateNamespace         string
	Operation              string
	IdempotencyKey         string
	PrincipalBindingSHA256 string
	MutationRequestSHA256  string
}

type protectedIntentAuthoritySnapshotV2 struct {
	PrincipalID                      string
	AuthorizedEffectID               string
	AuthorizedStateNamespace         string
	AuthorizedPrincipalBindingSHA256 string
	AllowedOperation                 string
	AuthorizedIdempotencyKey         string
	AuthorizedMutationRequestSHA256  string
	CurrentPolicyRevision            uint64
	CurrentWitnessPolicySHA256       string
	EndpointManifestSHA256           string
}

type DurableIntentFieldsV2 struct {
	IntentID                      string
	EffectID                      string
	PrincipalID                   string
	StateNamespace                string
	Operation                     string
	IdempotencyKey                string
	CanonicalRequestRaw           []byte
	MutationRequestSHA256         string
	WitnessEndpointManifestSHA256 string
	WitnessPolicyRevision         uint64
	Phase                         string
}

func NewIntentSpecV2(fields IntentSpecFieldsV2) (IntentSpecV2, error) {
	requestRaw := cloneBytesV2(fields.CanonicalRequestRaw)
	request, requestErr := finalityanchorexactresultv2.ParseCanonicalRequestV2(requestRaw)
	requestSHA, digestErr := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if requestErr != nil || digestErr != nil || len(requestRaw) == 0 || len(requestRaw) > MaximumDocumentV2 ||
		!validIdentifierV2(fields.IntentID) || !validNonzeroDigestV2(fields.EffectID) ||
		!validIdentifierV2(fields.PrincipalID) {
		return IntentSpecV2{}, ErrIntentConflictV2
	}
	binding := &intentSpecBindingV2{
		intentID: fields.IntentID, effectID: fields.EffectID, principalID: fields.PrincipalID,
		request: request, requestRaw: requestRaw, requestSHA256: requestSHA,
	}
	binding.seal = sealV2(
		[]byte("INTENT_SPEC"), mustJSONV2(intentSpecSnapshotFromBindingV2(binding)), requestRaw,
	)
	return IntentSpecV2{binding: binding}, nil
}

func (value IntentSpecV2) snapshotV2() (intentSpecSnapshotV2, []byte, error) {
	if value.binding == nil {
		return intentSpecSnapshotV2{}, nil, ErrIntentConflictV2
	}
	snapshot := intentSpecSnapshotFromBindingV2(value.binding)
	_, requestErr := finalityanchorexactresultv2.ParseCanonicalRequestV2(value.binding.requestRaw)
	boundRequestRaw, boundRequestErr := finalityanchorexactresultv2.CanonicalRequestV2(value.binding.request)
	requestSHA, digestErr := finalityanchorexactresultv2.MutationRequestSHA256(value.binding.requestRaw)
	if requestErr != nil || boundRequestErr != nil || digestErr != nil ||
		!bytes.Equal(boundRequestRaw, value.binding.requestRaw) ||
		!constantStringV2(requestSHA, value.binding.requestSHA256) ||
		!constantStringV2(value.binding.seal, sealV2(
			[]byte("INTENT_SPEC"), mustJSONV2(snapshot), value.binding.requestRaw,
		)) {
		return intentSpecSnapshotV2{}, nil, ErrIntentConflictV2
	}
	return snapshot, cloneBytesV2(value.binding.requestRaw), nil
}

// FieldsV2 returns a defensive comparator view after revalidating the sealed
// canonical request and every derived field. A Store must compare this view to
// independently loaded protected authority; it must never trust it as such.
func (value IntentSpecV2) FieldsV2() (IntentSpecViewV2, error) {
	snapshot, requestRaw, err := value.snapshotV2()
	if err != nil {
		return IntentSpecViewV2{}, err
	}
	return IntentSpecViewV2{
		IntentID: snapshot.IntentID, EffectID: snapshot.EffectID, PrincipalID: snapshot.PrincipalID,
		StateNamespace: snapshot.StateNamespace, Operation: snapshot.Operation,
		IdempotencyKey:         snapshot.IdempotencyKey,
		PrincipalBindingSHA256: snapshot.PrincipalBindingSHA256,
		MutationRequestSHA256:  snapshot.MutationRequestSHA256,
		CanonicalRequestRaw:    requestRaw,
	}, nil
}

func intentSpecSnapshotFromBindingV2(binding *intentSpecBindingV2) intentSpecSnapshotV2 {
	return intentSpecSnapshotV2{
		IntentID: binding.intentID, EffectID: binding.effectID, PrincipalID: binding.principalID,
		StateNamespace: binding.request.StateNamespace, Operation: binding.request.Operation,
		IdempotencyKey:         binding.request.IdempotencyKey,
		PrincipalBindingSHA256: binding.request.PrincipalBindingSHA256,
		MutationRequestSHA256:  binding.requestSHA256,
	}
}

func NewEndpointManifestV2(fields EndpointManifestFieldsV2) (EndpointManifestV2, error) {
	document := endpointManifestDocumentV2{
		Schema: EndpointManifestSchemaV2, HTTPSAuthority: fields.HTTPSAuthority,
		ServerName: fields.ServerName, ALPN: fields.ALPN,
		ServerSPKISHA256: fields.ServerSPKISHA256, ServerCABundleSHA256: fields.ServerCABundleSHA256,
		ServerCAGeneration:          fields.ServerCAGeneration,
		ClientPrincipalID:           fields.ClientPrincipalID,
		ClientCertificateSPKISHA256: fields.ClientCertificateSPKISHA256,
		ClientSPKIMappingGeneration: fields.ClientSPKIMappingGeneration,
		WitnessNamespace:            fields.WitnessNamespace, WitnessPolicySHA256: fields.WitnessPolicySHA256,
		PreparePath: fields.PreparePath, FinalizePath: fields.FinalizePath, ResolvePath: fields.ResolvePath,
	}
	if validateEndpointManifestDocumentV2(document) != nil {
		return EndpointManifestV2{}, ErrStoreInvariantV2
	}
	raw := mustJSONV2(document)
	binding := &endpointManifestBindingV2{document: document, raw: raw, digest: sha256V2(raw)}
	binding.seal = sealV2([]byte("ENDPOINT_MANIFEST"), raw, []byte(binding.digest))
	return EndpointManifestV2{binding: binding}, nil
}

func (value EndpointManifestV2) snapshotV2() (endpointManifestDocumentV2, []byte, string, error) {
	if value.binding == nil || validateEndpointManifestDocumentV2(value.binding.document) != nil ||
		!constantStringV2(value.binding.digest, sha256V2(value.binding.raw)) ||
		!bytes.Equal(value.binding.raw, mustJSONV2(value.binding.document)) ||
		!constantStringV2(value.binding.seal, sealV2(
			[]byte("ENDPOINT_MANIFEST"), value.binding.raw, []byte(value.binding.digest),
		)) {
		return endpointManifestDocumentV2{}, nil, "", ErrStoreInvariantV2
	}
	return value.binding.document, cloneBytesV2(value.binding.raw), value.binding.digest, nil
}

func (value EndpointManifestV2) CanonicalCopyV2() ([]byte, error) {
	_, raw, _, err := value.snapshotV2()
	return raw, err
}

func (value EndpointManifestV2) SHA256V2() (string, error) {
	_, _, digest, err := value.snapshotV2()
	return digest, err
}

// FieldsV2 returns a defensive comparator view after revalidating the
// content-addressed canonical manifest and its seal. The view is not proof
// that the manifest is current protected policy.
func (value EndpointManifestV2) FieldsV2() (EndpointManifestFieldsV2, error) {
	document, _, _, err := value.snapshotV2()
	if err != nil {
		return EndpointManifestFieldsV2{}, err
	}
	return EndpointManifestFieldsV2{
		HTTPSAuthority: document.HTTPSAuthority, ServerName: document.ServerName,
		ALPN: document.ALPN, ServerSPKISHA256: document.ServerSPKISHA256,
		ServerCABundleSHA256:        document.ServerCABundleSHA256,
		ServerCAGeneration:          document.ServerCAGeneration,
		ClientPrincipalID:           document.ClientPrincipalID,
		ClientCertificateSPKISHA256: document.ClientCertificateSPKISHA256,
		ClientSPKIMappingGeneration: document.ClientSPKIMappingGeneration,
		WitnessNamespace:            document.WitnessNamespace, WitnessPolicySHA256: document.WitnessPolicySHA256,
		PreparePath: document.PreparePath, FinalizePath: document.FinalizePath,
		ResolvePath: document.ResolvePath,
	}, nil
}

func NewProtectedIntentAuthorityV2(fields ProtectedIntentAuthorityFieldsV2) (ProtectedIntentAuthorityV2, error) {
	manifestValue := fields.EndpointManifest
	manifestDocument, _, manifestDigest, manifestErr := fields.EndpointManifest.snapshotV2()
	if manifestErr != nil || !validIdentifierV2(fields.PrincipalID) ||
		!validNonzeroDigestV2(fields.AuthorizedEffectID) ||
		!validIdentifierV2(fields.AuthorizedStateNamespace) ||
		!validNonzeroDigestV2(fields.AuthorizedPrincipalBindingSHA256) ||
		!validOperationV2(fields.AllowedOperation) ||
		!validIdentifierV2(fields.AuthorizedIdempotencyKey) ||
		!validNonzeroDigestV2(fields.AuthorizedMutationRequestSHA256) ||
		!validCounterV2(fields.CurrentPolicyRevision) ||
		!validNonzeroDigestV2(fields.CurrentWitnessPolicySHA256) ||
		manifestDocument.ClientPrincipalID != fields.PrincipalID ||
		manifestDocument.WitnessNamespace != fields.AuthorizedStateNamespace ||
		!constantStringV2(manifestDocument.WitnessPolicySHA256, fields.CurrentWitnessPolicySHA256) {
		return ProtectedIntentAuthorityV2{}, ErrStoreInvariantV2
	}
	snapshot := protectedIntentAuthoritySnapshotV2{
		PrincipalID: fields.PrincipalID, AuthorizedEffectID: fields.AuthorizedEffectID,
		AuthorizedStateNamespace:         fields.AuthorizedStateNamespace,
		AuthorizedPrincipalBindingSHA256: fields.AuthorizedPrincipalBindingSHA256,
		AllowedOperation:                 fields.AllowedOperation,
		AuthorizedIdempotencyKey:         fields.AuthorizedIdempotencyKey,
		AuthorizedMutationRequestSHA256:  fields.AuthorizedMutationRequestSHA256,
		CurrentPolicyRevision:            fields.CurrentPolicyRevision,
		CurrentWitnessPolicySHA256:       fields.CurrentWitnessPolicySHA256,
		EndpointManifestSHA256:           manifestDigest,
	}
	fields.EndpointManifest = EndpointManifestV2{}
	binding := &protectedIntentAuthorityBindingV2{fields: fields, manifest: manifestValue}
	binding.seal = sealV2([]byte("PROTECTED_AUTHORITY"), mustJSONV2(snapshot), []byte(manifestDigest))
	return ProtectedIntentAuthorityV2{binding: binding}, nil
}

func (value ProtectedIntentAuthorityV2) snapshotV2() (
	protectedIntentAuthoritySnapshotV2,
	EndpointManifestV2,
	error,
) {
	if value.binding == nil {
		return protectedIntentAuthoritySnapshotV2{}, EndpointManifestV2{}, ErrStoreInvariantV2
	}
	manifestDocument, _, manifestDigest, manifestErr := value.binding.manifest.snapshotV2()
	fields := value.binding.fields
	snapshot := protectedIntentAuthoritySnapshotV2{
		PrincipalID: fields.PrincipalID, AuthorizedEffectID: fields.AuthorizedEffectID,
		AuthorizedStateNamespace:         fields.AuthorizedStateNamespace,
		AuthorizedPrincipalBindingSHA256: fields.AuthorizedPrincipalBindingSHA256,
		AllowedOperation:                 fields.AllowedOperation,
		AuthorizedIdempotencyKey:         fields.AuthorizedIdempotencyKey,
		AuthorizedMutationRequestSHA256:  fields.AuthorizedMutationRequestSHA256,
		CurrentPolicyRevision:            fields.CurrentPolicyRevision,
		CurrentWitnessPolicySHA256:       fields.CurrentWitnessPolicySHA256,
		EndpointManifestSHA256:           manifestDigest,
	}
	if manifestErr != nil || manifestDocument.ClientPrincipalID != fields.PrincipalID ||
		manifestDocument.WitnessNamespace != fields.AuthorizedStateNamespace ||
		!constantStringV2(manifestDocument.WitnessPolicySHA256, fields.CurrentWitnessPolicySHA256) ||
		!constantStringV2(value.binding.seal, sealV2(
			[]byte("PROTECTED_AUTHORITY"), mustJSONV2(snapshot), []byte(manifestDigest),
		)) {
		return protectedIntentAuthoritySnapshotV2{}, EndpointManifestV2{}, ErrStoreInvariantV2
	}
	manifest, err := NewEndpointManifestV2(EndpointManifestFieldsV2{
		HTTPSAuthority: manifestDocument.HTTPSAuthority, ServerName: manifestDocument.ServerName,
		ALPN: manifestDocument.ALPN, ServerSPKISHA256: manifestDocument.ServerSPKISHA256,
		ServerCABundleSHA256:        manifestDocument.ServerCABundleSHA256,
		ServerCAGeneration:          manifestDocument.ServerCAGeneration,
		ClientPrincipalID:           manifestDocument.ClientPrincipalID,
		ClientCertificateSPKISHA256: manifestDocument.ClientCertificateSPKISHA256,
		ClientSPKIMappingGeneration: manifestDocument.ClientSPKIMappingGeneration,
		WitnessNamespace:            manifestDocument.WitnessNamespace, WitnessPolicySHA256: manifestDocument.WitnessPolicySHA256,
		PreparePath: manifestDocument.PreparePath, FinalizePath: manifestDocument.FinalizePath,
		ResolvePath: manifestDocument.ResolvePath,
	})
	if err != nil {
		return protectedIntentAuthoritySnapshotV2{}, EndpointManifestV2{}, ErrStoreInvariantV2
	}
	return snapshot, manifest, nil
}

func newDurableIntentV2(spec IntentSpecV2, authority ProtectedIntentAuthorityV2) (DurableIntentV2, error) {
	specification, requestRaw, specErr := spec.snapshotV2()
	protected, _, authorityErr := authority.snapshotV2()
	if specErr != nil || authorityErr != nil || specification.PrincipalID != protected.PrincipalID ||
		!constantStringV2(specification.EffectID, protected.AuthorizedEffectID) ||
		specification.StateNamespace != protected.AuthorizedStateNamespace ||
		specification.Operation != protected.AllowedOperation ||
		specification.IdempotencyKey != protected.AuthorizedIdempotencyKey ||
		!constantStringV2(specification.MutationRequestSHA256, protected.AuthorizedMutationRequestSHA256) ||
		!constantStringV2(specification.PrincipalBindingSHA256, protected.AuthorizedPrincipalBindingSHA256) {
		return DurableIntentV2{}, ErrIntentConflictV2
	}
	document := durableIntentDocumentV2{
		Schema: IntentSchemaV2, Phase: IntentPhaseResolveOnlyV2,
		IntentID: specification.IntentID, EffectID: specification.EffectID,
		PrincipalID: specification.PrincipalID, StateNamespace: specification.StateNamespace,
		Operation: specification.Operation, IdempotencyKey: specification.IdempotencyKey,
		MutationRequestSHA256:         specification.MutationRequestSHA256,
		MutationRequestBase64:         strictBase64URLV2.EncodeToString(requestRaw),
		WitnessEndpointManifestSHA256: protected.EndpointManifestSHA256,
		WitnessPolicyRevision:         protected.CurrentPolicyRevision,
	}
	return durableIntentFromDocumentV2(document)
}

func ParseCanonicalDurableIntentV2(raw []byte) (DurableIntentV2, error) {
	if len(raw) == 0 || len(raw) > MaximumDurableIntentDocumentV2 {
		return DurableIntentV2{}, ErrStoreInvariantV2
	}
	snapshot := cloneBytesV2(raw)
	document, err := parseCanonicalJSONV2[durableIntentDocumentV2](snapshot)
	if err != nil {
		return DurableIntentV2{}, ErrStoreInvariantV2
	}
	value, err := durableIntentFromDocumentV2(document)
	if err != nil || !bytes.Equal(value.binding.raw, snapshot) {
		return DurableIntentV2{}, ErrStoreInvariantV2
	}
	return value, nil
}

func durableIntentFromDocumentV2(document durableIntentDocumentV2) (DurableIntentV2, error) {
	requestRaw, decodeErr := strictBase64URLV2.DecodeString(document.MutationRequestBase64)
	request, requestErr := finalityanchorexactresultv2.ParseCanonicalRequestV2(requestRaw)
	requestSHA, digestErr := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if decodeErr != nil || requestErr != nil || digestErr != nil || len(requestRaw) == 0 || len(requestRaw) > MaximumDocumentV2 ||
		document.Schema != IntentSchemaV2 || document.Phase != IntentPhaseResolveOnlyV2 ||
		!validIdentifierV2(document.IntentID) || !validNonzeroDigestV2(document.EffectID) ||
		!validIdentifierV2(document.PrincipalID) || !validIdentifierV2(document.StateNamespace) ||
		!validOperationV2(document.Operation) || !validIdentifierV2(document.IdempotencyKey) ||
		!validNonzeroDigestV2(document.MutationRequestSHA256) ||
		!validNonzeroDigestV2(document.WitnessEndpointManifestSHA256) || !validCounterV2(document.WitnessPolicyRevision) ||
		request.StateNamespace != document.StateNamespace || request.Operation != document.Operation ||
		request.IdempotencyKey != document.IdempotencyKey ||
		!constantStringV2(requestSHA, document.MutationRequestSHA256) {
		return DurableIntentV2{}, ErrStoreInvariantV2
	}
	raw := mustJSONV2(document)
	binding := &durableIntentBindingV2{
		document: document, requestRaw: requestRaw, raw: raw, digest: sha256V2(raw),
	}
	binding.seal = sealV2([]byte("DURABLE_INTENT"), raw, requestRaw, []byte(binding.digest))
	return DurableIntentV2{binding: binding}, nil
}

func (value DurableIntentV2) snapshotV2() (DurableIntentFieldsV2, []byte, error) {
	if value.binding == nil || !bytes.Equal(value.binding.raw, mustJSONV2(value.binding.document)) ||
		!constantStringV2(value.binding.digest, sha256V2(value.binding.raw)) ||
		!constantStringV2(value.binding.seal, sealV2(
			[]byte("DURABLE_INTENT"), value.binding.raw, value.binding.requestRaw, []byte(value.binding.digest),
		)) {
		return DurableIntentFieldsV2{}, nil, ErrStoreInvariantV2
	}
	parsed, err := ParseCanonicalDurableIntentV2(value.binding.raw)
	if err != nil || parsed.binding.document != value.binding.document ||
		!bytes.Equal(parsed.binding.requestRaw, value.binding.requestRaw) {
		return DurableIntentFieldsV2{}, nil, ErrStoreInvariantV2
	}
	document := value.binding.document
	return DurableIntentFieldsV2{
		IntentID: document.IntentID, EffectID: document.EffectID, PrincipalID: document.PrincipalID,
		StateNamespace: document.StateNamespace, Operation: document.Operation,
		IdempotencyKey: document.IdempotencyKey, CanonicalRequestRaw: cloneBytesV2(value.binding.requestRaw),
		MutationRequestSHA256:         document.MutationRequestSHA256,
		WitnessEndpointManifestSHA256: document.WitnessEndpointManifestSHA256,
		WitnessPolicyRevision:         document.WitnessPolicyRevision, Phase: document.Phase,
	}, cloneBytesV2(value.binding.raw), nil
}

func (value DurableIntentV2) FieldsV2() (DurableIntentFieldsV2, error) {
	fields, _, err := value.snapshotV2()
	return fields, err
}

func (value DurableIntentV2) CanonicalCopyV2() ([]byte, error) {
	_, raw, err := value.snapshotV2()
	return raw, err
}

func (value DurableIntentV2) SHA256V2() (string, error) {
	if _, _, err := value.snapshotV2(); err != nil {
		return "", err
	}
	return value.binding.digest, nil
}

func NewKnownNewIntentSlotV2(intent DurableIntentV2) (IntentSlotV2, error) {
	return newIntentSlotV2(InsertKnownNewV2, intent)
}

func NewExistingExactIntentSlotV2(intent DurableIntentV2) (IntentSlotV2, error) {
	return newIntentSlotV2(InsertExistingExactV2, intent)
}

func newIntentSlotV2(disposition InsertDispositionV2, intent DurableIntentV2) (IntentSlotV2, error) {
	raw, err := intent.CanonicalCopyV2()
	if err != nil || (disposition != InsertKnownNewV2 && disposition != InsertExistingExactV2) {
		return IntentSlotV2{}, ErrStoreInvariantV2
	}
	binding := &intentSlotBindingV2{disposition: disposition, intent: intent}
	binding.seal = sealV2([]byte("INTENT_SLOT"), []byte(disposition), raw)
	return IntentSlotV2{binding: binding}, nil
}

func (value IntentSlotV2) snapshotV2() (InsertDispositionV2, DurableIntentV2, error) {
	if value.binding == nil {
		return "", DurableIntentV2{}, ErrStoreInvariantV2
	}
	raw, err := value.binding.intent.CanonicalCopyV2()
	if err != nil || (value.binding.disposition != InsertKnownNewV2 && value.binding.disposition != InsertExistingExactV2) ||
		!constantStringV2(value.binding.seal, sealV2(
			[]byte("INTENT_SLOT"), []byte(value.binding.disposition), raw,
		)) {
		return "", DurableIntentV2{}, ErrStoreInvariantV2
	}
	intent, err := ParseCanonicalDurableIntentV2(raw)
	if err != nil {
		return "", DurableIntentV2{}, ErrStoreInvariantV2
	}
	return value.binding.disposition, intent, nil
}

func validateEndpointManifestDocumentV2(value endpointManifestDocumentV2) error {
	host, port, authorityOK := splitAuthorityV2(value.HTTPSAuthority)
	if value.Schema != EndpointManifestSchemaV2 || !authorityOK || host != value.ServerName ||
		!validDNSNameV2(value.ServerName) || value.ALPN != RequiredALPNV2 ||
		!validNonzeroDigestV2(value.ServerSPKISHA256) || !validNonzeroDigestV2(value.ServerCABundleSHA256) ||
		!validCounterV2(value.ServerCAGeneration) ||
		!validIdentifierV2(value.ClientPrincipalID) || !validNonzeroDigestV2(value.ClientCertificateSPKISHA256) ||
		!validCounterV2(value.ClientSPKIMappingGeneration) || !validIdentifierV2(value.WitnessNamespace) ||
		!validNonzeroDigestV2(value.WitnessPolicySHA256) ||
		value.PreparePath != RequiredPreparePathV2 || value.FinalizePath != RequiredFinalizePathV2 ||
		value.ResolvePath != RequiredResolvePathV2 || port < 1 || port > 65535 {
		return ErrStoreInvariantV2
	}
	return nil
}

func splitAuthorityV2(value string) (string, int, bool) {
	if value != strings.ToLower(value) || strings.ContainsAny(value, " /?#@[]") {
		return "", 0, false
	}
	separator := strings.LastIndexByte(value, ':')
	if separator < 1 || separator == len(value)-1 {
		return "", 0, false
	}
	host := value[:separator]
	portText := value[separator+1:]
	port, err := strconv.Atoi(portText)
	return host, port, err == nil && portText == strconv.Itoa(port) && validDNSNameV2(host)
}

func validDNSNameV2(value string) bool {
	if len(value) < 4 || len(value) > 253 || value != strings.ToLower(value) ||
		strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") {
		return false
	}
	labels := strings.Split(value, ".")
	if len(labels) < 2 || canonicalIPv4LiteralV2(labels) {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || !asciiAlphaNumericV2(label[0]) ||
			!asciiAlphaNumericV2(label[len(label)-1]) {
			return false
		}
		for index := 1; index < len(label)-1; index++ {
			if !asciiAlphaNumericV2(label[index]) && label[index] != '-' {
				return false
			}
		}
	}
	return true
}

// canonicalIPv4LiteralV2 mirrors the only IP-literal form that can otherwise
// pass the DNS character grammar. Leading-zero forms are not canonical IPv4
// literals and remain ordinary DNS names, matching the transport validator.
func canonicalIPv4LiteralV2(labels []string) bool {
	if len(labels) != 4 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 3 || len(label) > 1 && label[0] == '0' {
			return false
		}
		value := 0
		for index := range label {
			if label[index] < '0' || label[index] > '9' {
				return false
			}
			value = value*10 + int(label[index]-'0')
		}
		if value > 255 {
			return false
		}
	}
	return true
}

func asciiAlphaNumericV2(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= '0' && value <= '9'
}

func validIdentifierV2(value string) bool { return identifierV2.MatchString(value) }
func validNonzeroDigestV2(value string) bool {
	return digestV2.MatchString(value) && value != zeroDigestV2
}
func validCounterV2(value uint64) bool { return value > 0 && value <= math.MaxInt64 }
func validOperationV2(value string) bool {
	return value == finalityanchorexactresultv2.OperationPrepare || value == finalityanchorexactresultv2.OperationFinalize
}

func parseCanonicalJSONV2[T any](raw []byte) (T, error) {
	var zero T
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var value T
	if err := decoder.Decode(&value); err != nil {
		return zero, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF || !bytes.Equal(raw, mustJSONV2(value)) {
		return zero, ErrStoreInvariantV2
	}
	return value, nil
}

func sha256V2(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func sealV2(parts ...[]byte) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("W2CPAY_FINALITY_ANCHOR_WITNESS_INTENT_V2"))
	for _, part := range parts {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		_, _ = hash.Write(size[:])
		_, _ = hash.Write(part)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func constantStringV2(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func mustJSONV2(value any) []byte {
	raw, _ := json.Marshal(value)
	return raw
}

func cloneBytesV2(raw []byte) []byte { return append([]byte(nil), raw...) }
