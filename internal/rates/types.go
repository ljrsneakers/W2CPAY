package rates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"strings"
	"time"
)

const (
	MaxEvidenceBytes = 16 * 1024
	maxBackendID     = 80
	maxSourceName    = 80
	maxTrustDomain   = 120
	maxPairScopeKey  = 128
	maxExternalEvent = 128
	minCodeLength    = 2
	maxCodeLength    = 20
)

// Pair uses the same direction as Payment Intent pricing: Rate is the number
// of PricingUnit units for exactly one PaymentUnit unit. For example,
// USDT/USD means 1 USDT = Rate USD.
type Pair struct {
	paymentUnit string
	pricingUnit string
}

func NewPair(paymentUnit, pricingUnit string) (Pair, error) {
	if !validCode(paymentUnit) || !validCode(pricingUnit) {
		return Pair{}, ErrInvalidPair
	}
	return Pair{
		paymentUnit: paymentUnit,
		pricingUnit: pricingUnit,
	}, nil
}

func (pair Pair) PaymentUnit() string {
	return pair.paymentUnit
}

func (pair Pair) PricingUnit() string {
	return pair.pricingUnit
}

func (pair Pair) String() string {
	if !pair.Valid() {
		return ""
	}
	return pair.paymentUnit + "/" + pair.pricingUnit
}

func (pair Pair) Valid() bool {
	return validCode(pair.paymentUnit) &&
		validCode(pair.pricingUnit)
}

// PairScope binds a semantic Pair to an opaque persistence/configuration key
// and version. This prevents different chain assets or policy revisions from
// sharing an observation identity.
type PairScope struct {
	key           string
	configVersion int64
	pair          Pair
}

func NewPairScope(
	key string,
	configVersion int64,
	pair Pair,
) (PairScope, error) {
	if !validPairScopeKey(key) ||
		configVersion < 1 ||
		!pair.Valid() {
		return PairScope{}, ErrInvalidPair
	}
	return PairScope{
		key:           key,
		configVersion: configVersion,
		pair:          pair,
	}, nil
}

func (scope PairScope) Key() string {
	return scope.key
}

func (scope PairScope) ConfigVersion() int64 {
	return scope.configVersion
}

func (scope PairScope) Pair() Pair {
	return scope.pair
}

func (scope PairScope) Valid() bool {
	return validPairScopeKey(scope.key) &&
		scope.configVersion >= 1 &&
		scope.pair.Valid()
}

type SourceKind string

const (
	SourceMarket      SourceKind = "MARKET"
	SourceManualFixed SourceKind = "MANUAL_FIXED"
)

func (kind SourceKind) valid() bool {
	return kind == SourceMarket || kind == SourceManualFixed
}

type EvidenceHash [sha256.Size]byte

func (digest EvidenceHash) Hex() string {
	return hex.EncodeToString(digest[:])
}

func (digest EvidenceHash) Valid() bool {
	return digest != EvidenceHash{}
}

// Evidence owns canonical JSON-object evidence only. Provider credentials and
// authorization headers must never be included.
type Evidence struct {
	canonicalJSON []byte
	digest        EvidenceHash
}

func NewEvidence(document []byte) (Evidence, error) {
	canonical, err := canonicalJSONObject(document)
	if err != nil {
		return Evidence{}, ErrInvalidEvidence
	}
	digest := EvidenceHash(sha256.Sum256(canonical))
	return Evidence{
		canonicalJSON: canonical,
		digest:        digest,
	}, nil
}

func (evidence Evidence) JSON() []byte {
	return append([]byte(nil), evidence.canonicalJSON...)
}

func (evidence Evidence) SHA256() EvidenceHash {
	return evidence.digest
}

func (evidence Evidence) Valid() bool {
	if len(evidence.canonicalJSON) == 0 ||
		len(evidence.canonicalJSON) > MaxEvidenceBytes ||
		!evidence.digest.Valid() {
		return false
	}
	canonical, err := canonicalJSONObject(evidence.canonicalJSON)
	return err == nil &&
		bytes.Equal(canonical, evidence.canonicalJSON) &&
		EvidenceHash(sha256.Sum256(canonical)) == evidence.digest
}

// FetchRequest cannot be populated with a provider-declared source identity;
// SourceName, TrustDomain, and SourceKind come only from Registration.
type FetchRequest struct {
	pair Pair
}

func (request FetchRequest) Pair() Pair {
	return request.pair
}

func (request FetchRequest) PaymentUnit() string {
	return request.pair.paymentUnit
}

func (request FetchRequest) PricingUnit() string {
	return request.pair.pricingUnit
}

type FetchResponse struct {
	ExternalEventID  string
	Rate             string
	ObservedAt       time.Time
	SourceValidUntil time.Time
	EvidenceJSON     []byte
}

type Provider interface {
	Fetch(context.Context, FetchRequest) (FetchResponse, error)
}

type ProviderFunc func(
	context.Context,
	FetchRequest,
) (FetchResponse, error)

func (function ProviderFunc) Fetch(
	ctx context.Context,
	request FetchRequest,
) (FetchResponse, error) {
	return function(ctx, request)
}

type ObservationKey [sha256.Size]byte

func (key ObservationKey) Hex() string {
	return hex.EncodeToString(key[:])
}

func (key ObservationKey) Valid() bool {
	return key != ObservationKey{}
}

type ContentFingerprint [sha256.Size]byte

func (fingerprint ContentFingerprint) Hex() string {
	return hex.EncodeToString(fingerprint[:])
}

func (fingerprint ContentFingerprint) Valid() bool {
	return fingerprint != ContentFingerprint{}
}

type Observation struct {
	backendID        string
	sourceName       string
	trustDomain      string
	sourceKind       SourceKind
	scope            PairScope
	externalEventID  string
	rate             Decimal
	observedAt       time.Time
	sourceValidUntil time.Time
	evidence         Evidence
	key              ObservationKey
	content          ContentFingerprint
}

func (observation Observation) BackendID() string {
	return observation.backendID
}

func (observation Observation) SourceName() string {
	return observation.sourceName
}

func (observation Observation) TrustDomain() string {
	return observation.trustDomain
}

func (observation Observation) SourceKind() SourceKind {
	return observation.sourceKind
}

func (observation Observation) Scope() PairScope {
	return observation.scope
}

func (observation Observation) Rate() Decimal {
	return observation.rate
}

func (observation Observation) ExternalEventID() string {
	return observation.externalEventID
}

func (observation Observation) ObservedAt() time.Time {
	return observation.observedAt
}

func (observation Observation) SourceValidUntil() time.Time {
	return observation.sourceValidUntil
}

func (observation Observation) Evidence() Evidence {
	return Evidence{
		canonicalJSON: observation.evidence.JSON(),
		digest:        observation.evidence.digest,
	}
}

func (observation Observation) Key() ObservationKey {
	return observation.key
}

func (observation Observation) ContentFingerprint() ContentFingerprint {
	return observation.content
}

func (observation Observation) Valid() bool {
	return validBackendID(observation.backendID) &&
		validSourceName(observation.sourceName) &&
		validTrustDomain(observation.trustDomain) &&
		observation.sourceKind.valid() &&
		observation.scope.Valid() &&
		validExternalEventID(observation.externalEventID) &&
		observation.rate.Positive() &&
		!observation.observedAt.IsZero() &&
		observation.sourceValidUntil.After(observation.observedAt) &&
		observation.evidence.Valid() &&
		observation.key.Valid() &&
		observation.content.Valid() &&
		observation.key == observationIdentityKey(
			observation.scope,
			observation.sourceName,
			observation.externalEventID,
		) &&
		observation.content == observationContentFingerprint(
			observation.key,
			observation.trustDomain,
			observation.sourceKind,
			observation.rate,
			observation.observedAt,
			observation.sourceValidUntil,
			observation.evidence.digest,
		)
}

func newObservation(
	backendID string,
	sourceName string,
	trustDomain string,
	sourceKind SourceKind,
	scope PairScope,
	externalEventID string,
	rate Decimal,
	observedAt time.Time,
	sourceValidUntil time.Time,
	evidence Evidence,
) Observation {
	// PostgreSQL timestamptz persists microseconds. Normalize the evidence
	// content before deriving its fingerprint.
	observedAt = observedAt.UTC().Round(time.Microsecond)
	sourceValidUntil = sourceValidUntil.UTC().Round(time.Microsecond)
	key := observationIdentityKey(scope, sourceName, externalEventID)
	return Observation{
		backendID:        backendID,
		sourceName:       sourceName,
		trustDomain:      trustDomain,
		sourceKind:       sourceKind,
		scope:            scope,
		externalEventID:  externalEventID,
		rate:             rate,
		observedAt:       observedAt,
		sourceValidUntil: sourceValidUntil,
		evidence:         evidence,
		key:              key,
		content: observationContentFingerprint(
			key,
			trustDomain,
			sourceKind,
			rate,
			observedAt,
			sourceValidUntil,
			evidence.digest,
		),
	}
}

type ObservationRelation string

const (
	ObservationDistinct  ObservationRelation = "DISTINCT"
	ObservationDuplicate ObservationRelation = "DUPLICATE"
	ObservationConflict  ObservationRelation = "CONFLICT"
)

// CompareObservations distinguishes a safe duplicate from a conflicting
// replay of the same database-authoritative natural key.
func CompareObservations(
	existing Observation,
	incoming Observation,
) (ObservationRelation, error) {
	if !existing.Valid() || !incoming.Valid() {
		return "", ErrInvalidObservation
	}
	if existing.key != incoming.key {
		return ObservationDistinct, nil
	}
	if existing.content == incoming.content {
		return ObservationDuplicate, nil
	}
	return ObservationConflict, ErrObservationConflict
}

func observationIdentityKey(
	scope PairScope,
	sourceName string,
	externalEventID string,
) ObservationKey {
	hasher := sha256.New()
	writeFingerprintField(hasher, "w2cpay-rate-observation-key-v2")
	writeFingerprintField(hasher, scope.key)
	writeFingerprintInt64(hasher, scope.configVersion)
	writeFingerprintField(hasher, scope.pair.paymentUnit)
	writeFingerprintField(hasher, scope.pair.pricingUnit)
	writeFingerprintField(hasher, sourceName)
	writeFingerprintField(hasher, externalEventID)
	var result ObservationKey
	copy(result[:], hasher.Sum(nil))
	return result
}

func observationContentFingerprint(
	key ObservationKey,
	trustDomain string,
	sourceKind SourceKind,
	rate Decimal,
	observedAt time.Time,
	sourceValidUntil time.Time,
	evidenceHash EvidenceHash,
) ContentFingerprint {
	hasher := sha256.New()
	writeFingerprintField(hasher, "w2cpay-rate-observation-content-v2")
	writeFingerprintBytes(hasher, key[:])
	writeFingerprintField(hasher, trustDomain)
	writeFingerprintField(hasher, string(sourceKind))
	writeFingerprintField(hasher, rate.String())
	writeFingerprintField(
		hasher,
		observedAt.UTC().Format(time.RFC3339Nano),
	)
	writeFingerprintField(
		hasher,
		sourceValidUntil.UTC().Format(time.RFC3339Nano),
	)
	writeFingerprintBytes(hasher, evidenceHash[:])
	var result ContentFingerprint
	copy(result[:], hasher.Sum(nil))
	return result
}

func writeFingerprintField(destination hash.Hash, value string) {
	writeFingerprintBytes(destination, []byte(value))
}

func writeFingerprintInt64(destination hash.Hash, value int64) {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], uint64(value))
	writeFingerprintBytes(destination, encoded[:])
}

func writeFingerprintBytes(destination hash.Hash, value []byte) {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	_, _ = destination.Write(length[:])
	_, _ = destination.Write(value)
}

func validCode(value string) bool {
	if len(value) < minCodeLength || len(value) > maxCodeLength {
		return false
	}
	for _, character := range []byte(value) {
		if (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') {
			return false
		}
	}
	return true
}

func validBackendID(value string) bool {
	return validUpperIdentifier(value, maxBackendID)
}

func ValidBackendID(value string) bool {
	return validBackendID(value)
}

func validSourceName(value string) bool {
	return validUpperIdentifier(value, maxSourceName)
}

func ValidSourceName(value string) bool {
	return validSourceName(value)
}

func validUpperIdentifier(value string, maximum int) bool {
	if len(value) < 1 || len(value) > maximum {
		return false
	}
	for index, character := range []byte(value) {
		if (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			(index > 0 && (character == '_' || character == '-')) {
			continue
		}
		return false
	}
	return true
}

func validTrustDomain(value string) bool {
	if len(value) < 1 ||
		len(value) > maxTrustDomain ||
		value != strings.ToLower(value) ||
		strings.HasPrefix(value, ".") ||
		strings.HasSuffix(value, ".") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 ||
			label[0] == '-' ||
			label[len(label)-1] == '-' {
			return false
		}
		for _, character := range []byte(label) {
			if (character >= 'a' && character <= 'z') ||
				(character >= '0' && character <= '9') ||
				character == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func ValidTrustDomain(value string) bool {
	return validTrustDomain(value)
}

func validExternalEventID(value string) bool {
	if len(value) < 1 ||
		len(value) > maxExternalEvent ||
		value != strings.TrimSpace(value) {
		return false
	}
	for _, character := range []byte(value) {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '-' ||
			character == '_' ||
			character == ':' ||
			character == '.' ||
			character == '/' {
			continue
		}
		return false
	}
	return true
}

func validPairScopeKey(value string) bool {
	if len(value) < 1 ||
		len(value) > maxPairScopeKey ||
		value != strings.TrimSpace(value) {
		return false
	}
	for _, character := range []byte(value) {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '-' ||
			character == '_' ||
			character == ':' ||
			character == '.' ||
			character == '/' {
			continue
		}
		return false
	}
	return true
}
