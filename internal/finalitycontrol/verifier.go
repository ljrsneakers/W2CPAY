package finalitycontrol

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"sort"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitynetwork"
)

const timestampLayout = "2006-01-02T15:04:05.000000Z"

var (
	controlID = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]{0,127}$`)
	digestV1  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type verifiedKey struct {
	value     IssuerKeyV1
	publicKey ed25519.PublicKey
	notBefore time.Time
	expiresAt time.Time
}

type Verifier struct {
	trustStore       TrustStoreV1
	trustStoreSHA256 string
	buildSHA256      string
	keys             map[string]verifiedKey
	notBefore        time.Time
	expiresAt        time.Time
}

type verifiedEvidence struct {
	receipt EvidenceReceiptV1
	window  verifiedWindow
}

var evidenceOrder = [8]struct{ slot, dimension string }{
	{"A", DimensionLegal}, {"A", DimensionCloud}, {"A", DimensionSubscription}, {"A", DimensionBackend},
	{"B", DimensionLegal}, {"B", DimensionCloud}, {"B", DimensionSubscription}, {"B", DimensionBackend},
}

// Verify consumes exactly eight canonical statements in the frozen order. It
// returns an integrity receipt, never a production-admission decision.
func (verifier *Verifier) Verify(ctx context.Context, now time.Time, canonicalBundle, canonicalStage2B1 []byte, statements [][]byte) (receipt ReceiptV1, err error) {
	defer func() {
		if recover() != nil {
			receipt = ReceiptV1{}
			err = fail(FailureInternal, ReasonContext)
		}
	}()
	if verifier == nil || ctx == nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonContext)
	}
	select {
	case <-ctx.Done():
		return ReceiptV1{}, fail(FailureInternal, ReasonContext)
	default:
	}
	now = now.UTC().Truncate(time.Microsecond)
	if now.Before(verifier.notBefore) || !now.Before(verifier.expiresAt) || len(statements) != len(evidenceOrder) {
		return ReceiptV1{}, fail(FailureTrust, ReasonTime)
	}

	bundle, bundleErr := finalityadmission.ParseCanonicalBundleV1(canonicalBundle)
	networkReceipt, networkErr := finalitynetwork.ParseCanonicalReceiptV1(canonicalStage2B1)
	bundleSHA := digestBytes(canonicalBundle)
	networkSHA := networkReceipt.ReceiptSHA256
	if bundleErr != nil || networkErr != nil || networkReceipt.Stage1BundleSHA256 != bundleSHA || networkReceipt.Stage1Nonce != bundle.Nonce {
		return ReceiptV1{}, fail(FailureStage2B1, ReasonBinding)
	}
	networkUntil, ok := parseTime(networkReceipt.ValidUntil)
	if !ok || !networkUntil.After(now.Add(30*time.Second)) {
		return ReceiptV1{}, fail(FailureStage2B1, ReasonTime)
	}

	seenIDs, seenNonces := map[string]struct{}{}, map[string]struct{}{}
	var verified [8]verifiedEvidence
	for index, raw := range statements {
		value, parseErr := ParseCanonicalEvidenceV1(raw)
		if parseErr != nil || value.SourceSlot != evidenceOrder[index].slot || value.Dimension != evidenceOrder[index].dimension {
			return ReceiptV1{}, fail(FailureCanonical, ReasonInput)
		}
		if _, exists := seenIDs[value.EvidenceID]; exists {
			return ReceiptV1{}, fail(FailureTimeNonce, ReasonNonce)
		}
		if _, exists := seenNonces[value.ChallengeNonce]; exists {
			return ReceiptV1{}, fail(FailureTimeNonce, ReasonNonce)
		}
		seenIDs[value.EvidenceID], seenNonces[value.ChallengeNonce] = struct{}{}, struct{}{}
		sourceIndex := 0
		if value.SourceSlot == "B" {
			sourceIndex = 1
		}
		result, verifyErr := verifier.verifyEvidence(now, raw, value, bundle.Sources[sourceIndex], bundleSHA, networkSHA)
		if verifyErr != nil {
			return ReceiptV1{}, verifyErr
		}
		verified[index] = result
	}
	if evidenceCollides(verified) {
		return ReceiptV1{}, fail(FailureCollision, ReasonCollision)
	}

	validFrom, validUntil := now, now.Add(5*time.Minute)
	correlated := false
	for index, value := range verified {
		if value.window.notBefore.After(validFrom) {
			validFrom = value.window.notBefore
		}
		if value.window.expiresAt.Before(validUntil) {
			validUntil = value.window.expiresAt
		}
		if index >= 4 {
			for left := 0; left < 4; left++ {
				if verified[left].receipt.IssuerID == value.receipt.IssuerID || verified[left].receipt.IssuerTrustRootID == value.receipt.IssuerTrustRootID {
					correlated = true
				}
			}
		}
	}
	if networkUntil.Before(validUntil) {
		validUntil = networkUntil
	}
	if !validUntil.After(validFrom.Add(30 * time.Second)) {
		return ReceiptV1{}, fail(FailureTimeNonce, ReasonTime)
	}
	receipt = ReceiptV1{Schema: ReceiptSchemaV1, VerificationPolicyVersion: PolicyVersionV1, Stage1BundleSHA256: bundleSHA, Stage2B1ReceiptSHA256: networkSHA, Stage1Nonce: bundle.Nonce, TrustStoreSHA256: verifier.trustStoreSHA256, VerifierBuildSHA256: verifier.buildSHA256, CorrelatedIssuer: correlated, ObservedAt: formatTime(now), ValidFrom: formatTime(validFrom), ValidUntil: formatTime(validUntil)}
	receipt.Sources[0] = makeSourceReceipt("A", verified[0:4])
	receipt.Sources[1] = makeSourceReceipt("B", verified[4:8])
	digest, digestErr := receiptDigest(receipt)
	if digestErr != nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonContext)
	}
	receipt.ReceiptSHA256 = digest
	return receipt, nil
}

func (verifier *Verifier) verifyEvidence(now time.Time, raw []byte, value EvidenceV1, source finalityadmission.SourceV1, bundleSHA, networkSHA string) (verifiedEvidence, error) {
	if value.Schema != EvidenceSchemaV1 || value.VerificationPolicyVersion != PolicyVersionV1 || !controlID.MatchString(value.EvidenceID) || value.Algorithm != SignatureAlgorithmV1 ||
		value.ProviderGroupID != source.ProviderGroupID || value.ProviderManifestID != source.ProviderManifestID || value.ProviderManifestVersion != source.ProviderManifestVersion || value.EndpointID != source.EndpointID ||
		value.Stage1BundleSHA256 != bundleSHA || value.Stage2B1ReceiptSHA256 != networkSHA || !validDigest(value.SourceEvidenceSHA256) || !claimsMatch(value, source) {
		return verifiedEvidence{}, fail(FailureClaim, ReasonMismatch)
	}
	key, exists := verifier.keys[value.KeyID]
	if !exists || key.value.IssuerID != value.IssuerID || key.value.IssuerTrustRootID != value.IssuerTrustRootID || !contains(key.value.AllowedDimensions, value.Dimension) || !contains(key.value.AllowedSourceSlots, value.SourceSlot) {
		return verifiedEvidence{}, fail(FailureSignature, ReasonAuthorization)
	}
	issued, issuedOK := parseTime(value.IssuedAt)
	from, fromOK := parseTime(value.NotBefore)
	until, untilOK := parseTime(value.ExpiresAt)
	observed, observedOK := parseTime(value.ObservedAt)
	if !issuedOK || !fromOK || !untilOK || !observedOK || issued.Before(now.Add(-15*time.Minute)) || issued.After(now.Add(2*time.Minute)) || observed.Before(now.Add(-15*time.Minute)) || observed.After(now.Add(2*time.Minute)) ||
		from.After(now.Add(2*time.Minute)) || !until.After(now.Add(30*time.Second)) || until.Sub(from) > time.Hour || observed.Before(from) || observed.After(until) || now.Before(key.notBefore) || !now.Before(key.expiresAt) {
		return verifiedEvidence{}, fail(FailureTimeNonce, ReasonTime)
	}
	if _, nonceErr := decodeRawURL(value.ChallengeNonce, 32); nonceErr != nil {
		return verifiedEvidence{}, fail(FailureTimeNonce, ReasonNonce)
	}
	signature, signatureErr := decodeRawURL(value.Signature, ed25519.SignatureSize)
	if signatureErr != nil {
		return verifiedEvidence{}, fail(FailureSignature, ReasonCrypto)
	}
	unsigned := value
	unsigned.Signature = ""
	message, messageErr := signatureMessage(unsigned)
	if messageErr != nil || !ed25519.Verify(key.publicKey, message, signature) {
		return verifiedEvidence{}, fail(FailureSignature, ReasonCrypto)
	}
	return verifiedEvidence{receipt: EvidenceReceiptV1{EvidenceID: value.EvidenceID, Dimension: value.Dimension, IssuerID: value.IssuerID, IssuerTrustRootID: value.IssuerTrustRootID, KeyID: value.KeyID, ChallengeNonce: value.ChallengeNonce, LegalClaims: value.LegalClaims, CloudClaims: value.CloudClaims, SubscriptionClaims: value.SubscriptionClaims, BackendClaims: value.BackendClaims, SourceEvidenceSHA256: value.SourceEvidenceSHA256, StatementSHA256: digestBytes(raw), SignatureSHA256: digestBytes(signature), ObservedAt: value.ObservedAt, ValidFrom: value.NotBefore, ValidUntil: value.ExpiresAt}, window: verifiedWindow{from, until, observed}}, nil
}

// NewVerifier fixes the candidate trust boundary before any evidence is read.
// The caller-supplied pins are still only runner inputs, not protected
// production roots.
func NewVerifier(canonicalTrustStore []byte, config Config) (*Verifier, error) {
	store, err := ParseCanonicalTrustStoreV1(canonicalTrustStore)
	if err != nil || !validDigest(config.PinnedTrustStoreSHA256) || !validDigest(config.VerifierBuildSHA256) {
		return nil, fail(FailureTrust, ReasonInput)
	}
	actual := digestBytes(canonicalTrustStore)
	if subtle.ConstantTimeCompare([]byte(actual), []byte(config.PinnedTrustStoreSHA256)) != 1 {
		return nil, fail(FailureTrust, ReasonBinding)
	}
	issuedAt, issuedOK := parseTime(store.IssuedAt)
	notBefore, beforeOK := parseTime(store.NotBefore)
	expiresAt, expiresOK := parseTime(store.ExpiresAt)
	if store.Schema != TrustStoreSchemaV1 || store.VerificationPolicyVersion != PolicyVersionV1 ||
		!controlID.MatchString(store.StoreID) || !issuedOK || !beforeOK || !expiresOK ||
		notBefore.Before(issuedAt) || !expiresAt.After(notBefore) || len(store.Keys) == 0 || len(store.Keys) > 128 {
		return nil, fail(FailureTrust, ReasonInput)
	}
	keys := make(map[string]verifiedKey, len(store.Keys))
	previous := ""
	for _, key := range store.Keys {
		validated, keyErr := validateIssuerKey(key, notBefore, expiresAt)
		if keyErr != nil || (previous != "" && previous >= key.KeyID) {
			return nil, fail(FailureTrust, ReasonAuthorization)
		}
		if _, duplicate := keys[key.KeyID]; duplicate {
			return nil, fail(FailureTrust, ReasonAuthorization)
		}
		keys[key.KeyID] = validated
		previous = key.KeyID
	}
	return &Verifier{store, actual, config.VerifierBuildSHA256, keys, notBefore, expiresAt}, nil
}

func validateIssuerKey(key IssuerKeyV1, storeFrom, storeUntil time.Time) (verifiedKey, error) {
	from, fromOK := parseTime(key.NotBefore)
	until, untilOK := parseTime(key.ExpiresAt)
	publicKey, decodeErr := decodeRawURL(key.PublicKey, ed25519.PublicKeySize)
	if !controlID.MatchString(key.KeyID) || !controlID.MatchString(key.IssuerID) || !controlID.MatchString(key.IssuerTrustRootID) ||
		key.Algorithm != SignatureAlgorithmV1 || key.State != "ACTIVE" || !fromOK || !untilOK ||
		from.Before(storeFrom) || until.After(storeUntil) || !until.After(from) || decodeErr != nil ||
		!validDimensions(key.AllowedDimensions) || !validSlots(key.AllowedSourceSlots) {
		return verifiedKey{}, fail(FailureTrust, ReasonAuthorization)
	}
	return verifiedKey{key, ed25519.PublicKey(publicKey), from, until}, nil
}

func validDimensions(values []string) bool {
	expected := map[string]bool{DimensionLegal: true, DimensionCloud: true, DimensionSubscription: true, DimensionBackend: true}
	return sortedUniqueAllowed(values, func(value string) bool { return expected[value] })
}
func validSlots(values []string) bool {
	return sortedUniqueAllowed(values, func(value string) bool { return value == "A" || value == "B" })
}
func sortedUniqueAllowed(values []string, allowed func(string) bool) bool {
	if len(values) == 0 {
		return false
	}
	if !sort.StringsAreSorted(values) {
		return false
	}
	for index, value := range values {
		if !allowed(value) || (index > 0 && values[index-1] == value) {
			return false
		}
	}
	return true
}

func decodeRawURL(value string, size int) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != size || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, fail(FailureCanonical, ReasonInput)
	}
	var combined byte
	for _, item := range decoded {
		combined |= item
	}
	if combined == 0 {
		return nil, fail(FailureCanonical, ReasonInput)
	}
	return decoded, nil
}
func parseTime(value string) (time.Time, bool) {
	parsed, err := time.Parse(timestampLayout, value)
	return parsed, err == nil && parsed.UTC().Truncate(time.Microsecond).Format(timestampLayout) == value
}
func validDigest(value string) bool {
	if !digestV1.MatchString(value) {
		return false
	}
	decoded, _ := hex.DecodeString(value)
	var combined byte
	for _, item := range decoded {
		combined |= item
	}
	return combined != 0
}
func digestBytes(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}
