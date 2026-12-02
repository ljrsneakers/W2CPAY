package finalityegress

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityruntime"
)

const timestampLayout = "2006-01-02T15:04:05.000000Z"

var controlID = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]{0,127}$`)
var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type verifiedKey struct {
	value                ObserverKeyV1
	publicKey            ed25519.PublicKey
	notBefore, expiresAt time.Time
}
type Verifier struct {
	trustStoreSHA256, buildSHA256 string
	keys                          map[string]verifiedKey
	notBefore, expiresAt          time.Time
}
type verifiedEvidence struct {
	value                            EvidenceV1
	statementSHA256, signatureSHA256 string
	notBefore, expiresAt, acceptedAt time.Time
}

// Verify requires two independently controlled observers for each runtime
// source. Its receipt is evidence only, never a payment authorization.
func (verifier *Verifier) Verify(ctx context.Context, now time.Time, canonicalStage2C []byte, statements [2][2][]byte) (receipt ReceiptV1, err error) {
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
	if now.Before(verifier.notBefore) || !now.Before(verifier.expiresAt) {
		return ReceiptV1{}, fail(FailureTrust, ReasonTime)
	}
	runtimeReceipt, parseErr := finalityruntime.ParseCanonicalReceiptV1(canonicalStage2C)
	if parseErr != nil {
		return ReceiptV1{}, fail(FailureStage2C, ReasonBinding)
	}
	runtimeObserved, ok1 := parseTime(runtimeReceipt.ObservedAt)
	runtimeUntil, ok2 := parseTime(runtimeReceipt.ValidUntil)
	if !ok1 || !ok2 || !runtimeUntil.After(now.Add(30*time.Second)) {
		return ReceiptV1{}, fail(FailureStage2C, ReasonTime)
	}
	seenEvidence, seenRequests, seenNonces := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	var verified [2][2]verifiedEvidence
	validUntil := now.Add(2 * time.Minute)
	for sourceIndex := 0; sourceIndex < 2; sourceIndex++ {
		expectedSlot := "A"
		if sourceIndex == 1 {
			expectedSlot = "B"
		}
		sourceFrom, sourceFromOK := parseTime(runtimeReceipt.Sources[sourceIndex].ValidFrom)
		if !sourceFromOK {
			return ReceiptV1{}, fail(FailureStage2C, ReasonTime)
		}
		for observerIndex := 0; observerIndex < 2; observerIndex++ {
			raw := statements[sourceIndex][observerIndex]
			value, evidenceErr := ParseCanonicalEvidenceV1(raw)
			if evidenceErr != nil || value.SourceSlot != expectedSlot {
				return ReceiptV1{}, fail(FailureCanonical, ReasonInput)
			}
			if value.Stage2CReceiptSHA256 != runtimeReceipt.ReceiptSHA256 || value.Stage2CSourceSHA256 != runtimeReceipt.Sources[sourceIndex].SourceSHA256 {
				return ReceiptV1{}, fail(FailureStage2C, ReasonBinding)
			}
			if value.ObservedPeerHostPrefix != runtimeReceipt.Sources[sourceIndex].ObservedEgressHostPrefix {
				return ReceiptV1{}, fail(FailureAddress, ReasonMismatch)
			}
			if _, exists := seenEvidence[value.EvidenceID]; exists {
				return ReceiptV1{}, fail(FailureTimeNonce, ReasonNonce)
			}
			seenEvidence[value.EvidenceID] = struct{}{}
			if _, exists := seenRequests[value.RequestID]; exists {
				return ReceiptV1{}, fail(FailureTimeNonce, ReasonNonce)
			}
			seenRequests[value.RequestID] = struct{}{}
			if _, exists := seenNonces[value.ChallengeNonce]; exists {
				return ReceiptV1{}, fail(FailureTimeNonce, ReasonNonce)
			}
			seenNonces[value.ChallengeNonce] = struct{}{}
			if value.ObserverTrustRootID == runtimeReceipt.Sources[0].AttestorTrustRootID || value.ObserverTrustRootID == runtimeReceipt.Sources[1].AttestorTrustRootID {
				return ReceiptV1{}, fail(FailureCollision, ReasonCollision)
			}
			item, verifyErr := verifier.verifyEvidence(now, raw, value)
			if verifyErr != nil {
				return ReceiptV1{}, verifyErr
			}
			if item.acceptedAt.Before(sourceFrom) || item.acceptedAt.After(runtimeObserved.Add(2*time.Minute)) {
				return ReceiptV1{}, fail(FailureTimeNonce, ReasonTime)
			}
			if item.expiresAt.Before(validUntil) {
				validUntil = item.expiresAt
			}
			verified[sourceIndex][observerIndex] = item
		}
		if observerCollides(verified[sourceIndex][0].value, verified[sourceIndex][1].value) {
			return ReceiptV1{}, fail(FailureCollision, ReasonCollision)
		}
	}
	if runtimeUntil.Before(validUntil) {
		validUntil = runtimeUntil
	}
	if !validUntil.After(now.Add(30 * time.Second)) {
		return ReceiptV1{}, fail(FailureTimeNonce, ReasonTime)
	}
	receipt = ReceiptV1{Schema: ReceiptSchemaV1, VerificationPolicyVersion: PolicyVersionV1, Stage2CReceiptSHA256: runtimeReceipt.ReceiptSHA256, Stage2CTrustStoreSHA256: runtimeReceipt.TrustStoreSHA256, Stage2CVerifierBuildSHA256: runtimeReceipt.VerifierBuildSHA256, ObserverTrustStoreSHA256: verifier.trustStoreSHA256, VerifierBuildSHA256: verifier.buildSHA256, ObservedAt: formatTime(now), ValidFrom: formatTime(now), ValidUntil: formatTime(validUntil)}
	for sourceIndex := 0; sourceIndex < 2; sourceIndex++ {
		source := SourceReceiptV1{SourceSlot: runtimeReceipt.Sources[sourceIndex].SourceSlot, Stage2CSourceSHA256: runtimeReceipt.Sources[sourceIndex].SourceSHA256, ObservedPeerHostPrefix: runtimeReceipt.Sources[sourceIndex].ObservedEgressHostPrefix}
		for observerIndex := 0; observerIndex < 2; observerIndex++ {
			source.Observations[observerIndex] = observationReceipt(verified[sourceIndex][observerIndex])
		}
		digest, digestErr := sourceDigest(source)
		if digestErr != nil {
			return ReceiptV1{}, fail(FailureInternal, ReasonContext)
		}
		source.SourceSHA256 = digest
		receipt.Sources[sourceIndex] = source
	}
	digest, digestErr := receiptDigest(receipt)
	if digestErr != nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonContext)
	}
	receipt.ReceiptSHA256 = digest
	return receipt, nil
}

func observerCollides(left, right EvidenceV1) bool {
	return left.ObserverID == right.ObserverID || left.ObserverControlID == right.ObserverControlID || left.ObserverTrustRootID == right.ObserverTrustRootID || left.KeyID == right.KeyID || left.TLSListenerIdentitySHA256 == right.TLSListenerIdentitySHA256 || left.RequestID == right.RequestID || left.ChallengeNonce == right.ChallengeNonce
}
func observationReceipt(value verifiedEvidence) ObservationReceiptV1 {
	item := value.value
	return ObservationReceiptV1{EvidenceID: item.EvidenceID, ObserverID: item.ObserverID, ObserverControlID: item.ObserverControlID, ObserverTrustRootID: item.ObserverTrustRootID, KeyID: item.KeyID, ChallengeNonce: item.ChallengeNonce, RequestID: item.RequestID, TLSListenerIdentitySHA256: item.TLSListenerIdentitySHA256, ObservedPeerHostPrefix: item.ObservedPeerHostPrefix, ConnectionAcceptedAt: item.ConnectionAcceptedAt, StatementSHA256: value.statementSHA256, SignatureSHA256: value.signatureSHA256, ValidFrom: item.NotBefore, ValidUntil: item.ExpiresAt}
}

func NewVerifier(canonicalTrustStore []byte, config Config) (*Verifier, error) {
	store, err := ParseCanonicalTrustStoreV1(canonicalTrustStore)
	if err != nil || !validDigest(config.PinnedTrustStoreSHA256) || !validDigest(config.VerifierBuildSHA256) {
		return nil, fail(FailureTrust, ReasonInput)
	}
	actual := shaHex(canonicalTrustStore)
	if subtle.ConstantTimeCompare([]byte(actual), []byte(config.PinnedTrustStoreSHA256)) != 1 {
		return nil, fail(FailureTrust, ReasonBinding)
	}
	issued, ok1 := parseTime(store.IssuedAt)
	from, ok2 := parseTime(store.NotBefore)
	until, ok3 := parseTime(store.ExpiresAt)
	if store.Schema != TrustStoreSchemaV1 || store.VerificationPolicyVersion != PolicyVersionV1 || store.Sequence == 0 || !ok1 || !ok2 || !ok3 || from.Before(issued) || !until.After(from) || len(store.Keys) == 0 || len(store.Keys) > 128 {
		return nil, fail(FailureTrust, ReasonInput)
	}
	keys := make(map[string]verifiedKey, len(store.Keys))
	previous := ""
	for _, key := range store.Keys {
		keyFrom, k1 := parseTime(key.NotBefore)
		keyUntil, k2 := parseTime(key.ExpiresAt)
		public, decodeErr := decodeRawURL(key.PublicKey, ed25519.PublicKeySize)
		if !controlID.MatchString(key.KeyID) || !controlID.MatchString(key.ObserverID) || !controlID.MatchString(key.ObserverControlID) || !controlID.MatchString(key.ObserverTrustRootID) || key.Algorithm != SignatureAlgorithmV1 || key.State != "ACTIVE" || key.RevocationSequence == 0 || !k1 || !k2 || keyFrom.Before(from) || keyUntil.After(until) || !keyUntil.After(keyFrom) || decodeErr != nil || !sortedSlots(key.AllowedSourceSlots) || previous >= key.KeyID && previous != "" {
			return nil, fail(FailureTrust, ReasonAuthorization)
		}
		if _, exists := keys[key.KeyID]; exists {
			return nil, fail(FailureTrust, ReasonAuthorization)
		}
		keys[key.KeyID] = verifiedKey{key, ed25519.PublicKey(public), keyFrom, keyUntil}
		previous = key.KeyID
	}
	return &Verifier{actual, config.VerifierBuildSHA256, keys, from, until}, nil
}

func (verifier *Verifier) verifyEvidence(now time.Time, raw []byte, value EvidenceV1) (verifiedEvidence, error) {
	if verifier == nil {
		return verifiedEvidence{}, fail(FailureInternal, ReasonContext)
	}
	if value.Schema != EvidenceSchemaV1 || value.VerificationPolicyVersion != PolicyVersionV1 || value.Algorithm != SignatureAlgorithmV1 || (value.SourceSlot != "A" && value.SourceSlot != "B") {
		return verifiedEvidence{}, fail(FailureCanonical, ReasonInput)
	}
	for _, id := range []string{value.EvidenceID, value.ObserverID, value.ObserverControlID, value.ObserverTrustRootID, value.KeyID, value.RequestID} {
		if !controlID.MatchString(id) {
			return verifiedEvidence{}, fail(FailureCanonical, ReasonInput)
		}
	}
	for _, digest := range []string{value.Stage2CReceiptSHA256, value.Stage2CSourceSHA256, value.TLSListenerIdentitySHA256} {
		if !validDigest(digest) {
			return verifiedEvidence{}, fail(FailureCanonical, ReasonInput)
		}
	}
	if _, err := finalityadmission.ParsePublicHostPrefixV1(value.ObservedPeerHostPrefix); err != nil {
		return verifiedEvidence{}, fail(FailureAddress, ReasonMismatch)
	}
	key, exists := verifier.keys[value.KeyID]
	if !exists || key.value.ObserverID != value.ObserverID || key.value.ObserverControlID != value.ObserverControlID || key.value.ObserverTrustRootID != value.ObserverTrustRootID || !contains(key.value.AllowedSourceSlots, value.SourceSlot) {
		return verifiedEvidence{}, fail(FailureSignature, ReasonAuthorization)
	}
	issued, ok1 := parseTime(value.IssuedAt)
	from, ok2 := parseTime(value.NotBefore)
	until, ok3 := parseTime(value.ExpiresAt)
	accepted, ok4 := parseTime(value.ConnectionAcceptedAt)
	if !ok1 || !ok2 || !ok3 || !ok4 || issued.Before(now.Add(-2*time.Minute)) || issued.After(now.Add(2*time.Minute)) || accepted.Before(now.Add(-2*time.Minute)) || accepted.After(now.Add(2*time.Minute)) || issued.Before(from) || issued.After(until) || accepted.Before(from) || accepted.After(until) || until.Sub(from) > 2*time.Minute || !until.After(now.Add(30*time.Second)) || now.Before(key.notBefore) || !now.Before(key.expiresAt) {
		return verifiedEvidence{}, fail(FailureTimeNonce, ReasonTime)
	}
	if _, err := decodeRawURL(value.ChallengeNonce, 32); err != nil {
		return verifiedEvidence{}, fail(FailureTimeNonce, ReasonNonce)
	}
	signature, err := decodeRawURL(value.Signature, ed25519.SignatureSize)
	if err != nil {
		return verifiedEvidence{}, fail(FailureSignature, ReasonCrypto)
	}
	unsigned := value
	unsigned.Signature = ""
	message, err := signatureMessage(unsigned)
	if err != nil || !ed25519.Verify(key.publicKey, message, signature) {
		return verifiedEvidence{}, fail(FailureSignature, ReasonCrypto)
	}
	return verifiedEvidence{value, shaHex(raw), shaHex(signature), from, until, accepted}, nil
}

func signatureMessage(unsigned EvidenceV1) ([]byte, error) {
	raw, err := json.Marshal(unsigned)
	suffix := []byte(`,"signature":""}`)
	if err != nil || !bytes.HasSuffix(raw, suffix) {
		return nil, fail(FailureInternal, ReasonContext)
	}
	raw = append(append([]byte{}, raw[:len(raw)-len(suffix)]...), '}')
	digest := sha256.Sum256(raw)
	message := append([]byte(SignatureDomainV1), 0)
	message = append(message, digest[:]...)
	return message, nil
}
func decodeRawURL(value string, size int) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != size || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, fail(FailureCanonical, ReasonInput)
	}
	var nonzero byte
	for _, item := range decoded {
		nonzero |= item
	}
	if nonzero == 0 {
		return nil, fail(FailureCanonical, ReasonInput)
	}
	return decoded, nil
}
func parseTime(value string) (time.Time, bool) {
	parsed, err := time.Parse(timestampLayout, value)
	return parsed, err == nil && formatTime(parsed) == value
}
func formatTime(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format(timestampLayout)
}
func validDigest(value string) bool {
	if !digestPattern.MatchString(value) {
		return false
	}
	decoded, _ := hex.DecodeString(value)
	var nonzero byte
	for _, item := range decoded {
		nonzero |= item
	}
	return nonzero != 0
}
func shaHex(raw []byte) string { digest := sha256.Sum256(raw); return hex.EncodeToString(digest[:]) }
func sortedSlots(values []string) bool {
	if len(values) == 0 || !sort.StringsAreSorted(values) {
		return false
	}
	for index, value := range values {
		if value != "A" && value != "B" || index > 0 && values[index-1] == value {
			return false
		}
	}
	return true
}
func contains(values []string, wanted string) bool {
	index := sort.SearchStrings(values, wanted)
	return index < len(values) && values[index] == wanted
}
