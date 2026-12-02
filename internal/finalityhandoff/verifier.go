package finalityhandoff

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"regexp"
	"sort"
	"strings"
	"time"
)

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)

func Verify(trustRaw []byte, trustPin string, challengeRaw, attestationRaw, operationReceiptRaw []byte, expectedOperation, expectedBuild string, now time.Time) (ReceiptV1, error) {
	if len(trustRaw) == 0 || len(trustRaw) > maximumDocument {
		return ReceiptV1{}, fail(FailureTrust)
	}
	if len(challengeRaw) == 0 || len(challengeRaw) > maximumDocument {
		return ReceiptV1{}, fail(FailureChallenge)
	}
	if len(attestationRaw) == 0 || len(attestationRaw) > maximumDocument {
		return ReceiptV1{}, fail(FailureAttestation)
	}
	if len(operationReceiptRaw) == 0 || len(operationReceiptRaw) > maximumDocument {
		return ReceiptV1{}, fail(FailureBinding)
	}
	trustRaw = bytes.Clone(trustRaw)
	challengeRaw = bytes.Clone(challengeRaw)
	attestationRaw = bytes.Clone(attestationRaw)
	operationReceiptRaw = bytes.Clone(operationReceiptRaw)
	challengeSHA256 := shaHex(challengeRaw)
	attestationSHA256 := shaHex(attestationRaw)
	operationReceiptSHA256 := shaHex(operationReceiptRaw)
	trust, ok := parsePinnedTrustStoreV1(trustRaw, trustPin)
	if !ok {
		return ReceiptV1{}, fail(FailureTrust)
	}
	challenge, err := ParseCanonicalChallengeV1(challengeRaw)
	if err != nil || validateChallenge(challenge) != nil {
		return ReceiptV1{}, fail(FailureChallenge)
	}
	attestation, err := ParseCanonicalAttestationV1(attestationRaw)
	if err != nil || validateAttestation(attestation) != nil {
		return ReceiptV1{}, fail(FailureAttestation)
	}
	if !validOperation(expectedOperation) || !validDigest(expectedBuild) {
		return ReceiptV1{}, fail(FailureBinding)
	}
	now = now.UTC().Truncate(time.Microsecond)
	storeFrom, _ := parseTime(trust.NotBefore)
	storeUntil, _ := parseTime(trust.ExpiresAt)
	challengeIssued, _ := parseTime(challenge.IssuedAt)
	challengeUntil, _ := parseTime(challenge.ExpiresAt)
	signedAt, _ := parseTime(attestation.SignedAt)
	attestationUntil, _ := parseTime(attestation.ExpiresAt)
	if now.Before(storeFrom) || !now.Before(storeUntil) || now.Before(challengeIssued) || !now.Before(challengeUntil) || now.Before(signedAt) || !now.Before(attestationUntil) || signedAt.Before(challengeIssued) {
		return ReceiptV1{}, fail(FailureTime)
	}
	if challenge.Operation != expectedOperation || attestation.Operation != expectedOperation || challenge.ExpectedFloorSHA256 != attestation.ExpectedFloorSHA256 || attestation.VerifierBuildSHA256 != expectedBuild || attestation.ChallengeSHA256 != challengeSHA256 || attestation.ReceiptFileSHA256 != operationReceiptSHA256 {
		return ReceiptV1{}, fail(FailureBinding)
	}
	key, ok := authorizedKeyV1(trust, attestation.KeyID, attestation.VerifierID,
		attestation.TrustRootID, expectedBuild, expectedOperation)
	if !ok || key.Algorithm != attestation.Algorithm {
		return ReceiptV1{}, fail(FailureSignature)
	}
	keyFrom, _ := parseTime(key.NotBefore)
	keyUntil, _ := parseTime(key.ExpiresAt)
	if signedAt.Before(keyFrom) || attestationUntil.After(keyUntil) || attestationUntil.After(storeUntil) || attestationUntil.After(challengeUntil) {
		return ReceiptV1{}, fail(FailureTime)
	}
	public, e1 := base64.RawURLEncoding.Strict().DecodeString(key.PublicKey)
	signature, e2 := base64.RawURLEncoding.Strict().DecodeString(attestation.Signature)
	message, e3 := signaturePreimage(attestation)
	if e1 != nil || e2 != nil || e3 != nil || len(public) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(public), message, signature) {
		return ReceiptV1{}, fail(FailureSignature)
	}
	receipt := ReceiptV1{Schema: ReceiptSchemaV1, VerificationPolicyVersion: 1, TrustStoreSHA256: trustPin, ChallengeSHA256: challengeSHA256, AttestationSHA256: attestationSHA256, ReceiptFileSHA256: operationReceiptSHA256, Operation: expectedOperation, ExpectedFloorSHA256: challenge.ExpectedFloorSHA256, VerifierBuildSHA256: expectedBuild, VerifierID: key.VerifierID, TrustRootID: key.TrustRootID, KeyID: key.KeyID, ValidUntil: attestation.ExpiresAt}
	receipt.ReceiptSHA256, err = receiptDigest(receipt)
	if err != nil {
		return ReceiptV1{}, fail(FailureInternal)
	}
	return receipt, nil
}

// VerifyReceiptTrustV1 validates only the metadata and validity relationships
// of a canonical derived receipt against a pinned trust store. ReceiptV1 does
// not contain the signed attestation, so this function cannot reconstruct or
// verify the Ed25519 signature. Authorization boundaries must replay Verify
// with the exact challenge, attestation, and operation receipt bytes.
func VerifyReceiptTrustV1(trustRaw []byte, trustPin string, receiptRaw []byte, now time.Time) (ReceiptV1, error) {
	if len(trustRaw) == 0 || len(trustRaw) > maximumDocument || len(receiptRaw) == 0 || len(receiptRaw) > maximumDocument {
		return ReceiptV1{}, fail(FailureTrust)
	}
	trustRaw = bytes.Clone(trustRaw)
	receiptRaw = bytes.Clone(receiptRaw)
	receipt, err := ParseCanonicalReceiptV1(receiptRaw)
	if err != nil {
		return ReceiptV1{}, fail(FailureTrust)
	}
	trust, ok := parsePinnedTrustStoreV1(trustRaw, trustPin)
	if !ok || receipt.VerificationPolicyVersion != trust.VerificationPolicyVersion ||
		subtle.ConstantTimeCompare([]byte(receipt.TrustStoreSHA256), []byte(trustPin)) != 1 {
		return ReceiptV1{}, fail(FailureTrust)
	}
	key, ok := authorizedKeyV1(trust, receipt.KeyID, receipt.VerifierID,
		receipt.TrustRootID, receipt.VerifierBuildSHA256, receipt.Operation)
	if !ok {
		return ReceiptV1{}, fail(FailureTrust)
	}
	now = now.UTC().Truncate(time.Microsecond)
	storeFrom, _ := parseTime(trust.NotBefore)
	storeUntil, _ := parseTime(trust.ExpiresAt)
	keyFrom, _ := parseTime(key.NotBefore)
	keyUntil, _ := parseTime(key.ExpiresAt)
	receiptUntil, _ := parseTime(receipt.ValidUntil)
	if now.Before(storeFrom) || !now.Before(storeUntil) || now.Before(keyFrom) ||
		!now.Before(keyUntil) || !now.Before(receiptUntil) ||
		receiptUntil.After(keyUntil) || receiptUntil.After(storeUntil) {
		return ReceiptV1{}, fail(FailureTime)
	}
	return receipt, nil
}

func parsePinnedTrustStoreV1(raw []byte, pin string) (TrustStoreV1, bool) {
	trust, err := ParseCanonicalTrustStoreV1(raw)
	return trust, err == nil && digestPattern.MatchString(pin) &&
		subtle.ConstantTimeCompare([]byte(shaHex(raw)), []byte(pin)) == 1
}

func authorizedKeyV1(store TrustStoreV1, keyID, verifierID, trustRootID, build, operation string) (VerifierKeyV1, bool) {
	key, ok := findKey(store, keyID)
	if !ok || key.VerifierID != verifierID || key.TrustRootID != trustRootID ||
		!contains(key.AllowedBuildSHA256, build) || !contains(key.AllowedOperations, operation) ||
		(key.RevocationSequence != 0 && key.RevocationSequence <= store.Sequence) {
		return VerifierKeyV1{}, false
	}
	return key, true
}

func validateTrust(v TrustStoreV1) error {
	issued, a := parseTime(v.IssuedAt)
	from, b := parseTime(v.NotBefore)
	until, c := parseTime(v.ExpiresAt)
	if v.Schema != TrustStoreSchemaV1 || v.VerificationPolicyVersion != 1 || v.Sequence == 0 || !a || !b || !c || from.Before(issued) || !until.After(from) || until.Sub(from) > 365*24*time.Hour || len(v.Keys) == 0 || len(v.Keys) > 32 {
		return fail(FailureTrust)
	}
	previous := ""
	publicKeys := map[string]struct{}{}
	for _, key := range v.Keys {
		keyFrom, d := parseTime(key.NotBefore)
		keyUntil, e := parseTime(key.ExpiresAt)
		public, decode := base64.RawURLEncoding.Strict().DecodeString(key.PublicKey)
		if key.KeyID <= previous || !idPattern.MatchString(key.KeyID) || !idPattern.MatchString(key.VerifierID) || !idPattern.MatchString(key.TrustRootID) || key.Algorithm != AlgorithmV1 || !d || !e || keyFrom.Before(from) || keyUntil.After(until) || !keyUntil.After(keyFrom) || decode != nil || len(public) != ed25519.PublicKeySize || !strictlySorted(key.AllowedBuildSHA256) || !strictlySorted(key.AllowedOperations) {
			return fail(FailureTrust)
		}
		if _, ok := publicKeys[key.PublicKey]; ok {
			return fail(FailureTrust)
		}
		for _, build := range key.AllowedBuildSHA256 {
			if !validDigest(build) {
				return fail(FailureTrust)
			}
		}
		for _, operation := range key.AllowedOperations {
			if !validOperation(operation) {
				return fail(FailureTrust)
			}
		}
		previous = key.KeyID
		publicKeys[key.PublicKey] = struct{}{}
	}
	return nil
}
func validateChallenge(v ChallengeV1) error {
	issued, a := parseTime(v.IssuedAt)
	until, b := parseTime(v.ExpiresAt)
	nonce, decode := base64.RawURLEncoding.Strict().DecodeString(v.Nonce)
	if v.Schema != ChallengeSchemaV1 || v.VerificationPolicyVersion != 1 || !idPattern.MatchString(v.ChallengeID) || decode != nil || len(nonce) != 32 || !nonzero(nonce) || base64.RawURLEncoding.EncodeToString(nonce) != v.Nonce || !validOperation(v.Operation) || !validDigest(v.ExpectedFloorSHA256) || !a || !b || !until.After(issued) || until.Sub(issued) > 5*time.Minute {
		return fail(FailureChallenge)
	}
	return nil
}
func validateAttestation(v AttestationV1) error {
	signed, a := parseTime(v.SignedAt)
	until, b := parseTime(v.ExpiresAt)
	if v.Schema != AttestationSchemaV1 || v.VerificationPolicyVersion != 1 || !allDigests(v.ChallengeSHA256, v.ReceiptFileSHA256, v.ExpectedFloorSHA256, v.VerifierBuildSHA256) || !validOperation(v.Operation) || !idPattern.MatchString(v.VerifierID) || !idPattern.MatchString(v.TrustRootID) || !idPattern.MatchString(v.KeyID) || v.Algorithm != AlgorithmV1 || !a || !b || !until.After(signed) || until.Sub(signed) > 5*time.Minute || v.Signature == "" {
		return fail(FailureAttestation)
	}
	return nil
}
func findKey(store TrustStoreV1, id string) (VerifierKeyV1, bool) {
	index := sort.Search(len(store.Keys), func(i int) bool { return store.Keys[i].KeyID >= id })
	if index < len(store.Keys) && store.Keys[index].KeyID == id {
		return store.Keys[index], true
	}
	return VerifierKeyV1{}, false
}
func contains(values []string, target string) bool {
	index := sort.SearchStrings(values, target)
	return index < len(values) && values[index] == target
}
func validOperation(v string) bool {
	switch v {
	case "commit-bundle", "commit-rotation", "commit-revocation", "commit-recovery":
		return true
	}
	return false
}
func allDigests(values ...string) bool {
	for _, value := range values {
		if !validDigest(value) {
			return false
		}
	}
	return true
}
func validDigest(value string) bool {
	return digestPattern.MatchString(value) && value != strings.Repeat("0", 64)
}
func nonzero(value []byte) bool {
	var combined byte
	for _, item := range value {
		combined |= item
	}
	return combined != 0
}
func parseTime(value string) (time.Time, bool) {
	parsed, err := time.Parse("2006-01-02T15:04:05.000000Z", value)
	return parsed, err == nil && parsed.Format("2006-01-02T15:04:05.000000Z") == value
}
func strictlySorted(values []string) bool {
	if len(values) == 0 {
		return false
	}
	for i := 1; i < len(values); i++ {
		if values[i-1] >= values[i] {
			return false
		}
	}
	return true
}
