package finalitytrust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"regexp"
	"sort"
	"time"
)

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
var hexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func Verify(rootRaw []byte, pinnedRootSHA256 string, bundleRaw []byte, floor FloorV1, now time.Time) (ReceiptV1, error) {
	if len(rootRaw) == 0 || len(rootRaw) > maxDocument {
		return ReceiptV1{}, fail(FailureRoot)
	}
	if len(bundleRaw) == 0 || len(bundleRaw) > maxDocument {
		return ReceiptV1{}, fail(FailureCanonical)
	}
	rootRaw = bytes.Clone(rootRaw)
	bundleRaw = bytes.Clone(bundleRaw)
	rootSHA256 := shaHex(rootRaw)
	bundleSHA256 := shaHex(bundleRaw)
	root, err := ParseCanonicalRootV1(rootRaw)
	if err != nil || !hexPattern.MatchString(pinnedRootSHA256) || subtle.ConstantTimeCompare([]byte(rootSHA256), []byte(pinnedRootSHA256)) != 1 || validateRoot(root) != nil {
		return ReceiptV1{}, fail(FailureRoot)
	}
	bundle, err := ParseCanonicalBundleV1(bundleRaw)
	if err != nil || validateStatement(bundle.Statement) != nil {
		return ReceiptV1{}, fail(FailureCanonical)
	}
	now = now.UTC().Truncate(time.Microsecond)
	from, _ := parseTime(bundle.Statement.NotBefore)
	until, _ := parseTime(bundle.Statement.ExpiresAt)
	if now.Before(from) || !now.Before(until) {
		return ReceiptV1{}, fail(FailureTime)
	}
	if floor.MinimumSequence == 0 || bundle.Statement.Sequence < floor.MinimumSequence {
		return ReceiptV1{}, fail(FailureRollback)
	}
	if bundle.Statement.Sequence == floor.MinimumSequence {
		if !hexPattern.MatchString(floor.CurrentBundleSHA256) || subtle.ConstantTimeCompare([]byte(bundleSHA256), []byte(floor.CurrentBundleSHA256)) != 1 {
			return ReceiptV1{}, fail(FailureRollback)
		}
	} else if !hexPattern.MatchString(floor.CurrentBundleSHA256) || subtle.ConstantTimeCompare([]byte(bundle.Statement.PreviousBundleSHA256), []byte(floor.CurrentBundleSHA256)) != 1 {
		return ReceiptV1{}, fail(FailureBinding)
	}
	preimage, err := signaturePreimage(bundle.Statement)
	if err != nil {
		return ReceiptV1{}, fail(FailureInternal)
	}
	keys := make(map[string]RootKeyV1, len(root.Keys))
	for _, key := range root.Keys {
		keys[key.KeyID] = key
	}
	seen, operators, roots := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	signerIDs := make([]string, 0, len(bundle.Signatures))
	for _, signature := range bundle.Signatures {
		if _, duplicate := seen[signature.KeyID]; duplicate {
			return ReceiptV1{}, fail(FailureSignature)
		}
		seen[signature.KeyID] = struct{}{}
		key, ok := keys[signature.KeyID]
		if !ok || key.RevocationSequence != 0 && key.RevocationSequence <= bundle.Statement.Sequence {
			return ReceiptV1{}, fail(FailureSignature)
		}
		keyFrom, ok1 := parseTime(key.NotBefore)
		keyUntil, ok2 := parseTime(key.ExpiresAt)
		public, e1 := base64.RawURLEncoding.Strict().DecodeString(key.PublicKey)
		signed, e2 := base64.RawURLEncoding.Strict().DecodeString(signature.Signature)
		if !ok1 || !ok2 || from.Before(keyFrom) || until.After(keyUntil) || e1 != nil || e2 != nil || len(public) != ed25519.PublicKeySize || len(signed) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(public), preimage, signed) {
			return ReceiptV1{}, fail(FailureSignature)
		}
		operators[key.OperatorID] = struct{}{}
		roots[key.TrustRootID] = struct{}{}
		signerIDs = append(signerIDs, key.KeyID)
	}
	if uint32(len(signerIDs)) < root.Threshold || uint32(len(operators)) < root.Threshold || uint32(len(roots)) < root.Threshold {
		return ReceiptV1{}, fail(FailureSignature)
	}
	if !sort.StringsAreSorted(signerIDs) {
		return ReceiptV1{}, fail(FailureCanonical)
	}
	receipt := ReceiptV1{Schema: ReceiptSchemaV1, VerificationPolicyVersion: PolicyVersionV1, RootSHA256: pinnedRootSHA256, BundleSHA256: bundleSHA256, Sequence: bundle.Statement.Sequence, PreviousBundleSHA256: bundle.Statement.PreviousBundleSHA256, ObserverManifestSHA256: bundle.Statement.ObserverManifestSHA256, VerifierBuildSHA256: bundle.Statement.VerifierBuildSHA256, SignerKeyIDs: signerIDs, ValidUntil: bundle.Statement.ExpiresAt}
	receipt.ReceiptSHA256, err = receiptDigest(receipt)
	if err != nil {
		return ReceiptV1{}, fail(FailureInternal)
	}
	return receipt, nil
}

func validateRoot(v RootV1) error {
	if v.Schema != RootSchemaV1 || v.VerificationPolicyVersion != PolicyVersionV1 || !idPattern.MatchString(v.RootID) || v.Threshold < 2 || int(v.Threshold) > len(v.Keys) || len(v.Keys) > 16 {
		return fail(FailureRoot)
	}
	ids, operators, roots := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	publicKeys := map[string]struct{}{}
	previousKeyID := ""
	for _, key := range v.Keys {
		from, a := parseTime(key.NotBefore)
		until, b := parseTime(key.ExpiresAt)
		public, e := base64.RawURLEncoding.Strict().DecodeString(key.PublicKey)
		if !idPattern.MatchString(key.KeyID) || !idPattern.MatchString(key.OperatorID) || !idPattern.MatchString(key.TrustRootID) || key.Algorithm != AlgorithmV1 || !a || !b || !until.After(from) || e != nil || len(public) != ed25519.PublicKeySize {
			return fail(FailureRoot)
		}
		if previousKeyID != "" && key.KeyID <= previousKeyID {
			return fail(FailureRoot)
		}
		previousKeyID = key.KeyID
		if _, ok := ids[key.KeyID]; ok {
			return fail(FailureRoot)
		}
		if _, ok := publicKeys[key.PublicKey]; ok {
			return fail(FailureRoot)
		}
		ids[key.KeyID] = struct{}{}
		publicKeys[key.PublicKey] = struct{}{}
		operators[key.OperatorID] = struct{}{}
		roots[key.TrustRootID] = struct{}{}
	}
	if uint32(len(operators)) < v.Threshold || uint32(len(roots)) < v.Threshold {
		return fail(FailureRoot)
	}
	return nil
}
func validateStatement(v BundleStatementV1) error {
	issued, a := parseTime(v.IssuedAt)
	from, b := parseTime(v.NotBefore)
	until, c := parseTime(v.ExpiresAt)
	if v.Schema != BundleSchemaV1 || v.VerificationPolicyVersion != PolicyVersionV1 || !idPattern.MatchString(v.BundleID) || v.Sequence == 0 || !hexPattern.MatchString(v.PreviousBundleSHA256) || !hexPattern.MatchString(v.ObserverManifestSHA256) || !hexPattern.MatchString(v.VerifierBuildSHA256) || !a || !b || !c || from.Before(issued) || !until.After(from) || until.Sub(from) > 30*24*time.Hour {
		return fail(FailureCanonical)
	}
	return nil
}
func parseTime(v string) (time.Time, bool) {
	parsed, err := time.Parse("2006-01-02T15:04:05.000000Z", v)
	return parsed, err == nil && parsed.Format("2006-01-02T15:04:05.000000Z") == v
}
