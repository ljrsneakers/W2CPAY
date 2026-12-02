package finalitytrustrotation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrust"
)

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)

func Verify(oldRootRaw []byte, oldRootPin string, newRootRaw []byte, envelopeRaw []byte, floor FloorV1, now time.Time) (ReceiptV1, error) {
	if len(oldRootRaw) == 0 || len(oldRootRaw) > maximumDocument {
		return ReceiptV1{}, fail(FailureOldRoot)
	}
	if len(newRootRaw) == 0 || len(newRootRaw) > maximumDocument {
		return ReceiptV1{}, fail(FailureNewRoot)
	}
	if len(envelopeRaw) == 0 || len(envelopeRaw) > maximumDocument {
		return ReceiptV1{}, fail(FailureCanonical)
	}
	oldRootRaw = bytes.Clone(oldRootRaw)
	newRootRaw = bytes.Clone(newRootRaw)
	envelopeRaw = bytes.Clone(envelopeRaw)
	oldRootSHA256 := shaHex(oldRootRaw)
	newRootSHA256 := shaHex(newRootRaw)
	envelopeSHA256 := shaHex(envelopeRaw)
	oldRoot, err := finalitytrust.ParseCanonicalRootV1(oldRootRaw)
	if err != nil || !digestPattern.MatchString(oldRootPin) || subtle.ConstantTimeCompare([]byte(oldRootSHA256), []byte(oldRootPin)) != 1 || validateRoot(oldRoot) != nil {
		return ReceiptV1{}, fail(FailureOldRoot)
	}
	newRoot, err := finalitytrust.ParseCanonicalRootV1(newRootRaw)
	if err != nil || validateRoot(newRoot) != nil {
		return ReceiptV1{}, fail(FailureNewRoot)
	}
	newPin := newRootSHA256
	if newPin == oldRootPin || rootsCollide(oldRoot, newRoot) {
		return ReceiptV1{}, fail(FailureNewRoot)
	}
	envelope, err := ParseCanonicalEnvelopeV1(envelopeRaw)
	if err != nil || envelope.Schema != EnvelopeSchemaV1 || validateStatement(envelope.Statement) != nil {
		return ReceiptV1{}, fail(FailureCanonical)
	}
	statement := envelope.Statement
	zero := strings.Repeat("0", 64)
	if statement.OldRootSHA256 != oldRootPin || statement.NewRootSHA256 != newPin || statement.OldRootSHA256 != floor.RootSHA256 || statement.MinimumBundleSequence != floor.MinimumBundleSequence || statement.CurrentBundleSHA256 != floor.CurrentBundleSHA256 || floor.CurrentBundleSHA256 == zero {
		return ReceiptV1{}, fail(FailureBinding)
	}
	if floor.RotationSequence == 0 {
		if floor.CurrentRotationSHA256 != zero {
			return ReceiptV1{}, fail(FailureRollback)
		}
	} else if !digestPattern.MatchString(floor.CurrentRotationSHA256) || floor.CurrentRotationSHA256 == zero {
		return ReceiptV1{}, fail(FailureRollback)
	}
	if statement.RotationSequence != floor.RotationSequence+1 || statement.PreviousRotationSHA256 != floor.CurrentRotationSHA256 {
		return ReceiptV1{}, fail(FailureRollback)
	}
	now = now.UTC().Truncate(time.Microsecond)
	effective, _ := parseTime(statement.EffectiveAt)
	expires, _ := parseTime(statement.ExpiresAt)
	if now.Before(effective) || !now.Before(expires) {
		return ReceiptV1{}, fail(FailureTime)
	}
	message, err := preimage(statement)
	if err != nil {
		return ReceiptV1{}, fail(FailureInternal)
	}
	oldSigners, err := verifyThreshold(oldRoot, envelope.OldRootSignatures, message, statement.MinimumBundleSequence, effective, expires)
	if err != nil {
		return ReceiptV1{}, fail(FailureOldThreshold)
	}
	newSigners, err := verifyThreshold(newRoot, envelope.NewRootSignatures, message, statement.MinimumBundleSequence, effective, expires)
	if err != nil {
		return ReceiptV1{}, fail(FailureNewThreshold)
	}
	receipt := ReceiptV1{Schema: ReceiptSchemaV1, VerificationPolicyVersion: 1, RotationSHA256: envelopeSHA256, RotationSequence: statement.RotationSequence, PreviousRotationSHA256: statement.PreviousRotationSHA256, OldRootSHA256: statement.OldRootSHA256, NewRootSHA256: statement.NewRootSHA256, CurrentBundleSHA256: statement.CurrentBundleSHA256, MinimumBundleSequence: statement.MinimumBundleSequence, OldSignerKeyIDs: oldSigners, NewSignerKeyIDs: newSigners, EffectiveAt: statement.EffectiveAt, ExpiresAt: statement.ExpiresAt}
	receipt.ReceiptSHA256, err = receiptDigest(receipt)
	if err != nil {
		return ReceiptV1{}, fail(FailureInternal)
	}
	return receipt, nil
}
func verifyThreshold(root finalitytrust.RootV1, signatures []SignatureV1, message []byte, sequence uint64, effective, expires time.Time) ([]string, error) {
	keys := map[string]finalitytrust.RootKeyV1{}
	for _, key := range root.Keys {
		keys[key.KeyID] = key
	}
	seen, operators, roots := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	ids := make([]string, 0, len(signatures))
	for _, signature := range signatures {
		if _, ok := seen[signature.KeyID]; ok {
			return nil, fail(FailureCanonical)
		}
		seen[signature.KeyID] = struct{}{}
		key, ok := keys[signature.KeyID]
		if !ok || key.RevocationSequence != 0 && key.RevocationSequence <= sequence {
			return nil, fail(FailureCanonical)
		}
		from, o1 := parseTime(key.NotBefore)
		until, o2 := parseTime(key.ExpiresAt)
		public, e1 := base64.RawURLEncoding.Strict().DecodeString(key.PublicKey)
		signed, e2 := base64.RawURLEncoding.Strict().DecodeString(signature.Signature)
		if !o1 || !o2 || effective.Before(from) || expires.After(until) || e1 != nil || e2 != nil || len(public) != ed25519.PublicKeySize || len(signed) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(public), message, signed) {
			return nil, fail(FailureCanonical)
		}
		operators[key.OperatorID] = struct{}{}
		roots[key.TrustRootID] = struct{}{}
		ids = append(ids, key.KeyID)
	}
	if uint32(len(ids)) < root.Threshold || uint32(len(operators)) < root.Threshold || uint32(len(roots)) < root.Threshold || !sort.StringsAreSorted(ids) {
		return nil, fail(FailureCanonical)
	}
	return ids, nil
}
func validateRoot(root finalitytrust.RootV1) error {
	if root.Schema != finalitytrust.RootSchemaV1 || root.VerificationPolicyVersion != 1 || !idPattern.MatchString(root.RootID) || root.Threshold < 2 || int(root.Threshold) > len(root.Keys) || len(root.Keys) > 16 {
		return fail(FailureCanonical)
	}
	operators, roots, publicKeys := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	previous := ""
	for _, key := range root.Keys {
		from, a := parseTime(key.NotBefore)
		until, b := parseTime(key.ExpiresAt)
		public, e := base64.RawURLEncoding.Strict().DecodeString(key.PublicKey)
		if key.KeyID <= previous || !idPattern.MatchString(key.KeyID) || !idPattern.MatchString(key.OperatorID) || !idPattern.MatchString(key.TrustRootID) || key.Algorithm != finalitytrust.AlgorithmV1 || !a || !b || !until.After(from) || e != nil || len(public) != ed25519.PublicKeySize {
			return fail(FailureCanonical)
		}
		if _, exists := publicKeys[key.PublicKey]; exists {
			return fail(FailureCanonical)
		}
		previous = key.KeyID
		publicKeys[key.PublicKey] = struct{}{}
		operators[key.OperatorID] = struct{}{}
		roots[key.TrustRootID] = struct{}{}
	}
	if uint32(len(operators)) < root.Threshold || uint32(len(roots)) < root.Threshold {
		return fail(FailureCanonical)
	}
	return nil
}
func rootsCollide(oldRoot, newRoot finalitytrust.RootV1) bool {
	ids, trust, public := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	for _, key := range oldRoot.Keys {
		ids[key.KeyID] = struct{}{}
		trust[key.TrustRootID] = struct{}{}
		public[key.PublicKey] = struct{}{}
	}
	for _, key := range newRoot.Keys {
		if _, ok := ids[key.KeyID]; ok {
			return true
		}
		if _, ok := trust[key.TrustRootID]; ok {
			return true
		}
		if _, ok := public[key.PublicKey]; ok {
			return true
		}
	}
	return oldRoot.RootID == newRoot.RootID
}
func validateStatement(v StatementV1) error {
	issued, a := parseTime(v.IssuedAt)
	effective, b := parseTime(v.EffectiveAt)
	expires, c := parseTime(v.ExpiresAt)
	if v.Schema != StatementSchemaV1 || v.VerificationPolicyVersion != 1 || !idPattern.MatchString(v.RotationID) || v.RotationSequence == 0 || v.MinimumBundleSequence == 0 || !digestPattern.MatchString(v.PreviousRotationSHA256) || !digestPattern.MatchString(v.OldRootSHA256) || !digestPattern.MatchString(v.NewRootSHA256) || !digestPattern.MatchString(v.CurrentBundleSHA256) || !a || !b || !c || effective.Before(issued) || !expires.After(effective) || expires.Sub(effective) > 7*24*time.Hour {
		return fail(FailureCanonical)
	}
	return nil
}
func validateReceipt(v ReceiptV1) error {
	if v.Schema != ReceiptSchemaV1 || v.VerificationPolicyVersion != 1 || v.RotationSequence == 0 || v.MinimumBundleSequence == 0 || !digestPattern.MatchString(v.RotationSHA256) || !digestPattern.MatchString(v.PreviousRotationSHA256) || !digestPattern.MatchString(v.OldRootSHA256) || !digestPattern.MatchString(v.NewRootSHA256) || !digestPattern.MatchString(v.CurrentBundleSHA256) || len(v.OldSignerKeyIDs) < 2 || len(v.NewSignerKeyIDs) < 2 || !sort.StringsAreSorted(v.OldSignerKeyIDs) || !sort.StringsAreSorted(v.NewSignerKeyIDs) || !digestPattern.MatchString(v.ReceiptSHA256) {
		return fail(FailureInternal)
	}
	if _, a := parseTime(v.EffectiveAt); !a {
		return fail(FailureInternal)
	}
	if _, b := parseTime(v.ExpiresAt); !b {
		return fail(FailureInternal)
	}
	expected, err := receiptDigest(v)
	if err != nil || subtle.ConstantTimeCompare([]byte(expected), []byte(v.ReceiptSHA256)) != 1 {
		return fail(FailureInternal)
	}
	return nil
}
func parseTime(value string) (time.Time, bool) {
	parsed, err := time.Parse("2006-01-02T15:04:05.000000Z", value)
	return parsed, err == nil && parsed.Format("2006-01-02T15:04:05.000000Z") == value
}
