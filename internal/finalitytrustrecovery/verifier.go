package finalitytrustrecovery

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrust"
	"regexp"
	"sort"
	"strings"
	"time"
)

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)

func Verify(compromisedRaw []byte, compromisedPin string, emergencyRaw []byte, emergencyPin string, newRootRaw []byte, envelopeRaw, newBundleRaw []byte, floor FloorV1, now time.Time) (ReceiptV1, error) {
	compromised, err := finalitytrust.ParseCanonicalRootV1(compromisedRaw)
	if err != nil || !pinned(compromisedRaw, compromisedPin) || validateRoot(compromised) != nil {
		return ReceiptV1{}, fail(FailureCompromisedRoot)
	}
	emergency, err := finalitytrust.ParseCanonicalRootV1(emergencyRaw)
	if err != nil || !pinned(emergencyRaw, emergencyPin) || validateRoot(emergency) != nil || rootsCollide(compromised, emergency) {
		return ReceiptV1{}, fail(FailureEmergencyRoot)
	}
	newRoot, err := finalitytrust.ParseCanonicalRootV1(newRootRaw)
	if err != nil || validateRoot(newRoot) != nil || rootsCollide(compromised, newRoot) || rootsCollide(emergency, newRoot) {
		return ReceiptV1{}, fail(FailureNewRoot)
	}
	newPin := shaHex(newRootRaw)
	envelope, err := ParseCanonicalEnvelopeV1(envelopeRaw)
	if err != nil || envelope.Schema != EnvelopeSchemaV1 || validateStatement(envelope.Statement) != nil {
		return ReceiptV1{}, fail(FailureCanonical)
	}
	statement := envelope.Statement
	if statement.CompromisedRootSHA256 != compromisedPin || statement.EmergencyRootSHA256 != emergencyPin || statement.NewRootSHA256 != newPin || statement.CompromisedRootSHA256 != floor.CompromisedRootSHA256 || statement.EmergencyRootSHA256 != floor.EmergencyRootSHA256 || statement.PreviousBundleSHA256 != floor.CurrentBundleSHA256 || statement.PreviousBundleSequence != floor.MinimumBundleSequence || statement.RevocationSequence != floor.RevocationSequence || statement.CurrentRevocationSHA256 != floor.CurrentRevocationSHA256 {
		return ReceiptV1{}, fail(FailureBinding)
	}
	if !rootIsRevoked(floor, compromisedPin) {
		return ReceiptV1{}, fail(FailureBinding)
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
	bundleReceipt, err := finalitytrust.Verify(newRootRaw, newPin, newBundleRaw, finalitytrust.FloorV1{MinimumSequence: floor.MinimumBundleSequence, CurrentBundleSHA256: floor.CurrentBundleSHA256}, now)
	if err != nil || bundleReceipt.BundleSHA256 != statement.NewBundleSHA256 || bundleReceipt.Sequence != statement.NewBundleSequence {
		return ReceiptV1{}, fail(FailureNewBundle)
	}
	if recoveryTargetRevoked(floor, bundleReceipt, newPin) {
		return ReceiptV1{}, fail(FailureNewBundle)
	}
	message, err := preimage(statement)
	if err != nil {
		return ReceiptV1{}, fail(FailureInternal)
	}
	emergencySigners, err := verifyThreshold(emergency, envelope.EmergencySignatures, message, statement.PreviousBundleSequence, effective, expires)
	if err != nil {
		return ReceiptV1{}, fail(FailureEmergencyThreshold)
	}
	receipt := ReceiptV1{Schema: ReceiptSchemaV1, VerificationPolicyVersion: 1, RecoverySHA256: shaHex(envelopeRaw), RotationSequence: statement.RotationSequence, PreviousRotationSHA256: statement.PreviousRotationSHA256, RevocationSequence: statement.RevocationSequence, CurrentRevocationSHA256: statement.CurrentRevocationSHA256, CompromisedRootSHA256: statement.CompromisedRootSHA256, EmergencyRootSHA256: statement.EmergencyRootSHA256, NewRootSHA256: statement.NewRootSHA256, PreviousBundleSHA256: statement.PreviousBundleSHA256, PreviousBundleSequence: statement.PreviousBundleSequence, NewBundleSHA256: statement.NewBundleSHA256, NewBundleSequence: statement.NewBundleSequence, NewBundleReceiptSHA256: bundleReceipt.ReceiptSHA256, ObserverManifestSHA256: bundleReceipt.ObserverManifestSHA256, VerifierBuildSHA256: bundleReceipt.VerifierBuildSHA256, EmergencySignerKeyIDs: emergencySigners, NewRootSignerKeyIDs: append([]string(nil), bundleReceipt.SignerKeyIDs...), EffectiveAt: statement.EffectiveAt, ExpiresAt: statement.ExpiresAt}
	receipt.ReceiptSHA256, err = receiptDigest(receipt)
	if err != nil {
		return ReceiptV1{}, fail(FailureInternal)
	}
	return receipt, nil
}
func validateStatement(v StatementV1) error {
	issued, a := parseTime(v.IssuedAt)
	effective, b := parseTime(v.EffectiveAt)
	expires, c := parseTime(v.ExpiresAt)
	if v.Schema != StatementSchemaV1 || v.VerificationPolicyVersion != 1 || !idPattern.MatchString(v.RecoveryID) || v.RotationSequence == 0 || v.RevocationSequence == 0 || v.PreviousBundleSequence == 0 || v.NewBundleSequence <= v.PreviousBundleSequence || !allDigests(v.PreviousRotationSHA256, v.CurrentRevocationSHA256, v.CompromisedRootSHA256, v.EmergencyRootSHA256, v.NewRootSHA256, v.PreviousBundleSHA256, v.NewBundleSHA256) || !a || !b || !c || effective.Before(issued) || !expires.After(effective) || expires.Sub(effective) > 24*time.Hour {
		return fail(FailureCanonical)
	}
	return nil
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
			return nil, fail(FailureEmergencyThreshold)
		}
		seen[signature.KeyID] = struct{}{}
		key, ok := keys[signature.KeyID]
		if !ok || key.RevocationSequence != 0 && key.RevocationSequence <= sequence {
			return nil, fail(FailureEmergencyThreshold)
		}
		from, a := parseTime(key.NotBefore)
		until, b := parseTime(key.ExpiresAt)
		public, e1 := base64.RawURLEncoding.Strict().DecodeString(key.PublicKey)
		signed, e2 := base64.RawURLEncoding.Strict().DecodeString(signature.Signature)
		if !a || !b || effective.Before(from) || expires.After(until) || e1 != nil || e2 != nil || len(public) != ed25519.PublicKeySize || len(signed) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(public), message, signed) {
			return nil, fail(FailureEmergencyThreshold)
		}
		operators[key.OperatorID] = struct{}{}
		roots[key.TrustRootID] = struct{}{}
		ids = append(ids, key.KeyID)
	}
	if uint32(len(ids)) < root.Threshold || uint32(len(operators)) < root.Threshold || uint32(len(roots)) < root.Threshold || !sort.StringsAreSorted(ids) {
		return nil, fail(FailureEmergencyThreshold)
	}
	return ids, nil
}
func validateRoot(root finalitytrust.RootV1) error {
	if root.Schema != finalitytrust.RootSchemaV1 || root.VerificationPolicyVersion != 1 || !idPattern.MatchString(root.RootID) || root.Threshold < 2 || int(root.Threshold) > len(root.Keys) || len(root.Keys) > 16 {
		return fail(FailureCanonical)
	}
	previous := ""
	operators, roots, publicKeys := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	for _, key := range root.Keys {
		from, a := parseTime(key.NotBefore)
		until, b := parseTime(key.ExpiresAt)
		public, e := base64.RawURLEncoding.Strict().DecodeString(key.PublicKey)
		if key.KeyID <= previous || !idPattern.MatchString(key.KeyID) || !idPattern.MatchString(key.OperatorID) || !idPattern.MatchString(key.TrustRootID) || key.Algorithm != finalitytrust.AlgorithmV1 || !a || !b || !until.After(from) || e != nil || len(public) != ed25519.PublicKeySize {
			return fail(FailureCanonical)
		}
		if _, ok := publicKeys[key.PublicKey]; ok {
			return fail(FailureCanonical)
		}
		previous = key.KeyID
		operators[key.OperatorID] = struct{}{}
		roots[key.TrustRootID] = struct{}{}
		publicKeys[key.PublicKey] = struct{}{}
	}
	if uint32(len(operators)) < root.Threshold || uint32(len(roots)) < root.Threshold {
		return fail(FailureCanonical)
	}
	return nil
}
func rootsCollide(a, b finalitytrust.RootV1) bool {
	ids, operators, trust, public := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	for _, key := range a.Keys {
		ids[key.KeyID] = struct{}{}
		operators[key.OperatorID] = struct{}{}
		trust[key.TrustRootID] = struct{}{}
		public[key.PublicKey] = struct{}{}
	}
	for _, key := range b.Keys {
		if _, ok := ids[key.KeyID]; ok {
			return true
		}
		if _, ok := operators[key.OperatorID]; ok {
			return true
		}
		if _, ok := trust[key.TrustRootID]; ok {
			return true
		}
		if _, ok := public[key.PublicKey]; ok {
			return true
		}
	}
	return a.RootID == b.RootID
}
func pinned(raw []byte, pin string) bool {
	return digestPattern.MatchString(pin) && subtle.ConstantTimeCompare([]byte(shaHex(raw)), []byte(pin)) == 1
}
func allDigests(values ...string) bool {
	for _, value := range values {
		if !digestPattern.MatchString(value) {
			return false
		}
	}
	return true
}
func rootIsRevoked(floor FloorV1, root string) bool {
	for _, target := range floor.RevokedTargets {
		if target.Kind == "ROOT" && target.Value == root {
			return true
		}
	}
	return false
}
func recoveryTargetRevoked(floor FloorV1, receipt finalitytrust.ReceiptV1, newRoot string) bool {
	for _, target := range floor.RevokedTargets {
		switch target.Kind {
		case "ROOT":
			if target.Value == newRoot {
				return true
			}
		case "TRUST_BUNDLE":
			if target.Value == receipt.BundleSHA256 {
				return true
			}
		case "VERIFIER_BUILD":
			if target.Value == receipt.VerifierBuildSHA256 {
				return true
			}
		case "OBSERVER_MANIFEST":
			if target.Value == receipt.ObserverManifestSHA256 {
				return true
			}
		case "ROOT_KEY":
			for _, key := range receipt.SignerKeyIDs {
				if target.Value == key {
					return true
				}
			}
		}
	}
	return false
}
func parseTime(value string) (time.Time, bool) {
	parsed, err := time.Parse("2006-01-02T15:04:05.000000Z", value)
	return parsed, err == nil && parsed.Format("2006-01-02T15:04:05.000000Z") == value
}
func zeroDigest() string { return strings.Repeat("0", 64) }
