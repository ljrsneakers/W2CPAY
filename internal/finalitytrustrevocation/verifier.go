package finalitytrustrevocation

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

func Verify(activeRootRaw []byte, activeRootPin string, emergencyRootRaw []byte, envelopeRaw []byte, floor FloorV1, now time.Time) (ReceiptV1, error) {
	active, err := finalitytrust.ParseCanonicalRootV1(activeRootRaw)
	if err != nil || !digestPattern.MatchString(activeRootPin) || subtle.ConstantTimeCompare([]byte(shaHex(activeRootRaw)), []byte(activeRootPin)) != 1 || validateRoot(active) != nil {
		return ReceiptV1{}, fail(FailureActiveRoot)
	}
	emergency, err := finalitytrust.ParseCanonicalRootV1(emergencyRootRaw)
	if err != nil || validateRoot(emergency) != nil || rootsCollide(active, emergency) {
		return ReceiptV1{}, fail(FailureEmergencyRoot)
	}
	emergencyPin := shaHex(emergencyRootRaw)
	envelope, err := ParseCanonicalEnvelopeV1(envelopeRaw)
	if err != nil || envelope.Schema != EnvelopeSchemaV1 || validateStatement(envelope.Statement, active) != nil {
		return ReceiptV1{}, fail(FailureCanonical)
	}
	statement := envelope.Statement
	if statement.ActiveRootSHA256 != activeRootPin || statement.ActiveRootSHA256 != floor.ActiveRootSHA256 || statement.MinimumBundleSequence != floor.MinimumBundleSequence || statement.CurrentBundleSHA256 != floor.CurrentBundleSHA256 {
		return ReceiptV1{}, fail(FailureBinding)
	}
	if floor.RevocationSequence == 0 {
		if floor.CurrentRevocationSHA256 != strings.Repeat("0", 64) {
			return ReceiptV1{}, fail(FailureRollback)
		}
	} else if !digestPattern.MatchString(floor.CurrentRevocationSHA256) {
		return ReceiptV1{}, fail(FailureRollback)
	}
	if statement.RevocationSequence != floor.RevocationSequence+1 || statement.PreviousRevocationSHA256 != floor.CurrentRevocationSHA256 {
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
	signers, err := verifyThreshold(emergency, envelope.EmergencySignatures, message, statement.MinimumBundleSequence, effective, expires)
	if err != nil {
		return ReceiptV1{}, fail(FailureThreshold)
	}
	receipt := ReceiptV1{Schema: ReceiptSchemaV1, VerificationPolicyVersion: 1, RevocationSHA256: shaHex(envelopeRaw), RevocationSequence: statement.RevocationSequence, PreviousRevocationSHA256: statement.PreviousRevocationSHA256, ActiveRootSHA256: statement.ActiveRootSHA256, EmergencyRootSHA256: emergencyPin, CurrentBundleSHA256: statement.CurrentBundleSHA256, MinimumBundleSequence: statement.MinimumBundleSequence, Targets: append([]TargetV1(nil), statement.Targets...), SignerKeyIDs: signers, EffectiveAt: statement.EffectiveAt, ExpiresAt: statement.ExpiresAt}
	receipt.ReceiptSHA256, err = receiptDigest(receipt)
	if err != nil {
		return ReceiptV1{}, fail(FailureInternal)
	}
	return receipt, nil
}
func validateStatement(v StatementV1, active finalitytrust.RootV1) error {
	issued, a := parseTime(v.IssuedAt)
	effective, b := parseTime(v.EffectiveAt)
	expires, c := parseTime(v.ExpiresAt)
	if v.Schema != StatementSchemaV1 || v.VerificationPolicyVersion != 1 || !idPattern.MatchString(v.RevocationID) || v.RevocationSequence == 0 || v.MinimumBundleSequence == 0 || !digestPattern.MatchString(v.PreviousRevocationSHA256) || !digestPattern.MatchString(v.ActiveRootSHA256) || !digestPattern.MatchString(v.CurrentBundleSHA256) || !a || !b || !c || effective.Before(issued) || !expires.After(effective) || expires.Sub(effective) > 24*time.Hour || validateTargets(v.Targets) != nil {
		return fail(FailureCanonical)
	}
	keys := map[string]struct{}{}
	for _, key := range active.Keys {
		keys[key.KeyID] = struct{}{}
	}
	for _, target := range v.Targets {
		switch target.Kind {
		case "ROOT":
			if target.Value != v.ActiveRootSHA256 {
				return fail(FailureCanonical)
			}
		case "TRUST_BUNDLE":
			if target.Value != v.CurrentBundleSHA256 {
				return fail(FailureCanonical)
			}
		case "ROOT_KEY":
			if _, ok := keys[target.Value]; !ok {
				return fail(FailureCanonical)
			}
		}
	}
	return nil
}
func validateTargets(values []TargetV1) error {
	if len(values) == 0 || len(values) > 64 {
		return fail(FailureCanonical)
	}
	previous := ""
	for _, value := range values {
		key := value.Kind + "\x00" + value.Value
		if key <= previous {
			return fail(FailureCanonical)
		}
		previous = key
		switch value.Kind {
		case "OBSERVER_MANIFEST", "ROOT", "TRUST_BUNDLE", "VERIFIER_BUILD":
			if !digestPattern.MatchString(value.Value) {
				return fail(FailureCanonical)
			}
		case "ROOT_KEY":
			if !idPattern.MatchString(value.Value) {
				return fail(FailureCanonical)
			}
		default:
			return fail(FailureCanonical)
		}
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
			return nil, fail(FailureThreshold)
		}
		seen[signature.KeyID] = struct{}{}
		key, ok := keys[signature.KeyID]
		if !ok || key.RevocationSequence != 0 && key.RevocationSequence <= sequence {
			return nil, fail(FailureThreshold)
		}
		from, a := parseTime(key.NotBefore)
		until, b := parseTime(key.ExpiresAt)
		public, e1 := base64.RawURLEncoding.Strict().DecodeString(key.PublicKey)
		signed, e2 := base64.RawURLEncoding.Strict().DecodeString(signature.Signature)
		if !a || !b || effective.Before(from) || expires.After(until) || e1 != nil || e2 != nil || len(public) != ed25519.PublicKeySize || len(signed) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(public), message, signed) {
			return nil, fail(FailureThreshold)
		}
		operators[key.OperatorID] = struct{}{}
		roots[key.TrustRootID] = struct{}{}
		ids = append(ids, key.KeyID)
	}
	if uint32(len(ids)) < root.Threshold || uint32(len(operators)) < root.Threshold || uint32(len(roots)) < root.Threshold || !sort.StringsAreSorted(ids) {
		return nil, fail(FailureThreshold)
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
func rootsCollide(active, emergency finalitytrust.RootV1) bool {
	ids, operators, trust, public := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	for _, key := range active.Keys {
		ids[key.KeyID] = struct{}{}
		operators[key.OperatorID] = struct{}{}
		trust[key.TrustRootID] = struct{}{}
		public[key.PublicKey] = struct{}{}
	}
	for _, key := range emergency.Keys {
		if _, ok := ids[key.KeyID]; ok {
			return true
		}
		if _, ok := trust[key.TrustRootID]; ok {
			return true
		}
		if _, ok := operators[key.OperatorID]; ok {
			return true
		}
		if _, ok := public[key.PublicKey]; ok {
			return true
		}
	}
	return active.RootID == emergency.RootID
}
func parseTime(value string) (time.Time, bool) {
	parsed, err := time.Parse("2006-01-02T15:04:05.000000Z", value)
	return parsed, err == nil && parsed.Format("2006-01-02T15:04:05.000000Z") == value
}
