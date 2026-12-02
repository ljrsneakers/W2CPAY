package finalityflooranchor

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"sort"
	"time"
)

const maxDocument = 256 << 10

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
var zeroDigest = string(bytes.Repeat([]byte{'0'}, 64))

func SHA256(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func CanonicalTrustV1(v TrustV1) ([]byte, error) {
	if validateTrust(v) != nil {
		return nil, fail(FailureTrust)
	}
	return json.Marshal(v)
}
func ParseCanonicalTrustV1(raw []byte) (TrustV1, error) {
	v, err := parse[TrustV1](raw, FailureTrust)
	if err != nil || validateTrust(v) != nil {
		return TrustV1{}, fail(FailureTrust)
	}
	return v, nil
}
func CanonicalCheckpointV1(v CheckpointV1) ([]byte, error) {
	if validateCheckpoint(v) != nil {
		return nil, fail(FailureCanonical)
	}
	return json.Marshal(v)
}
func ParseCanonicalCheckpointV1(raw []byte) (CheckpointV1, error) {
	v, err := parse[CheckpointV1](raw, FailureCanonical)
	if err != nil || validateCheckpoint(v) != nil {
		return CheckpointV1{}, fail(FailureCanonical)
	}
	return v, nil
}
func CanonicalPrepareV1(v PrepareV1) ([]byte, error) {
	if validatePrepare(v) != nil {
		return nil, fail(FailureCanonical)
	}
	return json.Marshal(v)
}
func ParseCanonicalPrepareV1(raw []byte) (PrepareV1, error) {
	v, err := parse[PrepareV1](raw, FailureCanonical)
	if err != nil || validatePrepare(v) != nil {
		return PrepareV1{}, fail(FailureCanonical)
	}
	return v, nil
}
func parse[T any](raw []byte, class FailureClass) (T, error) {
	var v T
	if len(raw) == 0 || len(raw) > maxDocument {
		return v, fail(class)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil {
		return v, fail(class)
	}
	var trailing any
	if d.Decode(&trailing) != io.EOF {
		return v, fail(class)
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(raw, canonical) {
		return v, fail(class)
	}
	return v, nil
}
func VerifyCheckpoint(trustRaw []byte, trustPin string, checkpointRaw []byte, minimumEpoch uint64, expectedPrevious string, now time.Time) (CheckpointV1, error) {
	trust, err := trusted(trustRaw, trustPin)
	if err != nil {
		return CheckpointV1{}, err
	}
	v, err := ParseCanonicalCheckpointV1(checkpointRaw)
	if err != nil {
		return CheckpointV1{}, err
	}
	now = now.UTC().Truncate(time.Microsecond)
	if !active(now, trust.NotBefore, trust.ExpiresAt) || !active(now, v.IssuedAt, v.ExpiresAt) {
		return CheckpointV1{}, fail(FailureTime)
	}
	if v.WitnessSetID != trust.WitnessSetID {
		return CheckpointV1{}, fail(FailureBinding)
	}
	if v.Epoch < minimumEpoch {
		return CheckpointV1{}, fail(FailureRollback)
	}
	if expectedPrevious != "" && subtle.ConstantTimeCompare([]byte(v.PreviousCheckpointSHA256), []byte(expectedPrevious)) != 1 {
		return CheckpointV1{}, fail(FailureRollback)
	}
	preimage, err := checkpointPreimage(v)
	if err != nil || verifyThreshold(trust, v.Signatures, preimage, now) != nil {
		return CheckpointV1{}, fail(FailureThreshold)
	}
	return v, nil
}
func VerifyPrepare(trustRaw []byte, trustPin string, currentCheckpointRaw, prepareRaw []byte, currentFloor, nextFloor, handoffReceipt, operation string, now time.Time) (PrepareV1, error) {
	trust, err := trusted(trustRaw, trustPin)
	if err != nil {
		return PrepareV1{}, err
	}
	checkpoint, err := VerifyCheckpoint(trustRaw, trustPin, currentCheckpointRaw, 1, "", now)
	if err != nil {
		return PrepareV1{}, err
	}
	v, err := ParseCanonicalPrepareV1(prepareRaw)
	if err != nil {
		return PrepareV1{}, err
	}
	now = now.UTC().Truncate(time.Microsecond)
	if !active(now, v.IssuedAt, v.ExpiresAt) {
		return PrepareV1{}, fail(FailureTime)
	}
	if v.WitnessSetID != trust.WitnessSetID || v.CurrentCheckpointSHA256 != SHA256(currentCheckpointRaw) || v.CurrentEpoch != checkpoint.Epoch || v.CurrentFloorSHA256 != checkpoint.FloorSHA256 || v.CurrentFloorSHA256 != currentFloor || v.NextFloorSHA256 != nextFloor || v.HandoffReceiptSHA256 != handoffReceipt || v.Operation != operation {
		return PrepareV1{}, fail(FailureBinding)
	}
	if v.NextEpoch != v.CurrentEpoch+1 || v.NextFloorSHA256 == v.CurrentFloorSHA256 {
		return PrepareV1{}, fail(FailureTransition)
	}
	preimage, err := preparePreimage(v)
	if err != nil || verifyThreshold(trust, v.Signatures, preimage, now) != nil {
		return PrepareV1{}, fail(FailureThreshold)
	}
	return v, nil
}
func VerifyFinalizedCheckpoint(trustRaw []byte, trustPin string, currentRaw, prepareRaw, nextRaw []byte, now time.Time) (CheckpointV1, error) {
	trust, err := trusted(trustRaw, trustPin)
	if err != nil {
		return CheckpointV1{}, err
	}
	current, err := VerifyCheckpoint(trustRaw, trustPin, currentRaw, 1, "", now)
	if err != nil {
		return CheckpointV1{}, err
	}
	prepare, err := ParseCanonicalPrepareV1(prepareRaw)
	if err != nil {
		return CheckpointV1{}, err
	}
	now = now.UTC().Truncate(time.Microsecond)
	if prepare.WitnessSetID != trust.WitnessSetID || prepare.CurrentCheckpointSHA256 != SHA256(currentRaw) || prepare.CurrentEpoch != current.Epoch || prepare.CurrentFloorSHA256 != current.FloorSHA256 || prepare.NextEpoch != current.Epoch+1 || prepare.NextFloorSHA256 == prepare.CurrentFloorSHA256 {
		return CheckpointV1{}, fail(FailureTransition)
	}
	prepareIssued, _ := parseTime(prepare.IssuedAt)
	preimage, preimageErr := preparePreimage(prepare)
	if preimageErr != nil || verifyThreshold(trust, prepare.Signatures, preimage, prepareIssued) != nil {
		return CheckpointV1{}, fail(FailureThreshold)
	}
	next, err := VerifyCheckpoint(trustRaw, trustPin, nextRaw, current.Epoch+1, SHA256(currentRaw), now)
	if err != nil {
		return CheckpointV1{}, err
	}
	nextIssued, _ := parseTime(next.IssuedAt)
	prepareExpires, _ := parseTime(prepare.ExpiresAt)
	if nextIssued.Before(prepareIssued) || !nextIssued.Before(prepareExpires) {
		return CheckpointV1{}, fail(FailureTime)
	}
	if next.Epoch != prepare.NextEpoch || next.FloorSHA256 != prepare.NextFloorSHA256 || next.PrepareSHA256 != SHA256(prepareRaw) {
		return CheckpointV1{}, fail(FailureTransition)
	}
	return next, nil
}
func trusted(raw []byte, pin string) (TrustV1, error) {
	v, err := ParseCanonicalTrustV1(raw)
	if err != nil || !digestPattern.MatchString(pin) || subtle.ConstantTimeCompare([]byte(SHA256(raw)), []byte(pin)) != 1 {
		return TrustV1{}, fail(FailureTrust)
	}
	return v, nil
}
func checkpointPreimage(v CheckpointV1) ([]byte, error) {
	v.Signatures = []SignatureV1{}
	raw, err := json.Marshal(v)
	return domain(CheckpointDomainV1, raw), err
}
func preparePreimage(v PrepareV1) ([]byte, error) {
	v.Signatures = []SignatureV1{}
	raw, err := json.Marshal(v)
	return domain(PrepareDomainV1, raw), err
}
func domain(name string, raw []byte) []byte { return append(append([]byte(name), 0), raw...) }
func verifyThreshold(trust TrustV1, signatures []SignatureV1, message []byte, at time.Time) error {
	if len(signatures) < int(trust.Threshold) || len(signatures) > len(trust.Keys) {
		return fail(FailureThreshold)
	}
	operators := map[string]struct{}{}
	roots := map[string]struct{}{}
	valid := 0
	previous := ""
	for _, signature := range signatures {
		if signature.KeyID <= previous {
			return fail(FailureThreshold)
		}
		index := sort.Search(len(trust.Keys), func(i int) bool { return trust.Keys[i].KeyID >= signature.KeyID })
		if index >= len(trust.Keys) || trust.Keys[index].KeyID != signature.KeyID {
			return fail(FailureThreshold)
		}
		key := trust.Keys[index]
		if key.RevocationSequence != 0 && key.RevocationSequence <= trust.Sequence || !active(at, key.NotBefore, key.ExpiresAt) {
			return fail(FailureThreshold)
		}
		public, e1 := base64.RawURLEncoding.Strict().DecodeString(key.PublicKey)
		raw, e2 := base64.RawURLEncoding.Strict().DecodeString(signature.Signature)
		if e1 != nil || e2 != nil || len(public) != ed25519.PublicKeySize || len(raw) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(public), message, raw) {
			return fail(FailureThreshold)
		}
		if _, ok := operators[key.OperatorID]; ok {
			return fail(FailureThreshold)
		}
		if _, ok := roots[key.TrustRootID]; ok {
			return fail(FailureThreshold)
		}
		operators[key.OperatorID] = struct{}{}
		roots[key.TrustRootID] = struct{}{}
		valid++
		previous = signature.KeyID
	}
	if valid < int(trust.Threshold) {
		return fail(FailureThreshold)
	}
	return nil
}
func validateTrust(v TrustV1) error {
	issued, a := parseTime(v.IssuedAt)
	from, b := parseTime(v.NotBefore)
	until, c := parseTime(v.ExpiresAt)
	if v.Schema != TrustSchemaV1 || v.VerificationPolicyVersion != 1 || !idPattern.MatchString(v.WitnessSetID) || v.Sequence == 0 || v.Threshold < 2 || int(v.Threshold) > len(v.Keys) || len(v.Keys) > 16 || !a || !b || !c || from.Before(issued) || !until.After(from) || until.Sub(from) > 365*24*time.Hour {
		return fail(FailureTrust)
	}
	previous := ""
	publics := map[string]struct{}{}
	for _, key := range v.Keys {
		keyFrom, d := parseTime(key.NotBefore)
		keyUntil, e := parseTime(key.ExpiresAt)
		public, decode := base64.RawURLEncoding.Strict().DecodeString(key.PublicKey)
		if key.KeyID <= previous || !idPattern.MatchString(key.KeyID) || !idPattern.MatchString(key.OperatorID) || !idPattern.MatchString(key.TrustRootID) || key.Algorithm != AlgorithmV1 || !d || !e || keyFrom.Before(from) || keyUntil.After(until) || !keyUntil.After(keyFrom) || decode != nil || len(public) != ed25519.PublicKeySize {
			return fail(FailureTrust)
		}
		if _, ok := publics[key.PublicKey]; ok {
			return fail(FailureTrust)
		}
		publics[key.PublicKey] = struct{}{}
		previous = key.KeyID
	}
	return nil
}
func validateCheckpoint(v CheckpointV1) error {
	issued, a := parseTime(v.IssuedAt)
	until, b := parseTime(v.ExpiresAt)
	if v.Schema != CheckpointSchemaV1 || v.VerificationPolicyVersion != 1 || !idPattern.MatchString(v.WitnessSetID) || v.Epoch == 0 || !digestPattern.MatchString(v.FloorSHA256) || !digestPattern.MatchString(v.PreviousCheckpointSHA256) || !digestPattern.MatchString(v.PrepareSHA256) || !a || !b || !until.After(issued) || until.Sub(issued) > 24*time.Hour || len(v.Signatures) == 0 {
		return fail(FailureCanonical)
	}
	if v.Epoch == 1 && (v.PreviousCheckpointSHA256 != zeroDigest || v.PrepareSHA256 != zeroDigest) {
		return fail(FailureCanonical)
	}
	if v.Epoch > 1 && (v.PreviousCheckpointSHA256 == zeroDigest || v.PrepareSHA256 == zeroDigest) {
		return fail(FailureCanonical)
	}
	return nil
}
func validatePrepare(v PrepareV1) error {
	issued, a := parseTime(v.IssuedAt)
	until, b := parseTime(v.ExpiresAt)
	nonce, e := base64.RawURLEncoding.Strict().DecodeString(v.Nonce)
	if v.Schema != PrepareSchemaV1 || v.VerificationPolicyVersion != 1 || !idPattern.MatchString(v.WitnessSetID) || !digestPattern.MatchString(v.CurrentCheckpointSHA256) || v.CurrentEpoch == 0 || v.NextEpoch == 0 || !digestPattern.MatchString(v.CurrentFloorSHA256) || !digestPattern.MatchString(v.NextFloorSHA256) || !digestPattern.MatchString(v.HandoffReceiptSHA256) || !validOperation(v.Operation) || e != nil || len(nonce) != 32 || !a || !b || !until.After(issued) || until.Sub(issued) > 5*time.Minute || len(v.Signatures) == 0 {
		return fail(FailureCanonical)
	}
	return nil
}
func validOperation(v string) bool {
	switch v {
	case "commit-bundle", "commit-rotation", "commit-revocation", "commit-recovery":
		return true
	}
	return false
}
func parseTime(v string) (time.Time, bool) {
	parsed, err := time.Parse("2006-01-02T15:04:05.000000Z", v)
	return parsed, err == nil && parsed.Format("2006-01-02T15:04:05.000000Z") == v
}
func active(now time.Time, fromText, untilText string) bool {
	from, a := parseTime(fromText)
	until, b := parseTime(untilText)
	return a && b && !now.Before(from) && now.Before(until)
}
