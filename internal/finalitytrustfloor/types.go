// Package finalitytrustfloor implements isolated durable monotonic state for
// the H1 Stage 2d3 candidate. Linux persistence is intentionally unwired.
package finalitytrustfloor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sort"
	"time"
)

const SchemaV1 = "w2cpay.finality-trust-floor.v1"
const SchemaV2 = "w2cpay.finality-trust-floor.v2"
const SchemaV3 = "w2cpay.finality-trust-floor.v3"
const SchemaV4 = "w2cpay.finality-trust-floor.v4"
const SchemaV5 = "w2cpay.finality-trust-floor.v5"
const maximumStateBytes = 128 << 10

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var targetIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)

type StateV1 struct {
	Schema              string `json:"schema"`
	RootSHA256          string `json:"root_sha256"`
	MinimumSequence     uint64 `json:"minimum_sequence"`
	CurrentBundleSHA256 string `json:"current_bundle_sha256"`
}
type StateV2 struct {
	Schema                string `json:"schema"`
	RootSHA256            string `json:"root_sha256"`
	MinimumBundleSequence uint64 `json:"minimum_bundle_sequence"`
	CurrentBundleSHA256   string `json:"current_bundle_sha256"`
	RotationSequence      uint64 `json:"rotation_sequence"`
	CurrentRotationSHA256 string `json:"current_rotation_sha256"`
}
type RevokedTargetV3 struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}
type StateV3 struct {
	Schema                  string            `json:"schema"`
	RootSHA256              string            `json:"root_sha256"`
	EmergencyRootSHA256     string            `json:"emergency_root_sha256"`
	MinimumBundleSequence   uint64            `json:"minimum_bundle_sequence"`
	CurrentBundleSHA256     string            `json:"current_bundle_sha256"`
	RotationSequence        uint64            `json:"rotation_sequence"`
	CurrentRotationSHA256   string            `json:"current_rotation_sha256"`
	RevocationSequence      uint64            `json:"revocation_sequence"`
	CurrentRevocationSHA256 string            `json:"current_revocation_sha256"`
	RevokedTargets          []RevokedTargetV3 `json:"revoked_targets"`
}
type ConsumedHandoffV4 struct {
	ChallengeSHA256 string `json:"challenge_sha256"`
	ExpiresAt       string `json:"expires_at"`
}
type StateV4 struct {
	Schema                  string              `json:"schema"`
	RootSHA256              string              `json:"root_sha256"`
	EmergencyRootSHA256     string              `json:"emergency_root_sha256"`
	MinimumBundleSequence   uint64              `json:"minimum_bundle_sequence"`
	CurrentBundleSHA256     string              `json:"current_bundle_sha256"`
	RotationSequence        uint64              `json:"rotation_sequence"`
	CurrentRotationSHA256   string              `json:"current_rotation_sha256"`
	RevocationSequence      uint64              `json:"revocation_sequence"`
	CurrentRevocationSHA256 string              `json:"current_revocation_sha256"`
	RevokedTargets          []RevokedTargetV3   `json:"revoked_targets"`
	ConsumedHandoffs        []ConsumedHandoffV4 `json:"consumed_handoffs"`
}
type StateV5 struct {
	Schema                  string              `json:"schema"`
	RootSHA256              string              `json:"root_sha256"`
	EmergencyRootSHA256     string              `json:"emergency_root_sha256"`
	MinimumBundleSequence   uint64              `json:"minimum_bundle_sequence"`
	CurrentBundleSHA256     string              `json:"current_bundle_sha256"`
	RotationSequence        uint64              `json:"rotation_sequence"`
	CurrentRotationSHA256   string              `json:"current_rotation_sha256"`
	RevocationSequence      uint64              `json:"revocation_sequence"`
	CurrentRevocationSHA256 string              `json:"current_revocation_sha256"`
	RevokedTargets          []RevokedTargetV3   `json:"revoked_targets"`
	ConsumedHandoffs        []ConsumedHandoffV4 `json:"consumed_handoffs"`
	AnchorEpoch             uint64              `json:"anchor_epoch"`
	AnchorCheckpointSHA256  string              `json:"anchor_checkpoint_sha256"`
	PendingPrepareSHA256    string              `json:"pending_prepare_sha256"`
}
type FailureClass string

const (
	FailurePath     FailureClass = "TRUST_FLOOR_PATH_INVALID"
	FailureState    FailureClass = "TRUST_FLOOR_STATE_INVALID"
	FailureConflict FailureClass = "TRUST_FLOOR_CONFLICT"
	FailureRollback FailureClass = "TRUST_FLOOR_ROLLBACK"
	FailureIO       FailureClass = "TRUST_FLOOR_IO_UNAVAILABLE"
)

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string { return "finality trust floor failed: " + string(e.Class) }
func fail(c FailureClass) error  { return &Failure{Class: c} }
func ClassOf(err error) FailureClass {
	var value *Failure
	if errors.As(err, &value) && value != nil {
		return value.Class
	}
	return FailureIO
}

func CanonicalStateV1(value StateV1) ([]byte, error) {
	if validateState(value) != nil {
		return nil, fail(FailureState)
	}
	return json.Marshal(value)
}
func ParseCanonicalStateV1(raw []byte) (StateV1, error) {
	var value StateV1
	if len(raw) == 0 || len(raw) > maximumStateBytes {
		return value, fail(FailureState)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil {
		return StateV1{}, fail(FailureState)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return StateV1{}, fail(FailureState)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) || validateState(value) != nil {
		return StateV1{}, fail(FailureState)
	}
	return value, nil
}
func validateState(value StateV1) error {
	if value.Schema != SchemaV1 || value.MinimumSequence == 0 || !digestPattern.MatchString(value.RootSHA256) || !digestPattern.MatchString(value.CurrentBundleSHA256) {
		return fail(FailureState)
	}
	return nil
}
func CanonicalStateV2(value StateV2) ([]byte, error) {
	if validateStateV2(value) != nil {
		return nil, fail(FailureState)
	}
	return json.Marshal(value)
}
func ParseCanonicalStateV2(raw []byte) (StateV2, error) {
	var value StateV2
	if len(raw) == 0 || len(raw) > maximumStateBytes {
		return value, fail(FailureState)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil {
		return StateV2{}, fail(FailureState)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return StateV2{}, fail(FailureState)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) || validateStateV2(value) != nil {
		return StateV2{}, fail(FailureState)
	}
	return value, nil
}
func validateStateV2(value StateV2) error {
	if value.Schema != SchemaV2 || value.MinimumBundleSequence == 0 || !digestPattern.MatchString(value.RootSHA256) || !digestPattern.MatchString(value.CurrentBundleSHA256) || !digestPattern.MatchString(value.CurrentRotationSHA256) {
		return fail(FailureState)
	}
	if value.RotationSequence == 0 && value.CurrentRotationSHA256 != "0000000000000000000000000000000000000000000000000000000000000000" {
		return fail(FailureState)
	}
	return nil
}
func CanonicalStateV3(value StateV3) ([]byte, error) {
	if validateStateV3(value) != nil {
		return nil, fail(FailureState)
	}
	return json.Marshal(value)
}
func ParseCanonicalStateV3(raw []byte) (StateV3, error) {
	var value StateV3
	if len(raw) == 0 || len(raw) > maximumStateBytes {
		return value, fail(FailureState)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil {
		return StateV3{}, fail(FailureState)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return StateV3{}, fail(FailureState)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) || validateStateV3(value) != nil {
		return StateV3{}, fail(FailureState)
	}
	return value, nil
}
func validateStateV3(value StateV3) error {
	if value.Schema != SchemaV3 || value.MinimumBundleSequence == 0 || value.RevokedTargets == nil || !digestPattern.MatchString(value.RootSHA256) || !digestPattern.MatchString(value.EmergencyRootSHA256) || !digestPattern.MatchString(value.CurrentBundleSHA256) || !digestPattern.MatchString(value.CurrentRotationSHA256) || !digestPattern.MatchString(value.CurrentRevocationSHA256) || len(value.RevokedTargets) > 1024 {
		return fail(FailureState)
	}
	zero := "0000000000000000000000000000000000000000000000000000000000000000"
	if value.RootSHA256 == zero || value.EmergencyRootSHA256 == zero || value.CurrentBundleSHA256 == zero ||
		(value.RotationSequence == 0) != (value.CurrentRotationSHA256 == zero) ||
		(value.RevocationSequence == 0) != (value.CurrentRevocationSHA256 == zero) {
		return fail(FailureState)
	}
	if !sort.SliceIsSorted(value.RevokedTargets, func(i, j int) bool { return targetKey(value.RevokedTargets[i]) < targetKey(value.RevokedTargets[j]) }) {
		return fail(FailureState)
	}
	previous := ""
	for _, target := range value.RevokedTargets {
		key := targetKey(target)
		if key == previous || !validRevokedTarget(target) {
			return fail(FailureState)
		}
		previous = key
	}
	return nil
}
func targetKey(value RevokedTargetV3) string { return value.Kind + "\x00" + value.Value }
func validRevokedTarget(value RevokedTargetV3) bool {
	switch value.Kind {
	case "ROOT_KEY":
		return targetIDPattern.MatchString(value.Value)
	case "ROOT", "TRUST_BUNDLE", "VERIFIER_BUILD", "OBSERVER_MANIFEST":
		return digestPattern.MatchString(value.Value)
	default:
		return false
	}
}

func CanonicalStateV4(value StateV4) ([]byte, error) {
	if validateStateV4(value) != nil {
		return nil, fail(FailureState)
	}
	return json.Marshal(value)
}
func ParseCanonicalStateV4(raw []byte) (StateV4, error) {
	var value StateV4
	if len(raw) == 0 || len(raw) > maximumStateBytes {
		return value, fail(FailureState)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil {
		return StateV4{}, fail(FailureState)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return StateV4{}, fail(FailureState)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) || validateStateV4(value) != nil {
		return StateV4{}, fail(FailureState)
	}
	return value, nil
}
func validateStateV4(value StateV4) error {
	v3 := StateV3{Schema: SchemaV3, RootSHA256: value.RootSHA256, EmergencyRootSHA256: value.EmergencyRootSHA256,
		MinimumBundleSequence: value.MinimumBundleSequence, CurrentBundleSHA256: value.CurrentBundleSHA256,
		RotationSequence: value.RotationSequence, CurrentRotationSHA256: value.CurrentRotationSHA256,
		RevocationSequence: value.RevocationSequence, CurrentRevocationSHA256: value.CurrentRevocationSHA256,
		RevokedTargets: value.RevokedTargets}
	if value.Schema != SchemaV4 || value.ConsumedHandoffs == nil || validateStateV3(v3) != nil || len(value.ConsumedHandoffs) > 1024 {
		return fail(FailureState)
	}
	previous := ""
	for _, consumed := range value.ConsumedHandoffs {
		if !digestPattern.MatchString(consumed.ChallengeSHA256) || consumed.ChallengeSHA256 <= previous {
			return fail(FailureState)
		}
		parsed, err := time.Parse("2006-01-02T15:04:05.000000Z", consumed.ExpiresAt)
		if err != nil || parsed.Format("2006-01-02T15:04:05.000000Z") != consumed.ExpiresAt {
			return fail(FailureState)
		}
		previous = consumed.ChallengeSHA256
	}
	return nil
}

func CanonicalStateV5(value StateV5) ([]byte, error) {
	if validateStateV5(value) != nil {
		return nil, fail(FailureState)
	}
	return json.Marshal(value)
}
func ParseCanonicalStateV5(raw []byte) (StateV5, error) {
	var value StateV5
	if len(raw) == 0 || len(raw) > maximumStateBytes {
		return value, fail(FailureState)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil {
		return StateV5{}, fail(FailureState)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return StateV5{}, fail(FailureState)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) || validateStateV5(value) != nil {
		return StateV5{}, fail(FailureState)
	}
	return value, nil
}
func validateStateV5(value StateV5) error {
	if value.RevokedTargets == nil || value.ConsumedHandoffs == nil {
		return fail(FailureState)
	}
	v4 := stateV5ToV4(value)
	v4.Schema = SchemaV4
	if value.Schema != SchemaV5 || validateStateV4(v4) != nil || value.AnchorEpoch == 0 || !digestPattern.MatchString(value.AnchorCheckpointSHA256) || !digestPattern.MatchString(value.PendingPrepareSHA256) {
		return fail(FailureState)
	}
	zero := "0000000000000000000000000000000000000000000000000000000000000000"
	if value.AnchorCheckpointSHA256 == zero {
		return fail(FailureState)
	}
	return nil
}
func stateV5ToV4(value StateV5) StateV4 {
	return StateV4{Schema: SchemaV4, RootSHA256: value.RootSHA256, EmergencyRootSHA256: value.EmergencyRootSHA256,
		MinimumBundleSequence: value.MinimumBundleSequence, CurrentBundleSHA256: value.CurrentBundleSHA256,
		RotationSequence: value.RotationSequence, CurrentRotationSHA256: value.CurrentRotationSHA256,
		RevocationSequence: value.RevocationSequence, CurrentRevocationSHA256: value.CurrentRevocationSHA256,
		RevokedTargets: append([]RevokedTargetV3{}, value.RevokedTargets...), ConsumedHandoffs: append([]ConsumedHandoffV4{}, value.ConsumedHandoffs...)}
}

// stateV5ToAnchorProjectionV4 preserves the frozen anchor-projection.v1 byte
// representation. That ABI historically encoded empty V4 ledgers as null;
// operational StateV4/StateV5 documents themselves require JSON arrays.
func stateV5ToAnchorProjectionV4(value StateV5) StateV4 {
	projection := stateV5ToV4(value)
	if len(projection.RevokedTargets) == 0 {
		projection.RevokedTargets = nil
	}
	if len(projection.ConsumedHandoffs) == 0 {
		projection.ConsumedHandoffs = nil
	}
	return projection
}

func AnchorFloorSHA256V5(value StateV5) (string, error) {
	if validateStateV5(value) != nil {
		return "", fail(FailureState)
	}
	projection := struct {
		Schema      string  `json:"schema"`
		State       StateV4 `json:"state"`
		AnchorEpoch uint64  `json:"anchor_epoch"`
	}{Schema: "w2cpay.finality-trust-floor-anchor-projection.v1", State: stateV5ToAnchorProjectionV4(value), AnchorEpoch: value.AnchorEpoch}
	raw, err := json.Marshal(projection)
	if err != nil {
		return "", fail(FailureState)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
