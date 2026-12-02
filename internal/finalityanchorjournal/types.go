// Package finalityanchorjournal persists one isolated anchor recovery operation.
package finalityanchorjournal

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"time"
)

const SchemaV1 = "w2cpay.finality-anchor-recovery-journal.v1"
const RecordDomainV1 = "W2CPAY_FINALITY_ANCHOR_RECOVERY_JOURNAL_V1"
const maximumRecord = 64 << 10
const zeroDigest = "0000000000000000000000000000000000000000000000000000000000000000"

type Phase string

const (
	PhaseCreated         Phase = "CREATED"
	PhaseRemotePrepared  Phase = "REMOTE_PREPARED"
	PhaseLocalCommitted  Phase = "LOCAL_COMMITTED"
	PhaseRemoteFinalized Phase = "REMOTE_FINALIZED"
	PhaseLocalFinalized  Phase = "LOCAL_FINALIZED"
	PhaseManualReview    Phase = "MANUAL_REVIEW"
)

type RecordV1 struct {
	Schema                  string `json:"schema"`
	Sequence                uint64 `json:"sequence"`
	OperationID             string `json:"operation_id"`
	IdempotencyKey          string `json:"idempotency_key"`
	Operation               string `json:"operation"`
	Phase                   Phase  `json:"phase"`
	ExpectedFloorSHA256     string `json:"expected_floor_sha256"`
	CurrentCheckpointSHA256 string `json:"current_checkpoint_sha256"`
	HandoffReceiptSHA256    string `json:"handoff_receipt_sha256"`
	PrepareSHA256           string `json:"prepare_sha256"`
	PendingFloorSHA256      string `json:"pending_floor_sha256"`
	NextCheckpointSHA256    string `json:"next_checkpoint_sha256"`
	FinalizedFloorSHA256    string `json:"finalized_floor_sha256"`
	FailureClass            string `json:"failure_class"`
	CreatedAt               string `json:"created_at"`
	UpdatedAt               string `json:"updated_at"`
	PreviousRecordSHA256    string `json:"previous_record_sha256"`
	RecordSHA256            string `json:"record_sha256"`
}
type FailureClass string

const (
	FailurePath       FailureClass = "ANCHOR_JOURNAL_PATH_INVALID"
	FailureRecord     FailureClass = "ANCHOR_JOURNAL_RECORD_INVALID"
	FailureConflict   FailureClass = "ANCHOR_JOURNAL_CONFLICT"
	FailureTransition FailureClass = "ANCHOR_JOURNAL_TRANSITION_INVALID"
	FailureIO         FailureClass = "ANCHOR_JOURNAL_IO_UNAVAILABLE"
)

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string { return "finality anchor journal failed: " + string(e.Class) }
func fail(c FailureClass) error  { return &Failure{Class: c} }
func ClassOf(err error) FailureClass {
	var value *Failure
	if errors.As(err, &value) && value != nil {
		return value.Class
	}
	return FailureIO
}
func (c FailureClass) ExitCode() int {
	switch c {
	case FailurePath:
		return 158
	case FailureRecord:
		return 159
	case FailureConflict:
		return 160
	case FailureTransition:
		return 161
	default:
		return 162
	}
}

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)

func NewRecordV1(operationID, idempotencyKey, operation, expectedFloor, currentCheckpoint, handoffReceipt string, now time.Time) (RecordV1, error) {
	value := RecordV1{Schema: SchemaV1, Sequence: 1, OperationID: operationID, IdempotencyKey: idempotencyKey, Operation: operation, Phase: PhaseCreated, ExpectedFloorSHA256: expectedFloor, CurrentCheckpointSHA256: currentCheckpoint, HandoffReceiptSHA256: handoffReceipt, PrepareSHA256: zeroDigest, PendingFloorSHA256: zeroDigest, NextCheckpointSHA256: zeroDigest, FinalizedFloorSHA256: zeroDigest, FailureClass: "", CreatedAt: formatTime(now), UpdatedAt: formatTime(now), PreviousRecordSHA256: zeroDigest}
	value.RecordSHA256 = recordDigest(value)
	if validateRecord(value) != nil {
		return RecordV1{}, fail(FailureRecord)
	}
	return value, nil
}
func CanonicalRecordV1(value RecordV1) ([]byte, error) {
	if validateRecord(value) != nil {
		return nil, fail(FailureRecord)
	}
	return json.Marshal(value)
}
func ParseCanonicalRecordV1(raw []byte) (RecordV1, error) {
	var value RecordV1
	if len(raw) == 0 || len(raw) > maximumRecord {
		return value, fail(FailureRecord)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil {
		return value, fail(FailureRecord)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return value, fail(FailureRecord)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) || validateRecord(value) != nil {
		return RecordV1{}, fail(FailureRecord)
	}
	return value, nil
}
func recordDigest(value RecordV1) string {
	value.RecordSHA256 = ""
	raw, _ := json.Marshal(value)
	sum := sha256.Sum256(append(append([]byte(RecordDomainV1), 0), raw...))
	return hex.EncodeToString(sum[:])
}
func validateRecord(v RecordV1) error {
	created, a := parseTime(v.CreatedAt)
	updated, b := parseTime(v.UpdatedAt)
	if v.Schema != SchemaV1 || v.Sequence == 0 || !idPattern.MatchString(v.OperationID) || !idPattern.MatchString(v.IdempotencyKey) || !validOperation(v.Operation) || !validPhase(v.Phase) || !allDigests(v.ExpectedFloorSHA256, v.CurrentCheckpointSHA256, v.HandoffReceiptSHA256, v.PrepareSHA256, v.PendingFloorSHA256, v.NextCheckpointSHA256, v.FinalizedFloorSHA256, v.PreviousRecordSHA256, v.RecordSHA256) || !a || !b || updated.Before(created) || subtle.ConstantTimeCompare([]byte(recordDigest(v)), []byte(v.RecordSHA256)) != 1 || !validPhaseShape(v) {
		return fail(FailureRecord)
	}
	if v.Sequence == 1 && v.PreviousRecordSHA256 != zeroDigest {
		return fail(FailureRecord)
	}
	return nil
}
func validPhaseShape(v RecordV1) bool {
	switch v.Phase {
	case PhaseCreated:
		return v.PrepareSHA256 == zeroDigest && v.PendingFloorSHA256 == zeroDigest && v.NextCheckpointSHA256 == zeroDigest && v.FinalizedFloorSHA256 == zeroDigest && v.FailureClass == ""
	case PhaseRemotePrepared:
		return v.PrepareSHA256 != zeroDigest && v.PendingFloorSHA256 == zeroDigest && v.NextCheckpointSHA256 == zeroDigest && v.FinalizedFloorSHA256 == zeroDigest && v.FailureClass == ""
	case PhaseLocalCommitted:
		return v.PrepareSHA256 != zeroDigest && v.PendingFloorSHA256 != zeroDigest && v.NextCheckpointSHA256 == zeroDigest && v.FinalizedFloorSHA256 == zeroDigest && v.FailureClass == ""
	case PhaseRemoteFinalized:
		return v.PrepareSHA256 != zeroDigest && v.PendingFloorSHA256 != zeroDigest && v.NextCheckpointSHA256 != zeroDigest && v.FinalizedFloorSHA256 == zeroDigest && v.FailureClass == ""
	case PhaseLocalFinalized:
		return v.PrepareSHA256 != zeroDigest && v.PendingFloorSHA256 != zeroDigest && v.NextCheckpointSHA256 != zeroDigest && v.FinalizedFloorSHA256 != zeroDigest && v.FailureClass == ""
	case PhaseManualReview:
		return v.FailureClass != ""
	}
	return false
}
func validOperation(v string) bool {
	switch v {
	case "commit-bundle", "commit-rotation", "commit-revocation", "commit-recovery":
		return true
	}
	return false
}
func validPhase(v Phase) bool {
	switch v {
	case PhaseCreated, PhaseRemotePrepared, PhaseLocalCommitted, PhaseRemoteFinalized, PhaseLocalFinalized, PhaseManualReview:
		return true
	}
	return false
}
func phaseAtLeast(value, target Phase) bool {
	order := map[Phase]int{PhaseCreated: 0, PhaseRemotePrepared: 1, PhaseLocalCommitted: 2, PhaseRemoteFinalized: 3, PhaseLocalFinalized: 4}
	return order[value] >= order[target] && value != PhaseManualReview
}
func allDigests(values ...string) bool {
	for _, value := range values {
		if !digestPattern.MatchString(value) {
			return false
		}
	}
	return true
}
func parseTime(value string) (time.Time, bool) {
	parsed, err := time.Parse("2006-01-02T15:04:05.000000Z", value)
	return parsed, err == nil && parsed.Format("2006-01-02T15:04:05.000000Z") == value
}
func formatTime(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
}
