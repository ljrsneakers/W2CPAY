// Package schema56eligibility defines the pure candidate-classification
// contract used by the schema 56 payment-allocation design. It intentionally
// owns no database, clock, or provider authority.
package schema56eligibility

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Class is the immutable eligibility classification assigned when a chain
// event is first considered for an invoice.
type Class string

const (
	ClassInWindow      Class = "IN_WINDOW"
	ClassLate          Class = "LATE"
	ClassPostPaid      Class = "POST_PAID"
	ClassPostCancelled Class = "POST_CANCELLED"
)

var (
	// ErrInvalidInput reports a malformed classification contract, including
	// contradictory predecessor facts or invalid temporal topology.
	ErrInvalidInput = errors.New("invalid schema56 eligibility input")
	// ErrOutsideEnvelope reports an otherwise valid event whose block time is
	// before invoice creation or after the matching horizon.
	ErrOutsideEnvelope = errors.New("block timestamp is outside the matching envelope")
	// ErrInvalidReplay reports that two observations cannot safely be treated
	// as a replay of one canonical event.
	ErrInvalidReplay = errors.New("invalid schema56 eligibility replay")
)

// Input contains all and only the facts that participate in classification.
// PredecessorPaid and PredecessorCancelled are facts read from the same locked
// predecessor used for the first classification. Arrival timestamps and the
// current wall clock are deliberately not part of this contract.
type Input struct {
	PredecessorPaid      bool
	PredecessorCancelled bool
	BlockTimestamp       time.Time
	CreatedAt            time.Time
	ExpiresAt            time.Time
	MatchingUntil        time.Time
}

// ReplayObservation identifies one observation of a canonical chain event.
// EventKey is opaque to this package: its owner must derive it from a canonical
// event identity such as network, transaction ID, and event index.
type ReplayObservation struct {
	EventKey string
	Input    Input
}

// Classify applies the schema 56 precedence contract. The temporal envelope is
// inclusive. Within it, immutable predecessor facts take precedence over the
// expiry boundary: paid, cancelled, block after expiry, then in-window.
func Classify(input Input) (Class, error) {
	normalized, err := normalizeInput(input)
	if err != nil {
		return "", err
	}

	if normalized.BlockTimestamp.Before(normalized.CreatedAt) ||
		normalized.BlockTimestamp.After(normalized.MatchingUntil) {
		return "", ErrOutsideEnvelope
	}
	if normalized.PredecessorPaid {
		return ClassPostPaid, nil
	}
	if normalized.PredecessorCancelled {
		return ClassPostCancelled, nil
	}
	if normalized.BlockTimestamp.After(normalized.ExpiresAt) {
		return ClassLate, nil
	}
	return ClassInWindow, nil
}

// ValidateReplay verifies that replay is the same canonical event and returns
// its already-stored class. Later predecessor facts may become true, but they
// must never reclassify the event. The original observation is retained here
// only to make the pure contract independently verifiable; persistence and
// event-key authority remain the caller's responsibility.
func ValidateReplay(stored Class, original, replay ReplayObservation) (Class, error) {
	if !stored.valid() {
		return "", replayError("stored class is not one of the four contract values")
	}
	if strings.TrimSpace(original.EventKey) == "" || original.EventKey != replay.EventKey {
		return "", replayError("event keys are empty or unequal")
	}

	originalInput, err := normalizeInput(original.Input)
	if err != nil {
		return "", replayError("original input is invalid: %v", err)
	}
	replayInput, err := normalizeInput(replay.Input)
	if err != nil {
		return "", replayError("replay input is invalid: %v", err)
	}

	originalClass, err := Classify(originalInput)
	if err != nil {
		return "", replayError("original input is not classifiable: %v", err)
	}
	if originalClass != stored {
		return "", replayError("stored class %q does not match original class %q", stored, originalClass)
	}

	if !sameTemporalFacts(originalInput, replayInput) {
		return "", replayError("immutable temporal facts changed")
	}
	if originalInput.PredecessorPaid && !replayInput.PredecessorPaid {
		return "", replayError("paid predecessor fact regressed")
	}
	if originalInput.PredecessorCancelled && !replayInput.PredecessorCancelled {
		return "", replayError("cancelled predecessor fact regressed")
	}

	// Classify the replay to reject an out-of-envelope or otherwise malformed
	// observation. Its newly derived class is intentionally ignored.
	if _, err := Classify(replayInput); err != nil {
		return "", replayError("replay input is not classifiable: %v", err)
	}
	return stored, nil
}

func normalizeInput(input Input) (Input, error) {
	if input.PredecessorPaid && input.PredecessorCancelled {
		return Input{}, invalidInput("paid and cancelled predecessor facts cannot both be true")
	}

	var err error
	input.BlockTimestamp, err = normalizeTimestamp("block_timestamp", input.BlockTimestamp)
	if err != nil {
		return Input{}, err
	}
	input.CreatedAt, err = normalizeTimestamp("created_at", input.CreatedAt)
	if err != nil {
		return Input{}, err
	}
	input.ExpiresAt, err = normalizeTimestamp("expires_at", input.ExpiresAt)
	if err != nil {
		return Input{}, err
	}
	input.MatchingUntil, err = normalizeTimestamp("matching_until", input.MatchingUntil)
	if err != nil {
		return Input{}, err
	}

	if input.CreatedAt.After(input.ExpiresAt) {
		return Input{}, invalidInput("created_at must be at or before expires_at")
	}
	if input.MatchingUntil.Before(input.ExpiresAt) {
		return Input{}, invalidInput("matching_until must be at or after expires_at")
	}
	return input, nil
}

func normalizeTimestamp(name string, value time.Time) (time.Time, error) {
	value = value.UTC()
	if value.IsZero() || value.Year() < 1 || value.Year() > 9999 {
		return time.Time{}, invalidInput("%s is outside the supported timestamp range", name)
	}
	if value.Nanosecond()%1_000 != 0 {
		return time.Time{}, invalidInput("%s must have microsecond precision", name)
	}
	return value, nil
}

func sameTemporalFacts(left, right Input) bool {
	return left.BlockTimestamp.Equal(right.BlockTimestamp) &&
		left.CreatedAt.Equal(right.CreatedAt) &&
		left.ExpiresAt.Equal(right.ExpiresAt) &&
		left.MatchingUntil.Equal(right.MatchingUntil)
}

func (class Class) valid() bool {
	switch class {
	case ClassInWindow, ClassLate, ClassPostPaid, ClassPostCancelled:
		return true
	default:
		return false
	}
}

func invalidInput(format string, arguments ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidInput, fmt.Sprintf(format, arguments...))
}

func replayError(format string, arguments ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidReplay, fmt.Sprintf(format, arguments...))
}
