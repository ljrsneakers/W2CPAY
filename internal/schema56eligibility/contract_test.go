package schema56eligibility

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestClassifyTemporalBoundaries(t *testing.T) {
	created := timestamp(1_000_000)
	expires := timestamp(2_000_000)
	matching := timestamp(3_000_000)

	tests := []struct {
		name      string
		block     time.Time
		want      Class
		wantError error
	}{
		{name: "created minus one microsecond", block: created.Add(-time.Microsecond), wantError: ErrOutsideEnvelope},
		{name: "created boundary", block: created, want: ClassInWindow},
		{name: "expires boundary", block: expires, want: ClassInWindow},
		{name: "expires plus one microsecond", block: expires.Add(time.Microsecond), want: ClassLate},
		{name: "matching boundary", block: matching, want: ClassLate},
		{name: "matching plus one microsecond", block: matching.Add(time.Microsecond), wantError: ErrOutsideEnvelope},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := Classify(Input{
				BlockTimestamp: test.block,
				CreatedAt:      created,
				ExpiresAt:      expires,
				MatchingUntil:  matching,
			})
			if !errors.Is(err, test.wantError) {
				t.Fatalf("Classify() error = %v; want %v", err, test.wantError)
			}
			if got != test.want {
				t.Fatalf("Classify() = %q; want %q", got, test.want)
			}
		})
	}
}

func TestClassifyPredecessorPrecedence(t *testing.T) {
	late := validInput()
	late.BlockTimestamp = late.ExpiresAt.Add(time.Microsecond)

	tests := []struct {
		name      string
		paid      bool
		cancelled bool
		want      Class
		wantError error
	}{
		{name: "paid precedes late", paid: true, want: ClassPostPaid},
		{name: "cancelled precedes late", cancelled: true, want: ClassPostCancelled},
		{name: "paid and cancelled is illegal", paid: true, cancelled: true, wantError: ErrInvalidInput},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := late
			input.PredecessorPaid = test.paid
			input.PredecessorCancelled = test.cancelled
			got, err := Classify(input)
			if !errors.Is(err, test.wantError) {
				t.Fatalf("Classify() error = %v; want %v", err, test.wantError)
			}
			if got != test.want {
				t.Fatalf("Classify() = %q; want %q", got, test.want)
			}
		})
	}
}

func TestMatchingUntilMayEqualExpiresAt(t *testing.T) {
	input := validInput()
	input.MatchingUntil = input.ExpiresAt
	input.BlockTimestamp = input.ExpiresAt

	got, err := Classify(input)
	if err != nil {
		t.Fatal(err)
	}
	if got != ClassInWindow {
		t.Fatalf("Classify() = %q; want %q", got, ClassInWindow)
	}

	input.BlockTimestamp = input.ExpiresAt.Add(time.Microsecond)
	if _, err := Classify(input); !errors.Is(err, ErrOutsideEnvelope) {
		t.Fatalf("Classify(after equal matching boundary) error = %v; want %v", err, ErrOutsideEnvelope)
	}
}

func TestCreatedAtMayEqualExpiresAt(t *testing.T) {
	input := validInput()
	input.CreatedAt = input.ExpiresAt
	input.BlockTimestamp = input.ExpiresAt

	got, err := Classify(input)
	if err != nil {
		t.Fatal(err)
	}
	if got != ClassInWindow {
		t.Fatalf("Classify() = %q; want %q", got, ClassInWindow)
	}

	input.BlockTimestamp = input.ExpiresAt.Add(-time.Microsecond)
	if _, err := Classify(input); !errors.Is(err, ErrOutsideEnvelope) {
		t.Fatalf("Classify(before zero-length envelope) error = %v; want %v", err, ErrOutsideEnvelope)
	}
}

func TestClassifyNormalizesEquivalentTimeZones(t *testing.T) {
	input := validInput()
	offset := time.FixedZone("UTC+08", 8*60*60)
	input.BlockTimestamp = input.BlockTimestamp.In(offset)
	input.CreatedAt = input.CreatedAt.In(offset)
	input.ExpiresAt = input.ExpiresAt.In(offset)
	input.MatchingUntil = input.MatchingUntil.In(offset)

	got, err := Classify(input)
	if err != nil {
		t.Fatal(err)
	}
	if got != ClassInWindow {
		t.Fatalf("Classify() = %q; want %q", got, ClassInWindow)
	}
}

func TestClassifyRejectsInvalidTemporalContracts(t *testing.T) {
	base := validInput()
	tests := []struct {
		name   string
		mutate func(*Input)
	}{
		{name: "zero block", mutate: func(input *Input) { input.BlockTimestamp = time.Time{} }},
		{name: "zero created", mutate: func(input *Input) { input.CreatedAt = time.Time{} }},
		{name: "zero expires", mutate: func(input *Input) { input.ExpiresAt = time.Time{} }},
		{name: "zero matching", mutate: func(input *Input) { input.MatchingUntil = time.Time{} }},
		{name: "submicrosecond block", mutate: func(input *Input) { input.BlockTimestamp = input.BlockTimestamp.Add(time.Nanosecond) }},
		{name: "submicrosecond created", mutate: func(input *Input) { input.CreatedAt = input.CreatedAt.Add(time.Nanosecond) }},
		{name: "submicrosecond expires", mutate: func(input *Input) { input.ExpiresAt = input.ExpiresAt.Add(time.Nanosecond) }},
		{name: "submicrosecond matching", mutate: func(input *Input) { input.MatchingUntil = input.MatchingUntil.Add(time.Nanosecond) }},
		{name: "created after expires", mutate: func(input *Input) { input.CreatedAt = input.ExpiresAt.Add(time.Microsecond) }},
		{name: "matching before expires", mutate: func(input *Input) { input.MatchingUntil = input.ExpiresAt.Add(-time.Microsecond) }},
		{name: "year below range", mutate: func(input *Input) { input.CreatedAt = time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{name: "year above range", mutate: func(input *Input) { input.MatchingUntil = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := base
			test.mutate(&input)
			if _, err := Classify(input); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("Classify() error = %v; want %v", err, ErrInvalidInput)
			}
		})
	}
}

func TestValidateReplayPreservesStoredClassAfterPredecessorChanges(t *testing.T) {
	original := ReplayObservation{EventKey: "tron:txid:7", Input: validInput()}
	replay := original
	replay.Input.PredecessorPaid = true

	newClass, err := Classify(replay.Input)
	if err != nil {
		t.Fatal(err)
	}
	if newClass != ClassPostPaid {
		t.Fatalf("fresh replay classification = %q; want %q", newClass, ClassPostPaid)
	}

	got, err := ValidateReplay(ClassInWindow, original, replay)
	if err != nil {
		t.Fatal(err)
	}
	if got != ClassInWindow {
		t.Fatalf("ValidateReplay() = %q; want original %q", got, ClassInWindow)
	}
}

func TestValidateReplayAcceptsEquivalentZonesAndLaterCancellation(t *testing.T) {
	original := ReplayObservation{EventKey: "tron:txid:8", Input: validInput()}
	replay := original
	offset := time.FixedZone("UTC-05", -5*60*60)
	replay.Input.BlockTimestamp = replay.Input.BlockTimestamp.In(offset)
	replay.Input.CreatedAt = replay.Input.CreatedAt.In(offset)
	replay.Input.ExpiresAt = replay.Input.ExpiresAt.In(offset)
	replay.Input.MatchingUntil = replay.Input.MatchingUntil.In(offset)
	replay.Input.PredecessorCancelled = true

	got, err := ValidateReplay(ClassInWindow, original, replay)
	if err != nil {
		t.Fatal(err)
	}
	if got != ClassInWindow {
		t.Fatalf("ValidateReplay() = %q; want %q", got, ClassInWindow)
	}
}

func TestValidateReplayRejectsUnsafeChanges(t *testing.T) {
	original := ReplayObservation{EventKey: "tron:txid:9", Input: validInput()}
	paidOriginal := original
	paidOriginal.Input.PredecessorPaid = true

	tests := []struct {
		name     string
		stored   Class
		original ReplayObservation
		mutate   func(*ReplayObservation)
	}{
		{name: "unknown stored class", stored: Class("EXPIRED")},
		{name: "empty event key", stored: ClassInWindow, mutate: func(replay *ReplayObservation) { replay.EventKey = "" }},
		{name: "different event key", stored: ClassInWindow, mutate: func(replay *ReplayObservation) { replay.EventKey = "tron:other:9" }},
		{name: "stored class differs from original", stored: ClassLate},
		{name: "block changed", stored: ClassInWindow, mutate: func(replay *ReplayObservation) {
			replay.Input.BlockTimestamp = replay.Input.BlockTimestamp.Add(time.Microsecond)
		}},
		{name: "created changed", stored: ClassInWindow, mutate: func(replay *ReplayObservation) {
			replay.Input.CreatedAt = replay.Input.CreatedAt.Add(-time.Microsecond)
		}},
		{name: "expires changed", stored: ClassInWindow, mutate: func(replay *ReplayObservation) { replay.Input.ExpiresAt = replay.Input.ExpiresAt.Add(time.Microsecond) }},
		{name: "matching changed", stored: ClassInWindow, mutate: func(replay *ReplayObservation) {
			replay.Input.MatchingUntil = replay.Input.MatchingUntil.Add(time.Microsecond)
		}},
		{name: "paid fact regressed", stored: ClassPostPaid, original: paidOriginal, mutate: func(replay *ReplayObservation) { replay.Input.PredecessorPaid = false }},
		{name: "replay has illegal topology", stored: ClassInWindow, mutate: func(replay *ReplayObservation) {
			replay.Input.PredecessorPaid = true
			replay.Input.PredecessorCancelled = true
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			originalForTest := test.original
			if originalForTest.EventKey == "" {
				originalForTest = original
			}
			replay := originalForTest
			if test.mutate != nil {
				test.mutate(&replay)
			}
			if _, err := ValidateReplay(test.stored, originalForTest, replay); !errors.Is(err, ErrInvalidReplay) {
				t.Fatalf("ValidateReplay() error = %v; want %v", err, ErrInvalidReplay)
			}
		})
	}
}

func TestInputDoesNotOwnArrivalOrWallClockFacts(t *testing.T) {
	inputType := reflect.TypeFor[Input]()
	wantFields := []string{
		"PredecessorPaid",
		"PredecessorCancelled",
		"BlockTimestamp",
		"CreatedAt",
		"ExpiresAt",
		"MatchingUntil",
	}
	if inputType.NumField() != len(wantFields) {
		t.Fatalf("Input field count = %d; want %d", inputType.NumField(), len(wantFields))
	}
	for index, want := range wantFields {
		if got := inputType.Field(index).Name; got != want {
			t.Fatalf("Input field %d = %q; want %q", index, got, want)
		}
	}
	for _, forbidden := range []string{"ConfirmedAt", "FirstSeenAt", "Now"} {
		if _, exists := inputType.FieldByName(forbidden); exists {
			t.Fatalf("Input unexpectedly owns %s", forbidden)
		}
	}
}

func validInput() Input {
	return Input{
		BlockTimestamp: timestamp(1_500_000),
		CreatedAt:      timestamp(1_000_000),
		ExpiresAt:      timestamp(2_000_000),
		MatchingUntil:  timestamp(3_000_000),
	}
}

func timestamp(microseconds int64) time.Time {
	return time.UnixMicro(microseconds).UTC()
}
