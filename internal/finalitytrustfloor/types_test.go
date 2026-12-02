package finalitytrustfloor

import (
	"strings"
	"testing"
)

func TestAnchorFloorSHA256V5FrozenEmptyLedgerGolden(t *testing.T) {
	zero := strings.Repeat("0", 64)
	state := StateV5{
		Schema:                  SchemaV5,
		RootSHA256:              strings.Repeat("1", 64),
		EmergencyRootSHA256:     strings.Repeat("2", 64),
		MinimumBundleSequence:   7,
		CurrentBundleSHA256:     strings.Repeat("3", 64),
		RotationSequence:        0,
		CurrentRotationSHA256:   zero,
		RevocationSequence:      0,
		CurrentRevocationSHA256: zero,
		RevokedTargets:          []RevokedTargetV3{},
		ConsumedHandoffs:        []ConsumedHandoffV4{},
		AnchorEpoch:             42,
		AnchorCheckpointSHA256:  strings.Repeat("4", 64),
		PendingPrepareSHA256:    zero,
	}

	got, err := AnchorFloorSHA256V5(state)
	if err != nil {
		t.Fatal(err)
	}
	// This freezes anchor-projection.v1's historical null encoding for both
	// empty ledgers. Operational V5 state documents continue to require [].
	const want = "3f2a1170744e68a100b44642295511b69273acc0fc45f2f161411ebf7864e97d"
	if got != want {
		t.Fatalf("anchor projection digest=%s want %s", got, want)
	}
}

func TestStateV5RejectsZeroAuthorityPointers(t *testing.T) {
	zero := strings.Repeat("0", 64)
	base := StateV5{
		Schema: SchemaV5, RootSHA256: strings.Repeat("1", 64),
		EmergencyRootSHA256: strings.Repeat("2", 64), MinimumBundleSequence: 7,
		CurrentBundleSHA256: strings.Repeat("3", 64), CurrentRotationSHA256: zero,
		CurrentRevocationSHA256: zero, RevokedTargets: []RevokedTargetV3{},
		ConsumedHandoffs: []ConsumedHandoffV4{}, AnchorEpoch: 1,
		AnchorCheckpointSHA256: strings.Repeat("4", 64), PendingPrepareSHA256: zero,
	}
	tests := []struct {
		name   string
		mutate func(*StateV5)
	}{
		{name: "root", mutate: func(state *StateV5) { state.RootSHA256 = zero }},
		{name: "emergency root", mutate: func(state *StateV5) { state.EmergencyRootSHA256 = zero }},
		{name: "current bundle", mutate: func(state *StateV5) { state.CurrentBundleSHA256 = zero }},
		{name: "advanced rotation", mutate: func(state *StateV5) { state.RotationSequence = 1 }},
		{name: "advanced revocation", mutate: func(state *StateV5) { state.RevocationSequence = 1 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			state := base
			test.mutate(&state)
			if _, err := CanonicalStateV5(state); ClassOf(err) != FailureState {
				t.Fatalf("zero pointer accepted: %v", err)
			}
		})
	}
}
