//go:build linux

package finalityanchorlocaloperator

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorjournal"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

type fakeJournal struct {
	record finalityanchorjournal.RecordV1
	err    error
}

func (j fakeJournal) Load(context.Context) (finalityanchorjournal.RecordV1, error) {
	return j.record, j.err
}

type fakeArtifacts map[string][]byte

func (a fakeArtifacts) Get(_ context.Context, value string) ([]byte, error) {
	raw, ok := a[value]
	if !ok {
		return nil, errors.New("missing")
	}
	return bytes.Clone(raw), nil
}

type fakeRunner struct {
	raw        []byte
	err        error
	args       []string
	noWrite    bool
	persistRaw []byte
}

func (r *fakeRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	r.args = append([]string(nil), args...)
	if r.err != nil || r.noWrite {
		return bytes.Clone(r.raw), r.err
	}
	floor := pairValue(args, "--floor")
	persist := bytes.Clone(r.persistRaw)
	if persist == nil {
		persist = bytes.TrimSuffix(bytes.Clone(r.raw), []byte("\n"))
		var output commitOutput
		if json.Unmarshal(persist, &output) == nil && len(output.State) != 0 {
			persist = bytes.Clone(output.State)
		}
	}
	if floor != "" {
		_ = os.WriteFile(floor, persist, 0o600)
	}
	return bytes.Clone(r.raw), nil
}

type anchorFixture struct {
	operation                       string
	expected, pending, final        []byte
	prepare, current, next, handoff []byte
}

func buildAnchorFixture(t *testing.T, operation string) anchorFixture {
	t.Helper()
	zero := strings.Repeat("0", 64)
	state := finalitytrustfloor.StateV5{
		Schema:                  finalitytrustfloor.SchemaV5,
		RootSHA256:              digest([]byte("root")),
		EmergencyRootSHA256:     digest([]byte("emergency")),
		MinimumBundleSequence:   1,
		CurrentBundleSHA256:     digest([]byte("bundle")),
		CurrentRotationSHA256:   zero,
		CurrentRevocationSHA256: zero,
		RevokedTargets:          []finalitytrustfloor.RevokedTargetV3{},
		ConsumedHandoffs:        []finalitytrustfloor.ConsumedHandoffV4{},
		AnchorEpoch:             1,
		AnchorCheckpointSHA256:  digest([]byte("checkpoint-placeholder")),
		PendingPrepareSHA256:    zero,
	}
	currentFloor, err := finalitytrustfloor.AnchorFloorSHA256V5(state)
	if err != nil {
		t.Fatal(err)
	}
	current := canonicalCheckpoint(t, finalityflooranchor.CheckpointV1{
		Schema:                    finalityflooranchor.CheckpointSchemaV1,
		VerificationPolicyVersion: 1,
		WitnessSetID:              "witness.fixture",
		Epoch:                     1,
		FloorSHA256:               currentFloor,
		PreviousCheckpointSHA256:  zero,
		PrepareSHA256:             zero,
		IssuedAt:                  "2030-01-01T00:00:00.000000Z",
		ExpiresAt:                 "2030-01-01T01:00:00.000000Z",
		Signatures:                fixtureSignatures(),
	})
	state.AnchorCheckpointSHA256 = digest(current)
	expected := canonicalState(t, state)
	handoff := handoffRaw(t, operation, digest(expected))

	pendingState := state
	pendingState.CurrentBundleSHA256 = digest([]byte("next-bundle-" + operation))
	pendingState.AnchorEpoch = 2
	nextFloor, err := finalitytrustfloor.AnchorFloorSHA256V5(pendingState)
	if err != nil {
		t.Fatal(err)
	}
	prepare := canonicalPrepare(t, finalityflooranchor.PrepareV1{
		Schema:                    finalityflooranchor.PrepareSchemaV1,
		VerificationPolicyVersion: 1,
		WitnessSetID:              "witness.fixture",
		CurrentCheckpointSHA256:   digest(current),
		CurrentEpoch:              1,
		CurrentFloorSHA256:        currentFloor,
		NextEpoch:                 2,
		NextFloorSHA256:           nextFloor,
		HandoffReceiptSHA256:      digest(handoff),
		Operation:                 operation,
		Nonce:                     base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{'n'}, 32)),
		IssuedAt:                  "2030-01-01T00:01:00.000000Z",
		ExpiresAt:                 "2030-01-01T00:04:00.000000Z",
		Signatures:                fixtureSignatures(),
	})
	pendingState.PendingPrepareSHA256 = digest(prepare)
	pending := canonicalState(t, pendingState)
	next := canonicalCheckpoint(t, finalityflooranchor.CheckpointV1{
		Schema:                    finalityflooranchor.CheckpointSchemaV1,
		VerificationPolicyVersion: 1,
		WitnessSetID:              "witness.fixture",
		Epoch:                     2,
		FloorSHA256:               nextFloor,
		PreviousCheckpointSHA256:  digest(current),
		PrepareSHA256:             digest(prepare),
		IssuedAt:                  "2030-01-01T00:02:00.000000Z",
		ExpiresAt:                 "2030-01-01T01:02:00.000000Z",
		Signatures:                fixtureSignatures(),
	})
	finalState := pendingState
	finalState.AnchorCheckpointSHA256 = digest(next)
	finalState.PendingPrepareSHA256 = zero
	return anchorFixture{operation: operation, expected: expected, pending: pending, final: canonicalState(t, finalState), prepare: prepare, current: current, next: next, handoff: handoff}
}

func fixtureSignatures() []finalityflooranchor.SignatureV1 {
	return []finalityflooranchor.SignatureV1{{KeyID: "key.fixture", Signature: "fixture"}}
}

func canonicalState(t *testing.T, state finalitytrustfloor.StateV5) []byte {
	t.Helper()
	raw, err := finalitytrustfloor.CanonicalStateV5(state)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func canonicalPrepare(t *testing.T, prepare finalityflooranchor.PrepareV1) []byte {
	t.Helper()
	raw, err := finalityflooranchor.CanonicalPrepareV1(prepare)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func canonicalCheckpoint(t *testing.T, checkpoint finalityflooranchor.CheckpointV1) []byte {
	t.Helper()
	raw, err := finalityflooranchor.CanonicalCheckpointV1(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func handoffRaw(t *testing.T, operation, expected string) []byte {
	t.Helper()
	d := digest([]byte("receipt-field"))
	receipt := finalityhandoff.ReceiptV1{Schema: finalityhandoff.ReceiptSchemaV1, VerificationPolicyVersion: 1, TrustStoreSHA256: d, ChallengeSHA256: d, AttestationSHA256: d, ReceiptFileSHA256: d, Operation: operation, ExpectedFloorSHA256: expected, VerifierBuildSHA256: d, VerifierID: "verifier.test", TrustRootID: "trust.test", KeyID: "key.test", ValidUntil: "2030-01-01T00:00:00.000000Z"}
	unsigned, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	receipt.ReceiptSHA256 = digest(append(append([]byte(finalityhandoff.ReceiptDomainV1), 0), unsigned...))
	raw, err := finalityhandoff.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func commitRaw(t *testing.T, state, handoff []byte) []byte {
	t.Helper()
	raw, err := json.Marshal(commitOutput{Schema: "w2cpay.finality-floor-operator-anchored-output.v1", State: state, Handoff: handoff})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func configFor(dir string) Config {
	return Config{Floor: filepath.Join(dir, "floor"), Policy: filepath.Join(dir, "policy"), Receipt: filepath.Join(dir, "receipt"), Challenge: filepath.Join(dir, "challenge"), Attestation: filepath.Join(dir, "attestation"), WorkDirectory: dir, UID: uint32(os.Getuid())}
}

func commitRecord(f anchorFixture) finalityanchorjournal.RecordV1 {
	return finalityanchorjournal.RecordV1{Phase: finalityanchorjournal.PhaseRemotePrepared, Operation: f.operation, PrepareSHA256: digest(f.prepare), ExpectedFloorSHA256: digest(f.expected), CurrentCheckpointSHA256: digest(f.current), HandoffReceiptSHA256: digest(f.handoff)}
}

func finalizeRecord(f anchorFixture) finalityanchorjournal.RecordV1 {
	return finalityanchorjournal.RecordV1{Phase: finalityanchorjournal.PhaseRemoteFinalized, Operation: f.operation, HandoffReceiptSHA256: digest(f.handoff), PendingFloorSHA256: digest(f.pending), PrepareSHA256: digest(f.prepare), CurrentCheckpointSHA256: digest(f.current), NextCheckpointSHA256: digest(f.next)}
}

func commitArtifacts(f anchorFixture) fakeArtifacts {
	return fakeArtifacts{digest(f.expected): f.expected, digest(f.current): f.current, digest(f.handoff): f.handoff}
}

func finalizeArtifacts(f anchorFixture) fakeArtifacts {
	return fakeArtifacts{digest(f.pending): f.pending, digest(f.prepare): f.prepare, digest(f.current): f.current}
}

func TestCommitBindsPrepareOutputAndPersistedFloor(t *testing.T) {
	f := buildAnchorFixture(t, "commit-bundle")
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	runner := &fakeRunner{raw: commitRaw(t, f.pending, f.handoff)}
	adapter, err := New(runner, fakeJournal{record: commitRecord(f)}, commitArtifacts(f), configFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()
	for i := 0; i < 2; i++ {
		completion, callErr := adapter.CommitOrRecover(context.Background(), f.prepare)
		var got []byte
		if callErr == nil {
			got, callErr = completion.Artifact()
			completion.Release()
		}
		if callErr != nil || !bytes.Equal(got, f.pending) {
			t.Fatalf("attempt=%d got=%q err=%v", i, got, callErr)
		}
		if _, artifactErr := completion.Artifact(); artifactErr == nil {
			t.Fatal("released completion still exposed artifact")
		}
	}
	if len(runner.args) == 0 || runner.args[0] != "commit-v5-bundle-or-recover" || !containsPair(runner.args, "--expected-handoff-receipt", filepath.Join(dir, digest(f.handoff)+".input")) {
		t.Fatalf("args=%v", runner.args)
	}
}

func TestFinalizeBindsCheckpointOutputAndPersistedFloor(t *testing.T) {
	f := buildAnchorFixture(t, "commit-bundle")
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	runner := &fakeRunner{raw: f.final}
	adapter, err := New(runner, fakeJournal{record: finalizeRecord(f)}, finalizeArtifacts(f), configFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()
	for i := 0; i < 2; i++ {
		completion, callErr := adapter.FinalizeOrRecover(context.Background(), f.next)
		var got []byte
		if callErr == nil {
			got, callErr = completion.Artifact()
			completion.Release()
		}
		if callErr != nil || !bytes.Equal(got, f.final) {
			t.Fatalf("attempt=%d got=%q err=%v", i, got, callErr)
		}
	}
	if len(runner.args) == 0 || runner.args[0] != "finalize-v5-or-recover" {
		t.Fatalf("args=%v", runner.args)
	}
	for _, raw := range [][]byte{f.pending, f.prepare, f.current, f.next} {
		info, statErr := os.Stat(filepath.Join(dir, digest(raw)+".input"))
		if statErr != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("materialized=%x err=%v", raw, statErr)
		}
	}
}

func TestCommitRejectsPrepareAndOutputBindingMatrix(t *testing.T) {
	base := buildAnchorFixture(t, "commit-bundle")
	cases := []struct {
		name   string
		mutate func(*anchorFixture)
		output func(anchorFixture) []byte
	}{
		{"expected-pending", func(f *anchorFixture) {
			s, _ := finalitytrustfloor.ParseCanonicalStateV5(f.expected)
			s.PendingPrepareSHA256 = digest([]byte("pending"))
			f.expected = canonicalState(t, s)
		}, nil},
		{"prepare-checkpoint", func(f *anchorFixture) {
			p, _ := finalityflooranchor.ParseCanonicalPrepareV1(f.prepare)
			p.CurrentCheckpointSHA256 = digest([]byte("wrong"))
			f.prepare = canonicalPrepare(t, p)
		}, nil},
		{"prepare-current-epoch", func(f *anchorFixture) {
			p, _ := finalityflooranchor.ParseCanonicalPrepareV1(f.prepare)
			p.CurrentEpoch++
			f.prepare = canonicalPrepare(t, p)
		}, nil},
		{"prepare-next-epoch", func(f *anchorFixture) {
			p, _ := finalityflooranchor.ParseCanonicalPrepareV1(f.prepare)
			p.NextEpoch++
			f.prepare = canonicalPrepare(t, p)
		}, nil},
		{"prepare-current-floor", func(f *anchorFixture) {
			p, _ := finalityflooranchor.ParseCanonicalPrepareV1(f.prepare)
			p.CurrentFloorSHA256 = digest([]byte("wrong"))
			f.prepare = canonicalPrepare(t, p)
		}, nil},
		{"prepare-next-floor", func(f *anchorFixture) {
			p, _ := finalityflooranchor.ParseCanonicalPrepareV1(f.prepare)
			p.NextFloorSHA256 = p.CurrentFloorSHA256
			f.prepare = canonicalPrepare(t, p)
		}, nil},
		{"prepare-handoff", func(f *anchorFixture) {
			p, _ := finalityflooranchor.ParseCanonicalPrepareV1(f.prepare)
			p.HandoffReceiptSHA256 = digest([]byte("wrong"))
			f.prepare = canonicalPrepare(t, p)
		}, nil},
		{"prepare-operation", func(f *anchorFixture) {
			p, _ := finalityflooranchor.ParseCanonicalPrepareV1(f.prepare)
			p.Operation = "commit-rotation"
			f.prepare = canonicalPrepare(t, p)
		}, nil},
		{"output-pending", nil, func(f anchorFixture) []byte {
			s, _ := finalitytrustfloor.ParseCanonicalStateV5(f.pending)
			s.PendingPrepareSHA256 = digest([]byte("wrong"))
			return commitRaw(t, canonicalState(t, s), f.handoff)
		}},
		{"output-epoch", nil, func(f anchorFixture) []byte {
			s, _ := finalitytrustfloor.ParseCanonicalStateV5(f.pending)
			s.AnchorEpoch++
			return commitRaw(t, canonicalState(t, s), f.handoff)
		}},
		{"output-checkpoint", nil, func(f anchorFixture) []byte {
			s, _ := finalitytrustfloor.ParseCanonicalStateV5(f.pending)
			s.AnchorCheckpointSHA256 = digest([]byte("wrong"))
			return commitRaw(t, canonicalState(t, s), f.handoff)
		}},
		{"output-floor", nil, func(f anchorFixture) []byte {
			s, _ := finalitytrustfloor.ParseCanonicalStateV5(f.pending)
			s.CurrentBundleSHA256 = digest([]byte("wrong"))
			return commitRaw(t, canonicalState(t, s), f.handoff)
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			f := base
			if test.mutate != nil {
				test.mutate(&f)
			}
			raw := commitRaw(t, f.pending, f.handoff)
			if test.output != nil {
				raw = test.output(f)
			}
			dir := t.TempDir()
			_ = os.Chmod(dir, 0o700)
			runner := &fakeRunner{raw: raw}
			adapter, err := New(runner, fakeJournal{record: commitRecord(f)}, commitArtifacts(f), configFor(dir))
			if err != nil {
				t.Fatal(err)
			}
			defer adapter.Close()
			if _, err = adapter.CommitOrRecover(context.Background(), f.prepare); err == nil {
				t.Fatal("accepted invalid binding")
			}
		})
	}
}

func TestCommitRejectsMissingWriteOutputSwapAndHandoffSubstitution(t *testing.T) {
	f := buildAnchorFixture(t, "commit-bundle")
	cases := []struct {
		name   string
		runner *fakeRunner
	}{
		{"no-write", &fakeRunner{raw: commitRaw(t, f.pending, f.handoff), noWrite: true}},
		{"output-swap", &fakeRunner{raw: commitRaw(t, f.pending, f.handoff), persistRaw: f.expected}},
		{"wrong-handoff-output", &fakeRunner{raw: commitRaw(t, f.pending, handoffRaw(t, "commit-rotation", digest(f.expected)))}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			_ = os.Chmod(dir, 0o700)
			if test.name == "no-write" {
				_ = os.WriteFile(filepath.Join(dir, "floor"), f.expected, 0o600)
			}
			adapter, err := New(test.runner, fakeJournal{record: commitRecord(f)}, commitArtifacts(f), configFor(dir))
			if err != nil {
				t.Fatal(err)
			}
			defer adapter.Close()
			if _, err = adapter.CommitOrRecover(context.Background(), f.prepare); err == nil {
				t.Fatal("accepted untrusted stdout")
			}
		})
	}
}

func TestFinalizeRejectsArtifactOutputAndPersistedStateMatrix(t *testing.T) {
	base := buildAnchorFixture(t, "commit-bundle")
	cases := []struct {
		name       string
		mutate     func(*anchorFixture)
		output     func(anchorFixture) []byte
		noWrite    bool
		persistRaw func(anchorFixture) []byte
	}{
		{"pending-prepare", func(f *anchorFixture) {
			s, _ := finalitytrustfloor.ParseCanonicalStateV5(f.pending)
			s.PendingPrepareSHA256 = digest([]byte("wrong"))
			f.pending = canonicalState(t, s)
		}, nil, false, nil},
		{"pending-epoch", func(f *anchorFixture) {
			s, _ := finalitytrustfloor.ParseCanonicalStateV5(f.pending)
			s.AnchorEpoch++
			f.pending = canonicalState(t, s)
		}, nil, false, nil},
		{"pending-checkpoint", func(f *anchorFixture) {
			s, _ := finalitytrustfloor.ParseCanonicalStateV5(f.pending)
			s.AnchorCheckpointSHA256 = digest([]byte("wrong"))
			f.pending = canonicalState(t, s)
		}, nil, false, nil},
		{"pending-floor", func(f *anchorFixture) {
			s, _ := finalitytrustfloor.ParseCanonicalStateV5(f.pending)
			s.CurrentBundleSHA256 = digest([]byte("wrong"))
			f.pending = canonicalState(t, s)
		}, nil, false, nil},
		{"prepare-checkpoint", func(f *anchorFixture) {
			p, _ := finalityflooranchor.ParseCanonicalPrepareV1(f.prepare)
			p.CurrentCheckpointSHA256 = digest([]byte("wrong"))
			f.prepare = canonicalPrepare(t, p)
		}, nil, false, nil},
		{"prepare-current-epoch", func(f *anchorFixture) {
			p, _ := finalityflooranchor.ParseCanonicalPrepareV1(f.prepare)
			p.CurrentEpoch++
			f.prepare = canonicalPrepare(t, p)
		}, nil, false, nil},
		{"prepare-next-floor", func(f *anchorFixture) {
			p, _ := finalityflooranchor.ParseCanonicalPrepareV1(f.prepare)
			p.NextFloorSHA256 = digest([]byte("wrong"))
			f.prepare = canonicalPrepare(t, p)
		}, nil, false, nil},
		{"next-epoch", func(f *anchorFixture) {
			c, _ := finalityflooranchor.ParseCanonicalCheckpointV1(f.next)
			c.Epoch++
			f.next = canonicalCheckpoint(t, c)
		}, nil, false, nil},
		{"next-floor", func(f *anchorFixture) {
			c, _ := finalityflooranchor.ParseCanonicalCheckpointV1(f.next)
			c.FloorSHA256 = digest([]byte("wrong"))
			f.next = canonicalCheckpoint(t, c)
		}, nil, false, nil},
		{"next-previous", func(f *anchorFixture) {
			c, _ := finalityflooranchor.ParseCanonicalCheckpointV1(f.next)
			c.PreviousCheckpointSHA256 = digest([]byte("wrong"))
			f.next = canonicalCheckpoint(t, c)
		}, nil, false, nil},
		{"next-prepare", func(f *anchorFixture) {
			c, _ := finalityflooranchor.ParseCanonicalCheckpointV1(f.next)
			c.PrepareSHA256 = digest([]byte("wrong"))
			f.next = canonicalCheckpoint(t, c)
		}, nil, false, nil},
		{"next-at-prepare-expiry", func(f *anchorFixture) {
			p, _ := finalityflooranchor.ParseCanonicalPrepareV1(f.prepare)
			c, _ := finalityflooranchor.ParseCanonicalCheckpointV1(f.next)
			c.IssuedAt = p.ExpiresAt
			f.next = canonicalCheckpoint(t, c)
			final, _ := finalitytrustfloor.ParseCanonicalStateV5(f.final)
			final.AnchorCheckpointSHA256 = digest(f.next)
			f.final = canonicalState(t, final)
		}, nil, false, nil},
		{"output-arbitrary-pre-state", nil, func(f anchorFixture) []byte { return f.pending }, false, nil},
		{"output-field-swap", nil, func(f anchorFixture) []byte {
			s, _ := finalitytrustfloor.ParseCanonicalStateV5(f.final)
			s.CurrentBundleSHA256 = digest([]byte("wrong"))
			return canonicalState(t, s)
		}, false, nil},
		{"no-write", nil, nil, true, nil},
		{"persisted-output-swap", nil, nil, false, func(f anchorFixture) []byte { return f.pending }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			f := base
			if test.mutate != nil {
				test.mutate(&f)
			}
			raw := f.final
			if test.output != nil {
				raw = test.output(f)
			}
			runner := &fakeRunner{raw: raw, noWrite: test.noWrite}
			if test.persistRaw != nil {
				runner.persistRaw = test.persistRaw(f)
			}
			dir := t.TempDir()
			_ = os.Chmod(dir, 0o700)
			if test.noWrite {
				_ = os.WriteFile(filepath.Join(dir, "floor"), f.pending, 0o600)
			}
			adapter, err := New(runner, fakeJournal{record: finalizeRecord(f)}, finalizeArtifacts(f), configFor(dir))
			if err != nil {
				t.Fatal(err)
			}
			defer adapter.Close()
			if _, err = adapter.FinalizeOrRecover(context.Background(), f.next); err == nil {
				t.Fatal("accepted invalid finalize")
			}
		})
	}
}

func TestCommitRequiresExactDurableHandoffArtifact(t *testing.T) {
	f := buildAnchorFixture(t, "commit-bundle")
	record := commitRecord(f)
	artifacts := commitArtifacts(f)
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	runner := &fakeRunner{raw: commitRaw(t, f.pending, f.handoff)}
	adapter, err := New(runner, fakeJournal{record: record}, artifacts, configFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()
	delete(artifacts, digest(f.handoff))
	if _, err = adapter.CommitOrRecover(context.Background(), f.prepare); ClassOf(err) != FailureArtifact {
		t.Fatalf("missing=%v", err)
	}
	artifacts[digest(f.handoff)] = append(bytes.Clone(f.handoff), '\n')
	if _, err = adapter.CommitOrRecover(context.Background(), f.prepare); ClassOf(err) != FailureArtifact {
		t.Fatalf("tamper=%v", err)
	}
}

func TestCommitOrRecoverMapsEveryV5Operation(t *testing.T) {
	for _, operation := range []string{"commit-bundle", "commit-rotation", "commit-revocation", "commit-recovery"} {
		t.Run(operation, func(t *testing.T) {
			f := buildAnchorFixture(t, operation)
			dir := t.TempDir()
			_ = os.Chmod(dir, 0o700)
			runner := &fakeRunner{raw: commitRaw(t, f.pending, f.handoff)}
			adapter, err := New(runner, fakeJournal{record: commitRecord(f)}, commitArtifacts(f), configFor(dir))
			if err != nil {
				t.Fatal(err)
			}
			defer adapter.Close()
			completion, callErr := adapter.CommitOrRecover(context.Background(), f.prepare)
			if callErr != nil {
				t.Fatal(callErr)
			}
			completion.Release()
			if _, err = completion.Artifact(); err == nil {
				t.Fatal("released mapped-operation completion remained usable")
			}
			want := "commit-v5-" + strings.TrimPrefix(operation, "commit-") + "-or-recover"
			if len(runner.args) == 0 || runner.args[0] != want {
				t.Fatalf("got=%v want=%s", runner.args, want)
			}
		})
	}
}

func TestConfigurationFailuresAndStableExits(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	if _, err := New(nil, fakeJournal{}, fakeArtifacts{}, configFor(dir)); ClassOf(err) != FailureConfig {
		t.Fatal(err)
	}
	bad := configFor(dir)
	bad.Floor = "relative"
	if _, err := New(&fakeRunner{}, fakeJournal{}, fakeArtifacts{}, bad); ClassOf(err) != FailureConfig {
		t.Fatal(err)
	}
	adapter, err := New(&fakeRunner{}, fakeJournal{record: finalityanchorjournal.RecordV1{Phase: finalityanchorjournal.PhaseCreated}}, fakeArtifacts{}, configFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()
	if _, err = adapter.FinalizeOrRecover(context.Background(), []byte("x")); ClassOf(err) != FailureState {
		t.Fatal(err)
	}
	if (*Adapter)(nil).Close() != nil || FailureConfig.ExitCode() != 178 || FailureState.ExitCode() != 179 || FailureArtifact.ExitCode() != 180 || FailureOperator.ExitCode() != 181 || FailureIO.ExitCode() != 182 {
		t.Fatal("stable contract changed")
	}
}

func TestOperatorFailureAndInputMaterialization(t *testing.T) {
	f := buildAnchorFixture(t, "commit-bundle")
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	runner := &fakeRunner{err: errors.New("operator")}
	adapter, err := New(runner, fakeJournal{record: commitRecord(f)}, commitArtifacts(f), configFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()
	if _, err = adapter.CommitOrRecover(context.Background(), f.prepare); ClassOf(err) != FailureOperator {
		t.Fatalf("operator=%v", err)
	}
	if _, err = adapter.CommitOrRecover(context.Background(), []byte("wrong")); ClassOf(err) != FailureArtifact {
		t.Fatalf("prepare=%v", err)
	}
	badPath := filepath.Join(dir, digest(f.expected)+".input")
	if err = os.WriteFile(badPath, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner.err = nil
	runner.raw = commitRaw(t, f.pending, f.handoff)
	if _, err = adapter.CommitOrRecover(context.Background(), f.prepare); ClassOf(err) != FailureArtifact {
		t.Fatalf("materialized=%v", err)
	}
}

func TestParsingAndCLIOutputNormalization(t *testing.T) {
	for _, raw := range [][]byte{nil, []byte(`{}\n`), []byte(`{"schema":"wrong","state":{},"handoff_receipt":{}}`), []byte(`{"schema":"w2cpay.finality-floor-operator-anchored-output.v1","state":{},"handoff_receipt":{}}`)} {
		if _, err := parseCommitOutput(raw); ClassOf(err) != FailureState {
			t.Fatalf("raw=%q err=%v", raw, err)
		}
	}
	for _, raw := range [][]byte{nil, []byte("\n"), []byte("{}\n\n"), []byte("{}\r")} {
		if _, err := normalizeCLIOutput(raw); ClassOf(err) != FailureState {
			t.Fatalf("raw=%q err=%v", raw, err)
		}
	}
	for _, raw := range [][]byte{[]byte("{}"), []byte("{}\n")} {
		got, err := normalizeCLIOutput(raw)
		if err != nil || string(got) != "{}" {
			t.Fatalf("got=%q err=%v", got, err)
		}
	}
	if ClassOf(errors.New("unknown")) != FailureIO || allPaths("relative") || !allPaths(filepath.Join(string(os.PathSeparator), "absolute")) {
		t.Fatal("classification/path contract")
	}
}

func containsPair(args []string, key, value string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == key && args[i+1] == value {
			return true
		}
	}
	return false
}

func pairValue(args []string, key string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == key {
			return args[i+1]
		}
	}
	return ""
}
