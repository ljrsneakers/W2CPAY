//go:build linux

package finalitytrustfloor

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrevocation"
)

func TestAuthenticatedV4CommitConsumesChallengeAtomically(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor.json")
	state := StateV4{Schema: SchemaV4, RootSHA256: digest("root"), EmergencyRootSHA256: digest("emergency"),
		MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle-7"), CurrentRotationSHA256: strings.Repeat("0", 64),
		CurrentRevocationSHA256: strings.Repeat("0", 64), RevokedTargets: []RevokedTargetV3{}, ConsumedHandoffs: []ConsumedHandoffV4{}}
	raw, err := CanonicalStateV4(state)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.clock = func() time.Time { return now }

	operationReceipt := validReceipt(8, state.RootSHA256, state.CurrentBundleSHA256, digest("bundle-8"))
	operationRaw, _ := json.Marshal(operationReceipt)
	trustRaw, trustPin, challengeRaw, attestationRaw, build := v4HandoffFixture(t, raw, operationRaw, "commit-bundle", now)
	next, handoff, err := store.CommitAuthenticatedV4(context.Background(), state, trustRaw, trustPin, challengeRaw, attestationRaw, operationRaw, "commit-bundle", build)
	if err != nil {
		t.Fatal(err)
	}
	if next.MinimumBundleSequence != 8 || len(next.ConsumedHandoffs) != 1 || next.ConsumedHandoffs[0].ChallengeSHA256 != handoff.ChallengeSHA256 {
		t.Fatalf("unexpected next: %#v", next)
	}
	loaded, err := store.LoadV4(context.Background())
	if err != nil || !stateV4Equal(next, loaded) {
		t.Fatalf("durability: %#v %v", loaded, err)
	}
	if _, _, err = store.CommitAuthenticatedV4(context.Background(), next, trustRaw, trustPin, challengeRaw, attestationRaw, operationRaw, "commit-bundle", build); ClassOf(err) != FailureConflict {
		t.Fatalf("replay=%v", err)
	}
}

func TestAuthenticatedV4RejectsFloorAndSignatureWithoutMutation(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor.json")
	state := StateV4{Schema: SchemaV4, RootSHA256: digest("root"), EmergencyRootSHA256: digest("emergency"), MinimumBundleSequence: 7,
		CurrentBundleSHA256: digest("bundle-7"), CurrentRotationSHA256: strings.Repeat("0", 64), CurrentRevocationSHA256: strings.Repeat("0", 64), RevokedTargets: []RevokedTargetV3{}, ConsumedHandoffs: []ConsumedHandoffV4{}}
	raw, _ := CanonicalStateV4(state)
	_ = os.WriteFile(path, raw, 0o600)
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.clock = func() time.Time { return now }
	op := validReceipt(8, state.RootSHA256, state.CurrentBundleSHA256, digest("bundle-8"))
	opRaw, _ := json.Marshal(op)
	trustRaw, trustPin, challengeRaw, attestationRaw, build := v4HandoffFixture(t, []byte(`{"wrong":"floor"}`), opRaw, "commit-bundle", now)
	if _, _, err = store.CommitAuthenticatedV4(context.Background(), state, trustRaw, trustPin, challengeRaw, attestationRaw, opRaw, "commit-bundle", build); ClassOf(err) != FailureConflict {
		t.Fatalf("floor mismatch=%v", err)
	}
	trustRaw, trustPin, challengeRaw, attestationRaw, build = v4HandoffFixture(t, raw, opRaw, "commit-bundle", now)
	attestationRaw[len(attestationRaw)-2] ^= 1
	if _, _, err = store.CommitAuthenticatedV4(context.Background(), state, trustRaw, trustPin, challengeRaw, attestationRaw, opRaw, "commit-bundle", build); finalityhandoff.ClassOf(err) == finalityhandoff.FailureInternal {
		t.Fatalf("signature failure not preserved: %v", err)
	}
	loaded, _ := store.LoadV4(context.Background())
	if !stateV4Equal(state, loaded) {
		t.Fatal("failed commit mutated floor")
	}
}

func TestAuthenticatedV4OtherOperations(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	base := StateV3{Schema: SchemaV3, RootSHA256: digest("root"), EmergencyRootSHA256: digest("emergency"), MinimumBundleSequence: 7,
		CurrentBundleSHA256: digest("bundle-7"), CurrentRotationSHA256: strings.Repeat("0", 64), CurrentRevocationSHA256: strings.Repeat("0", 64), RevokedTargets: []RevokedTargetV3{}}
	for _, tc := range []struct {
		name      string
		operation string
		state     StateV3
		receipt   func(StateV3) []byte
		check     func(*testing.T, StateV4)
	}{
		{"rotation", "commit-rotation", base, func(v StateV3) []byte {
			r := validRotationReceipt(StateV2{Schema: SchemaV2, RootSHA256: v.RootSHA256, MinimumBundleSequence: v.MinimumBundleSequence, CurrentBundleSHA256: v.CurrentBundleSHA256, RotationSequence: v.RotationSequence, CurrentRotationSHA256: v.CurrentRotationSHA256}, digest("new-root"))
			raw, _ := json.Marshal(r)
			return raw
		}, func(t *testing.T, v StateV4) {
			if v.RootSHA256 != digest("new-root") || v.RotationSequence != 1 {
				t.Fatal("rotation not applied")
			}
		}},
		{"revocation", "commit-revocation", base, func(v StateV3) []byte {
			r := validRevocationReceipt(v, []finalitytrustrevocation.TargetV1{{Kind: "ROOT_KEY", Value: "key.revoked"}})
			raw, _ := json.Marshal(r)
			return raw
		}, func(t *testing.T, v StateV4) {
			if v.RevocationSequence != 1 || len(v.RevokedTargets) != 1 {
				t.Fatal("revocation not applied")
			}
		}},
		{"recovery", "commit-recovery", recoveryStateV3(), func(v StateV3) []byte {
			r := validRecoveryReceipt(v, digest("recovered-root"), digest("bundle-8"))
			raw, _ := json.Marshal(r)
			return raw
		}, func(t *testing.T, v StateV4) {
			if v.RootSHA256 != digest("recovered-root") || v.MinimumBundleSequence != 8 {
				t.Fatal("recovery not applied")
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := stateV3IntoV4(StateV4{Schema: SchemaV4, ConsumedHandoffs: []ConsumedHandoffV4{}}, tc.state)
			raw, err := CanonicalStateV4(state)
			if err != nil {
				t.Fatal(err)
			}
			directory := t.TempDir()
			_ = os.Chmod(directory, 0o700)
			path := filepath.Join(directory, "floor.json")
			if err = os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			store, err := Open(path, uint32(os.Getuid()))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			store.clock = func() time.Time { return now }
			opRaw := tc.receipt(tc.state)
			trustRaw, trustPin, challengeRaw, attestationRaw, build := v4HandoffFixture(t, raw, opRaw, tc.operation, now)
			next, _, err := store.CommitAuthenticatedV4(context.Background(), state, trustRaw, trustPin, challengeRaw, attestationRaw, opRaw, tc.operation, build)
			if err != nil {
				t.Fatal(err)
			}
			tc.check(t, next)
		})
	}
}

func TestStateV4CanonicalReplayLedgerValidationAndPruning(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	state := StateV4{Schema: SchemaV4, RootSHA256: digest("root"), EmergencyRootSHA256: digest("emergency"), MinimumBundleSequence: 1,
		CurrentBundleSHA256: digest("bundle"), CurrentRotationSHA256: strings.Repeat("0", 64), CurrentRevocationSHA256: strings.Repeat("0", 64),
		RevokedTargets: []RevokedTargetV3{}, ConsumedHandoffs: []ConsumedHandoffV4{{ChallengeSHA256: digest("a"), ExpiresAt: handoffTime(now.Add(-time.Second))}, {ChallengeSHA256: digest("b"), ExpiresAt: handoffTime(now.Add(time.Minute))}}}
	// Digest order is canonical, not seed order.
	if state.ConsumedHandoffs[0].ChallengeSHA256 > state.ConsumedHandoffs[1].ChallengeSHA256 {
		state.ConsumedHandoffs[0], state.ConsumedHandoffs[1] = state.ConsumedHandoffs[1], state.ConsumedHandoffs[0]
	}
	raw, err := CanonicalStateV4(state)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCanonicalStateV4(raw)
	if err != nil || !stateV4Equal(state, parsed) {
		t.Fatalf("round trip %v", err)
	}
	if len(retainLiveHandoffs(state.ConsumedHandoffs, now)) != 1 {
		t.Fatal("expired handoff retained")
	}
	bad := state
	bad.Schema = SchemaV3
	if _, err = CanonicalStateV4(bad); ClassOf(err) != FailureState {
		t.Fatal("schema accepted")
	}
	bad = state
	bad.RevokedTargets = nil
	if _, err = CanonicalStateV4(bad); ClassOf(err) != FailureState {
		t.Fatal("nil revoked targets accepted")
	}
	bad = state
	bad.ConsumedHandoffs = nil
	if _, err = CanonicalStateV4(bad); ClassOf(err) != FailureState {
		t.Fatal("nil consumed handoffs accepted")
	}
	bad = state
	bad.ConsumedHandoffs = append([]ConsumedHandoffV4(nil), state.ConsumedHandoffs...)
	bad.ConsumedHandoffs[1].ChallengeSHA256 = bad.ConsumedHandoffs[0].ChallengeSHA256
	if _, err = CanonicalStateV4(bad); ClassOf(err) != FailureState {
		t.Fatal("duplicate challenge accepted")
	}
	bad = state
	bad.ConsumedHandoffs[0].ExpiresAt = "invalid"
	if _, err = CanonicalStateV4(bad); ClassOf(err) != FailureState {
		t.Fatal("invalid expiry accepted")
	}
	if _, err = ParseCanonicalStateV4(append(raw, '\n')); ClassOf(err) != FailureState {
		t.Fatal("noncanonical accepted")
	}
}

func TestAuthenticatedV4ConcurrentReplayOnlyOneCommit(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor.json")
	state := StateV4{Schema: SchemaV4, RootSHA256: digest("root"), EmergencyRootSHA256: digest("emergency"), MinimumBundleSequence: 7,
		CurrentBundleSHA256: digest("bundle-7"), CurrentRotationSHA256: strings.Repeat("0", 64), CurrentRevocationSHA256: strings.Repeat("0", 64),
		RevokedTargets: []RevokedTargetV3{}, ConsumedHandoffs: []ConsumedHandoffV4{}}
	raw, _ := CanonicalStateV4(state)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	op := validReceipt(8, state.RootSHA256, state.CurrentBundleSHA256, digest("bundle-8"))
	opRaw, _ := json.Marshal(op)
	trustRaw, trustPin, challengeRaw, attestationRaw, build := v4HandoffFixture(t, raw, opRaw, "commit-bundle", now)
	stores := make([]*Store, 2)
	for i := range stores {
		var err error
		stores[i], err = Open(path, uint32(os.Getuid()))
		if err != nil {
			t.Fatal(err)
		}
		defer stores[i].Close()
		stores[i].clock = func() time.Time { return now }
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	var ready sync.WaitGroup
	ready.Add(2)
	for _, store := range stores {
		go func(s *Store) {
			ready.Done()
			<-start
			_, _, err := s.CommitAuthenticatedV4(context.Background(), state, trustRaw, trustPin, challengeRaw, attestationRaw, opRaw, "commit-bundle", build)
			results <- err
		}(store)
	}
	ready.Wait()
	close(start)
	success, conflict := 0, 0
	for i := 0; i < 2; i++ {
		err := <-results
		if err == nil {
			success++
		} else if ClassOf(err) == FailureConflict {
			conflict++
		} else {
			t.Fatalf("unexpected concurrent result: %v", err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatalf("success=%d conflict=%d", success, conflict)
	}
	loaded, err := stores[0].LoadV4(context.Background())
	if err != nil || loaded.MinimumBundleSequence != 8 || len(loaded.ConsumedHandoffs) != 1 {
		t.Fatalf("loaded=%#v err=%v", loaded, err)
	}
}

func TestAuthenticatedV4RestartAndPreRenameCrashTemp(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor.json")
	state := StateV4{Schema: SchemaV4, RootSHA256: digest("root"), EmergencyRootSHA256: digest("emergency"), MinimumBundleSequence: 7,
		CurrentBundleSHA256: digest("bundle-7"), CurrentRotationSHA256: strings.Repeat("0", 64), CurrentRevocationSHA256: strings.Repeat("0", 64), RevokedTargets: []RevokedTargetV3{}, ConsumedHandoffs: []ConsumedHandoffV4{}}
	raw, _ := CanonicalStateV4(state)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	crashTemp := state
	crashTemp.MinimumBundleSequence = 99
	crashTemp.CurrentBundleSHA256 = digest("uncommitted")
	crashRaw, _ := CanonicalStateV4(crashTemp)
	if err := os.WriteFile(path+".next", crashRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	op := validReceipt(8, state.RootSHA256, state.CurrentBundleSHA256, digest("bundle-8"))
	opRaw, _ := json.Marshal(op)
	trustRaw, trustPin, challengeRaw, attestationRaw, build := v4HandoffFixture(t, raw, opRaw, "commit-bundle", now)
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	store.clock = func() time.Time { return now }
	next, _, err := store.CommitAuthenticatedV4(context.Background(), state, trustRaw, trustPin, challengeRaw, attestationRaw, opRaw, "commit-bundle", build)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path + ".next"); !os.IsNotExist(err) {
		t.Fatalf("crash temp remains: %v", err)
	}
	reopened, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reopened.clock = func() time.Time { return now }
	loaded, err := reopened.LoadV4(context.Background())
	if err != nil || !stateV4Equal(next, loaded) {
		t.Fatalf("restart state=%#v err=%v", loaded, err)
	}
	if _, _, err = reopened.CommitAuthenticatedV4(context.Background(), loaded, trustRaw, trustPin, challengeRaw, attestationRaw, opRaw, "commit-bundle", build); ClassOf(err) != FailureConflict {
		t.Fatalf("restart replay=%v", err)
	}
}

func TestAuthenticatedV4ProcessKillPoints(t *testing.T) {
	for _, point := range []string{"after-next-sync", "after-rename"} {
		t.Run(point, func(t *testing.T) {
			now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
			directory := t.TempDir()
			_ = os.Chmod(directory, 0o700)
			floorPath := filepath.Join(directory, "floor.json")
			state := StateV4{Schema: SchemaV4, RootSHA256: digest("root"), EmergencyRootSHA256: digest("emergency"), MinimumBundleSequence: 7,
				CurrentBundleSHA256: digest("bundle-7"), CurrentRotationSHA256: strings.Repeat("0", 64), CurrentRevocationSHA256: strings.Repeat("0", 64), RevokedTargets: []RevokedTargetV3{}, ConsumedHandoffs: []ConsumedHandoffV4{}}
			floorRaw, _ := CanonicalStateV4(state)
			if err := os.WriteFile(floorPath, floorRaw, 0o600); err != nil {
				t.Fatal(err)
			}
			op := validReceipt(8, state.RootSHA256, state.CurrentBundleSHA256, digest("bundle-8"))
			opRaw, _ := json.Marshal(op)
			trustRaw, trustPin, challengeRaw, attestationRaw, build := v4HandoffFixture(t, floorRaw, opRaw, "commit-bundle", now)
			paths := map[string]string{"W2C_KILL_FLOOR": floorPath, "W2C_KILL_TRUST": filepath.Join(directory, "trust"), "W2C_KILL_CHALLENGE": filepath.Join(directory, "challenge"), "W2C_KILL_ATTESTATION": filepath.Join(directory, "attestation"), "W2C_KILL_RECEIPT": filepath.Join(directory, "receipt")}
			for key, raw := range map[string][]byte{"W2C_KILL_TRUST": trustRaw, "W2C_KILL_CHALLENGE": challengeRaw, "W2C_KILL_ATTESTATION": attestationRaw, "W2C_KILL_RECEIPT": opRaw} {
				if err := os.WriteFile(paths[key], raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			command := exec.Command(os.Args[0], "-test.run=^TestV4KillPointHelper$")
			command.Env = append(os.Environ(), "W2C_KILL_HELPER=1", "W2C_KILL_POINT="+point, "W2C_KILL_PIN="+trustPin, "W2C_KILL_BUILD="+build)
			for key, value := range paths {
				command.Env = append(command.Env, key+"="+value)
			}
			err := command.Run()
			exit, ok := err.(*exec.ExitError)
			if !ok || exit.ExitCode() != 77 {
				t.Fatalf("kill helper=%v", err)
			}
			store, err := Open(floorPath, uint32(os.Getuid()))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			store.clock = func() time.Time { return now }
			loaded, err := store.LoadV4(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if point == "after-next-sync" {
				if !stateV4Equal(loaded, state) {
					t.Fatal("pre-rename kill changed floor")
				}
				if _, err = os.Stat(floorPath + ".next"); err != nil {
					t.Fatalf("expected crash temp: %v", err)
				}
				if _, _, err = store.CommitAuthenticatedV4(context.Background(), state, trustRaw, trustPin, challengeRaw, attestationRaw, opRaw, "commit-bundle", build); err != nil {
					t.Fatalf("restart recovery: %v", err)
				}
			} else {
				if loaded.MinimumBundleSequence != 8 || len(loaded.ConsumedHandoffs) != 1 {
					t.Fatal("post-rename state not committed")
				}
				if _, _, err = store.CommitAuthenticatedV4(context.Background(), loaded, trustRaw, trustPin, challengeRaw, attestationRaw, opRaw, "commit-bundle", build); ClassOf(err) != FailureConflict {
					t.Fatalf("post-rename replay=%v", err)
				}
			}
		})
	}
}

func TestV4KillPointHelper(t *testing.T) {
	if os.Getenv("W2C_KILL_HELPER") != "1" {
		return
	}
	read := func(name string) []byte {
		raw, err := os.ReadFile(os.Getenv(name))
		if err != nil {
			os.Exit(76)
		}
		return raw
	}
	floorPath := os.Getenv("W2C_KILL_FLOOR")
	floorRaw := read("W2C_KILL_FLOOR")
	state, err := ParseCanonicalStateV4(floorRaw)
	if err != nil {
		os.Exit(76)
	}
	store, err := Open(floorPath, uint32(os.Getuid()))
	if err != nil {
		os.Exit(76)
	}
	defer store.Close()
	store.clock = func() time.Time { return time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC) }
	point := os.Getenv("W2C_KILL_POINT")
	store.faultHook = func(reached string) {
		if reached == point {
			os.Exit(77)
		}
	}
	_, _, err = store.CommitAuthenticatedV4(context.Background(), state, read("W2C_KILL_TRUST"), os.Getenv("W2C_KILL_PIN"), read("W2C_KILL_CHALLENGE"), read("W2C_KILL_ATTESTATION"), read("W2C_KILL_RECEIPT"), "commit-bundle", os.Getenv("W2C_KILL_BUILD"))
	if err != nil {
		os.Exit(76)
	}
	os.Exit(75)
}

func v4HandoffFixture(t *testing.T, floorRaw, operationRaw []byte, operation string, now time.Time) ([]byte, string, []byte, []byte, string) {
	t.Helper()
	seed := sha256.Sum256([]byte("floor v4 verifier"))
	private := ed25519.NewKeyFromSeed(seed[:])
	build := digest("handoff-build")
	trust := finalityhandoff.TrustStoreV1{Schema: finalityhandoff.TrustStoreSchemaV1, VerificationPolicyVersion: 1, Sequence: 1,
		IssuedAt: handoffTime(now.Add(-2 * time.Hour)), NotBefore: handoffTime(now.Add(-time.Hour)), ExpiresAt: handoffTime(now.Add(time.Hour)),
		Keys: []finalityhandoff.VerifierKeyV1{{KeyID: "key.verifier", VerifierID: "verifier.primary", TrustRootID: "root.verifier", Algorithm: finalityhandoff.AlgorithmV1,
			PublicKey: base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey)), AllowedBuildSHA256: []string{build}, AllowedOperations: []string{operation},
			NotBefore: handoffTime(now.Add(-time.Hour)), ExpiresAt: handoffTime(now.Add(time.Hour))}}}
	trustRaw, _ := json.Marshal(trust)
	challenge := finalityhandoff.ChallengeV1{Schema: finalityhandoff.ChallengeSchemaV1, VerificationPolicyVersion: 1, ChallengeID: "challenge.primary",
		Nonce: base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("n", 32))), Operation: operation, ExpectedFloorSHA256: finalitytrustfloorSHA256(floorRaw),
		IssuedAt: handoffTime(now.Add(-time.Minute)), ExpiresAt: handoffTime(now.Add(3 * time.Minute))}
	challengeRaw, _ := json.Marshal(challenge)
	attestation := finalityhandoff.AttestationV1{Schema: finalityhandoff.AttestationSchemaV1, VerificationPolicyVersion: 1,
		ChallengeSHA256: finalitytrustfloorSHA256(challengeRaw), ReceiptFileSHA256: finalitytrustfloorSHA256(operationRaw), Operation: operation,
		ExpectedFloorSHA256: challenge.ExpectedFloorSHA256, VerifierBuildSHA256: build, VerifierID: "verifier.primary", TrustRootID: "root.verifier",
		KeyID: "key.verifier", Algorithm: finalityhandoff.AlgorithmV1, SignedAt: handoffTime(now.Add(-30 * time.Second)), ExpiresAt: handoffTime(now.Add(2 * time.Minute))}
	unsigned, _ := json.Marshal(attestation)
	message := append(append([]byte(finalityhandoff.SignatureDomainV1), 0), unsigned...)
	attestation.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, message))
	attestationRaw, _ := json.Marshal(attestation)
	return trustRaw, finalitytrustfloorSHA256(trustRaw), challengeRaw, attestationRaw, build
}

func handoffTime(value time.Time) string { return value.UTC().Format("2006-01-02T15:04:05.000000Z") }
