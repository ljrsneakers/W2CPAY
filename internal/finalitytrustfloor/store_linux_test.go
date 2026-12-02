//go:build linux

package finalitytrustfloor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrust"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrecovery"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrevocation"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrotation"
)

func TestLoadAdvanceConflictRollbackAndCrashTemp(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "floor.json")
	initial := StateV1{Schema: SchemaV1, RootSHA256: digest("root"), MinimumSequence: 7, CurrentBundleSHA256: digest("bundle-7")}
	writeState(t, path, initial)
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	loaded, err := store.Load(context.Background())
	if err != nil || loaded != initial {
		t.Fatalf("loaded=%#v err=%v", loaded, err)
	}
	receipt := validReceipt(8, initial.RootSHA256, initial.CurrentBundleSHA256, digest("bundle-8"))
	next, err := store.Advance(context.Background(), initial, receipt)
	if err != nil || next.MinimumSequence != 8 {
		t.Fatalf("next=%#v err=%v", next, err)
	}
	if _, err = store.Advance(context.Background(), initial, receipt); ClassOf(err) != FailureConflict {
		t.Fatalf("stale CAS=%v", err)
	}
	current, _ := store.Load(context.Background())
	rollback := validReceipt(8, current.RootSHA256, current.CurrentBundleSHA256, digest("other"))
	if _, err = store.Advance(context.Background(), current, rollback); ClassOf(err) != FailureRollback {
		t.Fatalf("rollback=%v", err)
	}
	crash := StateV1{Schema: SchemaV1, RootSHA256: current.RootSHA256, MinimumSequence: 99, CurrentBundleSHA256: digest("uncommitted")}
	writeState(t, path+".next", crash)
	receipt = validReceipt(9, current.RootSHA256, current.CurrentBundleSHA256, digest("bundle-9"))
	if _, err = store.Advance(context.Background(), current, receipt); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path + ".next"); !os.IsNotExist(err) {
		t.Fatalf("temp remains: %v", err)
	}
}

func TestRejectsRelativeSymlinkPermissionsRootAndBrokenTemp(t *testing.T) {
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor.json")
	state := StateV1{Schema: SchemaV1, RootSHA256: digest("root"), MinimumSequence: 1, CurrentBundleSHA256: digest("bundle")}
	writeState(t, path, state)
	if _, err := Open("floor.json", uint32(os.Getuid())); ClassOf(err) != FailurePath {
		t.Fatalf("relative=%v", err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(path, link); err == nil {
		if _, err = Open(link, uint32(os.Getuid())); ClassOf(err) != FailurePath {
			t.Fatalf("symlink=%v", err)
		}
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, uint32(os.Getuid())); ClassOf(err) != FailurePath {
		t.Fatalf("mode=%v", err)
	}
	_ = os.Chmod(path, 0o600)
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	current, _ := store.Load(context.Background())
	wrongRoot := validReceipt(2, digest("wrong"), current.CurrentBundleSHA256, digest("next"))
	if _, err = store.Advance(context.Background(), current, wrongRoot); ClassOf(err) != FailureRollback {
		t.Fatalf("root=%v", err)
	}
	if err = os.WriteFile(path+".next", []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	good := validReceipt(2, current.RootSHA256, current.CurrentBundleSHA256, digest("next"))
	if _, err = store.Advance(context.Background(), current, good); ClassOf(err) != FailurePath {
		t.Fatalf("broken temp=%v", err)
	}
}

func TestLockHonorsCancelledContext(t *testing.T) {
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor.json")
	writeState(t, path, StateV1{Schema: SchemaV1, RootSHA256: digest("root"), MinimumSequence: 1, CurrentBundleSHA256: digest("bundle")})
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	fd, err := syscall.Open(path+".lock", syscall.O_RDWR|syscall.O_CREAT, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err = syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err = store.Load(ctx); ClassOf(err) != FailureIO {
		t.Fatalf("lock cancel=%v", err)
	}
}

func TestCanonicalAndAdditionalFailClosedPaths(t *testing.T) {
	valid := StateV1{Schema: SchemaV1, RootSHA256: digest("root"), MinimumSequence: 3, CurrentBundleSHA256: digest("bundle")}
	raw, err := CanonicalStateV1(valid)
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := ParseCanonicalStateV1(raw); err != nil || parsed != valid {
		t.Fatalf("parsed=%#v err=%v", parsed, err)
	}
	if _, err = ParseCanonicalStateV1(append(raw, '\n')); ClassOf(err) != FailureState {
		t.Fatalf("trailing=%v", err)
	}
	invalid := valid
	invalid.MinimumSequence = 0
	if _, err = CanonicalStateV1(invalid); ClassOf(err) != FailureState {
		t.Fatalf("invalid=%v", err)
	}
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor.json")
	if err = os.WriteFile(path, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Load(context.Background()); ClassOf(err) != FailureState {
		t.Fatalf("broken state=%v", err)
	}
	store.Close()
	writeState(t, path, valid)
	store, err = Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err = store.Advance(context.Background(), StateV1{}, validReceipt(4, valid.RootSHA256, valid.CurrentBundleSHA256, digest("next"))); ClassOf(err) != FailureState {
		t.Fatalf("expected state=%v", err)
	}
	badReceipt := validReceipt(4, valid.RootSHA256, valid.CurrentBundleSHA256, digest("next"))
	badReceipt.ReceiptSHA256 = digest("bad")
	if _, err = store.Advance(context.Background(), valid, badReceipt); ClassOf(err) != FailureState {
		t.Fatalf("bad receipt=%v", err)
	}
	badChain := validReceipt(4, valid.RootSHA256, digest("wrong"), digest("next"))
	if _, err = store.Advance(context.Background(), valid, badChain); ClassOf(err) != FailureConflict {
		t.Fatalf("bad chain=%v", err)
	}
}

func TestRejectsWritableParent(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "floor.json")
	writeState(t, path, StateV1{Schema: SchemaV1, RootSHA256: digest("root"), MinimumSequence: 1, CurrentBundleSHA256: digest("bundle")})
	if err := os.Chmod(directory, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, uint32(os.Getuid())); ClassOf(err) != FailurePath {
		t.Fatalf("writable parent=%v", err)
	}
}

func TestFailureClassification(t *testing.T) {
	classes := []FailureClass{FailurePath, FailureState, FailureConflict, FailureRollback, FailureIO}
	for _, class := range classes {
		err := fail(class)
		if ClassOf(err) != class || err.Error() == "" {
			t.Fatalf("class=%s", class)
		}
	}
	if ClassOf(nil) != FailureIO {
		t.Fatal("nil did not fail closed")
	}
}

func TestStateV2AtomicRootRotationThenBundleAdvance(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor-v2.json")
	initial := StateV2{Schema: SchemaV2, RootSHA256: digest("old-root"), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle-7"), RotationSequence: 0, CurrentRotationSHA256: strings.Repeat("0", 64)}
	writeStateV2(t, path, initial)
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.clock = func() time.Time { return now }
	loaded, err := store.LoadV2(context.Background())
	if err != nil || loaded != initial {
		t.Fatalf("loaded=%#v err=%v", loaded, err)
	}
	rotation := validRotationReceipt(initial, digest("new-root"))
	rotated, err := store.RotateRootV2(context.Background(), initial, rotation, time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC))
	if err != nil || rotated.RootSHA256 != rotation.NewRootSHA256 || rotated.RotationSequence != 1 || rotated.CurrentBundleSHA256 != initial.CurrentBundleSHA256 {
		t.Fatalf("rotated=%#v err=%v", rotated, err)
	}
	if _, err = store.RotateRootV2(context.Background(), initial, rotation, time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)); ClassOf(err) != FailureConflict {
		t.Fatalf("stale rotation=%v", err)
	}
	bundle := validReceipt(8, rotated.RootSHA256, rotated.CurrentBundleSHA256, digest("bundle-8"))
	advanced, err := store.AdvanceBundleV2(context.Background(), rotated, bundle)
	if err != nil || advanced.MinimumBundleSequence != 8 || advanced.RotationSequence != 1 {
		t.Fatalf("advanced=%#v err=%v", advanced, err)
	}
}

func TestStateV2RejectsRotationAndBundleMismatch(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	initial := StateV2{Schema: SchemaV2, RootSHA256: digest("old-root"), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle-7"), RotationSequence: 0, CurrentRotationSHA256: strings.Repeat("0", 64)}
	raw, err := CanonicalStateV2(initial)
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := ParseCanonicalStateV2(raw); err != nil || parsed != initial {
		t.Fatalf("parsed=%#v err=%v", parsed, err)
	}
	invalid := initial
	invalid.CurrentRotationSHA256 = digest("not-zero")
	if _, err = CanonicalStateV2(invalid); ClassOf(err) != FailureState {
		t.Fatalf("invalid genesis=%v", err)
	}
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor-v2.json")
	writeStateV2(t, path, initial)
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.clock = func() time.Time { return now }
	wrong := validRotationReceipt(initial, digest("new-root"))
	wrong.CurrentBundleSHA256 = digest("wrong")
	wrong = rehashRotation(wrong)
	if _, err = store.RotateRootV2(context.Background(), initial, wrong, time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)); ClassOf(err) != FailureConflict {
		t.Fatalf("rotation binding=%v", err)
	}
	rollback := validReceipt(7, initial.RootSHA256, initial.CurrentBundleSHA256, digest("other"))
	if _, err = store.AdvanceBundleV2(context.Background(), initial, rollback); ClassOf(err) != FailureRollback {
		t.Fatalf("bundle rollback=%v", err)
	}
}

func TestStateV2AdditionalRejects(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	initial := StateV2{Schema: SchemaV2, RootSHA256: digest("old-root"), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle-7"), RotationSequence: 0, CurrentRotationSHA256: strings.Repeat("0", 64)}
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor-v2.json")
	writeStateV2(t, path, initial)
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.clock = func() time.Time { return now }
	if _, err = store.AdvanceBundleV2(context.Background(), StateV2{}, validReceipt(8, initial.RootSHA256, initial.CurrentBundleSHA256, digest("next"))); ClassOf(err) != FailureState {
		t.Fatalf("invalid expected bundle=%v", err)
	}
	badReceipt := validReceipt(8, initial.RootSHA256, initial.CurrentBundleSHA256, digest("next"))
	badReceipt.ReceiptSHA256 = digest("bad")
	if _, err = store.AdvanceBundleV2(context.Background(), initial, badReceipt); ClassOf(err) != FailureState {
		t.Fatalf("invalid receipt=%v", err)
	}
	wrongPrevious := validReceipt(8, initial.RootSHA256, digest("wrong"), digest("next"))
	if _, err = store.AdvanceBundleV2(context.Background(), initial, wrongPrevious); ClassOf(err) != FailureConflict {
		t.Fatalf("wrong previous=%v", err)
	}
	rotation := validRotationReceipt(initial, digest("new-root"))
	if _, err = store.RotateRootV2(context.Background(), StateV2{}, rotation, now); ClassOf(err) != FailureState {
		t.Fatalf("invalid rotation state=%v", err)
	}
	badRotation := rotation
	badRotation.ReceiptSHA256 = digest("bad")
	if _, err = store.RotateRootV2(context.Background(), initial, badRotation, now); ClassOf(err) != FailureState {
		t.Fatalf("invalid rotation receipt=%v", err)
	}
	if _, err = store.RotateRootV2(context.Background(), initial, rotation, now.Add(2*time.Hour)); ClassOf(err) != FailureRollback {
		t.Fatalf("expired rotation=%v", err)
	}
	store.clock = func() time.Time { return now.Add(2 * time.Hour) }
	if _, err = store.RotateRootV2(context.Background(), initial, rotation, now); ClassOf(err) != FailureRollback {
		t.Fatalf("post-lock expiry=%v", err)
	}
}

func TestStateV3RevocationPersistsAndBlocksBundle(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	initial := StateV3{Schema: SchemaV3, RootSHA256: digest("root"), EmergencyRootSHA256: digest("emergency"), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle-7"), RotationSequence: 0, CurrentRotationSHA256: strings.Repeat("0", 64), RevocationSequence: 0, CurrentRevocationSHA256: strings.Repeat("0", 64), RevokedTargets: []RevokedTargetV3{}}
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor-v3.json")
	writeStateV3(t, path, initial)
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.clock = func() time.Time { return now }
	loaded, err := store.LoadV3(context.Background())
	if err != nil || !stateV3Equal(loaded, initial) {
		t.Fatalf("loaded=%#v err=%v", loaded, err)
	}
	revocation := validRevocationReceipt(initial, []finalitytrustrevocation.TargetV1{{Kind: "VERIFIER_BUILD", Value: digest("build")}})
	revoked, err := store.ApplyRevocationV3(context.Background(), initial, revocation, now)
	if err != nil || revoked.RevocationSequence != 1 || len(revoked.RevokedTargets) != 1 {
		t.Fatalf("revoked=%#v err=%v", revoked, err)
	}
	bundle := validReceipt(8, revoked.RootSHA256, revoked.CurrentBundleSHA256, digest("bundle-8"))
	if _, err = store.AdvanceBundleV3(context.Background(), revoked, bundle); ClassOf(err) != FailureRollback {
		t.Fatalf("revoked build accepted=%v", err)
	}
	bundle.VerifierBuildSHA256 = digest("new-build")
	bundle = rehashTrust(bundle)
	advanced, err := store.AdvanceBundleV3(context.Background(), revoked, bundle)
	if err != nil || advanced.MinimumBundleSequence != 8 || len(advanced.RevokedTargets) != 1 {
		t.Fatalf("advanced=%#v err=%v", advanced, err)
	}
}

func TestStateV3RootRevocationBlocksNormalRotationAndAccumulates(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	initial := StateV3{Schema: SchemaV3, RootSHA256: digest("root"), EmergencyRootSHA256: digest("emergency"), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle-7"), RotationSequence: 0, CurrentRotationSHA256: strings.Repeat("0", 64), RevocationSequence: 0, CurrentRevocationSHA256: strings.Repeat("0", 64), RevokedTargets: []RevokedTargetV3{}}
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor-v3.json")
	writeStateV3(t, path, initial)
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.clock = func() time.Time { return now }
	receipt := validRevocationReceipt(initial, []finalitytrustrevocation.TargetV1{{Kind: "ROOT", Value: initial.RootSHA256}, {Kind: "ROOT_KEY", Value: "key-a"}})
	revoked, err := store.ApplyRevocationV3(context.Background(), initial, receipt, now)
	if err != nil || len(revoked.RevokedTargets) != 2 {
		t.Fatalf("revoked=%#v err=%v", revoked, err)
	}
	rotationState := StateV2{Schema: SchemaV2, RootSHA256: revoked.RootSHA256, MinimumBundleSequence: revoked.MinimumBundleSequence, CurrentBundleSHA256: revoked.CurrentBundleSHA256, RotationSequence: revoked.RotationSequence, CurrentRotationSHA256: revoked.CurrentRotationSHA256}
	rotation := validRotationReceipt(rotationState, digest("new-root"))
	if _, err = store.RotateRootV3(context.Background(), revoked, rotation, now); ClassOf(err) != FailureRollback {
		t.Fatalf("revoked root rotation=%v", err)
	}
	if _, err = store.ApplyRevocationV3(context.Background(), initial, receipt, now); ClassOf(err) != FailureConflict {
		t.Fatalf("stale revocation=%v", err)
	}
}

func TestStateV3CanonicalRejectsOrderAndGenesis(t *testing.T) {
	value := StateV3{Schema: SchemaV3, RootSHA256: digest("root"), EmergencyRootSHA256: digest("emergency"), MinimumBundleSequence: 1, CurrentBundleSHA256: digest("bundle"), CurrentRotationSHA256: strings.Repeat("0", 64), CurrentRevocationSHA256: strings.Repeat("0", 64), RevokedTargets: []RevokedTargetV3{{Kind: "VERIFIER_BUILD", Value: digest("b")}, {Kind: "OBSERVER_MANIFEST", Value: digest("a")}}}
	if _, err := CanonicalStateV3(value); ClassOf(err) != FailureState {
		t.Fatalf("unordered=%v", err)
	}
	value.RevokedTargets = nil
	value.CurrentRevocationSHA256 = strings.Repeat("0", 64)
	if _, err := CanonicalStateV3(value); ClassOf(err) != FailureState {
		t.Fatalf("nil revoked targets=%v", err)
	}
	value.RevokedTargets = nil
	value.CurrentRevocationSHA256 = digest("bad-genesis")
	if _, err := CanonicalStateV3(value); ClassOf(err) != FailureState {
		t.Fatalf("genesis=%v", err)
	}
}

func TestStateV3NormalRotationPreservesRevocations(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	initial := StateV3{Schema: SchemaV3, RootSHA256: digest("old-root"), EmergencyRootSHA256: digest("emergency"), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle"), RotationSequence: 0, CurrentRotationSHA256: strings.Repeat("0", 64), RevocationSequence: 1, CurrentRevocationSHA256: digest("revocation-1"), RevokedTargets: []RevokedTargetV3{{Kind: "VERIFIER_BUILD", Value: digest("old-build")}}}
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor-v3.json")
	writeStateV3(t, path, initial)
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.clock = func() time.Time { return now }
	v2 := StateV2{Schema: SchemaV2, RootSHA256: initial.RootSHA256, MinimumBundleSequence: initial.MinimumBundleSequence, CurrentBundleSHA256: initial.CurrentBundleSHA256, RotationSequence: initial.RotationSequence, CurrentRotationSHA256: initial.CurrentRotationSHA256}
	rotation := validRotationReceipt(v2, digest("new-root"))
	rotated, err := store.RotateRootV3(context.Background(), initial, rotation, now)
	if err != nil || rotated.RootSHA256 != rotation.NewRootSHA256 || len(rotated.RevokedTargets) != 1 || rotated.RevocationSequence != 1 {
		t.Fatalf("rotated=%#v err=%v", rotated, err)
	}
}

func TestStateV3AdditionalFailures(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	initial := StateV3{Schema: SchemaV3, RootSHA256: digest("root"), EmergencyRootSHA256: digest("emergency"), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle"), RotationSequence: 0, CurrentRotationSHA256: strings.Repeat("0", 64), RevocationSequence: 0, CurrentRevocationSHA256: strings.Repeat("0", 64), RevokedTargets: []RevokedTargetV3{}}
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor-v3.json")
	writeStateV3(t, path, initial)
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.clock = func() time.Time { return now }
	revocation := validRevocationReceipt(initial, []finalitytrustrevocation.TargetV1{{Kind: "ROOT_KEY", Value: "key-a"}})
	if _, err = store.ApplyRevocationV3(context.Background(), StateV3{}, revocation, now); ClassOf(err) != FailureState {
		t.Fatalf("invalid expected=%v", err)
	}
	bad := revocation
	bad.ReceiptSHA256 = digest("bad")
	if _, err = store.ApplyRevocationV3(context.Background(), initial, bad, now); ClassOf(err) != FailureState {
		t.Fatalf("bad receipt=%v", err)
	}
	if _, err = store.ApplyRevocationV3(context.Background(), initial, revocation, now.Add(2*time.Hour)); ClassOf(err) != FailureRollback {
		t.Fatalf("expired=%v", err)
	}
	wrongEmergency := revocation
	wrongEmergency.EmergencyRootSHA256 = digest("wrong")
	wrongEmergency = rehashRevocation(wrongEmergency)
	if _, err = store.ApplyRevocationV3(context.Background(), initial, wrongEmergency, now); ClassOf(err) != FailureConflict {
		t.Fatalf("emergency binding=%v", err)
	}
	wrongSequence := revocation
	wrongSequence.RevocationSequence = 2
	wrongSequence = rehashRevocation(wrongSequence)
	if _, err = store.ApplyRevocationV3(context.Background(), initial, wrongSequence, now); ClassOf(err) != FailureRollback {
		t.Fatalf("sequence=%v", err)
	}
	revoked, err := store.ApplyRevocationV3(context.Background(), initial, revocation, now)
	if err != nil {
		t.Fatal(err)
	}
	bundle := validReceipt(8, revoked.RootSHA256, revoked.CurrentBundleSHA256, digest("next"))
	if _, err = store.AdvanceBundleV3(context.Background(), revoked, bundle); ClassOf(err) != FailureRollback {
		t.Fatalf("revoked key=%v", err)
	}
}

func TestStateV3AtomicEmergencyRecovery(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	initial := recoveryStateV3()
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor-v3.json")
	writeStateV3(t, path, initial)
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.clock = func() time.Time { return now }
	receipt := validRecoveryReceipt(initial, digest("new-root"), digest("new-bundle"))
	recovered, err := store.RecoverRootV3(context.Background(), initial, receipt, now)
	if err != nil || recovered.RootSHA256 != receipt.NewRootSHA256 || recovered.CurrentBundleSHA256 != receipt.NewBundleSHA256 || recovered.MinimumBundleSequence != 8 || recovered.RotationSequence != 1 || len(recovered.RevokedTargets) != len(initial.RevokedTargets) {
		t.Fatalf("recovered=%#v err=%v", recovered, err)
	}
	if !containsTarget(recovered.RevokedTargets, RevokedTargetV3{"ROOT", initial.RootSHA256}) {
		t.Fatal("compromised root revocation lost")
	}
	bundle := validReceipt(9, recovered.RootSHA256, recovered.CurrentBundleSHA256, digest("bundle-9"))
	bundle.VerifierBuildSHA256 = digest("recovery-build")
	bundle.ObserverManifestSHA256 = digest("recovery-manifest")
	bundle.SignerKeyIDs = []string{"key-e", "key-f"}
	bundle = rehashTrust(bundle)
	if _, err = store.AdvanceBundleV3(context.Background(), recovered, bundle); err != nil {
		t.Fatalf("post-recovery bundle=%v", err)
	}
}

func TestStateV3EmergencyRecoveryFailures(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	initial := recoveryStateV3()
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor-v3.json")
	writeStateV3(t, path, initial)
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.clock = func() time.Time { return now }
	receipt := validRecoveryReceipt(initial, digest("new-root"), digest("new-bundle"))
	if _, err = store.RecoverRootV3(context.Background(), StateV3{}, receipt, now); ClassOf(err) != FailureState {
		t.Fatalf("invalid state=%v", err)
	}
	bad := receipt
	bad.ReceiptSHA256 = digest("bad")
	if _, err = store.RecoverRootV3(context.Background(), initial, bad, now); ClassOf(err) != FailureState {
		t.Fatalf("bad receipt=%v", err)
	}
	if _, err = store.RecoverRootV3(context.Background(), initial, receipt, now.Add(2*time.Hour)); ClassOf(err) != FailureRollback {
		t.Fatalf("expired=%v", err)
	}
	noRevocation := cloneStateV3(initial)
	noRevocation.RevokedTargets = []RevokedTargetV3{}
	writeStateV3(t, path, noRevocation)
	if _, err = store.RecoverRootV3(context.Background(), noRevocation, receipt, now); ClassOf(err) != FailureRollback {
		t.Fatalf("missing root revocation=%v", err)
	}
	writeStateV3(t, path, initial)
	revokedBuild := cloneStateV3(initial)
	revokedBuild.RevokedTargets = append(revokedBuild.RevokedTargets, RevokedTargetV3{"VERIFIER_BUILD", receipt.VerifierBuildSHA256})
	sort.Slice(revokedBuild.RevokedTargets, func(i, j int) bool {
		return targetKey(revokedBuild.RevokedTargets[i]) < targetKey(revokedBuild.RevokedTargets[j])
	})
	writeStateV3(t, path, revokedBuild)
	if _, err = store.RecoverRootV3(context.Background(), revokedBuild, receipt, now); ClassOf(err) != FailureRollback {
		t.Fatalf("revoked recovery build=%v", err)
	}
}

func writeState(t *testing.T, path string, state StateV1) {
	t.Helper()
	raw, err := CanonicalStateV1(state)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
}
func writeStateV2(t *testing.T, path string, state StateV2) {
	t.Helper()
	raw, err := CanonicalStateV2(state)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(path, 0o600)
}
func writeStateV3(t *testing.T, path string, state StateV3) {
	t.Helper()
	raw, err := CanonicalStateV3(state)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(path, 0o600)
}
func validReceipt(sequence uint64, root, previous, bundle string) finalitytrust.ReceiptV1 {
	value := finalitytrust.ReceiptV1{Schema: finalitytrust.ReceiptSchemaV1, VerificationPolicyVersion: 1, RootSHA256: root, BundleSHA256: bundle, Sequence: sequence, PreviousBundleSHA256: previous, ObserverManifestSHA256: digest("manifest"), VerifierBuildSHA256: digest("build"), SignerKeyIDs: []string{"key-a", "key-b"}, ValidUntil: "2026-08-08T10:00:00.000000Z"}
	raw, _ := json.Marshal(value)
	sum := sha256.Sum256(append(append([]byte(finalitytrust.ReceiptDomainV1), 0), raw...))
	value.ReceiptSHA256 = hex.EncodeToString(sum[:])
	return value
}
func validRotationReceipt(state StateV2, newRoot string) finalitytrustrotation.ReceiptV1 {
	value := finalitytrustrotation.ReceiptV1{Schema: finalitytrustrotation.ReceiptSchemaV1, VerificationPolicyVersion: 1, RotationSHA256: digest("rotation-1"), RotationSequence: state.RotationSequence + 1, PreviousRotationSHA256: state.CurrentRotationSHA256, OldRootSHA256: state.RootSHA256, NewRootSHA256: newRoot, CurrentBundleSHA256: state.CurrentBundleSHA256, MinimumBundleSequence: state.MinimumBundleSequence, OldSignerKeyIDs: []string{"key-a", "key-b"}, NewSignerKeyIDs: []string{"key-c", "key-d"}, EffectiveAt: "2026-08-08T09:00:00.000000Z", ExpiresAt: "2026-08-08T11:00:00.000000Z"}
	return rehashRotation(value)
}
func rehashRotation(value finalitytrustrotation.ReceiptV1) finalitytrustrotation.ReceiptV1 {
	value.ReceiptSHA256 = ""
	raw, _ := json.Marshal(value)
	sum := sha256.Sum256(append(append([]byte(finalitytrustrotation.ReceiptDomainV1), 0), raw...))
	value.ReceiptSHA256 = hex.EncodeToString(sum[:])
	return value
}
func validRevocationReceipt(state StateV3, targets []finalitytrustrevocation.TargetV1) finalitytrustrevocation.ReceiptV1 {
	value := finalitytrustrevocation.ReceiptV1{Schema: finalitytrustrevocation.ReceiptSchemaV1, VerificationPolicyVersion: 1, RevocationSHA256: digest("revocation" + strconv.FormatUint(state.RevocationSequence+1, 10)), RevocationSequence: state.RevocationSequence + 1, PreviousRevocationSHA256: state.CurrentRevocationSHA256, ActiveRootSHA256: state.RootSHA256, EmergencyRootSHA256: state.EmergencyRootSHA256, CurrentBundleSHA256: state.CurrentBundleSHA256, MinimumBundleSequence: state.MinimumBundleSequence, Targets: targets, SignerKeyIDs: []string{"key-c", "key-d"}, EffectiveAt: "2026-08-08T09:00:00.000000Z", ExpiresAt: "2026-08-08T11:00:00.000000Z"}
	return rehashRevocation(value)
}
func rehashRevocation(value finalitytrustrevocation.ReceiptV1) finalitytrustrevocation.ReceiptV1 {
	value.ReceiptSHA256 = ""
	raw, _ := json.Marshal(value)
	sum := sha256.Sum256(append(append([]byte(finalitytrustrevocation.ReceiptDomainV1), 0), raw...))
	value.ReceiptSHA256 = hex.EncodeToString(sum[:])
	return value
}
func rehashTrust(value finalitytrust.ReceiptV1) finalitytrust.ReceiptV1 {
	value.ReceiptSHA256 = ""
	raw, _ := json.Marshal(value)
	sum := sha256.Sum256(append(append([]byte(finalitytrust.ReceiptDomainV1), 0), raw...))
	value.ReceiptSHA256 = hex.EncodeToString(sum[:])
	return value
}
func recoveryStateV3() StateV3 {
	root := digest("compromised-root")
	return StateV3{Schema: SchemaV3, RootSHA256: root, EmergencyRootSHA256: digest("emergency-root"), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle-7"), RotationSequence: 0, CurrentRotationSHA256: strings.Repeat("0", 64), RevocationSequence: 1, CurrentRevocationSHA256: digest("revocation-1"), RevokedTargets: []RevokedTargetV3{{Kind: "ROOT", Value: root}}}
}
func validRecoveryReceipt(state StateV3, newRoot, newBundle string) finalitytrustrecovery.ReceiptV1 {
	value := finalitytrustrecovery.ReceiptV1{Schema: finalitytrustrecovery.ReceiptSchemaV1, VerificationPolicyVersion: 1, RecoverySHA256: digest("recovery-1"), RotationSequence: state.RotationSequence + 1, PreviousRotationSHA256: state.CurrentRotationSHA256, RevocationSequence: state.RevocationSequence, CurrentRevocationSHA256: state.CurrentRevocationSHA256, CompromisedRootSHA256: state.RootSHA256, EmergencyRootSHA256: state.EmergencyRootSHA256, NewRootSHA256: newRoot, PreviousBundleSHA256: state.CurrentBundleSHA256, PreviousBundleSequence: state.MinimumBundleSequence, NewBundleSHA256: newBundle, NewBundleSequence: state.MinimumBundleSequence + 1, NewBundleReceiptSHA256: digest("new-bundle-receipt"), ObserverManifestSHA256: digest("recovery-manifest"), VerifierBuildSHA256: digest("recovery-build"), EmergencySignerKeyIDs: []string{"key-c", "key-d"}, NewRootSignerKeyIDs: []string{"key-e", "key-f"}, EffectiveAt: "2026-08-08T09:00:00.000000Z", ExpiresAt: "2026-08-08T11:00:00.000000Z"}
	value.ReceiptSHA256 = ""
	raw, _ := json.Marshal(value)
	sum := sha256.Sum256(append(append([]byte(finalitytrustrecovery.ReceiptDomainV1), 0), raw...))
	value.ReceiptSHA256 = hex.EncodeToString(sum[:])
	return value
}
func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
