package finalityprotectedimport

import (
	"bytes"
	"testing"
	"time"
)

func TestBuildDatabaseProjectionV1DeterministicAndBound(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	value, config := signedCoreFixture(t, now)
	built, packageRaw, err := BuildV1(value, now)
	if err != nil {
		t.Fatal(err)
	}
	value = built
	verified, err := VerifyCanonicalCoreV1(packageRaw, config, now)
	if err != nil {
		t.Fatal(err)
	}
	first, firstRaw, err := BuildDatabaseProjectionV1(value, verified)
	if err != nil {
		t.Fatal(err)
	}
	second, secondRaw, err := BuildDatabaseProjectionV1(value, verified)
	if err != nil || first != second || !bytes.Equal(firstRaw, secondRaw) {
		t.Fatal("database projection is not deterministic")
	}
	if first.ProjectionSHA256 == "" || first.PackageSHA256 != value.PackageSHA256 ||
		first.PreviousEpoch+1 != first.Epoch || first.ValidUntil != formatProjectionTime(verified.ValidUntil) {
		t.Fatal("database projection lost a protected binding")
	}
}

func TestBuildDatabaseProjectionV1RejectsForeignVerification(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	value, config := signedCoreFixture(t, now)
	built, raw, err := BuildV1(value, now)
	if err != nil {
		t.Fatal(err)
	}
	value = built
	verified, err := VerifyCanonicalCoreV1(raw, config, now)
	if err != nil {
		t.Fatal(err)
	}
	mutations := []func(*VerifiedCoreV1){
		func(v *VerifiedCoreV1) { v.ImportID = "foreign-import" },
		func(v *VerifiedCoreV1) { v.PackageSHA256 = digest([]byte("foreign-package")) },
		func(v *VerifiedCoreV1) { v.CheckpointSHA256 = digest([]byte("foreign-checkpoint")) },
		func(v *VerifiedCoreV1) { v.WitnessSetID = "witness.foreign" },
		func(v *VerifiedCoreV1) { v.MinimumBundleSequence++ },
		func(v *VerifiedCoreV1) { v.RotationSequence++ },
		func(v *VerifiedCoreV1) { v.RevocationSequence++ },
		func(v *VerifiedCoreV1) { v.RevokedTargetsJSON = `[{"kind":"VERIFIER_BUILD","value":"foreign"}]` },
		func(v *VerifiedCoreV1) { v.Epoch++ },
		func(v *VerifiedCoreV1) { v.ValidUntil = time.Time{} },
	}
	for _, mutate := range mutations {
		candidate := verified
		mutate(&candidate)
		if _, _, err := BuildDatabaseProjectionV1(value, candidate); err == nil {
			t.Fatal("foreign verification projection accepted")
		}
	}
}

func TestBuildDatabaseProjectionV1RejectsPackageMutationAfterVerification(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	value, config := signedCoreFixture(t, now)
	built, raw, err := BuildV1(value, now)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyCanonicalCoreV1(raw, config, now)
	if err != nil {
		t.Fatal(err)
	}
	mutations := []func(*PackageV1){
		func(v *PackageV1) { v.DatabaseTargetSHA256 = digest([]byte("foreign-database")) },
		func(v *PackageV1) { v.ImporterBuildSHA256 = digest([]byte("foreign-importer")) },
		func(v *PackageV1) { v.AnchorPrepareSHA256 = digest([]byte("foreign-prepare")) },
		func(v *PackageV1) { v.LiveBindingReceiptSHA256 = digest([]byte("foreign-live")) },
	}
	for _, mutate := range mutations {
		candidate := built
		mutate(&candidate)
		if _, _, err = BuildDatabaseProjectionV1(candidate, verified); err == nil {
			t.Fatal("package mutation after verification accepted")
		}
	}
}

func TestBuildDatabaseProjectionV1RejectsUnsealableZeroSeal(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	value, config := signedCoreFixture(t, now)
	built, raw, err := BuildV1(value, now)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyCanonicalCoreV1(raw, config, now)
	if err != nil {
		t.Fatal(err)
	}
	verified.ValidUntil = verified.ValidUntil.In(time.FixedZone("invalid-rfc3339-offset", 25*60*60))
	verified.projectionSeal = [32]byte{}
	if _, _, err = BuildDatabaseProjectionV1(built, verified); err == nil {
		t.Fatal("unsealable verified core with zero seal accepted")
	}
}
