package migration

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestValidateForwardTargetUnderLock(t *testing.T) {
	tests := []struct {
		name    string
		current int
		dirty   bool
		policy  forwardPolicy
		want    error
	}{
		{
			name:    "fresh release forward",
			current: -1,
			policy:  releasePolicy(54),
		},
		{
			name:    "already at release target",
			current: 54,
			policy:  releasePolicy(54),
		},
		{
			name:    "zero target",
			current: 54,
			policy:  releasePolicy(0),
			want:    ErrInvalidMigrationTarget,
		},
		{
			name:    "dirty",
			current: 54,
			dirty:   true,
			policy:  candidatePolicy(55, 55),
			want:    ErrDirtyMigrationState,
		},
		{
			name:    "never migrate down",
			current: 55,
			policy:  releasePolicy(54),
			want:    ErrMigrationTargetBehindCurrent,
		},
		{
			name:    "release cannot cross ceiling",
			current: 54,
			policy:  releasePolicy(55),
			want:    ErrMigrationTargetNotReleased,
		},
		{
			name:    "candidate exact authorization",
			current: 54,
			policy:  candidatePolicy(55, 55),
		},
		{
			name:    "repair candidate rejects fresh database",
			current: -1,
			policy:  candidatePolicy(55, 55),
			want:    ErrTargetForwardPreflightBase,
		},
		{
			name:    "repair candidate rejects nonadjacent base",
			current: 53,
			policy:  candidatePolicy(55, 55),
			want:    ErrTargetForwardPreflightBase,
		},
		{
			name:    "repair candidate clean target no change",
			current: 55,
			policy:  candidatePolicy(55, 55),
		},
		{
			name:    "candidate authorization mismatch",
			current: 54,
			policy:  candidatePolicy(55, 56),
			want:    ErrCandidateMigrationAuthorization,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateForwardTargetUnderLock(
				test.current,
				test.dirty,
				test.policy,
			)
			if !errors.Is(err, test.want) {
				t.Fatalf("error = %v; want %v", err, test.want)
			}
		})
	}
}

func TestRunnerForwardAPIsFailClosedBeforeDependencies(t *testing.T) {
	var runner *Runner

	if err := runner.UpTo(55); !errors.Is(
		err,
		ErrMigrationTargetNotReleased,
	) {
		t.Fatalf("ordinary target above release ceiling error = %v", err)
	}
	if err := runner.UpToCandidate(55, 56); !errors.Is(
		err,
		ErrCandidateMigrationAuthorization,
	) {
		t.Fatalf("candidate target mismatch error = %v", err)
	}
	if err := runner.UpToCandidate(54, 54); !errors.Is(
		err,
		ErrCandidateMigrationAuthorization,
	) {
		t.Fatalf("release target through candidate API error = %v", err)
	}
	if err := runner.UpToCandidate(56, 56); !errors.Is(
		err,
		ErrTargetForwardPreflightContextRequired,
	) {
		t.Fatalf("protected target through legacy API error = %v", err)
	}
}

func TestIsCompiledCandidateTarget(t *testing.T) {
	tests := []struct {
		target uint
		want   bool
	}{
		{target: ReleaseSchemaMax, want: false},
		{target: RepairCandidateSchemaVersion, want: true},
		{target: RepairCandidateSchemaVersion + 1, want: false},
	}
	for _, test := range tests {
		if got := IsCompiledCandidateTarget(test.target); got != test.want {
			t.Fatalf(
				"IsCompiledCandidateTarget(%d) = %t; want %t",
				test.target,
				got,
				test.want,
			)
		}
	}
}

func TestProtectedCandidateAdmissionRequiresExactCompiledFactory(t *testing.T) {
	target := RepairCandidateSchemaVersion + 1
	if _, exists := candidateTargetDescriptorFor(target, nil); exists {
		t.Fatal("protected target without a factory was admitted")
	}
	if _, exists := candidateTargetDescriptorFor(
		target,
		map[uint]candidateTargetDescriptor{
			target: {
				Target:       target,
				RequiredBase: target - 1,
				Mode:         candidateTargetStoppedSafe,
			},
		},
	); exists {
		t.Fatal("protected target with a nil factory was admitted")
	}
	valid := candidateTargetDescriptor{
		Target:       target,
		RequiredBase: target - 1,
		Mode:         candidateTargetStoppedSafe,
		UpFilename:   "000056_test.up.sql",
		UpSHA256:     strings.Repeat("1", 64),
		Factory: func(*sql.DB) (targetForwardPreflight, error) {
			return nil, nil
		},
	}
	if _, exists := candidateTargetDescriptorFor(
		target,
		map[uint]candidateTargetDescriptor{
			target: valid,
		},
	); !exists {
		t.Fatal("protected target with an exact compiled factory was rejected")
	}
	if _, exists := candidateTargetDescriptorFor(
		target+1,
		map[uint]candidateTargetDescriptor{
			target: valid,
		},
	); exists {
		t.Fatal("a different protected target reused another target's factory")
	}
}

func TestCandidateDescriptorValidationFailsClosed(t *testing.T) {
	target := RepairCandidateSchemaVersion + 1
	factory := func(*sql.DB) (targetForwardPreflight, error) {
		return nil, nil
	}
	tests := []struct {
		name       string
		key        uint
		descriptor candidateTargetDescriptor
		want       error
	}{
		{
			name: "exact repair",
			key:  RepairCandidateSchemaVersion,
			descriptor: candidateTargetDescriptor{
				Target:       RepairCandidateSchemaVersion,
				RequiredBase: ReleaseSchemaMax,
				Mode:         candidateTargetRepair,
				UpFilename:   "000055_test.up.sql",
				UpSHA256:     strings.Repeat("1", 64),
			},
		},
		{
			name: "repair cannot move",
			key:  target,
			descriptor: candidateTargetDescriptor{
				Target:       target,
				RequiredBase: target - 1,
				Mode:         candidateTargetRepair,
			},
			want: ErrCandidateMigrationAuthorization,
		},
		{
			name: "repair cannot have factory",
			key:  RepairCandidateSchemaVersion,
			descriptor: candidateTargetDescriptor{
				Target:       RepairCandidateSchemaVersion,
				RequiredBase: ReleaseSchemaMax,
				Mode:         candidateTargetRepair,
				Factory:      factory,
			},
			want: ErrCandidateMigrationAuthorization,
		},
		{
			name: "protected exact",
			key:  target,
			descriptor: candidateTargetDescriptor{
				Target:       target,
				RequiredBase: target - 1,
				Mode:         candidateTargetStoppedSafe,
				Factory:      factory,
				UpFilename:   "000056_test.up.sql",
				UpSHA256:     strings.Repeat("1", 64),
			},
		},
		{
			name: "candidate source binding required",
			key:  target,
			descriptor: candidateTargetDescriptor{
				Target:       target,
				RequiredBase: target - 1,
				Mode:         candidateTargetStoppedSafe,
				Factory:      factory,
			},
			want: ErrCandidateMigrationSource,
		},
		{
			name: "candidate source target must match filename",
			key:  target,
			descriptor: candidateTargetDescriptor{
				Target:       target,
				RequiredBase: target - 1,
				Mode:         candidateTargetStoppedSafe,
				Factory:      factory,
				UpFilename:   "000057_test.up.sql",
				UpSHA256:     strings.Repeat("1", 64),
			},
			want: ErrCandidateMigrationSource,
		},
		{
			name: "protected cannot replace repair",
			key:  RepairCandidateSchemaVersion,
			descriptor: candidateTargetDescriptor{
				Target:       RepairCandidateSchemaVersion,
				RequiredBase: ReleaseSchemaMax,
				Mode:         candidateTargetStoppedSafe,
				Factory:      factory,
			},
			want: ErrTargetForwardPreflightRequired,
		},
		{
			name: "protected requires factory",
			key:  target,
			descriptor: candidateTargetDescriptor{
				Target:       target,
				RequiredBase: target - 1,
				Mode:         candidateTargetStoppedSafe,
			},
			want: ErrTargetForwardPreflightRequired,
		},
		{
			name: "protected requires adjacent base",
			key:  target,
			descriptor: candidateTargetDescriptor{
				Target:       target,
				RequiredBase: target - 2,
				Mode:         candidateTargetStoppedSafe,
				Factory:      factory,
			},
			want: ErrCandidateMigrationAuthorization,
		},
		{
			name: "map key must equal target",
			key:  target + 1,
			descriptor: candidateTargetDescriptor{
				Target:       target,
				RequiredBase: target - 1,
				Mode:         candidateTargetStoppedSafe,
				Factory:      factory,
			},
			want: ErrCandidateMigrationAuthorization,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateCandidateTargetDescriptor(test.key, test.descriptor)
			if !errors.Is(err, test.want) {
				t.Fatalf("descriptor error = %v; want %v", err, test.want)
			}
		})
	}
}

func releasePolicy(target uint) forwardPolicy {
	return forwardPolicy{
		target:     target,
		maximum:    ReleaseSchemaMax,
		authorized: target,
	}
}

func candidatePolicy(target, authorized uint) forwardPolicy {
	descriptor := candidateTargetDescriptor{
		Target:       target,
		RequiredBase: target - 1,
		Mode:         candidateTargetStoppedSafe,
		UpFilename:   fmt.Sprintf("%06d_test.up.sql", target),
		UpSHA256:     strings.Repeat("1", 64),
		Factory: func(*sql.DB) (targetForwardPreflight, error) {
			return nil, nil
		},
	}
	if target == RepairCandidateSchemaVersion {
		descriptor = candidateTargetDescriptor{
			Target:       target,
			RequiredBase: ReleaseSchemaMax,
			Mode:         candidateTargetRepair,
			UpFilename:   "000055_test.up.sql",
			UpSHA256:     strings.Repeat("1", 64),
		}
	}
	return forwardPolicy{
		target:     target,
		maximum:    authorized,
		candidate:  true,
		authorized: authorized,
		descriptor: descriptor,
	}
}
