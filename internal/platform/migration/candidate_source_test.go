package migration

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompiledCandidateSourcesMatchRepository(t *testing.T) {
	for _, target := range []uint{55, 56, 57} {
		t.Run(string(rune('0'+target-55)), func(t *testing.T) {
			binding, exists := compiledCandidateMigrationSource(target)
			if !exists {
				t.Fatalf("compiled candidate source v%d is absent", target)
			}
			descriptor := candidateTargetDescriptor{
				Target:     target,
				UpFilename: binding.UpFilename,
				UpSHA256:   binding.UpSHA256,
			}
			if err := verifyCandidateMigrationSource(
				"../../../migrations",
				descriptor,
			); err != nil {
				t.Fatalf("verify compiled candidate source v%d: %v", target, err)
			}
		})
	}
}

func TestCandidateMigrationSourceVerificationFailsClosed(t *testing.T) {
	directory := t.TempDir()
	raw := []byte("BEGIN; SELECT 55; COMMIT;\n")
	digest := sha256.Sum256(raw)
	descriptor := candidateTargetDescriptor{
		Target:       55,
		RequiredBase: 54,
		Mode:         candidateTargetRepair,
		UpFilename:   "000055_fixture.up.sql",
		UpSHA256:     hex.EncodeToString(digest[:]),
	}
	path := filepath.Join(directory, descriptor.UpFilename)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyCandidateMigrationSource(directory, descriptor); err != nil {
		t.Fatalf("verify exact source: %v", err)
	}

	tests := []struct {
		name       string
		descriptor candidateTargetDescriptor
		mutate     func(t *testing.T)
	}{
		{
			name: "wrong digest",
			descriptor: func() candidateTargetDescriptor {
				value := descriptor
				value.UpSHA256 = strings.Repeat("1", 64)
				return value
			}(),
		},
		{
			name: "wrong target filename",
			descriptor: func() candidateTargetDescriptor {
				value := descriptor
				value.UpFilename = "000056_fixture.up.sql"
				return value
			}(),
		},
		{
			name: "path traversal",
			descriptor: func() candidateTargetDescriptor {
				value := descriptor
				value.UpFilename = "../000055_fixture.up.sql"
				return value
			}(),
		},
		{
			name:       "changed bytes",
			descriptor: descriptor,
			mutate: func(t *testing.T) {
				t.Helper()
				if err := os.WriteFile(path, append(raw, ' '), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if test.mutate != nil {
				test.mutate(t)
			}
			if err := verifyCandidateMigrationSource(
				directory,
				test.descriptor,
			); !errors.Is(err, ErrCandidateMigrationSource) {
				t.Fatalf("verification error = %v", err)
			}
		})
	}
}
