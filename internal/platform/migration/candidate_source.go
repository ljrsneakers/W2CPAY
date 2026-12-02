package migration

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const candidateMigrationSourceMaximumBytes int64 = 16 << 20

var ErrCandidateMigrationSource = errors.New(
	"candidate migration source does not match its compiled binding",
)

type candidateMigrationSourceBinding struct {
	UpFilename string
	UpSHA256   string
}

// compiledCandidateMigrationSources authorizes immutable SQL bytes, not their
// execution. A target still needs an exact candidateTargetDescriptor and, for
// protected targets, a non-nil production preflight factory before CLI or
// Runner admission can cross ReleaseSchemaMax.
func compiledCandidateMigrationSources() map[uint]candidateMigrationSourceBinding {
	return map[uint]candidateMigrationSourceBinding{
		55: {
			UpFilename: "000055_v28_outbox_binding_repair.up.sql",
			UpSHA256:   "c069e83fa24451b92b637a434537817aae4cf80e46e061d926d41699a8ffa772",
		},
		56: {
			UpFilename: "000056_finality_authority_foundation.up.sql",
			UpSHA256:   "5e65da330d68f4374e72d3e99fde19c7717861f30df6297f34b78aaef79b1de3",
		},
		57: {
			UpFilename: "000057_v28_exact_paid_runtime_cutover.up.sql",
			UpSHA256:   "c8a2e1cd511cead94a29e403716544fb7e178f456e1eba36ccf2c89a337a60e7",
		},
	}
}

func compiledCandidateMigrationSource(
	target uint,
) (candidateMigrationSourceBinding, bool) {
	binding, exists := compiledCandidateMigrationSources()[target]
	if !exists {
		return candidateMigrationSourceBinding{}, false
	}
	descriptor := candidateTargetDescriptor{
		Target:     target,
		UpFilename: binding.UpFilename,
		UpSHA256:   binding.UpSHA256,
	}
	if validateCandidateMigrationSourceBinding(descriptor) != nil {
		return candidateMigrationSourceBinding{}, false
	}
	return binding, true
}

func validateCandidateMigrationSourceBinding(
	descriptor candidateTargetDescriptor,
) error {
	prefix := fmt.Sprintf("%06d_", descriptor.Target)
	if descriptor.Target == 0 || descriptor.UpFilename == "" ||
		filepath.Base(descriptor.UpFilename) != descriptor.UpFilename ||
		strings.ContainsAny(descriptor.UpFilename, `/\\`) ||
		!strings.HasPrefix(descriptor.UpFilename, prefix) ||
		!strings.HasSuffix(descriptor.UpFilename, ".up.sql") ||
		len(descriptor.UpSHA256) != sha256.Size*2 ||
		descriptor.UpSHA256 != strings.ToLower(descriptor.UpSHA256) {
		return ErrCandidateMigrationSource
	}
	digest, err := hex.DecodeString(descriptor.UpSHA256)
	if err != nil || len(digest) != sha256.Size ||
		subtle.ConstantTimeCompare(digest, make([]byte, sha256.Size)) == 1 {
		return ErrCandidateMigrationSource
	}
	return nil
}

func verifyCandidateMigrationSource(
	directory string,
	descriptor candidateTargetDescriptor,
) error {
	if strings.TrimSpace(directory) == "" ||
		validateCandidateMigrationSourceBinding(descriptor) != nil {
		return ErrCandidateMigrationSource
	}
	path := filepath.Join(directory, descriptor.UpFilename)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 ||
		info.Size() > candidateMigrationSourceMaximumBytes {
		return ErrCandidateMigrationSource
	}
	file, err := os.Open(path)
	if err != nil {
		return ErrCandidateMigrationSource
	}
	hash := sha256.New()
	readBytes, copyErr := io.Copy(
		hash,
		io.LimitReader(file, candidateMigrationSourceMaximumBytes+1),
	)
	closeErr := file.Close()
	if copyErr != nil || closeErr != nil || readBytes != info.Size() ||
		readBytes > candidateMigrationSourceMaximumBytes {
		return ErrCandidateMigrationSource
	}
	want, err := hex.DecodeString(descriptor.UpSHA256)
	if err != nil || subtle.ConstantTimeCompare(hash.Sum(nil), want) != 1 {
		return ErrCandidateMigrationSource
	}
	return nil
}
