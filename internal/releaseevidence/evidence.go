// Package releaseevidence produces deliberately narrow release evidence.
// It accepts summaries and cryptographic digests only: raw database rows,
// operator notes, URLs, credentials and customer data have no representation.
package releaseevidence

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	SchemaV1       = "w2cpay.release-evidence.v1"
	DefaultMaxSize = 64 * 1024
)

var (
	safeID    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	checkCode = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
)

type Status string

const (
	StatusPass    Status = "PASS"
	StatusFail    Status = "FAIL"
	StatusUnknown Status = "UNKNOWN"
)

// Check carries a digest of separately retained evidence, never the evidence
// itself. Count is an aggregate and must not identify an individual record.
type Check struct {
	Code           string `json:"code"`
	Status         Status `json:"status"`
	Count          uint64 `json:"count"`
	EvidenceSHA256 string `json:"evidence_sha256"`
}

type Document struct {
	SchemaVersion      string    `json:"schema_version"`
	CandidateID        string    `json:"candidate_id"`
	GeneratedAt        time.Time `json:"-"`
	MigrationVersion   uint      `json:"migration_version"`
	MigrationDirty     bool      `json:"migration_dirty"`
	RuntimeDisposition string    `json:"runtime_disposition"`
	RuntimeGeneration  int64     `json:"runtime_generation"`
	ManifestState      string    `json:"manifest_state"`
	Verified           bool      `json:"verified"`
	Approved           bool      `json:"approved"`
	ObservedRPOSeconds int64     `json:"observed_rpo_seconds"`
	ObservedRTOSeconds int64     `json:"observed_rto_seconds"`
	Verification       Status    `json:"verification_status"`
	SourceSHA256       string    `json:"source_sha256"`
	Checks             []Check   `json:"checks"`
	PromotionExecuted  bool      `json:"promotion_executed"`
}

type wireDocument struct {
	SchemaVersion      string  `json:"schema_version"`
	CandidateID        string  `json:"candidate_id"`
	GeneratedAt        string  `json:"generated_at"`
	MigrationVersion   uint    `json:"migration_version"`
	MigrationDirty     bool    `json:"migration_dirty"`
	RuntimeDisposition string  `json:"runtime_disposition"`
	RuntimeGeneration  int64   `json:"runtime_generation"`
	ManifestState      string  `json:"manifest_state"`
	Verified           bool    `json:"verified"`
	Approved           bool    `json:"approved"`
	ObservedRPOSeconds int64   `json:"observed_rpo_seconds"`
	ObservedRTOSeconds int64   `json:"observed_rto_seconds"`
	Verification       Status  `json:"verification_status"`
	SourceSHA256       string  `json:"source_sha256"`
	Checks             []Check `json:"checks"`
	PromotionExecuted  bool    `json:"promotion_executed"`
}

func validStatus(status Status) bool {
	return status == StatusPass || status == StatusFail || status == StatusUnknown
}

func validDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func Validate(document Document) error {
	if document.SchemaVersion != SchemaV1 || !safeID.MatchString(document.CandidateID) {
		return errors.New("invalid release evidence identity")
	}
	if document.GeneratedAt.IsZero() || document.GeneratedAt.Location() != time.UTC || document.GeneratedAt.Nanosecond() != 0 {
		return errors.New("release evidence time must be whole-second UTC")
	}
	if document.MigrationVersion == 0 || !validStatus(document.Verification) || !validDigest(document.SourceSHA256) {
		return errors.New("invalid release evidence summary")
	}
	manifestStateOK := document.ManifestState == "MATCH" || document.ManifestState == "MISMATCH" || document.ManifestState == "APPROVED_HISTORICAL"
	if (document.RuntimeDisposition != "RESTORE_CANDIDATE" && document.RuntimeDisposition != "LIVE") || document.RuntimeGeneration < 1 || !manifestStateOK || document.ObservedRPOSeconds < 0 || document.ObservedRTOSeconds < 0 {
		return errors.New("invalid release evidence runtime summary")
	}
	if document.PromotionExecuted {
		return errors.New("release evidence exporter cannot execute promotion")
	}
	if len(document.Checks) == 0 || len(document.Checks) > 128 {
		return errors.New("invalid release evidence check count")
	}
	seen := make(map[string]struct{}, len(document.Checks))
	for _, check := range document.Checks {
		if !checkCode.MatchString(check.Code) || !validStatus(check.Status) || !validDigest(check.EvidenceSHA256) {
			return errors.New("invalid release evidence check")
		}
		if _, exists := seen[check.Code]; exists {
			return errors.New("duplicate release evidence check")
		}
		seen[check.Code] = struct{}{}
	}
	return nil
}

// Canonical returns stable compact JSON. Checks are sorted so database row
// order cannot change the artifact digest.
func Canonical(document Document) ([]byte, error) {
	if err := Validate(document); err != nil {
		return nil, err
	}
	checks := append([]Check(nil), document.Checks...)
	sort.Slice(checks, func(i, j int) bool { return checks[i].Code < checks[j].Code })
	wire := wireDocument{
		SchemaVersion: document.SchemaVersion, CandidateID: document.CandidateID,
		GeneratedAt: document.GeneratedAt.Format(time.RFC3339), MigrationVersion: document.MigrationVersion,
		MigrationDirty: document.MigrationDirty, Verification: document.Verification,
		RuntimeDisposition: document.RuntimeDisposition, RuntimeGeneration: document.RuntimeGeneration,
		ManifestState: document.ManifestState, Verified: document.Verified, Approved: document.Approved,
		ObservedRPOSeconds: document.ObservedRPOSeconds, ObservedRTOSeconds: document.ObservedRTOSeconds,
		SourceSHA256: document.SourceSHA256, Checks: checks, PromotionExecuted: false,
	}
	return json.Marshal(wire)
}

// Export performs a single bounded write. Callers should use an atomic file
// replacement when the destination is persistent.
func Export(output io.Writer, document Document, maxSize int) error {
	if output == nil || maxSize <= 0 || maxSize > DefaultMaxSize {
		return errors.New("invalid release evidence output boundary")
	}
	payload, err := Canonical(document)
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	if len(payload) > maxSize {
		return errors.New("release evidence exceeds output boundary")
	}
	_, err = io.Copy(output, bytes.NewReader(payload))
	return err
}

// WriteAtomic writes an evidence artifact with owner-only permissions and
// replaces the destination only after the complete payload is durable.
func WriteAtomic(ctx context.Context, path string, document Document, maxSize int) (err error) {
	if ctx == nil || !filepath.IsAbs(path) || filepath.Base(path) == "." {
		return errors.New("invalid release evidence destination")
	}
	if err := ctx.Err(); err != nil {
		return errors.New("release evidence export cancelled")
	}
	directory := filepath.Dir(filepath.Clean(path))
	temporary, err := os.CreateTemp(directory, ".w2cpay-release-evidence-*")
	if err != nil {
		return errors.New("release evidence destination unavailable")
	}
	temporaryName := temporary.Name()
	defer func() {
		_ = temporary.Close()
		if err != nil {
			_ = os.Remove(temporaryName)
		}
	}()
	if err = temporary.Chmod(0o600); err != nil {
		return errors.New("release evidence permission boundary unavailable")
	}
	if err = Export(temporary, document, maxSize); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return errors.New("release evidence export cancelled")
	}
	if err = temporary.Sync(); err != nil {
		return errors.New("release evidence durability unavailable")
	}
	if err = temporary.Close(); err != nil {
		return errors.New("release evidence destination unavailable")
	}
	if err = os.Rename(temporaryName, filepath.Clean(path)); err != nil {
		return errors.New("release evidence atomic replacement unavailable")
	}
	return nil
}
