// Package drdrill defines the bounded evidence exchanged by the isolated
// disaster-recovery drill. It deliberately cannot represent approval,
// production traffic, raw rows, customer data, URLs, or credentials.
package drdrill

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
	SchemaV1         = "w2cpay.isolated-dr-drill.v1"
	MaxEvidenceBytes = 64 * 1024
)

type Status string

const (
	StatusPass    Status = "PASS"
	StatusFail    Status = "FAIL"
	StatusUnknown Status = "UNKNOWN"
)

type Phase string

const (
	PhaseSnapshotVerified    Phase = "SNAPSHOT_VERIFIED"
	PhaseRestoreCompleted    Phase = "RESTORE_COMPLETED"
	PhaseMigrationsCompleted Phase = "MIGRATIONS_COMPLETED"
	PhaseCandidateMarked     Phase = "CANDIDATE_MARKED"
	PhaseRowsStaged          Phase = "ROWS_STAGED"
	PhaseManifestBuilt       Phase = "MANIFEST_BUILT"
	PhaseCandidateVerified   Phase = "CANDIDATE_VERIFIED"
	PhaseEvidenceExported    Phase = "EVIDENCE_EXPORTED"
)

var safeCode = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
var safeDatabase = regexp.MustCompile(`^[a-z0-9_]{1,63}$`)
var safeUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
var safeArtifactID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func ValidDatabase(value string) bool { return safeDatabase.MatchString(value) }

type SignedArtifact struct {
	Code             string `json:"code"`
	PayloadSHA256    string `json:"payload_sha256"`
	SignatureSHA256  string `json:"signature_sha256"`
	SigningKeySHA256 string `json:"signing_key_sha256"`
	SizeBytes        uint64 `json:"size_bytes"`
}
type Check struct {
	Code           string `json:"code"`
	Status         Status `json:"status"`
	Count          uint64 `json:"count"`
	EvidenceSHA256 string `json:"evidence_sha256"`
}
type Document struct {
	Schema                   string           `json:"schema"`
	DrillID                  string           `json:"drill_id"`
	ExpectedDatabase         string           `json:"expected_database"`
	StartedAt                time.Time        `json:"-"`
	CompletedAt              time.Time        `json:"-"`
	Phase                    Phase            `json:"phase"`
	Result                   Status           `json:"result"`
	BackupSHA256             string           `json:"backup_sha256"`
	MigrationsTreeSHA256     string           `json:"migrations_tree_sha256"`
	CandidateDisposition     string           `json:"candidate_disposition"`
	ApprovalExecuted         bool             `json:"approval_executed"`
	ProductionTrafficStarted bool             `json:"production_traffic_started"`
	Inputs                   []SignedArtifact `json:"inputs"`
	Checks                   []Check          `json:"checks"`
}

type Progress struct {
	Schema                   string    `json:"schema"`
	DrillID                  string    `json:"drill_id"`
	ExpectedDatabase         string    `json:"expected_database"`
	UpdatedAt                time.Time `json:"-"`
	Phase                    Phase     `json:"phase"`
	Status                   Status    `json:"status"`
	CandidateDisposition     string    `json:"candidate_disposition"`
	ApprovalExecuted         bool      `json:"approval_executed"`
	ProductionTrafficStarted bool      `json:"production_traffic_started"`
}
type wireDocument struct {
	Schema                   string           `json:"schema"`
	DrillID                  string           `json:"drill_id"`
	ExpectedDatabase         string           `json:"expected_database"`
	StartedAt                string           `json:"started_at"`
	CompletedAt              string           `json:"completed_at"`
	Phase                    Phase            `json:"phase"`
	Result                   Status           `json:"result"`
	BackupSHA256             string           `json:"backup_sha256"`
	MigrationsTreeSHA256     string           `json:"migrations_tree_sha256"`
	CandidateDisposition     string           `json:"candidate_disposition"`
	ApprovalExecuted         bool             `json:"approval_executed"`
	ProductionTrafficStarted bool             `json:"production_traffic_started"`
	Inputs                   []SignedArtifact `json:"inputs"`
	Checks                   []Check          `json:"checks"`
}

func validDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
func validStatus(value Status) bool {
	return value == StatusPass || value == StatusFail || value == StatusUnknown
}
func validPhase(value Phase) bool {
	switch value {
	case PhaseSnapshotVerified, PhaseRestoreCompleted, PhaseMigrationsCompleted, PhaseCandidateMarked, PhaseRowsStaged, PhaseManifestBuilt, PhaseCandidateVerified, PhaseEvidenceExported:
		return true
	}
	return false
}

func Validate(document Document) error {
	if document.Schema != SchemaV1 || !safeUUID.MatchString(document.DrillID) || !safeDatabase.MatchString(document.ExpectedDatabase) || !validPhase(document.Phase) || !validStatus(document.Result) {
		return errors.New("invalid DR drill identity")
	}
	if document.StartedAt.IsZero() || document.CompletedAt.Before(document.StartedAt) || document.StartedAt.Location() != time.UTC || document.CompletedAt.Location() != time.UTC || document.StartedAt.Nanosecond() != 0 || document.CompletedAt.Nanosecond() != 0 {
		return errors.New("invalid DR drill time boundary")
	}
	if !validDigest(document.BackupSHA256) || !validDigest(document.MigrationsTreeSHA256) || document.CandidateDisposition != "RESTORE_CANDIDATE" || document.ApprovalExecuted || document.ProductionTrafficStarted {
		return errors.New("DR drill escaped candidate-only boundary")
	}
	if len(document.Inputs) < 1 || len(document.Inputs) > 8 || len(document.Checks) < 1 || len(document.Checks) > 64 {
		return errors.New("invalid DR drill evidence bounds")
	}
	seen := map[string]bool{}
	for _, input := range document.Inputs {
		if !safeCode.MatchString(input.Code) || seen["I:"+input.Code] || !validDigest(input.PayloadSHA256) || !validDigest(input.SignatureSHA256) || !validDigest(input.SigningKeySHA256) || input.SizeBytes < 1 || input.SizeBytes > 64*1024*1024 {
			return errors.New("invalid signed DR drill artifact")
		}
		seen["I:"+input.Code] = true
	}
	for _, check := range document.Checks {
		if !safeCode.MatchString(check.Code) || seen["C:"+check.Code] || !validStatus(check.Status) || !validDigest(check.EvidenceSHA256) {
			return errors.New("invalid DR drill check")
		}
		seen["C:"+check.Code] = true
	}
	return nil
}

func Canonical(document Document) ([]byte, error) {
	if err := Validate(document); err != nil {
		return nil, err
	}
	inputs := append([]SignedArtifact(nil), document.Inputs...)
	checks := append([]Check(nil), document.Checks...)
	sort.Slice(inputs, func(i, j int) bool { return inputs[i].Code < inputs[j].Code })
	sort.Slice(checks, func(i, j int) bool { return checks[i].Code < checks[j].Code })
	w := wireDocument{Schema: document.Schema, DrillID: document.DrillID, ExpectedDatabase: document.ExpectedDatabase, StartedAt: document.StartedAt.Format(time.RFC3339), CompletedAt: document.CompletedAt.Format(time.RFC3339), Phase: document.Phase, Result: document.Result, BackupSHA256: document.BackupSHA256, MigrationsTreeSHA256: document.MigrationsTreeSHA256, CandidateDisposition: document.CandidateDisposition, ApprovalExecuted: false, ProductionTrafficStarted: false, Inputs: inputs, Checks: checks}
	payload, err := json.Marshal(w)
	if err != nil {
		return nil, errors.New("DR drill evidence encoding failed")
	}
	if len(payload)+1 > MaxEvidenceBytes {
		return nil, errors.New("DR drill evidence exceeds output boundary")
	}
	return payload, nil
}

func CanonicalProgress(progress Progress) ([]byte, error) {
	if progress.Schema != SchemaV1 || !safeUUID.MatchString(progress.DrillID) || !safeDatabase.MatchString(progress.ExpectedDatabase) || progress.UpdatedAt.IsZero() || progress.UpdatedAt.Location() != time.UTC || progress.UpdatedAt.Nanosecond() != 0 || !validPhase(progress.Phase) || !validStatus(progress.Status) || progress.CandidateDisposition != "RESTORE_CANDIDATE" || progress.ApprovalExecuted || progress.ProductionTrafficStarted {
		return nil, errors.New("invalid DR drill progress")
	}
	wire := struct {
		Schema                   string `json:"schema"`
		DrillID                  string `json:"drill_id"`
		ExpectedDatabase         string `json:"expected_database"`
		UpdatedAt                string `json:"updated_at"`
		Phase                    Phase  `json:"phase"`
		Status                   Status `json:"status"`
		CandidateDisposition     string `json:"candidate_disposition"`
		ApprovalExecuted         bool   `json:"approval_executed"`
		ProductionTrafficStarted bool   `json:"production_traffic_started"`
	}{progress.Schema, progress.DrillID, progress.ExpectedDatabase, progress.UpdatedAt.Format(time.RFC3339), progress.Phase, progress.Status, progress.CandidateDisposition, false, false}
	payload, err := json.Marshal(wire)
	if err != nil || len(payload)+1 > MaxEvidenceBytes {
		return nil, errors.New("DR drill progress encoding failed")
	}
	return payload, nil
}

func Export(output io.Writer, payload []byte) error {
	if output == nil || len(payload) == 0 || len(payload)+1 > MaxEvidenceBytes {
		return errors.New("invalid DR drill output boundary")
	}
	_, err := io.Copy(output, bytes.NewReader(append(append([]byte(nil), payload...), '\n')))
	return err
}

func WriteAtomic(ctx context.Context, path string, payload []byte) (err error) {
	if ctx == nil || !filepath.IsAbs(path) || len(payload) == 0 || len(payload)+1 > MaxEvidenceBytes {
		return errors.New("invalid DR drill evidence destination")
	}
	if ctx.Err() != nil {
		return errors.New("DR drill evidence export cancelled")
	}
	temporary, err := os.CreateTemp(filepath.Dir(filepath.Clean(path)), ".w2cpay-dr-drill-*")
	if err != nil {
		return errors.New("DR drill evidence destination unavailable")
	}
	name := temporary.Name()
	defer func() {
		_ = temporary.Close()
		if err != nil {
			_ = os.Remove(name)
		}
	}()
	if err = temporary.Chmod(0o600); err != nil {
		return errors.New("DR drill evidence permission boundary unavailable")
	}
	if err = Export(temporary, payload); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return errors.New("DR drill evidence export cancelled")
	}
	if err = temporary.Sync(); err != nil {
		return errors.New("DR drill evidence durability unavailable")
	}
	if err = temporary.Close(); err != nil {
		return errors.New("DR drill evidence destination unavailable")
	}
	if err = os.Rename(name, filepath.Clean(path)); err != nil {
		return errors.New("DR drill evidence atomic replacement unavailable")
	}
	return nil
}
