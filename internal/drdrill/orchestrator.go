package drdrill

import (
	"context"
	"errors"
	"strings"
	"time"
)

// Backend intentionally has no approval or runtime-start method. This makes
// promotion outside the authority of the isolated drill process.
type Backend interface {
	Mark(context.Context, Request) (MarkResult, error)
	StageNext(context.Context, string, int) (BuildResult, error)
	BuildNext(context.Context, string, int) (BuildResult, error)
	Finalize(context.Context, string) (FinalizeResult, error)
	Verify(context.Context, string, [32]byte, [32]byte) (VerifyResult, error)
}

type Request struct {
	DrillID, ExpectedDatabase, BackupID                                       string
	BackupCompletedAt, RestoreStartedAt                                       time.Time
	MaximumRPOSeconds, MaximumRTOSeconds                                      int64
	ChunkSize, StageBatch, BuildBatch, MaximumStageCycles, MaximumBuildCycles int
	MarkerReason                                                              string
	MarkerEvidence, MarkerIdempotency, VerifierEvidence, VerifierIdempotency  [32]byte
}
type MarkResult struct {
	RunID, Disposition string
	Generation         int64
}
type BuildResult struct {
	Built     int
	Remaining int64
}
type FinalizeResult struct {
	RootID     string
	RootSHA256 [32]byte
	Replayed   bool
}
type VerifyResult struct {
	VerificationID string
	RootSHA256     [32]byte
}
type Result struct {
	RunID, VerificationID string
	Generation            int64
	RootSHA256            [32]byte
	BuildCycles           int
}
type ProgressSink func(Progress) error

func ValidateRequest(request Request) error {
	if err := ValidateMarkRequest(request); err != nil {
		return err
	}
	zero := [32]byte{}
	if request.VerifierEvidence == zero || request.VerifierIdempotency == zero || request.StageBatch < 1 || request.StageBatch > 24 || request.BuildBatch < 1 || request.BuildBatch > 1000 || request.MaximumStageCycles < 1 || request.MaximumStageCycles > 100 || request.MaximumBuildCycles < 1 || request.MaximumBuildCycles > 100000 {
		return errors.New("invalid isolated DR drill request")
	}
	return nil
}

func ValidateMarkRequest(request Request) error {
	reason := strings.TrimSpace(request.MarkerReason)
	zero := [32]byte{}
	if !safeUUID.MatchString(request.DrillID) || !safeDatabase.MatchString(request.ExpectedDatabase) || !safeArtifactID.MatchString(request.BackupID) || len([]rune(reason)) < 16 || len([]rune(reason)) > 512 || strings.ContainsAny(reason, "\r\n\x00") || request.MarkerEvidence == zero || request.MarkerIdempotency == zero || request.BackupCompletedAt.IsZero() || request.RestoreStartedAt.Before(request.BackupCompletedAt) || request.MaximumRPOSeconds < 1 || request.MaximumRTOSeconds < 1 || request.ChunkSize < 2 || request.ChunkSize > 10000 {
		return errors.New("invalid isolated DR drill request")
	}
	return nil
}

func Run(ctx context.Context, backend Backend, request Request, progress ProgressSink, now func() time.Time) (Result, error) {
	if ctx == nil || backend == nil || now == nil || ValidateRequest(request) != nil {
		return Result{}, errors.New("invalid isolated DR drill boundary")
	}
	publish := func(phase Phase, status Status) error {
		if progress == nil {
			return nil
		}
		return progress(Progress{Schema: SchemaV1, DrillID: request.DrillID, ExpectedDatabase: request.ExpectedDatabase, UpdatedAt: now().UTC().Truncate(time.Second), Phase: phase, Status: status, CandidateDisposition: "RESTORE_CANDIDATE"})
	}
	marked, err := backend.Mark(ctx, request)
	if err != nil || marked.RunID == "" || marked.Disposition != "RESTORE_CANDIDATE" || marked.Generation < 2 {
		return Result{}, errors.New("isolated DR drill marker failed")
	}
	if err := publish(PhaseCandidateMarked, StatusPass); err != nil {
		return Result{}, errors.New("isolated DR drill progress unavailable")
	}
	stageCycles := 0
	for {
		if ctx.Err() != nil || stageCycles >= request.MaximumStageCycles {
			return Result{}, errors.New("isolated DR drill staging boundary exceeded")
		}
		staged, err := backend.StageNext(ctx, marked.RunID, request.StageBatch)
		stageCycles++
		if err != nil || staged.Built < 0 || staged.Built > request.StageBatch || staged.Remaining < 0 {
			return Result{}, errors.New("isolated DR drill staging failed")
		}
		if staged.Remaining == 0 {
			break
		}
		if staged.Built == 0 {
			return Result{}, errors.New("isolated DR drill staging made no progress")
		}
	}
	if err := publish(PhaseRowsStaged, StatusPass); err != nil {
		return Result{}, errors.New("isolated DR drill progress unavailable")
	}
	cycles := 0
	for {
		if err := ctx.Err(); err != nil {
			return Result{}, errors.New("isolated DR drill cancelled")
		}
		if cycles >= request.MaximumBuildCycles {
			return Result{}, errors.New("isolated DR drill build boundary exceeded")
		}
		built, err := backend.BuildNext(ctx, marked.RunID, request.BuildBatch)
		cycles++
		if err != nil || built.Built < 0 || built.Built > request.BuildBatch || built.Remaining < 0 {
			return Result{}, errors.New("isolated DR drill manifest build failed")
		}
		if built.Remaining == 0 {
			break
		}
		if built.Built == 0 {
			return Result{}, errors.New("isolated DR drill manifest build made no progress")
		}
	}
	if err := publish(PhaseManifestBuilt, StatusPass); err != nil {
		return Result{}, errors.New("isolated DR drill progress unavailable")
	}
	finalized, err := backend.Finalize(ctx, marked.RunID)
	if err != nil || finalized.RootID == "" || finalized.RootSHA256 == ([32]byte{}) {
		return Result{}, errors.New("isolated DR drill finalization failed")
	}
	verified, err := backend.Verify(ctx, marked.RunID, request.VerifierEvidence, request.VerifierIdempotency)
	if err != nil || verified.VerificationID == "" || verified.RootSHA256 != finalized.RootSHA256 {
		return Result{}, errors.New("isolated DR drill verification failed")
	}
	if err := publish(PhaseCandidateVerified, StatusPass); err != nil {
		return Result{}, errors.New("isolated DR drill progress unavailable")
	}
	return Result{RunID: marked.RunID, VerificationID: verified.VerificationID, Generation: marked.Generation, RootSHA256: verified.RootSHA256, BuildCycles: cycles}, nil
}
