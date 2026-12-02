package migration

import (
	"context"
	"crypto/sha256"
	"sync/atomic"
)

type schema56PostgresAdminPlaneCurrentRunnerCandidate struct {
	runner            *Runner
	targetDatabaseDSN string
	spent             atomic.Bool
}

// RunSchema56PostgresAdminPlaneCurrentRunnerCandidate is the narrow executable
// seam for the separately built candidate process. It neither registers a
// target nor changes the release ceiling. Callers cannot supply a descriptor,
// preflight, provider, control plane, SQL body, or expected final record.
func RunSchema56PostgresAdminPlaneCurrentRunnerCandidate(
	ctx context.Context,
	targetDatabaseDSN string,
	migrationsDirectory string,
) error {
	if ctx == nil || ctx.Err() != nil || targetDatabaseDSN == "" ||
		migrationsDirectory == "" || IsCompiledCandidateTarget(schema56PreflightTarget) ||
		ReleaseSchemaMax != 54 {
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	runner, err := Open(ctx, targetDatabaseDSN, migrationsDirectory)
	if err != nil {
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	candidate, err := newSchema56PostgresAdminPlaneCurrentRunnerCandidate(
		runner,
		targetDatabaseDSN,
	)
	if err != nil {
		_ = runner.Close()
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	_, runErr := candidate.run(ctx)
	closeErr := runner.Close()
	if runErr != nil || closeErr != nil {
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	return nil
}

// newSchema56PostgresAdminPlaneCurrentRunnerCandidate binds the exact DSN
// supplied to Runner.Open to the DSN consumed by the migration-side runtime.
// It remains package-private and has no CLI or compiled descriptor caller.
func newSchema56PostgresAdminPlaneCurrentRunnerCandidate(
	runner *Runner,
	targetDatabaseDSN string,
) (*schema56PostgresAdminPlaneCurrentRunnerCandidate, error) {
	if runner == nil || runner.instance == nil || runner.database == nil ||
		runner.forwardDriver == nil || runner.forwardDriver.Driver == nil ||
		!schema56PostgresAdminPlaneRunnerDatabaseURLBoundCandidate(
			runner,
			targetDatabaseDSN,
		) || IsCompiledCandidateTarget(schema56PreflightTarget) ||
		ReleaseSchemaMax != 54 {
		return nil, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	descriptor, err := schema56PostgresAdminPlaneUnregisteredDescriptor()
	if err != nil || verifyCandidateMigrationSource(
		runner.migrationsDirectory,
		descriptor,
	) != nil {
		return nil, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	return &schema56PostgresAdminPlaneCurrentRunnerCandidate{
		runner: runner, targetDatabaseDSN: targetDatabaseDSN,
	}, nil
}

func schema56PostgresAdminPlaneRunnerDatabaseURLBoundCandidate(
	runner *Runner,
	targetDatabaseDSN string,
) bool {
	if runner == nil || runner.databaseURLSHA256 == ([sha256.Size]byte{}) ||
		targetDatabaseDSN == "" ||
		runner.databaseURLSHA256 != sha256.Sum256([]byte(targetDatabaseDSN)) {
		return false
	}
	identity, err := schema56PostgresExternalAdminPlaneParseRuntimeURL(
		targetDatabaseDSN,
		false,
	)
	return err == nil && identity.database != "" && identity.username != "" &&
		identity.password != ""
}

func (candidate *schema56PostgresAdminPlaneCurrentRunnerCandidate) run(
	ctx context.Context,
) (final schema56PostgresAdminPlaneCrashRecord, resultErr error) {
	if candidate == nil || candidate.runner == nil || ctx == nil ||
		ctx.Err() != nil || !candidate.spent.CompareAndSwap(false, true) ||
		!schema56PostgresAdminPlaneRunnerDatabaseURLBoundCandidate(
			candidate.runner,
			candidate.targetDatabaseDSN,
		) || IsCompiledCandidateTarget(schema56PreflightTarget) ||
		ReleaseSchemaMax != 54 {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneRunnerCandidate
	}
	descriptor, err := schema56PostgresAdminPlaneUnregisteredDescriptor()
	if err != nil || verifyCandidateMigrationSource(
		candidate.runner.migrationsDirectory,
		descriptor,
	) != nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneRunnerCandidate
	}
	preflight, err := newSchema56PostgresAdminPlaneCurrentLazyPreflightCandidate(
		ctx,
		candidate.targetDatabaseDSN,
	)
	if err != nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneRunnerCandidate
	}
	closed := false
	defer func() {
		if !closed {
			_ = preflight.Close()
		}
	}()
	if err := candidate.runner.runUnregisteredStoppedSafeCandidate(
		ctx,
		descriptor,
		preflight,
	); err != nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneRunnerCandidate
	}
	final, err = preflight.currentRecord()
	if err != nil || final.phase != schema56PostgresAdminPlaneDurableClean56 ||
		schema56PostgresAdminPlaneValidateCrashRecord(
			final,
			mustSchema56PostgresAdminPlaneApprovedCrashManifest(),
		) != nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneRunnerCandidate
	}
	if err := preflight.Close(); err != nil {
		closed = true
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneRunnerCandidate
	}
	closed = true
	return final, nil
}
