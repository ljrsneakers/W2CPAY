//go:build linux

package migration

import (
	"context"
	"os"
	"strings"
)

func RunSchema56PostgresAdminPlaneCurrentProcessCandidate(
	ctx context.Context,
	arguments []string,
) error {
	effectiveUID := os.Geteuid()
	if ctx == nil || ctx.Err() != nil || len(arguments) != 0 || effectiveUID <= 0 {
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	files, err := schema56PostgresAdminPlaneMigrationCommandFilesFromEnvironmentCandidate(
		os.Environ(),
	)
	if err != nil {
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	databaseURLRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.databaseURL,
		uint32(effectiveUID),
		4096,
	)
	if err != nil {
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(databaseURLRaw)
	targetDatabaseDSN := string(databaseURLRaw)
	if targetDatabaseDSN == "" || strings.TrimSpace(targetDatabaseDSN) != targetDatabaseDSN {
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	approvalRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.approval,
		uint32(effectiveUID),
		32<<10,
	)
	if err != nil {
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(approvalRaw)
	if _, err := schema56PostgresAdminPlaneParseMigrationCommandApprovalCandidate(
		approvalRaw,
		targetDatabaseDSN,
	); err != nil {
		return errSchema56PostgresAdminPlaneRunnerCandidate
	}
	return RunSchema56PostgresAdminPlaneCurrentRunnerCandidate(
		ctx,
		targetDatabaseDSN,
		schema56PostgresAdminPlaneMigrationCommandMigrationsDirectoryCandidate,
	)
}
