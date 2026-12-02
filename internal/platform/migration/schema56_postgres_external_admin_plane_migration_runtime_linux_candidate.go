//go:build linux

package migration

import (
	"context"
	"os"
)

func newSchema56PostgresExternalAdminPlaneCurrentMigrationRuntimeCandidate(
	ctx context.Context,
	targetDatabaseDSN string,
) (*schema56PostgresExternalAdminPlaneMigrationRuntimeCandidate, error) {
	effectiveUID := os.Geteuid()
	if ctx == nil || ctx.Err() != nil || effectiveUID <= 0 {
		return nil, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	inputs, err := loadSchema56PostgresExternalAdminPlaneMigrationRuntimeInputsCandidate(
		os.Environ(), targetDatabaseDSN, uint32(effectiveUID),
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	return newSchema56PostgresExternalAdminPlaneMigrationRuntimeFromInputsCandidate(
		ctx, targetDatabaseDSN, inputs,
	)
}
