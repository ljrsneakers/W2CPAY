//go:build !linux

package migration

import "context"

func newSchema56PostgresExternalAdminPlaneCurrentMigrationRuntimeCandidate(
	context.Context,
	string,
) (*schema56PostgresExternalAdminPlaneMigrationRuntimeCandidate, error) {
	return nil, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
}
