//go:build linux

package migration

import "context"

func newSchema56PostgresAdminPlaneCurrentLazyPreflightCandidate(
	ctx context.Context,
	targetDatabaseDSN string,
) (*schema56PostgresAdminPlaneLazyPreflightCandidate, error) {
	runtime, err := newSchema56PostgresExternalAdminPlaneCurrentMigrationRuntimeCandidate(
		ctx,
		targetDatabaseDSN,
	)
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	preflight, err := newSchema56PostgresAdminPlaneLazyPreflightFromRuntimeCandidate(
		ctx,
		targetDatabaseDSN,
		runtime,
		newSchema56PostgresControlPlane,
		func(
			scopeContext context.Context,
			plane *schema56PostgresControlPlane,
			selector schema56PostgresExternalAdminPlaneSelector,
			operation func(context.Context) error,
		) error {
			return plane.withCurrentControlSessionAttestorCandidate(
				scopeContext,
				selector,
				operation,
			)
		},
		func(
			runContext context.Context,
			provider *schema56PostgresExternalAdminPlaneProviderCandidate,
		) (schema56PostgresAdminPlaneLazyHeldPreflightCandidate, error) {
			return newSchema56PostgresAdminPlaneLeaseHeldPreflightCandidate(
				runContext,
				provider,
			)
		},
	)
	if err != nil {
		_ = runtime.Close()
		return nil, errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	return preflight, nil
}
