//go:build !linux

package migration

import "context"

func newSchema56PostgresAdminPlaneCurrentLazyPreflightCandidate(
	context.Context,
	string,
) (*schema56PostgresAdminPlaneLazyPreflightCandidate, error) {
	return nil, errSchema56PostgresAdminPlaneLazyPreflightCandidate
}
