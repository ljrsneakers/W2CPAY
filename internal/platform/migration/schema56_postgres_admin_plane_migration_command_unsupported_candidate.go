//go:build !linux

package migration

import "context"

func RunSchema56PostgresAdminPlaneCurrentProcessCandidate(
	context.Context,
	[]string,
) error {
	return errSchema56PostgresAdminPlaneRunnerCandidate
}
