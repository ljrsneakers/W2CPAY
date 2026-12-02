//go:build linux

package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/w2cpay/w2c-crypto-pay/internal/platform/migration"
)

const schema56HostCoordinatorCandidateRefusal = "SCHEMA56_HOST_COORDINATOR_CANDIDATE_REFUSED"

type schema56HostCoordinatorCandidateRun func(context.Context) error

func main() {
	os.Exit(realMainSchema56HostCoordinatorCandidate(
		os.Args[1:],
		os.Stderr,
		os.Geteuid,
		migration.RunSchema56PostgresExternalAdminPlaneProtocolControllerHostCoordinatorCandidate,
	))
}

func realMainSchema56HostCoordinatorCandidate(
	args []string,
	stderr io.Writer,
	effectiveUID func() int,
	run schema56HostCoordinatorCandidateRun,
) int {
	if len(args) != 0 || stderr == nil || effectiveUID == nil || effectiveUID() <= 0 || run == nil {
		writeSchema56HostCoordinatorCandidateRefusal(stderr)
		return 1
	}
	if err := run(context.Background()); err != nil {
		writeSchema56HostCoordinatorCandidateRefusal(stderr)
		return 1
	}
	return 0
}

func writeSchema56HostCoordinatorCandidateRefusal(stderr io.Writer) {
	if stderr != nil {
		_, _ = fmt.Fprintln(stderr, schema56HostCoordinatorCandidateRefusal)
	}
}
