//go:build linux

package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/w2cpay/w2c-crypto-pay/internal/platform/migration"
)

const schema56ControllerCandidateRefusal = "SCHEMA56_CONTROLLER_CANDIDATE_REFUSED"

type schema56ControllerCandidateRun func(context.Context) error

func main() {
	os.Exit(realMainSchema56ControllerCandidate(
		os.Args[1:],
		os.Stderr,
		os.Geteuid,
		migration.RunSchema56PostgresExternalAdminPlaneProtocolControllerRemoteCandidate,
	))
}

func realMainSchema56ControllerCandidate(
	args []string,
	stderr io.Writer,
	effectiveUID func() int,
	run schema56ControllerCandidateRun,
) int {
	if len(args) != 0 || stderr == nil || effectiveUID == nil || effectiveUID() <= 0 || run == nil {
		writeSchema56ControllerCandidateRefusal(stderr)
		return 1
	}
	if err := run(context.Background()); err != nil {
		writeSchema56ControllerCandidateRefusal(stderr)
		return 1
	}
	return 0
}

func writeSchema56ControllerCandidateRefusal(stderr io.Writer) {
	if stderr != nil {
		_, _ = fmt.Fprintln(stderr, schema56ControllerCandidateRefusal)
	}
}
