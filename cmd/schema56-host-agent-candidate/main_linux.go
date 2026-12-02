//go:build linux

package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/w2cpay/w2c-crypto-pay/internal/platform/migration"
	platformruntime "github.com/w2cpay/w2c-crypto-pay/internal/platform/runtime"
)

const schema56HostAgentCandidateRefusal = "SCHEMA56_HOST_AGENT_CANDIDATE_REFUSED"

type schema56HostAgentCandidateRun func(context.Context) error
type schema56HostAgentCandidateSignalContext func(context.Context) (context.Context, context.CancelFunc)

func main() {
	os.Exit(realMainSchema56HostAgentCandidate(
		os.Args[1:],
		os.Stderr,
		os.Geteuid,
		migration.RunSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAgentCandidate,
		platformruntime.SignalContext,
	))
}

func realMainSchema56HostAgentCandidate(
	args []string,
	stderr io.Writer,
	effectiveUID func() int,
	run schema56HostAgentCandidateRun,
	signalContext schema56HostAgentCandidateSignalContext,
) int {
	if len(args) != 0 || stderr == nil || effectiveUID == nil || effectiveUID() != 0 ||
		run == nil || signalContext == nil {
		writeSchema56HostAgentCandidateRefusal(stderr)
		return 1
	}
	ctx, cancel := signalContext(context.Background())
	if ctx == nil || cancel == nil || ctx.Err() != nil {
		writeSchema56HostAgentCandidateRefusal(stderr)
		return 1
	}
	defer cancel()
	if err := run(ctx); err != nil {
		writeSchema56HostAgentCandidateRefusal(stderr)
		return 1
	}
	return 0
}

func writeSchema56HostAgentCandidateRefusal(stderr io.Writer) {
	if stderr != nil {
		_, _ = fmt.Fprintln(stderr, schema56HostAgentCandidateRefusal)
	}
}
