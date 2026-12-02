//go:build linux

package main

import (
	"context"
	"fmt"
	"os"

	"github.com/w2cpay/w2c-crypto-pay/internal/platform/migration"
	processruntime "github.com/w2cpay/w2c-crypto-pay/internal/platform/runtime"
)

func main() {
	ctx, stop := processruntime.SignalContext(context.Background())
	defer stop()
	if run(ctx, os.Args[1:]) != nil {
		_, _ = fmt.Fprintln(os.Stderr, "schema56 migration candidate refused")
		os.Exit(1)
	}
	_, _ = fmt.Fprintln(os.Stdout, "SCHEMA56_MIGRATION_CANDIDATE_CLEAN56|1")
}

func run(ctx context.Context, arguments []string) error {
	return migration.RunSchema56PostgresAdminPlaneCurrentProcessCandidate(
		ctx,
		arguments,
	)
}
