package main

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/w2cpay/w2c-crypto-pay/internal/platform/process"
)

func main() {
	if err := process.RunFinalityExactPaidCoordinatorProcess(); err != nil {
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error(
			"finality exact-paid coordinator stopped",
			slog.String("failure_type", fmt.Sprintf("%T", err)),
		)
		os.Exit(1)
	}
}
