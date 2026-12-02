package main

import (
	"log/slog"
	"os"

	"github.com/w2cpay/w2c-crypto-pay/internal/platform/process"
)

func main() {
	if err := process.RunWorkerProcess(); err != nil {
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error("worker stopped")
		os.Exit(1)
	}
}
