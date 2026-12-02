package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/w2cpay/w2c-crypto-pay/internal/providerdrill"
	"os"
	"time"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	report, err := providerdrill.Run(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "provider failure drill failed")
		os.Exit(1)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	if err = encoder.Encode(report); err != nil || !report.Report.Passed {
		os.Exit(1)
	}
}
