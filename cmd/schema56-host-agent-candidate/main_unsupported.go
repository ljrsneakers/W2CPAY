//go:build !linux

package main

import (
	"fmt"
	"os"
)

func main() {
	_, _ = fmt.Fprintln(os.Stderr, "SCHEMA56_HOST_AGENT_CANDIDATE_REFUSED")
	os.Exit(1)
}
