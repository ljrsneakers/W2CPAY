//go:build !linux

package main

import (
	"fmt"
	"os"
)

func main() {
	_, _ = fmt.Fprintln(os.Stderr, "schema56 migration candidate refused")
	os.Exit(1)
}
