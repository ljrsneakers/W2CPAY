package process

import (
	"fmt"
)

// Harden disables process core dumps and ptrace-style dump access before any
// long-lived secret is loaded. Callers must treat every returned error as
// fatal; continuing would retain secrets in a process with weaker guarantees.
func Harden() error {
	if err := hardenProcess(); err != nil {
		return fmt.Errorf("harden process: %w", err)
	}
	return nil
}
