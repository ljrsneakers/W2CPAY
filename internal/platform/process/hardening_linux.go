//go:build linux

package process

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func hardenProcess() error {
	zeroCore := unix.Rlimit{}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &zeroCore); err != nil {
		return fmt.Errorf("disable core dumps: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("disable dumpable state: %w", err)
	}

	var coreLimit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &coreLimit); err != nil {
		return fmt.Errorf("read core dump limit: %w", err)
	}
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return fmt.Errorf("read dumpable state: %w", err)
	}
	if coreLimit.Cur != 0 || coreLimit.Max != 0 || dumpable != 0 {
		return fmt.Errorf(
			"process hardening state verification failed: "+
				"core_soft=%d core_hard=%d dumpable=%d",
			coreLimit.Cur,
			coreLimit.Max,
			dumpable,
		)
	}
	return nil
}
