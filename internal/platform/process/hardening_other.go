//go:build !linux

package process

import "errors"

func hardenProcess() error {
	return errors.New(
		"process hardening is not supported on this operating system",
	)
}
