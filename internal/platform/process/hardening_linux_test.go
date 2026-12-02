//go:build linux

package process

import (
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

const hardeningSubprocessEnvironment = "W2CPAY_TEST_PROCESS_HARDENING"

func TestHardenDisablesCoreDumpingAndDumpableState(t *testing.T) {
	if os.Getenv(hardeningSubprocessEnvironment) == "1" {
		if err := Harden(); err != nil {
			t.Fatal(err)
		}
		assertHardenedProcessState(t)
		return
	}

	command := exec.Command(
		os.Args[0],
		"-test.run=^TestHardenDisablesCoreDumpingAndDumpableState$",
	)
	command.Env = append(
		os.Environ(),
		hardeningSubprocessEnvironment+"=1",
	)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("hardening subprocess failed: %v\n%s", err, output)
	}
}

func TestHardenIsIdempotent(t *testing.T) {
	if os.Getenv(hardeningSubprocessEnvironment) == "2" {
		if err := Harden(); err != nil {
			t.Fatal(err)
		}
		if err := Harden(); err != nil {
			t.Fatal(err)
		}
		assertHardenedProcessState(t)
		return
	}

	command := exec.Command(
		os.Args[0],
		"-test.run=^TestHardenIsIdempotent$",
	)
	command.Env = append(
		os.Environ(),
		hardeningSubprocessEnvironment+"=2",
	)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("idempotence subprocess failed: %v\n%s", err, output)
	}
}

func assertHardenedProcessState(t *testing.T) {
	t.Helper()

	var coreLimit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &coreLimit); err != nil {
		t.Fatal(err)
	}
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if coreLimit.Cur != 0 || coreLimit.Max != 0 || dumpable != 0 {
		t.Fatalf(
			"hardening state: core=%d/%d dumpable=%d",
			coreLimit.Cur,
			coreLimit.Max,
			dumpable,
		)
	}
}
