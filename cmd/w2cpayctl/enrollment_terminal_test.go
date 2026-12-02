package main

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const enrollmentTerminalTestSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

func TestMakeTOTPProvisioningURIUsesFixedProfile(t *testing.T) {
	value, err := makeTOTPProvisioningURI(
		initialAdminTOTPIssuer,
		"admin+security@example.com",
		enrollmentTerminalTestSecret,
	)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(value)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Scheme != "otpauth" ||
		parsed.Host != "totp" ||
		parsed.Path !=
			"/W2C Crypto Pay:admin+security@example.com" {
		t.Fatalf("unexpected provisioning URI identity: %#v", parsed)
	}
	query := parsed.Query()
	if query.Get("secret") != enrollmentTerminalTestSecret ||
		query.Get("issuer") != initialAdminTOTPIssuer ||
		query.Get("algorithm") != "SHA1" ||
		query.Get("digits") != "6" ||
		query.Get("period") != "30" {
		t.Fatalf("unexpected provisioning URI query: %#v", query)
	}
	if strings.Contains(value, "W2C Crypto Pay") {
		t.Fatal("provisioning label was not URL encoded")
	}
}

func TestMakeTOTPProvisioningURIRejectsUnsafeValues(t *testing.T) {
	testCases := []struct {
		name    string
		issuer  string
		account string
		secret  string
	}{
		{
			name:    "control in issuer",
			issuer:  "W2C\nPay",
			account: "admin@example.com",
			secret:  enrollmentTerminalTestSecret,
		},
		{
			name:    "empty account",
			issuer:  initialAdminTOTPIssuer,
			account: " ",
			secret:  enrollmentTerminalTestSecret,
		},
		{
			name:    "noncanonical secret",
			issuer:  initialAdminTOTPIssuer,
			account: "admin@example.com",
			secret:  strings.ToLower(enrollmentTerminalTestSecret),
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			if value, err := makeTOTPProvisioningURI(
				testCase.issuer,
				testCase.account,
				testCase.secret,
			); err == nil || value != "" {
				t.Fatalf("unsafe URI = %q, %v", value, err)
			}
		})
	}
}

func TestRenderTerminalQRCodeIsLocalAndBounded(t *testing.T) {
	provisioningURI, err := makeTOTPProvisioningURI(
		initialAdminTOTPIssuer,
		"admin@example.com",
		enrollmentTerminalTestSecret,
	)
	if err != nil {
		t.Fatal(err)
	}

	var output bytes.Buffer
	if err := renderTerminalQRCode(&output, provisioningURI, 120); err != nil {
		t.Fatal(err)
	}
	rendered := output.String()
	if !strings.HasPrefix(rendered, "\x1b[47;30m") ||
		!strings.HasSuffix(rendered, "\x1b[0m\n") ||
		!strings.ContainsAny(rendered, "█▀▄") {
		t.Fatalf("terminal QR rendering is malformed: %q", rendered)
	}
	if strings.Contains(rendered, provisioningURI) ||
		strings.Contains(rendered, enrollmentTerminalTestSecret) {
		t.Fatal("terminal QR renderer printed the raw provisioning payload")
	}
}

func TestRenderTerminalQRCodeRejectsNarrowOrBrokenWriter(t *testing.T) {
	if err := renderTerminalQRCode(
		&bytes.Buffer{},
		"otpauth://totp/W2C",
		1,
	); !errors.Is(err, errEnrollmentTerminalTooNarrow) {
		t.Fatalf("narrow terminal error = %v", err)
	}

	if err := renderTerminalQRCode(
		failingWriter{},
		"otpauth://totp/W2C",
		120,
	); err == nil {
		t.Fatal("broken terminal writer unexpectedly succeeded")
	}
}

func TestClearProvisioningSecretUsesScreenAndScrollbackErase(t *testing.T) {
	var output bytes.Buffer
	clearTerminalProvisioningSecret(&output)
	if output.String() != "\x1b[2J\x1b[3J\x1b[H" {
		t.Fatalf("clear sequence = %q", output.String())
	}
}

func TestReadHiddenTerminalLineHandlesEditingWithoutEcho(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	if _, err := writer.Write([]byte("ENROX\x7fLL\r")); err != nil {
		t.Fatal(err)
	}

	value, err := readHiddenTerminalLine(
		context.Background(),
		int32(reader.Fd()),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(value)
	if string(value) != "ENROLL" {
		t.Fatalf("hidden input = %q", value)
	}
}

func TestReadHiddenTerminalLineHonorsDeadlineAndControlC(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if value, err := readHiddenTerminalLine(
		ctx,
		int32(reader.Fd()),
	); !errors.Is(err, context.DeadlineExceeded) || value != nil {
		t.Fatalf("deadline result = %q, %v", value, err)
	}

	if _, err := writer.Write([]byte{0x03}); err != nil {
		t.Fatal(err)
	}
	if value, err := readHiddenTerminalLine(
		context.Background(),
		int32(reader.Fd()),
	); !errors.Is(err, context.Canceled) || value != nil {
		t.Fatalf("control-C result = %q, %v", value, err)
	}
}

func TestReadHiddenTerminalLineDrainsOversizedInput(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	if _, err := writer.Write(
		[]byte(strings.Repeat("A", maxHiddenInputBytes+1) + "\n"),
	); err != nil {
		t.Fatal(err)
	}

	if value, err := readHiddenTerminalLine(
		context.Background(),
		int32(reader.Fd()),
	); err == nil || value != nil {
		t.Fatalf("oversized result = %q, %v", value, err)
	}
}

func TestHardenEnrollmentProcessDisablesCoreDumping(t *testing.T) {
	if os.Getenv("W2CPAY_TEST_HARDEN_ENROLLMENT") == "1" {
		if err := hardenEnrollmentProcess(); err != nil {
			t.Fatal(err)
		}
		var limit unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_CORE, &limit); err != nil {
			t.Fatal(err)
		}
		dumpable, err := unix.PrctlRetInt(
			unix.PR_GET_DUMPABLE,
			0,
			0,
			0,
			0,
		)
		if err != nil {
			t.Fatal(err)
		}
		if limit.Cur != 0 || limit.Max != 0 || dumpable != 0 {
			t.Fatalf(
				"hardening state: core=%d/%d dumpable=%d",
				limit.Cur,
				limit.Max,
				dumpable,
			)
		}
		return
	}

	command := exec.Command(
		os.Args[0],
		"-test.run=^TestHardenEnrollmentProcessDisablesCoreDumping$",
	)
	command.Env = append(
		os.Environ(),
		"W2CPAY_TEST_HARDEN_ENROLLMENT=1",
	)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("hardening subprocess failed: %v\n%s", err, output)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("writer failed")
}
