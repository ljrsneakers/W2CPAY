package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
	"rsc.io/qr"
)

const (
	initialAdminTOTPIssuer = "W2C Crypto Pay"
	qrQuietZoneModules     = 4
	defaultTerminalWidth   = 80
	maxHiddenInputBytes    = 64
	terminalPollInterval   = 250 * time.Millisecond
)

var (
	errEnrollmentTerminalRequired = errors.New(
		"initial administrator TOTP enrollment requires a local interactive terminal",
	)
	errEnrollmentTerminalTooNarrow = errors.New(
		"terminal is too narrow to render the enrollment QR code",
	)
	errEnrollmentConfirmation = errors.New(
		"initial administrator TOTP enrollment was not confirmed",
	)
	errEnrollmentProcessHardening = errors.New(
		"initial administrator TOTP enrollment process hardening failed",
	)
)

type enrollmentTerminal struct {
	file      *os.File
	width     int
	closeOnce sync.Once
	closeErr  error
}

func openEnrollmentTerminal() (*enrollmentTerminal, error) {
	file, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errEnrollmentTerminalRequired
	}
	if !term.IsTerminal(int(file.Fd())) {
		_ = file.Close()
		return nil, errEnrollmentTerminalRequired
	}

	width, _, err := term.GetSize(int(file.Fd()))
	if err != nil || width < 1 {
		width = defaultTerminalWidth
	}
	return &enrollmentTerminal{file: file, width: width}, nil
}

func (terminal *enrollmentTerminal) Close() error {
	if terminal == nil || terminal.file == nil {
		return nil
	}
	terminal.closeOnce.Do(func() {
		terminal.closeErr = terminal.file.Close()
	})
	return terminal.closeErr
}

func (terminal *enrollmentTerminal) writef(
	format string,
	arguments ...any,
) error {
	if terminal == nil || terminal.file == nil {
		return errEnrollmentTerminalRequired
	}
	_, err := fmt.Fprintf(terminal.file, format, arguments...)
	return err
}

func (terminal *enrollmentTerminal) readHiddenLine(
	ctx context.Context,
	prompt string,
) (value []byte, returnErr error) {
	if ctx == nil || ctx.Err() != nil ||
		terminal == nil || terminal.file == nil ||
		!term.IsTerminal(int(terminal.file.Fd())) {
		return nil, errEnrollmentTerminalRequired
	}
	if _, err := io.WriteString(terminal.file, prompt); err != nil {
		return nil, errEnrollmentTerminalRequired
	}

	fileDescriptor := terminal.file.Fd()
	if fileDescriptor > math.MaxInt32 {
		return nil, errEnrollmentTerminalRequired
	}
	originalState, err := term.MakeRaw(int(fileDescriptor))
	if err != nil {
		return nil, errEnrollmentTerminalRequired
	}
	defer func() {
		restoreErr := term.Restore(int(fileDescriptor), originalState)
		_, newlineErr := io.WriteString(terminal.file, "\r\n")
		if restoreErr != nil || newlineErr != nil {
			wipe(value)
			value = nil
			returnErr = errEnrollmentTerminalRequired
		}
	}()
	return readHiddenTerminalLine(ctx, int32(fileDescriptor))
}

func hardenEnrollmentProcess() error {
	zeroCore := unix.Rlimit{}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &zeroCore); err != nil {
		return errEnrollmentProcessHardening
	}
	if err := unix.Prctl(
		unix.PR_SET_DUMPABLE,
		0,
		0,
		0,
		0,
	); err != nil {
		return errEnrollmentProcessHardening
	}
	return nil
}

func readHiddenTerminalLine(
	ctx context.Context,
	fileDescriptor int32,
) ([]byte, error) {
	value := make([]byte, 0, maxHiddenInputBytes)
	tooLong := false
	for {
		if ctx.Err() != nil {
			wipe(value)
			return nil, ctx.Err()
		}
		timeout := terminalPollInterval
		if deadline, ok := ctx.Deadline(); ok {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				wipe(value)
				return nil, context.DeadlineExceeded
			}
			if remaining < timeout {
				timeout = remaining
			}
		}
		timeoutMilliseconds := int(
			(timeout + time.Millisecond - 1) / time.Millisecond,
		)
		pollDescriptors := []unix.PollFd{{
			Fd:     fileDescriptor,
			Events: unix.POLLIN,
		}}
		ready, err := unix.Poll(pollDescriptors, timeoutMilliseconds)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			wipe(value)
			return nil, errEnrollmentTerminalRequired
		}
		if ready == 0 {
			continue
		}
		revents := pollDescriptors[0].Revents
		if revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			wipe(value)
			return nil, errEnrollmentTerminalRequired
		}

		var input [1]byte
		count, err := unix.Read(int(fileDescriptor), input[:])
		if err != nil {
			if errors.Is(err, unix.EINTR) ||
				errors.Is(err, unix.EAGAIN) {
				continue
			}
			wipe(value)
			return nil, errEnrollmentTerminalRequired
		}
		if count != 1 {
			wipe(value)
			return nil, errEnrollmentTerminalRequired
		}

		switch input[0] {
		case '\r', '\n':
			if tooLong {
				wipe(value)
				return nil, errors.New("terminal input is too long")
			}
			return value, nil
		case 0x03, 0x04:
			wipe(value)
			return nil, context.Canceled
		case '\b', 0x7f:
			if !tooLong && len(value) > 0 {
				value = value[:len(value)-1]
			}
		default:
			if input[0] < 0x20 {
				continue
			}
			if len(value) == maxHiddenInputBytes {
				tooLong = true
				continue
			}
			if !tooLong {
				value = append(value, input[0])
			}
		}
	}
}

func (terminal *enrollmentTerminal) confirmTarget(
	ctx context.Context,
	email string,
) error {
	if err := terminal.writef(
		"Initial administrator: %q\n"+
			"This one-time operation enables TOTP and revokes every existing "+
			"administrator session.\n",
		email,
	); err != nil {
		return errEnrollmentTerminalRequired
	}

	confirmation, err := terminal.readHiddenLine(
		ctx,
		"Type ENROLL to continue (input is hidden): ",
	)
	if err != nil {
		return err
	}
	defer wipe(confirmation)
	if string(confirmation) != "ENROLL" {
		return errEnrollmentConfirmation
	}
	return nil
}

func (terminal *enrollmentTerminal) showProvisioningSecret(
	email string,
	encodedSecret string,
) error {
	provisioningURI, err := makeTOTPProvisioningURI(
		initialAdminTOTPIssuer,
		email,
		encodedSecret,
	)
	if err != nil {
		return err
	}

	if err := terminal.writef(
		"\nThe QR code and manual key below are secrets. " +
			"Do not copy them into logs, tickets, or chat.\n\n",
	); err != nil {
		return errEnrollmentTerminalRequired
	}
	if err := renderTerminalQRCode(
		terminal.file,
		provisioningURI,
		terminal.width,
	); err != nil {
		return err
	}
	return terminal.writef(
		"\nManual key: %s\n"+
			"Profile: TOTP / SHA-1 / 6 digits / 30 seconds\n\n",
		encodedSecret,
	)
}

func (terminal *enrollmentTerminal) clearProvisioningSecret() {
	if terminal == nil || terminal.file == nil {
		return
	}
	clearTerminalProvisioningSecret(terminal.file)
}

func clearTerminalProvisioningSecret(writer io.Writer) {
	if writer == nil {
		return
	}
	// Clear both the visible screen and, on supporting terminals, scrollback.
	// This is best effort: operators must still treat terminal recording and
	// remote-session logging as capable of retaining the enrollment secret.
	_, _ = io.WriteString(writer, "\x1b[2J\x1b[3J\x1b[H")
}

func makeTOTPProvisioningURI(
	issuer string,
	account string,
	encodedSecret string,
) (string, error) {
	issuer = strings.TrimSpace(issuer)
	account = strings.TrimSpace(account)
	if issuer == "" || len(issuer) > 64 ||
		account == "" || len(account) > 254 ||
		hasControlCharacter(issuer) || hasControlCharacter(account) {
		return "", errors.New("invalid TOTP provisioning identity")
	}
	decoded, err := auth.DecodeTOTPSecret(encodedSecret)
	if err != nil {
		return "", errors.New("invalid TOTP provisioning secret")
	}
	wipe(decoded)

	query := url.Values{}
	query.Set("algorithm", "SHA1")
	query.Set("digits", "6")
	query.Set("issuer", issuer)
	query.Set("period", "30")
	query.Set("secret", encodedSecret)

	provisioning := url.URL{
		Scheme:   "otpauth",
		Host:     "totp",
		Path:     "/" + issuer + ":" + account,
		RawQuery: query.Encode(),
	}
	return provisioning.String(), nil
}

func renderTerminalQRCode(
	writer io.Writer,
	content string,
	terminalWidth int,
) error {
	if writer == nil || strings.TrimSpace(content) == "" {
		return errors.New("invalid terminal QR code input")
	}
	code, err := qr.Encode(content, qr.M)
	if err != nil {
		return errors.New("encode terminal QR code")
	}
	defer func() {
		wipe(code.Bitmap)
		code.Bitmap = nil
	}()

	renderedWidth := code.Size + 2*qrQuietZoneModules
	if terminalWidth < renderedWidth {
		return errEnrollmentTerminalTooNarrow
	}

	if _, err := io.WriteString(writer, "\x1b[47;30m"); err != nil {
		return errors.New("write terminal QR code")
	}
	for y := -qrQuietZoneModules; y < code.Size+qrQuietZoneModules; y += 2 {
		for x := -qrQuietZoneModules; x < code.Size+qrQuietZoneModules; x++ {
			top := code.Black(x, y)
			bottom := code.Black(x, y+1)
			glyph := " "
			switch {
			case top && bottom:
				glyph = "█"
			case top:
				glyph = "▀"
			case bottom:
				glyph = "▄"
			}
			if _, err := io.WriteString(writer, glyph); err != nil {
				_, _ = io.WriteString(writer, "\x1b[0m\n")
				return errors.New("write terminal QR code")
			}
		}
		if _, err := io.WriteString(writer, "\n"); err != nil {
			_, _ = io.WriteString(writer, "\x1b[0m\n")
			return errors.New("write terminal QR code")
		}
	}
	if _, err := io.WriteString(writer, "\x1b[0m\n"); err != nil {
		return errors.New("write terminal QR code")
	}
	return nil
}

func hasControlCharacter(value string) bool {
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return true
		}
	}
	return false
}
