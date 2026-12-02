//go:build linux

// Package finalityanchoroperatorclient executes the isolated floor operator
// without a shell after verifying its protected executable identity.
package finalityanchoroperatorclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

const maximumOutput = 256 << 10

type FailureClass string

const (
	FailureConfig    FailureClass = "ANCHOR_OPERATOR_CONFIG_INVALID"
	FailureIdentity  FailureClass = "ANCHOR_OPERATOR_IDENTITY_INVALID"
	FailureExecution FailureClass = "ANCHOR_OPERATOR_EXECUTION_FAILED"
	FailureOutput    FailureClass = "ANCHOR_OPERATOR_OUTPUT_INVALID"
)

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string { return "finality anchor operator failed: " + string(e.Class) }
func fail(c FailureClass) error  { return &Failure{Class: c} }
func ClassOf(err error) FailureClass {
	var value *Failure
	if errors.As(err, &value) && value != nil {
		return value.Class
	}
	return FailureExecution
}
func (c FailureClass) ExitCode() int {
	switch c {
	case FailureConfig:
		return 174
	case FailureIdentity:
		return 175
	case FailureOutput:
		return 176
	default:
		return 177
	}
}

type Config struct {
	Executable, SHA256 string
	UID                uint32
	Timeout            time.Duration
}
type Runner struct{ config Config }

func New(config Config) (*Runner, error) {
	if !validPath(config.Executable) || !validDigest(config.SHA256) || config.Timeout < time.Second || config.Timeout > 2*time.Minute {
		return nil, fail(FailureConfig)
	}
	r := &Runner{config: config}
	if err := r.verify(); err != nil {
		return nil, err
	}
	return r, nil
}
func (r *Runner) Run(ctx context.Context, args ...string) ([]byte, error) {
	if r == nil || ctx == nil {
		return nil, fail(FailureConfig)
	}
	for _, arg := range args {
		if arg == "" || bytes.IndexByte([]byte(arg), 0) >= 0 {
			return nil, fail(FailureConfig)
		}
	}
	if err := r.verify(); err != nil {
		return nil, err
	}
	callCtx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()
	command := exec.CommandContext(callCtx, r.config.Executable, args...)
	command.Dir = "/"
	command.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin"}
	stdout := &boundedBuffer{}
	stderr := &boundedBuffer{}
	command.Stdout = stdout
	command.Stderr = stderr
	err := command.Run()
	if callCtx.Err() != nil {
		return nil, fail(FailureExecution)
	}
	if stdout.overflow || stderr.overflow {
		return nil, fail(FailureOutput)
	}
	if err != nil {
		return nil, fail(FailureExecution)
	}
	if stdout.Len() == 0 {
		return nil, fail(FailureOutput)
	}
	if err = r.verify(); err != nil {
		return nil, err
	}
	return append([]byte(nil), stdout.Bytes()...), nil
}
func (r *Runner) verify() error {
	info, err := os.Lstat(r.config.Executable)
	if err != nil {
		return fail(FailureIdentity)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	mode := info.Mode()
	if !ok || !mode.IsRegular() || stat.Uid != r.config.UID || mode.Perm()&0o022 != 0 || mode.Perm()&0o100 == 0 {
		return fail(FailureIdentity)
	}
	file, err := os.Open(r.config.Executable)
	if err != nil {
		return fail(FailureIdentity)
	}
	defer file.Close()
	hash := sha256.New()
	read, err := io.Copy(hash, file)
	if err != nil || read != info.Size() {
		return fail(FailureIdentity)
	}
	actual := hex.EncodeToString(hash.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(r.config.SHA256)) != 1 {
		return fail(FailureIdentity)
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(info, after) {
		return fail(FailureIdentity)
	}
	return nil
}

type boundedBuffer struct {
	data     bytes.Buffer
	overflow bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	original := len(p)
	remaining := maximumOutput - b.data.Len()
	if remaining <= 0 {
		b.overflow = true
		return original, nil
	}
	if len(p) > remaining {
		b.overflow = true
		p = p[:remaining]
	}
	_, _ = b.data.Write(p)
	return original, nil
}
func (b *boundedBuffer) Len() int      { return b.data.Len() }
func (b *boundedBuffer) Bytes() []byte { return b.data.Bytes() }
func validPath(v string) bool          { return v != "" && filepath.IsAbs(v) && filepath.Clean(v) == v }
func validDigest(v string) bool {
	if len(v) != 64 {
		return false
	}
	for _, r := range v {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}
