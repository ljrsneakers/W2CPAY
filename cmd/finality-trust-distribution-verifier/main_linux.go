//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrust"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

const maxInput = 256 << 10

type cliFailure struct {
	class string
	exit  int
}

func (e *cliFailure) Error() string { return e.class }

func main() { os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr, time.Now)) }
func realMain(args []string, stdout, stderr io.Writer, clock func() time.Time) (exit int) {
	defer func() {
		if recover() != nil {
			exit = emit(stderr, "TRUST_BUNDLE_INTERNAL_UNAVAILABLE", 106)
		}
	}()
	if len(args) == 0 {
		return emit(stderr, "TRUST_BUNDLE_CANONICAL_INVALID", 101)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var raw []byte
	var err error
	switch args[0] {
	case "verify":
		raw, err = runVerify(ctx, args[1:], clock)
	case "advance":
		raw, err = runAdvance(ctx, args[1:])
	default:
		return emit(stderr, "TRUST_BUNDLE_CANONICAL_INVALID", 101)
	}
	if err != nil {
		return emitError(stderr, err)
	}
	written, writeErr := stdout.Write(append(raw, '\n'))
	if writeErr != nil || written != len(raw)+1 {
		return emit(stderr, "TRUST_BUNDLE_INTERNAL_UNAVAILABLE", 106)
	}
	return 0
}
func runVerify(ctx context.Context, args []string, clock func() time.Time) ([]byte, error) {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	rootPath := fs.String("root", "", "")
	rootPin := fs.String("root-sha256", "", "")
	bundlePath := fs.String("bundle", "", "")
	floorPath := fs.String("floor", "", "")
	uidText := fs.String("uid", "", "")
	if !exactFlags(args, []string{"root", "root-sha256", "bundle", "floor", "uid"}) || fs.Parse(args) != nil || fs.NArg() != 0 || !validDigest(*rootPin) {
		return nil, &cliFailure{"TRUST_BUNDLE_CANONICAL_INVALID", 101}
	}
	uid, err := parseUID(*uidText)
	if err != nil {
		return nil, err
	}
	rootRaw, err := readProtected(ctx, *rootPath, uid, maxInput)
	if err != nil {
		return nil, err
	}
	bundleRaw, err := readProtected(ctx, *bundlePath, uid, maxInput)
	if err != nil {
		return nil, err
	}
	store, err := finalitytrustfloor.Open(*floorPath, uid)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	state, err := store.Load(ctx)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(state.RootSHA256), []byte(*rootPin)) != 1 {
		return nil, &cliFailure{"TRUST_ROOT_INVALID", 100}
	}
	receipt, err := finalitytrust.Verify(rootRaw, *rootPin, bundleRaw, finalitytrust.FloorV1{MinimumSequence: state.MinimumSequence, CurrentBundleSHA256: state.CurrentBundleSHA256}, clock().UTC())
	if err != nil {
		return nil, err
	}
	return finalitytrust.CanonicalReceiptV1(receipt)
}
func runAdvance(ctx context.Context, args []string) ([]byte, error) {
	fs := flag.NewFlagSet("advance", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	floorPath := fs.String("floor", "", "")
	uidText := fs.String("uid", "", "")
	expectedPath := fs.String("expected-floor", "", "")
	expectedPin := fs.String("expected-floor-sha256", "", "")
	receiptPath := fs.String("receipt", "", "")
	if !exactFlags(args, []string{"floor", "uid", "expected-floor", "expected-floor-sha256", "receipt"}) || fs.Parse(args) != nil || fs.NArg() != 0 || !validDigest(*expectedPin) {
		return nil, &cliFailure{"TRUST_BUNDLE_CANONICAL_INVALID", 101}
	}
	uid, err := parseUID(*uidText)
	if err != nil {
		return nil, err
	}
	expectedRaw, err := readProtected(ctx, *expectedPath, uid, 16<<10)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(shaHex(expectedRaw)), []byte(*expectedPin)) != 1 {
		return nil, &cliFailure{"TRUST_FLOOR_STATE_INVALID", 108}
	}
	expected, err := finalitytrustfloor.ParseCanonicalStateV1(expectedRaw)
	if err != nil {
		return nil, err
	}
	receiptRaw, err := readProtected(ctx, *receiptPath, uid, maxInput)
	if err != nil {
		return nil, err
	}
	receipt, err := finalitytrust.ParseCanonicalReceiptV1(receiptRaw)
	if err != nil {
		return nil, err
	}
	store, err := finalitytrustfloor.Open(*floorPath, uid)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	next, err := store.Advance(ctx, expected, receipt)
	if err != nil {
		return nil, err
	}
	return finalitytrustfloor.CanonicalStateV1(next)
}
func parseUID(value string) (uint32, error) {
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil || uint32(parsed) != uint32(os.Geteuid()) {
		return 0, &cliFailure{"TRUST_FLOOR_PATH_INVALID", 107}
	}
	return uint32(parsed), nil
}
func exactFlags(args, required []string) bool {
	counts := map[string]int{}
	for _, name := range required {
		counts[name] = 0
	}
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		name := strings.TrimLeft(strings.SplitN(arg, "=", 2)[0], "-")
		if _, ok := counts[name]; !ok {
			return false
		}
		counts[name]++
	}
	for _, count := range counts {
		if count != 1 {
			return false
		}
	}
	return true
}
func validDigest(value string) bool {
	if len(value) != 64 || value == strings.Repeat("0", 64) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && strings.ToLower(value) == value
}
func readProtected(ctx context.Context, path string, uid uint32, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, &cliFailure{"TRUST_BUNDLE_INTERNAL_UNAVAILABLE", 106}
	}
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, &cliFailure{"TRUST_FLOOR_PATH_INVALID", 107}
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0o600 {
		return nil, &cliFailure{"TRUST_FLOOR_PATH_INVALID", 107}
	}
	stat, ok := before.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uid {
		return nil, &cliFailure{"TRUST_FLOOR_PATH_INVALID", 107}
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, &cliFailure{"TRUST_FLOOR_IO_UNAVAILABLE", 111}
	}
	raw, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	current, currentErr := file.Stat()
	closeErr := file.Close()
	after, afterErr := os.Lstat(path)
	if readErr != nil || closeErr != nil || currentErr != nil || afterErr != nil || len(raw) == 0 || int64(len(raw)) > limit || !os.SameFile(before, current) || !os.SameFile(current, after) {
		return nil, &cliFailure{"TRUST_FLOOR_IO_UNAVAILABLE", 111}
	}
	return raw, nil
}
func shaHex(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func emit(w io.Writer, class string, exit int) int {
	raw, _ := json.Marshal(map[string]string{"class": class})
	_, _ = fmt.Fprintln(w, string(raw))
	return exit
}
func emitError(w io.Writer, err error) int {
	if value, ok := err.(*cliFailure); ok {
		return emit(w, value.class, value.exit)
	}
	var trustFailure *finalitytrust.Failure
	if errors.As(err, &trustFailure) {
		switch trustFailure.Class {
		case finalitytrust.FailureRoot:
			return emit(w, string(finalitytrust.FailureRoot), 100)
		case finalitytrust.FailureCanonical:
			return emit(w, string(finalitytrust.FailureCanonical), 101)
		case finalitytrust.FailureSignature:
			return emit(w, string(finalitytrust.FailureSignature), 102)
		case finalitytrust.FailureTime:
			return emit(w, string(finalitytrust.FailureTime), 103)
		case finalitytrust.FailureRollback:
			return emit(w, string(finalitytrust.FailureRollback), 104)
		case finalitytrust.FailureBinding:
			return emit(w, string(finalitytrust.FailureBinding), 105)
		case finalitytrust.FailureInternal:
			return emit(w, string(finalitytrust.FailureInternal), 106)
		}
	}
	var floorFailure *finalitytrustfloor.Failure
	if errors.As(err, &floorFailure) {
		switch floorFailure.Class {
		case finalitytrustfloor.FailurePath:
			return emit(w, string(finalitytrustfloor.FailurePath), 107)
		case finalitytrustfloor.FailureState:
			return emit(w, string(finalitytrustfloor.FailureState), 108)
		case finalitytrustfloor.FailureConflict:
			return emit(w, string(finalitytrustfloor.FailureConflict), 109)
		case finalitytrustfloor.FailureRollback:
			return emit(w, string(finalitytrustfloor.FailureRollback), 110)
		case finalitytrustfloor.FailureIO:
			return emit(w, string(finalitytrustfloor.FailureIO), 111)
		}
	}
	return emit(w, string(finalitytrust.FailureInternal), 106)
}
