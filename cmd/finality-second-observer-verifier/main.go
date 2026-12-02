// Command finality-second-observer-verifier runs the isolated H1 Stage 2b1b
// RouteViews plus Routinator candidate. It cannot mutate production state.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitysecondobserver"
)

const verificationTimeout = 90 * time.Second

type options struct{ bundle, stage2b1, syncStatus, syncPin, buildPin, routinatorOrigin string }

func (value options) complete() bool {
	return value.bundle != "" && value.stage2b1 != "" && value.syncStatus != "" && value.syncPin != "" && value.buildPin != "" && value.routinatorOrigin != ""
}

type dependencies struct {
	timeout time.Duration
	verify  func(context.Context, options) ([]byte, error)
}
type result struct {
	document []byte
	err      error
}

func main() {
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr, dependencies{verificationTimeout, verifyFiles}))
}

func realMain(args []string, stdout, stderr io.Writer, deps dependencies) int {
	flags := flag.NewFlagSet("finality-second-observer-verifier", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var opts options
	flags.StringVar(&opts.bundle, "bundle", "", "canonical Stage 1 bundle")
	flags.StringVar(&opts.stage2b1, "stage2b1-receipt", "", "canonical Stage 2b1 receipt")
	flags.StringVar(&opts.syncStatus, "routinator-sync-status", "", "canonical pinned sync status")
	flags.StringVar(&opts.syncPin, "routinator-sync-status-sha256", "", "sync status SHA-256 pin")
	flags.StringVar(&opts.buildPin, "verifier-build-sha256", "", "verifier build SHA-256")
	flags.StringVar(&opts.routinatorOrigin, "routinator-origin", "", "pinned HTTPS Routinator origin")
	if !exactFlags(args) || flags.Parse(args) != nil || flags.NArg() != 0 || !opts.complete() {
		writeFailure(stderr, finalitysecondobserver.FailureStage2B1)
		return 50
	}
	if !validSHA(opts.syncPin) || !validSHA(opts.buildPin) || stdout == nil || stderr == nil || deps.verify == nil || deps.timeout <= 0 {
		writeFailure(stderr, finalitysecondobserver.FailureInternal)
		return 57
	}
	ctx, cancel := context.WithTimeout(context.Background(), deps.timeout)
	defer cancel()
	results := make(chan result, 1)
	go func() {
		output := result{}
		defer func() {
			if recover() != nil {
				output = result{err: &finalitysecondobserver.Failure{Class: finalitysecondobserver.FailureInternal}}
			}
			results <- output
		}()
		output.document, output.err = deps.verify(ctx, opts)
	}()
	var output result
	select {
	case output = <-results:
	case <-ctx.Done():
		writeFailure(stderr, finalitysecondobserver.FailureInternal)
		return 57
	}
	if output.err != nil {
		class := finalitysecondobserver.ClassOf(output.err)
		writeFailure(stderr, class)
		return class.ExitCode()
	}
	line, err := canonicalLine(output.document)
	if err != nil {
		writeFailure(stderr, finalitysecondobserver.FailureInternal)
		return 57
	}
	written, err := stdout.Write(line)
	if err != nil || written != len(line) {
		writeFailure(stderr, finalitysecondobserver.FailureInternal)
		return 57
	}
	return 0
}

func verifyFiles(ctx context.Context, opts options) ([]byte, error) {
	bundle, err := readRegular(ctx, opts.bundle, 1<<20)
	if err != nil {
		return nil, &finalitysecondobserver.Failure{Class: finalitysecondobserver.FailureStage2B1}
	}
	defer wipe(bundle)
	stage2b1, err := readRegular(ctx, opts.stage2b1, 256<<10)
	if err != nil {
		return nil, &finalitysecondobserver.Failure{Class: finalitysecondobserver.FailureStage2B1}
	}
	defer wipe(stage2b1)
	syncRaw, err := readRegular(ctx, opts.syncStatus, 32<<10)
	if err != nil {
		return nil, &finalitysecondobserver.Failure{Class: finalitysecondobserver.FailureTrustPin}
	}
	defer wipe(syncRaw)
	syncProvider, err := finalitysecondobserver.NewPinnedSyncStatusProvider(syncRaw, opts.syncPin)
	if err != nil {
		return nil, err
	}
	status, err := syncProvider.Status(ctx)
	if err != nil {
		return nil, err
	}
	config := finalitysecondobserver.Config{VerifierBuildSHA256: opts.buildPin, RoutinatorInstanceID: status.InstanceID, RoutinatorBuildSHA256: status.BuildSHA256, RoutinatorTALSetSHA256: status.TALSetSHA256, RoutinatorSPKISHA256: status.SPKISHA256}
	observer, err := finalitysecondobserver.NewHTTPObserver(config, finalitysecondobserver.HTTPObserverConfig{RoutinatorOrigin: opts.routinatorOrigin, RequestTimeout: 20 * time.Second}, syncProvider)
	if err != nil {
		return nil, err
	}
	verifier, err := finalitysecondobserver.NewVerifier(observer, config)
	if err != nil {
		return nil, err
	}
	receipt, err := verifier.Verify(ctx, time.Now().UTC(), bundle, stage2b1)
	if err != nil {
		return nil, err
	}
	return finalitysecondobserver.CanonicalReceiptV1(receipt)
}

func readRegular(ctx context.Context, path string, maximum int64) ([]byte, error) {
	if ctx == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("invalid input")
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() <= 0 || before.Size() > maximum {
		return nil, errors.New("unsafe input")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("unavailable input")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, errors.New("identity changed")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > maximum {
		return nil, errors.New("read failed")
	}
	after, _ := file.Stat()
	current, currentErr := os.Lstat(path)
	if currentErr != nil || !os.SameFile(opened, after) || !os.SameFile(opened, current) || after.Size() != int64(len(raw)) || !after.ModTime().Equal(opened.ModTime()) {
		return nil, errors.New("input changed")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return raw, nil
}
func canonicalLine(document []byte) ([]byte, error) {
	if len(document) == 0 || !utf8.Valid(document) || !json.Valid(document) || bytes.ContainsAny(document, "\r\n\x00") {
		return nil, errors.New("invalid receipt")
	}
	var compact bytes.Buffer
	if json.Compact(&compact, document) != nil || !bytes.Equal(compact.Bytes(), document) {
		return nil, errors.New("noncanonical receipt")
	}
	if _, err := finalitysecondobserver.ParseCanonicalReceiptV1(document); err != nil {
		return nil, err
	}
	var members map[string]json.RawMessage
	_ = json.Unmarshal(document, &members)
	for _, name := range []string{"status", "production_admitted", "payment_authorized", "settlement_authorized", "independence_proven"} {
		if _, exists := members[name]; exists {
			return nil, errors.New("forbidden claim")
		}
	}
	return append(append([]byte{}, document...), '\n'), nil
}
func exactFlags(args []string) bool {
	required := map[string]int{"bundle": 0, "stage2b1-receipt": 0, "routinator-sync-status": 0, "routinator-sync-status-sha256": 0, "verifier-build-sha256": 0, "routinator-origin": 0}
	for _, argument := range args {
		if !strings.HasPrefix(argument, "-") {
			continue
		}
		name := strings.TrimLeft(argument, "-")
		if at := strings.IndexByte(name, '='); at >= 0 {
			name = name[:at]
		}
		if _, ok := required[name]; ok {
			required[name]++
		}
	}
	for _, count := range required {
		if count != 1 {
			return false
		}
	}
	return true
}
func writeFailure(writer io.Writer, class finalitysecondobserver.FailureClass) {
	if writer == nil {
		return
	}
	raw, err := json.Marshal(struct {
		Class finalitysecondobserver.FailureClass `json:"class"`
	}{class})
	if err == nil && len(raw) <= 128 {
		_, _ = writer.Write(append(raw, '\n'))
	}
}
func validSHA(value string) bool {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 || value != strings.ToLower(value) {
		return false
	}
	var nonzero byte
	for _, item := range decoded {
		nonzero |= item
	}
	return nonzero != 0
}
func wipe(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
