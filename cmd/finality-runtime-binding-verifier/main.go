// Command finality-runtime-binding-verifier runs the isolated H1 Stage 2c
// collector-runtime candidate. It cannot mutate production state.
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

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityruntime"
)

const verificationTimeout = 30 * time.Second

type options struct {
	bundle, stage2b1, stage2b1b, stage2b2a string
	trustStore, trustPin, buildPin         string
	evidenceA, evidenceB                   string
}

func (value options) complete() bool {
	return value.bundle != "" && value.stage2b1 != "" && value.stage2b1b != "" && value.stage2b2a != "" && value.trustStore != "" && value.trustPin != "" && value.buildPin != "" && value.evidenceA != "" && value.evidenceB != ""
}

type dependencies struct {
	timeout time.Duration
	verify  func(context.Context, options) ([]byte, error)
}

func main() {
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr, dependencies{verificationTimeout, verifyFiles}))
}

func realMain(args []string, stdout, stderr io.Writer, deps dependencies) int {
	flags := flag.NewFlagSet("finality-runtime-binding-verifier", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var opts options
	flags.StringVar(&opts.bundle, "bundle", "", "canonical Stage 1 bundle")
	flags.StringVar(&opts.stage2b1, "stage2b1-receipt", "", "canonical Stage 2b1 receipt")
	flags.StringVar(&opts.stage2b1b, "stage2b1b-receipt", "", "canonical Stage 2b1b receipt")
	flags.StringVar(&opts.stage2b2a, "stage2b2a-receipt", "", "canonical Stage 2b2a receipt")
	flags.StringVar(&opts.trustStore, "trust-store", "", "canonical runtime-attestor trust store")
	flags.StringVar(&opts.trustPin, "trust-store-sha256", "", "runtime-attestor trust-store SHA-256 pin")
	flags.StringVar(&opts.buildPin, "verifier-build-sha256", "", "verifier build SHA-256")
	flags.StringVar(&opts.evidenceA, "evidence-a", "", "canonical slot A runtime evidence")
	flags.StringVar(&opts.evidenceB, "evidence-b", "", "canonical slot B runtime evidence")
	if !exactFlags(args) || flags.Parse(args) != nil || flags.NArg() != 0 || !opts.complete() {
		writeFailure(stderr, finalityruntime.FailurePredecessor)
		return finalityruntime.FailurePredecessor.ExitCode()
	}
	if !validSHA(opts.trustPin) || !validSHA(opts.buildPin) || stdout == nil || stderr == nil || deps.verify == nil || deps.timeout <= 0 {
		writeFailure(stderr, finalityruntime.FailureInternal)
		return finalityruntime.FailureInternal.ExitCode()
	}
	ctx, cancel := context.WithTimeout(context.Background(), deps.timeout)
	defer cancel()
	type result struct {
		document []byte
		err      error
	}
	results := make(chan result, 1)
	go func() {
		output := result{}
		defer func() {
			if recover() != nil {
				output = result{err: &finalityruntime.Failure{Class: finalityruntime.FailureInternal}}
			}
			results <- output
		}()
		output.document, output.err = deps.verify(ctx, opts)
	}()
	var output result
	select {
	case output = <-results:
	case <-ctx.Done():
		writeFailure(stderr, finalityruntime.FailureInternal)
		return finalityruntime.FailureInternal.ExitCode()
	}
	if output.err != nil {
		class := finalityruntime.ClassOf(output.err)
		writeFailure(stderr, class)
		return class.ExitCode()
	}
	line, err := canonicalLine(output.document)
	if err != nil {
		writeFailure(stderr, finalityruntime.FailureInternal)
		return finalityruntime.FailureInternal.ExitCode()
	}
	written, err := stdout.Write(line)
	if err != nil || written != len(line) {
		writeFailure(stderr, finalityruntime.FailureInternal)
		return finalityruntime.FailureInternal.ExitCode()
	}
	return 0
}

func verifyFiles(ctx context.Context, opts options) ([]byte, error) {
	paths := []string{opts.bundle, opts.stage2b1, opts.stage2b1b, opts.stage2b2a, opts.trustStore, opts.evidenceA, opts.evidenceB}
	limits := []int64{1 << 20, 256 << 10, 256 << 10, 256 << 10, 256 << 10, 256 << 10, 256 << 10}
	documents := make([][]byte, len(paths))
	for index := range paths {
		raw, err := readRegular(ctx, paths[index], limits[index])
		if err != nil {
			class := finalityruntime.FailurePredecessor
			if index == 4 {
				class = finalityruntime.FailureTrust
			}
			if index > 4 {
				class = finalityruntime.FailureCanonical
			}
			return nil, &finalityruntime.Failure{Class: class}
		}
		documents[index] = raw
		defer wipe(raw)
	}
	verifier, err := finalityruntime.NewVerifier(documents[4], finalityruntime.Config{PinnedTrustStoreSHA256: opts.trustPin, VerifierBuildSHA256: opts.buildPin})
	if err != nil {
		return nil, err
	}
	receipt, err := verifier.Verify(ctx, time.Now().UTC(), documents[0], documents[1], documents[2], documents[3], [2][]byte{documents[5], documents[6]})
	if err != nil {
		return nil, err
	}
	return finalityruntime.CanonicalReceiptV1(receipt)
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
	if _, err := finalityruntime.ParseCanonicalReceiptV1(document); err != nil {
		return nil, err
	}
	var members map[string]json.RawMessage
	_ = json.Unmarshal(document, &members)
	for _, name := range []string{"status", "production_admitted", "payment_authorized", "settlement_authorized", "finality_vote", "independence_proven"} {
		if _, exists := members[name]; exists {
			return nil, errors.New("forbidden claim")
		}
	}
	return append(append([]byte{}, document...), '\n'), nil
}

func exactFlags(args []string) bool {
	required := map[string]int{"bundle": 0, "stage2b1-receipt": 0, "stage2b1b-receipt": 0, "stage2b2a-receipt": 0, "trust-store": 0, "trust-store-sha256": 0, "verifier-build-sha256": 0, "evidence-a": 0, "evidence-b": 0}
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

func writeFailure(writer io.Writer, class finalityruntime.FailureClass) {
	if writer == nil {
		return
	}
	raw, err := json.Marshal(struct {
		Class finalityruntime.FailureClass `json:"class"`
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
