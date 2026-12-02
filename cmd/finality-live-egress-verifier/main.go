// Command finality-live-egress-verifier runs the isolated H1 Stage 2d1
// candidate. It cannot mutate production state.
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

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityegress"
)

const verificationTimeout = 30 * time.Second

type options struct {
	stage2c, trustStore, trustPin, buildPin        string
	evidenceA1, evidenceA2, evidenceB1, evidenceB2 string
}

func (v options) complete() bool {
	return v.stage2c != "" && v.trustStore != "" && v.trustPin != "" && v.buildPin != "" && v.evidenceA1 != "" && v.evidenceA2 != "" && v.evidenceB1 != "" && v.evidenceB2 != ""
}

type dependencies struct {
	timeout time.Duration
	verify  func(context.Context, options) ([]byte, error)
}

func main() {
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr, dependencies{verificationTimeout, verifyFiles}))
}

func realMain(args []string, stdout, stderr io.Writer, deps dependencies) int {
	flags := flag.NewFlagSet("finality-live-egress-verifier", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var opts options
	flags.StringVar(&opts.stage2c, "stage2c-receipt", "", "canonical Stage 2c receipt")
	flags.StringVar(&opts.trustStore, "trust-store", "", "canonical observer trust store")
	flags.StringVar(&opts.trustPin, "trust-store-sha256", "", "trust-store SHA-256 pin")
	flags.StringVar(&opts.buildPin, "verifier-build-sha256", "", "verifier build SHA-256")
	flags.StringVar(&opts.evidenceA1, "evidence-a1", "", "slot A observer 1 evidence")
	flags.StringVar(&opts.evidenceA2, "evidence-a2", "", "slot A observer 2 evidence")
	flags.StringVar(&opts.evidenceB1, "evidence-b1", "", "slot B observer 1 evidence")
	flags.StringVar(&opts.evidenceB2, "evidence-b2", "", "slot B observer 2 evidence")
	if !exactFlags(args) || flags.Parse(args) != nil || flags.NArg() != 0 || !opts.complete() {
		writeFailure(stderr, finalityegress.FailureStage2C)
		return 70
	}
	if !validSHA(opts.trustPin) || !validSHA(opts.buildPin) || stdout == nil || stderr == nil || deps.verify == nil || deps.timeout <= 0 {
		writeFailure(stderr, finalityegress.FailureInternal)
		return 77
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
				output = result{err: &finalityegress.Failure{Class: finalityegress.FailureInternal}}
			}
			results <- output
		}()
		output.document, output.err = deps.verify(ctx, opts)
	}()
	var output result
	select {
	case output = <-results:
	case <-ctx.Done():
		writeFailure(stderr, finalityegress.FailureInternal)
		return 77
	}
	if output.err != nil {
		class := finalityegress.ClassOf(output.err)
		writeFailure(stderr, class)
		return class.ExitCode()
	}
	line, err := canonicalLine(output.document)
	if err != nil {
		writeFailure(stderr, finalityegress.FailureInternal)
		return 77
	}
	written, err := stdout.Write(line)
	if err != nil || written != len(line) {
		writeFailure(stderr, finalityegress.FailureInternal)
		return 77
	}
	return 0
}

func verifyFiles(ctx context.Context, opts options) ([]byte, error) {
	paths := []string{opts.stage2c, opts.trustStore, opts.evidenceA1, opts.evidenceA2, opts.evidenceB1, opts.evidenceB2}
	documents := make([][]byte, len(paths))
	for index, path := range paths {
		raw, err := readRegular(ctx, path, 256<<10)
		if err != nil {
			class := finalityegress.FailureCanonical
			if index == 0 {
				class = finalityegress.FailureStage2C
			} else if index == 1 {
				class = finalityegress.FailureTrust
			}
			return nil, &finalityegress.Failure{Class: class}
		}
		documents[index] = raw
		defer wipe(raw)
	}
	verifier, err := finalityegress.NewVerifier(documents[1], finalityegress.Config{PinnedTrustStoreSHA256: opts.trustPin, VerifierBuildSHA256: opts.buildPin})
	if err != nil {
		return nil, err
	}
	statements := [2][2][]byte{{documents[2], documents[3]}, {documents[4], documents[5]}}
	receipt, err := verifier.Verify(ctx, time.Now().UTC(), documents[0], statements)
	if err != nil {
		return nil, err
	}
	return finalityegress.CanonicalReceiptV1(receipt)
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
		return nil, err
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
	if _, err := finalityegress.ParseCanonicalReceiptV1(document); err != nil {
		return nil, err
	}
	var members map[string]json.RawMessage
	_ = json.Unmarshal(document, &members)
	for _, name := range []string{"status", "verified", "production_admitted", "payment_authorized", "settlement_authorized", "finality_vote", "independence_proven"} {
		if _, exists := members[name]; exists {
			return nil, errors.New("forbidden claim")
		}
	}
	return append(append([]byte{}, document...), '\n'), nil
}
func exactFlags(args []string) bool {
	required := map[string]int{"stage2c-receipt": 0, "trust-store": 0, "trust-store-sha256": 0, "verifier-build-sha256": 0, "evidence-a1": 0, "evidence-a2": 0, "evidence-b1": 0, "evidence-b2": 0}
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
func writeFailure(writer io.Writer, class finalityegress.FailureClass) {
	if writer == nil {
		return
	}
	raw, err := json.Marshal(struct {
		Class finalityegress.FailureClass `json:"class"`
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
