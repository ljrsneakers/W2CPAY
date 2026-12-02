// Command finality-signed-control-verifier performs the isolated one-shot H1
// Stage 2b2a candidate verification. It cannot mutate payment or production state.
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

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitycontrol"
)

const verificationTimeout = 30 * time.Second

type options struct {
	bundle, stage2b1, trustStore, trustPin, buildPin string
	evidence                                         [8]string
}

func (value options) complete() bool {
	if value.bundle == "" || value.stage2b1 == "" || value.trustStore == "" || value.trustPin == "" || value.buildPin == "" {
		return false
	}
	for _, path := range value.evidence {
		if path == "" {
			return false
		}
	}
	return true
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
	flags := flag.NewFlagSet("finality-signed-control-verifier", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var opts options
	flags.StringVar(&opts.bundle, "bundle", "", "canonical Stage 1 bundle")
	flags.StringVar(&opts.stage2b1, "stage2b1-receipt", "", "canonical Stage 2b1 receipt")
	flags.StringVar(&opts.trustStore, "issuer-trust-store", "", "canonical issuer trust store")
	flags.StringVar(&opts.trustPin, "issuer-trust-store-sha256", "", "pinned trust store digest")
	flags.StringVar(&opts.buildPin, "verifier-build-sha256", "", "pinned verifier build digest")
	names := []string{"a-legal", "a-cloud", "a-subscription", "a-backend", "b-legal", "b-cloud", "b-subscription", "b-backend"}
	for index, name := range names {
		flags.StringVar(&opts.evidence[index], "evidence-"+name, "", "canonical signed evidence")
	}
	if !exactFlags(args, names) || flags.Parse(args) != nil || flags.NArg() != 0 || !opts.complete() {
		writeFailure(stderr, finalitycontrol.FailureCanonical)
		return finalitycontrol.FailureCanonical.ExitCode()
	}
	if !validSHA(opts.trustPin) || !validSHA(opts.buildPin) || stdout == nil || stderr == nil || deps.verify == nil || deps.timeout <= 0 {
		writeFailure(stderr, finalitycontrol.FailureInternal)
		return finalitycontrol.FailureInternal.ExitCode()
	}
	ctx, cancel := context.WithTimeout(context.Background(), deps.timeout)
	defer cancel()
	results := make(chan result, 1)
	go func() {
		output := result{}
		defer func() {
			if recover() != nil {
				output = result{err: &finalitycontrol.Failure{Class: finalitycontrol.FailureInternal}}
			}
			results <- output
		}()
		output.document, output.err = deps.verify(ctx, opts)
	}()
	var output result
	select {
	case output = <-results:
	case <-ctx.Done():
		writeFailure(stderr, finalitycontrol.FailureInternal)
		return finalitycontrol.FailureInternal.ExitCode()
	}
	if output.err != nil {
		class := finalitycontrol.ClassOf(output.err)
		writeFailure(stderr, class)
		return class.ExitCode()
	}
	line, err := canonicalReceiptLine(output.document)
	if err != nil {
		writeFailure(stderr, finalitycontrol.FailureInternal)
		return finalitycontrol.FailureInternal.ExitCode()
	}
	written, err := stdout.Write(line)
	if err != nil || written != len(line) {
		writeFailure(stderr, finalitycontrol.FailureInternal)
		return finalitycontrol.FailureInternal.ExitCode()
	}
	return 0
}

func verifyFiles(ctx context.Context, opts options) ([]byte, error) {
	bundle, err := readRegular(ctx, opts.bundle, 1<<20)
	if err != nil {
		return nil, &finalitycontrol.Failure{Class: finalitycontrol.FailureStage2B1}
	}
	defer wipe(bundle)
	stage2b1, err := readRegular(ctx, opts.stage2b1, 256<<10)
	if err != nil {
		return nil, &finalitycontrol.Failure{Class: finalitycontrol.FailureStage2B1}
	}
	defer wipe(stage2b1)
	store, err := readRegular(ctx, opts.trustStore, 256<<10)
	if err != nil {
		return nil, &finalitycontrol.Failure{Class: finalitycontrol.FailureTrust}
	}
	defer wipe(store)
	statements := make([][]byte, 8)
	for index, path := range opts.evidence {
		statements[index], err = readRegular(ctx, path, 256<<10)
		if err != nil {
			return nil, &finalitycontrol.Failure{Class: finalitycontrol.FailureCanonical}
		}
		defer wipe(statements[index])
	}
	verifier, err := finalitycontrol.NewVerifier(store, finalitycontrol.Config{PinnedTrustStoreSHA256: opts.trustPin, VerifierBuildSHA256: opts.buildPin})
	if err != nil {
		return nil, err
	}
	receipt, err := verifier.Verify(ctx, time.Now().UTC(), bundle, stage2b1, statements)
	if err != nil {
		return nil, err
	}
	return finalitycontrol.CanonicalReceiptV1(receipt)
}

func readRegular(ctx context.Context, path string, maximum int64) ([]byte, error) {
	if ctx == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("invalid input")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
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
	after, afterErr := file.Stat()
	current, currentErr := os.Lstat(path)
	if afterErr != nil || currentErr != nil || !os.SameFile(opened, after) || !os.SameFile(opened, current) || after.Size() != int64(len(raw)) || after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) {
		return nil, errors.New("input changed")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return raw, nil
}

func canonicalReceiptLine(document []byte) ([]byte, error) {
	if len(document) == 0 || !utf8.Valid(document) || !json.Valid(document) || bytes.ContainsAny(document, "\r\n\x00") {
		return nil, errors.New("invalid receipt")
	}
	var compact bytes.Buffer
	if json.Compact(&compact, document) != nil || !bytes.Equal(compact.Bytes(), document) {
		return nil, errors.New("noncanonical receipt")
	}
	if _, err := finalitycontrol.ParseCanonicalReceiptV1(document); err != nil {
		return nil, err
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(document, &members) != nil {
		return nil, errors.New("invalid receipt")
	}
	for _, forbidden := range []string{"status", "production_admitted", "control_independence_proven", "payment_authorized", "settlement_authorized"} {
		if _, exists := members[forbidden]; exists {
			return nil, errors.New("forbidden claim")
		}
	}
	return append(append([]byte{}, document...), '\n'), nil
}

func exactFlags(args, names []string) bool {
	required := map[string]int{"bundle": 0, "stage2b1-receipt": 0, "issuer-trust-store": 0, "issuer-trust-store-sha256": 0, "verifier-build-sha256": 0}
	for _, name := range names {
		required["evidence-"+name] = 0
	}
	for _, argument := range args {
		if !strings.HasPrefix(argument, "-") {
			continue
		}
		name := strings.TrimLeft(argument, "-")
		if at := strings.IndexByte(name, '='); at >= 0 {
			name = name[:at]
		}
		if _, exists := required[name]; exists {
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
func writeFailure(writer io.Writer, class finalitycontrol.FailureClass) {
	if writer == nil {
		return
	}
	raw, err := json.Marshal(struct {
		Class finalitycontrol.FailureClass `json:"class"`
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
