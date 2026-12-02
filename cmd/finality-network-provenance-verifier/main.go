// Command finality-network-provenance-verifier performs the isolated one-shot
// H1 Stage 2b1 candidate verification. It has no database, payment, queue,
// deployment, Docker, or wallet-secret capability.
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

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitynetwork"
)

const (
	verificationTimeout = 5 * time.Minute
	maxBundleBytes      = int64(1 << 20)
	maxStage2ABytes     = int64(128 << 10)

	exitSuccess     = 0
	exitStage2A     = 30
	exitBGP         = 31
	exitRPKI        = 32
	exitRDAP        = 33
	exitMismatch    = 34
	exitCollision   = 35
	exitTime        = 36
	exitUnavailable = 37
)

type options struct {
	bundlePath       string
	stage2aPath      string
	buildSHA256      string
	ipv4BootstrapSHA string
	ipv6BootstrapSHA string
}

func (opts options) complete() bool {
	return opts.bundlePath != "" && opts.stage2aPath != "" && opts.buildSHA256 != "" &&
		opts.ipv4BootstrapSHA != "" && opts.ipv6BootstrapSHA != ""
}

type dependencies struct {
	timeout time.Duration
	verify  func(context.Context, options) ([]byte, error)
}

type operationResult struct {
	document []byte
	err      error
}

func main() {
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr, dependencies{verificationTimeout, verifyFiles}))
}

func realMain(args []string, stdout, stderr io.Writer, deps dependencies) int {
	flags := flag.NewFlagSet("finality-network-provenance-verifier", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var opts options
	flags.StringVar(&opts.bundlePath, "bundle", "", "canonical Stage 1 bundle file")
	flags.StringVar(&opts.stage2aPath, "stage2a-receipt", "", "canonical Stage 2a receipt file")
	flags.StringVar(&opts.buildSHA256, "verifier-build-sha256", "", "Stage 2b1 verifier build SHA-256")
	flags.StringVar(&opts.ipv4BootstrapSHA, "iana-ipv4-bootstrap-sha256", "", "pinned IANA IPv4 bootstrap SHA-256")
	flags.StringVar(&opts.ipv6BootstrapSHA, "iana-ipv6-bootstrap-sha256", "", "pinned IANA IPv6 bootstrap SHA-256")
	if !exactFlagSet(args) || flags.Parse(args) != nil || flags.NArg() != 0 || !opts.complete() {
		writeFailure(stderr, finalitynetwork.FailureStage2A)
		return exitStage2A
	}
	if !validSHA256(opts.buildSHA256) || opts.ipv4BootstrapSHA != finalitynetwork.IANAIPv4BootstrapSHA256V1 ||
		opts.ipv6BootstrapSHA != finalitynetwork.IANAIPv6BootstrapSHA256V1 || stdout == nil || stderr == nil ||
		deps.verify == nil || deps.timeout <= 0 {
		writeFailure(stderr, finalitynetwork.FailureUnavailable)
		return exitUnavailable
	}

	ctx, cancel := context.WithTimeout(context.Background(), deps.timeout)
	defer cancel()
	results := make(chan operationResult, 1)
	go func() {
		result := operationResult{}
		defer func() {
			if recover() != nil {
				result = operationResult{err: errors.New("verification unavailable")}
			}
			results <- result
		}()
		result.document, result.err = deps.verify(ctx, opts)
	}()
	var result operationResult
	select {
	case result = <-results:
	case <-ctx.Done():
		select {
		case result = <-results:
		default:
			writeFailure(stderr, finalitynetwork.FailureUnavailable)
			return exitUnavailable
		}
	}
	if result.err != nil {
		class := finalitynetwork.ClassOf(result.err)
		writeFailure(stderr, class)
		return exitForClass(class)
	}
	if ctx.Err() != nil {
		writeFailure(stderr, finalitynetwork.FailureUnavailable)
		return exitUnavailable
	}
	line, err := canonicalReceiptLine(result.document)
	if err != nil {
		writeFailure(stderr, finalitynetwork.FailureUnavailable)
		return exitUnavailable
	}
	written, err := stdout.Write(line)
	if err != nil || written != len(line) {
		writeFailure(stderr, finalitynetwork.FailureUnavailable)
		return exitUnavailable
	}
	return exitSuccess
}

func verifyFiles(ctx context.Context, opts options) ([]byte, error) {
	bundle, err := readRegularFile(ctx, opts.bundlePath, maxBundleBytes)
	if err != nil {
		return nil, &finalitynetwork.Failure{Class: finalitynetwork.FailureStage2A, Reason: finalitynetwork.ReasonInputInvalid}
	}
	defer wipe(bundle)
	stage2a, err := readRegularFile(ctx, opts.stage2aPath, maxStage2ABytes)
	if err != nil {
		return nil, &finalitynetwork.Failure{Class: finalitynetwork.FailureStage2A, Reason: finalitynetwork.ReasonInputInvalid}
	}
	defer wipe(stage2a)
	verifier, err := finalitynetwork.NewVerifier(finalitynetwork.Config{
		VerifierBuildSHA256:     opts.buildSHA256,
		IANAIPv4BootstrapSHA256: opts.ipv4BootstrapSHA,
		IANAIPv6BootstrapSHA256: opts.ipv6BootstrapSHA,
	})
	if err != nil {
		return nil, err
	}
	receipt, err := verifier.Verify(ctx, time.Now().UTC(), bundle, stage2a)
	if err != nil {
		return nil, err
	}
	return finalitynetwork.CanonicalReceiptV1(receipt)
}

func readRegularFile(ctx context.Context, path string, maximum int64) ([]byte, error) {
	if ctx == nil || path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || maximum <= 0 {
		return nil, errors.New("invalid input")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 ||
		before.Size() <= 0 || before.Size() > maximum {
		return nil, errors.New("unsafe input")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("unavailable input")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		return nil, errors.New("input identity changed")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > maximum {
		return nil, errors.New("input read failed")
	}
	after, afterErr := file.Stat()
	current, currentErr := os.Lstat(path)
	if afterErr != nil || currentErr != nil || !os.SameFile(opened, after) || !os.SameFile(opened, current) ||
		after.Size() != int64(len(raw)) || after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) {
		return nil, errors.New("input changed")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return raw, nil
}

func canonicalReceiptLine(document []byte) ([]byte, error) {
	if len(document) == 0 || !utf8.Valid(document) || !json.Valid(document) ||
		bytes.ContainsAny(document, "\r\n\x00") || document[0] != '{' || document[len(document)-1] != '}' {
		return nil, errors.New("invalid receipt")
	}
	var compact bytes.Buffer
	if json.Compact(&compact, document) != nil || !bytes.Equal(compact.Bytes(), document) {
		return nil, errors.New("noncanonical receipt")
	}
	if _, err := finalitynetwork.ParseCanonicalReceiptV1(document); err != nil {
		return nil, errors.New("invalid receipt semantics")
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(document, &members) != nil {
		return nil, errors.New("invalid receipt members")
	}
	for _, forbidden := range []string{"status", "production_admitted", "independence_proven", "payment_authorized"} {
		if _, exists := members[forbidden]; exists {
			return nil, errors.New("forbidden receipt claim")
		}
	}
	return append(append([]byte(nil), document...), '\n'), nil
}

func exactFlagSet(args []string) bool {
	required := map[string]int{
		"bundle": 0, "stage2a-receipt": 0, "verifier-build-sha256": 0,
		"iana-ipv4-bootstrap-sha256": 0, "iana-ipv6-bootstrap-sha256": 0,
	}
	for _, argument := range args {
		name := ""
		if strings.HasPrefix(argument, "--") {
			name = strings.TrimPrefix(argument, "--")
		} else if strings.HasPrefix(argument, "-") {
			name = strings.TrimPrefix(argument, "-")
		} else {
			continue
		}
		if separator := strings.IndexByte(name, '='); separator >= 0 {
			name = name[:separator]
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

func exitForClass(class finalitynetwork.FailureClass) int {
	switch class {
	case finalitynetwork.FailureStage2A:
		return exitStage2A
	case finalitynetwork.FailureBGP:
		return exitBGP
	case finalitynetwork.FailureRPKI:
		return exitRPKI
	case finalitynetwork.FailureRDAP:
		return exitRDAP
	case finalitynetwork.FailureMismatch:
		return exitMismatch
	case finalitynetwork.FailureCollision:
		return exitCollision
	case finalitynetwork.FailureTime:
		return exitTime
	default:
		return exitUnavailable
	}
}

func writeFailure(writer io.Writer, class finalitynetwork.FailureClass) {
	if writer == nil {
		return
	}
	payload, err := json.Marshal(struct {
		Class finalitynetwork.FailureClass `json:"class"`
	}{class})
	if err == nil && len(payload) <= 128 {
		_, _ = writer.Write(append(payload, '\n'))
	}
}

func validSHA256(value string) bool {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 || value != strings.ToLower(value) {
		return false
	}
	var combined byte
	for _, item := range decoded {
		combined |= item
	}
	return combined != 0
}

func wipe(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
