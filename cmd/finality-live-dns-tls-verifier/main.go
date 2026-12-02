// Command finality-live-dns-tls-verifier performs the isolated one-shot H1
// Stage 2a candidate verification. It does not access the database, queues,
// payment state, Docker, deployment controls, or private wallet material.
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

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitylive"
)

const (
	verificationTimeout = 45 * time.Second
	maxBundleBytes      = int64(1 << 20)
	maxSignatureBytes   = int64(16 << 10)
	maxTrustStoreBytes  = int64(1 << 20)

	exitSuccess     = 0
	exitStage1      = 20
	exitDNSInvalid  = 21
	exitDNSMismatch = 22
	exitTLSInvalid  = 23
	exitCollision   = 24
	exitTime        = 25
	exitUnavailable = 26
)

type options struct {
	bundlePath        string
	signatureAPath    string
	signatureBPath    string
	trustStorePath    string
	trustStoreSHA256  string
	stage1BuildSHA256 string
	liveBuildSHA256   string
}

func (opts options) complete() bool {
	return opts.bundlePath != "" && opts.signatureAPath != "" &&
		opts.signatureBPath != "" && opts.trustStorePath != "" &&
		opts.trustStoreSHA256 != "" && opts.stage1BuildSHA256 != "" &&
		opts.liveBuildSHA256 != ""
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
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr, dependencies{
		timeout: verificationTimeout,
		verify:  verifyFiles,
	}))
}

func realMain(args []string, stdout, stderr io.Writer, deps dependencies) int {
	flags := flag.NewFlagSet("finality-live-dns-tls-verifier", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var opts options
	flags.StringVar(&opts.bundlePath, "bundle", "", "canonical Stage 1 bundle file")
	flags.StringVar(&opts.signatureAPath, "signature-a", "", "canonical Reviewer A envelope")
	flags.StringVar(&opts.signatureBPath, "signature-b", "", "canonical Reviewer B envelope")
	flags.StringVar(&opts.trustStorePath, "trust-store", "", "canonical Stage 1 trust store")
	flags.StringVar(&opts.trustStoreSHA256, "trust-store-sha256", "", "pinned trust-store SHA-256")
	flags.StringVar(&opts.stage1BuildSHA256, "stage1-verifier-build-sha256", "", "Stage 1 verifier build SHA-256")
	flags.StringVar(&opts.liveBuildSHA256, "live-verifier-build-sha256", "", "Stage 2a verifier build SHA-256")
	if !exactFlagSet(args) || flags.Parse(args) != nil || flags.NArg() != 0 || !opts.complete() {
		writeFailure(stderr, finalitylive.FailureStage1)
		return exitStage1
	}
	if !validSHA256(opts.trustStoreSHA256) || !validSHA256(opts.stage1BuildSHA256) ||
		!validSHA256(opts.liveBuildSHA256) || stdout == nil || stderr == nil ||
		deps.verify == nil || deps.timeout <= 0 {
		writeFailure(stderr, finalitylive.FailureUnavailable)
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
			writeFailure(stderr, finalitylive.FailureUnavailable)
			return exitUnavailable
		}
	}
	if result.err != nil {
		class := finalitylive.ClassOf(result.err)
		writeFailure(stderr, class)
		return exitForClass(class)
	}
	if ctx.Err() != nil {
		writeFailure(stderr, finalitylive.FailureUnavailable)
		return exitUnavailable
	}
	line, err := canonicalReceiptLine(result.document)
	if err != nil {
		writeFailure(stderr, finalitylive.FailureUnavailable)
		return exitUnavailable
	}
	written, err := stdout.Write(line)
	if err != nil || written != len(line) {
		writeFailure(stderr, finalitylive.FailureUnavailable)
		return exitUnavailable
	}
	return exitSuccess
}

func verifyFiles(ctx context.Context, opts options) ([]byte, error) {
	bundle, err := readRegularFile(ctx, opts.bundlePath, maxBundleBytes)
	if err != nil {
		return nil, &finalitylive.Failure{Class: finalitylive.FailureStage1, Reason: finalitylive.ReasonStage1Invalid}
	}
	defer wipe(bundle)
	signatureA, err := readRegularFile(ctx, opts.signatureAPath, maxSignatureBytes)
	if err != nil {
		return nil, &finalitylive.Failure{Class: finalitylive.FailureStage1, Reason: finalitylive.ReasonStage1Invalid}
	}
	defer wipe(signatureA)
	signatureB, err := readRegularFile(ctx, opts.signatureBPath, maxSignatureBytes)
	if err != nil {
		return nil, &finalitylive.Failure{Class: finalitylive.FailureStage1, Reason: finalitylive.ReasonStage1Invalid}
	}
	defer wipe(signatureB)
	trustStore, err := readRegularFile(ctx, opts.trustStorePath, maxTrustStoreBytes)
	if err != nil {
		return nil, &finalitylive.Failure{Class: finalitylive.FailureStage1, Reason: finalitylive.ReasonStage1Invalid}
	}
	defer wipe(trustStore)
	if ctx.Err() != nil {
		return nil, errors.New("verification unavailable")
	}
	stage1, err := finalityadmission.NewVerifier(trustStore, finalityadmission.Config{
		PinnedTrustStoreSHA256: opts.trustStoreSHA256,
		VerifierBuildSHA256:    opts.stage1BuildSHA256,
	})
	if err != nil {
		return nil, &finalitylive.Failure{Class: finalitylive.FailureStage1, Reason: finalitylive.ReasonStage1Invalid}
	}
	verifier, err := finalitylive.NewVerifier(stage1, finalitylive.Config{VerifierBuildSHA256: opts.liveBuildSHA256})
	if err != nil {
		return nil, err
	}
	receipt, err := verifier.Verify(ctx, time.Now().UTC(), bundle, signatureA, signatureB)
	if err != nil {
		return nil, err
	}
	document, err := finalitylive.CanonicalReceiptV1(receipt)
	if err != nil {
		return nil, errors.New("verification unavailable")
	}
	return document, nil
}

func readRegularFile(ctx context.Context, path string, maximum int64) ([]byte, error) {
	if ctx == nil || path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || maximum <= 0 {
		return nil, errors.New("invalid input file")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 ||
		before.Size() <= 0 || before.Size() > maximum {
		return nil, errors.New("unsafe input file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("unavailable input file")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		return nil, errors.New("input identity changed")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > maximum {
		wipe(raw)
		return nil, errors.New("input read failed")
	}
	after, afterErr := file.Stat()
	current, currentErr := os.Lstat(path)
	if afterErr != nil || currentErr != nil || !os.SameFile(opened, after) ||
		!os.SameFile(opened, current) || after.Size() != int64(len(raw)) ||
		after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) {
		wipe(raw)
		return nil, errors.New("input changed")
	}
	if err := ctx.Err(); err != nil {
		wipe(raw)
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
	var marker struct {
		Schema        string `json:"schema"`
		ReceiptSHA256 string `json:"receipt_sha256"`
	}
	if json.Unmarshal(document, &marker) != nil || marker.Schema != finalitylive.ReceiptSchemaV1 ||
		!validSHA256(marker.ReceiptSHA256) {
		return nil, errors.New("invalid receipt marker")
	}
	if _, err := finalitylive.ParseCanonicalReceiptV1(document); err != nil {
		return nil, errors.New("invalid receipt semantics")
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(document, &members) != nil {
		return nil, errors.New("invalid receipt members")
	}
	for _, forbidden := range []string{"status", "production_admitted", "payment_authorized", "live_provider_independence"} {
		if _, exists := members[forbidden]; exists {
			return nil, errors.New("forbidden receipt claim")
		}
	}
	return append(append([]byte(nil), document...), '\n'), nil
}

func exactFlagSet(args []string) bool {
	required := map[string]int{
		"bundle": 0, "signature-a": 0, "signature-b": 0, "trust-store": 0,
		"trust-store-sha256": 0, "stage1-verifier-build-sha256": 0,
		"live-verifier-build-sha256": 0,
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

func exitForClass(class finalitylive.FailureClass) int {
	switch class {
	case finalitylive.FailureStage1:
		return exitStage1
	case finalitylive.FailureDNSInvalid:
		return exitDNSInvalid
	case finalitylive.FailureDNSMismatch:
		return exitDNSMismatch
	case finalitylive.FailureTLSInvalid:
		return exitTLSInvalid
	case finalitylive.FailureCollision:
		return exitCollision
	case finalitylive.FailureTime:
		return exitTime
	default:
		return exitUnavailable
	}
}

func writeFailure(writer io.Writer, class finalitylive.FailureClass) {
	if writer == nil {
		return
	}
	payload, err := json.Marshal(struct {
		Class finalitylive.FailureClass `json:"class"`
	}{Class: class})
	if err != nil || len(payload) > 128 {
		return
	}
	_, _ = writer.Write(append(payload, '\n'))
}

func validSHA256(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return false
	}
	for _, octet := range decoded {
		if octet != 0 {
			return true
		}
	}
	return false
}

func wipe(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
