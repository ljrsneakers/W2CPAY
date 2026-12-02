// Command finality-admission-verifier performs the isolated, offline Stage 1
// signature and structural verification candidate. It is deliberately
// one-shot, cannot close H1 or prove live independence, and has no database,
// queue, Docker, deployment, network, or money-path capability.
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
)

const (
	verificationTimeout = 10 * time.Second

	maxBundleBytes     int64 = 1 << 20
	maxSignatureBytes  int64 = 16 << 10
	maxTrustStoreBytes int64 = 1 << 20

	exitSuccess                         = 0
	exitInputOrCanonicalizationInvalid  = 10
	exitSignatureOrKeyInvalid           = 11
	exitTimeOrNonceInvalid              = 12
	exitDNSNetworkEvidenceUnverifiable  = 13
	exitIndependenceNotProven           = 14
	exitTrustedPolicyOrBuildInvalid     = 15
	exitInternalOrDependencyUnavailable = 16
)

type failureClass string

const (
	failureInput        failureClass = "INPUT_OR_CANONICALIZATION_INVALID"
	failureSignature    failureClass = "SIGNATURE_OR_KEY_INVALID"
	failureTimeNonce    failureClass = "TIME_OR_NONCE_INVALID"
	failureEvidence     failureClass = "DNS_NETWORK_OR_EVIDENCE_UNVERIFIABLE"
	failureIndependence failureClass = "INDEPENDENCE_NOT_PROVEN"
	failureTrustBuild   failureClass = "TRUSTED_POLICY_OR_BUILD_INVALID"
	failureUnavailable  failureClass = "INTERNAL_OR_DEPENDENCY_UNAVAILABLE"
)

type options struct {
	bundlePath             string
	signatureAPath         string
	signatureBPath         string
	trustStorePath         string
	pinnedTrustStoreSHA256 string
	verifierBuildSHA256    string
}

func (o options) complete() bool {
	return o.bundlePath != "" && o.signatureAPath != "" &&
		o.signatureBPath != "" &&
		o.trustStorePath != "" && o.pinnedTrustStoreSHA256 != "" &&
		o.verifierBuildSHA256 != ""
}

type operationResult struct {
	document []byte
	err      error
}

type dependencies struct {
	timeout time.Duration
	verify  func(context.Context, options) ([]byte, error)
}

type classifiedError struct {
	class failureClass
	err   error
}

func (e *classifiedError) Error() string {
	if e == nil || e.err == nil {
		return "finality admission verification failed"
	}
	return e.err.Error()
}

func (e *classifiedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

func main() {
	os.Exit(realMain(
		os.Args[1:],
		os.Stdout,
		os.Stderr,
		dependencies{timeout: verificationTimeout, verify: verifyFiles},
	))
}

func realMain(
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	deps dependencies,
) int {
	flags := flag.NewFlagSet("finality-admission-verifier", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var opts options
	flags.StringVar(&opts.bundlePath, "bundle", "", "canonical independence bundle file")
	flags.StringVar(&opts.signatureAPath, "signature-a", "", "canonical detached Reviewer A signature envelope")
	flags.StringVar(&opts.signatureBPath, "signature-b", "", "canonical detached Reviewer B signature envelope")
	flags.StringVar(&opts.trustStorePath, "trust-store", "", "canonical reviewer trust-store file")
	flags.StringVar(&opts.pinnedTrustStoreSHA256, "trust-store-sha256", "", "pinned reviewer trust-store SHA-256")
	flags.StringVar(&opts.verifierBuildSHA256, "verifier-build-sha256", "", "verifier build SHA-256")
	if !exactFlagSet(args) {
		writeFailure(stderr, failureInput)
		return exitInputOrCanonicalizationInvalid
	}
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !opts.complete() {
		writeFailure(stderr, failureInput)
		return exitInputOrCanonicalizationInvalid
	}
	if !validSHA256(opts.pinnedTrustStoreSHA256) ||
		!validSHA256(opts.verifierBuildSHA256) {
		writeFailure(stderr, failureTrustBuild)
		return exitTrustedPolicyOrBuildInvalid
	}
	if stdout == nil || stderr == nil || deps.verify == nil || deps.timeout <= 0 {
		writeFailure(stderr, failureUnavailable)
		return exitInternalOrDependencyUnavailable
	}

	ctx, cancel := context.WithTimeout(context.Background(), deps.timeout)
	defer cancel()
	results := make(chan operationResult, 1)
	go func() {
		result := operationResult{}
		defer func() {
			if recover() != nil {
				result = operationResult{
					err: classified(
						failureUnavailable,
						errors.New("verification panic recovered"),
					),
				}
			}
			results <- result
		}()
		result.document, result.err = deps.verify(ctx, opts)
	}()

	var result operationResult
	select {
	case result = <-results:
	case <-ctx.Done():
		// Prefer a result that completed concurrently with the deadline.
		select {
		case result = <-results:
		default:
			writeFailure(stderr, failureUnavailable)
			return exitInternalOrDependencyUnavailable
		}
	}
	if result.err != nil {
		class := classifyFailure(result.err)
		writeFailure(stderr, class)
		return exitForClass(class)
	}
	if ctx.Err() != nil {
		writeFailure(stderr, failureUnavailable)
		return exitInternalOrDependencyUnavailable
	}
	line, err := canonicalReceiptLine(result.document)
	if err != nil {
		writeFailure(stderr, failureUnavailable)
		return exitInternalOrDependencyUnavailable
	}
	written, err := stdout.Write(line)
	if err != nil || written != len(line) {
		writeFailure(stderr, failureUnavailable)
		return exitInternalOrDependencyUnavailable
	}
	return exitSuccess
}

func exactFlagSet(args []string) bool {
	required := map[string]int{
		"bundle":                0,
		"signature-a":           0,
		"signature-b":           0,
		"trust-store":           0,
		"trust-store-sha256":    0,
		"verifier-build-sha256": 0,
	}
	for _, argument := range args {
		name := ""
		switch {
		case strings.HasPrefix(argument, "--"):
			name = strings.TrimPrefix(argument, "--")
		case strings.HasPrefix(argument, "-"):
			name = strings.TrimPrefix(argument, "-")
		default:
			continue
		}
		if separator := strings.IndexByte(name, '='); separator >= 0 {
			name = name[:separator]
		}
		if _, known := required[name]; known {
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

func verifyFiles(ctx context.Context, opts options) ([]byte, error) {
	bundle, err := readRegularFile(ctx, opts.bundlePath, maxBundleBytes)
	if err != nil {
		return nil, classifyReadFailure(ctx, failureInput, err)
	}
	defer wipe(bundle)
	signatureA, err := readRegularFile(ctx, opts.signatureAPath, maxSignatureBytes)
	if err != nil {
		return nil, classifyReadFailure(ctx, failureInput, err)
	}
	defer wipe(signatureA)
	signatureB, err := readRegularFile(ctx, opts.signatureBPath, maxSignatureBytes)
	if err != nil {
		return nil, classifyReadFailure(ctx, failureInput, err)
	}
	defer wipe(signatureB)
	trustStore, err := readRegularFile(ctx, opts.trustStorePath, maxTrustStoreBytes)
	if err != nil {
		return nil, classifyReadFailure(ctx, failureTrustBuild, err)
	}
	defer wipe(trustStore)
	if err := ctx.Err(); err != nil {
		return nil, classified(failureUnavailable, err)
	}

	verifier, err := finalityadmission.NewVerifier(
		trustStore,
		finalityadmission.Config{
			PinnedTrustStoreSHA256: opts.pinnedTrustStoreSHA256,
			VerifierBuildSHA256:    opts.verifierBuildSHA256,
		},
	)
	if err != nil {
		return nil, classified(failureTrustBuild, err)
	}
	receipt, err := verifier.Verify(
		ctx,
		time.Now().UTC(),
		bundle,
		signatureA,
		signatureB,
	)
	if err != nil {
		return nil, err
	}
	document, err := finalityadmission.CanonicalReceiptV1(receipt)
	if err != nil {
		return nil, classified(failureUnavailable, err)
	}
	return document, nil
}

func readRegularFile(ctx context.Context, path string, maximum int64) ([]byte, error) {
	if ctx == nil || path == "" || !filepath.IsAbs(path) ||
		filepath.Clean(path) != path || maximum <= 0 {
		return nil, errors.New("invalid input file contract")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pathInfo, err := os.Lstat(path)
	if err != nil || !pathInfo.Mode().IsRegular() ||
		pathInfo.Mode()&os.ModeSymlink != 0 || pathInfo.Size() <= 0 ||
		pathInfo.Size() > maximum {
		return nil, errors.New("input file is unavailable or unsafe")
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("input file is unavailable")
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() ||
		!os.SameFile(pathInfo, openedInfo) {
		return nil, errors.New("input file identity changed")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > maximum {
		wipe(raw)
		return nil, errors.New("input file read failed")
	}
	afterInfo, err := file.Stat()
	currentInfo, pathErr := os.Lstat(path)
	if err != nil || pathErr != nil || !os.SameFile(openedInfo, afterInfo) ||
		!os.SameFile(openedInfo, currentInfo) ||
		afterInfo.Size() != int64(len(raw)) ||
		afterInfo.Size() != openedInfo.Size() ||
		!afterInfo.ModTime().Equal(openedInfo.ModTime()) {
		wipe(raw)
		return nil, errors.New("input file changed while reading")
	}
	if err := ctx.Err(); err != nil {
		wipe(raw)
		return nil, err
	}
	return raw, nil
}

func canonicalReceiptLine(document []byte) ([]byte, error) {
	if len(document) == 0 || !utf8.Valid(document) || !json.Valid(document) ||
		bytes.ContainsAny(document, "\r\n\x00") || document[0] != '{' ||
		document[len(document)-1] != '}' {
		return nil, errors.New("receipt is not one canonical JSON object")
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, document); err != nil ||
		!bytes.Equal(compact.Bytes(), document) {
		return nil, errors.New("receipt contains noncanonical whitespace")
	}
	var marker struct {
		Schema        string `json:"schema"`
		ReceiptSHA256 string `json:"receipt_sha256"`
	}
	if err := json.Unmarshal(document, &marker); err != nil ||
		marker.Schema != finalityadmission.ReceiptSchemaV1 ||
		!validSHA256(marker.ReceiptSHA256) {
		return nil, errors.New("receipt does not carry the Stage 1 success marker")
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(document, &members); err != nil {
		return nil, errors.New("receipt member validation failed")
	}
	for _, forbidden := range []string{
		"status",
		"live_binding_verified",
		"production_admitted",
	} {
		if _, present := members[forbidden]; present {
			return nil, errors.New("receipt contains a forbidden admission claim")
		}
	}
	line := make([]byte, 0, len(document)+1)
	line = append(line, document...)
	line = append(line, '\n')
	return line, nil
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

func classified(class failureClass, err error) error {
	return &classifiedError{class: class, err: err}
}

func classifyReadFailure(
	ctx context.Context,
	defaultClass failureClass,
	err error,
) error {
	if ctx != nil && ctx.Err() != nil {
		return classified(failureUnavailable, ctx.Err())
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return classified(failureUnavailable, err)
	}
	return classified(defaultClass, err)
}

func classifyFailure(err error) failureClass {
	var classifiedErr *classifiedError
	if errors.As(err, &classifiedErr) {
		return classifiedErr.class
	}
	switch finalityadmission.ClassOf(err).ExitCode() {
	case exitInputOrCanonicalizationInvalid:
		return failureInput
	case exitSignatureOrKeyInvalid:
		return failureSignature
	case exitTimeOrNonceInvalid:
		return failureTimeNonce
	case exitDNSNetworkEvidenceUnverifiable:
		return failureEvidence
	case exitIndependenceNotProven:
		return failureIndependence
	case exitTrustedPolicyOrBuildInvalid:
		return failureTrustBuild
	}
	return failureUnavailable
}

func exitForClass(class failureClass) int {
	switch class {
	case failureInput:
		return exitInputOrCanonicalizationInvalid
	case failureSignature:
		return exitSignatureOrKeyInvalid
	case failureTimeNonce:
		return exitTimeOrNonceInvalid
	case failureEvidence:
		return exitDNSNetworkEvidenceUnverifiable
	case failureIndependence:
		return exitIndependenceNotProven
	case failureTrustBuild:
		return exitTrustedPolicyOrBuildInvalid
	default:
		return exitInternalOrDependencyUnavailable
	}
}

func writeFailure(writer io.Writer, class failureClass) {
	if writer == nil {
		return
	}
	_, _ = io.WriteString(
		writer,
		`{"class":"`+string(class)+`","stage":"VERIFY_BUNDLE","status":"FAILED"}`+"\n",
	)
}

func wipe(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
