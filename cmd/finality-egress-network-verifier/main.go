// Command finality-egress-network-verifier runs the isolated H1 Stage 2d2
// candidate. It cannot mutate production state.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityegressnetwork"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitynetwork"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitysecondobserver"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const verificationTimeout = 90 * time.Second

type options struct{ stage2c, stage2d1, manifest, manifestPin, syncStatus, syncPin, buildPin, routinatorOrigin string }

func (v options) complete() bool {
	return v.stage2c != "" && v.stage2d1 != "" && v.manifest != "" && v.manifestPin != "" && v.syncStatus != "" && v.syncPin != "" && v.buildPin != "" && v.routinatorOrigin != ""
}

type dependencies struct {
	timeout time.Duration
	verify  func(context.Context, options) ([]byte, error)
}

func main() {
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr, dependencies{verificationTimeout, verifyFiles}))
}
func realMain(args []string, stdout, stderr io.Writer, deps dependencies) int {
	flags := flag.NewFlagSet("finality-egress-network-verifier", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var opts options
	flags.StringVar(&opts.stage2c, "stage2c-receipt", "", "canonical Stage 2c receipt")
	flags.StringVar(&opts.stage2d1, "stage2d1-receipt", "", "canonical Stage 2d1 receipt")
	flags.StringVar(&opts.manifest, "observer-manifest", "", "canonical observer independence manifest")
	flags.StringVar(&opts.manifestPin, "observer-manifest-sha256", "", "observer manifest SHA-256 pin")
	flags.StringVar(&opts.syncStatus, "routinator-sync-status", "", "canonical Routinator sync status")
	flags.StringVar(&opts.syncPin, "routinator-sync-status-sha256", "", "sync status SHA-256 pin")
	flags.StringVar(&opts.buildPin, "verifier-build-sha256", "", "verifier build SHA-256")
	flags.StringVar(&opts.routinatorOrigin, "routinator-origin", "", "pinned HTTPS Routinator origin")
	if !exactFlags(args) || flags.Parse(args) != nil || flags.NArg() != 0 || !opts.complete() {
		writeFailure(stderr, finalityegressnetwork.FailurePredecessor)
		return 80
	}
	if !validSHA(opts.manifestPin) || !validSHA(opts.syncPin) || !validSHA(opts.buildPin) || stdout == nil || stderr == nil || deps.verify == nil || deps.timeout <= 0 {
		writeFailure(stderr, finalityegressnetwork.FailureInternal)
		return 90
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
				output = result{err: &finalityegressnetwork.Failure{Class: finalityegressnetwork.FailureInternal}}
			}
			results <- output
		}()
		output.document, output.err = deps.verify(ctx, opts)
	}()
	var output result
	select {
	case output = <-results:
	case <-ctx.Done():
		writeFailure(stderr, finalityegressnetwork.FailureInternal)
		return 90
	}
	if output.err != nil {
		class := finalityegressnetwork.ClassOf(output.err)
		writeFailure(stderr, class)
		return class.ExitCode()
	}
	line, err := canonicalLine(output.document)
	if err != nil {
		writeFailure(stderr, finalityegressnetwork.FailureInternal)
		return 90
	}
	written, err := stdout.Write(line)
	if err != nil || written != len(line) {
		writeFailure(stderr, finalityegressnetwork.FailureInternal)
		return 90
	}
	return 0
}
func verifyFiles(ctx context.Context, opts options) ([]byte, error) {
	stage2c, err := readRegular(ctx, opts.stage2c, 256<<10)
	if err != nil {
		return nil, &finalityegressnetwork.Failure{Class: finalityegressnetwork.FailurePredecessor}
	}
	defer wipe(stage2c)
	stage2d1, err := readRegular(ctx, opts.stage2d1, 256<<10)
	if err != nil {
		return nil, &finalityegressnetwork.Failure{Class: finalityegressnetwork.FailurePredecessor}
	}
	defer wipe(stage2d1)
	manifestRaw, err := readRegular(ctx, opts.manifest, 64<<10)
	if err != nil {
		return nil, &finalityegressnetwork.Failure{Class: finalityegressnetwork.FailureTrust}
	}
	defer wipe(manifestRaw)
	now := time.Now().UTC()
	manifest, err := finalityegressnetwork.NewPinnedObserverManifest(manifestRaw, opts.manifestPin, now)
	if err != nil || manifest.RIPEStat.HTTPSOrigin != "https://stat.ripe.net" || manifest.RouteViews.HTTPSOrigin != finalitysecondobserver.RouteViewsOriginV1 || manifest.Routinator.HTTPSOrigin != opts.routinatorOrigin || manifest.RDAPBootstrap.HTTPSOrigin != "https://data.iana.org" {
		return nil, &finalityegressnetwork.Failure{Class: finalityegressnetwork.FailureTrust}
	}
	syncRaw, err := readRegular(ctx, opts.syncStatus, 32<<10)
	if err != nil {
		return nil, &finalityegressnetwork.Failure{Class: finalityegressnetwork.FailureTrust}
	}
	defer wipe(syncRaw)
	syncProvider, err := finalitysecondobserver.NewPinnedSyncStatusProvider(syncRaw, opts.syncPin)
	if err != nil {
		return nil, &finalityegressnetwork.Failure{Class: finalityegressnetwork.FailureTrust}
	}
	status, err := syncProvider.Status(ctx)
	if err != nil {
		return nil, &finalityegressnetwork.Failure{Class: finalityegressnetwork.FailureTrust}
	}
	secondaryConfig := finalitysecondobserver.Config{VerifierBuildSHA256: opts.buildPin, RoutinatorInstanceID: status.InstanceID, RoutinatorBuildSHA256: status.BuildSHA256, RoutinatorTALSetSHA256: status.TALSetSHA256, RoutinatorSPKISHA256: status.SPKISHA256}
	secondary, err := finalitysecondobserver.NewHTTPObserver(secondaryConfig, finalitysecondobserver.HTTPObserverConfig{RoutinatorOrigin: opts.routinatorOrigin, RequestTimeout: 20 * time.Second}, syncProvider)
	if err != nil {
		return nil, &finalityegressnetwork.Failure{Class: finalityegressnetwork.FailureTrust}
	}
	observer, err := finalityegressnetwork.NewCompositeObserver(finalitynetwork.NewLiveObserver(), secondary, finalitynetwork.IANAIPv4BootstrapSHA256V1, finalitynetwork.IANAIPv6BootstrapSHA256V1)
	if err != nil {
		return nil, &finalityegressnetwork.Failure{Class: finalityegressnetwork.FailureInternal}
	}
	config := finalityegressnetwork.Config{VerifierBuildSHA256: opts.buildPin, ObserverManifest: manifest, ObserverManifestSHA256: opts.manifestPin, IANAIPv4BootstrapSHA256: finalitynetwork.IANAIPv4BootstrapSHA256V1, IANAIPv6BootstrapSHA256: finalitynetwork.IANAIPv6BootstrapSHA256V1, RoutinatorInstanceID: status.InstanceID, RoutinatorBuildSHA256: status.BuildSHA256, RoutinatorTALSetSHA256: status.TALSetSHA256, RoutinatorSPKISHA256: status.SPKISHA256}
	verifier, err := finalityegressnetwork.NewVerifier(observer, config)
	if err != nil {
		return nil, err
	}
	receipt, err := verifier.Verify(ctx, now, stage2c, stage2d1)
	if err != nil {
		return nil, err
	}
	return finalityegressnetwork.CanonicalReceiptV1(receipt)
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
	if _, err := finalityegressnetwork.ParseCanonicalReceiptV1(document); err != nil {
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
	required := map[string]int{"stage2c-receipt": 0, "stage2d1-receipt": 0, "observer-manifest": 0, "observer-manifest-sha256": 0, "routinator-sync-status": 0, "routinator-sync-status-sha256": 0, "verifier-build-sha256": 0, "routinator-origin": 0}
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
func writeFailure(writer io.Writer, class finalityegressnetwork.FailureClass) {
	if writer == nil {
		return
	}
	raw, err := json.Marshal(struct {
		Class finalityegressnetwork.FailureClass `json:"class"`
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
