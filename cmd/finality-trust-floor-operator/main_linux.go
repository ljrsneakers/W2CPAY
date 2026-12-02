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
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrust"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrecovery"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrevocation"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrotation"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const maximumInput = 256 << 10

type cliFailure struct {
	class string
	exit  int
}

func (e *cliFailure) Error() string { return e.class }

type dependencies struct{ clock func() time.Time }
type operatorPolicyV1 struct {
	Schema              string `json:"schema"`
	TrustStorePath      string `json:"trust_store_path"`
	TrustStoreSHA256    string `json:"trust_store_sha256"`
	VerifierBuildSHA256 string `json:"verifier_build_sha256"`
}
type authenticatedCommitOutputV1 struct {
	Schema         string                     `json:"schema"`
	State          finalitytrustfloor.StateV4 `json:"state"`
	HandoffReceipt finalityhandoff.ReceiptV1  `json:"handoff_receipt"`
}
type operatorPolicyV2 struct {
	Schema                  string `json:"schema"`
	HandoffTrustStorePath   string `json:"handoff_trust_store_path"`
	HandoffTrustStoreSHA256 string `json:"handoff_trust_store_sha256"`
	VerifierBuildSHA256     string `json:"verifier_build_sha256"`
	AnchorTrustStorePath    string `json:"anchor_trust_store_path"`
	AnchorTrustStoreSHA256  string `json:"anchor_trust_store_sha256"`
}
type anchoredCommitOutputV1 struct {
	Schema         string                     `json:"schema"`
	State          finalitytrustfloor.StateV5 `json:"state"`
	HandoffReceipt finalityhandoff.ReceiptV1  `json:"handoff_receipt"`
}

func main() { os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr, dependencies{time.Now})) }
func realMain(args []string, stdout, stderr io.Writer, deps dependencies) (exit int) {
	defer func() {
		if recover() != nil {
			exit = emit(stderr, string(finalitytrustfloor.FailureIO), 111)
		}
	}()
	if len(args) == 0 {
		return emit(stderr, string(finalitytrustfloor.FailureState), 108)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var raw []byte
	var err error
	switch args[0] {
	case "snapshot":
		raw, err = runSnapshot(ctx, args[1:])
	case "snapshot-v4":
		raw, err = runSnapshotV4(ctx, args[1:])
	case "snapshot-v5":
		raw, err = runSnapshotV5(ctx, args[1:])
	case "commit-bundle", "commit-rotation", "commit-revocation", "commit-recovery":
		raw, err = runCommit(ctx, args[0], args[1:], deps.clock)
	case "commit-v4-bundle", "commit-v4-rotation", "commit-v4-revocation", "commit-v4-recovery":
		raw, err = runAuthenticatedCommit(ctx, args[0], args[1:])
	case "commit-v5-bundle", "commit-v5-rotation", "commit-v5-revocation", "commit-v5-recovery":
		raw, err = runAnchoredCommit(ctx, args[0], args[1:])
	case "commit-v5-bundle-or-recover", "commit-v5-rotation-or-recover", "commit-v5-revocation-or-recover", "commit-v5-recovery-or-recover":
		raw, err = runAnchoredCommitOrRecover(ctx, args[0], args[1:])
	case "finalize-v5":
		raw, err = runAnchorFinalize(ctx, args[1:])
	case "finalize-v5-or-recover":
		raw, err = runAnchorFinalizeOrRecover(ctx, args[1:])
	default:
		return emit(stderr, string(finalitytrustfloor.FailureState), 108)
	}
	if err != nil {
		return emitError(stderr, err)
	}
	written, writeErr := stdout.Write(append(raw, '\n'))
	if writeErr != nil || written != len(raw)+1 {
		return emit(stderr, string(finalitytrustfloor.FailureIO), 111)
	}
	return 0
}
func runSnapshot(ctx context.Context, args []string) ([]byte, error) {
	fs := flag.NewFlagSet("snapshot", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	floorPath := fs.String("floor", "", "")
	uidText := fs.String("uid", "", "")
	if !exactFlags(args, []string{"floor", "uid"}) || fs.Parse(args) != nil || fs.NArg() != 0 {
		return nil, &cliFailure{string(finalitytrustfloor.FailureState), 108}
	}
	uid, err := parseUID(*uidText)
	if err != nil {
		return nil, err
	}
	store, err := finalitytrustfloor.Open(*floorPath, uid)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	state, err := store.LoadV3(ctx)
	if err != nil {
		return nil, err
	}
	return finalitytrustfloor.CanonicalStateV3(state)
}
func runSnapshotV4(ctx context.Context, args []string) ([]byte, error) {
	fs := flag.NewFlagSet("snapshot-v4", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	floorPath := fs.String("floor", "", "")
	uidText := fs.String("uid", "", "")
	if !exactFlags(args, []string{"floor", "uid"}) || fs.Parse(args) != nil || fs.NArg() != 0 {
		return nil, &cliFailure{string(finalitytrustfloor.FailureState), 108}
	}
	uid, err := parseUID(*uidText)
	if err != nil {
		return nil, err
	}
	store, err := finalitytrustfloor.Open(*floorPath, uid)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	state, err := store.LoadV4(ctx)
	if err != nil {
		return nil, err
	}
	return finalitytrustfloor.CanonicalStateV4(state)
}
func runAuthenticatedCommit(ctx context.Context, mode string, args []string) ([]byte, error) {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	floorPath := fs.String("floor", "", "")
	uidText := fs.String("uid", "", "")
	expectedPath := fs.String("expected-floor", "", "")
	receiptPath := fs.String("receipt", "", "")
	policyPath := fs.String("policy", "", "")
	challengePath := fs.String("challenge", "", "")
	attestationPath := fs.String("attestation", "", "")
	if !exactFlags(args, []string{"floor", "uid", "expected-floor", "receipt", "policy", "challenge", "attestation"}) || fs.Parse(args) != nil || fs.NArg() != 0 {
		return nil, &cliFailure{string(finalitytrustfloor.FailureState), 108}
	}
	uid, err := parseUID(*uidText)
	if err != nil {
		return nil, err
	}
	expectedRaw, err := readProtected(ctx, *expectedPath, uid, 128<<10)
	if err != nil {
		return nil, err
	}
	expected, err := finalitytrustfloor.ParseCanonicalStateV4(expectedRaw)
	if err != nil {
		return nil, err
	}
	policyRaw, err := readProtected(ctx, *policyPath, uid, 16<<10)
	if err != nil {
		return nil, err
	}
	policy, err := parseOperatorPolicy(policyRaw)
	if err != nil {
		return nil, err
	}
	trustRaw, err := readProtected(ctx, policy.TrustStorePath, uid, maximumInput)
	if err != nil {
		return nil, err
	}
	receiptRaw, err := readProtected(ctx, *receiptPath, uid, maximumInput)
	if err != nil {
		return nil, err
	}
	challengeRaw, err := readProtected(ctx, *challengePath, uid, maximumInput)
	if err != nil {
		return nil, err
	}
	attestationRaw, err := readProtected(ctx, *attestationPath, uid, maximumInput)
	if err != nil {
		return nil, err
	}
	store, err := finalitytrustfloor.Open(*floorPath, uid)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	operation := "commit-" + strings.TrimPrefix(mode, "commit-v4-")
	next, handoff, err := store.CommitAuthenticatedV4(ctx, expected, trustRaw, policy.TrustStoreSHA256, challengeRaw, attestationRaw, receiptRaw, operation, policy.VerifierBuildSHA256)
	if err != nil {
		return nil, err
	}
	return json.Marshal(authenticatedCommitOutputV1{Schema: "w2cpay.finality-floor-operator-authenticated-output.v1", State: next, HandoffReceipt: handoff})
}
func parseOperatorPolicy(raw []byte) (operatorPolicyV1, error) {
	var value operatorPolicyV1
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if len(raw) == 0 || len(raw) > 16<<10 || decoder.Decode(&value) != nil {
		return value, &cliFailure{string(finalitytrustfloor.FailureState), 108}
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return value, &cliFailure{string(finalitytrustfloor.FailureState), 108}
	}
	canonical, err := json.Marshal(value)
	if err != nil || subtle.ConstantTimeCompare(canonical, raw) != 1 || value.Schema != "w2cpay.finality-floor-operator-policy.v1" || !validDigest(value.TrustStoreSHA256) || !validDigest(value.VerifierBuildSHA256) || !filepath.IsAbs(value.TrustStorePath) || filepath.Clean(value.TrustStorePath) != value.TrustStorePath {
		return value, &cliFailure{string(finalitytrustfloor.FailureState), 108}
	}
	return value, nil
}
func runSnapshotV5(ctx context.Context, args []string) ([]byte, error) {
	fs := flag.NewFlagSet("snapshot-v5", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	floorPath := fs.String("floor", "", "")
	uidText := fs.String("uid", "", "")
	if !exactFlags(args, []string{"floor", "uid"}) || fs.Parse(args) != nil || fs.NArg() != 0 {
		return nil, &cliFailure{string(finalitytrustfloor.FailureState), 108}
	}
	uid, err := parseUID(*uidText)
	if err != nil {
		return nil, err
	}
	store, err := finalitytrustfloor.Open(*floorPath, uid)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	state, err := store.LoadV5(ctx)
	if err != nil {
		return nil, err
	}
	return finalitytrustfloor.CanonicalStateV5(state)
}
func runAnchoredCommit(ctx context.Context, mode string, args []string) ([]byte, error) {
	return runAnchoredCommitMode(ctx, mode, args, false)
}
func runAnchoredCommitOrRecover(ctx context.Context, mode string, args []string) ([]byte, error) {
	return runAnchoredCommitMode(ctx, mode, args, true)
}
func runAnchoredCommitMode(ctx context.Context, mode string, args []string, recover bool) ([]byte, error) {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	floorPath := fs.String("floor", "", "")
	uidText := fs.String("uid", "", "")
	expectedPath := fs.String("expected-floor", "", "")
	receiptPath := fs.String("receipt", "", "")
	policyPath := fs.String("policy", "", "")
	challengePath := fs.String("challenge", "", "")
	attestationPath := fs.String("attestation", "", "")
	checkpointPath := fs.String("current-checkpoint", "", "")
	preparePath := fs.String("prepare", "", "")
	required := []string{"floor", "uid", "expected-floor", "receipt", "policy", "challenge", "attestation", "current-checkpoint", "prepare"}
	expectedHandoffPath := fs.String("expected-handoff-receipt", "", "")
	if recover {
		required = append(required, "expected-handoff-receipt")
	}
	if !exactFlags(args, required) || fs.Parse(args) != nil || fs.NArg() != 0 {
		return nil, &cliFailure{string(finalitytrustfloor.FailureState), 108}
	}
	uid, err := parseUID(*uidText)
	if err != nil {
		return nil, err
	}
	expectedRaw, err := readProtected(ctx, *expectedPath, uid, 128<<10)
	if err != nil {
		return nil, err
	}
	expected, err := finalitytrustfloor.ParseCanonicalStateV5(expectedRaw)
	if err != nil {
		return nil, err
	}
	policyRaw, err := readProtected(ctx, *policyPath, uid, 16<<10)
	if err != nil {
		return nil, err
	}
	policy, err := parseOperatorPolicyV2(policyRaw)
	if err != nil {
		return nil, err
	}
	handoffTrust, err := readProtected(ctx, policy.HandoffTrustStorePath, uid, maximumInput)
	if err != nil {
		return nil, err
	}
	anchorTrust, err := readProtected(ctx, policy.AnchorTrustStorePath, uid, maximumInput)
	if err != nil {
		return nil, err
	}
	receiptRaw, err := readProtected(ctx, *receiptPath, uid, maximumInput)
	if err != nil {
		return nil, err
	}
	challengeRaw, err := readProtected(ctx, *challengePath, uid, maximumInput)
	if err != nil {
		return nil, err
	}
	attestationRaw, err := readProtected(ctx, *attestationPath, uid, maximumInput)
	if err != nil {
		return nil, err
	}
	checkpointRaw, err := readProtected(ctx, *checkpointPath, uid, maximumInput)
	if err != nil {
		return nil, err
	}
	prepareRaw, err := readProtected(ctx, *preparePath, uid, maximumInput)
	if err != nil {
		return nil, err
	}
	var expectedHandoffRaw []byte
	if recover {
		expectedHandoffRaw, err = readProtected(ctx, *expectedHandoffPath, uid, maximumInput)
		if err != nil {
			return nil, err
		}
		if _, err = finalityhandoff.ParseCanonicalReceiptV1(expectedHandoffRaw); err != nil {
			return nil, err
		}
	}
	store, err := finalitytrustfloor.Open(*floorPath, uid)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	operationMode := strings.TrimSuffix(mode, "-or-recover")
	operation := "commit-" + strings.TrimPrefix(operationMode, "commit-v5-")
	var next finalitytrustfloor.StateV5
	var handoff finalityhandoff.ReceiptV1
	if recover {
		next, handoff, err = store.CommitAnchoredV5OrRecover(ctx, expected, expectedHandoffRaw, anchorTrust, policy.AnchorTrustStoreSHA256, checkpointRaw, prepareRaw, handoffTrust, policy.HandoffTrustStoreSHA256, challengeRaw, attestationRaw, receiptRaw, operation, policy.VerifierBuildSHA256)
	} else {
		next, handoff, err = store.CommitAnchoredV5(ctx, expected, anchorTrust, policy.AnchorTrustStoreSHA256, checkpointRaw, prepareRaw, handoffTrust, policy.HandoffTrustStoreSHA256, challengeRaw, attestationRaw, receiptRaw, operation, policy.VerifierBuildSHA256)
	}
	if err != nil {
		return nil, err
	}
	return json.Marshal(anchoredCommitOutputV1{Schema: "w2cpay.finality-floor-operator-anchored-output.v1", State: next, HandoffReceipt: handoff})
}
func runAnchorFinalize(ctx context.Context, args []string) ([]byte, error) {
	return runAnchorFinalizeMode(ctx, "finalize-v5", args, false)
}
func runAnchorFinalizeOrRecover(ctx context.Context, args []string) ([]byte, error) {
	return runAnchorFinalizeMode(ctx, "finalize-v5-or-recover", args, true)
}
func runAnchorFinalizeMode(ctx context.Context, mode string, args []string, recover bool) ([]byte, error) {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	floorPath := fs.String("floor", "", "")
	uidText := fs.String("uid", "", "")
	expectedPath := fs.String("expected-floor", "", "")
	policyPath := fs.String("policy", "", "")
	previousPath := fs.String("previous-checkpoint", "", "")
	preparePath := fs.String("prepare", "", "")
	nextPath := fs.String("next-checkpoint", "", "")
	if !exactFlags(args, []string{"floor", "uid", "expected-floor", "policy", "previous-checkpoint", "prepare", "next-checkpoint"}) || fs.Parse(args) != nil || fs.NArg() != 0 {
		return nil, &cliFailure{string(finalitytrustfloor.FailureState), 108}
	}
	uid, err := parseUID(*uidText)
	if err != nil {
		return nil, err
	}
	expectedRaw, err := readProtected(ctx, *expectedPath, uid, 128<<10)
	if err != nil {
		return nil, err
	}
	expected, err := finalitytrustfloor.ParseCanonicalStateV5(expectedRaw)
	if err != nil {
		return nil, err
	}
	policyRaw, err := readProtected(ctx, *policyPath, uid, 16<<10)
	if err != nil {
		return nil, err
	}
	policy, err := parseOperatorPolicyV2(policyRaw)
	if err != nil {
		return nil, err
	}
	anchorTrust, err := readProtected(ctx, policy.AnchorTrustStorePath, uid, maximumInput)
	if err != nil {
		return nil, err
	}
	previousRaw, err := readProtected(ctx, *previousPath, uid, maximumInput)
	if err != nil {
		return nil, err
	}
	prepareRaw, err := readProtected(ctx, *preparePath, uid, maximumInput)
	if err != nil {
		return nil, err
	}
	nextRaw, err := readProtected(ctx, *nextPath, uid, maximumInput)
	if err != nil {
		return nil, err
	}
	store, err := finalitytrustfloor.Open(*floorPath, uid)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	var next finalitytrustfloor.StateV5
	if recover {
		next, err = store.FinalizeAnchorV5OrRecover(ctx, expected, anchorTrust, policy.AnchorTrustStoreSHA256, previousRaw, prepareRaw, nextRaw)
	} else {
		next, err = store.FinalizeAnchorV5(ctx, expected, anchorTrust, policy.AnchorTrustStoreSHA256, previousRaw, prepareRaw, nextRaw)
	}
	if err != nil {
		return nil, err
	}
	return finalitytrustfloor.CanonicalStateV5(next)
}
func parseOperatorPolicyV2(raw []byte) (operatorPolicyV2, error) {
	var value operatorPolicyV2
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if len(raw) == 0 || len(raw) > 16<<10 || decoder.Decode(&value) != nil {
		return value, &cliFailure{string(finalitytrustfloor.FailureState), 108}
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return value, &cliFailure{string(finalitytrustfloor.FailureState), 108}
	}
	canonical, err := json.Marshal(value)
	if err != nil || subtle.ConstantTimeCompare(canonical, raw) != 1 || value.Schema != "w2cpay.finality-floor-operator-policy.v2" || !validDigest(value.HandoffTrustStoreSHA256) || !validDigest(value.VerifierBuildSHA256) || !validDigest(value.AnchorTrustStoreSHA256) || !validPolicyPath(value.HandoffTrustStorePath) || !validPolicyPath(value.AnchorTrustStorePath) {
		return value, &cliFailure{string(finalitytrustfloor.FailureState), 108}
	}
	return value, nil
}
func validPolicyPath(value string) bool {
	return filepath.IsAbs(value) && filepath.Clean(value) == value
}
func runCommit(ctx context.Context, mode string, args []string, clock func() time.Time) ([]byte, error) {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	floorPath := fs.String("floor", "", "")
	uidText := fs.String("uid", "", "")
	expectedPath := fs.String("expected-floor", "", "")
	expectedPin := fs.String("expected-floor-sha256", "", "")
	receiptPath := fs.String("receipt", "", "")
	if !exactFlags(args, []string{"floor", "uid", "expected-floor", "expected-floor-sha256", "receipt"}) || fs.Parse(args) != nil || fs.NArg() != 0 || !validDigest(*expectedPin) {
		return nil, &cliFailure{string(finalitytrustfloor.FailureState), 108}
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
		return nil, &cliFailure{string(finalitytrustfloor.FailureState), 108}
	}
	expected, err := finalitytrustfloor.ParseCanonicalStateV3(expectedRaw)
	if err != nil {
		return nil, err
	}
	receiptRaw, err := readProtected(ctx, *receiptPath, uid, maximumInput)
	if err != nil {
		return nil, err
	}
	store, err := finalitytrustfloor.Open(*floorPath, uid)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	now := clock().UTC()
	var next finalitytrustfloor.StateV3
	switch mode {
	case "commit-bundle":
		receipt, e := finalitytrust.ParseCanonicalReceiptV1(receiptRaw)
		if e != nil {
			return nil, e
		}
		next, err = store.AdvanceBundleV3(ctx, expected, receipt)
	case "commit-rotation":
		receipt, e := finalitytrustrotation.ParseCanonicalReceiptV1(receiptRaw)
		if e != nil {
			return nil, e
		}
		next, err = store.RotateRootV3(ctx, expected, receipt, now)
	case "commit-revocation":
		receipt, e := finalitytrustrevocation.ParseCanonicalReceiptV1(receiptRaw)
		if e != nil {
			return nil, e
		}
		next, err = store.ApplyRevocationV3(ctx, expected, receipt, now)
	case "commit-recovery":
		receipt, e := finalitytrustrecovery.ParseCanonicalReceiptV1(receiptRaw)
		if e != nil {
			return nil, e
		}
		next, err = store.RecoverRootV3(ctx, expected, receipt, now)
	}
	if err != nil {
		return nil, err
	}
	return finalitytrustfloor.CanonicalStateV3(next)
}
func parseUID(value string) (uint32, error) {
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil || uint32(parsed) != uint32(os.Geteuid()) {
		return 0, &cliFailure{string(finalitytrustfloor.FailurePath), 107}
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
func shaHex(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func readProtected(ctx context.Context, path string, uid uint32, limit int64) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, &cliFailure{string(finalitytrustfloor.FailureIO), 111}
	}
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, &cliFailure{string(finalitytrustfloor.FailurePath), 107}
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0o600 {
		return nil, &cliFailure{string(finalitytrustfloor.FailurePath), 107}
	}
	stat, ok := before.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uid {
		return nil, &cliFailure{string(finalitytrustfloor.FailurePath), 107}
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, &cliFailure{string(finalitytrustfloor.FailureIO), 111}
	}
	raw, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	current, currentErr := file.Stat()
	closeErr := file.Close()
	after, afterErr := os.Lstat(path)
	if readErr != nil || currentErr != nil || closeErr != nil || afterErr != nil || len(raw) == 0 || int64(len(raw)) > limit || !os.SameFile(before, current) || !os.SameFile(current, after) {
		return nil, &cliFailure{string(finalitytrustfloor.FailureIO), 111}
	}
	return raw, nil
}
func emit(w io.Writer, class string, exit int) int {
	raw, _ := json.Marshal(map[string]string{"class": class})
	_, _ = fmt.Fprintln(w, string(raw))
	return exit
}
func emitError(w io.Writer, err error) int {
	var cli *cliFailure
	if errors.As(err, &cli) {
		return emit(w, cli.class, cli.exit)
	}
	var floor *finalitytrustfloor.Failure
	if errors.As(err, &floor) {
		switch floor.Class {
		case finalitytrustfloor.FailurePath:
			return emit(w, string(floor.Class), 107)
		case finalitytrustfloor.FailureState:
			return emit(w, string(floor.Class), 108)
		case finalitytrustfloor.FailureConflict:
			return emit(w, string(floor.Class), 109)
		case finalitytrustfloor.FailureRollback:
			return emit(w, string(floor.Class), 110)
		default:
			return emit(w, string(finalitytrustfloor.FailureIO), 111)
		}
	}
	var handoff *finalityhandoff.Failure
	if errors.As(err, &handoff) {
		return emit(w, string(handoff.Class), handoff.Class.ExitCode())
	}
	var anchor *finalityflooranchor.Failure
	if errors.As(err, &anchor) {
		return emit(w, string(anchor.Class), anchor.Class.ExitCode())
	}
	return emit(w, string(finalitytrustfloor.FailureState), 108)
}
