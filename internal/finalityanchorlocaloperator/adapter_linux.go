//go:build linux

// Package finalityanchorlocaloperator rebuilds protected floor-operator inputs
// from the durable journal and content-addressed artifact store after restart.
package finalityanchorlocaloperator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorjournal"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorworkflow"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

type Runner interface {
	Run(context.Context, ...string) ([]byte, error)
}
type Journal interface {
	Load(context.Context) (finalityanchorjournal.RecordV1, error)
}
type Artifacts interface {
	Get(context.Context, string) ([]byte, error)
}
type Config struct {
	Floor, Policy, Receipt, Challenge, Attestation, WorkDirectory string
	UID                                                           uint32
}
type Adapter struct {
	runner    Runner
	journal   Journal
	artifacts Artifacts
	config    Config
	root      *os.Root
	dir       *os.File
}
type floorCompletion struct {
	mu    sync.Mutex
	raw   []byte
	store *finalitytrustfloor.Store
	lease *finalitytrustfloor.V5ReadLease
}

func (c *floorCompletion) Artifact() ([]byte, error) {
	if c == nil {
		return nil, fail(FailureState)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.store == nil || c.lease == nil || len(c.raw) == 0 {
		return nil, fail(FailureState)
	}
	return bytes.Clone(c.raw), nil
}
func (c *floorCompletion) Release() {
	if c == nil {
		return
	}
	c.mu.Lock()
	lease, store := c.lease, c.store
	c.lease = nil
	c.store = nil
	c.mu.Unlock()
	if lease != nil {
		lease.Release()
	}
	if store != nil {
		_ = store.Close()
	}
}

type FailureClass string

const (
	FailureConfig   FailureClass = "ANCHOR_LOCAL_CONFIG_INVALID"
	FailureState    FailureClass = "ANCHOR_LOCAL_STATE_INVALID"
	FailureArtifact FailureClass = "ANCHOR_LOCAL_ARTIFACT_INVALID"
	FailureOperator FailureClass = "ANCHOR_LOCAL_OPERATOR_FAILED"
	FailureIO       FailureClass = "ANCHOR_LOCAL_IO_UNAVAILABLE"
)

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string { return "finality anchor local operator failed: " + string(e.Class) }
func fail(c FailureClass) error  { return &Failure{c} }
func ClassOf(err error) FailureClass {
	var value *Failure
	if errors.As(err, &value) && value != nil {
		return value.Class
	}
	return FailureIO
}
func (c FailureClass) ExitCode() int {
	switch c {
	case FailureConfig:
		return 178
	case FailureState:
		return 179
	case FailureArtifact:
		return 180
	case FailureOperator:
		return 181
	default:
		return 182
	}
}

func New(runner Runner, journal Journal, artifacts Artifacts, config Config) (*Adapter, error) {
	if runner == nil || journal == nil || artifacts == nil || !allPaths(config.Floor, config.Policy, config.Receipt, config.Challenge, config.Attestation, config.WorkDirectory) {
		return nil, fail(FailureConfig)
	}
	dir, err := os.Open(config.WorkDirectory)
	if err != nil {
		return nil, fail(FailureConfig)
	}
	root, err := os.OpenRoot(config.WorkDirectory)
	if err != nil {
		dir.Close()
		return nil, fail(FailureConfig)
	}
	a := &Adapter{runner: runner, journal: journal, artifacts: artifacts, config: config, root: root, dir: dir}
	if a.validateDirectory() != nil {
		a.Close()
		return nil, fail(FailureConfig)
	}
	return a, nil
}
func (a *Adapter) Close() error {
	if a == nil || a.dir == nil {
		return nil
	}
	x := a.root.Close()
	y := a.dir.Close()
	if x != nil {
		return x
	}
	return y
}
func (a *Adapter) CommitOrRecover(ctx context.Context, prepare []byte) (finalityanchorworkflow.LocalCompletion, error) {
	record, err := a.load(ctx, finalityanchorjournal.PhaseRemotePrepared)
	if err != nil {
		return nil, err
	}
	if digest(prepare) != record.PrepareSHA256 {
		return nil, fail(FailureArtifact)
	}
	expected, err := a.artifacts.Get(ctx, record.ExpectedFloorSHA256)
	if err != nil {
		return nil, fail(FailureArtifact)
	}
	expectedState, err := finalitytrustfloor.ParseCanonicalStateV5(expected)
	if err != nil || digest(expected) != record.ExpectedFloorSHA256 {
		return nil, fail(FailureArtifact)
	}
	prepareDocument, err := finalityflooranchor.ParseCanonicalPrepareV1(prepare)
	if err != nil {
		return nil, fail(FailureArtifact)
	}
	currentFloor, err := finalitytrustfloor.AnchorFloorSHA256V5(expectedState)
	if err != nil || expectedState.PendingPrepareSHA256 != zeroDigest() || expectedState.AnchorEpoch == ^uint64(0) ||
		expectedState.AnchorCheckpointSHA256 != record.CurrentCheckpointSHA256 ||
		prepareDocument.CurrentCheckpointSHA256 != record.CurrentCheckpointSHA256 ||
		prepareDocument.CurrentEpoch != expectedState.AnchorEpoch ||
		prepareDocument.NextEpoch != expectedState.AnchorEpoch+1 ||
		prepareDocument.CurrentFloorSHA256 != currentFloor ||
		prepareDocument.NextFloorSHA256 == currentFloor ||
		prepareDocument.HandoffReceiptSHA256 != record.HandoffReceiptSHA256 ||
		prepareDocument.Operation != record.Operation {
		return nil, fail(FailureArtifact)
	}
	checkpoint, err := a.artifacts.Get(ctx, record.CurrentCheckpointSHA256)
	if err != nil {
		return nil, fail(FailureArtifact)
	}
	checkpointDocument, err := finalityflooranchor.ParseCanonicalCheckpointV1(checkpoint)
	if err != nil || digest(checkpoint) != record.CurrentCheckpointSHA256 ||
		checkpointDocument.Epoch != expectedState.AnchorEpoch ||
		checkpointDocument.FloorSHA256 != currentFloor ||
		prepareDocument.WitnessSetID != checkpointDocument.WitnessSetID {
		return nil, fail(FailureArtifact)
	}
	expectedHandoff, err := a.artifacts.Get(ctx, record.HandoffReceiptSHA256)
	if err != nil || digest(expectedHandoff) != record.HandoffReceiptSHA256 {
		return nil, fail(FailureArtifact)
	}
	expectedHandoffReceipt, parseErr := finalityhandoff.ParseCanonicalReceiptV1(expectedHandoff)
	if parseErr != nil || expectedHandoffReceipt.Operation != record.Operation || expectedHandoffReceipt.ExpectedFloorSHA256 != record.ExpectedFloorSHA256 {
		return nil, fail(FailureArtifact)
	}
	expectedPath, err := a.materialize(record.ExpectedFloorSHA256, expected)
	if err != nil {
		return nil, err
	}
	preparePath, err := a.materialize(record.PrepareSHA256, prepare)
	if err != nil {
		return nil, err
	}
	checkpointPath, err := a.materialize(record.CurrentCheckpointSHA256, checkpoint)
	if err != nil {
		return nil, err
	}
	expectedHandoffPath, err := a.materialize(record.HandoffReceiptSHA256, expectedHandoff)
	if err != nil {
		return nil, err
	}
	mode := "commit-v5-" + strings.TrimPrefix(record.Operation, "commit-") + "-or-recover"
	raw, err := a.runner.Run(ctx, mode, "--floor", a.config.Floor, "--uid", fmt.Sprint(a.config.UID), "--expected-floor", expectedPath, "--expected-handoff-receipt", expectedHandoffPath, "--receipt", a.config.Receipt, "--policy", a.config.Policy, "--challenge", a.config.Challenge, "--attestation", a.config.Attestation, "--current-checkpoint", checkpointPath, "--prepare", preparePath)
	if err != nil {
		return nil, fail(FailureOperator)
	}
	raw, err = normalizeCLIOutput(raw)
	if err != nil {
		return nil, err
	}
	stateRaw, err := parseCommitOutputExpected(raw, expectedHandoff)
	if err != nil {
		return nil, err
	}
	state, err := finalitytrustfloor.ParseCanonicalStateV5(stateRaw)
	if err != nil || state.PendingPrepareSHA256 != record.PrepareSHA256 ||
		state.AnchorEpoch != prepareDocument.NextEpoch ||
		state.AnchorCheckpointSHA256 != expectedState.AnchorCheckpointSHA256 {
		return nil, fail(FailureState)
	}
	nextFloor, err := finalitytrustfloor.AnchorFloorSHA256V5(state)
	if err != nil || nextFloor != prepareDocument.NextFloorSHA256 {
		return nil, fail(FailureState)
	}
	return a.requirePersistedState(ctx, stateRaw)
}
func (a *Adapter) FinalizeOrRecover(ctx context.Context, checkpoint []byte) (finalityanchorworkflow.LocalCompletion, error) {
	record, err := a.load(ctx, finalityanchorjournal.PhaseRemoteFinalized)
	if err != nil {
		return nil, err
	}
	if digest(checkpoint) != record.NextCheckpointSHA256 {
		return nil, fail(FailureArtifact)
	}
	pending, err := a.artifacts.Get(ctx, record.PendingFloorSHA256)
	if err != nil {
		return nil, fail(FailureArtifact)
	}
	prepare, err := a.artifacts.Get(ctx, record.PrepareSHA256)
	if err != nil {
		return nil, fail(FailureArtifact)
	}
	previous, err := a.artifacts.Get(ctx, record.CurrentCheckpointSHA256)
	if err != nil {
		return nil, fail(FailureArtifact)
	}
	pendingState, err := finalitytrustfloor.ParseCanonicalStateV5(pending)
	if err != nil || digest(pending) != record.PendingFloorSHA256 {
		return nil, fail(FailureArtifact)
	}
	prepareDocument, err := finalityflooranchor.ParseCanonicalPrepareV1(prepare)
	if err != nil || digest(prepare) != record.PrepareSHA256 {
		return nil, fail(FailureArtifact)
	}
	previousDocument, err := finalityflooranchor.ParseCanonicalCheckpointV1(previous)
	if err != nil || digest(previous) != record.CurrentCheckpointSHA256 {
		return nil, fail(FailureArtifact)
	}
	nextDocument, err := finalityflooranchor.ParseCanonicalCheckpointV1(checkpoint)
	if err != nil {
		return nil, fail(FailureArtifact)
	}
	pendingFloor, err := finalitytrustfloor.AnchorFloorSHA256V5(pendingState)
	if err != nil || pendingState.PendingPrepareSHA256 != record.PrepareSHA256 ||
		pendingState.AnchorEpoch != prepareDocument.NextEpoch ||
		pendingState.AnchorCheckpointSHA256 != record.CurrentCheckpointSHA256 ||
		prepareDocument.CurrentCheckpointSHA256 != record.CurrentCheckpointSHA256 ||
		prepareDocument.CurrentEpoch != previousDocument.Epoch ||
		prepareDocument.CurrentFloorSHA256 != previousDocument.FloorSHA256 ||
		prepareDocument.NextEpoch != previousDocument.Epoch+1 ||
		prepareDocument.NextFloorSHA256 != pendingFloor ||
		prepareDocument.HandoffReceiptSHA256 != record.HandoffReceiptSHA256 ||
		prepareDocument.Operation != record.Operation ||
		prepareDocument.WitnessSetID != previousDocument.WitnessSetID ||
		nextDocument.WitnessSetID != prepareDocument.WitnessSetID ||
		nextDocument.Epoch != prepareDocument.NextEpoch ||
		nextDocument.FloorSHA256 != prepareDocument.NextFloorSHA256 ||
		nextDocument.PreviousCheckpointSHA256 != record.CurrentCheckpointSHA256 ||
		nextDocument.PrepareSHA256 != record.PrepareSHA256 ||
		nextDocument.IssuedAt < prepareDocument.IssuedAt ||
		nextDocument.IssuedAt >= prepareDocument.ExpiresAt {
		return nil, fail(FailureArtifact)
	}
	pendingPath, err := a.materialize(record.PendingFloorSHA256, pending)
	if err != nil {
		return nil, err
	}
	preparePath, err := a.materialize(record.PrepareSHA256, prepare)
	if err != nil {
		return nil, err
	}
	previousPath, err := a.materialize(record.CurrentCheckpointSHA256, previous)
	if err != nil {
		return nil, err
	}
	nextPath, err := a.materialize(record.NextCheckpointSHA256, checkpoint)
	if err != nil {
		return nil, err
	}
	raw, err := a.runner.Run(ctx, "finalize-v5-or-recover", "--floor", a.config.Floor, "--uid", fmt.Sprint(a.config.UID), "--expected-floor", pendingPath, "--policy", a.config.Policy, "--previous-checkpoint", previousPath, "--prepare", preparePath, "--next-checkpoint", nextPath)
	if err != nil {
		return nil, fail(FailureOperator)
	}
	raw, err = normalizeCLIOutput(raw)
	if err != nil {
		return nil, err
	}
	state, err := finalitytrustfloor.ParseCanonicalStateV5(raw)
	if err != nil {
		return nil, fail(FailureState)
	}
	expectedFinal := pendingState
	expectedFinal.AnchorCheckpointSHA256 = record.NextCheckpointSHA256
	expectedFinal.PendingPrepareSHA256 = zeroDigest()
	expectedFinalRaw, err := finalitytrustfloor.CanonicalStateV5(expectedFinal)
	if err != nil {
		return nil, fail(FailureState)
	}
	canonical, err := finalitytrustfloor.CanonicalStateV5(state)
	if err != nil || !bytes.Equal(canonical, expectedFinalRaw) {
		return nil, fail(FailureState)
	}
	return a.requirePersistedState(ctx, canonical)
}

// requirePersistedState treats the protected Floor as the source of truth.
// The child process' stdout is only accepted after an independent, shared-lock
// read through finalitytrustfloor.Store returns the exact same canonical bytes.
func (a *Adapter) requirePersistedState(ctx context.Context, stdout []byte) (finalityanchorworkflow.LocalCompletion, error) {
	store, err := finalitytrustfloor.Open(a.config.Floor, a.config.UID)
	if err != nil {
		return nil, fail(FailureState)
	}
	lease, err := store.LeaseExactV5(ctx, stdout)
	if err != nil {
		_ = store.Close()
		return nil, fail(FailureState)
	}
	return &floorCompletion{raw: bytes.Clone(stdout), store: store, lease: lease}, nil
}
func normalizeCLIOutput(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, fail(FailureState)
	}
	if raw[len(raw)-1] == '\n' {
		raw = raw[:len(raw)-1]
		if len(raw) == 0 || raw[len(raw)-1] == '\n' || raw[len(raw)-1] == '\r' {
			return nil, fail(FailureState)
		}
	} else if raw[len(raw)-1] == '\r' {
		return nil, fail(FailureState)
	}
	return raw, nil
}
func (a *Adapter) load(ctx context.Context, phase finalityanchorjournal.Phase) (finalityanchorjournal.RecordV1, error) {
	if a == nil || ctx == nil {
		return finalityanchorjournal.RecordV1{}, fail(FailureConfig)
	}
	record, err := a.journal.Load(ctx)
	if err != nil || record.Phase != phase {
		return record, fail(FailureState)
	}
	return record, nil
}
func (a *Adapter) materialize(value string, raw []byte) (string, error) {
	if digest(raw) != value {
		return "", fail(FailureArtifact)
	}
	name := value + ".input"
	if info, err := a.root.Lstat(name); err == nil {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || stat.Uid != a.config.UID || info.Mode().Perm() != 0o600 {
			return "", fail(FailureArtifact)
		}
		existing, openErr := a.root.Open(name)
		if openErr != nil {
			return "", fail(FailureIO)
		}
		defer existing.Close()
		got, _ := io.ReadAll(io.LimitReader(existing, (256<<10)+1))
		if bytes.Equal(got, raw) {
			return filepath.Join(a.config.WorkDirectory, name), nil
		}
		return "", fail(FailureArtifact)
	}
	file, err := a.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fail(FailureIO)
	}
	n, werr := file.Write(raw)
	serr := file.Sync()
	cerr := file.Close()
	if werr != nil || n != len(raw) || serr != nil || cerr != nil || a.dir.Sync() != nil {
		_ = a.root.Remove(name)
		return "", fail(FailureIO)
	}
	return filepath.Join(a.config.WorkDirectory, name), nil
}
func (a *Adapter) validateDirectory() error {
	info, err := a.dir.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || stat.Uid != a.config.UID || info.Mode().Perm() != 0o700 {
		return fail(FailureConfig)
	}
	return nil
}

type commitOutput struct {
	Schema  string          `json:"schema"`
	State   json.RawMessage `json:"state"`
	Handoff json.RawMessage `json:"handoff_receipt"`
}

func parseCommitOutput(raw []byte) ([]byte, error) {
	return parseCommitOutputExpected(raw, nil)
}
func parseCommitOutputExpected(raw, expectedHandoff []byte) ([]byte, error) {
	var value commitOutput
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil {
		return nil, fail(FailureState)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return nil, fail(FailureState)
	}
	canonical, _ := json.Marshal(value)
	if !bytes.Equal(canonical, raw) || value.Schema != "w2cpay.finality-floor-operator-anchored-output.v1" {
		return nil, fail(FailureState)
	}
	if _, err := finalityhandoff.ParseCanonicalReceiptV1(value.Handoff); err != nil {
		return nil, fail(FailureState)
	}
	if expectedHandoff != nil && !bytes.Equal(value.Handoff, expectedHandoff) {
		return nil, fail(FailureArtifact)
	}
	state, err := finalitytrustfloor.ParseCanonicalStateV5(value.State)
	if err != nil {
		return nil, fail(FailureState)
	}
	return finalitytrustfloor.CanonicalStateV5(state)
}
func allPaths(values ...string) bool {
	for _, v := range values {
		if v == "" || !filepath.IsAbs(v) || filepath.Clean(v) != v {
			return false
		}
	}
	return true
}
func digest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func zeroDigest() string       { return strings.Repeat("0", 64) }
