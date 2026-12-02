// Package finalityanchorworkflow orchestrates durable remote/local anchor phases.
package finalityanchorworkflow

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorjournal"
)

type Journal interface {
	Load(context.Context) (finalityanchorjournal.RecordV1, error)
	Advance(context.Context, finalityanchorjournal.RecordV1, finalityanchorjournal.RecordV1) (finalityanchorjournal.RecordV1, error)
}
type Artifacts interface {
	Put(context.Context, []byte) (string, error)
	Get(context.Context, string) ([]byte, error)
}
type Remote interface {
	PrepareOrRecover(context.Context, []byte, string) ([]byte, error)
	FinalizeOrRecover(context.Context, []byte, string) ([]byte, error)
}
type LocalCompletion interface {
	Artifact() ([]byte, error)
	Release()
}
type Local interface {
	CommitOrRecover(context.Context, []byte) (LocalCompletion, error)
	FinalizeOrRecover(context.Context, []byte) (LocalCompletion, error)
}
type FinalizeBuilder interface {
	Build(context.Context, finalityanchorjournal.RecordV1, []byte, []byte) ([]byte, error)
}
type Config struct {
	PrepareRequestSHA256 string
	Clock                func() time.Time
}
type Workflow struct {
	journal   Journal
	artifacts Artifacts
	remote    Remote
	local     Local
	builder   FinalizeBuilder
	config    Config
	// faultHook is test-only process fault injection. Production constructors leave it nil.
	faultHook func(finalityanchorjournal.Phase)
}
type FailureClass string

const (
	FailureConfig   FailureClass = "ANCHOR_WORKFLOW_CONFIG_INVALID"
	FailureArtifact FailureClass = "ANCHOR_WORKFLOW_ARTIFACT_INVALID"
	FailureRemote   FailureClass = "ANCHOR_WORKFLOW_REMOTE_FAILED"
	FailureLocal    FailureClass = "ANCHOR_WORKFLOW_LOCAL_FAILED"
	FailureJournal  FailureClass = "ANCHOR_WORKFLOW_JOURNAL_FAILED"
	FailureTerminal FailureClass = "ANCHOR_WORKFLOW_TERMINAL"
)

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string { return "finality anchor workflow failed: " + string(e.Class) }
func fail(c FailureClass) error  { return &Failure{Class: c} }
func ClassOf(err error) FailureClass {
	var value *Failure
	if errors.As(err, &value) && value != nil {
		return value.Class
	}
	return FailureTerminal
}
func (c FailureClass) ExitCode() int {
	switch c {
	case FailureConfig:
		return 163
	case FailureArtifact:
		return 164
	case FailureRemote:
		return 165
	case FailureLocal:
		return 166
	case FailureJournal:
		return 167
	default:
		return 168
	}
}
func New(journal Journal, artifacts Artifacts, remote Remote, local Local, builder FinalizeBuilder, config Config) (*Workflow, error) {
	if journal == nil || artifacts == nil || remote == nil || local == nil || builder == nil || config.Clock == nil || !validDigest(config.PrepareRequestSHA256) {
		return nil, fail(FailureConfig)
	}
	return &Workflow{journal: journal, artifacts: artifacts, remote: remote, local: local, builder: builder, config: config}, nil
}
func (w *Workflow) Run(ctx context.Context) (finalityanchorjournal.RecordV1, error) {
	if w == nil || ctx == nil {
		return finalityanchorjournal.RecordV1{}, fail(FailureConfig)
	}
	for i := 0; i < 5; i++ {
		record, done, err := w.Step(ctx)
		if err != nil {
			return record, err
		}
		if done {
			return record, nil
		}
	}
	return finalityanchorjournal.RecordV1{}, fail(FailureTerminal)
}
func (w *Workflow) Step(ctx context.Context) (finalityanchorjournal.RecordV1, bool, error) {
	if w == nil || ctx == nil {
		return finalityanchorjournal.RecordV1{}, false, fail(FailureConfig)
	}
	current, err := w.journal.Load(ctx)
	if err != nil {
		return current, false, fail(FailureJournal)
	}
	switch current.Phase {
	case finalityanchorjournal.PhaseCreated:
		return w.remotePrepare(ctx, current)
	case finalityanchorjournal.PhaseRemotePrepared:
		return w.localCommit(ctx, current)
	case finalityanchorjournal.PhaseLocalCommitted:
		return w.remoteFinalize(ctx, current)
	case finalityanchorjournal.PhaseRemoteFinalized:
		return w.localFinalize(ctx, current)
	case finalityanchorjournal.PhaseLocalFinalized, finalityanchorjournal.PhaseManualReview:
		return current, true, nil
	default:
		return current, false, fail(FailureTerminal)
	}
}
func (w *Workflow) remotePrepare(ctx context.Context, current finalityanchorjournal.RecordV1) (finalityanchorjournal.RecordV1, bool, error) {
	request, err := w.get(ctx, w.config.PrepareRequestSHA256)
	if err != nil {
		return current, false, err
	}
	evidence, err := w.remote.PrepareOrRecover(ctx, request, current.OperationID+".prepare.recovery")
	if err != nil {
		return current, false, fail(FailureRemote)
	}
	digestValue, err := w.put(ctx, evidence)
	if err != nil {
		return current, false, err
	}
	w.afterEffect(finalityanchorjournal.PhaseRemotePrepared)
	return w.advance(ctx, current, finalityanchorjournal.PhaseRemotePrepared, digestValue, "")
}
func (w *Workflow) localCommit(ctx context.Context, current finalityanchorjournal.RecordV1) (finalityanchorjournal.RecordV1, bool, error) {
	prepare, err := w.get(ctx, current.PrepareSHA256)
	if err != nil {
		return current, false, err
	}
	completion, err := w.local.CommitOrRecover(ctx, prepare)
	if err != nil || completion == nil {
		return current, false, fail(FailureLocal)
	}
	defer completion.Release()
	pending, err := completion.Artifact()
	if err != nil {
		return current, false, fail(FailureLocal)
	}
	digestValue, err := w.put(ctx, pending)
	if err != nil {
		return current, false, err
	}
	w.afterEffect(finalityanchorjournal.PhaseLocalCommitted)
	return w.advance(ctx, current, finalityanchorjournal.PhaseLocalCommitted, digestValue, "")
}
func (w *Workflow) remoteFinalize(ctx context.Context, current finalityanchorjournal.RecordV1) (finalityanchorjournal.RecordV1, bool, error) {
	prepare, err := w.get(ctx, current.PrepareSHA256)
	if err != nil {
		return current, false, err
	}
	pending, err := w.get(ctx, current.PendingFloorSHA256)
	if err != nil {
		return current, false, err
	}
	request, err := w.builder.Build(ctx, current, prepare, pending)
	if err != nil {
		return current, false, fail(FailureConfig)
	}
	checkpoint, err := w.remote.FinalizeOrRecover(ctx, request, current.OperationID+".finalize.recovery")
	if err != nil {
		return current, false, fail(FailureRemote)
	}
	digestValue, err := w.put(ctx, checkpoint)
	if err != nil {
		return current, false, err
	}
	w.afterEffect(finalityanchorjournal.PhaseRemoteFinalized)
	return w.advance(ctx, current, finalityanchorjournal.PhaseRemoteFinalized, digestValue, "")
}
func (w *Workflow) localFinalize(ctx context.Context, current finalityanchorjournal.RecordV1) (finalityanchorjournal.RecordV1, bool, error) {
	checkpoint, err := w.get(ctx, current.NextCheckpointSHA256)
	if err != nil {
		return current, false, err
	}
	completion, err := w.local.FinalizeOrRecover(ctx, checkpoint)
	if err != nil || completion == nil {
		return current, false, fail(FailureLocal)
	}
	defer completion.Release()
	finalized, err := completion.Artifact()
	if err != nil {
		return current, false, fail(FailureLocal)
	}
	digestValue, err := w.put(ctx, finalized)
	if err != nil {
		return current, false, err
	}
	w.afterEffect(finalityanchorjournal.PhaseLocalFinalized)
	return w.advance(ctx, current, finalityanchorjournal.PhaseLocalFinalized, digestValue, "")
}
func (w *Workflow) afterEffect(phase finalityanchorjournal.Phase) {
	if w.faultHook != nil {
		w.faultHook(phase)
	}
}
func (w *Workflow) get(ctx context.Context, digestValue string) ([]byte, error) {
	raw, err := w.artifacts.Get(ctx, digestValue)
	if err != nil || len(raw) == 0 || digest(raw) != digestValue {
		return nil, fail(FailureArtifact)
	}
	return raw, nil
}
func (w *Workflow) put(ctx context.Context, raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", fail(FailureArtifact)
	}
	value, err := w.artifacts.Put(ctx, raw)
	if err != nil || value != digest(raw) {
		return "", fail(FailureArtifact)
	}
	return value, nil
}
func (w *Workflow) advance(ctx context.Context, current finalityanchorjournal.RecordV1, phase finalityanchorjournal.Phase, digestValue, failure string) (finalityanchorjournal.RecordV1, bool, error) {
	next, err := finalityanchorjournal.Next(current, phase, digestValue, failure, w.config.Clock())
	if err != nil {
		return current, false, fail(FailureJournal)
	}
	advanced, err := w.journal.Advance(ctx, current, next)
	if err != nil {
		return current, false, fail(FailureJournal)
	}
	return advanced, phase == finalityanchorjournal.PhaseLocalFinalized, nil
}
func digest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func validDigest(v string) bool {
	if len(v) != 64 {
		return false
	}
	for _, r := range v {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}
