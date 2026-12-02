package finalityanchorworkflow

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorclient"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorjournal"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorrecovery"
)

type coordinatorStub struct {
	prepare, finalize     finalityanchorrecovery.Result
	err                   error
	prepareID, finalizeID string
}

type recoveryPhaseJournal struct {
	record       finalityanchorjournal.RecordV1
	advanceCalls int
}

func (j *recoveryPhaseJournal) Load(context.Context) (finalityanchorjournal.RecordV1, error) {
	return j.record, nil
}
func (j *recoveryPhaseJournal) Advance(_ context.Context, _, next finalityanchorjournal.RecordV1) (finalityanchorjournal.RecordV1, error) {
	j.advanceCalls++
	j.record = next
	return next, nil
}

type recoveryPhaseArtifacts struct {
	digestValue string
	raw         []byte
	putCalls    int
}

func (a *recoveryPhaseArtifacts) Get(_ context.Context, digestValue string) ([]byte, error) {
	if digestValue != a.digestValue {
		return nil, errors.New("missing artifact")
	}
	return append([]byte(nil), a.raw...), nil
}
func (a *recoveryPhaseArtifacts) Put(_ context.Context, raw []byte) (string, error) {
	a.putCalls++
	return digest(raw), nil
}

type recoveryUnusedLocal struct{}

func (recoveryUnusedLocal) CommitOrRecover(context.Context, []byte) (LocalCompletion, error) {
	return nil, errors.New("unexpected local commit")
}
func (recoveryUnusedLocal) FinalizeOrRecover(context.Context, []byte) (LocalCompletion, error) {
	return nil, errors.New("unexpected local finalize")
}

type recoveryUnusedBuilder struct{}

func (recoveryUnusedBuilder) Build(context.Context, finalityanchorjournal.RecordV1, []byte, []byte) ([]byte, error) {
	return nil, errors.New("unexpected finalize build")
}

func (s *coordinatorStub) Prepare(_ context.Context, _ []byte, id string) (finalityanchorrecovery.Result, error) {
	s.prepareID = id
	return s.prepare, s.err
}
func (s *coordinatorStub) Finalize(_ context.Context, _ []byte, id string) (finalityanchorrecovery.Result, error) {
	s.finalizeID = id
	return s.finalize, s.err
}

func responseFor(raw []byte) finalityanchorclient.ResponseV1 {
	envelope, _ := CanonicalRemoteArtifactV1(raw)
	return finalityanchorclient.ResponseV1{Schema: finalityanchorclient.ResponseSchemaV1, RequestID: "request.primary", Status: "OK", EvidenceSHA256: digest(envelope), Evidence: envelope}
}
func latestStateResponse(t *testing.T) finalityanchorclient.ResponseV1 {
	t.Helper()
	raw, err := json.Marshal(finalityanchorrecovery.WitnessStateV1{
		Schema:                  finalityanchorrecovery.WitnessStateSchemaV1,
		CurrentCheckpointSHA256: digest([]byte("current-checkpoint")),
		CurrentEpoch:            7,
		Pending: &finalityanchorrecovery.PendingV1{
			RequestID:                "request.primary",
			IdempotencyKey:           "idem.primary",
			ExpectedCheckpointSHA256: digest([]byte("current-checkpoint")),
			EvidenceSHA256:           digest([]byte("mutation-input")),
			Operation:                "prepare",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return finalityanchorclient.ResponseV1{Schema: finalityanchorclient.ResponseSchemaV1, RequestID: "latest.primary", Status: "OK", EvidenceSHA256: digest(raw), Evidence: raw}
}

func TestRecoveryRemoteDelegatesAndValidatesEvidence(t *testing.T) {
	prepare := []byte(`{"prepare":"signed"}`)
	checkpoint := []byte(`{"checkpoint":"signed"}`)
	stub := &coordinatorStub{
		prepare:  finalityanchorrecovery.Result{Outcome: finalityanchorrecovery.OutcomeDirect, Response: responseFor(prepare)},
		finalize: finalityanchorrecovery.Result{Outcome: finalityanchorrecovery.OutcomeRetried, Response: responseFor(checkpoint)},
	}
	remote, err := NewRecoveryRemote(stub)
	if err != nil {
		t.Fatal(err)
	}
	got, err := remote.PrepareOrRecover(context.Background(), []byte(`{}`), "recover.prepare")
	if err != nil || string(got) != string(prepare) || stub.prepareID != "recover.prepare" {
		t.Fatalf("prepare=%q id=%s err=%v", got, stub.prepareID, err)
	}
	got, err = remote.FinalizeOrRecover(context.Background(), []byte(`{}`), "recover.finalize")
	if err != nil || string(got) != string(checkpoint) || stub.finalizeID != "recover.finalize" {
		t.Fatalf("finalize=%q id=%s err=%v", got, stub.finalizeID, err)
	}
	got[0] ^= 1
	if checkpoint[0] != '{' {
		t.Fatal("mutable evidence returned")
	}
	stub.finalize = finalityanchorrecovery.Result{Outcome: finalityanchorrecovery.OutcomeRecovered, Response: responseFor(checkpoint)}
	got, err = remote.FinalizeOrRecover(context.Background(), []byte(`{}`), "recover.finalize")
	if err != nil || string(got) != string(checkpoint) {
		t.Fatalf("exact replay artifact=%q err=%v", got, err)
	}
}

func TestRecoveryRemoteRejectsFailuresAndInvalidEvidence(t *testing.T) {
	if _, err := NewRecoveryRemote(nil); ClassOf(err) != FailureConfig {
		t.Fatalf("nil=%v", err)
	}
	stub := &coordinatorStub{err: errors.New("remote")}
	remote, _ := NewRecoveryRemote(stub)
	if _, err := remote.PrepareOrRecover(context.Background(), nil, "id"); err == nil {
		t.Fatal("coordinator error hidden")
	}
	stub.err = nil
	stub.prepare = finalityanchorrecovery.Result{Outcome: finalityanchorrecovery.OutcomeDirect, Response: responseFor([]byte(`{"b":1,"a":2}`))}
	stub.prepare.Response.Evidence = []byte(`{"b":1,"a":2}`)
	stub.prepare.Response.EvidenceSHA256 = digest(stub.prepare.Response.Evidence)
	if _, err := remote.PrepareOrRecover(context.Background(), nil, "id"); ClassOf(err) != FailureArtifact {
		t.Fatalf("noncanonical=%v", err)
	}
	stub.prepare.Response.EvidenceSHA256 = digest([]byte("wrong"))
	if _, err := remote.PrepareOrRecover(context.Background(), nil, "id"); ClassOf(err) != FailureArtifact {
		t.Fatalf("digest=%v", err)
	}
}

func TestRecoveryRemoteRejectsPendingAndLatestStateAsMutationArtifact(t *testing.T) {
	latest := latestStateResponse(t)
	stub := &coordinatorStub{prepare: finalityanchorrecovery.Result{Outcome: finalityanchorrecovery.OutcomePending, Response: latest}}
	remote, err := NewRecoveryRemote(stub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = remote.PrepareOrRecover(context.Background(), []byte(`{}`), "recover.prepare"); ClassOf(err) != FailureRemote {
		t.Fatalf("pending latest advanced: %v", err)
	}
	stub.finalize = finalityanchorrecovery.Result{Outcome: finalityanchorrecovery.OutcomePending}
	if _, err = remote.FinalizeOrRecover(context.Background(), []byte(`{}`), "recover.finalize"); ClassOf(err) != FailureRemote {
		t.Fatalf("pending finalize advanced: %v", err)
	}
	stub.prepare = finalityanchorrecovery.Result{Outcome: finalityanchorrecovery.OutcomePending, Response: responseFor([]byte(`{"prepare":"signed"}`))}
	if _, err = remote.PrepareOrRecover(context.Background(), []byte(`{}`), "recover.prepare"); ClassOf(err) != FailureRemote {
		t.Fatalf("pending with artifact advanced: %v", err)
	}
	stub.prepare = finalityanchorrecovery.Result{Outcome: finalityanchorrecovery.OutcomeRecovered, Response: latest}
	if _, err = remote.PrepareOrRecover(context.Background(), []byte(`{}`), "recover.prepare"); ClassOf(err) != FailureArtifact {
		t.Fatalf("latest state unpacked as exact replay artifact: %v", err)
	}
	stub.prepare = finalityanchorrecovery.Result{Outcome: finalityanchorrecovery.OutcomeRecovered}
	if _, err = remote.PrepareOrRecover(context.Background(), []byte(`{}`), "recover.prepare"); ClassOf(err) != FailureArtifact {
		t.Fatalf("recovered without artifact advanced: %v", err)
	}
	stub.prepare = finalityanchorrecovery.Result{Outcome: finalityanchorrecovery.OutcomeManual, Response: responseFor([]byte(`{"prepare":"signed"}`))}
	if _, err = remote.PrepareOrRecover(context.Background(), []byte(`{}`), "recover.prepare"); ClassOf(err) != FailureRemote {
		t.Fatalf("manual outcome advanced: %v", err)
	}
}

func TestWorkflowKeepsJournalPhaseWhenRecoveryHasNoExactArtifact(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	record, err := finalityanchorjournal.NewRecordV1("operation.pending", "idem.pending", "commit-bundle", digest([]byte("floor")), digest([]byte("checkpoint")), digest([]byte("handoff")), now)
	if err != nil {
		t.Fatal(err)
	}
	prepareRequest := []byte(`{"prepare":"request"}`)
	artifacts := &recoveryPhaseArtifacts{digestValue: digest(prepareRequest), raw: prepareRequest}
	journal := &recoveryPhaseJournal{record: record}
	coordinator := &coordinatorStub{prepare: finalityanchorrecovery.Result{Outcome: finalityanchorrecovery.OutcomePending}}
	remote, err := NewRecoveryRemote(coordinator)
	if err != nil {
		t.Fatal(err)
	}
	workflow, err := New(journal, artifacts, remote, recoveryUnusedLocal{}, recoveryUnusedBuilder{}, Config{PrepareRequestSHA256: artifacts.digestValue, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	current, done, err := workflow.Step(context.Background())
	if ClassOf(err) != FailureRemote || done || current.Phase != finalityanchorjournal.PhaseCreated || journal.record.Phase != finalityanchorjournal.PhaseCreated || journal.advanceCalls != 0 || artifacts.putCalls != 0 {
		t.Fatalf("current=%#v stored=%#v done=%v advance=%d put=%d err=%v", current, journal.record, done, journal.advanceCalls, artifacts.putCalls, err)
	}
}

func TestCanonicalFinalizeBuilderBindings(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	record, err := finalityanchorjournal.NewRecordV1("operation.builder", "idem.builder", "commit-bundle", digest([]byte("floor")), digest([]byte("checkpoint")), digest([]byte("handoff")), now)
	if err != nil {
		t.Fatal(err)
	}
	prepare := []byte(`{"prepare":"signed"}`)
	pending := []byte(`{"floor":"pending"}`)
	record, err = finalityanchorjournal.Next(record, finalityanchorjournal.PhaseRemotePrepared, digest(prepare), "", now)
	if err != nil {
		t.Fatal(err)
	}
	record, err = finalityanchorjournal.Next(record, finalityanchorjournal.PhaseLocalCommitted, digest(pending), "", now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := (CanonicalFinalizeBuilder{}).Build(context.Background(), record, prepare, pending)
	if err != nil {
		t.Fatal(err)
	}
	request, err := finalityanchorclient.ParseCanonicalRequestV1(raw)
	if err != nil {
		t.Fatal(err)
	}
	var evidence FinalizeEvidenceV1
	if err = json.Unmarshal(request.Evidence, &evidence); err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(evidence.ArtifactBase64)
	if err != nil {
		t.Fatal(err)
	}
	if request.RequestID != "operation.builder.finalize" || request.IdempotencyKey != "idem.builder.finalize" || request.ExpectedCheckpointSHA256 != record.CurrentCheckpointSHA256 || request.EvidenceSHA256 != digest(request.Evidence) || evidence.Schema != FinalizeEvidenceSchemaV1 || evidence.ArtifactSHA256 != digest(pending) || string(decoded) != string(pending) {
		t.Fatalf("request=%#v", request)
	}
	record.PendingFloorSHA256 = digest([]byte("other"))
	if _, err = (CanonicalFinalizeBuilder{}).Build(context.Background(), record, prepare, pending); ClassOf(err) != FailureArtifact {
		t.Fatalf("binding=%v", err)
	}
}
