// Package finalityanchorrecovery reconciles ambiguous remote witness writes
// without blind retries.
package finalityanchorrecovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorclient"
)

const WitnessStateSchemaV1 = "w2cpay.finality-anchor-witness-state.v1"

type PendingV1 struct {
	RequestID                string `json:"request_id"`
	IdempotencyKey           string `json:"idempotency_key"`
	ExpectedCheckpointSHA256 string `json:"expected_checkpoint_sha256"`
	EvidenceSHA256           string `json:"evidence_sha256"`
	Operation                string `json:"operation"`
}
type WitnessStateV1 struct {
	Schema                  string     `json:"schema"`
	CurrentCheckpointSHA256 string     `json:"current_checkpoint_sha256"`
	CurrentEpoch            uint64     `json:"current_epoch"`
	Pending                 *PendingV1 `json:"pending"`
}
type Client interface {
	Latest(context.Context, string) (finalityanchorclient.ResponseV1, error)
	Prepare(context.Context, []byte) (finalityanchorclient.ResponseV1, error)
	Finalize(context.Context, []byte) (finalityanchorclient.ResponseV1, error)
}
type Outcome string

const (
	OutcomeDirect    Outcome = "DIRECT_SUCCESS"
	OutcomeRecovered Outcome = "RECOVERED_SUCCESS"
	OutcomeRetried   Outcome = "RETRIED_SUCCESS"
	OutcomePending   Outcome = "RECOVERED_PENDING"
	OutcomeManual    Outcome = "MANUAL_RECOVERY_REQUIRED"
)

// Result.Response is reserved for an exact prepare/finalize mutation result.
// A /latest WitnessState response must never be stored there.
type Result struct {
	Outcome  Outcome
	Response finalityanchorclient.ResponseV1
	State    WitnessStateV1
}
type FailureClass string

const (
	FailureInput       FailureClass = "ANCHOR_RECOVERY_INPUT_INVALID"
	FailureState       FailureClass = "ANCHOR_RECOVERY_STATE_INVALID"
	FailureConflict    FailureClass = "ANCHOR_RECOVERY_CONFLICT"
	FailureUnavailable FailureClass = "ANCHOR_RECOVERY_UNAVAILABLE"
)

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string { return "finality anchor recovery failed: " + string(e.Class) }
func fail(c FailureClass) error  { return &Failure{Class: c} }
func ClassOf(err error) FailureClass {
	var value *Failure
	if errors.As(err, &value) && value != nil {
		return value.Class
	}
	return FailureUnavailable
}
func (c FailureClass) ExitCode() int {
	switch c {
	case FailureInput:
		return 154
	case FailureState:
		return 155
	case FailureConflict:
		return 156
	default:
		return 157
	}
}

type Coordinator struct{ client Client }

func New(client Client) (*Coordinator, error) {
	if client == nil {
		return nil, fail(FailureInput)
	}
	return &Coordinator{client: client}, nil
}

func (c *Coordinator) Prepare(ctx context.Context, requestRaw []byte, recoveryRequestID string) (Result, error) {
	return c.mutate(ctx, "prepare", requestRaw, recoveryRequestID)
}
func (c *Coordinator) Finalize(ctx context.Context, requestRaw []byte, recoveryRequestID string) (Result, error) {
	return c.mutate(ctx, "finalize", requestRaw, recoveryRequestID)
}
func (c *Coordinator) mutate(ctx context.Context, operation string, requestRaw []byte, recoveryRequestID string) (Result, error) {
	if c == nil || c.client == nil || ctx == nil {
		return Result{}, fail(FailureInput)
	}
	request, err := finalityanchorclient.ParseCanonicalRequestV1(requestRaw)
	if err != nil {
		return Result{}, fail(FailureInput)
	}
	response, err := c.call(ctx, operation, requestRaw)
	if err == nil {
		return Result{Outcome: OutcomeDirect, Response: response}, nil
	}
	if !ambiguous(err) {
		return Result{}, err
	}
	state, err := c.latest(ctx, recoveryRequestID)
	if err != nil {
		return Result{}, err
	}
	if operation == "prepare" {
		return c.reconcilePrepare(ctx, requestRaw, request, state)
	}
	return c.reconcileFinalize(ctx, requestRaw, request, state)
}
func (c *Coordinator) reconcilePrepare(ctx context.Context, raw []byte, request finalityanchorclient.RequestV1, state WitnessStateV1) (Result, error) {
	if matchesPending(state.Pending, request, "prepare") {
		return Result{Outcome: OutcomePending, State: state}, nil
	}
	if state.Pending != nil || state.CurrentCheckpointSHA256 != request.ExpectedCheckpointSHA256 {
		return Result{Outcome: OutcomeManual, State: state}, fail(FailureConflict)
	}
	response, err := c.client.Prepare(ctx, raw)
	if err == nil {
		return Result{Outcome: OutcomeRetried, Response: response, State: state}, nil
	}
	if !ambiguous(err) {
		return Result{}, err
	}
	recovered, latestErr := c.latest(ctx, request.RequestID)
	if latestErr != nil {
		return Result{}, latestErr
	}
	if matchesPending(recovered.Pending, request, "prepare") {
		return Result{Outcome: OutcomePending, State: recovered}, nil
	}
	return Result{Outcome: OutcomeManual, State: recovered}, fail(FailureConflict)
}
func (c *Coordinator) reconcileFinalize(ctx context.Context, raw []byte, request finalityanchorclient.RequestV1, state WitnessStateV1) (Result, error) {
	// A latest-state snapshot cannot prove or reconstruct the exact finalize
	// response artifact. In particular, request.EvidenceSHA256 identifies the
	// finalize input, not the resulting checkpoint. Until the witness exposes
	// exact idempotency-result replay, completed-looking states fail closed and
	// H1 remains open.
	if state.CurrentCheckpointSHA256 != request.ExpectedCheckpointSHA256 || state.Pending == nil {
		return Result{Outcome: OutcomeManual, State: state}, fail(FailureConflict)
	}
	response, err := c.client.Finalize(ctx, raw)
	if err == nil {
		return Result{Outcome: OutcomeRetried, Response: response, State: state}, nil
	}
	if !ambiguous(err) {
		return Result{}, err
	}
	recovered, latestErr := c.latest(ctx, request.RequestID)
	if latestErr != nil {
		return Result{}, latestErr
	}
	if recovered.CurrentCheckpointSHA256 == request.ExpectedCheckpointSHA256 && recovered.Pending != nil {
		return Result{Outcome: OutcomePending, State: recovered}, nil
	}
	return Result{Outcome: OutcomeManual, State: recovered}, fail(FailureConflict)
}
func (c *Coordinator) call(ctx context.Context, operation string, raw []byte) (finalityanchorclient.ResponseV1, error) {
	if operation == "prepare" {
		return c.client.Prepare(ctx, raw)
	}
	return c.client.Finalize(ctx, raw)
}
func (c *Coordinator) latest(ctx context.Context, requestID string) (WitnessStateV1, error) {
	response, err := c.client.Latest(ctx, requestID)
	if err != nil {
		return WitnessStateV1{}, fail(FailureUnavailable)
	}
	state, err := parseState(response.Evidence)
	if err != nil {
		return WitnessStateV1{}, err
	}
	// The outer response belongs to /latest and therefore carries only a
	// WitnessStateV1 snapshot. It must never escape as a mutation Result.Response.
	return state, nil
}
func matchesPending(pending *PendingV1, request finalityanchorclient.RequestV1, operation string) bool {
	return pending != nil && pending.RequestID == request.RequestID && pending.IdempotencyKey == request.IdempotencyKey && pending.ExpectedCheckpointSHA256 == request.ExpectedCheckpointSHA256 && pending.EvidenceSHA256 == request.EvidenceSHA256 && pending.Operation == operation
}
func ambiguous(err error) bool {
	class := finalityanchorclient.ClassOf(err)
	return class == finalityanchorclient.FailureHTTP || class == finalityanchorclient.FailureUnavailable
}
func parseState(raw []byte) (WitnessStateV1, error) {
	var value WitnessStateV1
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if len(raw) == 0 || decoder.Decode(&value) != nil {
		return value, fail(FailureState)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return value, fail(FailureState)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) || value.Schema != WitnessStateSchemaV1 || value.CurrentEpoch == 0 || !digest(value.CurrentCheckpointSHA256) {
		return value, fail(FailureState)
	}
	if value.Pending != nil && (!validID(value.Pending.RequestID) || !validID(value.Pending.IdempotencyKey) || !digest(value.Pending.ExpectedCheckpointSHA256) || !digest(value.Pending.EvidenceSHA256) || (value.Pending.Operation != "prepare" && value.Pending.Operation != "finalize")) {
		return value, fail(FailureState)
	}
	return value, nil
}
func digest(v string) bool {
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
func validID(v string) bool {
	if len(v) < 3 || len(v) > 128 {
		return false
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == ':' || r == '-') {
			return false
		}
	}
	return true
}
