package finalityanchorrecovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorclient"
)

type scriptedClient struct {
	prepare                                  []scriptedCall
	finalize                                 []scriptedCall
	latest                                   []scriptedCall
	prepareCalls, finalizeCalls, latestCalls int
}
type scriptedCall struct {
	response finalityanchorclient.ResponseV1
	err      error
}

func pop(values *[]scriptedCall) (finalityanchorclient.ResponseV1, error) {
	if len(*values) == 0 {
		return finalityanchorclient.ResponseV1{}, errors.New("unexpected call")
	}
	value := (*values)[0]
	*values = (*values)[1:]
	return value.response, value.err
}
func (c *scriptedClient) Prepare(context.Context, []byte) (finalityanchorclient.ResponseV1, error) {
	c.prepareCalls++
	return pop(&c.prepare)
}
func (c *scriptedClient) Finalize(context.Context, []byte) (finalityanchorclient.ResponseV1, error) {
	c.finalizeCalls++
	return pop(&c.finalize)
}
func (c *scriptedClient) Latest(context.Context, string) (finalityanchorclient.ResponseV1, error) {
	c.latestCalls++
	return pop(&c.latest)
}
func rdigest(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}
func mutationRequest(t *testing.T, id string) []byte {
	t.Helper()
	evidence := []byte(`{"next":"checkpoint"}`)
	raw, err := finalityanchorclient.CanonicalRequestV1(finalityanchorclient.RequestV1{Schema: finalityanchorclient.RequestSchemaV1, RequestID: id, IdempotencyKey: "idem.primary", ExpectedCheckpointSHA256: rdigest("current"), EvidenceSHA256: rdigest(string(evidence)), Evidence: evidence})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func stateResponse(t *testing.T, current string, pending *PendingV1) finalityanchorclient.ResponseV1 {
	return stateResponseFor(t, "latest.primary", current, pending)
}
func stateResponseFor(t *testing.T, requestID, current string, pending *PendingV1) finalityanchorclient.ResponseV1 {
	t.Helper()
	raw, err := json.Marshal(WitnessStateV1{Schema: WitnessStateSchemaV1, CurrentCheckpointSHA256: current, CurrentEpoch: 7, Pending: pending})
	if err != nil {
		t.Fatal(err)
	}
	return strictResponse(requestID, raw)
}
func ambiguousError() error {
	return &finalityanchorclient.Failure{Class: finalityanchorclient.FailureUnavailable}
}
func directResponse() finalityanchorclient.ResponseV1 {
	return strictResponse("request.primary", []byte(`{"artifact":"exact-mutation-result"}`))
}
func strictResponse(requestID string, evidence []byte) finalityanchorclient.ResponseV1 {
	return finalityanchorclient.ResponseV1{
		Schema:         finalityanchorclient.ResponseSchemaV1,
		RequestID:      requestID,
		Status:         "OK",
		EvidenceSHA256: rdigest(string(evidence)),
		Evidence:       append([]byte(nil), evidence...),
	}
}
func requestValue(t *testing.T, raw []byte) finalityanchorclient.RequestV1 {
	t.Helper()
	value, err := finalityanchorclient.ParseCanonicalRequestV1(raw)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func matchingPending(request finalityanchorclient.RequestV1, operation string) *PendingV1 {
	return &PendingV1{RequestID: request.RequestID, IdempotencyKey: request.IdempotencyKey, ExpectedCheckpointSHA256: request.ExpectedCheckpointSHA256, EvidenceSHA256: request.EvidenceSHA256, Operation: operation}
}
func emptyResponse(response finalityanchorclient.ResponseV1) bool {
	return response.Schema == "" && response.RequestID == "" && response.Status == "" && response.EvidenceSHA256 == "" && len(response.Evidence) == 0
}

func TestDirectPrepareAndFinalize(t *testing.T) {
	raw := mutationRequest(t, "request.primary")
	client := &scriptedClient{prepare: []scriptedCall{{response: directResponse()}}, finalize: []scriptedCall{{response: directResponse()}}}
	coordinator, _ := New(client)
	result, err := coordinator.Prepare(context.Background(), raw, "latest.primary")
	if err != nil || result.Outcome != OutcomeDirect {
		t.Fatalf("prepare=%#v %v", result, err)
	}
	result, err = coordinator.Finalize(context.Background(), raw, "latest.primary")
	if err != nil || result.Outcome != OutcomeDirect {
		t.Fatalf("finalize=%#v %v", result, err)
	}
}
func TestPrepareAmbiguityRecoveryAndSafeRetry(t *testing.T) {
	raw := mutationRequest(t, "request.primary")
	request := requestValue(t, raw)
	client := &scriptedClient{prepare: []scriptedCall{{err: ambiguousError()}}, latest: []scriptedCall{{response: stateResponse(t, request.ExpectedCheckpointSHA256, matchingPending(request, "prepare"))}}}
	coordinator, _ := New(client)
	result, err := coordinator.Prepare(context.Background(), raw, "latest.primary")
	if err != nil || result.Outcome != OutcomePending || client.prepareCalls != 1 || !emptyResponse(result.Response) {
		t.Fatalf("pending=%#v %v", result, err)
	}
	client = &scriptedClient{prepare: []scriptedCall{{err: ambiguousError()}, {response: directResponse()}}, latest: []scriptedCall{{response: stateResponse(t, request.ExpectedCheckpointSHA256, nil)}}}
	coordinator, _ = New(client)
	result, err = coordinator.Prepare(context.Background(), raw, "latest.primary")
	if err != nil || result.Outcome != OutcomeRetried || client.prepareCalls != 2 {
		t.Fatalf("retry=%#v %v", result, err)
	}
	client = &scriptedClient{prepare: []scriptedCall{{err: ambiguousError()}, {err: ambiguousError()}}, latest: []scriptedCall{{response: stateResponse(t, request.ExpectedCheckpointSHA256, nil)}, {response: stateResponseFor(t, request.RequestID, request.ExpectedCheckpointSHA256, matchingPending(request, "prepare"))}}}
	coordinator, _ = New(client)
	result, err = coordinator.Prepare(context.Background(), raw, "latest.primary")
	if err != nil || result.Outcome != OutcomePending || client.latestCalls != 2 || !emptyResponse(result.Response) {
		t.Fatalf("second reconcile=%#v %v", result, err)
	}
}
func TestFinalizeAmbiguityRecoveryRetryAndConflict(t *testing.T) {
	raw := mutationRequest(t, "request.primary")
	request := requestValue(t, raw)
	client := &scriptedClient{finalize: []scriptedCall{{err: ambiguousError()}}, latest: []scriptedCall{{response: stateResponse(t, request.EvidenceSHA256, nil)}}}
	coordinator, _ := New(client)
	result, err := coordinator.Finalize(context.Background(), raw, "latest.primary")
	if ClassOf(err) != FailureConflict || result.Outcome != OutcomeManual || !emptyResponse(result.Response) {
		t.Fatalf("input digest mistaken for checkpoint=%#v %v", result, err)
	}
	client = &scriptedClient{finalize: []scriptedCall{{err: ambiguousError()}}, latest: []scriptedCall{{response: stateResponse(t, rdigest("actual-finalized-checkpoint"), nil)}}}
	coordinator, _ = New(client)
	result, err = coordinator.Finalize(context.Background(), raw, "latest.primary")
	if ClassOf(err) != FailureConflict || result.Outcome != OutcomeManual || result.State.CurrentCheckpointSHA256 == request.EvidenceSHA256 || !emptyResponse(result.Response) {
		t.Fatalf("completed state without replay artifact=%#v %v", result, err)
	}
	pending := matchingPending(request, "prepare")
	client = &scriptedClient{finalize: []scriptedCall{{err: ambiguousError()}, {response: directResponse()}}, latest: []scriptedCall{{response: stateResponse(t, request.ExpectedCheckpointSHA256, pending)}}}
	coordinator, _ = New(client)
	result, err = coordinator.Finalize(context.Background(), raw, "latest.primary")
	if err != nil || result.Outcome != OutcomeRetried || client.finalizeCalls != 2 {
		t.Fatalf("retry=%#v %v", result, err)
	}
	client = &scriptedClient{finalize: []scriptedCall{{err: ambiguousError()}, {err: ambiguousError()}}, latest: []scriptedCall{{response: stateResponse(t, request.ExpectedCheckpointSHA256, pending)}, {response: stateResponseFor(t, request.RequestID, request.ExpectedCheckpointSHA256, pending)}}}
	coordinator, _ = New(client)
	result, err = coordinator.Finalize(context.Background(), raw, "latest.primary")
	if err != nil || result.Outcome != OutcomePending || client.latestCalls != 2 || !emptyResponse(result.Response) {
		t.Fatalf("second finalize ambiguity=%#v %v", result, err)
	}
	client = &scriptedClient{finalize: []scriptedCall{{err: ambiguousError()}}, latest: []scriptedCall{{response: stateResponse(t, rdigest("other"), pending)}}}
	coordinator, _ = New(client)
	result, err = coordinator.Finalize(context.Background(), raw, "latest.primary")
	if ClassOf(err) != FailureConflict || result.Outcome != OutcomeManual {
		t.Fatalf("conflict=%#v %v", result, err)
	}
}
func TestInvalidStateUnavailableAndDefiniteFailure(t *testing.T) {
	raw := mutationRequest(t, "request.primary")
	client := &scriptedClient{prepare: []scriptedCall{{err: ambiguousError()}}, latest: []scriptedCall{{err: ambiguousError()}}}
	coordinator, _ := New(client)
	if _, err := coordinator.Prepare(context.Background(), raw, "latest.primary"); ClassOf(err) != FailureUnavailable {
		t.Fatalf("latest unavailable=%v", err)
	}
	client = &scriptedClient{prepare: []scriptedCall{{err: ambiguousError()}}, latest: []scriptedCall{{response: finalityanchorclient.ResponseV1{Evidence: []byte(`{}`)}}}}
	coordinator, _ = New(client)
	if _, err := coordinator.Prepare(context.Background(), raw, "latest.primary"); ClassOf(err) != FailureState {
		t.Fatalf("bad state=%v", err)
	}
	definite := &finalityanchorclient.Failure{Class: finalityanchorclient.FailureTLS}
	client = &scriptedClient{prepare: []scriptedCall{{err: definite}}}
	coordinator, _ = New(client)
	if _, err := coordinator.Prepare(context.Background(), raw, "latest.primary"); !errors.Is(err, definite) {
		t.Fatalf("definite=%v", err)
	}
	if _, err := New(nil); ClassOf(err) != FailureInput {
		t.Fatal("nil client accepted")
	}
	if _, err := coordinator.Prepare(nil, raw, "latest.primary"); ClassOf(err) != FailureInput {
		t.Fatal("nil context accepted")
	}
	if _, err := coordinator.Prepare(context.Background(), append(raw, '\n'), "latest.primary"); ClassOf(err) != FailureInput {
		t.Fatal("bad request accepted")
	}
	if ClassOf(nil) != FailureUnavailable {
		t.Fatal("nil class")
	}
}
func TestStateCanonicalValidation(t *testing.T) {
	request := requestValue(t, mutationRequest(t, "request.primary"))
	raw, _ := json.Marshal(WitnessStateV1{Schema: WitnessStateSchemaV1, CurrentCheckpointSHA256: request.ExpectedCheckpointSHA256, CurrentEpoch: 1, Pending: matchingPending(request, "prepare")})
	if _, err := parseState(raw); err != nil {
		t.Fatal(err)
	}
	if _, err := parseState(append(raw, '\n')); ClassOf(err) != FailureState {
		t.Fatal("noncanonical state accepted")
	}
	bad := matchingPending(request, "prepare")
	bad.Operation = "unknown"
	raw, _ = json.Marshal(WitnessStateV1{Schema: WitnessStateSchemaV1, CurrentCheckpointSHA256: request.ExpectedCheckpointSHA256, CurrentEpoch: 1, Pending: bad})
	if _, err := parseState(raw); ClassOf(err) != FailureState {
		t.Fatal("operation accepted")
	}
	if FailureInput.ExitCode() != 154 || FailureState.ExitCode() != 155 || FailureConflict.ExitCode() != 156 || FailureUnavailable.ExitCode() != 157 {
		t.Fatal("unstable exits")
	}
}
