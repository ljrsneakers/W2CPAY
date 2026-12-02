package webhookdispatcher

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var testNow = time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (clock *fakeClock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.now
}

func (clock *fakeClock) Wait(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(delay):
		clock.mu.Lock()
		clock.now = clock.now.Add(delay)
		clock.mu.Unlock()
		return nil
	}
}

type fakeRepository struct {
	mu sync.Mutex

	claimBatches  [][]Delivery
	claimRequests []ClaimRequest
	completions   []Completion
	statuses      map[string]CompletionStatus
	boundaryErr   error
	claimErr      error
	completeErr   error
}

func (repository *fakeRepository) CheckBoundary(context.Context) error {
	return repository.boundaryErr
}

func (repository *fakeRepository) Claim(
	_ context.Context,
	request ClaimRequest,
) ([]Delivery, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.claimRequests = append(repository.claimRequests, request)
	if repository.claimErr != nil {
		return nil, repository.claimErr
	}
	if len(repository.claimBatches) == 0 {
		return nil, nil
	}
	claims := repository.claimBatches[0]
	repository.claimBatches = repository.claimBatches[1:]
	return append([]Delivery(nil), claims...), nil
}

func (repository *fakeRepository) Complete(
	_ context.Context,
	completion Completion,
) (CompletionResult, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.completeErr != nil {
		return CompletionResult{}, repository.completeErr
	}
	repository.completions = append(repository.completions, completion)
	status := CompletionApplied
	if configured, ok := repository.statuses[completion.DeliveryID]; ok {
		status = configured
	}
	return CompletionResult{Status: status}, nil
}

type senderFunc func(context.Context, Delivery) (SendResult, error)

func (function senderFunc) Send(
	ctx context.Context,
	delivery Delivery,
) (SendResult, error) {
	return function(ctx, delivery)
}

func TestRunCycleRoutesOutcomesAndRetryPolicy(t *testing.T) {
	clock := &fakeClock{now: testNow}
	repository := &fakeRepository{
		claimBatches: [][]Delivery{{
			testDelivery("delivery_01", 1),
			testDelivery("delivery_02", 1),
			testDelivery("delivery_03", 1),
			testDelivery("delivery_04", 8),
			testDelivery("delivery_05", 1),
		}},
		statuses: map[string]CompletionStatus{
			normalizeTestDeliveryID("delivery_05"): CompletionStaleLease,
		},
	}
	statusOK := 204
	statusBusy := 503
	sender := senderFunc(func(
		_ context.Context,
		delivery Delivery,
	) (SendResult, error) {
		switch delivery.DeliveryID {
		case normalizeTestDeliveryID("delivery_01"):
			return SendResult{
				Disposition: SendDelivered,
				HTTPStatus:  &statusOK,
			}, nil
		case normalizeTestDeliveryID("delivery_02"),
			normalizeTestDeliveryID("delivery_04"),
			normalizeTestDeliveryID("delivery_05"):
			return SendResult{
				Disposition: SendRetryable,
				HTTPStatus:  &statusBusy,
				ErrorCode:   "HTTP_503",
			}, nil
		case normalizeTestDeliveryID("delivery_03"):
			return SendResult{
				Disposition: SendTerminal,
				ErrorCode:   "ENDPOINT_DISABLED",
			}, nil
		default:
			t.Fatal("unexpected delivery")
			return SendResult{}, nil
		}
	})
	runner := newTestRunner(t, repository, sender, clock, 5, 5)

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.claimed != 5 ||
		result.delivered != 1 ||
		result.retryScheduled != 1 ||
		result.terminal != 2 ||
		result.staleLease != 1 ||
		!result.saturated {
		t.Fatalf("cycle result = %+v", result)
	}

	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.completions) != 5 {
		t.Fatalf("completion count = %d", len(repository.completions))
	}
	byID := make(map[string]Completion, len(repository.completions))
	for _, completion := range repository.completions {
		byID[completion.DeliveryID] = completion
		if completion.Lease.Owner != testLeaseOwner ||
			completion.Lease.Generation != 1 {
			t.Fatalf("completion fence = %+v", completion.Lease)
		}
	}
	retry := byID[normalizeTestDeliveryID("delivery_02")]
	if retry.Outcome != CompletionRetryable ||
		retry.NextAttemptAt == nil ||
		!retry.NextAttemptAt.Equal(testNow) {
		t.Fatalf("retry completion = %+v", retry)
	}
	exhausted := byID[normalizeTestDeliveryID("delivery_04")]
	if exhausted.Outcome != CompletionTerminal ||
		!exhausted.Exhausted ||
		exhausted.NextAttemptAt != nil {
		t.Fatalf("exhausted completion = %+v", exhausted)
	}
}

func TestRunCycleUsesBoundedConcurrencyAndBatchWaves(t *testing.T) {
	clock := &fakeClock{now: testNow}
	first := []Delivery{
		testDelivery("delivery_11", 1),
		testDelivery("delivery_12", 1),
		testDelivery("delivery_13", 1),
	}
	second := []Delivery{
		testDelivery("delivery_14", 1),
		testDelivery("delivery_15", 1),
	}
	repository := &fakeRepository{claimBatches: [][]Delivery{first, second}}
	var active atomic.Int32
	var maximum atomic.Int32
	sender := senderFunc(func(
		_ context.Context,
		_ Delivery,
	) (SendResult, error) {
		current := active.Add(1)
		for current > maximum.Load() && !maximum.CompareAndSwap(
			maximum.Load(),
			current,
		) {
		}
		time.Sleep(10 * time.Millisecond)
		active.Add(-1)
		status := 200
		return SendResult{
			Disposition: SendDelivered,
			HTTPStatus:  &status,
		}, nil
	})
	runner := newTestRunner(t, repository, sender, clock, 5, 3)

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.claimed != 5 || result.delivered != 5 || !result.saturated {
		t.Fatalf("cycle result = %+v", result)
	}
	if maximum.Load() > 3 || maximum.Load() < 2 {
		t.Fatalf("maximum concurrency = %d", maximum.Load())
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.claimRequests) != 2 ||
		repository.claimRequests[0].Limit != 3 ||
		repository.claimRequests[1].Limit != 2 {
		t.Fatalf("claim requests = %+v", repository.claimRequests)
	}
}

func TestRunCycleRejectsDuplicateDeliveryBeforeSend(t *testing.T) {
	clock := &fakeClock{now: testNow}
	duplicate := testDelivery("delivery_21", 1)
	other := testDelivery("delivery_21", 1)
	other.OutboxEventID = "018f0000-0000-7000-8000-000000000099"
	repository := &fakeRepository{
		claimBatches: [][]Delivery{{duplicate, other}},
	}
	var sent atomic.Int32
	runner := newTestRunner(
		t,
		repository,
		senderFunc(func(context.Context, Delivery) (SendResult, error) {
			sent.Add(1)
			return SendResult{}, nil
		}),
		clock,
		2,
		2,
	)

	_, err := runner.runCycle(context.Background())
	if !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("error = %v", err)
	}
	if sent.Load() != 0 {
		t.Fatalf("sent count = %d", sent.Load())
	}
}

func TestRunGracefullyCancelsInFlightSendWithoutCompletion(t *testing.T) {
	clock := &fakeClock{now: testNow}
	repository := &fakeRepository{
		claimBatches: [][]Delivery{{testDelivery("delivery_31", 1)}},
	}
	started := make(chan struct{})
	sender := senderFunc(func(
		ctx context.Context,
		_ Delivery,
	) (SendResult, error) {
		close(started)
		<-ctx.Done()
		return SendResult{}, ctx.Err()
	})
	runner := newTestRunner(t, repository, sender, clock, 1, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("send did not start")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run did not stop")
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.completions) != 0 {
		t.Fatalf("completion count = %d", len(repository.completions))
	}
}

func TestStableDeliveryAndPayloadCrossRetryBoundary(t *testing.T) {
	clock := &fakeClock{now: testNow}
	first := testDelivery("delivery_41", 1)
	second := testDelivery("delivery_41", 2)
	second.Lease.Generation = 2
	repository := &fakeRepository{
		claimBatches: [][]Delivery{{first}, {second}},
	}
	var seen []Delivery
	sender := senderFunc(func(
		_ context.Context,
		delivery Delivery,
	) (SendResult, error) {
		seen = append(seen, delivery)
		status := 503
		return SendResult{
			Disposition: SendRetryable,
			HTTPStatus:  &status,
			ErrorCode:   "HTTP_503",
		}, nil
	})
	runner := newTestRunner(t, repository, sender, clock, 1, 1)
	if _, err := runner.runCycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.runCycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 ||
		seen[0].DeliveryID != seen[1].DeliveryID ||
		seen[0].EventID != seen[1].EventID ||
		string(seen[0].Payload) != string(seen[1].Payload) ||
		string(seen[0].Secret.Ciphertext) !=
			string(seen[1].Secret.Ciphertext) {
		t.Fatalf("retry identity drifted: %+v", seen)
	}
}

func TestNewRunnerValidatesConfigurationAndSendContract(t *testing.T) {
	clock := &fakeClock{now: testNow}
	repository := &fakeRepository{}
	options := testOptions(clock, 1, 1)
	options.MaxConcurrency = 2
	if _, err := NewRunner(
		repository,
		senderFunc(func(context.Context, Delivery) (SendResult, error) {
			return SendResult{}, nil
		}),
		options,
	); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("configuration error = %v", err)
	}

	repository.claimBatches = [][]Delivery{{testDelivery("delivery_51", 1)}}
	runner := newTestRunner(
		t,
		repository,
		senderFunc(func(context.Context, Delivery) (SendResult, error) {
			status := 200
			return SendResult{
				Disposition: SendRetryable,
				HTTPStatus:  &status,
				ErrorCode:   "INVALID_2XX_RETRY",
			}, nil
		}),
		clock,
		1,
		1,
	)
	if _, err := runner.runCycle(context.Background()); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("send contract error = %v", err)
	}
}

func TestDeliveryPayloadBoundaryMatchesDatabaseContract(t *testing.T) {
	delivery := testDelivery("delivery_61", 1)
	prefix := []byte(`{"value":"`)
	suffix := []byte(`"}`)
	delivery.Payload = append(
		append(prefix, bytes.Repeat(
			[]byte("a"),
			MaxPayloadBytes-len(prefix)-len(suffix),
		)...),
		suffix...,
	)
	if !delivery.valid(
		testLeaseOwner,
		testNow,
		completionReserve,
		8,
	) {
		t.Fatal("maximum database payload was rejected")
	}
	delivery.Payload = append(delivery.Payload, ' ')
	if delivery.valid(
		testLeaseOwner,
		testNow,
		completionReserve,
		8,
	) {
		t.Fatal("oversized payload was accepted")
	}
}

func TestDefaultRetryScheduleMatchesDatabaseAttempts(t *testing.T) {
	want := []time.Duration{
		0,
		time.Minute,
		5 * time.Minute,
		15 * time.Minute,
		time.Hour,
		6 * time.Hour,
		24 * time.Hour,
	}
	got := DefaultRetryDelays()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("retry delays = %v, want %v", got, want)
	}
	if !validRetryDelays(got) {
		t.Fatal("default retry delays were rejected")
	}
	if validRetryDelays([]time.Duration{time.Second, time.Minute}) ||
		validRetryDelays([]time.Duration{0, 0}) {
		t.Fatal("invalid immediate retry schedule was accepted")
	}
}

func newTestRunner(
	t *testing.T,
	repository Repository,
	sender Sender,
	clock Clock,
	batchSize int,
	concurrency int,
) *Runner {
	t.Helper()
	runner, err := NewRunner(
		repository,
		sender,
		testOptions(clock, batchSize, concurrency),
	)
	if err != nil {
		t.Fatal(err)
	}
	return runner
}

func testOptions(
	clock Clock,
	batchSize int,
	concurrency int,
) RunnerOptions {
	return RunnerOptions{
		PollInterval:   time.Second,
		RunTimeout:     2 * time.Second,
		SendTimeout:    500 * time.Millisecond,
		LeaseDuration:  5 * time.Second,
		BatchSize:      batchSize,
		MaxConcurrency: concurrency,
		InitialBackoff: 100 * time.Millisecond,
		StaleAfter:     4 * time.Second,
		LeaseOwner:     testLeaseOwner,
		Clock:          clock,
		Jitter:         func(time.Duration) time.Duration { return 0 },
		Logger: slog.New(
			slog.NewJSONHandler(io.Discard, nil),
		),
	}
}

const testLeaseOwner = "018f0000-0000-7000-8000-000000000001"

func testDelivery(deliveryID string, attempt int) Delivery {
	return Delivery{
		DeliveryUUID:             "018f0000-0000-7000-8000-000000000009",
		DeliveryID:               normalizeTestDeliveryID(deliveryID),
		OutboxEventID:            "018f0000-0000-7000-8000-000000000010",
		EventID:                  "evt_00000000000000000000000000000001",
		EventType:                "payment.paid",
		MerchantID:               "018f0000-0000-7000-8000-000000000020",
		StoreID:                  "018f0000-0000-7000-8000-000000000030",
		InvoiceID:                "018f0000-0000-7000-8000-000000000040",
		EndpointID:               "018f0000-0000-7000-8000-000000000050",
		CallbackURL:              "https://merchant.example/webhooks/w2cpay",
		ProtocolSignatureVersion: "v1",
		SecretVersion:            1,
		Payload: []byte(
			`{"id":"evt_00000000000000000000000000000001"}`,
		),
		Secret: SecretEnvelope{
			EnvelopeVersion: 1,
			Ciphertext: []byte(
				"0123456789abcdef0123456789abcdef0123456789abcdef",
			),
			Nonce:      []byte("0123456789ab"),
			KeyVersion: 1,
		},
		AttemptCount:     attempt,
		RequestTimestamp: testNow.Unix(),
		CreatedAt:        testNow.Add(-time.Minute),
		Lease: LeaseFence{
			Owner:      testLeaseOwner,
			Generation: 1,
			ExpiresAt:  testNow.Add(5 * time.Second),
		},
	}
}

func normalizeTestDeliveryID(value string) string {
	if len(value) == len("delivery_00") {
		return "whd_000000000000000000000000000000" + value[len(value)-2:]
	}
	return value
}
