package finalityanchorwitnesscoordinatorpgv1

import (
	"context"
	"errors"
	"regexp"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	assembly "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblyv2"
)

type deliveryStoreStubV1 struct {
	claim       deliveryClaimV1
	claimErr    error
	renewed     bool
	renewCalls  int
	finishCalls int
	result      string
	retry       time.Duration
}

func (stub *deliveryStoreStubV1) Claim(context.Context) (deliveryClaimV1, error) {
	return stub.claim, stub.claimErr
}

func (stub *deliveryStoreStubV1) Renew(context.Context, deliveryClaimV1) (bool, error) {
	stub.renewCalls++
	return stub.renewed, nil
}

func (stub *deliveryStoreStubV1) Finish(
	_ context.Context,
	_ deliveryClaimV1,
	result string,
	retry time.Duration,
) (bool, error) {
	stub.finishCalls++
	stub.result, stub.retry = result, retry
	return true, nil
}

type deliveryLifecycleStubV1 struct {
	admitErr   error
	admitCalls int
}

func (*deliveryLifecycleStubV1) StartExactPaid(
	context.Context,
	finalityanchorwitnessadmissionv2.IntentHandleV2,
	finalityanchorwitnessadmissionv2.ExpectedConsumptionV2,
) (assembly.ExactPaidWorkflowLifecycleResultV1, error) {
	return assembly.ExactPaidWorkflowLifecycleResultV1{}, errors.New("unexpected start")
}

func (*deliveryLifecycleStubV1) ContinueExactPaid(
	context.Context,
	assembly.ExactPaidWorkflowContinuationV1,
) (assembly.ExactPaidWorkflowLifecycleResultV1, error) {
	return assembly.ExactPaidWorkflowLifecycleResultV1{}, errors.New("unexpected continue")
}

func (stub *deliveryLifecycleStubV1) admitExactPaid(
	context.Context,
	finalityanchorwitnessadmissionv2.IntentHandleV2,
	finalityanchorexactledgerv2.RecordV2,
) error {
	stub.admitCalls++
	return stub.admitErr
}

func TestDeliveryAdmissionIsASeparateRenewedCycleV1(t *testing.T) {
	store := &deliveryStoreStubV1{renewed: true}
	lifecycle := &deliveryLifecycleStubV1{}
	runner, err := newDeliveryRunnerV1(store, lifecycle, 7*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	runner.active = &deliveryClaimV1{
		intentID: "intent.delivery.test", generation: 3, hasAdmission: true,
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err = runner.RunCycle(ctx); err != nil {
		t.Fatal(err)
	}
	if store.renewCalls != 1 || lifecycle.admitCalls != 1 || store.finishCalls != 1 ||
		store.result != "ADMISSION_ADVANCED" || store.retry != 0 || runner.active != nil {
		t.Fatalf(
			"renew/admit/finish/result/retry/active=%d/%d/%d/%s/%s/%v",
			store.renewCalls, lifecycle.admitCalls, store.finishCalls,
			store.result, store.retry, runner.active,
		)
	}
}

func TestDeliveryAdmissionUnknownReleasesForAuthoritativeResolutionV1(t *testing.T) {
	store := &deliveryStoreStubV1{renewed: true}
	lifecycle := &deliveryLifecycleStubV1{admitErr: &finalityanchorwitnessadmissionv2.FailureV2{
		Class: finalityanchorwitnessadmissionv2.FailureUnknownCommitV2,
	}}
	runner, err := newDeliveryRunnerV1(store, lifecycle, 9*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	runner.active = &deliveryClaimV1{
		intentID: "intent.delivery.unknown", generation: 4, hasAdmission: true,
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err = runner.RunCycle(ctx); err != nil {
		t.Fatal(err)
	}
	if store.result != "UNAVAILABLE" || store.retry != 9*time.Second ||
		store.finishCalls != 1 || runner.active != nil {
		t.Fatalf("result/retry/finish/active=%s/%s/%d/%v",
			store.result, store.retry, store.finishCalls, runner.active)
	}
}

func TestDeliveryNoWorkIsAHealthyCycleV1(t *testing.T) {
	store := &deliveryStoreStubV1{claimErr: errDeliveryNoWorkV1}
	runner, err := newDeliveryRunnerV1(store, &deliveryLifecycleStubV1{}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err = runner.RunCycle(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestDeliveryReadinessWaitsForFirstSuccessfulCycleV1(t *testing.T) {
	store := &deliveryStoreStubV1{claimErr: errDeliveryNoWorkV1}
	runner, err := newDeliveryRunnerV1(store, &deliveryLifecycleStubV1{}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-runner.InitialDone():
		t.Fatal("delivery runner was ready before its first cycle")
	default:
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx, time.Second, time.Second) }()
	select {
	case <-runner.InitialDone():
	case <-time.After(time.Second):
		t.Fatal("delivery runner did not publish initial-cycle readiness")
	}
	cancel()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func TestDeliveryWorkerIdentityAndConfigurationAreBoundedV1(t *testing.T) {
	workerID, err := newDeliveryWorkerIDV1()
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(workerID) {
		t.Fatalf("worker ID is not an RFC4122 version-4 UUID: %q", workerID)
	}
	if _, err = newDeliveryRunnerV1(nil, &deliveryLifecycleStubV1{}, time.Second); !errors.Is(err, ErrDeliveryConfigurationV1) {
		t.Fatalf("nil store accepted: %v", err)
	}
	if _, err = newDeliveryRunnerV1(
		&deliveryStoreStubV1{}, &deliveryLifecycleStubV1{}, 6*time.Minute,
	); !errors.Is(err, ErrDeliveryConfigurationV1) {
		t.Fatalf("oversized retry accepted: %v", err)
	}
}
