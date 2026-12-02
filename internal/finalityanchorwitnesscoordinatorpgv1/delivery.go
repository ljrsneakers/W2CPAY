package finalityanchorwitnesscoordinatorpgv1

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	assembly "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblyv2"
)

const (
	deliveryModeV1              = "ADMISSION"
	minimumDeliveryLeaseV1      = 15 * time.Second
	maximumDeliveryLeaseV1      = 5 * time.Minute
	defaultDeliveryRetryDelayV1 = 5 * time.Second
)

var (
	ErrDeliveryConfigurationV1 = errors.New("invalid finality exact-paid delivery configuration")
	ErrDeliveryInvariantV1     = errors.New("finality exact-paid delivery invariant")
	errDeliveryNoWorkV1        = errors.New("finality exact-paid delivery has no ready work")
)

const (
	claimDeliverySQLV1 = `SELECT intent_id,observed_record_raw,lease_generation
FROM w2cpay_finality_anchor_witness_admission_pg_v2.claim_v28_exact_paid_delivery_v1($1,$2,$3,$4)`
	renewDeliverySQLV1  = `SELECT w2cpay_finality_anchor_witness_admission_pg_v2.renew_v28_exact_paid_delivery_v1($1,$2,$3,$4,$5,$6)`
	finishDeliverySQLV1 = `SELECT w2cpay_finality_anchor_witness_admission_pg_v2.finish_v28_exact_paid_delivery_v1($1,$2,$3,$4,$5,$6,$7)`
)

type deliveryClaimV1 struct {
	intentID        string
	handle          finalityanchorwitnessadmissionv2.IntentHandleV2
	expected        finalityanchorwitnessadmissionv2.ExpectedConsumptionV2
	generation      int64
	admissionRecord finalityanchorexactledgerv2.RecordV2
	hasAdmission    bool
	continuation    assembly.ExactPaidWorkflowContinuationV1
	hasContinuation bool
}

type deliveryStoreV1 interface {
	Claim(context.Context) (deliveryClaimV1, error)
	Renew(context.Context, deliveryClaimV1) (bool, error)
	Finish(context.Context, deliveryClaimV1, string, time.Duration) (bool, error)
}

type deliveryLifecycleV1 interface {
	StartExactPaid(
		context.Context,
		finalityanchorwitnessadmissionv2.IntentHandleV2,
		finalityanchorwitnessadmissionv2.ExpectedConsumptionV2,
	) (assembly.ExactPaidWorkflowLifecycleResultV1, error)
	ContinueExactPaid(
		context.Context,
		assembly.ExactPaidWorkflowContinuationV1,
	) (assembly.ExactPaidWorkflowLifecycleResultV1, error)
	admitExactPaid(
		context.Context,
		finalityanchorwitnessadmissionv2.IntentHandleV2,
		finalityanchorexactledgerv2.RecordV2,
	) error
}

type postgresDeliveryStoreV1 struct {
	pool         *pgxpool.Pool
	principalID  string
	workerID     string
	leaseSeconds int32
}

type DeliveryRunnerV1 struct {
	store       deliveryStoreV1
	lifecycle   deliveryLifecycleV1
	retryDelay  time.Duration
	active      *deliveryClaimV1
	initialDone chan struct{}
	initialOnce sync.Once
}

func newPostgresDeliveryStoreV1(
	pool *pgxpool.Pool,
	principalID string,
	leaseDuration time.Duration,
) (*postgresDeliveryStoreV1, error) {
	if pool == nil || !coordinatorIdentifierOKV1(principalID) ||
		leaseDuration < minimumDeliveryLeaseV1 || leaseDuration > maximumDeliveryLeaseV1 ||
		leaseDuration%time.Second != 0 {
		return nil, ErrDeliveryConfigurationV1
	}
	workerID, err := newDeliveryWorkerIDV1()
	if err != nil {
		return nil, ErrDeliveryConfigurationV1
	}
	return &postgresDeliveryStoreV1{
		pool: pool, principalID: principalID, workerID: workerID,
		leaseSeconds: int32(leaseDuration / time.Second),
	}, nil
}

func NewDeliveryRunnerV1(
	service *ServiceV1,
	principalID string,
	leaseDuration time.Duration,
	retryDelay time.Duration,
) (*DeliveryRunnerV1, error) {
	if service == nil || retryDelay < 0 || retryDelay > maximumDeliveryLeaseV1 {
		return nil, ErrDeliveryConfigurationV1
	}
	service.mu.Lock()
	accepting := service.accepting
	admissionPool := service.pools[0]
	service.mu.Unlock()
	if !accepting || admissionPool == nil {
		return nil, ErrDeliveryConfigurationV1
	}
	store, err := newPostgresDeliveryStoreV1(admissionPool, principalID, leaseDuration)
	if err != nil {
		return nil, err
	}
	return newDeliveryRunnerV1(store, service, retryDelay)
}

func newDeliveryRunnerV1(
	store deliveryStoreV1,
	lifecycle deliveryLifecycleV1,
	retryDelay time.Duration,
) (*DeliveryRunnerV1, error) {
	if store == nil || lifecycle == nil || retryDelay < 0 || retryDelay > maximumDeliveryLeaseV1 {
		return nil, ErrDeliveryConfigurationV1
	}
	return &DeliveryRunnerV1{
		store: store, lifecycle: lifecycle, retryDelay: retryDelay,
		initialDone: make(chan struct{}),
	}, nil
}

func (runner *DeliveryRunnerV1) InitialDone() <-chan struct{} {
	if runner == nil {
		return nil
	}
	return runner.initialDone
}

// RunCycle advances at most one durable work item by exactly one caller-owned
// lifecycle invocation. A facade UNKNOWN retains only its opaque continuation;
// Admission and fence consumption are not repeated by the next cycle.
func (runner *DeliveryRunnerV1) RunCycle(ctx context.Context) error {
	if runner == nil || runner.store == nil || runner.lifecycle == nil ||
		ctx == nil || ctx.Err() != nil {
		return ErrDeliveryInvariantV1
	}
	if _, ok := ctx.Deadline(); !ok {
		return ErrDeliveryConfigurationV1
	}
	if runner.active == nil {
		claim, err := runner.store.Claim(ctx)
		if errors.Is(err, errDeliveryNoWorkV1) {
			return nil
		}
		if err != nil {
			return err
		}
		runner.active = &claim
	}
	claim := *runner.active
	var result assembly.ExactPaidWorkflowLifecycleResultV1
	var err error
	if claim.hasAdmission || claim.hasContinuation {
		renewed, renewErr := runner.store.Renew(ctx, claim)
		if renewErr != nil {
			return renewErr
		}
		if !renewed {
			runner.active = nil
			return nil
		}
	}
	if claim.hasAdmission {
		admitErr := runner.lifecycle.admitExactPaid(ctx, claim.handle, claim.admissionRecord)
		if admitErr != nil {
			failure := finalityanchorwitnessadmissionv2.ClassOfV2(admitErr)
			if failure == finalityanchorwitnessadmissionv2.FailureUnavailableV2 ||
				failure == finalityanchorwitnessadmissionv2.FailureUnknownCommitV2 {
				return runner.finishV1(ctx, claim, "UNAVAILABLE", runner.retryDelay)
			}
			return runner.finishV1(ctx, claim, "MANUAL_CONFLICT", 0)
		}
		return runner.finishV1(ctx, claim, "ADMISSION_ADVANCED", 0)
	}
	if claim.hasContinuation {
		result, err = runner.lifecycle.ContinueExactPaid(ctx, claim.continuation)
	} else {
		result, err = runner.lifecycle.StartExactPaid(ctx, claim.handle, claim.expected)
	}
	if err != nil {
		return err
	}
	return runner.applyLifecycleResultV1(ctx, claim, result)
}

// Run owns scheduling only. Each tick creates a fresh bounded caller context
// and invokes RunCycle once; it never loops inside an authority operation.
func (runner *DeliveryRunnerV1) Run(
	ctx context.Context,
	pollInterval time.Duration,
	operationTimeout time.Duration,
) error {
	if runner == nil || ctx == nil || pollInterval < time.Second ||
		operationTimeout < time.Second || operationTimeout >= minimumDeliveryLeaseV1 {
		return ErrDeliveryConfigurationV1
	}
	for {
		cycleCtx, cancel := context.WithTimeout(ctx, operationTimeout)
		err := runner.RunCycle(cycleCtx)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		runner.initialOnce.Do(func() { close(runner.initialDone) })
		timer := time.NewTimer(pollInterval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return nil
		case <-timer.C:
		}
	}
}

func (runner *DeliveryRunnerV1) applyLifecycleResultV1(
	ctx context.Context,
	claim deliveryClaimV1,
	result assembly.ExactPaidWorkflowLifecycleResultV1,
) error {
	outcome, err := result.OutcomeV1()
	if err != nil {
		return ErrDeliveryInvariantV1
	}
	status, err := outcome.StatusV1()
	if err != nil {
		return ErrDeliveryInvariantV1
	}
	switch status {
	case assembly.WorkflowRolledBackResolveOnlyV2:
		record, recordErr := outcome.RecordForLocalAdmissionV1()
		if recordErr != nil {
			return ErrDeliveryInvariantV1
		}
		claim.admissionRecord = record
		claim.hasAdmission = true
		runner.active = &claim
		return nil
	case assembly.WorkflowAppliedExactV2:
		return runner.finishV1(ctx, claim, "APPLIED_EXACT", 0)
	case assembly.WorkflowConflictManualV2:
		return runner.finishV1(ctx, claim, "MANUAL_CONFLICT", 0)
	case assembly.WorkflowUnavailableV2:
		return runner.finishV1(ctx, claim, "UNAVAILABLE", runner.retryDelay)
	case assembly.WorkflowUnknownV2:
		continuation, continuationErr := result.ContinuationV1()
		if continuationErr == nil {
			claim.continuation = continuation
			claim.hasContinuation = true
			runner.active = &claim
			return nil
		}
		return runner.finishV1(ctx, claim, "UNKNOWN", runner.retryDelay)
	default:
		return ErrDeliveryInvariantV1
	}
}

func (runner *DeliveryRunnerV1) finishV1(
	ctx context.Context,
	claim deliveryClaimV1,
	result string,
	retryDelay time.Duration,
) error {
	finished, err := runner.store.Finish(ctx, claim, result, retryDelay)
	if err != nil {
		return err
	}
	runner.active = nil
	if !finished {
		return nil
	}
	return nil
}

func (store *postgresDeliveryStoreV1) Claim(ctx context.Context) (deliveryClaimV1, error) {
	var claim deliveryClaimV1
	if store == nil || store.pool == nil || ctx == nil || ctx.Err() != nil {
		return claim, ErrDeliveryInvariantV1
	}
	var recordRaw []byte
	err := store.pool.QueryRow(
		ctx, claimDeliverySQLV1, store.principalID, deliveryModeV1,
		store.workerID, store.leaseSeconds,
	).Scan(&claim.intentID, &recordRaw, &claim.generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return deliveryClaimV1{}, errDeliveryNoWorkV1
	}
	if err != nil {
		return deliveryClaimV1{}, fmt.Errorf("%w: claim", ErrDeliveryInvariantV1)
	}
	handle, err := finalityanchorwitnessadmissionv2.NewIntentHandleV2(claim.intentID)
	if err != nil {
		return deliveryClaimV1{}, ErrDeliveryInvariantV1
	}
	record, err := finalityanchorexactledgerv2.ParseCanonicalRecordV2(recordRaw)
	if err != nil {
		return deliveryClaimV1{}, ErrDeliveryInvariantV1
	}
	expected, err := finalityanchorwitnessadmissionv2.NewExpectedConsumptionV2(record)
	if err != nil || claim.generation < 1 {
		return deliveryClaimV1{}, ErrDeliveryInvariantV1
	}
	claim.handle, claim.expected = handle, expected
	return claim, nil
}

func (store *postgresDeliveryStoreV1) Renew(
	ctx context.Context,
	claim deliveryClaimV1,
) (bool, error) {
	var renewed bool
	err := store.pool.QueryRow(
		ctx, renewDeliverySQLV1, store.principalID, deliveryModeV1,
		claim.intentID, store.workerID, claim.generation, store.leaseSeconds,
	).Scan(&renewed)
	if err != nil {
		return false, fmt.Errorf("%w: renew", ErrDeliveryInvariantV1)
	}
	return renewed, nil
}

func (store *postgresDeliveryStoreV1) Finish(
	ctx context.Context,
	claim deliveryClaimV1,
	result string,
	retryDelay time.Duration,
) (bool, error) {
	if retryDelay < 0 || retryDelay > maximumDeliveryLeaseV1 || retryDelay%time.Second != 0 {
		return false, ErrDeliveryConfigurationV1
	}
	var finished bool
	err := store.pool.QueryRow(
		ctx, finishDeliverySQLV1, store.principalID, deliveryModeV1,
		claim.intentID, store.workerID, claim.generation, result,
		int32(retryDelay/time.Second),
	).Scan(&finished)
	if err != nil {
		return false, fmt.Errorf("%w: finish", ErrDeliveryInvariantV1)
	}
	return finished, nil
}

func newDeliveryWorkerIDV1() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	return fmt.Sprintf(
		"%08x-%04x-%04x-%04x-%012x",
		raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16],
	), nil
}

func coordinatorIdentifierOKV1(value string) bool {
	if len(value) < 3 || len(value) > 128 {
		return false
	}
	for index, character := range value {
		if character >= 'a' && character <= 'z' ||
			character >= '0' && character <= '9' ||
			index > 0 && (character == '.' || character == '_' || character == ':' || character == '-') {
			continue
		}
		return false
	}
	return true
}

var _ deliveryLifecycleV1 = (*ServiceV1)(nil)
