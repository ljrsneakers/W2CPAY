package finalityanchorwitnesscoordinatorpgv1

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	assembly "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblyv2"
)

type blockingCoordinatorV1 struct {
	mu        sync.Mutex
	starts    int
	continues int
	entered   chan struct{}
	release   chan struct{}
}

func (value *blockingCoordinatorV1) StartExactPaid(
	context.Context,
	finalityanchorwitnessadmissionv2.IntentHandleV2,
	finalityanchorwitnessadmissionv2.ExpectedConsumptionV2,
) assembly.ExactPaidWorkflowLifecycleResultV1 {
	value.mu.Lock()
	value.starts++
	value.mu.Unlock()
	value.entered <- struct{}{}
	<-value.release
	return assembly.ExactPaidWorkflowLifecycleResultV1{}
}

func (value *blockingCoordinatorV1) ContinueExactPaid(
	context.Context,
	assembly.ExactPaidWorkflowContinuationV1,
) assembly.ExactPaidWorkflowLifecycleResultV1 {
	value.mu.Lock()
	value.continues++
	value.mu.Unlock()
	return assembly.ExactPaidWorkflowLifecycleResultV1{}
}

func (value *blockingCoordinatorV1) AdmitExactPaid(
	context.Context,
	finalityanchorwitnessadmissionv2.IntentHandleV2,
	finalityanchorexactledgerv2.RecordV2,
) error {
	return nil
}

func TestServiceDrainRejectsNewAndWaitsForAdmittedOperationV1(t *testing.T) {
	coordinator := &blockingCoordinatorV1{
		entered: make(chan struct{}, 1), release: make(chan struct{}),
	}
	service := newServiceV1(coordinator, [3]*pgxpool.Pool{})
	startDone := make(chan error, 1)
	go func() {
		_, err := service.StartExactPaid(
			t.Context(),
			finalityanchorwitnessadmissionv2.IntentHandleV2{},
			finalityanchorwitnessadmissionv2.ExpectedConsumptionV2{},
		)
		startDone <- err
	}()
	<-coordinator.entered

	closeContext, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	closeDone := make(chan error, 1)
	go func() { closeDone <- service.Close(closeContext) }()

	deadline := time.Now().Add(time.Second)
	for {
		service.mu.Lock()
		accepting := service.accepting
		service.mu.Unlock()
		if !accepting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("service did not stop admission")
		}
	}
	if _, err := service.ContinueExactPaid(
		t.Context(), assembly.ExactPaidWorkflowContinuationV1{},
	); !errors.Is(err, ErrCoordinatorDrainingV1) {
		t.Fatalf("draining service admitted work: %v", err)
	}
	select {
	case err := <-closeDone:
		t.Fatalf("close returned before admitted request: %v", err)
	default:
	}
	close(coordinator.release)
	if err := <-startDone; err != nil {
		t.Fatal(err)
	}
	if err := <-closeDone; err != nil {
		t.Fatal(err)
	}
	coordinator.mu.Lock()
	defer coordinator.mu.Unlock()
	if coordinator.starts != 1 || coordinator.continues != 0 {
		t.Fatalf("unexpected invocation counts: start=%d continue=%d", coordinator.starts, coordinator.continues)
	}
}

func TestServiceCloseRequiresDeadlineAndIsIdempotentV1(t *testing.T) {
	service := newServiceV1(&blockingCoordinatorV1{}, [3]*pgxpool.Pool{})
	if err := service.Close(context.Background()); !errors.Is(err, ErrCoordinatorDrainingV1) {
		t.Fatalf("deadline-free close accepted: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := service.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := service.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := service.StartExactPaid(
		t.Context(),
		finalityanchorwitnessadmissionv2.IntentHandleV2{},
		finalityanchorwitnessadmissionv2.ExpectedConsumptionV2{},
	); !errors.Is(err, ErrCoordinatorDrainingV1) {
		t.Fatalf("closed service admitted work: %v", err)
	}
}

func TestLeaseBoundServiceRejectsOperationWithoutLiveLeaseV1(t *testing.T) {
	coordinator := &blockingCoordinatorV1{
		entered: make(chan struct{}, 1), release: make(chan struct{}),
	}
	service := newLeasedServiceV1(coordinator, [3]*pgxpool.Pool{}, nil)
	if _, err := service.StartExactPaid(
		t.Context(),
		finalityanchorwitnessadmissionv2.IntentHandleV2{},
		finalityanchorwitnessadmissionv2.ExpectedConsumptionV2{},
	); !errors.Is(err, ErrCoordinatorLeaseV1) {
		t.Fatalf("lease-free production service admitted operation: %v", err)
	}
	coordinator.mu.Lock()
	defer coordinator.mu.Unlock()
	if coordinator.starts != 0 {
		t.Fatalf("coordinator invoked without lease: %d", coordinator.starts)
	}
}

func TestBindingBoundServiceRejectsOperationBeforeCoordinatorV1(t *testing.T) {
	coordinator := &blockingCoordinatorV1{
		entered: make(chan struct{}, 1), release: make(chan struct{}),
	}
	service := newRuntimeServiceV1(
		coordinator,
		[3]*pgxpool.Pool{},
		nil,
		runtimeDatabaseBindingV1{},
		"principal.writer.schema56",
		"root.finality.primary",
	)
	if _, err := service.StartExactPaid(
		t.Context(),
		finalityanchorwitnessadmissionv2.IntentHandleV2{},
		finalityanchorwitnessadmissionv2.ExpectedConsumptionV2{},
	); !errors.Is(err, ErrRuntimeBindingV1) {
		t.Fatalf("binding-unverified service admitted operation: %v", err)
	}
	coordinator.mu.Lock()
	defer coordinator.mu.Unlock()
	if coordinator.starts != 0 {
		t.Fatalf("coordinator invoked before binding health: %d", coordinator.starts)
	}
}

func TestRuntimeRoleNamesAreDistinctAndNotCandidateIdentitiesV1(t *testing.T) {
	roles := []string{admissionLoginRoleV1, fenceConsumptionLoginV1, exactPaidWorkflowLoginV1}
	seen := map[string]bool{}
	for _, role := range roles {
		if role == "" || seen[role] {
			t.Fatalf("invalid runtime role inventory: %v", roles)
		}
		seen[role] = true
		if strings.Contains(role, "runtime_a") {
			t.Fatalf("candidate role promoted: %s", role)
		}
	}
}

func TestPoolConfigurationPinsIdentitySearchPathAndBoundedCapacityV1(t *testing.T) {
	config, err := preparePoolConfigV1(
		"postgres://w2cpay_fa_admission_login:secret@database.example/w2cpay?sslmode=verify-full",
		admissionLoginRoleV1,
		3,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	if config.ConnConfig.User != admissionLoginRoleV1 || config.MaxConns != 3 ||
		config.ConnConfig.RuntimeParams["search_path"] != "pg_catalog" ||
		config.ConnConfig.RuntimeParams["application_name"] != coordinatorApplicationV1 ||
		config.AfterConnect == nil {
		t.Fatalf("pool configuration drifted: %#v", config)
	}
	if _, err = preparePoolConfigV1(
		"postgres://candidate_runtime_a:secret@database.example/w2cpay?sslmode=verify-full",
		admissionLoginRoleV1,
		3,
		0,
	); !errors.Is(err, ErrRuntimeIdentityV1) {
		t.Fatalf("wrong DSN role accepted: %v", err)
	}
	for _, maximum := range []int32{0, 1, maximumPoolConnectionsV1 + 1} {
		if _, err = preparePoolConfigV1(
			"postgres://w2cpay_fa_admission_login:secret@database.example/w2cpay?sslmode=verify-full",
			admissionLoginRoleV1,
			maximum,
			0,
		); !errors.Is(err, ErrInvalidConfigurationV1) {
			t.Fatalf("unsafe pool maximum %d accepted: %v", maximum, err)
		}
	}
}

func TestProductionPoolTransportRequiresVerifiedHostnameTLSV1(t *testing.T) {
	const prefix = "postgres://w2cpay_fa_admission_login:secret@database.example/w2cpay?sslmode="
	for _, mode := range []string{"disable", "allow", "prefer", "require", "verify-ca"} {
		if _, err := preparePoolConfigV1(
			prefix+mode, admissionLoginRoleV1, 2, 0,
		); !errors.Is(err, ErrRuntimeTransportV1) {
			t.Fatalf("unsafe production transport %s accepted: %v", mode, err)
		}
	}
	if _, err := preparePoolConfigV1(
		"postgres://w2cpay_fa_admission_login:secret@127.0.0.1/w2cpay?sslmode=verify-full",
		admissionLoginRoleV1,
		2,
		0,
	); !errors.Is(err, ErrRuntimeTransportV1) {
		t.Fatalf("IP-address production transport accepted: %v", err)
	}
	if _, err := preparePoolConfigForTransportV1(
		prefix+"disable", admissionLoginRoleV1, 2, 0, true,
	); err != nil {
		t.Fatalf("explicit package-local test transport rejected: %v", err)
	}
}

func TestRuntimeEnvironmentInventoryIsClosedV1(t *testing.T) {
	for _, environment := range []string{"development", "test", "staging", "production"} {
		if !runtimeEnvironmentValidV1(environment) {
			t.Fatalf("known environment rejected: %s", environment)
		}
	}
	for _, environment := range []string{"", "prod", "Production", "fixture"} {
		if runtimeEnvironmentValidV1(environment) {
			t.Fatalf("unknown environment accepted: %q", environment)
		}
	}
}

func TestCoordinatorLeaseKeyIsStableSignedSafeAndDistinctV1(t *testing.T) {
	if coordinatorLeaseKeyV1 != 0x573243504159464c || coordinatorLeaseKeyV1 <= 0 {
		t.Fatalf("coordinator lease key drifted: %x", coordinatorLeaseKeyV1)
	}
	if coordinatorLeaseKeyV1 == 0x5732435041594d47 {
		t.Fatal("coordinator lease collided with W2CPAYMG migration domain")
	}
}

func TestRuntimeDatabaseBindingRequiresOneExactPG16DatabaseV1(t *testing.T) {
	valid := runtimeDatabaseBindingV1{
		databaseName:     "w2cpay",
		databaseOID:      16384,
		systemIdentifier: 7612345678901234567,
		serverVersion:    160014,
	}
	if !valid.validV1() {
		t.Fatal("valid PG16 database binding was rejected")
	}
	mutations := []func(*runtimeDatabaseBindingV1){
		func(value *runtimeDatabaseBindingV1) { value.databaseName = "" },
		func(value *runtimeDatabaseBindingV1) { value.databaseOID = 0 },
		func(value *runtimeDatabaseBindingV1) { value.systemIdentifier = 0 },
		func(value *runtimeDatabaseBindingV1) { value.serverVersion = 150014 },
		func(value *runtimeDatabaseBindingV1) { value.serverVersion = 170000 },
	}
	for index, mutate := range mutations {
		observed := valid
		mutate(&observed)
		if observed.validV1() {
			t.Fatalf("unsafe database binding %d was accepted: %+v", index, observed)
		}
	}
	otherCluster := valid
	otherCluster.systemIdentifier++
	otherDatabase := valid
	otherDatabase.databaseOID++
	if otherCluster == valid || otherDatabase == valid {
		t.Fatal("database binding equality ignored cluster or database identity")
	}
}

func TestRuntimeIdentityObservationRequiresDirectWritablePrimaryV1(t *testing.T) {
	valid := runtimeIdentityObservationV1{
		sessionRole:         admissionLoginRoleV1,
		currentRole:         admissionLoginRoleV1,
		canLogin:            true,
		transactionReadOnly: "off",
		defaultReadOnly:     "off",
	}
	if !valid.validV1(admissionLoginRoleV1) {
		t.Fatal("exact writable-primary runtime identity was rejected")
	}
	tests := []struct {
		name   string
		mutate func(*runtimeIdentityObservationV1)
	}{
		{name: "session role", mutate: func(value *runtimeIdentityObservationV1) {
			value.sessionRole = fenceConsumptionLoginV1
		}},
		{name: "current role", mutate: func(value *runtimeIdentityObservationV1) {
			value.currentRole = fenceConsumptionLoginV1
		}},
		{name: "membership", mutate: func(value *runtimeIdentityObservationV1) {
			value.membership = true
		}},
		{name: "superuser", mutate: func(value *runtimeIdentityObservationV1) {
			value.superuser = true
		}},
		{name: "recovery", mutate: func(value *runtimeIdentityObservationV1) {
			value.inRecovery = true
		}},
		{name: "transaction read only", mutate: func(value *runtimeIdentityObservationV1) {
			value.transactionReadOnly = "on"
		}},
		{name: "default read only", mutate: func(value *runtimeIdentityObservationV1) {
			value.defaultReadOnly = "on"
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			observation := valid
			test.mutate(&observation)
			if observation.validV1(admissionLoginRoleV1) {
				t.Fatal("unsafe runtime identity observation was accepted")
			}
		})
	}
}
