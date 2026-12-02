// Package finalityanchorwitnesscoordinatorpgv1 owns the three isolated
// PostgreSQL pools and the lifecycle of the V28 exact-paid coordinator.
package finalityanchorwitnesscoordinatorpgv1

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	assemblypg "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblyexactpaidpgv1"
	assembly "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblyv2"
)

const (
	admissionLoginRoleV1     = "w2cpay_fa_admission_login"
	fenceConsumptionLoginV1  = "w2cpay_fa_fence_consumption_login"
	exactPaidWorkflowLoginV1 = "w2cpay_fa_exact_paid_workflow_login"
	coordinatorApplicationV1 = "w2cpay/finality-exact-paid-coordinator"
	maximumPoolConnectionsV1 = int32(8)
	minimumPoolConnectionsV1 = int32(2)
	// "W2CPAYFL" is a signed-safe, database-local singleton domain for the
	// finality exact-paid coordinator. This lease cannot replace the external
	// authority lease required to exclude split-brain across distinct primaries.
	coordinatorLeaseKeyV1 = int64(0x573243504159464c)
)

var (
	ErrInvalidConfigurationV1 = errors.New("invalid finality exact-paid coordinator configuration")
	ErrRuntimeIdentityV1      = errors.New("finality exact-paid runtime database identity rejected")
	ErrRuntimeDatabaseV1      = errors.New("finality exact-paid runtime database binding rejected")
	ErrRuntimeBindingV1       = errors.New("finality exact-paid runtime authority binding rejected")
	ErrRuntimeTransportV1     = errors.New("finality exact-paid runtime database transport rejected")
	ErrCoordinatorLeaseV1     = errors.New("finality exact-paid coordinator database lease rejected")
	ErrCoordinatorDrainingV1  = errors.New("finality exact-paid coordinator is draining")
)

type ConfigV1 struct {
	AdmissionDatabaseURL        string
	FenceConsumptionDatabaseURL string
	ExactPaidDatabaseURL        string
	PoolMaxConnections          int32
	PrincipalID                 string
	BusinessRootID              string
	Environment                 string
}

type runtimeIdentityObservationV1 struct {
	sessionRole         string
	currentRole         string
	canLogin            bool
	inherit             bool
	superuser           bool
	createDB            bool
	createRole          bool
	replication         bool
	bypassRLS           bool
	membership          bool
	inRecovery          bool
	transactionReadOnly string
	defaultReadOnly     string
}

type runtimeDatabaseBindingV1 struct {
	databaseName     string
	databaseOID      int64
	systemIdentifier uint64
	serverVersion    int32
}

func (binding runtimeDatabaseBindingV1) validV1() bool {
	return binding.databaseName != "" &&
		binding.databaseOID > 0 &&
		binding.systemIdentifier > 0 &&
		binding.serverVersion >= 160000 && binding.serverVersion < 170000
}

func (observation runtimeIdentityObservationV1) validV1(expectedRole string) bool {
	return expectedRole != "" &&
		observation.sessionRole == expectedRole &&
		observation.currentRole == expectedRole &&
		observation.canLogin &&
		!observation.inherit &&
		!observation.superuser &&
		!observation.createDB &&
		!observation.createRole &&
		!observation.replication &&
		!observation.bypassRLS &&
		!observation.membership &&
		!observation.inRecovery &&
		observation.transactionReadOnly == "off" &&
		observation.defaultReadOnly == "off"
}

type lifecycleCoordinatorV1 interface {
	StartExactPaid(
		context.Context,
		finalityanchorwitnessadmissionv2.IntentHandleV2,
		finalityanchorwitnessadmissionv2.ExpectedConsumptionV2,
	) assembly.ExactPaidWorkflowLifecycleResultV1
	ContinueExactPaid(
		context.Context,
		assembly.ExactPaidWorkflowContinuationV1,
	) assembly.ExactPaidWorkflowLifecycleResultV1
	AdmitExactPaid(
		context.Context,
		finalityanchorwitnessadmissionv2.IntentHandleV2,
		finalityanchorexactledgerv2.RecordV2,
	) error
}

type ServiceV1 struct {
	mu           sync.Mutex
	leaseMu      sync.Mutex
	coordinator  lifecycleCoordinatorV1
	pools        [3]*pgxpool.Pool
	lease        *pgxpool.Conn
	leaseBound   bool
	database     runtimeDatabaseBindingV1
	bindingBound bool
	principalID  string
	businessRoot string
	accepting    bool
	active       uint64
	drained      chan struct{}
	drainClosed  bool
	closeOnce    sync.Once
	closeErr     error
}

// Open creates and verifies three distinct capability pools before publishing
// the coordinator. No partially opened service is returned.
func Open(ctx context.Context, config ConfigV1) (*ServiceV1, error) {
	if ctx == nil || ctx.Err() != nil || config.PrincipalID == "" ||
		config.BusinessRootID == "" || config.AdmissionDatabaseURL == "" ||
		config.FenceConsumptionDatabaseURL == "" || config.ExactPaidDatabaseURL == "" ||
		!runtimeEnvironmentValidV1(config.Environment) ||
		config.PoolMaxConnections < minimumPoolConnectionsV1 ||
		config.PoolMaxConnections > maximumPoolConnectionsV1 {
		return nil, ErrInvalidConfigurationV1
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, ErrInvalidConfigurationV1
	}

	urls := [...]string{
		config.AdmissionDatabaseURL,
		config.FenceConsumptionDatabaseURL,
		config.ExactPaidDatabaseURL,
	}
	roles := [...]string{
		admissionLoginRoleV1,
		fenceConsumptionLoginV1,
		exactPaidWorkflowLoginV1,
	}
	allowInsecureTransport := config.Environment == "development" || config.Environment == "test"
	var pools [3]*pgxpool.Pool
	closeOpened := func() {
		for index := len(pools) - 1; index >= 0; index-- {
			if pools[index] != nil {
				pools[index].Close()
			}
		}
	}
	for index := range urls {
		pool, err := openVerifiedPoolV1(
			ctx, urls[index], roles[index], config.PoolMaxConnections, index,
			allowInsecureTransport,
		)
		if err != nil {
			closeOpened()
			return nil, err
		}
		pools[index] = pool
	}
	databaseBinding, err := verifyRuntimeDatabasePoolsV1(ctx, pools)
	if err != nil {
		closeOpened()
		return nil, err
	}
	if err = verifyRuntimeBindingsPoolsV1(
		ctx, pools, config.PrincipalID, config.BusinessRootID,
	); err != nil {
		closeOpened()
		return nil, err
	}

	coordinator, err := assemblypg.NewRuntimeV1(
		pools[0], pools[1], pools[2],
		assemblypg.ConfigV1{
			PrincipalID: config.PrincipalID, BusinessRootID: config.BusinessRootID,
		},
	)
	if err != nil {
		closeOpened()
		return nil, fmt.Errorf("%w: compose exact-paid coordinator", ErrInvalidConfigurationV1)
	}
	lease, err := acquireCoordinatorLeaseV1(ctx, pools[2])
	if err != nil {
		closeOpened()
		return nil, err
	}
	return newRuntimeServiceV1(
		coordinator,
		pools,
		lease,
		databaseBinding,
		config.PrincipalID,
		config.BusinessRootID,
	), nil
}

func runtimeEnvironmentValidV1(environment string) bool {
	switch environment {
	case "development", "test", "staging", "production":
		return true
	default:
		return false
	}
}

func verifyRuntimeBindingsPoolsV1(
	ctx context.Context,
	pools [3]*pgxpool.Pool,
	principalID string,
	businessRootID string,
) error {
	if ctx == nil || principalID == "" || businessRootID == "" {
		return ErrRuntimeBindingV1
	}
	profiles := runtimeCapabilityProfilesV1()
	for index, pool := range pools {
		if pool == nil || index >= len(profiles) {
			return fmt.Errorf("%w: pool %d", ErrRuntimeBindingV1, index)
		}
		connection, err := pool.Acquire(ctx)
		if err != nil {
			return fmt.Errorf("%w: acquire pool %d", ErrRuntimeBindingV1, index)
		}
		argument := principalID
		if index == 2 {
			argument = businessRootID
		}
		var healthy bool
		err = connection.QueryRow(
			ctx, profiles[index].healthQuery, argument,
		).Scan(&healthy)
		if err == nil && !healthy {
			err = ErrRuntimeBindingV1
		}
		if err == nil && index == 2 {
			err = verifyRuntimeCutoverV1(ctx, connection.Conn())
		}
		connection.Release()
		if err != nil {
			return fmt.Errorf("%w: pool %d", ErrRuntimeBindingV1, index)
		}
	}
	return nil
}

func verifyRuntimeCutoverV1(ctx context.Context, connection *pgx.Conn) error {
	if ctx == nil || connection == nil {
		return ErrRuntimeBindingV1
	}
	const query = `WITH legacy_matcher AS (
  SELECT procedure_row.oid
  FROM pg_catalog.pg_proc AS procedure_row
  JOIN pg_catalog.pg_namespace AS namespace_row
    ON namespace_row.oid=procedure_row.pronamespace
  WHERE namespace_row.nspname='payments'
    AND procedure_row.proname='process_finalized_tron_exact_matches_v1'
    AND procedure_row.pronargs=1
    AND procedure_row.proargtypes[0]='pg_catalog.int4'::pg_catalog.regtype
), invoice AS (
  SELECT relation_row.oid
  FROM pg_catalog.pg_class AS relation_row
  JOIN pg_catalog.pg_namespace AS namespace_row
    ON namespace_row.oid=relation_row.relnamespace
  WHERE namespace_row.nspname='payments'
    AND relation_row.relname='invoices'
    AND relation_row.relkind IN ('r','p')
), allocation AS (
  SELECT relation_row.oid
  FROM pg_catalog.pg_class AS relation_row
  JOIN pg_catalog.pg_namespace AS namespace_row
    ON namespace_row.oid=relation_row.relnamespace
  WHERE namespace_row.nspname='payments'
    AND relation_row.relname='payment_allocations'
    AND relation_row.relkind IN ('r','p')
), allocation_assertion AS (
  SELECT procedure_row.oid
  FROM pg_catalog.pg_proc AS procedure_row
  JOIN pg_catalog.pg_namespace AS namespace_row
    ON namespace_row.oid=procedure_row.pronamespace
  WHERE namespace_row.nspname=
    'w2cpay_finality_anchor_witness_workflow_authority_pg_v2'
    AND procedure_row.proname='_assert_v28_exact_paid_allocation_v1'
    AND procedure_row.pronargs=0
)
SELECT
  (SELECT pg_catalog.count(*)=1 AND pg_catalog.bool_and(
     NOT pg_catalog.has_function_privilege(
       'w2cpay_matcher',legacy_matcher.oid,'EXECUTE'
     )
   ) FROM legacy_matcher),
  EXISTS (
    SELECT 1
    FROM pg_catalog.pg_trigger AS trigger_row
    WHERE trigger_row.tgrelid IN (SELECT invoice.oid FROM invoice)
      AND trigger_row.tgname='trg_invoice_create_fulfillment_hold'
      AND trigger_row.tgenabled='D'
      AND NOT trigger_row.tgisinternal
  ),
  EXISTS (
    SELECT 1
    FROM pg_catalog.pg_trigger AS trigger_row
    WHERE trigger_row.tgrelid IN (SELECT allocation.oid FROM allocation)
      AND trigger_row.tgname='ct_assert_v28_payment_allocation'
      AND trigger_row.tgenabled='O'
      AND trigger_row.tgdeferrable
      AND trigger_row.tginitdeferred
      AND trigger_row.tgfoid IN (
        SELECT allocation_assertion.oid FROM allocation_assertion
      )
  )`
	var matcherDisabled, legacyTriggerDisabled, allocationTriggerExact bool
	if err := connection.QueryRow(ctx, query).Scan(
		&matcherDisabled,
		&legacyTriggerDisabled,
		&allocationTriggerExact,
	); err != nil || !matcherDisabled || !legacyTriggerDisabled || !allocationTriggerExact {
		return ErrRuntimeBindingV1
	}
	return nil
}

func observeRuntimeDatabaseV1(
	ctx context.Context,
	connection *pgx.Conn,
) (runtimeDatabaseBindingV1, error) {
	if ctx == nil || connection == nil {
		return runtimeDatabaseBindingV1{}, ErrRuntimeDatabaseV1
	}
	const query = `SELECT
database.datname::text,
database.oid::bigint,
control.system_identifier::text,
pg_catalog.current_setting('server_version_num')::integer
FROM pg_catalog.pg_database AS database
CROSS JOIN pg_catalog.pg_control_system() AS control
WHERE database.datname=pg_catalog.current_database()`
	var binding runtimeDatabaseBindingV1
	var systemIdentifier string
	if err := connection.QueryRow(ctx, query).Scan(
		&binding.databaseName,
		&binding.databaseOID,
		&systemIdentifier,
		&binding.serverVersion,
	); err != nil {
		return runtimeDatabaseBindingV1{}, ErrRuntimeDatabaseV1
	}
	parsedSystemIdentifier, err := strconv.ParseUint(systemIdentifier, 10, 64)
	if err != nil {
		return runtimeDatabaseBindingV1{}, ErrRuntimeDatabaseV1
	}
	binding.systemIdentifier = parsedSystemIdentifier
	if !binding.validV1() {
		return runtimeDatabaseBindingV1{}, ErrRuntimeDatabaseV1
	}
	return binding, nil
}

func verifyRuntimeDatabasePoolsV1(
	ctx context.Context,
	pools [3]*pgxpool.Pool,
) (runtimeDatabaseBindingV1, error) {
	var expected runtimeDatabaseBindingV1
	for index, pool := range pools {
		if pool == nil {
			return runtimeDatabaseBindingV1{}, fmt.Errorf(
				"%w: pool %d", ErrRuntimeDatabaseV1, index,
			)
		}
		connection, err := pool.Acquire(ctx)
		if err != nil {
			return runtimeDatabaseBindingV1{}, fmt.Errorf(
				"%w: acquire pool %d", ErrRuntimeDatabaseV1, index,
			)
		}
		observed, observeErr := observeRuntimeDatabaseV1(ctx, connection.Conn())
		connection.Release()
		if observeErr != nil || (index > 0 && observed != expected) {
			return runtimeDatabaseBindingV1{}, fmt.Errorf(
				"%w: pool %d", ErrRuntimeDatabaseV1, index,
			)
		}
		if index == 0 {
			expected = observed
		}
	}
	return expected, nil
}

func acquireCoordinatorLeaseV1(ctx context.Context, pool *pgxpool.Pool) (*pgxpool.Conn, error) {
	if ctx == nil || pool == nil {
		return nil, ErrCoordinatorLeaseV1
	}
	connection, err := pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: acquire workflow lease session", ErrCoordinatorLeaseV1)
	}
	var acquired bool
	err = connection.QueryRow(
		ctx,
		`SELECT pg_catalog.pg_try_advisory_lock($1::bigint)`,
		coordinatorLeaseKeyV1,
	).Scan(&acquired)
	if err != nil || !acquired {
		connection.Release()
		return nil, ErrCoordinatorLeaseV1
	}
	return connection, nil
}

func coordinatorLeaseHeldV1(ctx context.Context, connection *pgx.Conn) error {
	if ctx == nil || connection == nil {
		return ErrCoordinatorLeaseV1
	}
	const query = `SELECT EXISTS (
  SELECT 1
  FROM pg_catalog.pg_locks AS held
  WHERE held.locktype='advisory'
    AND held.pid=pg_catalog.pg_backend_pid()
    AND held.database=(
      SELECT database.oid
      FROM pg_catalog.pg_database AS database
      WHERE database.datname=pg_catalog.current_database()
    )
    AND held.classid::bigint=(($1::bigint >> 32) & 4294967295)
    AND held.objid::bigint=($1::bigint & 4294967295)
    AND held.objsubid=1
    AND held.mode='ExclusiveLock'
    AND held.granted
)`
	var held bool
	if err := connection.QueryRow(ctx, query, coordinatorLeaseKeyV1).Scan(&held); err != nil || !held {
		return ErrCoordinatorLeaseV1
	}
	return nil
}

func openVerifiedPoolV1(
	ctx context.Context,
	databaseURL string,
	expectedRole string,
	maximumConnections int32,
	poolIndex int,
	allowInsecureTransport bool,
) (*pgxpool.Pool, error) {
	config, err := preparePoolConfigForTransportV1(
		databaseURL, expectedRole, maximumConnections, poolIndex,
		allowInsecureTransport,
	)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("%w: open pool %d", ErrRuntimeIdentityV1, poolIndex)
	}
	if err = pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf(
			"%w: verify pool %d: %v",
			ErrRuntimeIdentityV1,
			poolIndex,
			err,
		)
	}
	return pool, nil
}

func preparePoolConfigV1(
	databaseURL string,
	expectedRole string,
	maximumConnections int32,
	poolIndex int,
) (*pgxpool.Config, error) {
	return preparePoolConfigForTransportV1(
		databaseURL, expectedRole, maximumConnections, poolIndex, false,
	)
}

func preparePoolConfigForTransportV1(
	databaseURL string,
	expectedRole string,
	maximumConnections int32,
	poolIndex int,
	allowInsecureTransport bool,
) (*pgxpool.Config, error) {
	profile, profileOK := runtimeCapabilityProfileForRoleV1(expectedRole)
	config, err := pgxpool.ParseConfig(databaseURL)
	if !profileOK || err != nil || config == nil || config.ConnConfig == nil ||
		config.ConnConfig.User != expectedRole {
		return nil, fmt.Errorf("%w: pool %d connection configuration", ErrRuntimeIdentityV1, poolIndex)
	}
	if !allowInsecureTransport && !verifiedRuntimeTransportV1(config) {
		return nil, fmt.Errorf("%w: pool %d", ErrRuntimeTransportV1, poolIndex)
	}
	if maximumConnections < minimumPoolConnectionsV1 || maximumConnections > maximumPoolConnectionsV1 {
		return nil, fmt.Errorf("%w: pool %d max_conns", ErrInvalidConfigurationV1, poolIndex)
	}
	config.MaxConns = maximumConnections
	config.ConnConfig.RuntimeParams["application_name"] = coordinatorApplicationV1
	config.ConnConfig.RuntimeParams["search_path"] = "pg_catalog"
	priorAfterConnect := config.AfterConnect
	config.AfterConnect = func(connectionContext context.Context, connection *pgx.Conn) error {
		if priorAfterConnect != nil {
			if priorErr := priorAfterConnect(connectionContext, connection); priorErr != nil {
				return priorErr
			}
		}
		if identityErr := verifyRuntimeIdentityV1(
			connectionContext, connection, expectedRole,
		); identityErr != nil {
			return identityErr
		}
		return verifyRuntimeCapabilityV1(connectionContext, connection, profile)
	}
	return config, nil
}

func verifiedRuntimeTransportV1(config *pgxpool.Config) bool {
	if config == nil || config.ConnConfig == nil ||
		config.ConnConfig.TLSConfig == nil ||
		config.ConnConfig.TLSConfig.InsecureSkipVerify ||
		config.ConnConfig.TLSConfig.ServerName == "" ||
		net.ParseIP(config.ConnConfig.Host) != nil ||
		!strings.EqualFold(
			config.ConnConfig.TLSConfig.ServerName,
			config.ConnConfig.Host,
		) {
		return false
	}
	for _, fallback := range config.ConnConfig.Fallbacks {
		if fallback == nil || fallback.TLSConfig == nil ||
			fallback.TLSConfig.InsecureSkipVerify ||
			fallback.TLSConfig.ServerName == "" ||
			net.ParseIP(fallback.Host) != nil ||
			!strings.EqualFold(fallback.TLSConfig.ServerName, fallback.Host) {
			return false
		}
	}
	return true
}

func verifyRuntimeIdentityV1(ctx context.Context, connection *pgx.Conn, expectedRole string) error {
	if ctx == nil || connection == nil || expectedRole == "" {
		return ErrRuntimeIdentityV1
	}
	const query = `SELECT
session_user::text,
current_user::text,
r.rolcanlogin,
r.rolinherit,
r.rolsuper,
r.rolcreatedb,
r.rolcreaterole,
r.rolreplication,
r.rolbypassrls,
EXISTS (
  SELECT 1
  FROM pg_catalog.pg_auth_members AS m
  WHERE m.member=r.oid OR m.roleid=r.oid OR m.grantor=r.oid
),
pg_catalog.pg_is_in_recovery(),
pg_catalog.current_setting('transaction_read_only'),
pg_catalog.current_setting('default_transaction_read_only')
FROM pg_catalog.pg_roles AS r
WHERE r.rolname=session_user`
	var observation runtimeIdentityObservationV1
	err := connection.QueryRow(ctx, query).Scan(
		&observation.sessionRole,
		&observation.currentRole,
		&observation.canLogin,
		&observation.inherit,
		&observation.superuser,
		&observation.createDB,
		&observation.createRole,
		&observation.replication,
		&observation.bypassRLS,
		&observation.membership,
		&observation.inRecovery,
		&observation.transactionReadOnly,
		&observation.defaultReadOnly,
	)
	if err != nil || !observation.validV1(expectedRole) {
		return ErrRuntimeIdentityV1
	}
	return nil
}

func newServiceV1(coordinator lifecycleCoordinatorV1, pools [3]*pgxpool.Pool) *ServiceV1 {
	return &ServiceV1{
		coordinator: coordinator,
		pools:       pools,
		accepting:   coordinator != nil,
		drained:     make(chan struct{}),
	}
}

func newLeasedServiceV1(
	coordinator lifecycleCoordinatorV1,
	pools [3]*pgxpool.Pool,
	lease *pgxpool.Conn,
) *ServiceV1 {
	return newBoundLeasedServiceV1(
		coordinator, pools, lease, runtimeDatabaseBindingV1{},
	)
}

func newBoundLeasedServiceV1(
	coordinator lifecycleCoordinatorV1,
	pools [3]*pgxpool.Pool,
	lease *pgxpool.Conn,
	database runtimeDatabaseBindingV1,
) *ServiceV1 {
	return newRuntimeServiceV1(coordinator, pools, lease, database, "", "")
}

func newRuntimeServiceV1(
	coordinator lifecycleCoordinatorV1,
	pools [3]*pgxpool.Pool,
	lease *pgxpool.Conn,
	database runtimeDatabaseBindingV1,
	principalID string,
	businessRootID string,
) *ServiceV1 {
	return &ServiceV1{
		coordinator:  coordinator,
		pools:        pools,
		lease:        lease,
		leaseBound:   true,
		database:     database,
		bindingBound: principalID != "" && businessRootID != "",
		principalID:  principalID,
		businessRoot: businessRootID,
		accepting:    coordinator != nil,
		drained:      make(chan struct{}),
	}
}

// StartExactPaid is the sole fresh-operation entry. It invokes the sealed
// coordinator exactly once and does not resolve UNKNOWN internally.
func (service *ServiceV1) StartExactPaid(
	ctx context.Context,
	handle finalityanchorwitnessadmissionv2.IntentHandleV2,
	expected finalityanchorwitnessadmissionv2.ExpectedConsumptionV2,
) (assembly.ExactPaidWorkflowLifecycleResultV1, error) {
	coordinator, err := service.beginV1(ctx)
	if err != nil {
		return assembly.ExactPaidWorkflowLifecycleResultV1{}, err
	}
	defer service.finishV1()
	return coordinator.StartExactPaid(ctx, handle, expected), nil
}

// ContinueExactPaid performs one resolution invocation from an opaque
// continuation. Admission and fence consumption are not repeated.
func (service *ServiceV1) ContinueExactPaid(
	ctx context.Context,
	continuation assembly.ExactPaidWorkflowContinuationV1,
) (assembly.ExactPaidWorkflowLifecycleResultV1, error) {
	coordinator, err := service.beginV1(ctx)
	if err != nil {
		return assembly.ExactPaidWorkflowLifecycleResultV1{}, err
	}
	defer service.finishV1()
	return coordinator.ContinueExactPaid(ctx, continuation), nil
}

// admitExactPaid advances only the local Admission step selected by a sealed
// ROLLED_BACK_RESOLVE_ONLY lifecycle result. It is package-private so no
// external caller can turn arbitrary Record bytes into a second business API.
func (service *ServiceV1) admitExactPaid(
	ctx context.Context,
	handle finalityanchorwitnessadmissionv2.IntentHandleV2,
	record finalityanchorexactledgerv2.RecordV2,
) error {
	coordinator, err := service.beginV1(ctx)
	if err != nil {
		return err
	}
	defer service.finishV1()
	return coordinator.AdmitExactPaid(ctx, handle, record)
}

// Check verifies all three isolated database sessions while the service is
// accepting work. It does not invoke an authority-bearing SQL function.
func (service *ServiceV1) Check(ctx context.Context) error {
	if service == nil || ctx == nil || ctx.Err() != nil {
		return ErrCoordinatorDrainingV1
	}
	service.mu.Lock()
	accepting := service.accepting
	pools := service.pools
	database := service.database
	bindingBound := service.bindingBound
	principalID := service.principalID
	businessRootID := service.businessRoot
	service.mu.Unlock()
	if !accepting {
		return ErrCoordinatorDrainingV1
	}
	if err := service.checkCoordinatorLeaseV1(ctx); err != nil {
		return err
	}
	profiles := runtimeCapabilityProfilesV1()
	for index, pool := range pools {
		if pool == nil {
			return fmt.Errorf("%w: check pool %d", ErrRuntimeIdentityV1, index)
		}
		connection, err := pool.Acquire(ctx)
		if err != nil {
			return fmt.Errorf("%w: check pool %d", ErrRuntimeIdentityV1, index)
		}
		err = verifyRuntimeIdentityV1(ctx, connection.Conn(), profiles[index].role)
		if err == nil {
			err = verifyRuntimeCapabilityV1(ctx, connection.Conn(), profiles[index])
		}
		if err == nil {
			var observed runtimeDatabaseBindingV1
			observed, err = observeRuntimeDatabaseV1(ctx, connection.Conn())
			if err == nil && (!database.validV1() || observed != database) {
				err = ErrRuntimeDatabaseV1
			}
		}
		if err == nil {
			if !bindingBound {
				err = ErrRuntimeBindingV1
			} else {
				argument := principalID
				if index == 2 {
					argument = businessRootID
				}
				var healthy bool
				err = connection.QueryRow(
					ctx, profiles[index].healthQuery, argument,
				).Scan(&healthy)
				if err == nil && !healthy {
					err = ErrRuntimeBindingV1
				}
				if err == nil && index == 2 {
					err = verifyRuntimeCutoverV1(ctx, connection.Conn())
				}
			}
		}
		connection.Release()
		if err != nil {
			if errors.Is(err, ErrRuntimeDatabaseV1) {
				return fmt.Errorf("%w: check pool %d", ErrRuntimeDatabaseV1, index)
			}
			if errors.Is(err, ErrRuntimeBindingV1) {
				return fmt.Errorf("%w: check pool %d", ErrRuntimeBindingV1, index)
			}
			return fmt.Errorf("%w: check pool %d", ErrRuntimeIdentityV1, index)
		}
	}
	return nil
}

func (service *ServiceV1) checkCoordinatorLeaseV1(ctx context.Context) error {
	service.leaseMu.Lock()
	defer service.leaseMu.Unlock()
	service.mu.Lock()
	accepting := service.accepting
	lease := service.lease
	service.mu.Unlock()
	if !accepting {
		return ErrCoordinatorDrainingV1
	}
	if lease == nil {
		return ErrCoordinatorLeaseV1
	}
	return coordinatorLeaseHeldV1(ctx, lease.Conn())
}

func (service *ServiceV1) beginV1(ctx context.Context) (lifecycleCoordinatorV1, error) {
	if service == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrCoordinatorDrainingV1
	}
	service.mu.Lock()
	leaseBound := service.leaseBound
	bindingBound := service.bindingBound
	pools := service.pools
	principalID := service.principalID
	businessRootID := service.businessRoot
	service.mu.Unlock()
	if bindingBound {
		if err := verifyRuntimeBindingsPoolsV1(
			ctx, pools, principalID, businessRootID,
		); err != nil {
			return nil, err
		}
	}
	if leaseBound {
		if err := service.checkCoordinatorLeaseV1(ctx); err != nil {
			return nil, err
		}
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	if !service.accepting || service.coordinator == nil {
		return nil, ErrCoordinatorDrainingV1
	}
	service.active++
	return service.coordinator, nil
}

func (service *ServiceV1) finishV1() {
	service.mu.Lock()
	defer service.mu.Unlock()
	if service.active == 0 {
		panic("finality exact-paid coordinator active count underflow")
	}
	service.active--
	service.closeDrainWhenReadyV1()
}

func (service *ServiceV1) closeDrainWhenReadyV1() {
	if !service.accepting && service.active == 0 && !service.drainClosed {
		close(service.drained)
		service.drainClosed = true
	}
}

// Close rejects new operations, waits for admitted operations to return, then
// closes the three pools in reverse authority order. A deadline is mandatory.
func (service *ServiceV1) Close(ctx context.Context) error {
	if service == nil || ctx == nil || ctx.Err() != nil {
		return ErrCoordinatorDrainingV1
	}
	if _, ok := ctx.Deadline(); !ok {
		return ErrCoordinatorDrainingV1
	}
	service.mu.Lock()
	service.accepting = false
	service.closeDrainWhenReadyV1()
	drained := service.drained
	service.mu.Unlock()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-drained:
	}
	service.closeOnce.Do(func() {
		service.leaseMu.Lock()
		service.mu.Lock()
		lease := service.lease
		service.lease = nil
		service.mu.Unlock()
		if lease != nil {
			var released bool
			if err := lease.QueryRow(
				ctx,
				`SELECT pg_catalog.pg_advisory_unlock($1::bigint)`,
				coordinatorLeaseKeyV1,
			).Scan(&released); err != nil || !released {
				service.closeErr = ErrCoordinatorLeaseV1
			}
			lease.Release()
		}
		service.leaseMu.Unlock()
		for index := len(service.pools) - 1; index >= 0; index-- {
			if service.pools[index] != nil {
				service.pools[index].Close()
			}
		}
	})
	return service.closeErr
}
