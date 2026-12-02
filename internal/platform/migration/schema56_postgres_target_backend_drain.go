package migration

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"reflect"
	"time"
)

const (
	schema56PostgresTargetBackendDrainTotalTimeout = 30 * time.Second
	schema56PostgresTargetBackendDrainPollInterval = 100 * time.Millisecond
	schema56PostgresTargetBackendDrainZeroRounds   = 2
)

var (
	ErrSchema56PostgresTargetBackendDrainInput = errors.New(
		"schema56 target backend drain input is invalid",
	)
	ErrSchema56PostgresTargetBackendDrainFailStopped = errors.New(
		"schema56 target backend drain failed stopped",
	)
	ErrSchema56PostgresTargetBackendDrainReceipt = errors.New(
		"schema56 target backend drain receipt is invalid",
	)
)

// schema56PostgresTargetBackendDrainError intentionally does not retain the
// executor error. Driver errors may contain a DSN, target name, role, SQL text,
// or backend details. Once the connection fence has committed every unknown
// outcome is fail-stopped and must be investigated out of band.
type schema56PostgresTargetBackendDrainError struct {
	stage string
}

func (failure *schema56PostgresTargetBackendDrainError) Error() string {
	if failure == nil {
		return "<nil>"
	}
	if failure.stage == "" {
		return "schema56 target backend drain failed stopped"
	}
	return "schema56 target backend drain failed stopped at " + failure.stage
}

func (failure *schema56PostgresTargetBackendDrainError) Is(target error) bool {
	return failure != nil && target == ErrSchema56PostgresTargetBackendDrainFailStopped
}

// schema56PostgresTargetBackendDrainInput is deliberately explicit. The
// connection-fence receipt contributes C1/C2/K and durable target identity,
// while the caller must also supply the already-reserved outer and migration
// sessions. Only the four target sessions are allowlisted; K is cross-target.
type schema56PostgresTargetBackendDrainInput struct {
	ConnectionFenceReceipt  schema56DatabaseConnectionFenceReceipt
	TargetDatabaseOID       uint32
	TargetDatabaseName      string
	ClusterSystemIdentifier string
	OuterOperationLock      postgresControlSessionIdentity
	MigrationDriver         postgresControlSessionIdentity
	PreflightControlA       postgresControlSessionIdentity
	PreflightControlB       postgresControlSessionIdentity
}

type schema56PostgresTargetBackendDrainSessionObservation struct {
	Name            postgresControlSessionName
	PID             int32
	BackendStart    time.Time
	ApplicationName string
	RoleName        string
	DatabaseOID     uint32
	DatabaseName    string
}

// schema56PostgresTargetBackendDrainObservation is the decoded result of one
// fresh server-side round. The executor must not cache it across calls.
type schema56PostgresTargetBackendDrainObservation struct {
	TargetRowCount                  int64
	TargetDatabaseOID               uint32
	TargetDatabaseName              string
	TargetDatabaseOwner             string
	ClusterSystemIdentifier         string
	TargetConnectionsFenced         bool
	TargetIsTemplate                bool
	AllowlistedSessions             []schema56PostgresTargetBackendDrainSessionObservation
	AllowlistRowCount               int64
	AllowlistExact                  bool
	DrainSessionParallelismDisabled bool
	PreparedTransactions            int64
	TargetReplicationSlots          int64
	Subscriptions                   int64
	LogicalApplyBackends            int64
	NonAllowlistedBackends          int64
	TerminationAttempts             int64
	TerminationFailures             int64
}

type schema56PostgresTargetBackendDrainLiveSession struct {
	Identity                    postgresControlSessionIdentity
	MaxParallelWorkersPerGather int32
}

// schema56PostgresTargetBackendDrainExecutor must execute every round on one
// pinned member of the exact target allowlist. ExecuteFreshDrainRound scans the
// complete observation produced by schema56PostgresTargetBackendDrainSQL.
// WaitForNextDrainRound is part of the abstraction so unit tests need no wall
// clock sleeps; a production adapter must honor the supplied context/duration.
type schema56PostgresTargetBackendDrainExecutor interface {
	// ReadFreshAllowlistedSessions must query each of the four distinct pinned
	// target connections themselves. pg_stat_activity.usename cannot prove a
	// session's current_user after SET ROLE, so synthesizing these identities
	// from the drain query is forbidden.
	ReadFreshAllowlistedSessions(
		context.Context,
	) ([]schema56PostgresTargetBackendDrainLiveSession, error)
	ExecuteFreshDrainRound(
		context.Context,
		string,
		...any,
	) (schema56PostgresTargetBackendDrainObservation, error)
	WaitForNextDrainRound(context.Context, time.Duration) error
}

// schema56PostgresTargetBackendDrainReceipt contains no admission boolean and
// cannot authorize ALLOW_CONNECTIONS true. It proves only that a valid durable
// fence receipt was followed by two consecutive fresh zero-backend rounds.
type schema56PostgresTargetBackendDrainReceipt struct {
	targetDatabaseOID        uint32
	targetDatabaseName       string
	targetDatabaseOwner      string
	clusterSystemIdentifier  string
	connectionFenceReceipt   schema56DatabaseConnectionFenceReceipt
	outerOperationLock       postgresControlSessionIdentity
	migrationDriver          postgresControlSessionIdentity
	preflightControlA        postgresControlSessionIdentity
	preflightControlB        postgresControlSessionIdentity
	confirmedFreshZeroRounds uint8
	factsSHA256              [sha256.Size]byte
}

// The query has one fresh pg_stat_activity snapshot per call. The gate is
// evaluated before signals: exact target catalog identity, datallowconn=false,
// four exact client-backend tuples, and zero isolation hazards are all required
// before any non-allowlisted target backend is signalled.
const schema56PostgresTargetBackendDrainSQL = `
WITH snapshot AS MATERIALIZED (
	SELECT pg_catalog.pg_stat_clear_snapshot()
), control AS MATERIALIZED (
	SELECT system_identifier::text AS system_identifier
	FROM pg_catalog.pg_control_system()
), settings AS MATERIALIZED (
	SELECT pg_catalog.current_setting('max_parallel_workers_per_gather')::integer = 0
		AS parallelism_disabled
), expected(
	slot_name, pid, backend_start, application_name, role_name,
	database_oid, database_name
) AS (VALUES
	('outer_operation_lock', $5::integer, $6::timestamptz, $7::text,
	 $8::name, $9::oid, $10::name),
	('migration_driver', $11::integer, $12::timestamptz, $13::text,
	 $14::name, $15::oid, $16::name),
	('preflight_control_a', $17::integer, $18::timestamptz, $19::text,
	 $20::name, $21::oid, $22::name),
	('preflight_control_b', $23::integer, $24::timestamptz, $25::text,
	 $26::name, $27::oid, $28::name)
), activity AS MATERIALIZED (
	SELECT
		a.pid, a.backend_start, a.application_name, a.usename,
		a.datid, a.datname, a.backend_type
	FROM pg_catalog.pg_stat_activity AS a
	CROSS JOIN snapshot
), target_catalog AS MATERIALIZED (
	SELECT
		d.oid, d.datname, owner.rolname AS owner_name,
		d.datallowconn, d.datistemplate
	FROM pg_catalog.pg_database AS d
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = d.datdba
	WHERE d.oid = $1::oid OR d.datname = $2::name
), observed_allowlist AS MATERIALIZED (
	SELECT
		e.slot_name,
		a.pid, a.backend_start, a.application_name, a.usename,
		a.datid, a.datname, a.backend_type,
		COALESCE((e.pid = a.pid
		 AND e.backend_start = a.backend_start
		 AND e.application_name = a.application_name
		 AND e.role_name = a.usename
		 AND e.database_oid = a.datid
		 AND e.database_name = a.datname
		 AND a.backend_type = 'client backend'), false) AS exact_match
	FROM expected AS e
	LEFT JOIN activity AS a ON a.pid = e.pid
), hazards AS MATERIALIZED (
	SELECT
		(SELECT pg_catalog.count(*)::bigint
		 FROM pg_catalog.pg_prepared_xacts AS x
		 WHERE x.database = $2::name) AS prepared_xacts,
		(SELECT pg_catalog.count(*)::bigint
		 FROM pg_catalog.pg_replication_slots AS slot
		 WHERE slot.datoid = $1::oid
		   AND slot.database = $2::name) AS target_replication_slots,
		(SELECT pg_catalog.count(*)::bigint
		 FROM pg_catalog.pg_subscription AS subscription
		 WHERE subscription.subdbid = $1::oid) AS subscriptions,
		(SELECT pg_catalog.count(*)::bigint
		 FROM activity AS a
		 WHERE a.datid = $1::oid
		   AND pg_catalog.lower(a.backend_type) LIKE '%logical%')
		 AS logical_apply_backends
), candidates AS MATERIALIZED (
	SELECT a.pid
	FROM activity AS a
	WHERE a.datid = $1::oid
	  AND NOT EXISTS (
		SELECT 1
		FROM expected AS e
		WHERE e.pid = a.pid
		  AND e.backend_start = a.backend_start
		  AND e.application_name = a.application_name
		  AND e.role_name = a.usename
		  AND e.database_oid = a.datid
		  AND e.database_name = a.datname
		  AND a.backend_type = 'client backend'
	  )
), gate AS MATERIALIZED (
	SELECT
		(SELECT pg_catalog.count(*) = 1
		   AND pg_catalog.bool_and(oid = $1::oid)
		   AND pg_catalog.bool_and(datname = $2::name)
		   AND pg_catalog.bool_and(owner_name = $4::name)
		   AND pg_catalog.bool_and(NOT datallowconn)
		   AND pg_catalog.bool_and(NOT datistemplate)
		 FROM target_catalog)
		AND (SELECT pg_catalog.count(*) = 4
		          AND pg_catalog.bool_and(exact_match)
		     FROM observed_allowlist)
		AND (SELECT system_identifier = $3::text FROM control)
		AND (SELECT parallelism_disabled FROM settings)
		AND hazards.prepared_xacts = 0
		AND hazards.target_replication_slots = 0
		AND hazards.subscriptions = 0
		AND hazards.logical_apply_backends = 0 AS safe_to_signal
	FROM hazards
), signals AS MATERIALIZED (
	SELECT
		candidate.pid,
		pg_catalog.pg_terminate_backend(candidate.pid) AS signalled
	FROM candidates AS candidate
	CROSS JOIN gate
	WHERE gate.safe_to_signal
)
SELECT
	control.system_identifier,
	(SELECT pg_catalog.count(*)::bigint FROM target_catalog) AS target_row_count,
	(SELECT pg_catalog.max(oid::bigint) FROM target_catalog) AS target_database_oid,
	(SELECT pg_catalog.max(datname::text) FROM target_catalog) AS target_database_name,
	(SELECT pg_catalog.max(owner_name::text) FROM target_catalog) AS target_database_owner,
	COALESCE((SELECT pg_catalog.bool_and(NOT datallowconn) FROM target_catalog), false)
		AS target_connections_fenced,
	COALESCE((SELECT pg_catalog.bool_or(datistemplate) FROM target_catalog), true)
		AS target_is_template,
	(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
		'name', slot_name,
		'pid', pid,
		'backend_start', backend_start,
		'application_name', application_name,
		'role_name', usename,
		'database_oid', datid,
		'database_name', datname
	) ORDER BY slot_name) FROM observed_allowlist) AS allowlisted_sessions,
	(SELECT pg_catalog.count(*)::bigint FROM observed_allowlist) AS allowlist_row_count,
	COALESCE((SELECT pg_catalog.bool_and(exact_match) FROM observed_allowlist), false)
		AS allowlist_exact,
	settings.parallelism_disabled,
	hazards.prepared_xacts,
	hazards.target_replication_slots,
	hazards.subscriptions,
	hazards.logical_apply_backends,
	(SELECT pg_catalog.count(*)::bigint FROM candidates) AS non_allowlisted_backends,
	(SELECT pg_catalog.count(*)::bigint FROM signals) AS termination_attempts,
	(SELECT pg_catalog.count(*)::bigint FROM signals
	 WHERE signalled IS DISTINCT FROM true) AS termination_failures
FROM control
CROSS JOIN settings
CROSS JOIN hazards`

func schema56PostgresTargetBackendDrainApply(
	ctx context.Context,
	input schema56PostgresTargetBackendDrainInput,
	executor schema56PostgresTargetBackendDrainExecutor,
) (schema56PostgresTargetBackendDrainReceipt, error) {
	if err := schema56PostgresTargetBackendDrainValidateFenceReceipt(
		input.ConnectionFenceReceipt,
	); err != nil {
		return schema56PostgresTargetBackendDrainReceipt{},
			ErrSchema56PostgresTargetBackendDrainInput
	}
	// From this point the supplied receipt proves datallowconn=false committed.
	// Invalid caller state can no longer be treated as a harmless pre-mutation
	// input error: stopping the drain would strand a fenced target.
	if err := schema56PostgresTargetBackendDrainValidatePostFenceInput(
		ctx,
		input,
		executor,
	); err != nil {
		return schema56PostgresTargetBackendDrainReceipt{},
			schema56PostgresTargetBackendDrainFailure("post-fence input")
	}

	// The supplied receipt proves the fence already committed. Caller timeout or
	// cancellation must not abandon isolation between that commit and the drain.
	drainContext, cancel := context.WithTimeout(
		context.WithoutCancel(ctx),
		schema56PostgresTargetBackendDrainTotalTimeout,
	)
	defer cancel()

	arguments := schema56PostgresTargetBackendDrainArguments(input)
	zeroRounds := 0
	for {
		before, err := executor.ReadFreshAllowlistedSessions(drainContext)
		if err != nil {
			return schema56PostgresTargetBackendDrainReceipt{},
				schema56PostgresTargetBackendDrainFailure("pre-signal identities")
		}
		if err := schema56PostgresTargetBackendDrainValidateLiveSessions(
			input,
			before,
		); err != nil {
			return schema56PostgresTargetBackendDrainReceipt{},
				schema56PostgresTargetBackendDrainFailure("pre-signal identities")
		}

		observation, executeErr := executor.ExecuteFreshDrainRound(
			drainContext,
			schema56PostgresTargetBackendDrainSQL,
			arguments...,
		)

		// Read the four pinned sessions again even when the signalling statement
		// reports an error. Its commit/effect may be unknown, and SET ROLE or a
		// recycled backend after the attempt must never escape observation.
		after, afterErr := executor.ReadFreshAllowlistedSessions(drainContext)
		if afterErr != nil {
			return schema56PostgresTargetBackendDrainReceipt{},
				schema56PostgresTargetBackendDrainFailure("post-signal identities")
		}
		if err := schema56PostgresTargetBackendDrainValidateLiveSessions(
			input,
			after,
		); err != nil {
			return schema56PostgresTargetBackendDrainReceipt{},
				schema56PostgresTargetBackendDrainFailure("post-signal identities")
		}
		if executeErr != nil {
			return schema56PostgresTargetBackendDrainReceipt{},
				schema56PostgresTargetBackendDrainFailure("fresh drain round")
		}
		if err := schema56PostgresTargetBackendDrainValidateObservation(
			input,
			observation,
		); err != nil {
			return schema56PostgresTargetBackendDrainReceipt{},
				schema56PostgresTargetBackendDrainFailure("fresh drain assertion")
		}

		if observation.NonAllowlistedBackends == 0 {
			zeroRounds++
			if zeroRounds == schema56PostgresTargetBackendDrainZeroRounds {
				receipt := schema56PostgresTargetBackendDrainNewReceipt(input)
				if err := schema56PostgresTargetBackendDrainValidateReceipt(receipt); err != nil {
					return schema56PostgresTargetBackendDrainReceipt{},
						schema56PostgresTargetBackendDrainFailure("receipt")
				}
				return receipt, nil
			}
		} else {
			zeroRounds = 0
		}

		if err := executor.WaitForNextDrainRound(
			drainContext,
			schema56PostgresTargetBackendDrainPollInterval,
		); err != nil {
			return schema56PostgresTargetBackendDrainReceipt{},
				schema56PostgresTargetBackendDrainFailure("drain wait")
		}
	}
}

func schema56PostgresTargetBackendDrainValidateFenceReceipt(
	receipt schema56DatabaseConnectionFenceReceipt,
) error {
	if err := schema56DatabaseConnectionFenceValidateReceipt(receipt); err != nil {
		return ErrSchema56PostgresTargetBackendDrainInput
	}
	outcome, err := receipt.outcome()
	if err != nil || outcome != schema56DatabaseConnectionFenceKnownCommitted {
		return ErrSchema56PostgresTargetBackendDrainInput
	}
	return nil
}

func schema56PostgresTargetBackendDrainValidatePostFenceInput(
	ctx context.Context,
	input schema56PostgresTargetBackendDrainInput,
	executor schema56PostgresTargetBackendDrainExecutor,
) error {
	if ctx == nil || schema56PostgresTargetBackendDrainNil(executor) {
		return ErrSchema56PostgresTargetBackendDrainFailStopped
	}
	if err := schema56PostgresTargetBackendDrainValidateCapabilityInput(input); err != nil {
		return ErrSchema56PostgresTargetBackendDrainFailStopped
	}
	return nil
}

// schema56PostgresTargetBackendDrainValidateCapabilityInput is a pure
// authorization-boundary check used before a protected migration-driver
// capability can execute the destructive drain statement. It binds a known
// committed fence to the exact target and all five distinct live-session
// identities; callers never supply SQL arguments directly.
func schema56PostgresTargetBackendDrainValidateCapabilityInput(
	input schema56PostgresTargetBackendDrainInput,
) error {
	if err := schema56PostgresTargetBackendDrainValidateFenceReceipt(
		input.ConnectionFenceReceipt,
	); err != nil {
		return ErrSchema56PostgresTargetBackendDrainInput
	}
	receipt := input.ConnectionFenceReceipt
	if input.TargetDatabaseOID == 0 ||
		input.TargetDatabaseOID != receipt.targetDatabaseOID ||
		input.TargetDatabaseName != receipt.targetDatabaseName ||
		input.ClusterSystemIdentifier != receipt.clusterSystemIdentifier ||
		!schema56DatabaseConnectionFenceSameIdentity(
			input.PreflightControlA,
			receipt.preflightControlA,
		) ||
		!schema56DatabaseConnectionFenceSameIdentity(
			input.PreflightControlB,
			receipt.preflightControlB,
		) {
		return ErrSchema56PostgresTargetBackendDrainInput
	}

	sessions, err := newPostgresControlSessionSet(
		input.OuterOperationLock,
		input.MigrationDriver,
		input.PreflightControlA,
		input.PreflightControlB,
		receipt.clusterControlIdentity,
	)
	if err != nil || sessions.require(
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
		postgresControlSessionPreflightControlA,
		postgresControlSessionPreflightControlB,
		postgresControlSessionClusterControl,
	) != nil {
		return ErrSchema56PostgresTargetBackendDrainInput
	}
	for _, identity := range []postgresControlSessionIdentity{
		input.OuterOperationLock,
		input.MigrationDriver,
		input.PreflightControlA,
		input.PreflightControlB,
	} {
		if identity.DatabaseOID != input.TargetDatabaseOID ||
			identity.DatabaseName != input.TargetDatabaseName ||
			identity.ClusterSystemIdentifier != input.ClusterSystemIdentifier ||
			identity.SessionUser != receipt.targetDatabaseOwner ||
			identity.CurrentUser != receipt.targetDatabaseOwner {
			return ErrSchema56PostgresTargetBackendDrainInput
		}
	}
	return nil
}

// schema56PostgresTargetBackendDrainValidateLiveSessions validates values read
// directly through the four pinned target connections. In particular, the
// complete identity includes current_user, which pg_stat_activity cannot prove
// after SET ROLE. K is included in the set solely to reject physical-session
// collisions with the cross-target cluster-control connection.
func schema56PostgresTargetBackendDrainValidateLiveSessions(
	input schema56PostgresTargetBackendDrainInput,
	live []schema56PostgresTargetBackendDrainLiveSession,
) error {
	if len(live) != 4 {
		return ErrSchema56PostgresTargetBackendDrainFailStopped
	}

	identities := make([]postgresControlSessionIdentity, 0, 5)
	seenNames := make(map[postgresControlSessionName]struct{}, 4)
	expected := map[postgresControlSessionName]postgresControlSessionIdentity{
		postgresControlSessionOuterOperationLock: input.OuterOperationLock,
		postgresControlSessionMigrationDriver:    input.MigrationDriver,
		postgresControlSessionPreflightControlA:  input.PreflightControlA,
		postgresControlSessionPreflightControlB:  input.PreflightControlB,
	}
	for _, session := range live {
		wanted, exists := expected[session.Identity.Name]
		_, duplicate := seenNames[session.Identity.Name]
		if !exists || duplicate || session.MaxParallelWorkersPerGather != 0 ||
			!schema56DatabaseConnectionFenceSameIdentity(
				session.Identity,
				wanted,
			) {
			return ErrSchema56PostgresTargetBackendDrainFailStopped
		}
		seenNames[session.Identity.Name] = struct{}{}
		identities = append(identities, session.Identity)
	}
	identities = append(
		identities,
		input.ConnectionFenceReceipt.clusterControlIdentity,
	)
	sessions, err := newPostgresControlSessionSet(identities...)
	if err != nil || sessions.require(
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
		postgresControlSessionPreflightControlA,
		postgresControlSessionPreflightControlB,
		postgresControlSessionClusterControl,
	) != nil {
		return ErrSchema56PostgresTargetBackendDrainFailStopped
	}
	return nil
}

func schema56PostgresTargetBackendDrainValidateObservation(
	input schema56PostgresTargetBackendDrainInput,
	observation schema56PostgresTargetBackendDrainObservation,
) error {
	receipt := input.ConnectionFenceReceipt
	if observation.TargetRowCount != 1 ||
		observation.TargetDatabaseOID != input.TargetDatabaseOID ||
		observation.TargetDatabaseName != input.TargetDatabaseName ||
		observation.TargetDatabaseOwner != receipt.targetDatabaseOwner ||
		observation.ClusterSystemIdentifier != input.ClusterSystemIdentifier ||
		!observation.TargetConnectionsFenced ||
		observation.TargetIsTemplate ||
		len(observation.AllowlistedSessions) != 4 ||
		observation.AllowlistRowCount != 4 ||
		!observation.AllowlistExact ||
		!observation.DrainSessionParallelismDisabled ||
		observation.PreparedTransactions != 0 ||
		observation.TargetReplicationSlots != 0 ||
		observation.Subscriptions != 0 ||
		observation.LogicalApplyBackends != 0 ||
		observation.NonAllowlistedBackends < 0 ||
		observation.TerminationAttempts < 0 ||
		observation.TerminationFailures < 0 {
		return ErrSchema56PostgresTargetBackendDrainFailStopped
	}

	expected := map[postgresControlSessionName]postgresControlSessionIdentity{
		postgresControlSessionOuterOperationLock: input.OuterOperationLock,
		postgresControlSessionMigrationDriver:    input.MigrationDriver,
		postgresControlSessionPreflightControlA:  input.PreflightControlA,
		postgresControlSessionPreflightControlB:  input.PreflightControlB,
	}
	seenNames := make(map[postgresControlSessionName]struct{}, 4)
	seenPIDs := make(map[int32]struct{}, 4)
	for _, observed := range observation.AllowlistedSessions {
		wanted, exists := expected[observed.Name]
		_, duplicateName := seenNames[observed.Name]
		_, duplicatePID := seenPIDs[observed.PID]
		if !exists || duplicateName || duplicatePID ||
			observed.PID != wanted.PID ||
			!observed.BackendStart.Equal(wanted.BackendStart) ||
			observed.ApplicationName != wanted.ApplicationName ||
			observed.RoleName != wanted.SessionUser ||
			wanted.CurrentUser != wanted.SessionUser ||
			observed.DatabaseOID != wanted.DatabaseOID ||
			observed.DatabaseName != wanted.DatabaseName {
			return ErrSchema56PostgresTargetBackendDrainFailStopped
		}
		seenNames[observed.Name] = struct{}{}
		seenPIDs[observed.PID] = struct{}{}
	}

	if observation.NonAllowlistedBackends == 0 {
		if observation.TerminationAttempts != 0 ||
			observation.TerminationFailures != 0 {
			return ErrSchema56PostgresTargetBackendDrainFailStopped
		}
	} else if observation.TerminationAttempts !=
		observation.NonAllowlistedBackends ||
		observation.TerminationFailures != 0 {
		return ErrSchema56PostgresTargetBackendDrainFailStopped
	}
	return nil
}

func schema56PostgresTargetBackendDrainArguments(
	input schema56PostgresTargetBackendDrainInput,
) []any {
	arguments := []any{
		int64(input.TargetDatabaseOID),
		input.TargetDatabaseName,
		input.ClusterSystemIdentifier,
		input.ConnectionFenceReceipt.targetDatabaseOwner,
	}
	for _, identity := range []postgresControlSessionIdentity{
		input.OuterOperationLock,
		input.MigrationDriver,
		input.PreflightControlA,
		input.PreflightControlB,
	} {
		arguments = append(
			arguments,
			identity.PID,
			identity.BackendStart.UTC(),
			identity.ApplicationName,
			identity.SessionUser,
			int64(identity.DatabaseOID),
			identity.DatabaseName,
		)
	}
	return arguments
}

func schema56PostgresTargetBackendDrainNewReceipt(
	input schema56PostgresTargetBackendDrainInput,
) schema56PostgresTargetBackendDrainReceipt {
	receipt := schema56PostgresTargetBackendDrainReceipt{
		targetDatabaseOID:        input.TargetDatabaseOID,
		targetDatabaseName:       input.TargetDatabaseName,
		targetDatabaseOwner:      input.ConnectionFenceReceipt.targetDatabaseOwner,
		clusterSystemIdentifier:  input.ClusterSystemIdentifier,
		connectionFenceReceipt:   input.ConnectionFenceReceipt,
		outerOperationLock:       input.OuterOperationLock,
		migrationDriver:          input.MigrationDriver,
		preflightControlA:        input.PreflightControlA,
		preflightControlB:        input.PreflightControlB,
		confirmedFreshZeroRounds: schema56PostgresTargetBackendDrainZeroRounds,
	}
	receipt.factsSHA256 = schema56PostgresTargetBackendDrainReceiptHash(receipt)
	return receipt
}

func schema56PostgresTargetBackendDrainValidateReceipt(
	receipt schema56PostgresTargetBackendDrainReceipt,
) error {
	if receipt.targetDatabaseOID == 0 ||
		!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(
			receipt.targetDatabaseName,
		) ||
		!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(
			receipt.targetDatabaseOwner,
		) ||
		!validPostgresSystemIdentifier(receipt.clusterSystemIdentifier) ||
		receipt.confirmedFreshZeroRounds !=
			schema56PostgresTargetBackendDrainZeroRounds {
		return ErrSchema56PostgresTargetBackendDrainReceipt
	}
	if err := schema56DatabaseConnectionFenceValidateReceipt(
		receipt.connectionFenceReceipt,
	); err != nil ||
		receipt.connectionFenceReceipt.targetDatabaseOID !=
			receipt.targetDatabaseOID ||
		receipt.connectionFenceReceipt.targetDatabaseName !=
			receipt.targetDatabaseName ||
		receipt.connectionFenceReceipt.targetDatabaseOwner !=
			receipt.targetDatabaseOwner ||
		receipt.connectionFenceReceipt.clusterSystemIdentifier !=
			receipt.clusterSystemIdentifier ||
		!schema56DatabaseConnectionFenceSameIdentity(
			receipt.preflightControlA,
			receipt.connectionFenceReceipt.preflightControlA,
		) ||
		!schema56DatabaseConnectionFenceSameIdentity(
			receipt.preflightControlB,
			receipt.connectionFenceReceipt.preflightControlB,
		) {
		return ErrSchema56PostgresTargetBackendDrainReceipt
	}
	outcome, err := receipt.connectionFenceReceipt.outcome()
	if err != nil || outcome != schema56DatabaseConnectionFenceKnownCommitted {
		return ErrSchema56PostgresTargetBackendDrainReceipt
	}
	sessions, err := newPostgresControlSessionSet(
		receipt.outerOperationLock,
		receipt.migrationDriver,
		receipt.preflightControlA,
		receipt.preflightControlB,
		receipt.connectionFenceReceipt.clusterControlIdentity,
	)
	if err != nil || sessions.require(
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
		postgresControlSessionPreflightControlA,
		postgresControlSessionPreflightControlB,
		postgresControlSessionClusterControl,
	) != nil {
		return ErrSchema56PostgresTargetBackendDrainReceipt
	}
	for _, identity := range []postgresControlSessionIdentity{
		receipt.outerOperationLock,
		receipt.migrationDriver,
		receipt.preflightControlA,
		receipt.preflightControlB,
	} {
		if identity.DatabaseOID != receipt.targetDatabaseOID ||
			identity.DatabaseName != receipt.targetDatabaseName ||
			identity.SessionUser != receipt.targetDatabaseOwner ||
			identity.CurrentUser != receipt.targetDatabaseOwner ||
			identity.ClusterSystemIdentifier != receipt.clusterSystemIdentifier {
			return ErrSchema56PostgresTargetBackendDrainReceipt
		}
	}
	var zero [sha256.Size]byte
	if receipt.factsSHA256 == zero ||
		receipt.factsSHA256 !=
			schema56PostgresTargetBackendDrainReceiptHash(receipt) {
		return ErrSchema56PostgresTargetBackendDrainReceipt
	}
	return nil
}

func schema56PostgresTargetBackendDrainReceiptHash(
	receipt schema56PostgresTargetBackendDrainReceipt,
) [sha256.Size]byte {
	digest := sha256.New()
	writeString := func(value string) {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		_, _ = digest.Write(size[:])
		_, _ = digest.Write([]byte(value))
	}
	writeUint64 := func(value uint64) {
		var encoded [8]byte
		binary.BigEndian.PutUint64(encoded[:], value)
		_, _ = digest.Write(encoded[:])
	}

	writeString("w2cpay/schema56/target-backend-drain/v1")
	writeUint64(uint64(receipt.targetDatabaseOID))
	writeString(receipt.targetDatabaseName)
	writeString(receipt.targetDatabaseOwner)
	writeString(receipt.clusterSystemIdentifier)
	_, _ = digest.Write(receipt.connectionFenceReceipt.factsSHA256[:])
	for _, identity := range []postgresControlSessionIdentity{
		receipt.outerOperationLock,
		receipt.migrationDriver,
		receipt.preflightControlA,
		receipt.preflightControlB,
	} {
		schema56DatabaseConnectionFenceHashIdentity(writeString, writeUint64, identity)
	}
	writeUint64(uint64(receipt.confirmedFreshZeroRounds))
	writeString("datallowconn=false")
	writeString("non-allowlisted-target-backends=0")

	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func schema56PostgresTargetBackendDrainFailure(stage string) error {
	return &schema56PostgresTargetBackendDrainError{stage: stage}
}

func schema56PostgresTargetBackendDrainNil(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
