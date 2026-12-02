package migration

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"time"
)

const schema56DatabaseConnectionFenceResolverTimeout = 5 * time.Second

var (
	// ErrSchema56DatabaseConnectionFencePreMutationRefused means the ALTER
	// DATABASE statement was not attempted. Retrying is safe after correcting
	// the input, dependency, or exact cluster-control identity.
	ErrSchema56DatabaseConnectionFencePreMutationRefused = errors.New(
		"schema56 database connection fence refused before mutation",
	)

	// ErrSchema56DatabaseConnectionFenceOutcomeUnresolved means the ALTER
	// DATABASE statement may have committed, but fresh durable catalog truth
	// did not prove the one accepted state. A future executor must keep the
	// target stopped and enter bounded emergency resolution; it must never
	// infer that connections are allowed from this error.
	ErrSchema56DatabaseConnectionFenceOutcomeUnresolved = errors.New(
		"schema56 database connection fence outcome is unresolved",
	)

	ErrSchema56DatabaseConnectionFenceReceiptInvalid = errors.New(
		"schema56 database connection fence receipt is invalid",
	)
)

type schema56DatabaseConnectionFenceOutcome uint8

const (
	schema56DatabaseConnectionFencePreMutationRefused schema56DatabaseConnectionFenceOutcome = iota + 1
	schema56DatabaseConnectionFenceKnownCommitted
	schema56DatabaseConnectionFenceOutcomeUnresolved
)

// schema56DatabaseConnectionFenceError deliberately records whether the
// mutation was never attempted or may have committed. The latter distinction
// is safety-critical to a future emergency-drain executor.
type schema56DatabaseConnectionFenceError struct {
	outcome           schema56DatabaseConnectionFenceOutcome
	stage             string
	executionReported schema56DatabaseConnectionFenceExecutionReport
	causeReported     bool
}

func (failure *schema56DatabaseConnectionFenceError) Error() string {
	if failure == nil {
		return "<nil>"
	}
	base := "schema56 database connection fence failed"
	if failure.stage != "" {
		base += " at " + failure.stage
	}
	return base
}

func (failure *schema56DatabaseConnectionFenceError) Is(target error) bool {
	if failure == nil {
		return false
	}
	switch target {
	case ErrSchema56DatabaseConnectionFencePreMutationRefused:
		return failure.outcome == schema56DatabaseConnectionFencePreMutationRefused
	case ErrSchema56DatabaseConnectionFenceOutcomeUnresolved:
		return failure.outcome == schema56DatabaseConnectionFenceOutcomeUnresolved
	default:
		return false
	}
}

type schema56DatabaseConnectionFenceExecutionReport uint8

const (
	schema56DatabaseConnectionFenceExecutionNotAttempted schema56DatabaseConnectionFenceExecutionReport = iota + 1
	schema56DatabaseConnectionFenceExecutionReportedSuccess
	schema56DatabaseConnectionFenceExecutionReportedError
)

type schema56DatabaseConnectionFenceSessionReadiness struct {
	ServerVersionNumber  uint32
	InRecovery           bool
	TransactionIsolation string
	TransactionReadOnly  bool
	SynchronousCommit    string
}

type schema56DatabaseConnectionFenceControlObservation struct {
	Identity   postgresControlSessionIdentity
	Readiness  schema56DatabaseConnectionFenceSessionReadiness
	ObservedAt time.Time
}

type schema56DatabaseConnectionFenceInput struct {
	TargetDatabaseName      string
	TargetDatabaseOID       uint32
	TargetDatabaseOwner     string
	ClusterSystemIdentifier string
	PreflightControlA       postgresControlSessionIdentity
	PreflightControlB       postgresControlSessionIdentity
	ClusterControlIdentity  postgresControlSessionIdentity
}

// schema56DatabaseConnectionFenceExecutor must be backed by one pinned,
// autocommit K connection with synchronous_commit=on. Reading identity and
// executing on a connection pool or inside a caller transaction is invalid: a
// pool can switch physical backends and a transaction obscures commit outcome.
type schema56DatabaseConnectionFenceExecutor interface {
	ObserveClusterControlReadiness(
		context.Context,
		string,
	) (schema56DatabaseConnectionFenceControlObservation, error)
	ExecuteDatabaseConnectionFence(context.Context, string) error
}

type schema56DatabaseConnectionFenceTruthRow struct {
	DatabaseOID             uint32
	DatabaseName            string
	DatabaseOwner           string
	AllowConnections        bool
	IsTemplate              bool
	ClusterSystemIdentifier string
}

type schema56DatabaseConnectionFenceTruthObservation struct {
	ControlIdentity postgresControlSessionIdentity
	Readiness       schema56DatabaseConnectionFenceSessionReadiness
	ObservedAt      time.Time
	Rows            []schema56DatabaseConnectionFenceTruthRow
}

// Each schema56DatabaseConnectionFenceFreshTruthResolver must be backed by
// one pinned, independently surviving C1 or C2 target control session and run
// the supplied SQL as a fresh READ COMMITTED statement. It returns its live
// identity and every target row. Reducing the target result to QueryRow would
// hide duplicate/ABA evidence and is not supported.
type schema56DatabaseConnectionFenceFreshTruthResolver interface {
	ResolveFreshDatabaseConnectionTruth(
		context.Context,
		string,
		...any,
	) (schema56DatabaseConnectionFenceTruthObservation, error)
}

// schema56DatabaseConnectionFenceReceipt is intentionally package-private
// with private facts. It is connection-fence-only evidence: it is not a
// forwardStopReceipt and cannot authorize Schema56. In particular it does not
// bind the outer operation-lock session, migration-driver session, clean-v55
// marker/catalog/business state, backend drain, or authorization revokes. Its
// hash binds only the exact target, C1, C2, K readiness/observation sequence,
// and redacted execution evidence path proven at this boundary.
type schema56DatabaseConnectionFenceReceipt struct {
	targetDatabaseName        string
	targetDatabaseOID         uint32
	targetDatabaseOwner       string
	clusterSystemIdentifier   string
	preflightControlA         postgresControlSessionIdentity
	preflightControlB         postgresControlSessionIdentity
	clusterControlIdentity    postgresControlSessionIdentity
	clusterControlReadiness   schema56DatabaseConnectionFenceSessionReadiness
	clusterControlObserved    time.Time
	preflightAReadiness       schema56DatabaseConnectionFenceSessionReadiness
	preflightAObserved        time.Time
	preflightBReadiness       schema56DatabaseConnectionFenceSessionReadiness
	preflightBObserved        time.Time
	clusterObservationHash    [sha256.Size]byte
	preflightAObservationHash [sha256.Size]byte
	preflightBObservationHash [sha256.Size]byte
	evidenceSequenceHash      [sha256.Size]byte
	executionReport           schema56DatabaseConnectionFenceExecutionReport
	factsSHA256               [sha256.Size]byte
}

func (receipt schema56DatabaseConnectionFenceReceipt) outcome() (
	schema56DatabaseConnectionFenceOutcome,
	error,
) {
	if err := schema56DatabaseConnectionFenceValidateReceipt(receipt); err != nil {
		return schema56DatabaseConnectionFenceOutcomeUnresolved, err
	}
	return schema56DatabaseConnectionFenceKnownCommitted, nil
}

var schema56DatabaseConnectionFenceIdentifierPattern = regexp.MustCompile(
	`^[a-z_][a-z0-9_]{0,62}$`,
)

const schema56DatabaseConnectionFenceClusterControlReadinessSQL = `
WITH snapshot AS MATERIALIZED (
	SELECT pg_catalog.pg_stat_clear_snapshot()
), control AS MATERIALIZED (
	SELECT system_identifier::text AS system_identifier
	FROM pg_catalog.pg_control_system()
), self AS MATERIALIZED (
	SELECT
		activity.pid,
		activity.backend_start,
		activity.application_name,
		session_user::text AS session_user,
		current_user::text AS current_user,
		activity.datid,
		activity.datname
	FROM pg_catalog.pg_stat_activity AS activity
	CROSS JOIN snapshot
	WHERE activity.pid = pg_catalog.pg_backend_pid()
	  AND activity.backend_type = 'client backend'
), readiness AS MATERIALIZED (
	SELECT
		current_setting('server_version_num')::integer AS server_version_number,
		pg_catalog.pg_is_in_recovery() AS in_recovery,
		current_setting('transaction_isolation')::text AS transaction_isolation,
		(current_setting('transaction_read_only') = 'on') AS transaction_read_only,
		current_setting('synchronous_commit')::text AS synchronous_commit,
		pg_catalog.clock_timestamp() AS observed_at
)
SELECT
	self.pid::bigint,
	self.backend_start,
	self.application_name::text,
	self.session_user,
	self.current_user,
	self.datid::bigint,
	self.datname::text,
	control.system_identifier,
	readiness.server_version_number,
	readiness.in_recovery,
	readiness.transaction_isolation,
	readiness.transaction_read_only,
	readiness.synchronous_commit,
	readiness.observed_at
FROM self
CROSS JOIN control
CROSS JOIN readiness`

const schema56DatabaseConnectionFenceTruthSQL = `
WITH snapshot AS MATERIALIZED (
	SELECT pg_catalog.pg_stat_clear_snapshot()
), control AS MATERIALIZED (
	SELECT system_identifier::text AS system_identifier
	FROM pg_catalog.pg_control_system()
), self AS MATERIALIZED (
	SELECT
		activity.pid,
		activity.backend_start,
		activity.application_name,
		session_user::text AS session_user,
		current_user::text AS current_user,
		activity.datid,
		activity.datname
	FROM pg_catalog.pg_stat_activity AS activity
	CROSS JOIN snapshot
	WHERE activity.pid = pg_catalog.pg_backend_pid()
	  AND activity.backend_type = 'client backend'
), readiness AS MATERIALIZED (
	SELECT
		current_setting('server_version_num')::integer AS server_version_number,
		pg_catalog.pg_is_in_recovery() AS in_recovery,
		current_setting('transaction_isolation')::text AS transaction_isolation,
		(current_setting('transaction_read_only') = 'on') AS transaction_read_only,
		current_setting('synchronous_commit')::text AS synchronous_commit,
		pg_catalog.clock_timestamp() AS observed_at
), target AS MATERIALIZED (
	SELECT
		database.oid,
		database.datname,
		owner.rolname AS owner_name,
		database.datallowconn,
		database.datistemplate
	FROM pg_catalog.pg_database AS database
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = database.datdba
	CROSS JOIN snapshot
	WHERE database.oid = $1::oid OR database.datname = $2::text
)
SELECT
	self.pid::bigint,
	self.backend_start,
	self.application_name::text,
	self.session_user,
	self.current_user,
	self.datid::bigint,
	self.datname::text,
	control.system_identifier,
	readiness.server_version_number,
	readiness.in_recovery,
	readiness.transaction_isolation,
	readiness.transaction_read_only,
	readiness.synchronous_commit,
	readiness.observed_at,
	target.oid::bigint,
	target.datname::text,
	target.owner_name::text,
	target.datallowconn,
	target.datistemplate
FROM self
CROSS JOIN control
CROSS JOIN readiness
CROSS JOIN target
ORDER BY target.oid`

// schema56DatabaseConnectionFenceApply is an unregistered Schema56 building
// block. Exec success is never evidence. Exec timeout, cancellation, transport
// failure, and success all enter the same fresh durable-truth resolver path.
func schema56DatabaseConnectionFenceApply(
	ctx context.Context,
	input schema56DatabaseConnectionFenceInput,
	executor schema56DatabaseConnectionFenceExecutor,
	resolverA schema56DatabaseConnectionFenceFreshTruthResolver,
	resolverB schema56DatabaseConnectionFenceFreshTruthResolver,
) (schema56DatabaseConnectionFenceReceipt, error) {
	if err := schema56DatabaseConnectionFenceValidateInput(
		ctx,
		input,
		executor,
		resolverA,
		resolverB,
	); err != nil {
		return schema56DatabaseConnectionFenceReceipt{},
			schema56DatabaseConnectionFenceFailure(
				schema56DatabaseConnectionFencePreMutationRefused,
				"input",
				nil,
				err,
			)
	}

	observedK, err := executor.ObserveClusterControlReadiness(
		ctx,
		schema56DatabaseConnectionFenceClusterControlReadinessSQL,
	)
	if err != nil {
		return schema56DatabaseConnectionFenceReceipt{},
			schema56DatabaseConnectionFenceFailure(
				schema56DatabaseConnectionFencePreMutationRefused,
				"cluster-control identity",
				nil,
				err,
			)
	}
	if !schema56DatabaseConnectionFenceSameIdentity(
		observedK.Identity,
		input.ClusterControlIdentity,
	) || schema56DatabaseConnectionFenceValidateReadiness(
		observedK.Readiness,
	) != nil || observedK.ObservedAt.IsZero() {
		return schema56DatabaseConnectionFenceReceipt{},
			schema56DatabaseConnectionFenceFailure(
				schema56DatabaseConnectionFencePreMutationRefused,
				"cluster-control identity",
				nil,
				ErrPostgresControlSessionIdentity,
			)
	}

	statement, err := schema56DatabaseConnectionFenceDisableSQL(
		input.TargetDatabaseName,
	)
	if err != nil {
		return schema56DatabaseConnectionFenceReceipt{},
			schema56DatabaseConnectionFenceFailure(
				schema56DatabaseConnectionFencePreMutationRefused,
				"statement",
				nil,
				err,
			)
	}

	executionErr := executor.ExecuteDatabaseConnectionFence(ctx, statement)

	// Do not inherit caller cancellation/deadline after the may-commit point.
	// Values remain available for tracing, while resolution gets its own strict
	// budget and can run after timeout/cancellation of the initiating request.
	resolverACtx, cancelResolverA := context.WithTimeout(
		context.WithoutCancel(ctx),
		schema56DatabaseConnectionFenceResolverTimeout,
	)
	observationA, resolutionAErr := resolverA.ResolveFreshDatabaseConnectionTruth(
		resolverACtx,
		schema56DatabaseConnectionFenceTruthSQL,
		int64(input.TargetDatabaseOID),
		input.TargetDatabaseName,
	)
	cancelResolverA()

	resolverBCtx, cancelResolverB := context.WithTimeout(
		context.WithoutCancel(ctx),
		schema56DatabaseConnectionFenceResolverTimeout,
	)
	observationB, resolutionBErr := resolverB.ResolveFreshDatabaseConnectionTruth(
		resolverBCtx,
		schema56DatabaseConnectionFenceTruthSQL,
		int64(input.TargetDatabaseOID),
		input.TargetDatabaseName,
	)
	cancelResolverB()

	resolutionErr := errors.Join(resolutionAErr, resolutionBErr)
	if resolutionErr != nil {
		return schema56DatabaseConnectionFenceReceipt{},
			schema56DatabaseConnectionFenceFailure(
				schema56DatabaseConnectionFenceOutcomeUnresolved,
				"durable truth query",
				executionErr,
				resolutionErr,
			)
	}
	if err := schema56DatabaseConnectionFenceValidateObservation(
		input,
		input.PreflightControlA,
		observationA,
	); err != nil {
		return schema56DatabaseConnectionFenceReceipt{},
			schema56DatabaseConnectionFenceFailure(
				schema56DatabaseConnectionFenceOutcomeUnresolved,
				"durable truth assertion",
				executionErr,
				err,
			)
	}
	if err := schema56DatabaseConnectionFenceValidateObservation(
		input,
		input.PreflightControlB,
		observationB,
	); err != nil {
		return schema56DatabaseConnectionFenceReceipt{},
			schema56DatabaseConnectionFenceFailure(
				schema56DatabaseConnectionFenceOutcomeUnresolved,
				"durable truth assertion C2",
				executionErr,
				err,
			)
	}

	executionReport := schema56DatabaseConnectionFenceExecutionReportedSuccess
	if executionErr != nil {
		executionReport = schema56DatabaseConnectionFenceExecutionReportedError
	}
	receipt := schema56DatabaseConnectionFenceNewReceipt(
		input,
		observedK,
		observationA,
		observationB,
		executionReport,
	)
	if err := schema56DatabaseConnectionFenceValidateReceipt(receipt); err != nil {
		return schema56DatabaseConnectionFenceReceipt{},
			schema56DatabaseConnectionFenceFailure(
				schema56DatabaseConnectionFenceOutcomeUnresolved,
				"receipt",
				executionErr,
				err,
			)
	}
	return receipt, nil
}

func schema56DatabaseConnectionFenceValidateInput(
	ctx context.Context,
	input schema56DatabaseConnectionFenceInput,
	executor schema56DatabaseConnectionFenceExecutor,
	resolverA schema56DatabaseConnectionFenceFreshTruthResolver,
	resolverB schema56DatabaseConnectionFenceFreshTruthResolver,
) error {
	if ctx == nil || ctx.Err() != nil {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrSchema56DatabaseConnectionFencePreMutationRefused
	}
	if executor == nil || resolverA == nil || resolverB == nil ||
		input.TargetDatabaseOID == 0 ||
		!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(
			input.TargetDatabaseName,
		) ||
		!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(
			input.TargetDatabaseOwner,
		) ||
		!validPostgresSystemIdentifier(input.ClusterSystemIdentifier) {
		return ErrSchema56DatabaseConnectionFencePreMutationRefused
	}
	sessions, err := newPostgresControlSessionSet(
		input.PreflightControlA,
		input.PreflightControlB,
		input.ClusterControlIdentity,
	)
	if err != nil || sessions.require(
		postgresControlSessionPreflightControlA,
		postgresControlSessionPreflightControlB,
		postgresControlSessionClusterControl,
	) != nil {
		return ErrPostgresControlSessionIdentity
	}
	for _, identity := range []postgresControlSessionIdentity{
		input.PreflightControlA,
		input.PreflightControlB,
		input.ClusterControlIdentity,
	} {
		if identity.ClusterSystemIdentifier != input.ClusterSystemIdentifier {
			return ErrPostgresControlSessionIdentity
		}
	}
	for _, targetControl := range []postgresControlSessionIdentity{
		input.PreflightControlA,
		input.PreflightControlB,
	} {
		if targetControl.DatabaseOID != input.TargetDatabaseOID ||
			targetControl.DatabaseName != input.TargetDatabaseName ||
			targetControl.SessionUser != input.TargetDatabaseOwner ||
			targetControl.CurrentUser != input.TargetDatabaseOwner {
			return ErrPostgresControlSessionIdentity
		}
	}
	identity := input.ClusterControlIdentity
	if identity.DatabaseOID == input.TargetDatabaseOID ||
		identity.DatabaseName == input.TargetDatabaseName ||
		identity.SessionUser != input.TargetDatabaseOwner ||
		identity.CurrentUser != input.TargetDatabaseOwner {
		return ErrPostgresControlSessionIdentity
	}
	return nil
}

func schema56DatabaseConnectionFenceValidateObservation(
	input schema56DatabaseConnectionFenceInput,
	expectedIdentity postgresControlSessionIdentity,
	observation schema56DatabaseConnectionFenceTruthObservation,
) error {
	if !schema56DatabaseConnectionFenceSameIdentity(
		observation.ControlIdentity,
		expectedIdentity,
	) {
		return fmt.Errorf(
			"%w: durable truth control-session identity drifted",
			ErrSchema56DatabaseConnectionFenceOutcomeUnresolved,
		)
	}
	if err := schema56DatabaseConnectionFenceValidateReadiness(
		observation.Readiness,
	); err != nil || observation.ObservedAt.IsZero() {
		return fmt.Errorf(
			"%w: durable truth session readiness is unsafe",
			ErrSchema56DatabaseConnectionFenceOutcomeUnresolved,
		)
	}
	rows := observation.Rows
	if len(rows) != 1 {
		return fmt.Errorf(
			"%w: expected one target catalog row, got %d",
			ErrSchema56DatabaseConnectionFenceOutcomeUnresolved,
			len(rows),
		)
	}
	row := rows[0]
	if row.DatabaseOID != input.TargetDatabaseOID ||
		row.DatabaseName != input.TargetDatabaseName ||
		row.DatabaseOwner != input.TargetDatabaseOwner ||
		row.ClusterSystemIdentifier != input.ClusterSystemIdentifier ||
		row.AllowConnections || row.IsTemplate {
		return fmt.Errorf(
			"%w: target catalog facts do not prove ALLOW_CONNECTIONS false",
			ErrSchema56DatabaseConnectionFenceOutcomeUnresolved,
		)
	}
	return nil
}

func schema56DatabaseConnectionFenceValidateReadiness(
	readiness schema56DatabaseConnectionFenceSessionReadiness,
) error {
	if readiness.ServerVersionNumber/10_000 != 16 ||
		readiness.InRecovery ||
		readiness.TransactionIsolation != "read committed" ||
		readiness.TransactionReadOnly ||
		readiness.SynchronousCommit != "on" {
		return ErrSchema56DatabaseConnectionFenceOutcomeUnresolved
	}
	return nil
}

func schema56DatabaseConnectionFenceDisableSQL(databaseName string) (string, error) {
	if !schema56DatabaseConnectionFenceIdentifierPattern.MatchString(databaseName) {
		return "", ErrSchema56DatabaseConnectionFencePreMutationRefused
	}
	return `ALTER DATABASE "` + databaseName + `" ALLOW_CONNECTIONS false`, nil
}

func schema56DatabaseConnectionFenceSameIdentity(
	left postgresControlSessionIdentity,
	right postgresControlSessionIdentity,
) bool {
	return left.Name == right.Name &&
		left.PID == right.PID &&
		left.BackendStart.Equal(right.BackendStart) &&
		left.ApplicationName == right.ApplicationName &&
		left.SessionUser == right.SessionUser &&
		left.CurrentUser == right.CurrentUser &&
		left.DatabaseOID == right.DatabaseOID &&
		left.DatabaseName == right.DatabaseName &&
		left.ClusterSystemIdentifier == right.ClusterSystemIdentifier
}

func schema56DatabaseConnectionFenceNewReceipt(
	input schema56DatabaseConnectionFenceInput,
	clusterObservation schema56DatabaseConnectionFenceControlObservation,
	observationA schema56DatabaseConnectionFenceTruthObservation,
	observationB schema56DatabaseConnectionFenceTruthObservation,
	executionReport schema56DatabaseConnectionFenceExecutionReport,
) schema56DatabaseConnectionFenceReceipt {
	receipt := schema56DatabaseConnectionFenceReceipt{
		targetDatabaseName:      input.TargetDatabaseName,
		targetDatabaseOID:       input.TargetDatabaseOID,
		targetDatabaseOwner:     input.TargetDatabaseOwner,
		clusterSystemIdentifier: input.ClusterSystemIdentifier,
		preflightControlA:       input.PreflightControlA,
		preflightControlB:       input.PreflightControlB,
		clusterControlIdentity:  input.ClusterControlIdentity,
		clusterControlReadiness: clusterObservation.Readiness,
		clusterControlObserved:  clusterObservation.ObservedAt,
		preflightAReadiness:     observationA.Readiness,
		preflightAObserved:      observationA.ObservedAt,
		preflightBReadiness:     observationB.Readiness,
		preflightBObserved:      observationB.ObservedAt,
		executionReport:         executionReport,
	}
	receipt.clusterObservationHash =
		schema56DatabaseConnectionFenceControlObservationHash(
			"cluster-control",
			1,
			clusterObservation,
		)
	receipt.preflightAObservationHash =
		schema56DatabaseConnectionFenceTruthObservationHash(
			"preflight-control-a",
			3,
			observationA,
		)
	receipt.preflightBObservationHash =
		schema56DatabaseConnectionFenceTruthObservationHash(
			"preflight-control-b",
			4,
			observationB,
		)
	receipt.evidenceSequenceHash =
		schema56DatabaseConnectionFenceEvidenceSequenceHash(receipt)
	receipt.factsSHA256 = schema56DatabaseConnectionFenceReceiptHash(receipt)
	return receipt
}

func schema56DatabaseConnectionFenceValidateReceipt(
	receipt schema56DatabaseConnectionFenceReceipt,
) error {
	if receipt.targetDatabaseOID == 0 ||
		!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(
			receipt.targetDatabaseName,
		) ||
		!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(
			receipt.targetDatabaseOwner,
		) ||
		!validPostgresSystemIdentifier(receipt.clusterSystemIdentifier) ||
		validatePostgresControlSessionIdentity(
			receipt.preflightControlA,
		) != nil ||
		validatePostgresControlSessionIdentity(
			receipt.preflightControlB,
		) != nil ||
		validatePostgresControlSessionIdentity(
			receipt.clusterControlIdentity,
		) != nil ||
		receipt.preflightControlA.Name != postgresControlSessionPreflightControlA ||
		receipt.preflightControlB.Name != postgresControlSessionPreflightControlB ||
		receipt.clusterControlIdentity.Name != postgresControlSessionClusterControl ||
		receipt.preflightControlA.ClusterSystemIdentifier !=
			receipt.clusterSystemIdentifier ||
		receipt.preflightControlB.ClusterSystemIdentifier !=
			receipt.clusterSystemIdentifier ||
		receipt.clusterControlIdentity.ClusterSystemIdentifier !=
			receipt.clusterSystemIdentifier ||
		receipt.preflightControlA.DatabaseOID != receipt.targetDatabaseOID ||
		receipt.preflightControlA.DatabaseName != receipt.targetDatabaseName ||
		receipt.preflightControlA.SessionUser != receipt.targetDatabaseOwner ||
		receipt.preflightControlA.CurrentUser != receipt.targetDatabaseOwner ||
		receipt.preflightControlB.DatabaseOID != receipt.targetDatabaseOID ||
		receipt.preflightControlB.DatabaseName != receipt.targetDatabaseName ||
		receipt.preflightControlB.SessionUser != receipt.targetDatabaseOwner ||
		receipt.preflightControlB.CurrentUser != receipt.targetDatabaseOwner ||
		receipt.clusterControlIdentity.DatabaseOID == receipt.targetDatabaseOID ||
		receipt.clusterControlIdentity.DatabaseName == receipt.targetDatabaseName ||
		receipt.clusterControlIdentity.SessionUser != receipt.targetDatabaseOwner ||
		receipt.clusterControlIdentity.CurrentUser != receipt.targetDatabaseOwner ||
		schema56DatabaseConnectionFenceValidateReadiness(
			receipt.clusterControlReadiness,
		) != nil ||
		schema56DatabaseConnectionFenceValidateReadiness(
			receipt.preflightAReadiness,
		) != nil ||
		schema56DatabaseConnectionFenceValidateReadiness(
			receipt.preflightBReadiness,
		) != nil ||
		receipt.clusterControlObserved.IsZero() ||
		receipt.preflightAObserved.IsZero() ||
		receipt.preflightBObserved.IsZero() ||
		(receipt.executionReport != schema56DatabaseConnectionFenceExecutionReportedSuccess &&
			receipt.executionReport != schema56DatabaseConnectionFenceExecutionReportedError) {
		return ErrSchema56DatabaseConnectionFenceReceiptInvalid
	}
	sessions, err := newPostgresControlSessionSet(
		receipt.preflightControlA,
		receipt.preflightControlB,
		receipt.clusterControlIdentity,
	)
	if err != nil || sessions.require(
		postgresControlSessionPreflightControlA,
		postgresControlSessionPreflightControlB,
		postgresControlSessionClusterControl,
	) != nil {
		return ErrSchema56DatabaseConnectionFenceReceiptInvalid
	}
	var zero [sha256.Size]byte
	clusterObservation := schema56DatabaseConnectionFenceControlObservation{
		Identity:   receipt.clusterControlIdentity,
		Readiness:  receipt.clusterControlReadiness,
		ObservedAt: receipt.clusterControlObserved,
	}
	observationA := schema56DatabaseConnectionFenceTruthObservation{
		ControlIdentity: receipt.preflightControlA,
		Readiness:       receipt.preflightAReadiness,
		ObservedAt:      receipt.preflightAObserved,
		Rows: []schema56DatabaseConnectionFenceTruthRow{{
			DatabaseOID:             receipt.targetDatabaseOID,
			DatabaseName:            receipt.targetDatabaseName,
			DatabaseOwner:           receipt.targetDatabaseOwner,
			AllowConnections:        false,
			IsTemplate:              false,
			ClusterSystemIdentifier: receipt.clusterSystemIdentifier,
		}},
	}
	observationB := observationA
	observationB.ControlIdentity = receipt.preflightControlB
	observationB.Readiness = receipt.preflightBReadiness
	observationB.ObservedAt = receipt.preflightBObserved
	if receipt.clusterObservationHash == zero ||
		receipt.clusterObservationHash !=
			schema56DatabaseConnectionFenceControlObservationHash(
				"cluster-control",
				1,
				clusterObservation,
			) ||
		receipt.preflightAObservationHash == zero ||
		receipt.preflightAObservationHash !=
			schema56DatabaseConnectionFenceTruthObservationHash(
				"preflight-control-a",
				3,
				observationA,
			) ||
		receipt.preflightBObservationHash == zero ||
		receipt.preflightBObservationHash !=
			schema56DatabaseConnectionFenceTruthObservationHash(
				"preflight-control-b",
				4,
				observationB,
			) ||
		receipt.evidenceSequenceHash == zero ||
		receipt.evidenceSequenceHash !=
			schema56DatabaseConnectionFenceEvidenceSequenceHash(receipt) {
		return ErrSchema56DatabaseConnectionFenceReceiptInvalid
	}
	expected := schema56DatabaseConnectionFenceReceiptHash(receipt)
	if receipt.factsSHA256 == zero || receipt.factsSHA256 != expected {
		return ErrSchema56DatabaseConnectionFenceReceiptInvalid
	}
	return nil
}

func schema56DatabaseConnectionFenceReceiptHash(
	receipt schema56DatabaseConnectionFenceReceipt,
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

	writeString("w2cpay/schema56/database-connection-fence/v2")
	writeString(receipt.targetDatabaseName)
	writeUint64(uint64(receipt.targetDatabaseOID))
	writeString(receipt.targetDatabaseOwner)
	writeString(receipt.clusterSystemIdentifier)
	writeString("preflight-control-a")
	schema56DatabaseConnectionFenceHashIdentity(writeString, writeUint64, receipt.preflightControlA)
	writeString("preflight-control-b")
	schema56DatabaseConnectionFenceHashIdentity(writeString, writeUint64, receipt.preflightControlB)
	writeString("cluster-control")
	schema56DatabaseConnectionFenceHashIdentity(writeString, writeUint64, receipt.clusterControlIdentity)
	_, _ = digest.Write(receipt.clusterObservationHash[:])
	_, _ = digest.Write(receipt.preflightAObservationHash[:])
	_, _ = digest.Write(receipt.preflightBObservationHash[:])
	_, _ = digest.Write(receipt.evidenceSequenceHash[:])
	writeUint64(uint64(receipt.executionReport))
	writeString("datallowconn=false")

	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func schema56DatabaseConnectionFenceControlObservationHash(
	label string,
	sequence uint8,
	observation schema56DatabaseConnectionFenceControlObservation,
) [sha256.Size]byte {
	return schema56DatabaseConnectionFenceObservationHash(
		label,
		sequence,
		observation.Identity,
		observation.Readiness,
		observation.ObservedAt,
		nil,
	)
}

func schema56DatabaseConnectionFenceTruthObservationHash(
	label string,
	sequence uint8,
	observation schema56DatabaseConnectionFenceTruthObservation,
) [sha256.Size]byte {
	if len(observation.Rows) != 1 {
		return [sha256.Size]byte{}
	}
	return schema56DatabaseConnectionFenceObservationHash(
		label,
		sequence,
		observation.ControlIdentity,
		observation.Readiness,
		observation.ObservedAt,
		&observation.Rows[0],
	)
}

func schema56DatabaseConnectionFenceObservationHash(
	label string,
	sequence uint8,
	identity postgresControlSessionIdentity,
	readiness schema56DatabaseConnectionFenceSessionReadiness,
	observedAt time.Time,
	truth *schema56DatabaseConnectionFenceTruthRow,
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
	writeBool := func(value bool) {
		if value {
			writeUint64(1)
			return
		}
		writeUint64(0)
	}

	writeString("w2cpay/schema56/database-connection-fence/observation/v1")
	writeString(label)
	writeUint64(uint64(sequence))
	schema56DatabaseConnectionFenceHashIdentity(writeString, writeUint64, identity)
	writeUint64(uint64(readiness.ServerVersionNumber))
	writeBool(readiness.InRecovery)
	writeString(readiness.TransactionIsolation)
	writeBool(readiness.TransactionReadOnly)
	writeString(readiness.SynchronousCommit)
	writeString(observedAt.UTC().Format(time.RFC3339Nano))
	if truth == nil {
		writeString("no-target-truth")
	} else {
		writeString("target-truth")
		writeUint64(uint64(truth.DatabaseOID))
		writeString(truth.DatabaseName)
		writeString(truth.DatabaseOwner)
		writeBool(truth.AllowConnections)
		writeBool(truth.IsTemplate)
		writeString(truth.ClusterSystemIdentifier)
	}

	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func schema56DatabaseConnectionFenceEvidenceSequenceHash(
	receipt schema56DatabaseConnectionFenceReceipt,
) [sha256.Size]byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte(
		"w2cpay/schema56/database-connection-fence/evidence-sequence/v1",
	))
	_, _ = digest.Write([]byte{1})
	_, _ = digest.Write(receipt.clusterObservationHash[:])
	_, _ = digest.Write([]byte{2, byte(receipt.executionReport)})
	_, _ = digest.Write([]byte{3})
	_, _ = digest.Write(receipt.preflightAObservationHash[:])
	_, _ = digest.Write([]byte{4})
	_, _ = digest.Write(receipt.preflightBObservationHash[:])
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func schema56DatabaseConnectionFenceHashIdentity(
	writeString func(string),
	writeUint64 func(uint64),
	identity postgresControlSessionIdentity,
) {
	writeString(string(identity.Name))
	writeUint64(uint64(identity.PID))
	writeString(identity.BackendStart.UTC().Format(time.RFC3339Nano))
	writeString(identity.ApplicationName)
	writeString(identity.SessionUser)
	writeString(identity.CurrentUser)
	writeUint64(uint64(identity.DatabaseOID))
	writeString(identity.DatabaseName)
	writeString(identity.ClusterSystemIdentifier)
}

func schema56DatabaseConnectionFenceFailure(
	outcome schema56DatabaseConnectionFenceOutcome,
	stage string,
	executionErr error,
	cause error,
) error {
	return &schema56DatabaseConnectionFenceError{
		outcome: outcome,
		stage:   stage,
		executionReported: func() schema56DatabaseConnectionFenceExecutionReport {
			if executionErr == nil {
				if outcome == schema56DatabaseConnectionFencePreMutationRefused {
					return schema56DatabaseConnectionFenceExecutionNotAttempted
				}
				return schema56DatabaseConnectionFenceExecutionReportedSuccess
			}
			return schema56DatabaseConnectionFenceExecutionReportedError
		}(),
		causeReported: cause != nil,
	}
}
