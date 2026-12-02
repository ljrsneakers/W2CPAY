package migration

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"reflect"
	"sort"
	"time"
)

const schema56PostgresClusterAdmissionFenceResolverTimeout = 5 * time.Second

var (
	ErrSchema56PostgresClusterAdmissionFencePreMutationRefused = errors.New(
		"schema56 PostgreSQL cluster admission fence refused before mutation",
	)
	ErrSchema56PostgresClusterAdmissionFenceOutcomeUnresolved = errors.New(
		"schema56 PostgreSQL cluster admission fence outcome is unresolved",
	)
	ErrSchema56PostgresClusterAdmissionFenceReceiptInvalid = errors.New(
		"schema56 PostgreSQL cluster admission fence receipt is invalid",
	)
)

type schema56PostgresClusterAdmissionFenceOutcome uint8

const (
	schema56PostgresClusterAdmissionFencePreMutationRefused schema56PostgresClusterAdmissionFenceOutcome = iota + 1
	schema56PostgresClusterAdmissionFenceKnownCommitted
	schema56PostgresClusterAdmissionFenceOutcomeUnresolved
)

type schema56PostgresClusterAdmissionFenceExecutionReport uint8

const (
	schema56PostgresClusterAdmissionFenceExecutionNotAttempted schema56PostgresClusterAdmissionFenceExecutionReport = iota + 1
	schema56PostgresClusterAdmissionFenceExecutionReportedSuccess
	schema56PostgresClusterAdmissionFenceExecutionReportedError
)

// schema56PostgresClusterAdmissionFenceError deliberately retains neither the
// database error nor generated SQL. Once C2 may have committed, every failure
// is unresolved and no cleanup path is allowed to set ALLOW_CONNECTIONS true.
type schema56PostgresClusterAdmissionFenceError struct {
	outcome           schema56PostgresClusterAdmissionFenceOutcome
	stage             string
	executionReported schema56PostgresClusterAdmissionFenceExecutionReport
}

func (failure *schema56PostgresClusterAdmissionFenceError) Error() string {
	if failure == nil {
		return "<nil>"
	}
	message := "schema56 PostgreSQL cluster admission fence failed"
	if failure.stage != "" {
		message += " at " + failure.stage
	}
	return message
}

func (failure *schema56PostgresClusterAdmissionFenceError) Is(target error) bool {
	if failure == nil {
		return false
	}
	switch target {
	case ErrSchema56PostgresClusterAdmissionFencePreMutationRefused:
		return failure.outcome == schema56PostgresClusterAdmissionFencePreMutationRefused
	case ErrSchema56PostgresClusterAdmissionFenceOutcomeUnresolved:
		return failure.outcome == schema56PostgresClusterAdmissionFenceOutcomeUnresolved
	default:
		return false
	}
}

// schema56PostgresClusterAdmissionFenceInput intentionally contains no caller
// supplied database roster. The exact dedicated-cluster roster must be read
// from C2 immediately before mutation and is then hash-bound into the plan.
type schema56PostgresClusterAdmissionFenceInput struct {
	TargetConnectionFenceReceipt schema56DatabaseConnectionFenceReceipt
}

type schema56PostgresClusterAdmissionFenceDatabaseRow struct {
	DatabaseOID      uint32
	DatabaseName     string
	DatabaseOwner    string
	AllowConnections bool
	IsTemplate       bool
}

type schema56PostgresClusterAdmissionFenceObservation struct {
	ControlIdentity         postgresControlSessionIdentity
	Readiness               schema56DatabaseConnectionFenceSessionReadiness
	ObservedAt              time.Time
	ClusterSystemIdentifier string
	Rows                    []schema56PostgresClusterAdmissionFenceDatabaseRow
}

// schema56PostgresClusterAdmissionFenceAtomicMutation contains no transaction
// control text. The adapter must execute every statement, in order, in one new
// writable transaction with synchronous_commit=on on the exact pinned C2
// connection. C2 is attached to the already-fenced target, so it can close the
// other three databases without attempting to disallow its current database.
type schema56PostgresClusterAdmissionFenceAtomicMutation struct {
	statements               []string
	requireSingleTransaction bool
	requireSynchronousCommit bool
	factsSHA256              [sha256.Size]byte
}

type schema56PostgresClusterAdmissionFenceTruthPlan struct {
	query       string
	expected    []schema56PostgresClusterAdmissionFenceDatabaseRow
	factsSHA256 [sha256.Size]byte
}

type schema56PostgresClusterAdmissionFenceExecutor interface {
	ObserveClusterAdmissionFenceReadiness(
		context.Context,
		string,
	) (schema56PostgresClusterAdmissionFenceObservation, error)
	ExecuteAtomicClusterAdmissionFence(
		context.Context,
		schema56PostgresClusterAdmissionFenceAtomicMutation,
	) error
}

type schema56PostgresClusterAdmissionFenceFreshTruthResolver interface {
	ResolveFreshClusterAdmissionFenceTruth(
		context.Context,
		schema56PostgresClusterAdmissionFenceTruthPlan,
	) (schema56PostgresClusterAdmissionFenceObservation, error)
}

// schema56PostgresClusterAdmissionFenceReceipt is exact-roster admission-only
// evidence. It is not a cluster backend drain, role/ACL fence,
// forwardStopReceipt, or re-admission authority. Existing clients and
// non-client/background writers are deliberately outside this receipt and must
// be drained/classified before any stopped55 assertion can be produced.
type schema56PostgresClusterAdmissionFenceReceipt struct {
	targetConnectionFenceReceipt schema56DatabaseConnectionFenceReceipt
	preMutationRoster            []schema56PostgresClusterAdmissionFenceDatabaseRow
	finalRoster                  []schema56PostgresClusterAdmissionFenceDatabaseRow
	preflightControlA            postgresControlSessionIdentity
	preflightControlB            postgresControlSessionIdentity
	clusterControl               postgresControlSessionIdentity
	clusterSystemIdentifier      string

	preMutationReadiness schema56DatabaseConnectionFenceSessionReadiness
	preMutationObserved  time.Time
	preflightAReadiness  schema56DatabaseConnectionFenceSessionReadiness
	preflightAObserved   time.Time
	clusterReadiness     schema56DatabaseConnectionFenceSessionReadiness
	clusterObserved      time.Time

	mutationPlanSHA256      [sha256.Size]byte
	truthPlanSHA256         [sha256.Size]byte
	preMutationEvidenceHash [sha256.Size]byte
	preflightAEvidenceHash  [sha256.Size]byte
	clusterEvidenceHash     [sha256.Size]byte
	evidenceSequenceSHA256  [sha256.Size]byte
	executionReport         schema56PostgresClusterAdmissionFenceExecutionReport
	factsSHA256             [sha256.Size]byte
}

func (receipt schema56PostgresClusterAdmissionFenceReceipt) outcome() (
	schema56PostgresClusterAdmissionFenceOutcome,
	error,
) {
	if err := schema56PostgresClusterAdmissionFenceValidateReceipt(receipt); err != nil {
		return schema56PostgresClusterAdmissionFenceOutcomeUnresolved, err
	}
	return schema56PostgresClusterAdmissionFenceKnownCommitted, nil
}

const schema56PostgresClusterAdmissionFenceRosterSQL = `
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
		session_user::text AS session_user_name,
		current_user::text AS current_user_name,
		activity.datid,
		activity.datname
	FROM pg_catalog.pg_stat_activity AS activity
	CROSS JOIN snapshot
	WHERE activity.pid = pg_catalog.pg_backend_pid()
	  AND activity.backend_type = 'client backend'
), readiness AS MATERIALIZED (
	SELECT
		pg_catalog.current_setting('server_version_num')::integer AS server_version_number,
		pg_catalog.pg_is_in_recovery() AS in_recovery,
		pg_catalog.current_setting('transaction_isolation')::text AS transaction_isolation,
		(pg_catalog.current_setting('transaction_read_only') = 'on') AS transaction_read_only,
		pg_catalog.current_setting('synchronous_commit')::text AS synchronous_commit,
		pg_catalog.clock_timestamp() AS observed_at
), roster AS MATERIALIZED (
	SELECT
		database.oid,
		database.datname,
		owner.rolname AS owner_name,
		database.datallowconn,
		database.datistemplate
	FROM pg_catalog.pg_database AS database
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = database.datdba
	CROSS JOIN snapshot
)
SELECT
	self.pid::bigint,
	self.backend_start,
	self.application_name::text,
	self.session_user_name,
	self.current_user_name,
	self.datid::bigint,
	self.datname::text,
	control.system_identifier,
	readiness.server_version_number,
	readiness.in_recovery,
	readiness.transaction_isolation,
	readiness.transaction_read_only,
	readiness.synchronous_commit,
	readiness.observed_at,
	roster.oid::bigint,
	roster.datname::text,
	roster.owner_name::text,
	roster.datallowconn,
	roster.datistemplate
FROM self
CROSS JOIN control
CROSS JOIN readiness
CROSS JOIN roster
ORDER BY roster.datname COLLATE "C", roster.oid`

// schema56PostgresClusterAdmissionFenceApply is deliberately unregistered. A
// successful executor return is never commit evidence; every result enters the
// same independent C1+K durable-truth path. The returned receipt cannot be
// consumed as a stopped-safe receipt.
func schema56PostgresClusterAdmissionFenceApply(
	ctx context.Context,
	input schema56PostgresClusterAdmissionFenceInput,
	executor schema56PostgresClusterAdmissionFenceExecutor,
	resolverA schema56PostgresClusterAdmissionFenceFreshTruthResolver,
	resolverK schema56PostgresClusterAdmissionFenceFreshTruthResolver,
) (schema56PostgresClusterAdmissionFenceReceipt, error) {
	receipt, err := schema56PostgresClusterAdmissionFenceValidateInput(
		ctx,
		input,
		executor,
		resolverA,
		resolverK,
	)
	if err != nil {
		return schema56PostgresClusterAdmissionFenceReceipt{},
			schema56PostgresClusterAdmissionFenceFailure(
				schema56PostgresClusterAdmissionFencePreMutationRefused,
				"input",
				schema56PostgresClusterAdmissionFenceExecutionNotAttempted,
			)
	}

	preMutation, err := executor.ObserveClusterAdmissionFenceReadiness(
		ctx,
		schema56PostgresClusterAdmissionFenceRosterSQL,
	)
	if err != nil {
		return schema56PostgresClusterAdmissionFenceReceipt{},
			schema56PostgresClusterAdmissionFenceFailure(
				schema56PostgresClusterAdmissionFencePreMutationRefused,
				"pre-mutation roster",
				schema56PostgresClusterAdmissionFenceExecutionNotAttempted,
			)
	}
	preRoster, err := schema56PostgresClusterAdmissionFenceValidatePreObservation(
		receipt,
		preMutation,
	)
	if err != nil {
		return schema56PostgresClusterAdmissionFenceReceipt{},
			schema56PostgresClusterAdmissionFenceFailure(
				schema56PostgresClusterAdmissionFencePreMutationRefused,
				"pre-mutation roster",
				schema56PostgresClusterAdmissionFenceExecutionNotAttempted,
			)
	}
	mutation := schema56PostgresClusterAdmissionFenceBuildMutation(receipt, preRoster)
	truthPlan := schema56PostgresClusterAdmissionFenceBuildTruthPlan(receipt, preRoster)
	if mutation.factsSHA256 == ([sha256.Size]byte{}) ||
		truthPlan.factsSHA256 == ([sha256.Size]byte{}) {
		return schema56PostgresClusterAdmissionFenceReceipt{},
			schema56PostgresClusterAdmissionFenceFailure(
				schema56PostgresClusterAdmissionFencePreMutationRefused,
				"plan",
				schema56PostgresClusterAdmissionFenceExecutionNotAttempted,
			)
	}

	executionErr := executor.ExecuteAtomicClusterAdmissionFence(ctx, mutation)
	executionReport := schema56PostgresClusterAdmissionFenceExecutionReportedSuccess
	if executionErr != nil {
		executionReport = schema56PostgresClusterAdmissionFenceExecutionReportedError
	}

	type resolverResult struct {
		name        postgresControlSessionName
		observation schema56PostgresClusterAdmissionFenceObservation
		err         error
		completedAt time.Time
		contextErr  error
	}
	resolverBase := context.WithoutCancel(ctx)
	resolverDeadline := time.Now().Add(
		schema56PostgresClusterAdmissionFenceResolverTimeout,
	)
	resolverACtx, cancelA := context.WithDeadline(
		resolverBase,
		resolverDeadline,
	)
	resolverKCtx, cancelK := context.WithDeadline(
		resolverBase,
		resolverDeadline,
	)
	// The buffered channel prevents a completed resolver from blocking after a
	// fail-closed return. This isolated state machine still cannot prove that a
	// driver which ignores context has physically stopped; a production adapter
	// must force-close its pinned connection and join the query before this
	// receipt can participate in any wider protocol.
	results := make(chan resolverResult, 2)
	go func() {
		observation, resolveErr := resolverA.ResolveFreshClusterAdmissionFenceTruth(
			resolverACtx,
			truthPlan,
		)
		completedAt := time.Now()
		results <- resolverResult{
			name:        postgresControlSessionPreflightControlA,
			observation: observation,
			err:         resolveErr,
			completedAt: completedAt,
			contextErr:  resolverACtx.Err(),
		}
	}()
	go func() {
		observation, resolveErr := resolverK.ResolveFreshClusterAdmissionFenceTruth(
			resolverKCtx,
			truthPlan,
		)
		completedAt := time.Now()
		results <- resolverResult{
			name:        postgresControlSessionClusterControl,
			observation: observation,
			err:         resolveErr,
			completedAt: completedAt,
			contextErr:  resolverKCtx.Err(),
		}
	}()

	resolved := make(map[postgresControlSessionName]resolverResult, 2)
	deadline := time.NewTimer(time.Until(resolverDeadline))
	defer deadline.Stop()
	for len(resolved) < 2 {
		select {
		case result := <-results:
			if _, duplicate := resolved[result.name]; duplicate {
				cancelA()
				cancelK()
				return schema56PostgresClusterAdmissionFenceReceipt{},
					schema56PostgresClusterAdmissionFenceFailure(
						schema56PostgresClusterAdmissionFenceOutcomeUnresolved,
						"durable truth query",
						executionReport,
					)
			}
			resolved[result.name] = result
		case <-deadline.C:
			cancelA()
			cancelK()
			return schema56PostgresClusterAdmissionFenceReceipt{},
				schema56PostgresClusterAdmissionFenceFailure(
					schema56PostgresClusterAdmissionFenceOutcomeUnresolved,
					"durable truth timeout",
					executionReport,
				)
		}
	}
	cancelA()
	cancelK()
	resultA := resolved[postgresControlSessionPreflightControlA]
	resultK := resolved[postgresControlSessionClusterControl]
	if resultA.err != nil || resultK.err != nil ||
		resultA.contextErr != nil || resultK.contextErr != nil ||
		!resultA.completedAt.Before(resolverDeadline) ||
		!resultK.completedAt.Before(resolverDeadline) {
		return schema56PostgresClusterAdmissionFenceReceipt{},
			schema56PostgresClusterAdmissionFenceFailure(
				schema56PostgresClusterAdmissionFenceOutcomeUnresolved,
				"durable truth query",
				executionReport,
			)
	}
	if err := schema56PostgresClusterAdmissionFenceValidatePostObservation(
		receipt,
		receipt.preflightControlA,
		preMutation.ObservedAt,
		truthPlan.expected,
		resultA.observation,
	); err != nil {
		return schema56PostgresClusterAdmissionFenceReceipt{},
			schema56PostgresClusterAdmissionFenceFailure(
				schema56PostgresClusterAdmissionFenceOutcomeUnresolved,
				"durable truth assertion C1",
				executionReport,
			)
	}
	if err := schema56PostgresClusterAdmissionFenceValidatePostObservation(
		receipt,
		receipt.clusterControlIdentity,
		preMutation.ObservedAt,
		truthPlan.expected,
		resultK.observation,
	); err != nil {
		return schema56PostgresClusterAdmissionFenceReceipt{},
			schema56PostgresClusterAdmissionFenceFailure(
				schema56PostgresClusterAdmissionFenceOutcomeUnresolved,
				"durable truth assertion K",
				executionReport,
			)
	}
	if schema56PostgresClusterAdmissionFenceRowsHash(resultA.observation.Rows) !=
		schema56PostgresClusterAdmissionFenceRowsHash(resultK.observation.Rows) {
		return schema56PostgresClusterAdmissionFenceReceipt{},
			schema56PostgresClusterAdmissionFenceFailure(
				schema56PostgresClusterAdmissionFenceOutcomeUnresolved,
				"independent truth disagreement",
				executionReport,
			)
	}

	finalReceipt := schema56PostgresClusterAdmissionFenceNewReceipt(
		receipt,
		preRoster,
		mutation,
		truthPlan,
		preMutation,
		resultA.observation,
		resultK.observation,
		executionReport,
	)
	if err := schema56PostgresClusterAdmissionFenceValidateReceipt(finalReceipt); err != nil {
		return schema56PostgresClusterAdmissionFenceReceipt{},
			schema56PostgresClusterAdmissionFenceFailure(
				schema56PostgresClusterAdmissionFenceOutcomeUnresolved,
				"receipt",
				executionReport,
			)
	}
	return finalReceipt, nil
}

func schema56PostgresClusterAdmissionFenceValidateInput(
	ctx context.Context,
	input schema56PostgresClusterAdmissionFenceInput,
	executor schema56PostgresClusterAdmissionFenceExecutor,
	resolverA schema56PostgresClusterAdmissionFenceFreshTruthResolver,
	resolverK schema56PostgresClusterAdmissionFenceFreshTruthResolver,
) (schema56DatabaseConnectionFenceReceipt, error) {
	if ctx == nil || ctx.Err() != nil ||
		schema56PostgresClusterAdmissionFenceNil(executor) ||
		schema56PostgresClusterAdmissionFenceNil(resolverA) ||
		schema56PostgresClusterAdmissionFenceNil(resolverK) {
		return schema56DatabaseConnectionFenceReceipt{},
			ErrSchema56PostgresClusterAdmissionFencePreMutationRefused
	}
	receipt := input.TargetConnectionFenceReceipt
	if err := schema56DatabaseConnectionFenceValidateReceipt(receipt); err != nil {
		return schema56DatabaseConnectionFenceReceipt{},
			ErrSchema56PostgresClusterAdmissionFencePreMutationRefused
	}
	outcome, err := receipt.outcome()
	if err != nil || outcome != schema56DatabaseConnectionFenceKnownCommitted ||
		receipt.targetDatabaseName == "postgres" ||
		receipt.targetDatabaseName == "template0" ||
		receipt.targetDatabaseName == "template1" ||
		receipt.clusterControlIdentity.DatabaseName != "postgres" ||
		receipt.clusterControlIdentity.DatabaseOID == 0 {
		return schema56DatabaseConnectionFenceReceipt{},
			ErrSchema56PostgresClusterAdmissionFencePreMutationRefused
	}
	return receipt, nil
}

func schema56PostgresClusterAdmissionFenceValidatePreObservation(
	receipt schema56DatabaseConnectionFenceReceipt,
	observation schema56PostgresClusterAdmissionFenceObservation,
) ([]schema56PostgresClusterAdmissionFenceDatabaseRow, error) {
	if !schema56DatabaseConnectionFenceSameIdentity(
		observation.ControlIdentity,
		receipt.preflightControlB,
	) || schema56DatabaseConnectionFenceValidateReadiness(observation.Readiness) != nil ||
		observation.ObservedAt.IsZero() ||
		observation.ObservedAt.Before(receipt.preflightAObserved) ||
		observation.ObservedAt.Before(receipt.preflightBObserved) ||
		observation.ClusterSystemIdentifier != receipt.clusterSystemIdentifier {
		return nil, ErrSchema56PostgresClusterAdmissionFencePreMutationRefused
	}
	rows, err := schema56PostgresClusterAdmissionFenceCanonicalRoster(
		receipt,
		observation.Rows,
		false,
	)
	if err != nil {
		return nil, ErrSchema56PostgresClusterAdmissionFencePreMutationRefused
	}
	return rows, nil
}

func schema56PostgresClusterAdmissionFenceValidatePostObservation(
	receipt schema56DatabaseConnectionFenceReceipt,
	expectedIdentity postgresControlSessionIdentity,
	preObservedAt time.Time,
	expected []schema56PostgresClusterAdmissionFenceDatabaseRow,
	observation schema56PostgresClusterAdmissionFenceObservation,
) error {
	if !schema56DatabaseConnectionFenceSameIdentity(
		observation.ControlIdentity,
		expectedIdentity,
	) || schema56DatabaseConnectionFenceValidateReadiness(observation.Readiness) != nil ||
		observation.ObservedAt.IsZero() || observation.ObservedAt.Before(preObservedAt) ||
		observation.ClusterSystemIdentifier != receipt.clusterSystemIdentifier {
		return ErrSchema56PostgresClusterAdmissionFenceOutcomeUnresolved
	}
	rows, err := schema56PostgresClusterAdmissionFenceCanonicalRoster(
		receipt,
		observation.Rows,
		true,
	)
	if err != nil || !schema56PostgresClusterAdmissionFenceSameRows(rows, expected) {
		return ErrSchema56PostgresClusterAdmissionFenceOutcomeUnresolved
	}
	return nil
}

func schema56PostgresClusterAdmissionFenceCanonicalRoster(
	receipt schema56DatabaseConnectionFenceReceipt,
	rows []schema56PostgresClusterAdmissionFenceDatabaseRow,
	requireAllFenced bool,
) ([]schema56PostgresClusterAdmissionFenceDatabaseRow, error) {
	if len(rows) != 4 {
		return nil, ErrSchema56PostgresClusterAdmissionFenceOutcomeUnresolved
	}
	canonical := append([]schema56PostgresClusterAdmissionFenceDatabaseRow(nil), rows...)
	sort.Slice(canonical, func(i, j int) bool {
		if canonical[i].DatabaseName != canonical[j].DatabaseName {
			return canonical[i].DatabaseName < canonical[j].DatabaseName
		}
		return canonical[i].DatabaseOID < canonical[j].DatabaseOID
	})
	if !schema56PostgresClusterAdmissionFenceSameRows(rows, canonical) {
		return nil, ErrSchema56PostgresClusterAdmissionFenceOutcomeUnresolved
	}
	byName := make(map[string]schema56PostgresClusterAdmissionFenceDatabaseRow, 4)
	seenOID := make(map[uint32]struct{}, 4)
	for _, row := range canonical {
		if row.DatabaseOID == 0 ||
			!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(row.DatabaseName) ||
			row.DatabaseOwner != receipt.targetDatabaseOwner {
			return nil, ErrSchema56PostgresClusterAdmissionFenceOutcomeUnresolved
		}
		if _, duplicate := byName[row.DatabaseName]; duplicate {
			return nil, ErrSchema56PostgresClusterAdmissionFenceOutcomeUnresolved
		}
		if _, duplicate := seenOID[row.DatabaseOID]; duplicate {
			return nil, ErrSchema56PostgresClusterAdmissionFenceOutcomeUnresolved
		}
		byName[row.DatabaseName] = row
		seenOID[row.DatabaseOID] = struct{}{}
	}
	target, targetExists := byName[receipt.targetDatabaseName]
	control, controlExists := byName["postgres"]
	template0, template0Exists := byName["template0"]
	template1, template1Exists := byName["template1"]
	if !targetExists || !controlExists || !template0Exists || !template1Exists ||
		target.DatabaseOID != receipt.targetDatabaseOID || target.IsTemplate ||
		target.AllowConnections ||
		control.DatabaseOID != receipt.clusterControlIdentity.DatabaseOID ||
		control.IsTemplate || !template0.IsTemplate || !template1.IsTemplate ||
		template0.AllowConnections {
		return nil, ErrSchema56PostgresClusterAdmissionFenceOutcomeUnresolved
	}
	if requireAllFenced && (control.AllowConnections || template1.AllowConnections) {
		return nil, ErrSchema56PostgresClusterAdmissionFenceOutcomeUnresolved
	}
	return canonical, nil
}

func schema56PostgresClusterAdmissionFenceBuildMutation(
	receipt schema56DatabaseConnectionFenceReceipt,
	preRoster []schema56PostgresClusterAdmissionFenceDatabaseRow,
) schema56PostgresClusterAdmissionFenceAtomicMutation {
	mutation := schema56PostgresClusterAdmissionFenceAtomicMutation{
		statements: []string{
			`ALTER DATABASE "postgres" ALLOW_CONNECTIONS false`,
			`ALTER DATABASE "template0" ALLOW_CONNECTIONS false`,
			`ALTER DATABASE "template1" ALLOW_CONNECTIONS false`,
		},
		requireSingleTransaction: true,
		requireSynchronousCommit: true,
	}
	mutation.factsSHA256 = schema56PostgresClusterAdmissionFenceMutationHash(
		receipt,
		preRoster,
		mutation,
	)
	return mutation
}

func schema56PostgresClusterAdmissionFenceBuildTruthPlan(
	receipt schema56DatabaseConnectionFenceReceipt,
	preRoster []schema56PostgresClusterAdmissionFenceDatabaseRow,
) schema56PostgresClusterAdmissionFenceTruthPlan {
	expected := append([]schema56PostgresClusterAdmissionFenceDatabaseRow(nil), preRoster...)
	for index := range expected {
		expected[index].AllowConnections = false
	}
	plan := schema56PostgresClusterAdmissionFenceTruthPlan{
		query:    schema56PostgresClusterAdmissionFenceRosterSQL,
		expected: expected,
	}
	plan.factsSHA256 = schema56PostgresClusterAdmissionFenceTruthPlanHash(receipt, plan)
	return plan
}

func schema56PostgresClusterAdmissionFenceNewReceipt(
	targetReceipt schema56DatabaseConnectionFenceReceipt,
	preRoster []schema56PostgresClusterAdmissionFenceDatabaseRow,
	mutation schema56PostgresClusterAdmissionFenceAtomicMutation,
	truthPlan schema56PostgresClusterAdmissionFenceTruthPlan,
	preMutation schema56PostgresClusterAdmissionFenceObservation,
	observationA schema56PostgresClusterAdmissionFenceObservation,
	observationK schema56PostgresClusterAdmissionFenceObservation,
	executionReport schema56PostgresClusterAdmissionFenceExecutionReport,
) schema56PostgresClusterAdmissionFenceReceipt {
	receipt := schema56PostgresClusterAdmissionFenceReceipt{
		targetConnectionFenceReceipt: targetReceipt,
		preMutationRoster:            append([]schema56PostgresClusterAdmissionFenceDatabaseRow(nil), preRoster...),
		finalRoster:                  append([]schema56PostgresClusterAdmissionFenceDatabaseRow(nil), truthPlan.expected...),
		preflightControlA:            targetReceipt.preflightControlA,
		preflightControlB:            targetReceipt.preflightControlB,
		clusterControl:               targetReceipt.clusterControlIdentity,
		clusterSystemIdentifier:      targetReceipt.clusterSystemIdentifier,
		preMutationReadiness:         preMutation.Readiness,
		preMutationObserved:          preMutation.ObservedAt,
		preflightAReadiness:          observationA.Readiness,
		preflightAObserved:           observationA.ObservedAt,
		clusterReadiness:             observationK.Readiness,
		clusterObserved:              observationK.ObservedAt,
		mutationPlanSHA256:           mutation.factsSHA256,
		truthPlanSHA256:              truthPlan.factsSHA256,
		executionReport:              executionReport,
	}
	receipt.preMutationEvidenceHash =
		schema56PostgresClusterAdmissionFenceObservationHash("pre-c2", 1, preMutation)
	receipt.preflightAEvidenceHash =
		schema56PostgresClusterAdmissionFenceObservationHash("post-c1", 3, observationA)
	receipt.clusterEvidenceHash =
		schema56PostgresClusterAdmissionFenceObservationHash("post-k", 4, observationK)
	receipt.evidenceSequenceSHA256 =
		schema56PostgresClusterAdmissionFenceEvidenceSequenceHash(receipt)
	receipt.factsSHA256 = schema56PostgresClusterAdmissionFenceReceiptHash(receipt)
	return receipt
}

func schema56PostgresClusterAdmissionFenceValidateReceipt(
	receipt schema56PostgresClusterAdmissionFenceReceipt,
) error {
	if err := schema56DatabaseConnectionFenceValidateReceipt(
		receipt.targetConnectionFenceReceipt,
	); err != nil {
		return ErrSchema56PostgresClusterAdmissionFenceReceiptInvalid
	}
	targetReceipt := receipt.targetConnectionFenceReceipt
	if receipt.clusterSystemIdentifier != targetReceipt.clusterSystemIdentifier ||
		!schema56DatabaseConnectionFenceSameIdentity(
			receipt.preflightControlA,
			targetReceipt.preflightControlA,
		) || !schema56DatabaseConnectionFenceSameIdentity(
		receipt.preflightControlB,
		targetReceipt.preflightControlB,
	) || !schema56DatabaseConnectionFenceSameIdentity(
		receipt.clusterControl,
		targetReceipt.clusterControlIdentity,
	) || receipt.clusterControl.DatabaseName != "postgres" ||
		schema56DatabaseConnectionFenceValidateReadiness(receipt.preMutationReadiness) != nil ||
		schema56DatabaseConnectionFenceValidateReadiness(receipt.preflightAReadiness) != nil ||
		schema56DatabaseConnectionFenceValidateReadiness(receipt.clusterReadiness) != nil ||
		receipt.preMutationObserved.IsZero() || receipt.preflightAObserved.IsZero() ||
		receipt.clusterObserved.IsZero() ||
		receipt.preMutationObserved.Before(targetReceipt.preflightAObserved) ||
		receipt.preMutationObserved.Before(targetReceipt.preflightBObserved) ||
		receipt.preflightAObserved.Before(receipt.preMutationObserved) ||
		receipt.clusterObserved.Before(receipt.preMutationObserved) ||
		(receipt.executionReport != schema56PostgresClusterAdmissionFenceExecutionReportedSuccess &&
			receipt.executionReport != schema56PostgresClusterAdmissionFenceExecutionReportedError) {
		return ErrSchema56PostgresClusterAdmissionFenceReceiptInvalid
	}
	preRoster, err := schema56PostgresClusterAdmissionFenceCanonicalRoster(
		targetReceipt,
		receipt.preMutationRoster,
		false,
	)
	if err != nil {
		return ErrSchema56PostgresClusterAdmissionFenceReceiptInvalid
	}
	finalRoster, err := schema56PostgresClusterAdmissionFenceCanonicalRoster(
		targetReceipt,
		receipt.finalRoster,
		true,
	)
	if err != nil {
		return ErrSchema56PostgresClusterAdmissionFenceReceiptInvalid
	}
	mutation := schema56PostgresClusterAdmissionFenceBuildMutation(targetReceipt, preRoster)
	truthPlan := schema56PostgresClusterAdmissionFenceBuildTruthPlan(targetReceipt, preRoster)
	if !schema56PostgresClusterAdmissionFenceSameRows(finalRoster, truthPlan.expected) ||
		receipt.mutationPlanSHA256 != mutation.factsSHA256 ||
		receipt.truthPlanSHA256 != truthPlan.factsSHA256 {
		return ErrSchema56PostgresClusterAdmissionFenceReceiptInvalid
	}
	preObservation := schema56PostgresClusterAdmissionFenceObservation{
		ControlIdentity:         receipt.preflightControlB,
		Readiness:               receipt.preMutationReadiness,
		ObservedAt:              receipt.preMutationObserved,
		ClusterSystemIdentifier: receipt.clusterSystemIdentifier,
		Rows:                    preRoster,
	}
	observationA := schema56PostgresClusterAdmissionFenceObservation{
		ControlIdentity:         receipt.preflightControlA,
		Readiness:               receipt.preflightAReadiness,
		ObservedAt:              receipt.preflightAObserved,
		ClusterSystemIdentifier: receipt.clusterSystemIdentifier,
		Rows:                    finalRoster,
	}
	observationK := schema56PostgresClusterAdmissionFenceObservation{
		ControlIdentity:         receipt.clusterControl,
		Readiness:               receipt.clusterReadiness,
		ObservedAt:              receipt.clusterObserved,
		ClusterSystemIdentifier: receipt.clusterSystemIdentifier,
		Rows:                    finalRoster,
	}
	var zero [sha256.Size]byte
	if receipt.preMutationEvidenceHash == zero ||
		receipt.preMutationEvidenceHash !=
			schema56PostgresClusterAdmissionFenceObservationHash("pre-c2", 1, preObservation) ||
		receipt.preflightAEvidenceHash == zero ||
		receipt.preflightAEvidenceHash !=
			schema56PostgresClusterAdmissionFenceObservationHash("post-c1", 3, observationA) ||
		receipt.clusterEvidenceHash == zero ||
		receipt.clusterEvidenceHash !=
			schema56PostgresClusterAdmissionFenceObservationHash("post-k", 4, observationK) ||
		receipt.evidenceSequenceSHA256 == zero ||
		receipt.evidenceSequenceSHA256 !=
			schema56PostgresClusterAdmissionFenceEvidenceSequenceHash(receipt) ||
		receipt.factsSHA256 == zero ||
		receipt.factsSHA256 != schema56PostgresClusterAdmissionFenceReceiptHash(receipt) {
		return ErrSchema56PostgresClusterAdmissionFenceReceiptInvalid
	}
	return nil
}

func schema56PostgresClusterAdmissionFenceMutationHash(
	receipt schema56DatabaseConnectionFenceReceipt,
	preRoster []schema56PostgresClusterAdmissionFenceDatabaseRow,
	mutation schema56PostgresClusterAdmissionFenceAtomicMutation,
) [sha256.Size]byte {
	digest := sha256.New()
	schema56PostgresClusterAdmissionFenceWriteString(digest, "w2cpay/schema56/cluster-admission-fence/mutation/v1")
	_, _ = digest.Write(receipt.factsSHA256[:])
	schema56PostgresClusterAdmissionFenceWriteRows(digest, preRoster)
	schema56PostgresClusterAdmissionFenceWriteBool(digest, mutation.requireSingleTransaction)
	schema56PostgresClusterAdmissionFenceWriteBool(digest, mutation.requireSynchronousCommit)
	for _, statement := range mutation.statements {
		schema56PostgresClusterAdmissionFenceWriteString(digest, statement)
	}
	return schema56PostgresClusterAdmissionFenceDigest(digest)
}

func schema56PostgresClusterAdmissionFenceTruthPlanHash(
	receipt schema56DatabaseConnectionFenceReceipt,
	plan schema56PostgresClusterAdmissionFenceTruthPlan,
) [sha256.Size]byte {
	digest := sha256.New()
	schema56PostgresClusterAdmissionFenceWriteString(digest, "w2cpay/schema56/cluster-admission-fence/truth-plan/v1")
	_, _ = digest.Write(receipt.factsSHA256[:])
	schema56PostgresClusterAdmissionFenceWriteString(digest, plan.query)
	schema56PostgresClusterAdmissionFenceWriteRows(digest, plan.expected)
	return schema56PostgresClusterAdmissionFenceDigest(digest)
}

func schema56PostgresClusterAdmissionFenceObservationHash(
	label string,
	sequence uint8,
	observation schema56PostgresClusterAdmissionFenceObservation,
) [sha256.Size]byte {
	digest := sha256.New()
	schema56PostgresClusterAdmissionFenceWriteString(digest, "w2cpay/schema56/cluster-admission-fence/observation/v1")
	schema56PostgresClusterAdmissionFenceWriteString(digest, label)
	schema56PostgresClusterAdmissionFenceWriteUint64(digest, uint64(sequence))
	schema56DatabaseConnectionFenceHashIdentity(
		func(value string) { schema56PostgresClusterAdmissionFenceWriteString(digest, value) },
		func(value uint64) { schema56PostgresClusterAdmissionFenceWriteUint64(digest, value) },
		observation.ControlIdentity,
	)
	schema56PostgresClusterAdmissionFenceWriteReadiness(digest, observation.Readiness)
	schema56PostgresClusterAdmissionFenceWriteString(
		digest,
		observation.ObservedAt.UTC().Format(time.RFC3339Nano),
	)
	schema56PostgresClusterAdmissionFenceWriteString(digest, observation.ClusterSystemIdentifier)
	schema56PostgresClusterAdmissionFenceWriteRows(digest, observation.Rows)
	return schema56PostgresClusterAdmissionFenceDigest(digest)
}

func schema56PostgresClusterAdmissionFenceEvidenceSequenceHash(
	receipt schema56PostgresClusterAdmissionFenceReceipt,
) [sha256.Size]byte {
	digest := sha256.New()
	schema56PostgresClusterAdmissionFenceWriteString(digest, "w2cpay/schema56/cluster-admission-fence/evidence-sequence/v1")
	_, _ = digest.Write(receipt.preMutationEvidenceHash[:])
	_, _ = digest.Write(receipt.mutationPlanSHA256[:])
	_, _ = digest.Write(receipt.preflightAEvidenceHash[:])
	_, _ = digest.Write(receipt.clusterEvidenceHash[:])
	_, _ = digest.Write(receipt.truthPlanSHA256[:])
	schema56PostgresClusterAdmissionFenceWriteUint64(digest, uint64(receipt.executionReport))
	return schema56PostgresClusterAdmissionFenceDigest(digest)
}

func schema56PostgresClusterAdmissionFenceReceiptHash(
	receipt schema56PostgresClusterAdmissionFenceReceipt,
) [sha256.Size]byte {
	digest := sha256.New()
	schema56PostgresClusterAdmissionFenceWriteString(digest, "w2cpay/schema56/cluster-admission-fence/receipt/v1")
	_, _ = digest.Write(receipt.targetConnectionFenceReceipt.factsSHA256[:])
	schema56PostgresClusterAdmissionFenceWriteString(digest, receipt.clusterSystemIdentifier)
	schema56DatabaseConnectionFenceHashIdentity(
		func(value string) { schema56PostgresClusterAdmissionFenceWriteString(digest, value) },
		func(value uint64) { schema56PostgresClusterAdmissionFenceWriteUint64(digest, value) },
		receipt.preflightControlA,
	)
	schema56DatabaseConnectionFenceHashIdentity(
		func(value string) { schema56PostgresClusterAdmissionFenceWriteString(digest, value) },
		func(value uint64) { schema56PostgresClusterAdmissionFenceWriteUint64(digest, value) },
		receipt.preflightControlB,
	)
	schema56DatabaseConnectionFenceHashIdentity(
		func(value string) { schema56PostgresClusterAdmissionFenceWriteString(digest, value) },
		func(value uint64) { schema56PostgresClusterAdmissionFenceWriteUint64(digest, value) },
		receipt.clusterControl,
	)
	schema56PostgresClusterAdmissionFenceWriteRows(digest, receipt.preMutationRoster)
	schema56PostgresClusterAdmissionFenceWriteRows(digest, receipt.finalRoster)
	schema56PostgresClusterAdmissionFenceWriteReadiness(digest, receipt.preMutationReadiness)
	schema56PostgresClusterAdmissionFenceWriteReadiness(digest, receipt.preflightAReadiness)
	schema56PostgresClusterAdmissionFenceWriteReadiness(digest, receipt.clusterReadiness)
	schema56PostgresClusterAdmissionFenceWriteString(digest, receipt.preMutationObserved.UTC().Format(time.RFC3339Nano))
	schema56PostgresClusterAdmissionFenceWriteString(digest, receipt.preflightAObserved.UTC().Format(time.RFC3339Nano))
	schema56PostgresClusterAdmissionFenceWriteString(digest, receipt.clusterObserved.UTC().Format(time.RFC3339Nano))
	_, _ = digest.Write(receipt.mutationPlanSHA256[:])
	_, _ = digest.Write(receipt.truthPlanSHA256[:])
	_, _ = digest.Write(receipt.preMutationEvidenceHash[:])
	_, _ = digest.Write(receipt.preflightAEvidenceHash[:])
	_, _ = digest.Write(receipt.clusterEvidenceHash[:])
	_, _ = digest.Write(receipt.evidenceSequenceSHA256[:])
	schema56PostgresClusterAdmissionFenceWriteUint64(digest, uint64(receipt.executionReport))
	schema56PostgresClusterAdmissionFenceWriteString(digest, "exact-four-database-roster-all-datallowconn=false")
	return schema56PostgresClusterAdmissionFenceDigest(digest)
}

func schema56PostgresClusterAdmissionFenceRowsHash(
	rows []schema56PostgresClusterAdmissionFenceDatabaseRow,
) [sha256.Size]byte {
	digest := sha256.New()
	schema56PostgresClusterAdmissionFenceWriteString(digest, "w2cpay/schema56/cluster-admission-fence/rows/v1")
	schema56PostgresClusterAdmissionFenceWriteRows(digest, rows)
	return schema56PostgresClusterAdmissionFenceDigest(digest)
}

func schema56PostgresClusterAdmissionFenceWriteRows(
	digest interface{ Write([]byte) (int, error) },
	rows []schema56PostgresClusterAdmissionFenceDatabaseRow,
) {
	schema56PostgresClusterAdmissionFenceWriteUint64(digest, uint64(len(rows)))
	for _, row := range rows {
		schema56PostgresClusterAdmissionFenceWriteUint64(digest, uint64(row.DatabaseOID))
		schema56PostgresClusterAdmissionFenceWriteString(digest, row.DatabaseName)
		schema56PostgresClusterAdmissionFenceWriteString(digest, row.DatabaseOwner)
		schema56PostgresClusterAdmissionFenceWriteBool(digest, row.AllowConnections)
		schema56PostgresClusterAdmissionFenceWriteBool(digest, row.IsTemplate)
	}
}

func schema56PostgresClusterAdmissionFenceWriteReadiness(
	digest interface{ Write([]byte) (int, error) },
	readiness schema56DatabaseConnectionFenceSessionReadiness,
) {
	schema56PostgresClusterAdmissionFenceWriteUint64(digest, uint64(readiness.ServerVersionNumber))
	schema56PostgresClusterAdmissionFenceWriteBool(digest, readiness.InRecovery)
	schema56PostgresClusterAdmissionFenceWriteString(digest, readiness.TransactionIsolation)
	schema56PostgresClusterAdmissionFenceWriteBool(digest, readiness.TransactionReadOnly)
	schema56PostgresClusterAdmissionFenceWriteString(digest, readiness.SynchronousCommit)
}

func schema56PostgresClusterAdmissionFenceWriteString(
	digest interface{ Write([]byte) (int, error) },
	value string,
) {
	schema56PostgresClusterAdmissionFenceWriteUint64(digest, uint64(len(value)))
	_, _ = digest.Write([]byte(value))
}

func schema56PostgresClusterAdmissionFenceWriteUint64(
	digest interface{ Write([]byte) (int, error) },
	value uint64,
) {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], value)
	_, _ = digest.Write(encoded[:])
}

func schema56PostgresClusterAdmissionFenceWriteBool(
	digest interface{ Write([]byte) (int, error) },
	value bool,
) {
	if value {
		schema56PostgresClusterAdmissionFenceWriteUint64(digest, 1)
		return
	}
	schema56PostgresClusterAdmissionFenceWriteUint64(digest, 0)
}

func schema56PostgresClusterAdmissionFenceDigest(
	digest interface{ Sum([]byte) []byte },
) [sha256.Size]byte {
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func schema56PostgresClusterAdmissionFenceSameRows(
	left []schema56PostgresClusterAdmissionFenceDatabaseRow,
	right []schema56PostgresClusterAdmissionFenceDatabaseRow,
) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func schema56PostgresClusterAdmissionFenceFailure(
	outcome schema56PostgresClusterAdmissionFenceOutcome,
	stage string,
	executionReport schema56PostgresClusterAdmissionFenceExecutionReport,
) error {
	return &schema56PostgresClusterAdmissionFenceError{
		outcome:           outcome,
		stage:             stage,
		executionReported: executionReport,
	}
}

func schema56PostgresClusterAdmissionFenceNil(value any) bool {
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
