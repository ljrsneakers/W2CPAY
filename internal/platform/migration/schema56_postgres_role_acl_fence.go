package migration

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const schema56PostgresRoleACLFenceResolverTimeout = 5 * time.Second

var (
	// ErrSchema56PostgresRoleACLFencePreMutationRefused means that C2 did not
	// receive the atomic mutation. Retrying is safe only after rebuilding the
	// complete, reviewed classifier input from fresh catalog truth.
	ErrSchema56PostgresRoleACLFencePreMutationRefused = errors.New(
		"schema56 PostgreSQL role ACL fence refused before mutation",
	)

	// ErrSchema56PostgresRoleACLFenceOutcomeUnresolved means that the C2
	// transaction may have committed, but two independent fresh observations
	// did not prove the expected stopped state in the reviewed inventory scope.
	// The
	// database must remain connection-fenced and fail stopped.
	ErrSchema56PostgresRoleACLFenceOutcomeUnresolved = errors.New(
		"schema56 PostgreSQL role ACL fence outcome is unresolved",
	)

	ErrSchema56PostgresRoleACLFenceReceiptInvalid = errors.New(
		"schema56 PostgreSQL role ACL fence receipt is invalid",
	)
)

type schema56PostgresRoleACLFenceOutcome uint8

const (
	schema56PostgresRoleACLFencePreMutationRefused schema56PostgresRoleACLFenceOutcome = iota + 1
	schema56PostgresRoleACLFenceKnownCommitted
	schema56PostgresRoleACLFenceOutcomeUnresolved
)

type schema56PostgresRoleACLFenceExecutionReport uint8

const (
	schema56PostgresRoleACLFenceExecutionNotAttempted schema56PostgresRoleACLFenceExecutionReport = iota + 1
	schema56PostgresRoleACLFenceExecutionReportedSuccess
	schema56PostgresRoleACLFenceExecutionReportedError
)

// schema56PostgresRoleACLFenceError intentionally retains neither a database
// error nor SQL/DSN text. After ExecuteAtomicRoleACLFence starts, even an error
// result is a may-commit outcome and only durable truth may classify it.
type schema56PostgresRoleACLFenceError struct {
	outcome           schema56PostgresRoleACLFenceOutcome
	stage             string
	executionReported schema56PostgresRoleACLFenceExecutionReport
}

func (failure *schema56PostgresRoleACLFenceError) Error() string {
	if failure == nil {
		return "<nil>"
	}
	base := "schema56 PostgreSQL role ACL fence failed"
	if failure.stage != "" {
		base += " at " + failure.stage
	}
	return base
}

func (failure *schema56PostgresRoleACLFenceError) Is(target error) bool {
	if failure == nil {
		return false
	}
	switch target {
	case ErrSchema56PostgresRoleACLFencePreMutationRefused:
		return failure.outcome == schema56PostgresRoleACLFencePreMutationRefused
	case ErrSchema56PostgresRoleACLFenceOutcomeUnresolved:
		return failure.outcome == schema56PostgresRoleACLFenceOutcomeUnresolved
	default:
		return false
	}
}

type schema56PostgresRoleACLFenceRoleBinding struct {
	Name string
	OID  uint32
}

// schema56PostgresRoleACLFenceInput binds names to the OIDs seen by the
// reviewed pre-mutation classifier. A drop/recreate ABA therefore cannot be
// accepted merely because a post-mutation role has the same name.
//
// ExpectedStoppedAuthorizationGraphSHA256 is schema56CanonicalRowsSHA256 over
// the one-column PG16 jsonb row stream in the current truth-plan inventory.
// JSON keeps SQL NULL distinct from text and the outer COLLATE "C" ordering
// removes database-locale ambiguity. The current inventory covers role
// attributes/OIDs, memberships and PG16 membership options, database/schema/
// relation/column/sequence/function/default ACLs, ownership, role settings,
// RLS, and PUBLIC. The unregistered admin-plane classifier candidate extends
// that same query with code-owned coverage plus refusal rows for type/domain,
// language, parameter ACL, tablespace, FDW/server/user-mapping, large-object,
// extension, publication and subscription authority. This input remains only
// a downstream comparator: it neither creates nor trusts an approved digest or
// activates that classifier on its own.
type schema56PostgresRoleACLFenceInput struct {
	ConnectionFenceReceipt    schema56DatabaseConnectionFenceReceipt
	ClusterBackendDrainSHA256 [sha256.Size]byte

	TargetDatabaseOID       uint32
	TargetDatabaseName      string
	TargetDatabaseOwner     string
	ClusterSystemIdentifier string
	PreflightControlA       postgresControlSessionIdentity
	PreflightControlB       postgresControlSessionIdentity
	OuterOperationLock      postgresControlSessionIdentity
	MigrationDriver         postgresControlSessionIdentity
	ClusterControl          postgresControlSessionIdentity

	MigrationOwner       schema56PostgresRoleACLFenceRoleBinding
	IsolatedObjectOwners []schema56PostgresRoleACLFenceRoleBinding
	WriterCapabilities   []schema56PostgresRoleACLFenceRoleBinding
	WriterLogins         []schema56PostgresRoleACLFenceRoleBinding
	DirectACLGrantees    []schema56PostgresRoleACLFenceRoleBinding

	ClassifierManifestSHA256                [sha256.Size]byte
	ClassifierReceiptSHA256                 [sha256.Size]byte
	ExpectedStoppedAuthorizationGraphRows   uint64
	ExpectedStoppedAuthorizationGraphSHA256 [sha256.Size]byte
}

type schema56PostgresRoleACLFenceRoleClass uint8

const (
	schema56PostgresRoleACLFenceMigrationOwner schema56PostgresRoleACLFenceRoleClass = iota + 1
	schema56PostgresRoleACLFenceIsolatedObjectOwner
	schema56PostgresRoleACLFenceWriterCapability
	schema56PostgresRoleACLFenceWriterLogin
	schema56PostgresRoleACLFenceDirectACLGrantee
)

// schema56PostgresRoleACLFenceRoleTruthRow is deliberately a post-mutation
// catalog fact, not a caller assertion. MatchCount must be exactly one.
// Password state is deliberately absent: pg_roles always masks rolpassword,
// while pg_authid is not readable after the migration owner is self-demoted.
// A future production caller must bind a separate external-administrator
// password-null attestation rather than laundering the mask into evidence. The
// three setting counts distinguish global, target-database, and other-database
// pg_db_role_setting rows; ALTER ROLE RESET ALL cannot hide a database-specific
// setting from the verifier. This isolated mutator resets global and target
// settings only. Any other-database row therefore makes both post observations
// fail unresolved and prevents a receipt; enumerating and classifying those
// databases remains a production classifier/mutator blocker.
type schema56PostgresRoleACLFenceRoleTruthRow struct {
	Class        schema56PostgresRoleACLFenceRoleClass
	ExpectedName string
	ExpectedOID  uint32
	MatchCount   int64
	RoleName     string
	RoleOID      uint32

	CanLogin           bool
	IsSuperuser        bool
	CanCreateRole      bool
	CanCreateDB        bool
	CanReplicate       bool
	CanBypassRLS       bool
	Inherit            bool
	ConnectionLimit    int32
	ValidUntilInfinity bool

	GlobalSettingCount         int64
	TargetDatabaseSettingCount int64
	OtherDatabaseSettingCount  int64
}

// schema56PostgresRoleACLFenceAuthoritySessionTruthRow contains only facts
// that pg_stat_activity and pg_control_system can actually observe about a
// different backend. PostgreSQL does not expose another session's current_user;
// retaining postgresControlSessionIdentity here would falsely turn the expected
// current_user into observed evidence. C1 and C2 are re-attested through their
// own connections; the outer, migration-driver, and K current_user facts still require their
// separate protected-capability re-attestation in a future production caller.
// These before/after rows are point observations, not a continuous exclusion
// boundary: an unclassified authority can connect, mutate cluster catalogs, and
// disconnect between them. Production registration therefore also requires an
// enforced cluster-wide authority-change/admission barrier. This is one reason
// the private receipt below is deliberately nonauthorizing.
type schema56PostgresRoleACLFenceAuthoritySessionTruthRow struct {
	SlotName                postgresControlSessionName
	Matched                 bool
	PID                     int32
	BackendStart            time.Time
	ApplicationName         string
	SessionUser             string
	DatabaseOID             uint32
	DatabaseName            string
	ClusterSystemIdentifier string
}

type schema56PostgresRoleACLFenceControlObservation struct {
	Identity   postgresControlSessionIdentity
	Readiness  schema56DatabaseConnectionFenceSessionReadiness
	ObservedAt time.Time
}

// schema56PostgresRoleACLFenceTruthPlan contains only generated, read-only SQL
// and non-secret target facts. A resolver must begin one new post-mutation
// REPEATABLE READ, READ ONLY transaction on one pinned C1 or C2 connection,
// acquire its first snapshot only after ExecuteAtomicRoleACLFence returns, and
// run every component inside that same transaction. Four independent READ
// COMMITTED statements could combine facts that never existed in one durable
// state and are forbidden. The resolver hashes the ordered authorization rows
// using the canonical row encoder documented below and re-attests its physical
// identity before returning.
type schema56PostgresRoleACLFenceTruthPlan struct {
	targetDatabaseOID   uint32
	targetDatabaseName  string
	snapshotSQL         string
	targetTruthSQL      string
	roleTruthSQL        string
	authorizationSQL    string
	authoritySessionSQL string
	factsSHA256         [sha256.Size]byte
}

// schema56PostgresRoleACLFenceAtomicMutation has no BEGIN/COMMIT strings. The
// executor contract requires one new transaction on the exact freshly attested
// C2 session with synchronous_commit=on, execution in slice order, and one
// COMMIT. It must not retry a statement or open a replacement connection.
type schema56PostgresRoleACLFenceAtomicMutation struct {
	statements               []string
	requireSingleTransaction bool
	requireSynchronousCommit bool
	factsSHA256              [sha256.Size]byte
}

type schema56PostgresRoleACLFenceExecutor interface {
	ObserveRoleACLControlReadiness(
		context.Context,
		string,
	) (schema56PostgresRoleACLFenceControlObservation, error)
	ExecuteAtomicRoleACLFence(
		context.Context,
		schema56PostgresRoleACLFenceAtomicMutation,
	) error
}

type schema56PostgresRoleACLFenceTruthObservation struct {
	ControlIdentity postgresControlSessionIdentity
	Readiness       schema56DatabaseConnectionFenceSessionReadiness
	ObservedAt      time.Time
	SnapshotBefore  string
	SnapshotAfter   string
	TargetRows      []schema56DatabaseConnectionFenceTruthRow
	Roles           []schema56PostgresRoleACLFenceRoleTruthRow

	MigrationAuthoritySessionsBefore []schema56PostgresRoleACLFenceAuthoritySessionTruthRow
	MigrationAuthoritySessionsAfter  []schema56PostgresRoleACLFenceAuthoritySessionTruthRow

	AuthorizationGraphCanonical bool
	AuthorizationGraphRows      uint64
	AuthorizationGraphSHA256    [sha256.Size]byte
}

type schema56PostgresRoleACLFenceFreshTruthResolver interface {
	ResolveFreshRoleACLFenceTruth(
		context.Context,
		schema56PostgresRoleACLFenceTruthPlan,
	) (schema56PostgresRoleACLFenceTruthObservation, error)
}

// schema56PostgresRoleACLFenceReceipt is role-ACL-fence-only evidence. It is
// not a forwardStopReceipt and cannot authorize Schema56 or re-admission. In
// particular, owner-inherent privileges are not claimed to be revocable; they
// remain contained by owner NOLOGIN, the prior datallowconn=false receipt, and
// the later exact backend drain. The caller-supplied classified role sets are
// also not treated as a production classifier.
type schema56PostgresRoleACLFenceReceipt struct {
	connectionFenceReceipt    schema56DatabaseConnectionFenceReceipt
	clusterBackendDrainSHA256 [sha256.Size]byte
	targetDatabaseOID         uint32
	targetDatabaseName        string
	targetDatabaseOwner       string
	clusterSystemIdentifier   string
	preflightControlA         postgresControlSessionIdentity
	preflightControlB         postgresControlSessionIdentity
	outerOperationLock        postgresControlSessionIdentity
	migrationDriver           postgresControlSessionIdentity
	clusterControl            postgresControlSessionIdentity
	migrationOwner            schema56PostgresRoleACLFenceRoleBinding
	isolatedObjectOwners      []schema56PostgresRoleACLFenceRoleBinding
	writerCapabilities        []schema56PostgresRoleACLFenceRoleBinding
	writerLogins              []schema56PostgresRoleACLFenceRoleBinding
	directACLGrantees         []schema56PostgresRoleACLFenceRoleBinding

	classifierManifestSHA256                [sha256.Size]byte
	classifierReceiptSHA256                 [sha256.Size]byte
	expectedStoppedAuthorizationGraphRows   uint64
	expectedStoppedAuthorizationGraphSHA256 [sha256.Size]byte
	mutationPlanSHA256                      [sha256.Size]byte
	truthPlanSHA256                         [sha256.Size]byte

	controlReadiness          schema56DatabaseConnectionFenceSessionReadiness
	controlObserved           time.Time
	roleTruthRows             []schema56PostgresRoleACLFenceRoleTruthRow
	preflightAReadiness       schema56DatabaseConnectionFenceSessionReadiness
	preflightAObserved        time.Time
	preflightASnapshot        string
	preflightBReadiness       schema56DatabaseConnectionFenceSessionReadiness
	preflightBObserved        time.Time
	preflightBSnapshot        string
	controlObservationHash    [sha256.Size]byte
	preflightAObservationHash [sha256.Size]byte
	preflightBObservationHash [sha256.Size]byte
	evidenceSequenceHash      [sha256.Size]byte
	executionReport           schema56PostgresRoleACLFenceExecutionReport
	factsSHA256               [sha256.Size]byte
}

func (receipt schema56PostgresRoleACLFenceReceipt) outcome() (
	schema56PostgresRoleACLFenceOutcome,
	error,
) {
	if err := schema56PostgresRoleACLFenceValidateReceipt(receipt); err != nil {
		return schema56PostgresRoleACLFenceOutcomeUnresolved, err
	}
	return schema56PostgresRoleACLFenceKnownCommitted, nil
}

const schema56PostgresRoleACLFenceControlReadinessSQL = `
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
		pg_catalog.current_setting('server_version_num')::integer AS server_version_number,
		pg_catalog.pg_is_in_recovery() AS in_recovery,
		pg_catalog.current_setting('transaction_isolation')::text AS transaction_isolation,
		(pg_catalog.current_setting('transaction_read_only') = 'on') AS transaction_read_only,
		pg_catalog.current_setting('synchronous_commit')::text AS synchronous_commit,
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

// schema56PostgresRoleACLFenceApply is intentionally not registered in the
// migration factory. Both a reported COMMIT and every error/timeout/cancel
// result enter the same C1+C2 durable-truth path.
func schema56PostgresRoleACLFenceApply(
	ctx context.Context,
	input schema56PostgresRoleACLFenceInput,
	executor schema56PostgresRoleACLFenceExecutor,
	resolverA schema56PostgresRoleACLFenceFreshTruthResolver,
	resolverB schema56PostgresRoleACLFenceFreshTruthResolver,
) (schema56PostgresRoleACLFenceReceipt, error) {
	canonical, err := schema56PostgresRoleACLFenceValidateAndCanonicalizeInput(
		ctx, input, executor, resolverA, resolverB,
	)
	if err != nil {
		return schema56PostgresRoleACLFenceReceipt{},
			schema56PostgresRoleACLFenceFailure(
				schema56PostgresRoleACLFencePreMutationRefused,
				"input",
				schema56PostgresRoleACLFenceExecutionNotAttempted,
			)
	}
	mutation, err := schema56PostgresRoleACLFenceBuildMutation(canonical)
	if err != nil {
		return schema56PostgresRoleACLFenceReceipt{},
			schema56PostgresRoleACLFenceFailure(
				schema56PostgresRoleACLFencePreMutationRefused,
				"mutation plan",
				schema56PostgresRoleACLFenceExecutionNotAttempted,
			)
	}
	truthPlan, err := schema56PostgresRoleACLFenceBuildTruthPlan(canonical)
	if err != nil {
		return schema56PostgresRoleACLFenceReceipt{},
			schema56PostgresRoleACLFenceFailure(
				schema56PostgresRoleACLFencePreMutationRefused,
				"truth plan",
				schema56PostgresRoleACLFenceExecutionNotAttempted,
			)
	}

	control, err := executor.ObserveRoleACLControlReadiness(
		ctx,
		schema56PostgresRoleACLFenceControlReadinessSQL,
	)
	if err != nil || !schema56DatabaseConnectionFenceSameIdentity(
		control.Identity,
		canonical.PreflightControlB,
	) || schema56PostgresRoleACLFenceValidateControlReadiness(control.Readiness) != nil ||
		control.ObservedAt.IsZero() {
		return schema56PostgresRoleACLFenceReceipt{},
			schema56PostgresRoleACLFenceFailure(
				schema56PostgresRoleACLFencePreMutationRefused,
				"fresh C2 identity",
				schema56PostgresRoleACLFenceExecutionNotAttempted,
			)
	}

	executionErr := executor.ExecuteAtomicRoleACLFence(ctx, mutation)
	executionReport := schema56PostgresRoleACLFenceExecutionReportedSuccess
	if executionErr != nil {
		executionReport = schema56PostgresRoleACLFenceExecutionReportedError
	}

	// Caller cancellation is not allowed to abandon an unknown C2 commit. Start
	// both independent observations before waiting for either result: a driver
	// that ignores C1 cancellation must not prevent C2 from being invoked. The
	// buffered result channels also let a resolver that returns just after its
	// budget exit without blocking. A resolver that ignores both its context and
	// physical connection close can still strand its own goroutine; that hard
	// cleanup limitation remains a production-registration blocker.
	type resolverResult struct {
		observation schema56PostgresRoleACLFenceTruthObservation
		err         error
		finishedAt  time.Time
	}
	resolverBaseCtx := context.WithoutCancel(ctx)
	resolverACtx, cancelA := context.WithTimeout(
		resolverBaseCtx,
		schema56PostgresRoleACLFenceResolverTimeout,
	)
	resolverBCtx, cancelB := context.WithTimeout(
		resolverBaseCtx,
		schema56PostgresRoleACLFenceResolverTimeout,
	)
	resultA := make(chan resolverResult, 1)
	resultB := make(chan resolverResult, 1)
	go func() {
		observation, resolveErr := resolverA.ResolveFreshRoleACLFenceTruth(
			resolverACtx,
			truthPlan,
		)
		resultA <- resolverResult{
			observation: observation,
			err:         resolveErr,
			finishedAt:  time.Now(),
		}
	}()
	go func() {
		observation, resolveErr := resolverB.ResolveFreshRoleACLFenceTruth(
			resolverBCtx,
			truthPlan,
		)
		resultB <- resolverResult{
			observation: observation,
			err:         resolveErr,
			finishedAt:  time.Now(),
		}
	}()
	deadlineA, _ := resolverACtx.Deadline()
	deadlineB, _ := resolverBCtx.Deadline()
	resultAInput, resultBInput := (<-chan resolverResult)(resultA), (<-chan resolverResult)(resultB)
	doneA, doneB := resolverACtx.Done(), resolverBCtx.Done()
	var resolvedA, resolvedB resolverResult
	for resultAInput != nil || resultBInput != nil {
		select {
		case resolved := <-resultAInput:
			if resolved.finishedAt.After(deadlineA) {
				resolved = resolverResult{err: context.DeadlineExceeded}
			}
			resolvedA = resolved
			resultAInput, doneA = nil, nil
		case resolved := <-resultBInput:
			if resolved.finishedAt.After(deadlineB) {
				resolved = resolverResult{err: context.DeadlineExceeded}
			}
			resolvedB = resolved
			resultBInput, doneB = nil, nil
		case <-doneA:
			// Prefer a result that was already completed within budget even when
			// the result and deadline channels become ready together.
			select {
			case resolved := <-resultAInput:
				if resolved.finishedAt.After(deadlineA) {
					resolved = resolverResult{err: context.DeadlineExceeded}
				}
				resolvedA = resolved
			default:
				resolvedA = resolverResult{err: resolverACtx.Err()}
			}
			resultAInput, doneA = nil, nil
		case <-doneB:
			select {
			case resolved := <-resultBInput:
				if resolved.finishedAt.After(deadlineB) {
					resolved = resolverResult{err: context.DeadlineExceeded}
				}
				resolvedB = resolved
			default:
				resolvedB = resolverResult{err: resolverBCtx.Err()}
			}
			resultBInput, doneB = nil, nil
		}
	}
	cancelA()
	cancelB()
	observationA, resolveAErr := resolvedA.observation, resolvedA.err
	observationB, resolveBErr := resolvedB.observation, resolvedB.err

	if resolveAErr != nil || resolveBErr != nil {
		return schema56PostgresRoleACLFenceReceipt{},
			schema56PostgresRoleACLFenceFailure(
				schema56PostgresRoleACLFenceOutcomeUnresolved,
				"durable truth query",
				executionReport,
			)
	}
	if err := schema56PostgresRoleACLFenceValidateObservation(
		canonical,
		canonical.PreflightControlA,
		control.ObservedAt,
		observationA,
	); err != nil {
		return schema56PostgresRoleACLFenceReceipt{},
			schema56PostgresRoleACLFenceFailure(
				schema56PostgresRoleACLFenceOutcomeUnresolved,
				"durable truth assertion C1",
				executionReport,
			)
	}
	if err := schema56PostgresRoleACLFenceValidateObservation(
		canonical,
		canonical.PreflightControlB,
		control.ObservedAt,
		observationB,
	); err != nil {
		return schema56PostgresRoleACLFenceReceipt{},
			schema56PostgresRoleACLFenceFailure(
				schema56PostgresRoleACLFenceOutcomeUnresolved,
				"durable truth assertion C2",
				executionReport,
			)
	}
	if schema56PostgresRoleACLFenceRoleRowsHash(observationA.Roles) !=
		schema56PostgresRoleACLFenceRoleRowsHash(observationB.Roles) ||
		observationA.AuthorizationGraphRows != observationB.AuthorizationGraphRows ||
		observationA.AuthorizationGraphSHA256 != observationB.AuthorizationGraphSHA256 {
		return schema56PostgresRoleACLFenceReceipt{},
			schema56PostgresRoleACLFenceFailure(
				schema56PostgresRoleACLFenceOutcomeUnresolved,
				"independent truth disagreement",
				executionReport,
			)
	}

	receipt := schema56PostgresRoleACLFenceNewReceipt(
		canonical,
		mutation,
		truthPlan,
		control,
		observationA,
		observationB,
		executionReport,
	)
	if err := schema56PostgresRoleACLFenceValidateReceipt(receipt); err != nil {
		return schema56PostgresRoleACLFenceReceipt{},
			schema56PostgresRoleACLFenceFailure(
				schema56PostgresRoleACLFenceOutcomeUnresolved,
				"receipt",
				executionReport,
			)
	}
	return receipt, nil
}

func schema56PostgresRoleACLFenceValidateAndCanonicalizeInput(
	ctx context.Context,
	input schema56PostgresRoleACLFenceInput,
	executor schema56PostgresRoleACLFenceExecutor,
	resolverA schema56PostgresRoleACLFenceFreshTruthResolver,
	resolverB schema56PostgresRoleACLFenceFreshTruthResolver,
) (schema56PostgresRoleACLFenceInput, error) {
	if ctx == nil || ctx.Err() != nil || executor == nil || resolverA == nil || resolverB == nil {
		return schema56PostgresRoleACLFenceInput{}, ErrSchema56PostgresRoleACLFencePreMutationRefused
	}
	return schema56PostgresRoleACLFenceCanonicalizeInput(input)
}

func schema56PostgresRoleACLFenceCanonicalizeInput(
	input schema56PostgresRoleACLFenceInput,
) (schema56PostgresRoleACLFenceInput, error) {
	var zero [sha256.Size]byte
	if input.TargetDatabaseOID == 0 ||
		!schema56RoleNamePattern.MatchString(input.TargetDatabaseName) ||
		input.TargetDatabaseOwner != schema56PostgresExpectedMigrationRole ||
		!validPostgresSystemIdentifier(input.ClusterSystemIdentifier) ||
		input.ClassifierManifestSHA256 == zero ||
		input.ClassifierReceiptSHA256 == zero ||
		input.ExpectedStoppedAuthorizationGraphRows == 0 ||
		input.ExpectedStoppedAuthorizationGraphSHA256 == zero ||
		input.ClusterBackendDrainSHA256 == zero ||
		schema56DatabaseConnectionFenceValidateReceipt(input.ConnectionFenceReceipt) != nil {
		return schema56PostgresRoleACLFenceInput{}, ErrSchema56PostgresRoleACLFencePreMutationRefused
	}
	connectionReceipt := input.ConnectionFenceReceipt
	if connectionReceipt.targetDatabaseOID != input.TargetDatabaseOID ||
		connectionReceipt.targetDatabaseName != input.TargetDatabaseName ||
		connectionReceipt.targetDatabaseOwner != input.TargetDatabaseOwner ||
		connectionReceipt.clusterSystemIdentifier != input.ClusterSystemIdentifier ||
		!schema56DatabaseConnectionFenceSameIdentity(
			connectionReceipt.preflightControlA,
			input.PreflightControlA,
		) || !schema56DatabaseConnectionFenceSameIdentity(
		connectionReceipt.preflightControlB,
		input.PreflightControlB,
	) || !schema56DatabaseConnectionFenceSameIdentity(
		connectionReceipt.clusterControlIdentity,
		input.ClusterControl,
	) {
		return schema56PostgresRoleACLFenceInput{}, ErrSchema56PostgresRoleACLFencePreMutationRefused
	}
	sessions, err := newPostgresControlSessionSet(
		input.OuterOperationLock,
		input.MigrationDriver,
		input.PreflightControlA,
		input.PreflightControlB,
		input.ClusterControl,
	)
	if err != nil || sessions.require(
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
		postgresControlSessionPreflightControlA,
		postgresControlSessionPreflightControlB,
		postgresControlSessionClusterControl,
	) != nil {
		return schema56PostgresRoleACLFenceInput{}, ErrSchema56PostgresRoleACLFencePreMutationRefused
	}
	for _, identity := range []postgresControlSessionIdentity{
		input.OuterOperationLock,
		input.MigrationDriver,
		input.PreflightControlA,
		input.PreflightControlB,
	} {
		if identity.DatabaseOID != input.TargetDatabaseOID ||
			identity.DatabaseName != input.TargetDatabaseName ||
			identity.SessionUser != input.TargetDatabaseOwner ||
			identity.CurrentUser != input.TargetDatabaseOwner ||
			identity.ClusterSystemIdentifier != input.ClusterSystemIdentifier {
			return schema56PostgresRoleACLFenceInput{}, ErrSchema56PostgresRoleACLFencePreMutationRefused
		}
	}
	if input.ClusterControl.DatabaseOID == input.TargetDatabaseOID ||
		input.ClusterControl.DatabaseName == input.TargetDatabaseName ||
		input.ClusterControl.SessionUser != input.TargetDatabaseOwner ||
		input.ClusterControl.CurrentUser != input.TargetDatabaseOwner ||
		input.ClusterControl.ClusterSystemIdentifier != input.ClusterSystemIdentifier {
		return schema56PostgresRoleACLFenceInput{}, ErrSchema56PostgresRoleACLFencePreMutationRefused
	}

	canonical := input
	canonical.IsolatedObjectOwners = append(
		[]schema56PostgresRoleACLFenceRoleBinding(nil),
		input.IsolatedObjectOwners...,
	)
	canonical.WriterCapabilities = append(
		[]schema56PostgresRoleACLFenceRoleBinding(nil),
		input.WriterCapabilities...,
	)
	canonical.WriterLogins = append(
		[]schema56PostgresRoleACLFenceRoleBinding(nil),
		input.WriterLogins...,
	)
	canonical.DirectACLGrantees = append(
		[]schema56PostgresRoleACLFenceRoleBinding(nil),
		input.DirectACLGrantees...,
	)
	sort.Slice(canonical.WriterCapabilities, func(i, j int) bool {
		return canonical.WriterCapabilities[i].Name < canonical.WriterCapabilities[j].Name
	})
	sort.Slice(canonical.IsolatedObjectOwners, func(i, j int) bool {
		return canonical.IsolatedObjectOwners[i].Name < canonical.IsolatedObjectOwners[j].Name
	})
	sort.Slice(canonical.WriterLogins, func(i, j int) bool {
		return canonical.WriterLogins[i].Name < canonical.WriterLogins[j].Name
	})
	sort.Slice(canonical.DirectACLGrantees, func(i, j int) bool {
		return canonical.DirectACLGrantees[i].Name < canonical.DirectACLGrantees[j].Name
	})

	if canonical.MigrationOwner.Name != input.TargetDatabaseOwner ||
		canonical.MigrationOwner.OID == 0 {
		return schema56PostgresRoleACLFenceInput{}, ErrSchema56PostgresRoleACLFencePreMutationRefused
	}
	expectedObjectOwners := []string{"w2cpay_state_owner", "w2cpay_table_owner"}
	if len(canonical.IsolatedObjectOwners) != len(expectedObjectOwners) {
		return schema56PostgresRoleACLFenceInput{}, ErrSchema56PostgresRoleACLFencePreMutationRefused
	}
	for index, binding := range canonical.IsolatedObjectOwners {
		if binding.Name != expectedObjectOwners[index] || binding.OID == 0 {
			return schema56PostgresRoleACLFenceInput{}, ErrSchema56PostgresRoleACLFencePreMutationRefused
		}
	}
	expectedCapabilities := schema56WriterCapabilitiesInventory()
	if len(canonical.WriterCapabilities) != len(expectedCapabilities) {
		return schema56PostgresRoleACLFenceInput{}, ErrSchema56PostgresRoleACLFencePreMutationRefused
	}
	expectedCapabilityNames := make([]string, 0, len(expectedCapabilities))
	for _, capability := range expectedCapabilities {
		expectedCapabilityNames = append(expectedCapabilityNames, capability.Role)
	}
	sort.Strings(expectedCapabilityNames)
	for index, binding := range canonical.WriterCapabilities {
		if binding.Name != expectedCapabilityNames[index] || binding.OID == 0 {
			return schema56PostgresRoleACLFenceInput{}, ErrSchema56PostgresRoleACLFencePreMutationRefused
		}
	}
	if len(canonical.WriterLogins) == 0 {
		return schema56PostgresRoleACLFenceInput{}, ErrSchema56PostgresRoleACLFencePreMutationRefused
	}

	seenNames := map[string]struct{}{canonical.MigrationOwner.Name: {}}
	seenOIDs := map[uint32]struct{}{canonical.MigrationOwner.OID: {}}
	validateBindings := func(bindings []schema56PostgresRoleACLFenceRoleBinding) error {
		for _, binding := range bindings {
			if binding.OID == 0 || !schema56RoleNamePattern.MatchString(binding.Name) {
				return ErrSchema56PostgresRoleACLFencePreMutationRefused
			}
			if _, exists := seenNames[binding.Name]; exists {
				return ErrSchema56PostgresRoleACLFencePreMutationRefused
			}
			if _, exists := seenOIDs[binding.OID]; exists {
				return ErrSchema56PostgresRoleACLFencePreMutationRefused
			}
			seenNames[binding.Name] = struct{}{}
			seenOIDs[binding.OID] = struct{}{}
		}
		return nil
	}
	if validateBindings(canonical.IsolatedObjectOwners) != nil ||
		validateBindings(canonical.WriterCapabilities) != nil ||
		validateBindings(canonical.WriterLogins) != nil ||
		validateBindings(canonical.DirectACLGrantees) != nil {
		return schema56PostgresRoleACLFenceInput{}, ErrSchema56PostgresRoleACLFencePreMutationRefused
	}
	loginSet := make(map[string]struct{}, len(canonical.WriterLogins))
	for _, login := range canonical.WriterLogins {
		loginSet[login.Name] = struct{}{}
	}
	for _, fixed := range schema56FixedWriterLoginInventory() {
		if _, exists := loginSet[fixed]; !exists {
			return schema56PostgresRoleACLFenceInput{}, ErrSchema56PostgresRoleACLFencePreMutationRefused
		}
	}
	return canonical, nil
}

func schema56PostgresRoleACLFenceBuildMutation(
	input schema56PostgresRoleACLFenceInput,
) (schema56PostgresRoleACLFenceAtomicMutation, error) {
	writerLogins := schema56PostgresRoleACLFenceBindingNames(input.WriterLogins)
	directGrantees := schema56PostgresRoleACLFenceBindingNames(input.DirectACLGrantees)
	admission, err := schema56AdmissionFenceStatements(
		input.TargetDatabaseName,
		writerLogins,
	)
	if err != nil {
		return schema56PostgresRoleACLFenceAtomicMutation{}, err
	}
	quotedDatabase, err := schema56QuoteIdentifier(input.TargetDatabaseName)
	if err != nil || len(admission) < 3 {
		return schema56PostgresRoleACLFenceAtomicMutation{},
			ErrSchema56PostgresRoleACLFencePreMutationRefused
	}
	ownerIsolation := make([]string, 0, 3*len(input.IsolatedObjectOwners))
	for _, owner := range input.IsolatedObjectOwners {
		quotedOwner, quoteErr := schema56QuoteIdentifier(owner.Name)
		if quoteErr != nil {
			return schema56PostgresRoleACLFenceAtomicMutation{}, quoteErr
		}
		ownerIsolation = append(ownerIsolation,
			"ALTER ROLE "+quotedOwner+
				" NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE"+
				" NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1"+
				" VALID UNTIL 'infinity' PASSWORD NULL",
			"ALTER ROLE "+quotedOwner+" RESET ALL",
			"ALTER ROLE "+quotedOwner+" IN DATABASE "+quotedDatabase+" RESET ALL",
		)
	}
	// The disposable mechanics executor is the migration owner itself. A
	// bootstrap-superuser owner must retain that authority until every other
	// role and ACL mutation has completed; PostgreSQL checks role attributes at
	// each statement, so self-demotion cannot precede those mutations. Reset
	// the owner's future-session settings first, perform the complete fence,
	// and make the irreversible full self-demotion the final statement.
	ownerDemotion := `ALTER ROLE "w2cpay_owner" NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL 'infinity' PASSWORD NULL`
	admission = append(
		append(append([]string(nil), admission[1:3]...), ownerIsolation...),
		admission[3:]...,
	)
	revokes, err := schema56WriterRevokeStatements(writerLogins, directGrantees)
	if err != nil {
		return schema56PostgresRoleACLFenceAtomicMutation{}, err
	}
	statements := append(append([]string(nil), admission...), revokes...)
	statements = append(statements, ownerDemotion)
	if len(statements) == 0 || statements[len(statements)-1] != ownerDemotion {
		return schema56PostgresRoleACLFenceAtomicMutation{}, ErrSchema56PostgresRoleACLFencePreMutationRefused
	}
	mutation := schema56PostgresRoleACLFenceAtomicMutation{
		statements:               statements,
		requireSingleTransaction: true,
		requireSynchronousCommit: true,
	}
	mutation.factsSHA256 = schema56PostgresRoleACLFenceMutationHash(input, mutation)
	return mutation, nil
}

func schema56PostgresRoleACLFenceBuildTruthPlan(
	input schema56PostgresRoleACLFenceInput,
) (schema56PostgresRoleACLFenceTruthPlan, error) {
	expectedRoles := schema56PostgresRoleACLFenceExpectedRoles(input)
	if len(expectedRoles) == 0 {
		return schema56PostgresRoleACLFenceTruthPlan{}, ErrSchema56PostgresRoleACLFencePreMutationRefused
	}
	values := make([]string, 0, len(expectedRoles))
	for _, role := range expectedRoles {
		values = append(values, fmt.Sprintf(
			"(%d,%s,%d::oid)",
			role.Class,
			schema56SQLString(role.ExpectedName),
			role.ExpectedOID,
		))
	}
	roleSQL := `
WITH expected(role_class, expected_name, expected_oid) AS (VALUES ` +
		strings.Join(values, ",") + `)
SELECT
	expected.role_class::integer,
	expected.expected_name::text,
	expected.expected_oid::bigint,
	actual.match_count,
	actual.role_name,
	actual.role_oid,
	actual.rolcanlogin,
	actual.rolsuper,
	actual.rolcreaterole,
	actual.rolcreatedb,
	actual.rolreplication,
	actual.rolbypassrls,
	actual.rolinherit,
	actual.rolconnlimit,
	actual.valid_until_infinity,
	settings.global_setting_count,
	settings.target_database_setting_count,
	settings.other_database_setting_count
FROM expected
CROSS JOIN LATERAL (
	SELECT
		pg_catalog.count(*)::bigint AS match_count,
		COALESCE(pg_catalog.min(role.rolname::text), '') AS role_name,
		COALESCE(pg_catalog.min(role.oid::bigint), 0) AS role_oid,
		COALESCE(pg_catalog.bool_and(role.rolcanlogin), false) AS rolcanlogin,
		COALESCE(pg_catalog.bool_and(role.rolsuper), false) AS rolsuper,
		COALESCE(pg_catalog.bool_and(role.rolcreaterole), false) AS rolcreaterole,
		COALESCE(pg_catalog.bool_and(role.rolcreatedb), false) AS rolcreatedb,
		COALESCE(pg_catalog.bool_and(role.rolreplication), false) AS rolreplication,
		COALESCE(pg_catalog.bool_and(role.rolbypassrls), false) AS rolbypassrls,
		COALESCE(pg_catalog.bool_and(role.rolinherit), false) AS rolinherit,
		COALESCE(pg_catalog.min(role.rolconnlimit), 0) AS rolconnlimit,
		COALESCE(pg_catalog.bool_and(
			role.rolvaliduntil IS NOT DISTINCT FROM 'infinity'::timestamptz
		), false) AS valid_until_infinity
	FROM pg_catalog.pg_roles AS role
	WHERE role.oid = expected.expected_oid
	   OR role.rolname = expected.expected_name
) AS actual
CROSS JOIN LATERAL (
	SELECT
		pg_catalog.count(*) FILTER (WHERE setting.setdatabase = 0)::bigint
			AS global_setting_count,
		pg_catalog.count(*) FILTER (WHERE setting.setdatabase = ` +
		fmt.Sprintf("%d::oid", input.TargetDatabaseOID) + `)::bigint
			AS target_database_setting_count,
		pg_catalog.count(*) FILTER (
			WHERE setting.setdatabase <> 0
			  AND setting.setdatabase <> ` + fmt.Sprintf("%d::oid", input.TargetDatabaseOID) + `
		)::bigint AS other_database_setting_count
	FROM pg_catalog.pg_db_role_setting AS setting
	JOIN pg_catalog.pg_roles AS setting_role ON setting_role.oid = setting.setrole
	WHERE setting_role.oid = expected.expected_oid
	   OR setting_role.rolname = expected.expected_name
) AS settings
ORDER BY expected.role_class, expected.expected_name COLLATE "C"`
	authoritySessions := schema56PostgresRoleACLFenceExpectedAuthoritySessions(input)
	authorityValues := make([]string, 0, len(authoritySessions))
	for _, session := range authoritySessions {
		authorityValues = append(authorityValues, fmt.Sprintf(
			"(%s,%d,%s::timestamptz,%s,%s,%d::oid,%s)",
			schema56SQLString(string(session.SlotName)),
			session.PID,
			schema56SQLString(session.BackendStart.UTC().Format(time.RFC3339Nano)),
			schema56SQLString(session.ApplicationName),
			schema56SQLString(session.SessionUser),
			session.DatabaseOID,
			schema56SQLString(session.DatabaseName),
		))
	}
	authoritySQL := `
WITH snapshot AS MATERIALIZED (
	SELECT pg_catalog.pg_stat_clear_snapshot()
), control AS MATERIALIZED (
	SELECT system_identifier::text AS system_identifier
	FROM pg_catalog.pg_control_system()
	), expected(
		slot_name, pid, backend_start, application_name, expected_session_user,
		database_oid, database_name
) AS (VALUES ` + strings.Join(authorityValues, ",") + `),
authority AS MATERIALIZED (
	SELECT
		activity.pid,
		activity.backend_start,
		activity.application_name,
		activity.usename,
		activity.datid,
		activity.datname,
		control.system_identifier
	FROM pg_catalog.pg_stat_activity AS activity
	CROSS JOIN snapshot
	CROSS JOIN control
	-- Deliberately inspect every cluster client backend instead of filtering
	-- through an MVCC role-membership closure. A membership or attribute change
	-- after the resolver snapshot could otherwise hide a newly authoritative
	-- session from the post observation. The exact five controls are the only
	-- accepted cluster clients during this high-risk boundary.
	WHERE activity.backend_type = 'client backend'
)
SELECT
	COALESCE(expected.slot_name, '')::text AS slot_name,
	(expected.slot_name IS NOT NULL) AS matched,
	authority.pid::bigint,
	authority.backend_start,
	authority.application_name::text,
	authority.usename::text,
	authority.datid::bigint,
	authority.datname::text,
	authority.system_identifier
FROM authority
LEFT JOIN expected
	ON expected.pid = authority.pid
	AND expected.backend_start = authority.backend_start
	AND expected.application_name = authority.application_name
		AND expected.expected_session_user = authority.usename
	AND expected.database_oid = authority.datid
	AND expected.database_name = authority.datname
ORDER BY
	COALESCE(expected.slot_name, '') COLLATE "C",
	authority.pid,
	authority.backend_start`
	authorizationSQL := `
SELECT pg_catalog.jsonb_build_array(
	graph.edge_kind,
	graph.object_identity,
	graph.sub_identity,
	graph.grantor,
	graph.grantee,
	graph.privilege_type,
	graph.is_grantable,
	graph.metadata
)::text AS canonical_row
FROM (` + schema56AuthorizationGraphInventorySQL() + `) AS graph
ORDER BY
	graph.edge_kind COLLATE "C" NULLS FIRST,
	graph.object_identity COLLATE "C" NULLS FIRST,
	graph.sub_identity COLLATE "C" NULLS FIRST,
	graph.grantor COLLATE "C" NULLS FIRST,
	graph.grantee COLLATE "C" NULLS FIRST,
	graph.privilege_type COLLATE "C" NULLS FIRST,
	graph.is_grantable,
	graph.metadata COLLATE "C" NULLS FIRST`
	plan := schema56PostgresRoleACLFenceTruthPlan{
		targetDatabaseOID:   input.TargetDatabaseOID,
		targetDatabaseName:  input.TargetDatabaseName,
		snapshotSQL:         `SELECT pg_catalog.pg_current_snapshot()::text`,
		targetTruthSQL:      schema56DatabaseConnectionFenceTruthSQL,
		roleTruthSQL:        roleSQL,
		authorizationSQL:    authorizationSQL,
		authoritySessionSQL: authoritySQL,
	}
	plan.factsSHA256 = schema56PostgresRoleACLFenceTruthPlanHash(input, plan)
	return plan, nil
}

func schema56PostgresRoleACLFenceValidateObservation(
	input schema56PostgresRoleACLFenceInput,
	expectedIdentity postgresControlSessionIdentity,
	mutationObservedAt time.Time,
	observation schema56PostgresRoleACLFenceTruthObservation,
) error {
	if !schema56DatabaseConnectionFenceSameIdentity(
		observation.ControlIdentity,
		expectedIdentity,
	) || schema56PostgresRoleACLFenceValidateTruthReadiness(observation.Readiness) != nil ||
		observation.ObservedAt.IsZero() ||
		observation.ObservedAt.Before(mutationObservedAt) ||
		observation.SnapshotBefore == "" ||
		observation.SnapshotBefore != observation.SnapshotAfter {
		return ErrSchema56PostgresRoleACLFenceOutcomeUnresolved
	}
	if len(observation.TargetRows) != 1 {
		return ErrSchema56PostgresRoleACLFenceOutcomeUnresolved
	}
	target := observation.TargetRows[0]
	if target.DatabaseOID != input.TargetDatabaseOID ||
		target.DatabaseName != input.TargetDatabaseName ||
		target.DatabaseOwner != input.TargetDatabaseOwner ||
		target.ClusterSystemIdentifier != input.ClusterSystemIdentifier ||
		target.AllowConnections || target.IsTemplate {
		return ErrSchema56PostgresRoleACLFenceOutcomeUnresolved
	}
	expectedRows := schema56PostgresRoleACLFenceExpectedRoles(input)
	if len(observation.Roles) != len(expectedRows) {
		return ErrSchema56PostgresRoleACLFenceOutcomeUnresolved
	}
	for index, expected := range expectedRows {
		observed := observation.Roles[index]
		if observed.Class != expected.Class ||
			observed.ExpectedName != expected.ExpectedName ||
			observed.ExpectedOID != expected.ExpectedOID ||
			observed.MatchCount != 1 ||
			observed.RoleName != expected.ExpectedName ||
			observed.RoleOID != expected.ExpectedOID ||
			observed.GlobalSettingCount < 0 ||
			observed.TargetDatabaseSettingCount < 0 ||
			observed.OtherDatabaseSettingCount < 0 {
			return ErrSchema56PostgresRoleACLFenceOutcomeUnresolved
		}
		switch observed.Class {
		case schema56PostgresRoleACLFenceMigrationOwner:
			if observed.CanLogin || observed.IsSuperuser ||
				observed.CanCreateRole || observed.CanCreateDB ||
				observed.CanReplicate || observed.CanBypassRLS ||
				observed.Inherit || observed.ConnectionLimit != -1 ||
				!observed.ValidUntilInfinity ||
				observed.GlobalSettingCount != 0 ||
				observed.TargetDatabaseSettingCount != 0 ||
				observed.OtherDatabaseSettingCount != 0 {
				return ErrSchema56PostgresRoleACLFenceOutcomeUnresolved
			}
		case schema56PostgresRoleACLFenceIsolatedObjectOwner:
			if observed.CanLogin || observed.IsSuperuser ||
				observed.CanCreateRole || observed.CanCreateDB ||
				observed.CanReplicate || observed.CanBypassRLS ||
				observed.Inherit || observed.ConnectionLimit != -1 ||
				!observed.ValidUntilInfinity ||
				observed.GlobalSettingCount != 0 ||
				observed.TargetDatabaseSettingCount != 0 ||
				observed.OtherDatabaseSettingCount != 0 {
				return ErrSchema56PostgresRoleACLFenceOutcomeUnresolved
			}
		case schema56PostgresRoleACLFenceWriterCapability,
			schema56PostgresRoleACLFenceWriterLogin:
			if observed.CanLogin || observed.IsSuperuser ||
				observed.CanCreateRole || observed.CanCreateDB ||
				observed.CanReplicate || observed.CanBypassRLS ||
				observed.Inherit || observed.ConnectionLimit != -1 ||
				!observed.ValidUntilInfinity ||
				observed.GlobalSettingCount != 0 ||
				observed.TargetDatabaseSettingCount != 0 ||
				observed.OtherDatabaseSettingCount != 0 {
				return ErrSchema56PostgresRoleACLFenceOutcomeUnresolved
			}
		case schema56PostgresRoleACLFenceDirectACLGrantee:
			// Its complete attributes, memberships and remaining authority are
			// accepted only through the reviewed full-graph digest below.
		default:
			return ErrSchema56PostgresRoleACLFenceOutcomeUnresolved
		}
	}
	if !schema56PostgresRoleACLFenceAuthoritySessionSlicesEqual(
		observation.MigrationAuthoritySessionsBefore,
		schema56PostgresRoleACLFenceExpectedAuthoritySessions(input),
	) || !schema56PostgresRoleACLFenceAuthoritySessionSlicesEqual(
		observation.MigrationAuthoritySessionsAfter,
		schema56PostgresRoleACLFenceExpectedAuthoritySessions(input),
	) {
		return ErrSchema56PostgresRoleACLFenceOutcomeUnresolved
	}
	if !observation.AuthorizationGraphCanonical ||
		observation.AuthorizationGraphRows !=
			input.ExpectedStoppedAuthorizationGraphRows ||
		observation.AuthorizationGraphSHA256 !=
			input.ExpectedStoppedAuthorizationGraphSHA256 {
		return ErrSchema56PostgresRoleACLFenceOutcomeUnresolved
	}
	return nil
}

func schema56PostgresRoleACLFenceValidateControlReadiness(
	readiness schema56DatabaseConnectionFenceSessionReadiness,
) error {
	if readiness.ServerVersionNumber/10_000 != 16 || readiness.InRecovery ||
		readiness.TransactionIsolation != "read committed" ||
		readiness.TransactionReadOnly || readiness.SynchronousCommit != "on" {
		return ErrSchema56PostgresRoleACLFenceOutcomeUnresolved
	}
	return nil
}

func schema56PostgresRoleACLFenceValidateTruthReadiness(
	readiness schema56DatabaseConnectionFenceSessionReadiness,
) error {
	if readiness.ServerVersionNumber/10_000 != 16 || readiness.InRecovery ||
		readiness.TransactionIsolation != "repeatable read" ||
		!readiness.TransactionReadOnly || readiness.SynchronousCommit != "on" {
		return ErrSchema56PostgresRoleACLFenceOutcomeUnresolved
	}
	return nil
}

func schema56PostgresRoleACLFenceExpectedRoles(
	input schema56PostgresRoleACLFenceInput,
) []schema56PostgresRoleACLFenceRoleTruthRow {
	result := make([]schema56PostgresRoleACLFenceRoleTruthRow, 0,
		1+len(input.IsolatedObjectOwners)+len(input.WriterCapabilities)+
			len(input.WriterLogins)+len(input.DirectACLGrantees),
	)
	appendBinding := func(class schema56PostgresRoleACLFenceRoleClass, binding schema56PostgresRoleACLFenceRoleBinding) {
		result = append(result, schema56PostgresRoleACLFenceRoleTruthRow{
			Class:        class,
			ExpectedName: binding.Name,
			ExpectedOID:  binding.OID,
		})
	}
	appendBinding(schema56PostgresRoleACLFenceMigrationOwner, input.MigrationOwner)
	for _, binding := range input.IsolatedObjectOwners {
		appendBinding(schema56PostgresRoleACLFenceIsolatedObjectOwner, binding)
	}
	for _, binding := range input.WriterCapabilities {
		appendBinding(schema56PostgresRoleACLFenceWriterCapability, binding)
	}
	for _, binding := range input.WriterLogins {
		appendBinding(schema56PostgresRoleACLFenceWriterLogin, binding)
	}
	for _, binding := range input.DirectACLGrantees {
		appendBinding(schema56PostgresRoleACLFenceDirectACLGrantee, binding)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Class != result[j].Class {
			return result[i].Class < result[j].Class
		}
		return result[i].ExpectedName < result[j].ExpectedName
	})
	return result
}

func schema56PostgresRoleACLFenceExpectedAuthoritySessions(
	input schema56PostgresRoleACLFenceInput,
) []schema56PostgresRoleACLFenceAuthoritySessionTruthRow {
	identities := []postgresControlSessionIdentity{
		input.OuterOperationLock, input.MigrationDriver,
		input.PreflightControlA, input.PreflightControlB, input.ClusterControl,
	}
	result := make(
		[]schema56PostgresRoleACLFenceAuthoritySessionTruthRow,
		0,
		len(identities),
	)
	for _, identity := range identities {
		result = append(result, schema56PostgresRoleACLFenceAuthoritySessionTruthRow{
			SlotName:                identity.Name,
			Matched:                 true,
			PID:                     identity.PID,
			BackendStart:            identity.BackendStart,
			ApplicationName:         identity.ApplicationName,
			SessionUser:             identity.SessionUser,
			DatabaseOID:             identity.DatabaseOID,
			DatabaseName:            identity.DatabaseName,
			ClusterSystemIdentifier: identity.ClusterSystemIdentifier,
		})
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].SlotName < result[j].SlotName
	})
	return result
}

func schema56PostgresRoleACLFenceAuthoritySessionSlicesEqual(
	left []schema56PostgresRoleACLFenceAuthoritySessionTruthRow,
	right []schema56PostgresRoleACLFenceAuthoritySessionTruthRow,
) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if !left[index].Matched || !right[index].Matched ||
			left[index].SlotName != right[index].SlotName ||
			left[index].PID != right[index].PID ||
			!left[index].BackendStart.Equal(right[index].BackendStart) ||
			left[index].ApplicationName != right[index].ApplicationName ||
			left[index].SessionUser != right[index].SessionUser ||
			left[index].DatabaseOID != right[index].DatabaseOID ||
			left[index].DatabaseName != right[index].DatabaseName ||
			left[index].ClusterSystemIdentifier != right[index].ClusterSystemIdentifier {
			return false
		}
	}
	return true
}

func schema56PostgresRoleACLFenceBindingNames(
	bindings []schema56PostgresRoleACLFenceRoleBinding,
) []string {
	result := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		result = append(result, binding.Name)
	}
	return result
}

func schema56PostgresRoleACLFenceNewReceipt(
	input schema56PostgresRoleACLFenceInput,
	mutation schema56PostgresRoleACLFenceAtomicMutation,
	truthPlan schema56PostgresRoleACLFenceTruthPlan,
	control schema56PostgresRoleACLFenceControlObservation,
	observationA schema56PostgresRoleACLFenceTruthObservation,
	observationB schema56PostgresRoleACLFenceTruthObservation,
	executionReport schema56PostgresRoleACLFenceExecutionReport,
) schema56PostgresRoleACLFenceReceipt {
	receipt := schema56PostgresRoleACLFenceReceipt{
		connectionFenceReceipt:                  input.ConnectionFenceReceipt,
		clusterBackendDrainSHA256:               input.ClusterBackendDrainSHA256,
		targetDatabaseOID:                       input.TargetDatabaseOID,
		targetDatabaseName:                      input.TargetDatabaseName,
		targetDatabaseOwner:                     input.TargetDatabaseOwner,
		clusterSystemIdentifier:                 input.ClusterSystemIdentifier,
		preflightControlA:                       input.PreflightControlA,
		preflightControlB:                       input.PreflightControlB,
		outerOperationLock:                      input.OuterOperationLock,
		migrationDriver:                         input.MigrationDriver,
		clusterControl:                          input.ClusterControl,
		migrationOwner:                          input.MigrationOwner,
		isolatedObjectOwners:                    append([]schema56PostgresRoleACLFenceRoleBinding(nil), input.IsolatedObjectOwners...),
		writerCapabilities:                      append([]schema56PostgresRoleACLFenceRoleBinding(nil), input.WriterCapabilities...),
		writerLogins:                            append([]schema56PostgresRoleACLFenceRoleBinding(nil), input.WriterLogins...),
		directACLGrantees:                       append([]schema56PostgresRoleACLFenceRoleBinding(nil), input.DirectACLGrantees...),
		classifierManifestSHA256:                input.ClassifierManifestSHA256,
		classifierReceiptSHA256:                 input.ClassifierReceiptSHA256,
		expectedStoppedAuthorizationGraphRows:   input.ExpectedStoppedAuthorizationGraphRows,
		expectedStoppedAuthorizationGraphSHA256: input.ExpectedStoppedAuthorizationGraphSHA256,
		mutationPlanSHA256:                      mutation.factsSHA256,
		truthPlanSHA256:                         truthPlan.factsSHA256,
		controlReadiness:                        control.Readiness,
		controlObserved:                         control.ObservedAt,
		roleTruthRows:                           append([]schema56PostgresRoleACLFenceRoleTruthRow(nil), observationA.Roles...),
		preflightAReadiness:                     observationA.Readiness,
		preflightAObserved:                      observationA.ObservedAt,
		preflightASnapshot:                      observationA.SnapshotBefore,
		preflightBReadiness:                     observationB.Readiness,
		preflightBObserved:                      observationB.ObservedAt,
		preflightBSnapshot:                      observationB.SnapshotBefore,
		executionReport:                         executionReport,
	}
	receipt.controlObservationHash = schema56PostgresRoleACLFenceControlObservationHash(control)
	receipt.preflightAObservationHash = schema56PostgresRoleACLFenceTruthObservationHash(observationA)
	receipt.preflightBObservationHash = schema56PostgresRoleACLFenceTruthObservationHash(observationB)
	receipt.evidenceSequenceHash = schema56PostgresRoleACLFenceEvidenceSequenceHash(receipt)
	receipt.factsSHA256 = schema56PostgresRoleACLFenceReceiptHash(receipt)
	return receipt
}

func schema56PostgresRoleACLFenceValidateReceipt(
	receipt schema56PostgresRoleACLFenceReceipt,
) error {
	input := schema56PostgresRoleACLFenceInput{
		ConnectionFenceReceipt:                  receipt.connectionFenceReceipt,
		ClusterBackendDrainSHA256:               receipt.clusterBackendDrainSHA256,
		TargetDatabaseOID:                       receipt.targetDatabaseOID,
		TargetDatabaseName:                      receipt.targetDatabaseName,
		TargetDatabaseOwner:                     receipt.targetDatabaseOwner,
		ClusterSystemIdentifier:                 receipt.clusterSystemIdentifier,
		PreflightControlA:                       receipt.preflightControlA,
		PreflightControlB:                       receipt.preflightControlB,
		OuterOperationLock:                      receipt.outerOperationLock,
		MigrationDriver:                         receipt.migrationDriver,
		ClusterControl:                          receipt.clusterControl,
		MigrationOwner:                          receipt.migrationOwner,
		IsolatedObjectOwners:                    append([]schema56PostgresRoleACLFenceRoleBinding(nil), receipt.isolatedObjectOwners...),
		WriterCapabilities:                      append([]schema56PostgresRoleACLFenceRoleBinding(nil), receipt.writerCapabilities...),
		WriterLogins:                            append([]schema56PostgresRoleACLFenceRoleBinding(nil), receipt.writerLogins...),
		DirectACLGrantees:                       append([]schema56PostgresRoleACLFenceRoleBinding(nil), receipt.directACLGrantees...),
		ClassifierManifestSHA256:                receipt.classifierManifestSHA256,
		ClassifierReceiptSHA256:                 receipt.classifierReceiptSHA256,
		ExpectedStoppedAuthorizationGraphRows:   receipt.expectedStoppedAuthorizationGraphRows,
		ExpectedStoppedAuthorizationGraphSHA256: receipt.expectedStoppedAuthorizationGraphSHA256,
	}
	canonical, err := schema56PostgresRoleACLFenceCanonicalizeInput(input)
	if err != nil || !schema56PostgresRoleACLFenceInputIsCanonical(input, canonical) {
		return ErrSchema56PostgresRoleACLFenceReceiptInvalid
	}
	mutation, err := schema56PostgresRoleACLFenceBuildMutation(canonical)
	if err != nil || mutation.factsSHA256 != receipt.mutationPlanSHA256 {
		return ErrSchema56PostgresRoleACLFenceReceiptInvalid
	}
	truthPlan, err := schema56PostgresRoleACLFenceBuildTruthPlan(canonical)
	if err != nil || truthPlan.factsSHA256 != receipt.truthPlanSHA256 ||
		schema56PostgresRoleACLFenceValidateControlReadiness(receipt.controlReadiness) != nil ||
		schema56PostgresRoleACLFenceValidateTruthReadiness(receipt.preflightAReadiness) != nil ||
		schema56PostgresRoleACLFenceValidateTruthReadiness(receipt.preflightBReadiness) != nil ||
		receipt.controlObserved.IsZero() || receipt.preflightAObserved.IsZero() ||
		receipt.preflightBObserved.IsZero() ||
		receipt.preflightASnapshot == "" || receipt.preflightBSnapshot == "" ||
		receipt.preflightAObserved.Before(receipt.controlObserved) ||
		receipt.preflightBObserved.Before(receipt.controlObserved) ||
		(receipt.executionReport != schema56PostgresRoleACLFenceExecutionReportedSuccess &&
			receipt.executionReport != schema56PostgresRoleACLFenceExecutionReportedError) {
		return ErrSchema56PostgresRoleACLFenceReceiptInvalid
	}
	targetRows := []schema56DatabaseConnectionFenceTruthRow{{
		DatabaseOID:             receipt.targetDatabaseOID,
		DatabaseName:            receipt.targetDatabaseName,
		DatabaseOwner:           receipt.targetDatabaseOwner,
		AllowConnections:        false,
		IsTemplate:              false,
		ClusterSystemIdentifier: receipt.clusterSystemIdentifier,
	}}
	observationA := schema56PostgresRoleACLFenceTruthObservation{
		ControlIdentity:                  receipt.preflightControlA,
		Readiness:                        receipt.preflightAReadiness,
		ObservedAt:                       receipt.preflightAObserved,
		SnapshotBefore:                   receipt.preflightASnapshot,
		SnapshotAfter:                    receipt.preflightASnapshot,
		TargetRows:                       targetRows,
		Roles:                            append([]schema56PostgresRoleACLFenceRoleTruthRow(nil), receipt.roleTruthRows...),
		MigrationAuthoritySessionsBefore: schema56PostgresRoleACLFenceExpectedAuthoritySessions(canonical),
		MigrationAuthoritySessionsAfter:  schema56PostgresRoleACLFenceExpectedAuthoritySessions(canonical),
		AuthorizationGraphCanonical:      true,
		AuthorizationGraphRows:           receipt.expectedStoppedAuthorizationGraphRows,
		AuthorizationGraphSHA256:         receipt.expectedStoppedAuthorizationGraphSHA256,
	}
	observationB := observationA
	observationB.ControlIdentity = receipt.preflightControlB
	observationB.Readiness = receipt.preflightBReadiness
	observationB.ObservedAt = receipt.preflightBObserved
	observationB.SnapshotBefore = receipt.preflightBSnapshot
	observationB.SnapshotAfter = receipt.preflightBSnapshot
	if schema56PostgresRoleACLFenceValidateObservation(
		canonical,
		receipt.preflightControlA,
		receipt.controlObserved,
		observationA,
	) != nil || schema56PostgresRoleACLFenceValidateObservation(
		canonical,
		receipt.preflightControlB,
		receipt.controlObserved,
		observationB,
	) != nil {
		return ErrSchema56PostgresRoleACLFenceReceiptInvalid
	}
	control := schema56PostgresRoleACLFenceControlObservation{
		Identity:   receipt.preflightControlB,
		Readiness:  receipt.controlReadiness,
		ObservedAt: receipt.controlObserved,
	}
	var zero [sha256.Size]byte
	if receipt.controlObservationHash == zero ||
		receipt.controlObservationHash != schema56PostgresRoleACLFenceControlObservationHash(control) ||
		receipt.preflightAObservationHash == zero ||
		receipt.preflightAObservationHash != schema56PostgresRoleACLFenceTruthObservationHash(observationA) ||
		receipt.preflightBObservationHash == zero ||
		receipt.preflightBObservationHash != schema56PostgresRoleACLFenceTruthObservationHash(observationB) ||
		receipt.evidenceSequenceHash == zero ||
		receipt.evidenceSequenceHash != schema56PostgresRoleACLFenceEvidenceSequenceHash(receipt) ||
		receipt.factsSHA256 == zero ||
		receipt.factsSHA256 != schema56PostgresRoleACLFenceReceiptHash(receipt) {
		return ErrSchema56PostgresRoleACLFenceReceiptInvalid
	}
	return nil
}

func schema56PostgresRoleACLFenceInputIsCanonical(
	input schema56PostgresRoleACLFenceInput,
	canonical schema56PostgresRoleACLFenceInput,
) bool {
	return schema56PostgresRoleACLFenceBindingsEqual(input.WriterCapabilities, canonical.WriterCapabilities) &&
		schema56PostgresRoleACLFenceBindingsEqual(input.IsolatedObjectOwners, canonical.IsolatedObjectOwners) &&
		schema56PostgresRoleACLFenceBindingsEqual(input.WriterLogins, canonical.WriterLogins) &&
		schema56PostgresRoleACLFenceBindingsEqual(input.DirectACLGrantees, canonical.DirectACLGrantees)
}

func schema56PostgresRoleACLFenceBindingsEqual(
	left []schema56PostgresRoleACLFenceRoleBinding,
	right []schema56PostgresRoleACLFenceRoleBinding,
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

func schema56PostgresRoleACLFenceMutationHash(
	input schema56PostgresRoleACLFenceInput,
	mutation schema56PostgresRoleACLFenceAtomicMutation,
) [sha256.Size]byte {
	digest := sha256.New()
	writeString := schema56PostgresRoleACLFenceStringWriter(digest)
	writeUint64 := schema56PostgresRoleACLFenceUint64Writer(digest)
	writeString("w2cpay/schema56/role-acl-fence/mutation/v3")
	writeUint64(uint64(input.TargetDatabaseOID))
	writeString(input.TargetDatabaseName)
	writeString(input.TargetDatabaseOwner)
	_, _ = digest.Write(input.ClassifierManifestSHA256[:])
	_, _ = digest.Write(input.ClassifierReceiptSHA256[:])
	_, _ = digest.Write(input.ClusterBackendDrainSHA256[:])
	schema56PostgresRoleACLFenceHashBindings(digest, input)
	writeUint64(uint64(len(mutation.statements)))
	for _, statement := range mutation.statements {
		writeString(statement)
	}
	writeUint64(schema56PostgresRoleACLFenceBoolUint64(mutation.requireSingleTransaction))
	writeUint64(schema56PostgresRoleACLFenceBoolUint64(mutation.requireSynchronousCommit))
	return schema56PostgresRoleACLFenceFinishHash(digest)
}

func schema56PostgresRoleACLFenceTruthPlanHash(
	input schema56PostgresRoleACLFenceInput,
	plan schema56PostgresRoleACLFenceTruthPlan,
) [sha256.Size]byte {
	digest := sha256.New()
	writeString := schema56PostgresRoleACLFenceStringWriter(digest)
	writeUint64 := schema56PostgresRoleACLFenceUint64Writer(digest)
	writeString("w2cpay/schema56/role-acl-fence/truth-plan/v4")
	writeUint64(uint64(plan.targetDatabaseOID))
	writeString(plan.targetDatabaseName)
	writeString(plan.snapshotSQL)
	writeString(plan.targetTruthSQL)
	writeString(plan.roleTruthSQL)
	writeString(plan.authorizationSQL)
	writeString(plan.authoritySessionSQL)
	writeUint64(input.ExpectedStoppedAuthorizationGraphRows)
	_, _ = digest.Write(input.ExpectedStoppedAuthorizationGraphSHA256[:])
	_, _ = digest.Write(input.ClassifierManifestSHA256[:])
	_, _ = digest.Write(input.ClassifierReceiptSHA256[:])
	_, _ = digest.Write(input.ClusterBackendDrainSHA256[:])
	schema56PostgresRoleACLFenceHashBindings(digest, input)
	return schema56PostgresRoleACLFenceFinishHash(digest)
}

func schema56PostgresRoleACLFenceControlObservationHash(
	observation schema56PostgresRoleACLFenceControlObservation,
) [sha256.Size]byte {
	digest := sha256.New()
	writeString := schema56PostgresRoleACLFenceStringWriter(digest)
	writeUint64 := schema56PostgresRoleACLFenceUint64Writer(digest)
	writeString("w2cpay/schema56/role-acl-fence/control-observation/v1")
	schema56DatabaseConnectionFenceHashIdentity(writeString, writeUint64, observation.Identity)
	schema56PostgresRoleACLFenceHashReadiness(writeString, writeUint64, observation.Readiness)
	writeString(observation.ObservedAt.UTC().Format(time.RFC3339Nano))
	return schema56PostgresRoleACLFenceFinishHash(digest)
}

func schema56PostgresRoleACLFenceTruthObservationHash(
	observation schema56PostgresRoleACLFenceTruthObservation,
) [sha256.Size]byte {
	digest := sha256.New()
	writeString := schema56PostgresRoleACLFenceStringWriter(digest)
	writeUint64 := schema56PostgresRoleACLFenceUint64Writer(digest)
	writeString("w2cpay/schema56/role-acl-fence/truth-observation/v2")
	schema56DatabaseConnectionFenceHashIdentity(writeString, writeUint64, observation.ControlIdentity)
	schema56PostgresRoleACLFenceHashReadiness(writeString, writeUint64, observation.Readiness)
	writeString(observation.ObservedAt.UTC().Format(time.RFC3339Nano))
	writeString(observation.SnapshotBefore)
	writeString(observation.SnapshotAfter)
	writeUint64(uint64(len(observation.TargetRows)))
	for _, target := range observation.TargetRows {
		writeUint64(uint64(target.DatabaseOID))
		writeString(target.DatabaseName)
		writeString(target.DatabaseOwner)
		writeUint64(schema56PostgresRoleACLFenceBoolUint64(target.AllowConnections))
		writeUint64(schema56PostgresRoleACLFenceBoolUint64(target.IsTemplate))
		writeString(target.ClusterSystemIdentifier)
	}
	roleHash := schema56PostgresRoleACLFenceRoleRowsHash(observation.Roles)
	_, _ = digest.Write(roleHash[:])
	hashAuthoritySessions := func(
		sessions []schema56PostgresRoleACLFenceAuthoritySessionTruthRow,
	) {
		writeUint64(uint64(len(sessions)))
		for _, session := range sessions {
			writeString(string(session.SlotName))
			writeUint64(schema56PostgresRoleACLFenceBoolUint64(session.Matched))
			writeUint64(uint64(session.PID))
			writeString(session.BackendStart.UTC().Format(time.RFC3339Nano))
			writeString(session.ApplicationName)
			writeString(session.SessionUser)
			writeUint64(uint64(session.DatabaseOID))
			writeString(session.DatabaseName)
			writeString(session.ClusterSystemIdentifier)
		}
	}
	hashAuthoritySessions(observation.MigrationAuthoritySessionsBefore)
	hashAuthoritySessions(observation.MigrationAuthoritySessionsAfter)
	writeUint64(schema56PostgresRoleACLFenceBoolUint64(observation.AuthorizationGraphCanonical))
	writeUint64(observation.AuthorizationGraphRows)
	_, _ = digest.Write(observation.AuthorizationGraphSHA256[:])
	return schema56PostgresRoleACLFenceFinishHash(digest)
}

func schema56PostgresRoleACLFenceRoleRowsHash(
	rows []schema56PostgresRoleACLFenceRoleTruthRow,
) [sha256.Size]byte {
	digest := sha256.New()
	writeString := schema56PostgresRoleACLFenceStringWriter(digest)
	writeUint64 := schema56PostgresRoleACLFenceUint64Writer(digest)
	writeString("w2cpay/schema56/role-acl-fence/role-rows/v1")
	writeUint64(uint64(len(rows)))
	for _, row := range rows {
		writeUint64(uint64(row.Class))
		writeString(row.ExpectedName)
		writeUint64(uint64(row.ExpectedOID))
		writeUint64(uint64(row.MatchCount))
		writeString(row.RoleName)
		writeUint64(uint64(row.RoleOID))
		for _, value := range []bool{
			row.CanLogin,
			row.IsSuperuser,
			row.CanCreateRole,
			row.CanCreateDB,
			row.CanReplicate,
			row.CanBypassRLS,
			row.Inherit,
			row.ValidUntilInfinity,
		} {
			writeUint64(schema56PostgresRoleACLFenceBoolUint64(value))
		}
		writeUint64(uint64(int64(row.ConnectionLimit)))
		writeUint64(uint64(row.GlobalSettingCount))
		writeUint64(uint64(row.TargetDatabaseSettingCount))
		writeUint64(uint64(row.OtherDatabaseSettingCount))
	}
	return schema56PostgresRoleACLFenceFinishHash(digest)
}

func schema56PostgresRoleACLFenceEvidenceSequenceHash(
	receipt schema56PostgresRoleACLFenceReceipt,
) [sha256.Size]byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte("w2cpay/schema56/role-acl-fence/evidence-sequence/v4"))
	_, _ = digest.Write([]byte{1})
	_, _ = digest.Write(receipt.connectionFenceReceipt.factsSHA256[:])
	_, _ = digest.Write([]byte{2})
	_, _ = digest.Write(receipt.clusterBackendDrainSHA256[:])
	_, _ = digest.Write(receipt.classifierReceiptSHA256[:])
	_, _ = digest.Write([]byte{3})
	_, _ = digest.Write(receipt.controlObservationHash[:])
	_, _ = digest.Write([]byte{4, byte(receipt.executionReport)})
	_, _ = digest.Write(receipt.mutationPlanSHA256[:])
	_, _ = digest.Write([]byte{5})
	_, _ = digest.Write(receipt.preflightAObservationHash[:])
	_, _ = digest.Write([]byte{6})
	_, _ = digest.Write(receipt.preflightBObservationHash[:])
	return schema56PostgresRoleACLFenceFinishHash(digest)
}

func schema56PostgresRoleACLFenceReceiptHash(
	receipt schema56PostgresRoleACLFenceReceipt,
) [sha256.Size]byte {
	digest := sha256.New()
	writeString := schema56PostgresRoleACLFenceStringWriter(digest)
	writeUint64 := schema56PostgresRoleACLFenceUint64Writer(digest)
	writeString("w2cpay/schema56/role-acl-fence/receipt/v4")
	writeUint64(uint64(receipt.targetDatabaseOID))
	writeString(receipt.targetDatabaseName)
	writeString(receipt.targetDatabaseOwner)
	writeString(receipt.clusterSystemIdentifier)
	schema56DatabaseConnectionFenceHashIdentity(writeString, writeUint64, receipt.preflightControlA)
	schema56DatabaseConnectionFenceHashIdentity(writeString, writeUint64, receipt.preflightControlB)
	schema56DatabaseConnectionFenceHashIdentity(writeString, writeUint64, receipt.outerOperationLock)
	schema56DatabaseConnectionFenceHashIdentity(writeString, writeUint64, receipt.migrationDriver)
	schema56DatabaseConnectionFenceHashIdentity(writeString, writeUint64, receipt.clusterControl)
	_, _ = digest.Write(receipt.connectionFenceReceipt.factsSHA256[:])
	_, _ = digest.Write(receipt.clusterBackendDrainSHA256[:])
	_, _ = digest.Write(receipt.classifierManifestSHA256[:])
	_, _ = digest.Write(receipt.classifierReceiptSHA256[:])
	writeUint64(receipt.expectedStoppedAuthorizationGraphRows)
	_, _ = digest.Write(receipt.expectedStoppedAuthorizationGraphSHA256[:])
	_, _ = digest.Write(receipt.mutationPlanSHA256[:])
	_, _ = digest.Write(receipt.truthPlanSHA256[:])
	_, _ = digest.Write(receipt.controlObservationHash[:])
	_, _ = digest.Write(receipt.preflightAObservationHash[:])
	_, _ = digest.Write(receipt.preflightBObservationHash[:])
	_, _ = digest.Write(receipt.evidenceSequenceHash[:])
	writeUint64(uint64(receipt.executionReport))
	roleHash := schema56PostgresRoleACLFenceRoleRowsHash(receipt.roleTruthRows)
	_, _ = digest.Write(roleHash[:])
	return schema56PostgresRoleACLFenceFinishHash(digest)
}

func schema56PostgresRoleACLFenceHashBindings(
	digest interface{ Write([]byte) (int, error) },
	input schema56PostgresRoleACLFenceInput,
) {
	writeString := schema56PostgresRoleACLFenceStringWriter(digest)
	writeUint64 := schema56PostgresRoleACLFenceUint64Writer(digest)
	writeBinding := func(class schema56PostgresRoleACLFenceRoleClass, binding schema56PostgresRoleACLFenceRoleBinding) {
		writeUint64(uint64(class))
		writeString(binding.Name)
		writeUint64(uint64(binding.OID))
	}
	writeBinding(schema56PostgresRoleACLFenceMigrationOwner, input.MigrationOwner)
	for _, binding := range input.IsolatedObjectOwners {
		writeBinding(schema56PostgresRoleACLFenceIsolatedObjectOwner, binding)
	}
	for _, binding := range input.WriterCapabilities {
		writeBinding(schema56PostgresRoleACLFenceWriterCapability, binding)
	}
	for _, binding := range input.WriterLogins {
		writeBinding(schema56PostgresRoleACLFenceWriterLogin, binding)
	}
	for _, binding := range input.DirectACLGrantees {
		writeBinding(schema56PostgresRoleACLFenceDirectACLGrantee, binding)
	}
}

func schema56PostgresRoleACLFenceHashReadiness(
	writeString func(string),
	writeUint64 func(uint64),
	readiness schema56DatabaseConnectionFenceSessionReadiness,
) {
	writeUint64(uint64(readiness.ServerVersionNumber))
	writeUint64(schema56PostgresRoleACLFenceBoolUint64(readiness.InRecovery))
	writeString(readiness.TransactionIsolation)
	writeUint64(schema56PostgresRoleACLFenceBoolUint64(readiness.TransactionReadOnly))
	writeString(readiness.SynchronousCommit)
}

func schema56PostgresRoleACLFenceStringWriter(
	digest interface{ Write([]byte) (int, error) },
) func(string) {
	return func(value string) {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		_, _ = digest.Write(size[:])
		_, _ = digest.Write([]byte(value))
	}
}

func schema56PostgresRoleACLFenceUint64Writer(
	digest interface{ Write([]byte) (int, error) },
) func(uint64) {
	return func(value uint64) {
		var encoded [8]byte
		binary.BigEndian.PutUint64(encoded[:], value)
		_, _ = digest.Write(encoded[:])
	}
}

func schema56PostgresRoleACLFenceBoolUint64(value bool) uint64 {
	if value {
		return 1
	}
	return 0
}

func schema56PostgresRoleACLFenceFinishHash(
	digest interface{ Sum([]byte) []byte },
) [sha256.Size]byte {
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func schema56PostgresRoleACLFenceFailure(
	outcome schema56PostgresRoleACLFenceOutcome,
	stage string,
	executionReport schema56PostgresRoleACLFenceExecutionReport,
) error {
	return &schema56PostgresRoleACLFenceError{
		outcome:           outcome,
		stage:             stage,
		executionReported: executionReport,
	}
}
