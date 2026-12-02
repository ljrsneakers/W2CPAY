package migration

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	schema56PostgresExternalAdminPlaneControlSessionTerminationTimeoutCandidate = 5 * time.Second
	schema56PostgresExternalAdminPlaneControlSessionTerminationPollCandidate    = 25 * time.Millisecond
)

const schema56PostgresExternalAdminPlaneTerminateExactControlSessionSQLCandidate = `
WITH snapshot AS MATERIALIZED (
	SELECT pg_catalog.pg_stat_clear_snapshot()
), candidate AS MATERIALIZED (
	SELECT activity.pid
	FROM pg_catalog.pg_stat_activity AS activity
	CROSS JOIN snapshot
	CROSS JOIN pg_catalog.pg_control_system() AS control
	WHERE activity.pid = $1
	  AND activity.backend_start = $2
	  AND activity.application_name = $3
	  AND activity.usename = $4
	  AND activity.datid = $5
	  AND activity.datname = $6
	  AND activity.backend_type = 'client backend'
	  AND control.system_identifier::text = $7
)
SELECT pg_catalog.pg_terminate_backend(candidate.pid, 5000)
FROM candidate
`

const schema56PostgresExternalAdminPlaneObserveExactControlSessionGoneSQLCandidate = `
WITH snapshot AS MATERIALIZED (
	SELECT pg_catalog.pg_stat_clear_snapshot()
)
SELECT NOT EXISTS (
	SELECT 1
	FROM pg_catalog.pg_stat_activity AS activity
	CROSS JOIN snapshot
	CROSS JOIN pg_catalog.pg_control_system() AS control
	WHERE activity.pid = $1
	  AND activity.backend_start = $2
	  AND activity.application_name = $3
	  AND activity.usename = $4
	  AND activity.datid = $5
	  AND activity.datname = $6
	  AND activity.backend_type = 'client backend'
	  AND control.system_identifier::text = $7
)
`

type schema56PostgresExternalAdminPlaneControlSessionTerminationQueryerCandidate interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// terminateExactControlSessionsPostgresCandidate is an emergency cleanup
// primitive for the independently pinned host administrator. It accepts only
// the original selector-bound five-session roster and never signals a PID
// without matching the complete observable backend fingerprint first. A lost
// signal result is resolved only by a fresh observation of disappearance.
//
// PostgreSQL 16 does not expose one atomic (pid, backend_start) termination
// primitive, so this narrows but does not eliminate the kernel PID-reuse
// interval. The caller must keep host admission closed for the entire call.
func schema56PostgresExternalAdminPlaneTerminateExactControlSessionsPostgresCandidate(
	ctx context.Context,
	queryer schema56PostgresExternalAdminPlaneControlSessionTerminationQueryerCandidate,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	admin postgresControlSessionIdentity,
	sessions []postgresControlSessionIdentity,
) error {
	if ctx == nil || ctx.Err() != nil || queryer == nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil ||
		!evidence.admissionClosed ||
		validateSchema56PostgresExternalAdminPlaneControlSessionTerminationRosterCandidate(
			selector, admin, sessions,
		) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return schema56PostgresExternalAdminPlaneTerminateValidatedControlSessionsPostgresCandidate(
		ctx, queryer, sessions,
	)
}

// Process-death cleanup is authorized by the distinct crash-owner epoch, not
// by replaying the pre-death change lease. The exact roster remains bound to
// the original selector digest and must also have crossed the four-party
// process-death request before a caller may reach this primitive.
func schema56PostgresExternalAdminPlaneTerminateExactCrashControlSessionsPostgresCandidate(
	ctx context.Context,
	queryer schema56PostgresExternalAdminPlaneControlSessionTerminationQueryerCandidate,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	admin postgresControlSessionIdentity,
	sessions []postgresControlSessionIdentity,
) error {
	if ctx == nil || ctx.Err() != nil || queryer == nil ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			selector, evidence.stoppedReceiptSHA256, evidence,
		) != nil || !evidence.admissionClosed ||
		validateSchema56PostgresExternalAdminPlaneControlSessionTerminationRosterCandidate(
			selector, admin, sessions,
		) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return schema56PostgresExternalAdminPlaneTerminateValidatedControlSessionsPostgresCandidate(
		ctx, queryer, sessions,
	)
}

func schema56PostgresExternalAdminPlaneTerminateValidatedControlSessionsPostgresCandidate(
	ctx context.Context,
	queryer schema56PostgresExternalAdminPlaneControlSessionTerminationQueryerCandidate,
	sessions []postgresControlSessionIdentity,
) error {

	deadline := time.Now().Add(
		schema56PostgresExternalAdminPlaneControlSessionTerminationTimeoutCandidate,
	)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	for _, session := range sessions {
		var terminated bool
		signalErr := queryer.QueryRow(
			ctx,
			schema56PostgresExternalAdminPlaneTerminateExactControlSessionSQLCandidate,
			schema56PostgresExternalAdminPlaneControlSessionTerminationArgumentsCandidate(session)...,
		).Scan(&terminated)
		// No row means the exact fingerprint was already absent. Every other
		// signal result, including an error or false, is resolved from fresh
		// truth rather than interpreted as rollback or success.
		if errors.Is(signalErr, pgx.ErrNoRows) {
			continue
		}
		if schema56PostgresExternalAdminPlaneWaitExactControlSessionGoneCandidate(
			ctx, queryer, session, deadline,
		) != nil {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	}
	return nil
}

func validateSchema56PostgresExternalAdminPlaneControlSessionTerminationRosterCandidate(
	selector schema56PostgresExternalAdminPlaneSelector,
	admin postgresControlSessionIdentity,
	sessions []postgresControlSessionIdentity,
) error {
	if schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		admin.Name != schema56PostgresExternalAdminPlaneProtocolControllerHostAdminControlSessionNameCandidate ||
		admin.PID <= 0 || admin.BackendStart.IsZero() ||
		admin.ApplicationName != "w2cpay/schema56-host-agent-credential-candidate" ||
		!validPostgresControlSessionRole(admin.SessionUser) ||
		admin.CurrentUser != admin.SessionUser ||
		admin.ClusterSystemIdentifier != selector.clusterSystemID ||
		admin.DatabaseOID != selector.targetDatabaseOID ||
		admin.DatabaseName != selector.targetDatabaseName ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(selector, sessions) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	for _, session := range sessions {
		if session.PID == admin.PID && session.BackendStart.Equal(admin.BackendStart) {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	}
	return nil
}

// This validator deliberately excludes the retained host-admin identity so it
// can also bind the exact pre-death roster into a four-party operator request.
// Possession of this roster is not termination authority; the active crash
// owner and root host-admin are still required for the destructive operation.
func schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(
	selector schema56PostgresExternalAdminPlaneSelector,
	sessions []postgresControlSessionIdentity,
) error {
	expectedNames := [...]postgresControlSessionName{
		postgresControlSessionClusterControl,
		postgresControlSessionMigrationDriver,
		postgresControlSessionOuterOperationLock,
		postgresControlSessionPreflightControlA,
		postgresControlSessionPreflightControlB,
	}
	if schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		len(sessions) != len(expectedNames) ||
		schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(sessions) != selector.controlSessionsSHA256 {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	if _, err := newPostgresControlSessionSet(sessions...); err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	for index, session := range sessions {
		if session.Name != expectedNames[index] ||
			session.ClusterSystemIdentifier != selector.clusterSystemID {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		if session.Name == postgresControlSessionClusterControl {
			if session.DatabaseName != "postgres" ||
				session.DatabaseOID == selector.targetDatabaseOID {
				return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
			}
			continue
		}
		if session.DatabaseOID != selector.targetDatabaseOID ||
			session.DatabaseName != selector.targetDatabaseName {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	}
	return nil
}

func schema56PostgresExternalAdminPlaneWaitExactControlSessionGoneCandidate(
	ctx context.Context,
	queryer schema56PostgresExternalAdminPlaneControlSessionTerminationQueryerCandidate,
	session postgresControlSessionIdentity,
	deadline time.Time,
) error {
	for {
		var gone bool
		if err := queryer.QueryRow(
			ctx,
			schema56PostgresExternalAdminPlaneObserveExactControlSessionGoneSQLCandidate,
			schema56PostgresExternalAdminPlaneControlSessionTerminationArgumentsCandidate(session)...,
		).Scan(&gone); err == nil && gone {
			return nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 || ctx.Err() != nil {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		pause := schema56PostgresExternalAdminPlaneControlSessionTerminationPollCandidate
		if remaining < pause {
			pause = remaining
		}
		timer := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		case <-timer.C:
		}
	}
}

func schema56PostgresExternalAdminPlaneControlSessionTerminationArgumentsCandidate(
	session postgresControlSessionIdentity,
) []any {
	return []any{
		session.PID,
		session.BackendStart.UTC(),
		session.ApplicationName,
		session.SessionUser,
		int64(session.DatabaseOID),
		session.DatabaseName,
		session.ClusterSystemIdentifier,
	}
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate) terminateExactControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	if actuator == nil || ctx == nil || ctx.Err() != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	actuator.adminMu.Lock()
	defer actuator.adminMu.Unlock()
	if !actuator.hasPinnedAdminSessionCandidate(selector, evidence) ||
		!evidence.admissionClosed {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	admin, err := actuator.pinnedAdminSessionIdentityLockedCandidate(
		ctx, selector, evidence,
	)
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return schema56PostgresExternalAdminPlaneTerminateExactControlSessionsPostgresCandidate(
		ctx,
		actuator.adminConnection,
		selector,
		evidence,
		admin,
		append([]postgresControlSessionIdentity(nil), sessions...),
	)
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate) terminateExactCrashControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	if actuator == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			selector, evidence.stoppedReceiptSHA256, evidence,
		) != nil || !evidence.admissionClosed {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	actuator.adminMu.Lock()
	defer actuator.adminMu.Unlock()
	admin, err := actuator.pinnedAdminSessionIdentityForSelectorLockedCandidate(ctx, selector)
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return schema56PostgresExternalAdminPlaneTerminateExactCrashControlSessionsPostgresCandidate(
		ctx,
		actuator.adminConnection,
		selector,
		evidence,
		admin,
		append([]postgresControlSessionIdentity(nil), sessions...),
	)
}
