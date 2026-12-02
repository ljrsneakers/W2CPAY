package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"
)

var errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore = errors.New(
	"schema56 PostgreSQL process-death SQL action authorization store refused",
)

// The consumer has SELECT and function EXECUTE only. Issuer facts are read and
// checked here; the SECURITY DEFINER function owns the sole row lock and state
// transition. This store does not execute migration SQL or write schema markers.
const schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationSelectSQL = `
WITH candidate AS MATERIALIZED (
    SELECT
        request_facts_sha256,
        selector_sha256,
        stopped_receipt_sha256,
        manifest_sha256,
        observation_sha256,
        action,
        request_id,
        nonce,
        requester_principal_sha256,
        requested_at_unix,
        expires_at_unix,
        authorization_id,
        security_approver_principal_sha256,
        security_approval_evidence_sha256,
        security_approved_at_unix,
        security_expires_at_unix,
        security_approval_facts_sha256,
        operations_approver_principal_sha256,
        operations_approval_evidence_sha256,
        operations_approved_at_unix,
        operations_expires_at_unix,
        operations_approval_facts_sha256,
        consumer_principal_sha256,
        external_authority_sha256,
        admission_closed,
        consumed_at_unix,
        consumed_facts_sha256
    FROM w2cpay_schema56_control.process_death_sql_action_authorizations_v1
    WHERE request_id = $1::bytea
)
SELECT *
FROM candidate
WHERE (SELECT count(*) FROM candidate) = 1`

const schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationConsumeSQL = `
SELECT w2cpay_schema56_control.consume_process_death_sql_action_authorization_v1(
    $1::bytea,
    $2::bytea,
    $3::bigint,
    $4::bytea
)`

type schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore struct {
	database             *sql.DB
	consumerPrincipalSHA [sha256.Size]byte
	externalAuthoritySHA [sha256.Size]byte
}

var _ schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationAuthority = (*schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore)(nil)

type schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresRow struct {
	requestFactsSHA256                [sha256.Size]byte
	selectorSHA256                    [sha256.Size]byte
	stoppedReceiptSHA256              [sha256.Size]byte
	manifestSHA256                    [sha256.Size]byte
	observationSHA256                 [sha256.Size]byte
	action                            schema56PostgresAdminPlaneProcessDeathSQLAction
	requestID                         [sha256.Size]byte
	nonce                             [sha256.Size]byte
	requesterPrincipalSHA256          [sha256.Size]byte
	requestedAtUnix                   uint64
	expiresAtUnix                     uint64
	authorizationID                   [sha256.Size]byte
	securityApproverPrincipalSHA256   [sha256.Size]byte
	securityApprovalEvidenceSHA256    [sha256.Size]byte
	securityApprovedAtUnix            uint64
	securityExpiresAtUnix             uint64
	securityApprovalFactsSHA256       [sha256.Size]byte
	operationsApproverPrincipalSHA256 [sha256.Size]byte
	operationsApprovalEvidenceSHA256  [sha256.Size]byte
	operationsApprovedAtUnix          uint64
	operationsExpiresAtUnix           uint64
	operationsApprovalFactsSHA256     [sha256.Size]byte
	consumerPrincipalSHA256           [sha256.Size]byte
	externalAuthoritySHA256           [sha256.Size]byte
	admissionClosed                   bool
	consumedAtUnix                    sql.NullInt64
	consumedFactsSHA256               []byte
}

func newSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore(
	database *sql.DB,
	consumerPrincipalSHA [sha256.Size]byte,
	externalAuthoritySHA [sha256.Size]byte,
) (*schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore, error) {
	if database == nil || consumerPrincipalSHA == ([sha256.Size]byte{}) ||
		externalAuthoritySHA == ([sha256.Size]byte{}) ||
		consumerPrincipalSHA == externalAuthoritySHA {
		return nil, errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore
	}
	return &schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore{
		database: database, consumerPrincipalSHA: consumerPrincipalSHA,
		externalAuthoritySHA: externalAuthoritySHA,
	}, nil
}

func (store *schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore) withAuthorizedProcessDeathSQLAction(
	ctx context.Context,
	request schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
	callback func(context.Context, schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence) error,
) error {
	if store == nil || store.database == nil || ctx == nil || ctx.Err() != nil || callback == nil ||
		schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationRequestShape(request, time.Now()) != nil {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore
	}
	transaction, err := store.database.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore
	}
	defer transaction.Rollback()
	row, err := schema56PostgresAdminPlaneReadProcessDeathSQLActionAuthorizationRow(ctx, transaction, request.requestID)
	if err != nil || row.consumedAtUnix.Valid ||
		schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationPostgresRow(request, row, store) != nil {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore
	}
	now := time.Now().UTC().Truncate(time.Second)
	securityApproval := schema56PostgresAdminPlaneProcessDeathSQLActionApprovalFromPostgresRow(
		row, schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutySecurity,
	)
	operationsApproval := schema56PostgresAdminPlaneProcessDeathSQLActionApprovalFromPostgresRow(
		row, schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutyOperations,
	)
	evidence, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence(
		request, row.authorizationID, row.consumerPrincipalSHA256,
		securityApproval, operationsApproval, row.externalAuthoritySHA256,
		now, row.admissionClosed,
	)
	if err != nil {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore
	}
	var consumed bool
	err = transaction.QueryRowContext(
		ctx,
		schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationConsumeSQL,
		request.requestID[:], request.factsSHA256[:], int64(evidence.consumedAtUnix), evidence.factsSHA256[:],
	).Scan(&consumed)
	if err != nil || !consumed {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore
	}
	if err := transaction.Commit(); err != nil {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore
	}
	return callback(ctx, evidence)
}

func schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationRequestShape(
	request schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
	now time.Time,
) error {
	nowUnix := now.Unix()
	if nowUnix <= 0 || request.selectorSHA256 == ([sha256.Size]byte{}) ||
		request.stoppedReceiptSHA256 == ([sha256.Size]byte{}) ||
		request.manifestSHA256 == ([sha256.Size]byte{}) ||
		request.observationSHA256 == ([sha256.Size]byte{}) ||
		request.action < schema56PostgresAdminPlaneProcessDeathSQLActionRunFromStopped55 ||
		request.action > schema56PostgresAdminPlaneProcessDeathSQLActionRepairCleanMarkerFromDirty56Exact ||
		request.requestID == ([sha256.Size]byte{}) || request.nonce == ([sha256.Size]byte{}) ||
		request.requesterPrincipalSHA256 == ([sha256.Size]byte{}) ||
		request.requestedAtUnix == 0 || request.expiresAtUnix <= request.requestedAtUnix ||
		request.expiresAtUnix-request.requestedAtUnix >
			uint64(schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationMaxTTL/time.Second) ||
		uint64(nowUnix) < request.requestedAtUnix || uint64(nowUnix) >= request.expiresAtUnix ||
		request.factsSHA256 != schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequestSHA256(request) {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore
	}
	return nil
}

func schema56PostgresAdminPlaneReadProcessDeathSQLActionAuthorizationRow(
	ctx context.Context,
	transaction *sql.Tx,
	requestID [sha256.Size]byte,
) (schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresRow, error) {
	var row schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresRow
	var requestFacts, selector, stoppedReceipt, manifest, observation, actualRequestID, nonce, requester []byte
	var authorizationID, securityApprover, securityEvidence, securityFacts []byte
	var operationsApprover, operationsEvidence, operationsFacts, consumer, externalAuthority []byte
	var action, requestedAt, expiresAt, securityApprovedAt, securityExpiresAt int64
	var operationsApprovedAt, operationsExpiresAt int64
	err := transaction.QueryRowContext(
		ctx, schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationSelectSQL, requestID[:],
	).Scan(
		&requestFacts, &selector, &stoppedReceipt, &manifest, &observation, &action,
		&actualRequestID, &nonce, &requester, &requestedAt, &expiresAt, &authorizationID,
		&securityApprover, &securityEvidence, &securityApprovedAt, &securityExpiresAt, &securityFacts,
		&operationsApprover, &operationsEvidence, &operationsApprovedAt, &operationsExpiresAt, &operationsFacts,
		&consumer, &externalAuthority, &row.admissionClosed, &row.consumedAtUnix, &row.consumedFactsSHA256,
	)
	if err != nil || action < 1 || action > 3 || requestedAt <= 0 || expiresAt <= 0 ||
		securityApprovedAt <= 0 || securityExpiresAt <= 0 || operationsApprovedAt <= 0 || operationsExpiresAt <= 0 {
		return schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresRow{},
			errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore
	}
	if !schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationAssignDigests(
		&row, requestFacts, selector, stoppedReceipt, manifest, observation, actualRequestID, nonce,
		requester, authorizationID, securityApprover, securityEvidence, securityFacts,
		operationsApprover, operationsEvidence, operationsFacts, consumer, externalAuthority,
	) {
		return schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresRow{},
			errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore
	}
	row.action = schema56PostgresAdminPlaneProcessDeathSQLAction(action)
	row.requestedAtUnix, row.expiresAtUnix = uint64(requestedAt), uint64(expiresAt)
	row.securityApprovedAtUnix, row.securityExpiresAtUnix = uint64(securityApprovedAt), uint64(securityExpiresAt)
	row.operationsApprovedAtUnix, row.operationsExpiresAtUnix = uint64(operationsApprovedAt), uint64(operationsExpiresAt)
	return row, nil
}

func schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationAssignDigests(
	row *schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresRow,
	requestFacts, selector, stoppedReceipt, manifest, observation, requestID, nonce, requester []byte,
	authorizationID, securityApprover, securityEvidence, securityFacts []byte,
	operationsApprover, operationsEvidence, operationsFacts, consumer, externalAuthority []byte,
) bool {
	digests := [][]byte{
		requestFacts, selector, stoppedReceipt, manifest, observation, requestID, nonce, requester,
		authorizationID, securityApprover, securityEvidence, securityFacts,
		operationsApprover, operationsEvidence, operationsFacts, consumer, externalAuthority,
	}
	if row == nil {
		return false
	}
	for _, digest := range digests {
		if len(digest) != sha256.Size {
			return false
		}
	}
	copy(row.requestFactsSHA256[:], requestFacts)
	copy(row.selectorSHA256[:], selector)
	copy(row.stoppedReceiptSHA256[:], stoppedReceipt)
	copy(row.manifestSHA256[:], manifest)
	copy(row.observationSHA256[:], observation)
	copy(row.requestID[:], requestID)
	copy(row.nonce[:], nonce)
	copy(row.requesterPrincipalSHA256[:], requester)
	copy(row.authorizationID[:], authorizationID)
	copy(row.securityApproverPrincipalSHA256[:], securityApprover)
	copy(row.securityApprovalEvidenceSHA256[:], securityEvidence)
	copy(row.securityApprovalFactsSHA256[:], securityFacts)
	copy(row.operationsApproverPrincipalSHA256[:], operationsApprover)
	copy(row.operationsApprovalEvidenceSHA256[:], operationsEvidence)
	copy(row.operationsApprovalFactsSHA256[:], operationsFacts)
	copy(row.consumerPrincipalSHA256[:], consumer)
	copy(row.externalAuthoritySHA256[:], externalAuthority)
	return true
}

func schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationPostgresRow(
	request schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
	row schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresRow,
	store *schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore,
) error {
	if store == nil || row.requestFactsSHA256 != request.factsSHA256 ||
		row.selectorSHA256 != request.selectorSHA256 || row.stoppedReceiptSHA256 != request.stoppedReceiptSHA256 ||
		row.manifestSHA256 != request.manifestSHA256 || row.observationSHA256 != request.observationSHA256 ||
		row.action != request.action || row.requestID != request.requestID || row.nonce != request.nonce ||
		row.requesterPrincipalSHA256 != request.requesterPrincipalSHA256 ||
		row.requestedAtUnix != request.requestedAtUnix || row.expiresAtUnix != request.expiresAtUnix ||
		row.consumerPrincipalSHA256 != store.consumerPrincipalSHA ||
		row.externalAuthoritySHA256 != store.externalAuthoritySHA || !row.admissionClosed ||
		(!row.consumedAtUnix.Valid && len(row.consumedFactsSHA256) != 0) {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore
	}
	return nil
}

func schema56PostgresAdminPlaneProcessDeathSQLActionApprovalFromPostgresRow(
	row schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresRow,
	duty uint8,
) schema56PostgresAdminPlaneProcessDeathSQLActionApproval {
	if duty == schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutySecurity {
		return schema56PostgresAdminPlaneProcessDeathSQLActionApproval{
			duty: duty, requestFactsSHA256: row.requestFactsSHA256,
			approverPrincipalSHA256: row.securityApproverPrincipalSHA256,
			approvalEvidenceSHA256:  row.securityApprovalEvidenceSHA256,
			approvedAtUnix:          row.securityApprovedAtUnix, expiresAtUnix: row.securityExpiresAtUnix,
			factsSHA256: row.securityApprovalFactsSHA256,
		}
	}
	return schema56PostgresAdminPlaneProcessDeathSQLActionApproval{
		duty: duty, requestFactsSHA256: row.requestFactsSHA256,
		approverPrincipalSHA256: row.operationsApproverPrincipalSHA256,
		approvalEvidenceSHA256:  row.operationsApprovalEvidenceSHA256,
		approvedAtUnix:          row.operationsApprovedAtUnix, expiresAtUnix: row.operationsExpiresAtUnix,
		factsSHA256: row.operationsApprovalFactsSHA256,
	}
}
