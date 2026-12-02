package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"
)

var errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore = errors.New(
	"schema56 PostgreSQL external process-death authorization store refused",
)

// The consumer deliberately has no table UPDATE privilege. This read validates
// immutable issuer facts; the SECURITY DEFINER consume function owns the only
// row lock and atomic state transition.
const schema56PostgresExternalAdminPlaneProcessDeathAuthorizationSelectSQL = `
WITH candidate AS MATERIALIZED (
    SELECT
        request_facts_sha256,
        selector_sha256,
        stopped_receipt_sha256,
        manifest_sha256,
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
    FROM w2cpay_schema56_control.process_death_authorizations_v1
    WHERE request_id = $1::bytea
)
SELECT *
FROM candidate
WHERE (SELECT count(*) FROM candidate) = 1`

const schema56PostgresExternalAdminPlaneProcessDeathAuthorizationConsumeSQL = `
SELECT w2cpay_schema56_control.consume_process_death_authorization_v1(
    $1::bytea,
    $2::bytea,
    $3::bigint,
    $4::bytea
)`

type schema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore struct {
	database             *sql.DB
	consumerPrincipalSHA [sha256.Size]byte
	externalAuthoritySHA [sha256.Size]byte
}

var _ schema56PostgresExternalAdminPlaneProcessDeathAuthorizationAuthority = (*schema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore)(nil)

type schema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresRow struct {
	requestFactsSHA256                [sha256.Size]byte
	selectorSHA256                    [sha256.Size]byte
	stoppedReceiptSHA256              [sha256.Size]byte
	manifestSHA256                    [sha256.Size]byte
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

func newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore(
	database *sql.DB,
	consumerPrincipalSHA [sha256.Size]byte,
	externalAuthoritySHA [sha256.Size]byte,
) (*schema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore, error) {
	if database == nil || consumerPrincipalSHA == ([sha256.Size]byte{}) ||
		externalAuthoritySHA == ([sha256.Size]byte{}) ||
		consumerPrincipalSHA == externalAuthoritySHA {
		return nil, errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore
	}
	return &schema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore{
		database:             database,
		consumerPrincipalSHA: consumerPrincipalSHA,
		externalAuthoritySHA: externalAuthoritySHA,
	}, nil
}

func (store *schema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore) withAuthorizedProcessDeathObservation(
	ctx context.Context,
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	callback func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error,
) error {
	if store == nil || store.database == nil || ctx == nil || ctx.Err() != nil || callback == nil ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationRequestShape(
			request, time.Now(),
		) != nil {
		return errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore
	}
	transaction, err := store.database.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelSerializable,
	})
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore
	}
	defer transaction.Rollback()
	row, err := schema56PostgresExternalAdminPlaneReadProcessDeathAuthorizationRow(
		ctx, transaction, request.requestID,
	)
	if err != nil || row.consumedAtUnix.Valid ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationPostgresRow(
			request, row, store,
		) != nil {
		return errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore
	}
	now := time.Now().UTC().Truncate(time.Second)
	securityApproval := schema56PostgresExternalAdminPlaneProcessDeathApprovalFromPostgresRow(
		row,
		schema56PostgresProcessDeathApprovalDutySecurity,
	)
	operationsApproval := schema56PostgresExternalAdminPlaneProcessDeathApprovalFromPostgresRow(
		row,
		schema56PostgresProcessDeathApprovalDutyOperations,
	)
	evidence, err := newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence(
		request,
		row.authorizationID,
		row.consumerPrincipalSHA256,
		securityApproval,
		operationsApproval,
		row.externalAuthoritySHA256,
		now,
		row.admissionClosed,
	)
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore
	}
	var consumed bool
	err = transaction.QueryRowContext(
		ctx,
		schema56PostgresExternalAdminPlaneProcessDeathAuthorizationConsumeSQL,
		request.requestID[:],
		request.factsSHA256[:],
		int64(evidence.consumedAtUnix),
		evidence.factsSHA256[:],
	).Scan(&consumed)
	if err != nil || !consumed {
		return errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore
	}
	if err := transaction.Commit(); err != nil {
		return errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore
	}
	return callback(ctx, evidence)
}

func schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationRequestShape(
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	now time.Time,
) error {
	nowUnix := now.Unix()
	if nowUnix <= 0 || request.selectorSHA256 == ([sha256.Size]byte{}) ||
		request.stoppedReceiptSHA256 == ([sha256.Size]byte{}) ||
		request.manifestSHA256 == ([sha256.Size]byte{}) ||
		request.requestID == ([sha256.Size]byte{}) || request.nonce == ([sha256.Size]byte{}) ||
		request.requesterPrincipalSHA256 == ([sha256.Size]byte{}) ||
		request.requestedAtUnix == 0 || request.expiresAtUnix <= request.requestedAtUnix ||
		request.expiresAtUnix-request.requestedAtUnix >
			uint64(schema56PostgresExternalAdminPlaneProcessDeathAuthorizationMaxTTL/time.Second) ||
		uint64(nowUnix) < request.requestedAtUnix || uint64(nowUnix) >= request.expiresAtUnix ||
		request.factsSHA256 != schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequestSHA256(request) {
		return errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore
	}
	return nil
}

func schema56PostgresExternalAdminPlaneReadProcessDeathAuthorizationRow(
	ctx context.Context,
	transaction *sql.Tx,
	requestID [sha256.Size]byte,
) (schema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresRow, error) {
	var row schema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresRow
	var requestFacts, selector, stoppedReceipt, manifest, actualRequestID, nonce, requester []byte
	var authorizationID, securityApprover, securityEvidence, securityFacts []byte
	var operationsApprover, operationsEvidence, operationsFacts []byte
	var consumer, externalAuthority []byte
	var requestedAt, expiresAt, securityApprovedAt, securityExpiresAt int64
	var operationsApprovedAt, operationsExpiresAt int64
	err := transaction.QueryRowContext(
		ctx,
		schema56PostgresExternalAdminPlaneProcessDeathAuthorizationSelectSQL,
		requestID[:],
	).Scan(
		&requestFacts, &selector, &stoppedReceipt, &manifest, &actualRequestID, &nonce,
		&requester, &requestedAt, &expiresAt, &authorizationID,
		&securityApprover, &securityEvidence, &securityApprovedAt, &securityExpiresAt, &securityFacts,
		&operationsApprover, &operationsEvidence, &operationsApprovedAt, &operationsExpiresAt, &operationsFacts,
		&consumer, &externalAuthority, &row.admissionClosed, &row.consumedAtUnix,
		&row.consumedFactsSHA256,
	)
	if err != nil || requestedAt <= 0 || expiresAt <= 0 || securityApprovedAt <= 0 ||
		securityExpiresAt <= 0 || operationsApprovedAt <= 0 || operationsExpiresAt <= 0 {
		return schema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresRow{},
			errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore
	}
	if !schema56PostgresExternalAdminPlaneProcessDeathAuthorizationAssignDigests(
		&row, requestFacts, selector, stoppedReceipt, manifest, actualRequestID, nonce,
		requester, authorizationID, securityApprover, securityEvidence, securityFacts,
		operationsApprover, operationsEvidence, operationsFacts, consumer, externalAuthority,
	) {
		return schema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresRow{},
			errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore
	}
	row.requestedAtUnix = uint64(requestedAt)
	row.expiresAtUnix = uint64(expiresAt)
	row.securityApprovedAtUnix = uint64(securityApprovedAt)
	row.securityExpiresAtUnix = uint64(securityExpiresAt)
	row.operationsApprovedAtUnix = uint64(operationsApprovedAt)
	row.operationsExpiresAtUnix = uint64(operationsExpiresAt)
	return row, nil
}

func schema56PostgresExternalAdminPlaneProcessDeathAuthorizationAssignDigests(
	row *schema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresRow,
	requestFacts, selector, stoppedReceipt, manifest, requestID, nonce, requester []byte,
	authorizationID, securityApprover, securityEvidence, securityFacts []byte,
	operationsApprover, operationsEvidence, operationsFacts, consumer, externalAuthority []byte,
) bool {
	if row == nil || len(requestFacts) != sha256.Size || len(selector) != sha256.Size ||
		len(stoppedReceipt) != sha256.Size || len(manifest) != sha256.Size ||
		len(requestID) != sha256.Size || len(nonce) != sha256.Size || len(requester) != sha256.Size ||
		len(authorizationID) != sha256.Size || len(securityApprover) != sha256.Size ||
		len(securityEvidence) != sha256.Size || len(securityFacts) != sha256.Size ||
		len(operationsApprover) != sha256.Size || len(operationsEvidence) != sha256.Size ||
		len(operationsFacts) != sha256.Size || len(consumer) != sha256.Size ||
		len(externalAuthority) != sha256.Size {
		return false
	}
	copy(row.requestFactsSHA256[:], requestFacts)
	copy(row.selectorSHA256[:], selector)
	copy(row.stoppedReceiptSHA256[:], stoppedReceipt)
	copy(row.manifestSHA256[:], manifest)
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

func schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationPostgresRow(
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	row schema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresRow,
	store *schema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore,
) error {
	if store == nil || row.requestFactsSHA256 != request.factsSHA256 ||
		row.selectorSHA256 != request.selectorSHA256 ||
		row.stoppedReceiptSHA256 != request.stoppedReceiptSHA256 ||
		row.manifestSHA256 != request.manifestSHA256 || row.requestID != request.requestID ||
		row.nonce != request.nonce || row.requesterPrincipalSHA256 != request.requesterPrincipalSHA256 ||
		row.requestedAtUnix != request.requestedAtUnix || row.expiresAtUnix != request.expiresAtUnix ||
		row.consumerPrincipalSHA256 != store.consumerPrincipalSHA ||
		row.externalAuthoritySHA256 != store.externalAuthoritySHA || !row.admissionClosed ||
		(!row.consumedAtUnix.Valid && len(row.consumedFactsSHA256) != 0) {
		return errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore
	}
	return nil
}

func schema56PostgresExternalAdminPlaneProcessDeathApprovalFromPostgresRow(
	row schema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresRow,
	duty uint8,
) schema56PostgresExternalAdminPlaneProcessDeathApproval {
	if duty == schema56PostgresProcessDeathApprovalDutySecurity {
		return schema56PostgresExternalAdminPlaneProcessDeathApproval{
			duty:                    duty,
			requestFactsSHA256:      row.requestFactsSHA256,
			approverPrincipalSHA256: row.securityApproverPrincipalSHA256,
			approvalEvidenceSHA256:  row.securityApprovalEvidenceSHA256,
			approvedAtUnix:          row.securityApprovedAtUnix,
			expiresAtUnix:           row.securityExpiresAtUnix,
			factsSHA256:             row.securityApprovalFactsSHA256,
		}
	}
	return schema56PostgresExternalAdminPlaneProcessDeathApproval{
		duty:                    duty,
		requestFactsSHA256:      row.requestFactsSHA256,
		approverPrincipalSHA256: row.operationsApproverPrincipalSHA256,
		approvalEvidenceSHA256:  row.operationsApprovalEvidenceSHA256,
		approvedAtUnix:          row.operationsApprovedAtUnix,
		expiresAtUnix:           row.operationsExpiresAtUnix,
		factsSHA256:             row.operationsApprovalFactsSHA256,
	}
}
