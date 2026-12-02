package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

var errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane controller PostgreSQL journal candidate refused",
)

const (
	schema56PostgresExternalAdminPlaneProtocolControllerJournalClaimSQL = `
SELECT result_kind, stored_response_raw
FROM w2cpay_schema56_controller.claim_operation_v1(
    $1::bytea, $2::text, $3::bytea, $4::bytea, $5::bytea, $6::bigint
)`
	schema56PostgresExternalAdminPlaneProtocolControllerJournalCommitSQL = `
SELECT w2cpay_schema56_controller.commit_operation_v1(
    $1::bytea, $2::text, $3::bytea, $4::bytea,
    $5::bigint, $6::bytea, $7::bytea
)`
	schema56PostgresExternalAdminPlaneProtocolControllerJournalResolveSQL = `
SELECT result_kind, stored_response_raw
FROM w2cpay_schema56_controller.resolve_operation_v1(
    $1::bytea, $2::text, $3::bytea, $4::bytea
)`
)

type schema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate struct {
	database                *sql.DB
	externalAuthoritySHA256 [sha256.Size]byte
}

var _ schema56PostgresExternalAdminPlaneProtocolControllerJournalCandidate = (*schema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate)(nil)

func newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate(
	database *sql.DB,
	externalAuthoritySHA256 [sha256.Size]byte,
) (*schema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate, error) {
	if database == nil || externalAuthoritySHA256 == ([sha256.Size]byte{}) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate{
		database: database, externalAuthoritySHA256: externalAuthoritySHA256,
	}, nil
}

func (journal *schema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate) executeOnce(
	ctx context.Context,
	key schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate,
	requestRaw []byte,
	build func(context.Context) ([]byte, error),
) ([]byte, error) {
	requestID, err := schema56PostgresExternalAdminPlaneProtocolControllerJournalValidateRequest(
		journal, key, requestRaw,
	)
	if err != nil || ctx == nil || ctx.Err() != nil || build == nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
	}
	claimKind, existingResponse, err := journal.claim(ctx, key, requestID, requestRaw)
	if err != nil {
		return nil, err
	}
	switch claimKind {
	case "COMMITTED":
		if _, err := schema56PostgresExternalAdminPlaneProtocolHTTPValidateMutationResponse(
			existingResponse, key.operation, key.requestID, key.requestSHA256,
		); err != nil {
			return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
		}
		return append([]byte(nil), existingResponse...), nil
	case "CLAIMED":
	case "PENDING", "CONFLICT":
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
	default:
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
	}

	// The durable PENDING claim is committed before external mutation begins.
	// Any error or process death after this point deliberately leaves PENDING;
	// an automatic retry could duplicate an externally committed mutation.
	responseRaw, buildErr := build(ctx)
	if buildErr != nil {
		return nil, buildErr
	}
	if _, err := schema56PostgresExternalAdminPlaneProtocolHTTPValidateMutationResponse(
		responseRaw, key.operation, key.requestID, key.requestSHA256,
	); err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
	}
	if err := journal.commit(ctx, key, requestID, responseRaw); err != nil {
		return nil, err
	}
	return append([]byte(nil), responseRaw...), nil
}

func (journal *schema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate) resolve(
	ctx context.Context,
	key schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate,
) (schema56PostgresExternalAdminPlaneProtocolWireResolveDisposition, []byte, error) {
	requestID, err := schema56PostgresExternalAdminPlaneProtocolControllerJournalValidateKey(journal, key)
	if err != nil || ctx == nil || ctx.Err() != nil {
		return "", nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
	}
	transaction, err := journal.database.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	if err != nil {
		return "", nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
	}
	defer transaction.Rollback()
	var kind string
	var responseRaw []byte
	err = transaction.QueryRowContext(
		ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerJournalResolveSQL,
		requestID,
		string(key.operation),
		key.requestSHA256[:],
		journal.externalAuthoritySHA256[:],
	).Scan(&kind, &responseRaw)
	if err != nil || transaction.Commit() != nil {
		return "", nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
	}
	switch kind {
	case "NOT_COMMITTED":
		if len(responseRaw) != 0 {
			break
		}
		return schema56PostgresExternalAdminPlaneProtocolWireNotCommitted, nil, nil
	case "PENDING":
		if len(responseRaw) != 0 {
			break
		}
		return schema56PostgresExternalAdminPlaneProtocolWirePending, nil, nil
	case "COMMITTED":
		if _, validateErr := schema56PostgresExternalAdminPlaneProtocolHTTPValidateMutationResponse(
			responseRaw, key.operation, key.requestID, key.requestSHA256,
		); validateErr != nil {
			break
		}
		return schema56PostgresExternalAdminPlaneProtocolWireCommitted,
			append([]byte(nil), responseRaw...), nil
	case "CONFLICT":
	}
	return "", nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
}

func (journal *schema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate) claim(
	ctx context.Context,
	key schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate,
	requestID []byte,
	requestRaw []byte,
) (string, []byte, error) {
	transaction, err := journal.database.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return "", nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
	}
	defer transaction.Rollback()
	var kind string
	var responseRaw []byte
	err = transaction.QueryRowContext(
		ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerJournalClaimSQL,
		requestID,
		string(key.operation),
		key.requestSHA256[:],
		requestRaw,
		journal.externalAuthoritySHA256[:],
		time.Now().UTC().Unix(),
	).Scan(&kind, &responseRaw)
	if err != nil || transaction.Commit() != nil {
		return "", nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
	}
	return kind, append([]byte(nil), responseRaw...), nil
}

func (journal *schema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate) commit(
	ctx context.Context,
	key schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate,
	requestID []byte,
	responseRaw []byte,
) error {
	responseSHA256 := sha256.Sum256(responseRaw)
	transaction, err := journal.database.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
	}
	defer transaction.Rollback()
	var committed bool
	err = transaction.QueryRowContext(
		ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerJournalCommitSQL,
		requestID,
		string(key.operation),
		key.requestSHA256[:],
		journal.externalAuthoritySHA256[:],
		time.Now().UTC().Unix(),
		responseSHA256[:],
		responseRaw,
	).Scan(&committed)
	if err != nil || !committed || transaction.Commit() != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
	}
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerJournalValidateRequest(
	journal *schema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate,
	key schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate,
	requestRaw []byte,
) ([]byte, error) {
	requestID, err := schema56PostgresExternalAdminPlaneProtocolControllerJournalValidateKey(journal, key)
	if err != nil || len(requestRaw) == 0 ||
		len(requestRaw) > schema56PostgresExternalAdminPlaneProtocolHTTPMaximumDocument {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
	}
	request, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeRequest(requestRaw)
	actualSHA256 := sha256.Sum256(requestRaw)
	if err != nil || request.Operation != key.operation || request.RequestID != key.requestID ||
		actualSHA256 != key.requestSHA256 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
	}
	return requestID, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerJournalValidateKey(
	journal *schema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate,
	key schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate,
) ([]byte, error) {
	if journal == nil || journal.database == nil ||
		journal.externalAuthoritySHA256 == ([sha256.Size]byte{}) ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidOperation(key.operation) ||
		key.operation == schema56PostgresExternalAdminPlaneProtocolWireResolve ||
		key.requestSHA256 == ([sha256.Size]byte{}) ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidHex(
			key.requestID,
			schema56PostgresExternalAdminPlaneProtocolWireRequestIDBytes,
		) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
	}
	requestID, err := hex.DecodeString(key.requestID)
	if err != nil || len(requestID) != schema56PostgresExternalAdminPlaneProtocolWireRequestIDBytes {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate
	}
	return requestID, nil
}
