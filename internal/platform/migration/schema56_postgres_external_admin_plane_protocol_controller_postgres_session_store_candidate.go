package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

var errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane controller PostgreSQL session store candidate refused",
)

const (
	schema56PostgresExternalAdminPlaneProtocolControllerSessionOpenChangeSQL = `
SELECT w2cpay_schema56_controller.open_change_session_v1(
    $1::bytea, $2::bytea, $3::bytea, $4::bytea,
    $5::bytea, $6::bytea, $7::bytea, $8::bigint
)`
	schema56PostgresExternalAdminPlaneProtocolControllerSessionRecordCredentialSQL = `
SELECT w2cpay_schema56_controller.record_credential_fence_v1(
    $1::bytea, $2::bytea, $3::bytea, $4::bytea,
    $5::bytea, $6::bytea, $7::bytea, $8::bigint
)`
	schema56PostgresExternalAdminPlaneProtocolControllerSessionRecordAdmissionSQL = `
SELECT w2cpay_schema56_controller.record_admission_close_v1(
    $1::bytea, $2::bytea, $3::bytea, $4::bytea, $5::bytea,
    $6::bytea, $7::bytea, $8::bytea, $9::bigint
)`
	schema56PostgresExternalAdminPlaneProtocolControllerSessionReleaseChangeSQL = `
SELECT w2cpay_schema56_controller.release_change_session_v1(
    $1::bytea, $2::bytea, $3::bytea, $4::bigint
)`
	schema56PostgresExternalAdminPlaneProtocolControllerSessionReserveCrashSQL = `
SELECT w2cpay_schema56_controller.reserve_crash_session_v1(
    $1::bytea, $2::bytea, $3::bytea, $4::bytea,
    $5::bytea, $6::bytea, $7::bytea, $8::bigint
)`
	schema56PostgresExternalAdminPlaneProtocolControllerSessionBindCrashSQL = `
SELECT w2cpay_schema56_controller.bind_crash_evidence_v1(
    $1::bytea, $2::bytea, $3::bytea, $4::bytea, $5::bytea,
    $6::bytea, $7::bigint, $8::bytea, $9::bytea, $10::bigint
)`
	schema56PostgresExternalAdminPlaneProtocolControllerSessionRecordCrashControlsSQL = `
SELECT w2cpay_schema56_controller.record_crash_control_termination_v1(
    $1::bytea, $2::bytea, $3::bytea, $4::bytea,
    $5::bytea, $6::bytea, $7::bigint
)`
	schema56PostgresExternalAdminPlaneProtocolControllerSessionReleaseCrashSQL = `
SELECT w2cpay_schema56_controller.release_crash_session_v1(
    $1::bytea, $2::bytea, $3::bytea, $4::bigint
)`
	schema56PostgresExternalAdminPlaneProtocolControllerSessionInspectActiveSQL = `
SELECT session_id, session_key_sha256, session_kind, session_state,
       selector_raw, primary_evidence_raw, stopped_receipt_sha256,
       crash_epoch, credential_receipt_raw, hba_receipt_raw
FROM w2cpay_schema56_controller.inspect_active_session_v1($1::bytea)`
	schema56PostgresExternalAdminPlaneProtocolControllerSessionResolveSQL = `
SELECT session_id, session_key_sha256, session_kind, session_state,
       selector_raw, primary_evidence_raw, stopped_receipt_sha256,
       crash_epoch, credential_receipt_raw, hba_receipt_raw
FROM w2cpay_schema56_controller.resolve_session_v1($1::bytea, $2::bytea)`
)

type schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate struct {
	sessionID  string
	sessionKey string
}

type schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate struct {
	sessionID       string
	sessionKeySHA   [sha256.Size]byte
	sessionKind     string
	sessionState    string
	selector        schema56PostgresExternalAdminPlaneSelector
	leaseEvidence   schema56PostgresExternalAdminPlaneLeaseEvidence
	crashEvidence   schema56PostgresExternalAdminPlaneCrashOwnerEvidence
	stoppedReceipt  [sha256.Size]byte
	crashEpoch      uint64
	credentialFence schema56PostgresExternalAdminPlaneCredentialFenceReceipt
	hbaFence        schema56PostgresExternalAdminPlaneHBAFenceReceipt
}

type schema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate struct {
	database                *sql.DB
	externalAuthoritySHA256 [sha256.Size]byte
}

func newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate(
	database *sql.DB,
	externalAuthoritySHA256 [sha256.Size]byte,
) (*schema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate, error) {
	if database == nil || externalAuthoritySHA256 == ([sha256.Size]byte{}) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate{
		database: database, externalAuthoritySHA256: externalAuthoritySHA256,
	}, nil
}

// openChange records evidence only after an external host authority has
// acquired the lease and supplied leaseID. PostgreSQL does not manufacture or
// attest the host-side exclusion represented by that identifier.
func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) openChange(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	token schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
	leaseID [sha256.Size]byte,
) (schema56PostgresExternalAdminPlaneLeaseEvidence, error) {
	sessionID, sessionKeySHA, err := schema56PostgresExternalAdminPlaneProtocolControllerSessionToken(token)
	selectorRaw, selectorSHA, materialErr := schema56PostgresExternalAdminPlaneProtocolControllerSessionSelector(selector)
	evidence, evidenceErr := schema56PostgresExternalAdminPlaneNewLeaseEvidence(selector, leaseID)
	evidenceRaw, encodeErr := schema56PostgresExternalAdminPlaneProtocolWireEncodeLeaseEvidence(selector, evidence)
	if err != nil || materialErr != nil || evidenceErr != nil || encodeErr != nil || !store.validContext(ctx) {
		return schema56PostgresExternalAdminPlaneLeaseEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	evidenceSHA := sha256.Sum256(evidenceRaw)
	if store.executeBoolean(ctx, schema56PostgresExternalAdminPlaneProtocolControllerSessionOpenChangeSQL,
		sessionID, sessionKeySHA[:], store.externalAuthoritySHA256[:], selectorSHA[:],
		selectorRaw, evidenceSHA[:], evidenceRaw, time.Now().UTC().Unix()) != nil {
		return schema56PostgresExternalAdminPlaneLeaseEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	return evidence, nil
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) recordCredentialFence(
	ctx context.Context,
	token schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	receipt schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) error {
	sessionID, sessionKeySHA, err := schema56PostgresExternalAdminPlaneProtocolControllerSessionToken(token)
	_, selectorSHA, materialErr := schema56PostgresExternalAdminPlaneProtocolControllerSessionSelector(selector)
	evidenceRaw, evidenceErr := schema56PostgresExternalAdminPlaneProtocolWireEncodeLeaseEvidence(selector, evidence)
	receiptRaw, receiptErr := schema56PostgresExternalAdminPlaneProtocolWireEncodeCredentialReceipt(selector, evidence, receipt)
	if err != nil || materialErr != nil || evidenceErr != nil || receiptErr != nil || !store.validContext(ctx) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	evidenceSHA := sha256.Sum256(evidenceRaw)
	receiptSHA := sha256.Sum256(receiptRaw)
	return store.executeBoolean(ctx, schema56PostgresExternalAdminPlaneProtocolControllerSessionRecordCredentialSQL,
		sessionID, sessionKeySHA[:], store.externalAuthoritySHA256[:], selectorSHA[:],
		evidenceSHA[:], receiptSHA[:], receiptRaw, time.Now().UTC().Unix())
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) recordAdmissionClose(
	ctx context.Context,
	token schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
	receipt schema56PostgresExternalAdminPlaneHBAFenceReceipt,
) error {
	sessionID, sessionKeySHA, err := schema56PostgresExternalAdminPlaneProtocolControllerSessionToken(token)
	_, selectorSHA, materialErr := schema56PostgresExternalAdminPlaneProtocolControllerSessionSelector(selector)
	evidenceRaw, evidenceErr := schema56PostgresExternalAdminPlaneProtocolWireEncodeLeaseEvidence(selector, evidence)
	credentialRaw, credentialErr := schema56PostgresExternalAdminPlaneProtocolWireEncodeCredentialReceipt(selector, evidence, credential)
	receiptRaw, receiptErr := schema56PostgresExternalAdminPlaneProtocolWireEncodeHBAReceipt(evidence, credential, receipt)
	if err != nil || materialErr != nil || evidenceErr != nil || credentialErr != nil || receiptErr != nil ||
		!store.validContext(ctx) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	evidenceSHA := sha256.Sum256(evidenceRaw)
	credentialSHA := sha256.Sum256(credentialRaw)
	receiptSHA := sha256.Sum256(receiptRaw)
	return store.executeBoolean(ctx, schema56PostgresExternalAdminPlaneProtocolControllerSessionRecordAdmissionSQL,
		sessionID, sessionKeySHA[:], store.externalAuthoritySHA256[:], selectorSHA[:],
		evidenceSHA[:], credentialSHA[:], receiptSHA[:], receiptRaw, time.Now().UTC().Unix())
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) releaseChange(
	ctx context.Context,
	token schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
) error {
	return store.release(ctx, token, schema56PostgresExternalAdminPlaneProtocolControllerSessionReleaseChangeSQL)
}

// openCrash may supersede an active change/crash session only after the caller's
// external host authority has fenced that older owner and supplied ownerID.
// The monotonic epoch allocation and evidence binding commit in one transaction.
func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) openCrash(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	token schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
	stoppedReceiptSHA256 [sha256.Size]byte,
	ownerID [sha256.Size]byte,
) (schema56PostgresExternalAdminPlaneCrashOwnerEvidence, error) {
	sessionID, sessionKeySHA, err := schema56PostgresExternalAdminPlaneProtocolControllerSessionToken(token)
	selectorRaw, selectorSHA, materialErr := schema56PostgresExternalAdminPlaneProtocolControllerSessionSelector(selector)
	if err != nil || materialErr != nil || stoppedReceiptSHA256 == ([sha256.Size]byte{}) ||
		ownerID == ([sha256.Size]byte{}) || !store.validContext(ctx) {
		return schema56PostgresExternalAdminPlaneCrashOwnerEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	transaction, err := store.database.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return schema56PostgresExternalAdminPlaneCrashOwnerEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	defer transaction.Rollback()
	now := time.Now().UTC().Unix()
	var epoch int64
	err = transaction.QueryRowContext(ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerSessionReserveCrashSQL,
		sessionID, sessionKeySHA[:], store.externalAuthoritySHA256[:], selectorSHA[:],
		selectorRaw, stoppedReceiptSHA256[:], ownerID[:], now,
	).Scan(&epoch)
	if err != nil || epoch <= 0 {
		return schema56PostgresExternalAdminPlaneCrashOwnerEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
		selector, stoppedReceiptSHA256, ownerID, uint64(epoch), store.externalAuthoritySHA256,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneCrashOwnerEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	evidenceRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeCrashOwnerEvidence(
		selector, stoppedReceiptSHA256, evidence,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneCrashOwnerEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	evidenceSHA := sha256.Sum256(evidenceRaw)
	var bound bool
	err = transaction.QueryRowContext(ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerSessionBindCrashSQL,
		sessionID, sessionKeySHA[:], store.externalAuthoritySHA256[:], selectorSHA[:],
		stoppedReceiptSHA256[:], ownerID[:], epoch, evidenceSHA[:], evidenceRaw, now,
	).Scan(&bound)
	if err != nil || !bound || transaction.Commit() != nil {
		return schema56PostgresExternalAdminPlaneCrashOwnerEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	return evidence, nil
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) releaseCrash(
	ctx context.Context,
	token schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
) error {
	return store.release(ctx, token, schema56PostgresExternalAdminPlaneProtocolControllerSessionReleaseCrashSQL)
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) recordCrashControlTermination(
	ctx context.Context,
	token schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	sessionID, sessionKeySHA, err := schema56PostgresExternalAdminPlaneProtocolControllerSessionToken(token)
	_, selectorSHA, materialErr := schema56PostgresExternalAdminPlaneProtocolControllerSessionSelector(selector)
	evidenceRaw, evidenceErr := schema56PostgresExternalAdminPlaneProtocolWireEncodeCrashOwnerEvidence(
		selector, evidence.stoppedReceiptSHA256, evidence,
	)
	if err != nil || materialErr != nil || evidenceErr != nil ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(selector, sessions) != nil ||
		!store.validContext(ctx) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	evidenceSHA := sha256.Sum256(evidenceRaw)
	return store.executeBoolean(
		ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerSessionRecordCrashControlsSQL,
		sessionID,
		sessionKeySHA[:],
		store.externalAuthoritySHA256[:],
		selectorSHA[:],
		evidenceSHA[:],
		selector.controlSessionsSHA256[:],
		time.Now().UTC().Unix(),
	)
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) active(
	ctx context.Context,
) (schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate, bool, error) {
	return store.read(ctx, schema56PostgresExternalAdminPlaneProtocolControllerSessionInspectActiveSQL,
		store.externalAuthoritySHA256[:])
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) resolve(
	ctx context.Context,
	sessionIDHex string,
) (schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate, bool, error) {
	if !schema56PostgresExternalAdminPlaneProtocolWireValidHex(
		sessionIDHex, schema56PostgresExternalAdminPlaneProtocolWireSessionIDBytes,
	) {
		return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{}, false,
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	sessionID, err := hex.DecodeString(sessionIDHex)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{}, false,
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	return store.read(ctx, schema56PostgresExternalAdminPlaneProtocolControllerSessionResolveSQL,
		store.externalAuthoritySHA256[:], sessionID)
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) release(
	ctx context.Context,
	token schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
	query string,
) error {
	sessionID, sessionKeySHA, err := schema56PostgresExternalAdminPlaneProtocolControllerSessionToken(token)
	if err != nil || !store.validContext(ctx) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	return store.executeBoolean(ctx, query, sessionID, sessionKeySHA[:],
		store.externalAuthoritySHA256[:], time.Now().UTC().Unix())
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) executeBoolean(
	ctx context.Context,
	query string,
	arguments ...any,
) error {
	transaction, err := store.database.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	defer transaction.Rollback()
	var accepted bool
	if err := transaction.QueryRowContext(ctx, query, arguments...).Scan(&accepted); err != nil || !accepted ||
		transaction.Commit() != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	return nil
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) read(
	ctx context.Context,
	query string,
	arguments ...any,
) (schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate, bool, error) {
	if !store.validContext(ctx) {
		return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{}, false,
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	transaction, err := store.database.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{}, false,
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	defer transaction.Rollback()
	var row schema56PostgresExternalAdminPlaneProtocolControllerSessionRowCandidate
	err = transaction.QueryRowContext(ctx, query, arguments...).Scan(
		&row.sessionID, &row.sessionKeySHA, &row.sessionKind, &row.sessionState,
		&row.selectorRaw, &row.primaryEvidenceRaw, &row.stoppedReceipt,
		&row.crashEpoch, &row.credentialRaw, &row.hbaRaw,
	)
	if errors.Is(err, sql.ErrNoRows) {
		if transaction.Commit() != nil {
			return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{}, false,
				errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
		}
		return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{}, false, nil
	}
	if err != nil || transaction.Commit() != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{}, false,
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	snapshot, err := schema56PostgresExternalAdminPlaneProtocolControllerSessionDecodeRow(row)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{}, false,
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	return snapshot, true, nil
}

type schema56PostgresExternalAdminPlaneProtocolControllerSessionRowCandidate struct {
	sessionID          []byte
	sessionKeySHA      []byte
	sessionKind        string
	sessionState       string
	selectorRaw        []byte
	primaryEvidenceRaw []byte
	stoppedReceipt     []byte
	crashEpoch         sql.NullInt64
	credentialRaw      []byte
	hbaRaw             []byte
}

func schema56PostgresExternalAdminPlaneProtocolControllerSessionDecodeRow(
	row schema56PostgresExternalAdminPlaneProtocolControllerSessionRowCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate, error) {
	if len(row.sessionID) != sha256.Size || len(row.sessionKeySHA) != sha256.Size ||
		len(row.primaryEvidenceRaw) == 0 {
		return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	selector, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(row.selectorRaw)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{}, err
	}
	snapshot := schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{
		sessionID: hex.EncodeToString(row.sessionID), sessionKind: row.sessionKind, sessionState: row.sessionState,
		selector: selector,
	}
	copy(snapshot.sessionKeySHA[:], row.sessionKeySHA)
	switch row.sessionKind {
	case "CHANGE":
		if row.crashEpoch.Valid || len(row.stoppedReceipt) != 0 ||
			!schema56PostgresExternalAdminPlaneProtocolControllerSessionChangeState(row.sessionState) {
			return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
		}
		snapshot.leaseEvidence, err = schema56PostgresExternalAdminPlaneProtocolWireDecodeLeaseEvidence(
			selector, row.primaryEvidenceRaw,
		)
		if err != nil {
			return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{}, err
		}
		if len(row.credentialRaw) != 0 {
			snapshot.credentialFence, err = schema56PostgresExternalAdminPlaneProtocolWireDecodeCredentialReceipt(
				selector, snapshot.leaseEvidence, row.credentialRaw,
			)
			if err != nil {
				return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{}, err
			}
		}
		if len(row.hbaRaw) != 0 {
			snapshot.hbaFence, err = schema56PostgresExternalAdminPlaneProtocolWireDecodeHBAReceipt(
				snapshot.leaseEvidence, snapshot.credentialFence, row.hbaRaw,
			)
			if err != nil {
				return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{}, err
			}
		}
	case "CRASH":
		if !row.crashEpoch.Valid || row.crashEpoch.Int64 <= 0 || len(row.stoppedReceipt) != sha256.Size ||
			len(row.credentialRaw) != 0 || len(row.hbaRaw) != 0 ||
			!schema56PostgresExternalAdminPlaneProtocolControllerSessionCrashState(row.sessionState) {
			return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
		}
		copy(snapshot.stoppedReceipt[:], row.stoppedReceipt)
		snapshot.crashEpoch = uint64(row.crashEpoch.Int64)
		snapshot.crashEvidence, err = schema56PostgresExternalAdminPlaneProtocolWireDecodeCrashOwnerEvidence(
			selector, snapshot.stoppedReceipt, row.primaryEvidenceRaw,
		)
		if err != nil || snapshot.crashEvidence.epoch != snapshot.crashEpoch {
			return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
		}
	default:
		return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	return snapshot, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerSessionToken(
	token schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
) ([]byte, [sha256.Size]byte, error) {
	if !schema56PostgresExternalAdminPlaneProtocolWireValidHex(
		token.sessionID, schema56PostgresExternalAdminPlaneProtocolWireSessionIDBytes,
	) || !schema56PostgresExternalAdminPlaneProtocolWireValidHex(
		token.sessionKey, schema56PostgresExternalAdminPlaneProtocolWireSessionKeyBytes,
	) || token.sessionID == token.sessionKey {
		return nil, [sha256.Size]byte{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	sessionID, idErr := hex.DecodeString(token.sessionID)
	sessionKey, keyErr := hex.DecodeString(token.sessionKey)
	if idErr != nil || keyErr != nil {
		return nil, [sha256.Size]byte{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	return sessionID, sha256.Sum256(sessionKey), nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerSessionSelector(
	selector schema56PostgresExternalAdminPlaneSelector,
) ([]byte, [sha256.Size]byte, error) {
	raw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		return nil, [sha256.Size]byte{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate
	}
	return raw, sha256.Sum256(raw), nil
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) validContext(
	ctx context.Context,
) bool {
	return store != nil && store.database != nil &&
		store.externalAuthoritySHA256 != ([sha256.Size]byte{}) && ctx != nil && ctx.Err() == nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerSessionChangeState(state string) bool {
	switch state {
	case "CHANGE_OPEN", "CREDENTIALS_FENCED", "ADMISSION_CLOSED", "CHANGE_RELEASED", "CHANGE_SUPERSEDED":
		return true
	default:
		return false
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerSessionCrashState(state string) bool {
	switch state {
	case "CRASH_OPEN", "CRASH_CONTROLS_TERMINATED", "CRASH_RELEASED", "CRASH_SUPERSEDED":
		return true
	default:
		return false
	}
}
