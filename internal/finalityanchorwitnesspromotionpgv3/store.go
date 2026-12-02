package finalityanchorwitnesspromotionpgv3

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionv3"
)

const loadSQLV3 = `select deployment_root_id,current_cluster_epoch,current_authorization_generation,witness_key_id,ed25519_public_key,database_now_unix_micros
from w2cpay_finality_anchor_exact_ledger_pg_v2.load_generation_advance_authority_v3($1,$2,$3,$4,$5,$6,$7,$8,$9)`
const persistSQLV3 = `select w2cpay_finality_anchor_exact_ledger_pg_v2.persist_generation_advance_receipt_v3($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`
const resolveSQLV3 = `select disposition,witness_key_id,ed25519_public_key,receipt_raw,database_now_unix_micros
from w2cpay_finality_anchor_exact_ledger_pg_v2.resolve_generation_advance_v3($1,$2,$3)`

var identifierV3 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)

type ConfigV3 struct{ DeploymentRootID string }
type StoreV3 struct {
	pool       *pgxpool.Pool
	deployment string
}

func New(pool *pgxpool.Pool, config ConfigV3) (*StoreV3, error) {
	if pool == nil || !identifierV3.MatchString(config.DeploymentRootID) {
		return nil, finalityanchorwitnesspromotionv3.ErrAdvanceStoreInvariantV3
	}
	return &StoreV3{pool: pool, deployment: config.DeploymentRootID}, nil
}

func (s *StoreV3) WithAdvanceTransactionV3(ctx context.Context, request finalityanchorwitnesspromotionv3.AdvanceRequestV3, fn func(finalityanchorwitnesspromotionv3.AdvanceTransactionV3) error) error {
	if s == nil || s.pool == nil || ctx == nil || fn == nil {
		return finalityanchorwitnesspromotionv3.ErrAdvanceStoreInvariantV3
	}
	fields, err := request.FieldsV3()
	if err != nil || fields.DeploymentRootID != s.deployment {
		return finalityanchorwitnesspromotionv3.ErrAdvanceConflictV3
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return classifyPrecommitV3(err)
	}
	closed := false
	defer func() {
		if !closed {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = tx.Rollback(cleanup)
		}
	}()
	if _, err = tx.Exec(ctx, `select set_config('synchronous_commit','on',true),set_config('statement_timeout','8s',true),set_config('lock_timeout','4s',true)`); err != nil {
		return classifyPrecommitV3(err)
	}
	adapter := &transactionV3{tx: tx, request: request, deployment: s.deployment}
	callbackErr := fn(adapter)
	if callbackErr != nil {
		return callbackErr
	}
	if adapter.loads != 1 || adapter.persists != 1 {
		return finalityanchorwitnesspromotionv3.ErrAdvanceStoreInvariantV3
	}
	if err = tx.Commit(ctx); err != nil {
		closed = true
		return finalityanchorwitnesspromotionv3.ErrAdvanceCommitUnknownV3
	}
	closed = true
	return nil
}

type transactionV3 struct {
	tx         pgx.Tx
	request    finalityanchorwitnesspromotionv3.AdvanceRequestV3
	deployment string
	loads      int
	persists   int
}

func (t *transactionV3) LoadCurrentAdvanceAuthorityForUpdateV3(ctx context.Context, request finalityanchorwitnesspromotionv3.AdvanceRequestV3) (finalityanchorwitnesspromotionv3.LockedAdvanceAuthorityV3, error) {
	t.loads++
	if t.loads != 1 || t.persists != 0 {
		return finalityanchorwitnesspromotionv3.LockedAdvanceAuthorityV3{}, finalityanchorwitnesspromotionv3.ErrAdvanceStoreInvariantV3
	}
	expected, err := t.request.SHA256V3()
	actual, actualErr := request.SHA256V3()
	fields, fieldsErr := request.FieldsV3()
	if err != nil || actualErr != nil || fieldsErr != nil || expected != actual || fields.DeploymentRootID != t.deployment {
		return finalityanchorwitnesspromotionv3.LockedAdvanceAuthorityV3{}, finalityanchorwitnesspromotionv3.ErrAdvanceConflictV3
	}
	raw, _ := request.CanonicalCopyV3()
	var root, key string
	var publicKey []byte
	var epoch, generation, now int64
	err = t.tx.QueryRow(ctx, loadSQLV3, fields.DeploymentRootID, fields.PrincipalID, int64(fields.ExternalIncarnation), int64(fields.PreviousClusterEpoch), int64(fields.NewClusterEpoch), int64(fields.PreviousAuthorizationGeneration), int64(fields.NewAuthorizationGeneration), fields.RestoreManifestSHA256, raw).Scan(&root, &epoch, &generation, &key, &publicKey, &now)
	if err != nil {
		return finalityanchorwitnesspromotionv3.LockedAdvanceAuthorityV3{}, classifyPrecommitV3(err)
	}
	if epoch < 1 || generation < 1 || now < 1 {
		return finalityanchorwitnesspromotionv3.LockedAdvanceAuthorityV3{}, finalityanchorwitnesspromotionv3.ErrAdvanceStoreInvariantV3
	}
	return finalityanchorwitnesspromotionv3.NewLockedAdvanceAuthorityV3(finalityanchorwitnesspromotionv3.LockedAdvanceAuthorityFieldsV3{DeploymentRootID: root, CurrentClusterEpoch: uint64(epoch), CurrentAuthorizationGeneration: uint64(generation), WitnessKeyID: key, Ed25519PublicKey: publicKey, DatabaseNowUnixMicros: uint64(now)})
}
func (t *transactionV3) PersistAdvanceReceiptV3(ctx context.Context, request finalityanchorwitnesspromotionv3.AdvanceRequestV3, receipt finalityanchorwitnesspromotionv3.AdvanceReceiptV3) error {
	t.persists++
	if t.loads != 1 || t.persists != 1 {
		return finalityanchorwitnesspromotionv3.ErrAdvanceStoreInvariantV3
	}
	requestFields, err := request.FieldsV3()
	if err != nil {
		return finalityanchorwitnesspromotionv3.ErrAdvanceConflictV3
	}
	requestSHA, _ := request.SHA256V3()
	receiptFields, err := receipt.FieldsV3()
	if err != nil || receiptFields.AdvanceRequestSHA256 != requestSHA {
		return finalityanchorwitnesspromotionv3.ErrAdvanceConflictV3
	}
	requestRaw, _ := request.CanonicalCopyV3()
	receiptRaw, _ := receipt.CanonicalCopyV3()
	var accepted bool
	err = t.tx.QueryRow(ctx, persistSQLV3, requestFields.DeploymentRootID, requestFields.PrincipalID, int64(requestFields.ExternalIncarnation), int64(requestFields.PreviousClusterEpoch), int64(requestFields.NewClusterEpoch), int64(requestFields.PreviousAuthorizationGeneration), int64(requestFields.NewAuthorizationGeneration), requestSHA, requestRaw, receiptFields.WitnessKeyID, receiptRaw).Scan(&accepted)
	if err != nil {
		return classifyPrecommitV3(err)
	}
	if !accepted {
		return finalityanchorwitnesspromotionv3.ErrAdvanceStoreInvariantV3
	}
	return nil
}
func classifyPrecommitV3(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "P3001", "P3101", "23505":
			return finalityanchorwitnesspromotionv3.ErrAdvanceConflictV3
		case "42501", "22000", "22023", "23502", "23503", "23514":
			return finalityanchorwitnesspromotionv3.ErrAdvanceStoreInvariantV3
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, pgx.ErrTxClosed) {
		return finalityanchorwitnesspromotionv3.ErrAdvanceUnavailableV3
	}
	return finalityanchorwitnesspromotionv3.ErrAdvanceUnavailableV3
}

var _ finalityanchorwitnesspromotionv3.TransactionalAdvanceStoreV3 = (*StoreV3)(nil)
var _ finalityanchorwitnesspromotionv3.AdvanceResolutionStoreV3 = (*StoreV3)(nil)

func (s *StoreV3) ResolveAdvanceV3(ctx context.Context, request finalityanchorwitnesspromotionv3.AdvanceRequestV3) (finalityanchorwitnesspromotionv3.AdvanceResolutionRowV3, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return finalityanchorwitnesspromotionv3.AdvanceResolutionRowV3{}, finalityanchorwitnesspromotionv3.ErrAdvanceStoreInvariantV3
	}
	fields, err := request.FieldsV3()
	if err != nil || fields.DeploymentRootID != s.deployment {
		return finalityanchorwitnesspromotionv3.AdvanceResolutionRowV3{}, finalityanchorwitnesspromotionv3.ErrAdvanceConflictV3
	}
	sha, _ := request.SHA256V3()
	raw, _ := request.CanonicalCopyV3()
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return finalityanchorwitnesspromotionv3.AdvanceResolutionRowV3{}, classifyPrecommitV3(err)
	}
	closed := false
	defer func() {
		if !closed {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = tx.Rollback(cleanup)
		}
	}()
	var status, key string
	var publicKey, receiptRaw []byte
	var now int64
	err = tx.QueryRow(ctx, resolveSQLV3, fields.DeploymentRootID, sha, raw).Scan(&status, &key, &publicKey, &receiptRaw, &now)
	if err != nil {
		return finalityanchorwitnesspromotionv3.AdvanceResolutionRowV3{}, classifyPrecommitV3(err)
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	rollbackErr := tx.Rollback(cleanup)
	cancel()
	if rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
		return finalityanchorwitnesspromotionv3.AdvanceResolutionRowV3{}, finalityanchorwitnesspromotionv3.ErrAdvanceUnavailableV3
	}
	closed = true
	row := finalityanchorwitnesspromotionv3.AdvanceResolutionRowV3{Status: finalityanchorwitnesspromotionv3.AdvanceResolutionStatusV3(status)}
	if row.Status == finalityanchorwitnesspromotionv3.AdvanceResolutionExactV3 {
		if now < 1 || len(publicKey) != ed25519.PublicKeySize || len(receiptRaw) < 2 {
			return finalityanchorwitnesspromotionv3.AdvanceResolutionRowV3{}, finalityanchorwitnesspromotionv3.ErrAdvanceStoreInvariantV3
		}
		row.WitnessKeyID = key
		row.Ed25519PublicKey = append([]byte(nil), publicKey...)
		row.ReceiptRaw = append([]byte(nil), receiptRaw...)
		row.DatabaseNowUnixMicros = uint64(now)
	}
	return row, nil
}
