package finalityanchorwitnessrestorecontrollerpgv2

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorev2"
)

const (
	loadControllerAuthoritySQLV2 = `select controller_key_id,controller_key_generation,ed25519_public_key,verified_at_unix_micros
from w2cpay_finality_anchor_witness_restore_v2.load_current_controller_authority_v2($1,$2,$3,$4,$5,$6,$7)`
	recordVerifiedReconciliationSQLV2 = `select w2cpay_finality_anchor_witness_restore_v2.record_verified_reconciliation_v2(
$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`
	resolveVerifiedReconciliationSQLV2 = `select disposition,controller_key_id,controller_key_generation,ed25519_public_key,verified_at_unix_micros,valid_through_unix_micros
from w2cpay_finality_anchor_witness_restore_v2.resolve_verified_reconciliation_v2($1,$2,$3,$4,$5,$6,$7)`
)

var identifierV2 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)

type ConfigV2 struct {
	DeploymentRootID string
	PrincipalID      string
}

type StoreV2 struct {
	pool       *pgxpool.Pool
	deployment string
	principal  string
}

func New(pool *pgxpool.Pool, config ConfigV2) (*StoreV2, error) {
	if pool == nil || !identifierV2.MatchString(config.DeploymentRootID) || !identifierV2.MatchString(config.PrincipalID) {
		return nil, finalityanchorwitnessrestorev2.ErrControllerStoreV2
	}
	return &StoreV2{pool: pool, deployment: config.DeploymentRootID, principal: config.PrincipalID}, nil
}

func (store *StoreV2) WithCurrentControllerAuthorityV2(
	ctx context.Context,
	selector finalityanchorwitnessrestorev2.ControllerVerificationSelectorV2,
	fn func(finalityanchorwitnessrestorev2.LockedControllerAuthorityV2) (finalityanchorwitnessrestorev2.VerifiedControllerAttestationV2, error),
) (finalityanchorwitnessrestorev2.VerifiedControllerAttestationV2, error) {
	if store == nil || store.pool == nil || ctx == nil || fn == nil ||
		selector.DeploymentRootID != store.deployment || selector.PrincipalID != store.principal ||
		selector.ExternalIncarnation == 0 || !identifierV2.MatchString(selector.ControllerKeyID) ||
		len(selector.AttestationRaw) < 2 || len(selector.AttestationRaw) > finalityanchorwitnessrestorev2.MaximumControllerAttestationV2 {
		return finalityanchorwitnessrestorev2.VerifiedControllerAttestationV2{}, finalityanchorwitnessrestorev2.ErrControllerStoreV2
	}

	tx, err := store.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return finalityanchorwitnessrestorev2.VerifiedControllerAttestationV2{}, classifyBeforeCommitV2(err)
	}
	closed := false
	defer func() {
		if !closed {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = tx.Rollback(cleanupCtx)
		}
	}()

	if _, err = tx.Exec(ctx, `select set_config('synchronous_commit','on',true),set_config('statement_timeout','8s',true),set_config('lock_timeout','4s',true)`); err != nil {
		return finalityanchorwitnessrestorev2.VerifiedControllerAttestationV2{}, classifyBeforeCommitV2(err)
	}

	var keyID string
	var keyGeneration int64
	var publicKey []byte
	var verifiedAt int64
	err = tx.QueryRow(ctx, loadControllerAuthoritySQLV2,
		selector.DeploymentRootID, selector.PrincipalID, int64(selector.ExternalIncarnation),
		selector.ControllerKeyID, selector.ManifestSHA256, selector.AttestationSHA256,
		append([]byte(nil), selector.AttestationRaw...),
	).Scan(&keyID, &keyGeneration, &publicKey, &verifiedAt)
	if err != nil {
		return finalityanchorwitnessrestorev2.VerifiedControllerAttestationV2{}, classifyBeforeCommitV2(err)
	}
	if keyGeneration < 1 || verifiedAt < 1 || len(publicKey) != ed25519.PublicKeySize {
		return finalityanchorwitnessrestorev2.VerifiedControllerAttestationV2{}, finalityanchorwitnessrestorev2.ErrControllerStoreV2
	}

	verified, callbackErr := fn(finalityanchorwitnessrestorev2.LockedControllerAuthorityV2{
		ControllerKeyID: keyID, ControllerKeyGeneration: uint64(keyGeneration),
		PublicKey: append(ed25519.PublicKey(nil), publicKey...), VerifiedAtUnixMicros: uint64(verifiedAt),
	})
	if callbackErr != nil {
		return finalityanchorwitnessrestorev2.VerifiedControllerAttestationV2{}, finalityanchorwitnessrestorev2.ErrControllerConflictV2
	}
	manifest, verifiedKeyID, verifiedAtValue, validThrough, err := verified.SnapshotV2()
	if err != nil || verifiedKeyID != keyID || verifiedAtValue != uint64(verifiedAt) || validThrough > uint64(^uint64(0)>>1) {
		return finalityanchorwitnessrestorev2.VerifiedControllerAttestationV2{}, finalityanchorwitnessrestorev2.ErrControllerStoreV2
	}
	manifestRaw, err := manifest.CanonicalCopyV2()
	if err != nil {
		return finalityanchorwitnessrestorev2.VerifiedControllerAttestationV2{}, finalityanchorwitnessrestorev2.ErrControllerStoreV2
	}
	manifestSHA, err := manifest.SHA256V2()
	if err != nil || manifestSHA != selector.ManifestSHA256 {
		return finalityanchorwitnessrestorev2.VerifiedControllerAttestationV2{}, finalityanchorwitnessrestorev2.ErrControllerStoreV2
	}

	var accepted bool
	err = tx.QueryRow(ctx, recordVerifiedReconciliationSQLV2,
		selector.DeploymentRootID, selector.PrincipalID, int64(selector.ExternalIncarnation),
		selector.ControllerKeyID, keyGeneration, append([]byte(nil), publicKey...),
		selector.AttestationSHA256, append([]byte(nil), selector.AttestationRaw...),
		manifestSHA, manifestRaw, verifiedAt, int64(validThrough),
	).Scan(&accepted)
	if err != nil {
		return finalityanchorwitnessrestorev2.VerifiedControllerAttestationV2{}, classifyBeforeCommitV2(err)
	}
	if !accepted {
		return finalityanchorwitnessrestorev2.VerifiedControllerAttestationV2{}, finalityanchorwitnessrestorev2.ErrControllerStoreV2
	}
	if err = tx.Commit(ctx); err != nil {
		closed = true
		return finalityanchorwitnessrestorev2.VerifiedControllerAttestationV2{}, finalityanchorwitnessrestorev2.ErrControllerCommitUnknownV2
	}
	closed = true
	return verified, nil
}

func classifyBeforeCommitV2(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "P2201", "P2103", "23505":
			return fmt.Errorf("%w: SQLSTATE %s", finalityanchorwitnessrestorev2.ErrControllerConflictV2, pgErr.Code)
		case "42501", "22000", "22023", "23502", "23503", "23514":
			return fmt.Errorf("%w: SQLSTATE %s", finalityanchorwitnessrestorev2.ErrControllerStoreV2, pgErr.Code)
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, pgx.ErrTxClosed) {
		return finalityanchorwitnessrestorev2.ErrControllerUnavailableV2
	}
	return finalityanchorwitnessrestorev2.ErrControllerUnavailableV2
}

var _ finalityanchorwitnessrestorev2.TransactionalControllerVerifierStoreV2 = (*StoreV2)(nil)
var _ finalityanchorwitnessrestorev2.ControllerResolutionStoreV2 = (*StoreV2)(nil)

func (store *StoreV2) ResolveControllerVerificationV2(ctx context.Context, selector finalityanchorwitnessrestorev2.ControllerVerificationSelectorV2) (finalityanchorwitnessrestorev2.ControllerResolutionRowV2, error) {
	if store == nil || store.pool == nil || ctx == nil || selector.DeploymentRootID != store.deployment || selector.PrincipalID != store.principal ||
		selector.ExternalIncarnation == 0 || !identifierV2.MatchString(selector.ControllerKeyID) ||
		len(selector.AttestationRaw) < 2 || len(selector.AttestationRaw) > finalityanchorwitnessrestorev2.MaximumControllerAttestationV2 {
		return finalityanchorwitnessrestorev2.ControllerResolutionRowV2{}, finalityanchorwitnessrestorev2.ErrControllerStoreV2
	}
	// PostgreSQL requires a READ WRITE transaction for SELECT ... FOR SHARE.
	// This resolver remains persistence-read-only because every path rolls the
	// transaction back after the protected exact-row barrier is released.
	tx, err := store.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return finalityanchorwitnessrestorev2.ControllerResolutionRowV2{}, classifyBeforeCommitV2(err)
	}
	closed := false
	defer func() {
		if !closed {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = tx.Rollback(cleanupCtx)
		}
	}()
	var disposition, keyID string
	var generation, verifiedAt, validThrough int64
	var publicKey []byte
	err = tx.QueryRow(ctx, resolveVerifiedReconciliationSQLV2,
		selector.DeploymentRootID, selector.PrincipalID, int64(selector.ExternalIncarnation), selector.ControllerKeyID,
		selector.ManifestSHA256, selector.AttestationSHA256, append([]byte(nil), selector.AttestationRaw...),
	).Scan(&disposition, &keyID, &generation, &publicKey, &verifiedAt, &validThrough)
	if err != nil {
		return finalityanchorwitnessrestorev2.ControllerResolutionRowV2{}, classifyBeforeCommitV2(err)
	}
	if rollbackErr := tx.Rollback(ctx); rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
		return finalityanchorwitnessrestorev2.ControllerResolutionRowV2{}, finalityanchorwitnessrestorev2.ErrControllerUnavailableV2
	}
	closed = true
	row := finalityanchorwitnessrestorev2.ControllerResolutionRowV2{Status: finalityanchorwitnessrestorev2.ControllerResolutionStatusV2(disposition)}
	if row.Status == finalityanchorwitnessrestorev2.ControllerResolutionExactV2 {
		if generation < 1 || verifiedAt < 1 || validThrough <= verifiedAt || len(publicKey) != ed25519.PublicKeySize || keyID != selector.ControllerKeyID {
			return finalityanchorwitnessrestorev2.ControllerResolutionRowV2{}, finalityanchorwitnessrestorev2.ErrControllerStoreV2
		}
		row.ControllerKeyID, row.ControllerKeyGeneration = keyID, uint64(generation)
		row.PublicKey = append([]byte(nil), publicKey...)
		row.VerifiedAtUnixMicros, row.ValidThroughUnixMicros = uint64(verifiedAt), uint64(validThrough)
	}
	return row, nil
}
