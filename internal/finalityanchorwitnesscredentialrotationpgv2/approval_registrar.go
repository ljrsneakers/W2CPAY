package finalityanchorwitnesscredentialrotationpgv2

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationapprovalv2"
)

const registerSecurityApprovalSQLV2 = `select w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_security_approval_v2($1,$2,$3,$4,$5,$6)`
const registerOperationsApprovalSQLV2 = `select w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_operations_approval_v2($1,$2,$3,$4,$5,$6)`
const resolveSecurityApprovalSQLV2 = `select w2cpay_finality_anchor_witness_credential_rotation_pg_v2.resolve_security_approval_v2($1,$2,$3,$4,$5,$6)`
const resolveOperationsApprovalSQLV2 = `select w2cpay_finality_anchor_witness_credential_rotation_pg_v2.resolve_operations_approval_v2($1,$2,$3,$4,$5,$6)`
const configureApprovalTransactionSQLV2 = `select set_config('synchronous_commit','on',true),set_config('statement_timeout','8s',true),set_config('lock_timeout','4s',true)`

type ApprovalRoleV2 = finalityanchorwitnesscredentialrotationapprovalv2.ApprovalRoleV2

const (
	ApprovalRoleSecurityV2   = finalityanchorwitnesscredentialrotationapprovalv2.ApprovalRoleSecurityV2
	ApprovalRoleOperationsV2 = finalityanchorwitnesscredentialrotationapprovalv2.ApprovalRoleOperationsV2
)

type ApprovalRegistrarV2 struct {
	pool     *pgxpool.Pool
	verifier *finalityanchorwitnesscredentialrotationapprovalv2.VerifierV2
	role     ApprovalRoleV2
}

type ApprovalResolutionStatusV2 string

const (
	ApprovalResolutionMissingV2 ApprovalResolutionStatusV2 = "MISSING"
	ApprovalResolutionExactV2   ApprovalResolutionStatusV2 = "EXACT"
)

func NewApprovalRegistrarV2(pool *pgxpool.Pool, verifier *finalityanchorwitnesscredentialrotationapprovalv2.VerifierV2, role ApprovalRoleV2) (*ApprovalRegistrarV2, error) {
	if pool == nil || verifier == nil || (role != ApprovalRoleSecurityV2 && role != ApprovalRoleOperationsV2) {
		return nil, ErrStoreInvariantV2
	}
	return &ApprovalRegistrarV2{pool: pool, verifier: verifier, role: role}, nil
}

func (registrar *ApprovalRegistrarV2) RegisterV2(ctx context.Context, attestation finalityanchorwitnesscredentialrotationapprovalv2.VerifiedAttestationV2) error {
	if registrar == nil || registrar.pool == nil || registrar.verifier == nil || ctx == nil || ctx.Err() != nil {
		return ErrStoreInvariantV2
	}
	view, err := registrar.verifier.ViewAttestationV2(attestation)
	if err != nil {
		return ErrStoreInvariantV2
	}
	if view.Role != registrar.role {
		return ErrStoreInvariantV2
	}
	statement := registerSecurityApprovalSQLV2
	if registrar.role == ApprovalRoleOperationsV2 {
		statement = registerOperationsApprovalSQLV2
	}
	tx, err := registrar.pool.BeginTx(ctx, pgx.TxOptions{
		IsoLevel:   pgx.ReadCommitted,
		AccessMode: pgx.ReadWrite,
	})
	if err != nil {
		return classifyApprovalRegistrationErrorV2(err)
	}
	closed := false
	defer func() {
		if closed {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanupCtx)
	}()
	if _, err = tx.Exec(ctx, configureApprovalTransactionSQLV2); err != nil {
		return classifyApprovalRegistrationErrorV2(err)
	}
	_, err = tx.Exec(ctx, statement,
		view.CommandSHA256, view.CommandID, view.ActorID, view.CommandRaw, view.KeyID, view.Signature)
	if err != nil {
		return classifyApprovalRegistrationErrorV2(err)
	}
	if err = tx.Commit(ctx); err != nil {
		return ErrCommitUnknownV2
	}
	closed = true
	return nil
}

func classifyApprovalRegistrationErrorV2(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "P2301", "23505":
			return ErrConflictV2
		case "P2302", "42501", "25001":
			return ErrStoreInvariantV2
		}
	}
	return ErrCommitUnknownV2
}

func (registrar *ApprovalRegistrarV2) ResolveV2(ctx context.Context, attestation finalityanchorwitnesscredentialrotationapprovalv2.VerifiedAttestationV2) (ApprovalResolutionStatusV2, error) {
	if registrar == nil || registrar.pool == nil || registrar.verifier == nil || ctx == nil || ctx.Err() != nil {
		return "", ErrStoreInvariantV2
	}
	view, err := registrar.verifier.ViewAttestationV2(attestation)
	if err != nil || view.Role != registrar.role {
		return "", ErrStoreInvariantV2
	}
	statement := resolveSecurityApprovalSQLV2
	if registrar.role == ApprovalRoleOperationsV2 {
		statement = resolveOperationsApprovalSQLV2
	}
	tx, err := registrar.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return "", classifyApprovalRegistrationErrorV2(err)
	}
	closed := false
	defer func() {
		if closed {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanupCtx)
	}()
	if _, err = tx.Exec(ctx, configureApprovalTransactionSQLV2); err != nil {
		return "", classifyApprovalRegistrationErrorV2(err)
	}
	var rawStatus string
	err = tx.QueryRow(ctx, statement,
		view.CommandSHA256, view.CommandID, view.ActorID, view.CommandRaw, view.KeyID, view.Signature).Scan(&rawStatus)
	if err != nil {
		return "", classifyApprovalRegistrationErrorV2(err)
	}
	status := ApprovalResolutionStatusV2(rawStatus)
	if status != ApprovalResolutionMissingV2 && status != ApprovalResolutionExactV2 {
		return "", ErrStoreInvariantV2
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err = tx.Rollback(cleanupCtx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
		return "", ErrCommitUnknownV2
	}
	closed = true
	return status, nil
}
