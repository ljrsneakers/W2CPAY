// Package finalityanchorwitnesspromotionenablepgv3 implements the final,
// promotion-bound PostgreSQL restore-enable transaction.
package finalityanchorwitnesspromotionenablepgv3

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionenablev3"
)

const enableSQLV3 = `select w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_with_promotion_v3($1,$2,$3,$4,$5,$6,$7,$8)`
const resolveSQLV3 = `select w2cpay_finality_anchor_witness_restore_v2.resolve_reconciled_with_promotion_v3($1,$2,$3,$4,$5,$6,$7,$8)`

var identifierV3 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)

type ConfigV3 struct {
	DeploymentRootID string
	PrincipalID      string
}

type StoreV3 struct {
	pool       *pgxpool.Pool
	deployment string
	principal  string
}
type ResolverStoreV3 struct {
	pool       *pgxpool.Pool
	deployment string
	principal  string
}

func New(pool *pgxpool.Pool, config ConfigV3) (*StoreV3, error) {
	if pool == nil || !identifierV3.MatchString(config.DeploymentRootID) || !identifierV3.MatchString(config.PrincipalID) {
		return nil, finalityanchorwitnesspromotionenablev3.ErrEnableStoreInvariantV3
	}
	return &StoreV3{pool: pool, deployment: config.DeploymentRootID, principal: config.PrincipalID}, nil
}

func NewResolver(pool *pgxpool.Pool, config ConfigV3) (*ResolverStoreV3, error) {
	if pool == nil || !identifierV3.MatchString(config.DeploymentRootID) || !identifierV3.MatchString(config.PrincipalID) {
		return nil, finalityanchorwitnesspromotionenablev3.ErrEnableStoreInvariantV3
	}
	return &ResolverStoreV3{pool: pool, deployment: config.DeploymentRootID, principal: config.PrincipalID}, nil
}

func (s *StoreV3) EnableWithExactPromotionV3(ctx context.Context, expectation finalityanchorwitnesspromotionenablev3.EnableExpectationV3, manifestRaw, receiptRaw []byte) error {
	if s == nil || s.pool == nil || ctx == nil {
		return finalityanchorwitnesspromotionenablev3.ErrEnableStoreInvariantV3
	}
	if expectation.DeploymentRootID != s.deployment || expectation.PrincipalID != s.principal || expectation.ExternalIncarnation == 0 || expectation.NewClusterEpoch == 0 || expectation.NewAuthorizationGeneration == 0 || len(manifestRaw) == 0 || len(manifestRaw) > 256*1024 || len(receiptRaw) == 0 || len(receiptRaw) > 32*1024 {
		return finalityanchorwitnesspromotionenablev3.ErrEnableConflictV3
	}
	manifestDigest := sha256.Sum256(manifestRaw)
	if hex.EncodeToString(manifestDigest[:]) != expectation.ManifestSHA256 || len(expectation.AdvanceRequestSHA256) != 64 {
		return finalityanchorwitnesspromotionenablev3.ErrEnableConflictV3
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
	var enabled bool
	err = tx.QueryRow(ctx, enableSQLV3,
		expectation.DeploymentRootID,
		expectation.PrincipalID,
		int64(expectation.ExternalIncarnation),
		expectation.ManifestSHA256,
		expectation.AdvanceRequestSHA256,
		int64(expectation.NewClusterEpoch),
		int64(expectation.NewAuthorizationGeneration),
		receiptRaw,
	).Scan(&enabled)
	if err != nil {
		return classifyPrecommitV3(err)
	}
	if !enabled {
		return finalityanchorwitnesspromotionenablev3.ErrEnableStoreInvariantV3
	}
	// The manifest is deliberately not sent as authority. The SQL function
	// reloads the protected restore row and compares its persisted raw digest.
	if err = tx.Commit(ctx); err != nil {
		closed = true
		return finalityanchorwitnesspromotionenablev3.ErrEnableCommitUnknownV3
	}
	closed = true
	return nil
}

func classifyPrecommitV3(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "P2201", "P3101", "P3201", "23505":
			return finalityanchorwitnesspromotionenablev3.ErrEnableConflictV3
		case "42501", "22000", "22023", "23502", "23503", "23514", "25006":
			return finalityanchorwitnesspromotionenablev3.ErrEnableStoreInvariantV3
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, pgx.ErrTxClosed) {
		return finalityanchorwitnesspromotionenablev3.ErrEnableUnavailableV3
	}
	return finalityanchorwitnesspromotionenablev3.ErrEnableUnavailableV3
}

var _ finalityanchorwitnesspromotionenablev3.TransactionalEnableStoreV3 = (*StoreV3)(nil)
var _ finalityanchorwitnesspromotionenablev3.EnableResolutionStoreV3 = (*ResolverStoreV3)(nil)

func (s *ResolverStoreV3) ResolveEnableV3(ctx context.Context, expectation finalityanchorwitnesspromotionenablev3.EnableExpectationV3, manifestRaw, receiptRaw []byte) (finalityanchorwitnesspromotionenablev3.EnableResolutionStatusV3, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return finalityanchorwitnesspromotionenablev3.EnableResolutionConflictV3, finalityanchorwitnesspromotionenablev3.ErrEnableStoreInvariantV3
	}
	if expectation.DeploymentRootID != s.deployment || expectation.PrincipalID != s.principal || len(manifestRaw) == 0 || len(receiptRaw) == 0 {
		return finalityanchorwitnesspromotionenablev3.EnableResolutionConflictV3, finalityanchorwitnesspromotionenablev3.ErrEnableConflictV3
	}
	manifestDigest := sha256.Sum256(manifestRaw)
	if hex.EncodeToString(manifestDigest[:]) != expectation.ManifestSHA256 {
		return finalityanchorwitnesspromotionenablev3.EnableResolutionConflictV3, finalityanchorwitnesspromotionenablev3.ErrEnableConflictV3
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		return finalityanchorwitnesspromotionenablev3.EnableResolutionConflictV3, classifyPrecommitV3(err)
	}
	closed := false
	defer func() {
		if !closed {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = tx.Rollback(cleanup)
		}
	}()
	var rawStatus string
	err = tx.QueryRow(ctx, resolveSQLV3, expectation.DeploymentRootID, expectation.PrincipalID,
		int64(expectation.ExternalIncarnation), expectation.ManifestSHA256, expectation.AdvanceRequestSHA256,
		int64(expectation.NewClusterEpoch), int64(expectation.NewAuthorizationGeneration), receiptRaw).Scan(&rawStatus)
	if err != nil {
		return finalityanchorwitnesspromotionenablev3.EnableResolutionConflictV3, classifyPrecommitV3(err)
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	err = tx.Rollback(cleanup)
	cancel()
	if err != nil && !errors.Is(err, pgx.ErrTxClosed) {
		return finalityanchorwitnesspromotionenablev3.EnableResolutionConflictV3, finalityanchorwitnesspromotionenablev3.ErrEnableUnavailableV3
	}
	closed = true
	status := finalityanchorwitnesspromotionenablev3.EnableResolutionStatusV3(rawStatus)
	switch status {
	case finalityanchorwitnesspromotionenablev3.EnableResolutionExactEnabledV3,
		finalityanchorwitnesspromotionenablev3.EnableResolutionNotCommittedV3,
		finalityanchorwitnesspromotionenablev3.EnableResolutionConflictV3:
		return status, nil
	default:
		return finalityanchorwitnesspromotionenablev3.EnableResolutionConflictV3, finalityanchorwitnesspromotionenablev3.ErrEnableStoreInvariantV3
	}
}
