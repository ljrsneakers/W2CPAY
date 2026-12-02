package finalityanchorwitnesscredentialrotationwriterpgv2

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationapprovalv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationpgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationwriterv2"
)

var (
	ErrConflictV2      = errors.New("witness credential rotation writer conflict")
	ErrInvariantV2     = errors.New("witness credential rotation writer store invariant")
	ErrUnavailableV2   = errors.New("witness credential rotation writer store unavailable")
	ErrCommitUnknownV2 = errors.New("witness credential rotation writer commit unknown")
)

type ConfigV2 struct {
	PrincipalID string
	Verifier    *finalityanchorwitnesscredentialrotationapprovalv2.VerifierV2
	Provisioner finalityanchorwitnesscredentialrotationpgv2.CredentialProvisionerV2
}

// FactoryV2 is inert until bound by writerv2.New. It never exposes a
// plain-fields rotation method.
type FactoryV2 struct {
	pool        transactionStarterV2
	principal   string
	verifier    *finalityanchorwitnesscredentialrotationapprovalv2.VerifierV2
	provisioner finalityanchorwitnesscredentialrotationpgv2.CredentialProvisionerV2
}

type storeV2 struct {
	pool        transactionStarterV2
	principal   string
	verifier    *finalityanchorwitnesscredentialrotationapprovalv2.VerifierV2
	provisioner finalityanchorwitnesscredentialrotationpgv2.CredentialProvisionerV2
	writer      *finalityanchorwitnesscredentialrotationwriterv2.WriterV2
}

type rowV2 interface {
	Scan(...any) error
}

type transactionV2 interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	QueryRow(context.Context, string, ...any) rowV2
	Commit(context.Context) error
	Rollback(context.Context) error
}

type transactionStarterV2 interface {
	BeginV2(context.Context, pgx.TxOptions) (transactionV2, error)
}

type poolAdapterV2 struct{ pool *pgxpool.Pool }

type transactionAdapterV2 struct{ transaction pgx.Tx }

func (adapter poolAdapterV2) BeginV2(ctx context.Context, options pgx.TxOptions) (transactionV2, error) {
	transaction, err := adapter.pool.BeginTx(ctx, options)
	if err != nil {
		return nil, err
	}
	return transactionAdapterV2{transaction: transaction}, nil
}

func (adapter transactionAdapterV2) Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	return adapter.transaction.Exec(ctx, sql, arguments...)
}

func (adapter transactionAdapterV2) QueryRow(ctx context.Context, sql string, arguments ...any) rowV2 {
	return adapter.transaction.QueryRow(ctx, sql, arguments...)
}

func (adapter transactionAdapterV2) Commit(ctx context.Context) error {
	return adapter.transaction.Commit(ctx)
}

func (adapter transactionAdapterV2) Rollback(ctx context.Context) error {
	return adapter.transaction.Rollback(ctx)
}

func NewFactory(pool *pgxpool.Pool, config ConfigV2) (*FactoryV2, error) {
	if pool == nil || config.Verifier == nil || config.Provisioner == nil ||
		!identifierV2.MatchString(config.PrincipalID) {
		return nil, ErrInvariantV2
	}
	return &FactoryV2{pool: poolAdapterV2{pool: pool}, principal: config.PrincipalID, verifier: config.Verifier,
		provisioner: config.Provisioner}, nil
}

func (factory *FactoryV2) NewStoreForWriterV2(
	writer *finalityanchorwitnesscredentialrotationwriterv2.WriterV2,
) (finalityanchorwitnesscredentialrotationwriterv2.StoreV2, error) {
	if factory == nil || factory.pool == nil || writer == nil {
		return nil, ErrInvariantV2
	}
	return &storeV2{pool: factory.pool, principal: factory.principal, verifier: factory.verifier,
		provisioner: factory.provisioner, writer: writer}, nil
}

func (store *storeV2) BoundWriterV2() *finalityanchorwitnesscredentialrotationwriterv2.WriterV2 {
	if store == nil {
		return nil
	}
	return store.writer
}
