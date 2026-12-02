package finalityanchorwitnessadmissionpgv2

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	admission "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
)

const (
	CandidateSchemaV2 = "w2cpay_finality_anchor_witness_admission_pg_v2"
	ModeAdmissionV2   = "ADMISSION"
	rollbackTimeoutV2 = 5 * time.Second
)

type ConfigV2 struct {
	PrincipalID string
	Mode        string
}

type StoreV2 struct {
	starter     transactionStarterV2
	principalID string
	mode        string
	resolver    *admission.ConsumptionResolverV2
}

type transactionStarterV2 interface {
	BeginTx(context.Context, pgx.TxOptions) (databaseTransactionV2, error)
}

type databaseTransactionV2 interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
	Commit(context.Context) error
	Rollback(context.Context) error
}

type poolStarterV2 struct{ pool *pgxpool.Pool }

func (starter poolStarterV2) BeginTx(ctx context.Context, options pgx.TxOptions) (databaseTransactionV2, error) {
	return starter.pool.BeginTx(ctx, options)
}

var identifierV2 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
var digestV2 = regexp.MustCompile(`^[0-9a-f]{64}$`)

var (
	ErrInvalidConfigurationV2 = errors.New("witness admission pg v2 invalid configuration")
	ErrCallOrderV2            = errors.New("witness admission pg v2 call order violation")
)
