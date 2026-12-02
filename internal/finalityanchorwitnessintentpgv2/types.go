package finalityanchorwitnessintentpgv2

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// CandidateSchemaV2 is intentionally absent from production migrations.
	CandidateSchemaV2 = "w2cpay_finality_anchor_witness_intent_pg_v2"

	rollbackTimeoutV2 = 5 * time.Second
)

type ModeV2 string

const ModeCreatorV2 ModeV2 = "CREATOR"

// ConfigV2 binds one Store instance to one protected database principal and
// the only candidate runtime mode. Request JSON cannot select either value.
type ConfigV2 struct {
	PrincipalID string
	Mode        ModeV2
}

type StoreV2 struct {
	starter     transactionStarterV2
	principalID string
	mode        ModeV2
}

type transactionStarterV2 interface {
	BeginTx(context.Context, pgx.TxOptions) (databaseTransactionV2, error)
}

type databaseTransactionV2 interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Commit(context.Context) error
	Rollback(context.Context) error
}

type poolStarterV2 struct{ pool *pgxpool.Pool }

func (starter poolStarterV2) BeginTx(
	ctx context.Context,
	options pgx.TxOptions,
) (databaseTransactionV2, error) {
	return starter.pool.BeginTx(ctx, options)
}

var principalIdentifierV2 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)

var (
	ErrInvalidConfigurationV2 = errors.New("witness intent pg v2 invalid configuration")
	ErrModeViolationV2        = errors.New("witness intent pg v2 mode or call-order violation")
)
