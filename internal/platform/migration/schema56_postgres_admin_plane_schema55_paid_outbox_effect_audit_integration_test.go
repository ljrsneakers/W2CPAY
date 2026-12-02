package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

type schema56PostgresAdminPlanePaidOutboxEffectPG16Transaction struct{ transaction *sql.Tx }

func (transaction schema56PostgresAdminPlanePaidOutboxEffectPG16Transaction) loadPaidOutboxEffectRows(
	ctx context.Context,
	_ schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	rows, err := transaction.transaction.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil || len(columns) != schema56PostgresAdminPlanePaidOutboxEffectRawWidth {
		return nil, errSchema56PostgresAdminPlanePaidOutboxEffectAudit
	}
	result := make([][]string, 0)
	for rows.Next() {
		values := make([]sql.NullString, schema56PostgresAdminPlanePaidOutboxEffectRawWidth)
		destinations := make([]any, len(values))
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			return nil, err
		}
		row := make([]string, len(values))
		for index, value := range values {
			if !value.Valid {
				return nil, errSchema56PostgresAdminPlanePaidOutboxEffectAudit
			}
			row[index] = value.String
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func schema56PostgresAdminPlaneRunPaidOutboxPG16(
	t *testing.T, databaseURL, marker string, committed bool,
) {
	t.Helper()
	if databaseURL == "" {
		t.Skip("set paid-outbox PG16 database URL")
	}
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	connection, err := database.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	transaction, err := connection.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: false})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	var beforePID int64
	var beforeXID sql.NullInt64
	if err := transaction.QueryRowContext(ctx, `SELECT pg_backend_pid()::bigint,txid_current_if_assigned()::bigint`).Scan(&beforePID, &beforeXID); err != nil {
		t.Fatal(err)
	}
	if beforeXID.Valid {
		t.Fatalf("paid-outbox transaction already has xid %d", beforeXID.Int64)
	}
	transition := sha256.Sum256([]byte(marker))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition}}
	adapter := schema56PostgresAdminPlanePaidOutboxEffectPG16Transaction{transaction: transaction}
	rows, err := adapter.loadPaidOutboxEffectRows(ctx, capability, schema56PostgresAdminPlanePaidOutboxEffectAuditSQL())
	if err != nil {
		t.Fatal(err)
	}
	if committed {
		if len(rows) != 1 || rows[0][2] != "payment.paid" || rows[0][3] != "4" || rows[0][6] != "PENDING" || rows[0][7] != "false" {
			t.Fatalf("SQL088 paid-outbox rows = %v", rows)
		}
	} else if len(rows) != 0 {
		t.Fatalf("clean paid-outbox rows = %v", rows)
	}
	digest, err := schema56PostgresAdminPlaneAuditPaidOutboxEffect(ctx, capability, adapter)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("paid-outbox audit = %x/%v rows=%v", digest, err, rows)
	}
	if committed {
		if _, err := transaction.ExecContext(ctx, `UPDATE infra.outbox_events SET payload=payload||'{"status":"CANCELLED"}'::jsonb WHERE id=$1::uuid`, rows[0][1]); err != nil {
			t.Fatal(err)
		}
		if drift, driftErr := schema56PostgresAdminPlaneAuditPaidOutboxEffect(ctx, capability, adapter); !errors.Is(driftErr, errSchema56PostgresAdminPlanePaidOutboxEffectAudit) || drift != ([sha256.Size]byte{}) {
			t.Fatalf("rewritten paid-outbox = %x/%v", drift, driftErr)
		}
	}
	var afterPID int64
	if err := transaction.QueryRowContext(ctx, `SELECT pg_backend_pid()::bigint`).Scan(&afterPID); err != nil {
		t.Fatal(err)
	}
	if beforePID <= 0 || afterPID != beforePID {
		t.Fatalf("backend = %d/%d", beforePID, afterPID)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log(marker)
}

func TestSchema56PostgresAdminPlanePaidOutboxEffectAuditPG16QueryABI(t *testing.T) {
	schema56PostgresAdminPlaneRunPaidOutboxPG16(t, os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL"), "SCHEMA56_POSTGRES_ADMIN_PLANE_PAID_OUTBOX_EFFECT_AUDIT_PG16_OK|1", false)
}

func TestSchema56PostgresAdminPlanePaidOutboxEffectAuditPG16SQL088Committed(t *testing.T) {
	schema56PostgresAdminPlaneRunPaidOutboxPG16(t, os.Getenv("W2CPAY_SCHEMA56_SQL088_DATABASE_URL"), "SCHEMA56_POSTGRES_ADMIN_PLANE_PAID_OUTBOX_EFFECT_AUDIT_SQL088_PG16_OK|1", true)
}
