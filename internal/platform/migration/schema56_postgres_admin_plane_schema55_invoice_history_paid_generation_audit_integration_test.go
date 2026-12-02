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

type schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationPG16Transaction struct {
	transaction *sql.Tx
}

func (transaction schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationPG16Transaction) loadInvoiceHistoryPaidGenerationRows(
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
	if err != nil || len(columns) != schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationRawWidth {
		return nil, errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit
	}
	result := make([][]string, 0)
	for rows.Next() {
		values := make([]sql.NullString, schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationRawWidth)
		destinations := make([]any, schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationRawWidth)
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			return nil, err
		}
		row := make([]string, schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationRawWidth)
		for index, value := range values {
			if !value.Valid {
				return nil, errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit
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

func TestSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditPG16QueryABI(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL for PG16 paid-history ABI evidence")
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
		t.Fatalf("paid-history transaction already has xid %d", beforeXID.Int64)
	}
	transition := sha256.Sum256([]byte("pg16-invoice-history-paid-generation"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	digest, err := schema56PostgresAdminPlaneAuditInvoiceHistoryPaidGeneration(
		ctx, capability,
		schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationPG16Transaction{transaction: transaction},
	)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("PG16 paid-history ABI = %x/%v", digest, err)
	}
	var afterPID int64
	var afterXID sql.NullInt64
	if err := transaction.QueryRowContext(ctx, `SELECT pg_backend_pid()::bigint,txid_current_if_assigned()::bigint`).Scan(&afterPID, &afterXID); err != nil {
		t.Fatal(err)
	}
	if beforePID <= 0 || afterPID != beforePID || afterXID.Valid {
		t.Fatalf("paid-history backend/xid before-after = %d/%d/%v", beforePID, afterPID, afterXID)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_INVOICE_HISTORY_PAID_GENERATION_AUDIT_PG16_OK|1")
}

func TestSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditPG16SQL088Committed(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_SQL088_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set W2CPAY_SCHEMA56_SQL088_DATABASE_URL for committed paid-history evidence")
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
		t.Fatalf("SQL088 paid-history transaction already has xid %d", beforeXID.Int64)
	}
	transition := sha256.Sum256([]byte("pg16-sql088-invoice-history-paid-generation"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	adapter := schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationPG16Transaction{transaction: transaction}
	rows, err := adapter.loadInvoiceHistoryPaidGenerationRows(ctx, capability, schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditSQL())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || rows[0][2] != "PENDING" || rows[0][3] != "DETECTED" || rows[0][4] != "2" ||
		rows[1][2] != "DETECTED" || rows[1][3] != "CONFIRMING" || rows[1][4] != "3" ||
		rows[2][2] != "CONFIRMING" || rows[2][3] != "PAID" || rows[2][4] != "4" ||
		rows[0][5] != rows[1][5] || rows[1][5] != rows[2][5] {
		t.Fatalf("SQL088 paid-history rows = %v", rows)
	}
	digest, err := schema56PostgresAdminPlaneAuditInvoiceHistoryPaidGeneration(ctx, capability, adapter)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("SQL088 paid-history result = %x/%v", digest, err)
	}
	if _, err := transaction.ExecContext(ctx, `
UPDATE payments.invoice_status_history
SET from_status = 'CANCELLED'
WHERE invoice_id = $1::uuid
  AND reason_code = 'V28_FINALIZED_EXACT_DETECTED'`, rows[0][0]); err != nil {
		t.Fatal(err)
	}
	if driftDigest, driftErr := schema56PostgresAdminPlaneAuditInvoiceHistoryPaidGeneration(ctx, capability, adapter); !errors.Is(driftErr, errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit) || driftDigest != ([sha256.Size]byte{}) {
		t.Fatalf("rewritten SQL088 paid-history = %x/%v", driftDigest, driftErr)
	}
	var afterPID int64
	if err := transaction.QueryRowContext(ctx, `SELECT pg_backend_pid()::bigint`).Scan(&afterPID); err != nil {
		t.Fatal(err)
	}
	if beforePID <= 0 || afterPID != beforePID {
		t.Fatalf("SQL088 paid-history backend before-after = %d/%d", beforePID, afterPID)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_INVOICE_HISTORY_PAID_GENERATION_AUDIT_SQL088_PG16_OK|1")
}
